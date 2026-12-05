//! Canonical Multicall3 (`0xcA11bde05977b3631167028862bE2a173976CA11`) backend emitter.
//!
//! Encodes `aggregate3` / `aggregate3Value`, enforces caller-context `BackendCapFlags` guards,
//! forbids native ETH value on optional `allowFailure = true` calls, requires reverting wrappers
//! for mandatory direct ERC-20 calls by default, and strictly verifies non-reverting ERC-20
//! `false` / unexpected-empty returns (`SPEC-02 §3.2`).

use std::collections::BTreeSet;

use alloy_primitives::{Address, U256, address};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{Chain, DiagCode, ExecutionTarget};
use hpm_execution_ir::{BackendCapFlags, LoweredPayload, Multicall3Call, backend_capabilities};

use crate::error::{LoweringError, LoweringWarning};
use crate::makina::{abi_padded_len, write_abi_address, write_abi_bytes_padded, write_abi_usize};
use crate::spec::{
    CallArg, CallFailureMode, CallKind, CallList, LoweringCall, LoweringPolicy, LoweringRequest,
    MAINNET_USDT_ADDRESS, OptionalClaimPolicy, SafeErc20ReturnPolicy, require_caller_context,
};
use crate::weiroll::enforce_call_arg_fc03;

/// Canonical deployed Multicall3 address verified in `contracts/manifest.toml` across all chains.
pub const MULTICALL3_ADDRESS: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");

/// 4-byte selector for `ERC20.transfer(address,uint256)` (`0xa9059cbb`).
pub const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
/// 4-byte selector for `ERC20.transferFrom(address,address,uint256)` (`0x23b872dd`).
pub const ERC20_TRANSFER_FROM_SELECTOR: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
/// 4-byte selector for `ERC20.approve(address,uint256)` (`0x095ea7b3`).
pub const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

sol! {
    /// `Multicall3.Call3` tuple verified against `contracts/abis/standards/Multicall3.json`.
    #[derive(Debug, PartialEq, Eq)]
    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    /// `Multicall3.Call3Value` tuple verified against `contracts/abis/standards/Multicall3.json`.
    #[derive(Debug, PartialEq, Eq)]
    struct Call3Value {
        address target;
        bool allowFailure;
        uint256 value;
        bytes callData;
    }

    /// `Multicall3.Result` return tuple.
    #[derive(Debug, PartialEq, Eq)]
    struct Multicall3Result {
        bool success;
        bytes returnData;
    }

    /// `Multicall3.aggregate3(Call3[])` (`selector = 0x82ad56cb`).
    function aggregate3(Call3[] calls) external payable returns (Multicall3Result[] returnData);

    /// `Multicall3.aggregate3Value(Call3Value[])` (`selector = 0x174dea71`).
    function aggregate3Value(Call3Value[] calls) external payable returns (Multicall3Result[] returnData);
}

/// Returns `true` if `selector` is one of the ERC-20 state-mutating methods that may silently
/// return `false` without reverting (`transfer`, `transferFrom`, `approve`).
#[must_use]
pub const fn is_erc20_bool_return_selector(selector: [u8; 4]) -> bool {
    matches!(
        selector,
        ERC20_TRANSFER_SELECTOR | ERC20_TRANSFER_FROM_SELECTOR | ERC20_APPROVE_SELECTOR
    )
}

fn verify_erc20_return_bytes_inner(
    target: Address,
    call_index: usize,
    selector: [u8; 4],
    return_data: &[u8],
    allow_empty: impl FnOnce() -> bool,
) -> Result<(), LoweringError> {
    if !is_erc20_bool_return_selector(selector) {
        return Ok(());
    }
    if return_data.is_empty() {
        if allow_empty() {
            return Ok(());
        }
        return Err(LoweringError::Erc20FalseReturn {
            target,
            call_index,
            selector,
        });
    }
    if return_data.len() == 32 {
        let leading_zero = return_data
            .get(0..31)
            .is_some_and(|prefix| prefix.iter().all(|&b| b == 0));
        let last_is_one = return_data.get(31).copied() == Some(1);
        if leading_zero && last_is_one {
            return Ok(());
        }
    }
    Err(LoweringError::Erc20FalseReturn {
        target,
        call_index,
        selector,
    })
}

/// Verifies ERC-20 `transfer`/`transferFrom`/`approve` return bytes inside `Multicall3` (`SPEC-02 §3.2`).
///
/// Catches silent `false` returns and rejects empty return bytes for any token outside the
/// explicit known-void-returning allowlist.
///
/// Accepts:
/// - Exact 32-byte ABI-encoded `bool(true)` (`0x0000...0001`);
/// - Empty return bytes `[]` ONLY when `(chain, target)` is present in `void_return_erc20s`
///   (e.g., Mainnet USDT).
///
/// # Errors
///
/// Returns [`LoweringError::Erc20FalseReturn`] if the ERC-20 call returned `false`, empty bytes
/// for an unallowlisted token, or malformed boolean bytes.
pub fn verify_multicall3_erc20_return_data_with_allowlist(
    chain: Chain,
    target: Address,
    call_index: usize,
    selector: [u8; 4],
    return_data: &[u8],
    void_return_erc20s: &BTreeSet<(Chain, Address)>,
) -> Result<(), LoweringError> {
    verify_erc20_return_bytes_inner(target, call_index, selector, return_data, || {
        void_return_erc20s.contains(&(chain, target))
    })
}

/// Verifies ERC-20 return bytes using the built-in void-return allowlist (Ethereum Mainnet USDT).
///
/// # Errors
///
/// Returns [`LoweringError::Erc20FalseReturn`] on `false`, empty return bytes for standard ERC-20s,
/// or malformed boolean words.
pub fn verify_multicall3_erc20_return_data(
    target: Address,
    call_index: usize,
    selector: [u8; 4],
    return_data: &[u8],
) -> Result<(), LoweringError> {
    verify_erc20_return_bytes_inner(target, call_index, selector, return_data, || {
        target == MAINNET_USDT_ADDRESS
    })
}

/// Per-subcall manifest entry retaining `allow_failure` and ERC-20 return flags.
///
/// Downstream simulation (`hpm-sim`) uses this manifest to respect explicitly enabled optional
/// claims while rejecting mandatory failures and silent ERC-20 `false` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Multicall3CallManifestEntry {
    /// Zero-based sub-call index inside `Multicall3` `calls`.
    pub call_index: usize,
    /// Target contract address.
    pub target: Address,
    /// 4-byte function selector if calldata length >= 4.
    pub selector: Option<[u8; 4]>,
    /// Explicit per-call `allowFailure` flag preserved from `Multicall3Call`.
    pub allow_failure: bool,
    /// Whether this call invokes a non-reverting ERC-20 bool-return method.
    pub requires_erc20_bool_check: bool,
}

/// Extracts the canonical per-call manifest (preserving `allow_failure`) from lowered
/// [`Multicall3Call`] entries.
#[must_use]
pub fn extract_multicall3_call_manifest(
    calls: &[Multicall3Call],
) -> Vec<Multicall3CallManifestEntry> {
    calls
        .iter()
        .enumerate()
        .map(|(call_index, call)| {
            let selector = call.call_data.first_chunk::<4>().copied();
            let requires_erc20_bool_check = selector.is_some_and(is_erc20_bool_return_selector);
            Multicall3CallManifestEntry {
                call_index,
                target: call.target,
                selector,
                allow_failure: call.allow_failure,
                requires_erc20_bool_check,
            }
        })
        .collect()
}

/// Verifies top-level ABI-encoded `Multicall3.Result[]` return bytes against the per-call manifest.
///
/// Respects `allow_failure = true` for explicitly optional claims while rejecting mandatory
/// failures and silent ERC-20 `false` or unallowlisted-empty returns.
///
/// Returns the sorted indices of optional calls that returned `success = false`.
///
/// # Errors
///
/// Returns [`LoweringError::InvalidCallSpec`] if decoding fails, result count mismatches, or a
/// mandatory call (`allow_failure = false`) failed; returns [`LoweringError::Erc20FalseReturn`] if
/// a succeeding ERC-20 call returned `false` or unallowlisted empty bytes.
pub fn verify_multicall3_batch_results_with_allowlist(
    chain: Chain,
    calls: &[Multicall3Call],
    batch_return_data: &[u8],
    void_return_erc20s: &BTreeSet<(Chain, Address)>,
) -> Result<Vec<usize>, LoweringError> {
    let decoded = aggregate3Call::abi_decode_returns(batch_return_data).map_err(|err| {
        LoweringError::InvalidCallSpec(format!("invalid Multicall3 Result[] return data: {err}"))
    })?;
    if decoded.len() != calls.len() {
        return Err(LoweringError::InvalidCallSpec(format!(
            "Multicall3 Result[] count {} != call count {}",
            decoded.len(),
            calls.len()
        )));
    }
    let mut optional_failed = Vec::new();
    for ((call_index, call), res) in calls.iter().enumerate().zip(decoded.iter()) {
        if !res.success {
            if call.allow_failure {
                optional_failed.push(call_index);
                continue;
            }
            return Err(LoweringError::InvalidCallSpec(format!(
                "mandatory Multicall3 call #{call_index} to {} returned success=false",
                call.target
            )));
        }
        if let Some(&sel) = call.call_data.first_chunk::<4>()
            && is_erc20_bool_return_selector(sel)
        {
            verify_multicall3_erc20_return_data_with_allowlist(
                chain,
                call.target,
                call_index,
                sel,
                res.returnData.as_ref(),
                void_return_erc20s,
            )?;
        }
    }
    Ok(optional_failed)
}

/// Encodes concrete `Multicall3Call` entries into exact `aggregate3` (when all `value == 0`) or
/// `aggregate3Value` (when any `value > 0`) ABI calldata in a single allocation.
#[must_use]
pub fn encode_multicall3_envelope(calls: &[Multicall3Call]) -> Bytes {
    let any_value = calls.iter().any(|c| !c.value.is_zero());
    let per_call_fixed = if any_value { 160usize } else { 128usize };
    let head_bytes = calls.len().saturating_mul(32);
    let mut tails_bytes = 0usize;
    for call in calls {
        tails_bytes = tails_bytes
            .saturating_add(per_call_fixed)
            .saturating_add(abi_padded_len(call.call_data.len()));
    }
    // 4B selector + 32B array offset + 32B array len + head offsets + element tails.
    let mut out = Vec::with_capacity(
        68usize
            .saturating_add(head_bytes)
            .saturating_add(tails_bytes),
    );
    if any_value {
        out.extend_from_slice(&aggregate3ValueCall::SELECTOR);
    } else {
        out.extend_from_slice(&aggregate3Call::SELECTOR);
    }
    write_abi_usize(&mut out, 32);
    write_abi_usize(&mut out, calls.len());
    let mut cursor = head_bytes;
    for call in calls {
        write_abi_usize(&mut out, cursor);
        cursor = cursor
            .saturating_add(per_call_fixed)
            .saturating_add(abi_padded_len(call.call_data.len()));
    }
    let data_offset = if any_value { 128usize } else { 96usize };
    for call in calls {
        write_abi_address(&mut out, call.target);
        out.extend_from_slice(&[0u8; 31]);
        out.push(u8::from(call.allow_failure));
        if any_value {
            out.extend_from_slice(&call.value.to_be_bytes::<32>());
        }
        write_abi_usize(&mut out, data_offset);
        write_abi_bytes_padded(&mut out, &call.call_data);
    }
    Bytes::from(out)
}

/// Encodes a single static-argument call into exact Solidity ABI calldata
/// (`selector (4B) || head || tail`) with zero runtime return wiring and full `FC-03` validation.
///
/// # Errors
///
/// Returns [`LoweringError::UnsupportedCapability`] (`E4005`) if any argument is `RuntimeReturn`,
/// [`LoweringError::InvalidAvailability`] (`E4007`) on `AfterReceiptRef`, or
/// [`LoweringError::PolicyViolation`] on recipient/spender/selector/numeric-bound rejection.
pub(crate) fn encode_static_calldata(
    call_idx: usize,
    call: &LoweringCall,
    target: ExecutionTarget,
    policy: &LoweringPolicy,
) -> Result<(Bytes, Option<[u8; 4]>), LoweringError> {
    if call.raw_calldata_override.is_some() {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!(
                "call #{call_idx} attempted unpinned raw calldata override on {target:?}"
            ),
        });
    }

    let selector = call
        .selector
        .ok_or_else(|| LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!("call #{call_idx} missing pinned 4-byte selector for {target:?}"),
        })?;

    if selector == [0u8; 4] {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!("call #{call_idx} zero selector 0x00000000 is forbidden on {target:?}"),
        });
    }

    if let Some(allowed) = &policy.allowed_selectors
        && !allowed.contains(&selector)
    {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "call #{call_idx} selector 0x{} is not in allowed_selectors",
                hex::encode(selector)
            ),
        });
    }

    let head_bytes = call.args.len().saturating_mul(32);
    let mut tail_bytes: usize = 0;

    for (arg_idx, arg) in call.args.iter().enumerate() {
        let _effective_role =
            enforce_call_arg_fc03(call_idx, arg_idx, call.target, selector, arg, policy)?;
        match arg {
            CallArg::StaticWord { .. } => {}
            CallArg::DynamicBytes { data, .. } => {
                tail_bytes = tail_bytes
                    .saturating_add(32)
                    .saturating_add(abi_padded_len(data.len()));
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                tail_bytes = tail_bytes.saturating_add(data.len());
            }
            CallArg::RuntimeReturn { .. } => {
                return Err(LoweringError::UnsupportedCapability {
                    code: DiagCode::E4005,
                    target,
                    capability: "RUNTIME_RETURN_WIRING",
                    detail: format!(
                        "call #{call_idx} requires InTx RuntimeReturn wiring, unsupported by {target:?}; select Weiroll or split at a Receipt Barrier"
                    ),
                });
            }
            CallArg::AfterReceiptRef { boundary_id } => {
                return Err(LoweringError::InvalidAvailability {
                    code: DiagCode::E4007,
                    detail: format!(
                        "call #{call_idx} cannot consume AfterReceipt({boundary_id:?}) inside an atomic batch"
                    ),
                });
            }
        }
    }

    let out = serialize_static_call_args(selector, head_bytes, tail_bytes, &call.args);
    if crate::approval::unsafe_approval_calldata(call.target, Address::ZERO, &out) {
        return Err(crate::approval::public_multicall3_refusal(call_idx));
    }
    Ok((Bytes::from(out), Some(selector)))
}

fn serialize_static_call_args(
    selector: [u8; 4],
    head_bytes: usize,
    tail_bytes: usize,
    args: &[CallArg],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4usize.saturating_add(head_bytes).saturating_add(tail_bytes));
    out.extend_from_slice(&selector);
    let mut tail_cursor: usize = 0;
    for arg in args {
        match arg {
            CallArg::StaticWord { word, .. } => {
                out.extend_from_slice(word.as_slice());
            }
            CallArg::DynamicBytes { data, .. } => {
                let offset = head_bytes.saturating_add(tail_cursor);
                write_abi_usize(&mut out, offset);
                tail_cursor = tail_cursor
                    .saturating_add(32)
                    .saturating_add(abi_padded_len(data.len()));
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                let offset = head_bytes.saturating_add(tail_cursor);
                write_abi_usize(&mut out, offset);
                tail_cursor = tail_cursor.saturating_add(data.len());
            }
            CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. } => {}
        }
    }
    if tail_bytes > 0 {
        for arg in args {
            match arg {
                CallArg::DynamicBytes { data, .. } => {
                    write_abi_bytes_padded(&mut out, data);
                }
                CallArg::AbiEncodedDynamicTail { data, .. } => {
                    out.extend_from_slice(data);
                }
                CallArg::StaticWord { .. }
                | CallArg::RuntimeReturn { .. }
                | CallArg::AfterReceiptRef { .. } => {}
            }
        }
    }
    out
}

/// Lowers a [`LoweringRequest`] targeting `ExecutionTarget::Multicall3`.
pub(crate) fn lower_multicall3(
    request: &LoweringRequest,
    calls: CallList<'_>,
    policy: &LoweringPolicy,
    preencoded_terminal_guard: Option<&Bytes>,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    if calls.is_empty() {
        return Err(LoweringError::InvalidCallSpec(
            "cannot lower empty Multicall3 batch".to_owned(),
        ));
    }

    let caps = backend_capabilities(ExecutionTarget::Multicall3);

    let mut warnings = Vec::new();
    if !caps.flags.contains(BackendCapFlags::HOLDER_IS_MSG_SENDER) {
        warnings.push(LoweringWarning::Multicall3CallerContext {
            multicall3: request.target_address,
            call_count: calls.len(),
        });
    }

    let call_count = calls.len();
    let mut mc_calls = Vec::with_capacity(call_count);
    let mut sum_value = U256::ZERO;

    for (idx, call) in calls.iter().enumerate() {
        let preencoded = if idx.saturating_add(1) == call_count {
            preencoded_terminal_guard
        } else {
            None
        };
        let entry = lower_single_multicall3_entry(
            idx,
            call,
            request.chain,
            policy,
            caps.flags,
            preencoded,
            &mut warnings,
        )?;
        sum_value = sum_value.checked_add(entry.value).ok_or_else(|| {
            LoweringError::InvalidCallSpec("native ETH value sum overflow".to_owned())
        })?;
        mc_calls.push(entry);
    }

    if sum_value != request.native_value {
        return Err(LoweringError::NativeValueMismatch {
            expected_total: request.native_value,
            actual_sum: sum_value,
        });
    }

    let envelope = encode_multicall3_envelope(&mc_calls);
    let payload = LoweredPayload::Multicall3 { calls: mc_calls };
    Ok((payload, envelope, warnings))
}

fn lower_single_multicall3_entry(
    idx: usize,
    call: &LoweringCall,
    chain: Chain,
    policy: &LoweringPolicy,
    caps: BackendCapFlags,
    preencoded_calldata: Option<&Bytes>,
    warnings: &mut Vec<LoweringWarning>,
) -> Result<Multicall3Call, LoweringError> {
    if call.target.is_zero() {
        return Err(LoweringError::InvalidCallSpec(format!(
            "Multicall3 call #{idx} target cannot be address(0)"
        )));
    }

    if call.call_kind == CallKind::DelegateCall {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: ExecutionTarget::Multicall3,
            capability: "SUPPORTS_DELEGATECALL",
            detail: format!("Multicall3 does not support DELEGATECALL (call #{idx})"),
        });
    }

    require_caller_context(
        idx,
        call,
        ExecutionTarget::Multicall3,
        caps,
        format_args!("Multicall3 ({MULTICALL3_ADDRESS})"),
    )?;

    let allow_failure = match call.failure_mode {
        CallFailureMode::MustSucceed => false,
        CallFailureMode::OptionalClaimAllowFailure => {
            if !call.native_value.is_zero() {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "call #{idx} requested allowFailure=true with non-zero native ETH value {}; Multicall3 retains stranded ETH on optional failure",
                        call.native_value
                    ),
                });
            }
            match policy.optional_claim_policy {
                OptionalClaimPolicy::RejectAllAllowFailure => {
                    return Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "call #{idx} requested allowFailure=true on Multicall3, forbidden under RejectAllAllowFailure policy"
                        ),
                    });
                }
                OptionalClaimPolicy::PermitExplicitOptionalClaims => {
                    warnings.push(LoweringWarning::Multicall3OptionalAllowFailure {
                        call_index: idx,
                        target: call.target,
                    });
                    true
                }
            }
        }
    };

    let (call_data, sel_opt) = if let Some(preencoded) = preencoded_calldata
        && let Some(selector) = call.selector
    {
        validate_preencoded_call_policy(idx, call, selector, policy)?;
        (preencoded.slice(..), Some(selector))
    } else {
        encode_static_calldata(idx, call, ExecutionTarget::Multicall3, policy)?
    };

    if let Some(sel) = sel_opt
        && is_erc20_bool_return_selector(sel)
    {
        match policy.erc20_return_policy {
            SafeErc20ReturnPolicy::RequireWrapperOrExplicitCheck => {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "direct ERC-20 call #{idx} (0x{}) inside Multicall3 can return false without reverting; route through a reverting SafeERC20 wrapper or set RecordManifestForPostVerification",
                        hex::encode(sel)
                    ),
                });
            }
            SafeErc20ReturnPolicy::RecordManifestForPostVerification => {
                warnings.push(LoweringWarning::Multicall3Erc20ReturnCheckRequired {
                    call_index: idx,
                    target: call.target,
                    selector: sel,
                });
            }
        }
        if sel == ERC20_APPROVE_SELECTOR
            && policy.zero_reset_tokens.contains(&(chain, call.target))
            && let Some(CallArg::StaticWord { word, .. }) = call.args.first()
        {
            let spender = Address::from_slice(&word.0[12..32]);
            warnings.push(LoweringWarning::ZeroFirstApprovalResetRequired {
                call_index: idx,
                token: call.target,
                spender,
            });
        }
    }

    Ok(Multicall3Call {
        target: call.target,
        allow_failure,
        value: call.native_value,
        call_data,
    })
}

fn validate_preencoded_call_policy(
    idx: usize,
    call: &LoweringCall,
    selector: [u8; 4],
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    if let Some(allowed) = &policy.allowed_selectors
        && !allowed.contains(&selector)
    {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "call #{idx} selector 0x{} is not in allowed_selectors",
                hex::encode(selector)
            ),
        });
    }
    for (arg_idx, arg) in call.args.iter().enumerate() {
        let _effective_role =
            enforce_call_arg_fc03(idx, arg_idx, call.target, selector, arg, policy)?;
    }
    Ok(())
}

#[cfg(test)]
mod zero_alloc_parity_tests {
    use alloy_primitives::{Address, U256};
    use alloy_sol_types::SolCall;
    use bytes::Bytes;
    use hpm_execution_ir::Multicall3Call;

    use super::{
        Call3, Call3Value, ERC20_TRANSFER_SELECTOR, aggregate3Call, aggregate3ValueCall,
        encode_multicall3_envelope, verify_multicall3_erc20_return_data,
    };
    use crate::spec::MAINNET_USDT_ADDRESS;

    #[test]
    fn single_alloc_multicall3_envelope_matches_alloy_sol_call() {
        let zero_value_calls = vec![
            Multicall3Call {
                target: Address::repeat_byte(0x11),
                allow_failure: false,
                value: U256::ZERO,
                call_data: Bytes::new(),
            },
            Multicall3Call {
                target: Address::repeat_byte(0x22),
                allow_failure: true,
                value: U256::ZERO,
                call_data: Bytes::from_static(&[0xaa; 33]),
            },
            Multicall3Call {
                target: Address::repeat_byte(0x33),
                allow_failure: false,
                value: U256::ZERO,
                call_data: Bytes::from_static(&[0xbb; 64]),
            },
        ];
        let fast_agg3 = encode_multicall3_envelope(&zero_value_calls);
        let sol_agg3 = aggregate3Call {
            calls: zero_value_calls
                .iter()
                .map(|c| Call3 {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    callData: alloy_primitives::Bytes::from(c.call_data.slice(..)),
                })
                .collect(),
        }
        .abi_encode();
        assert_eq!(
            fast_agg3.as_ref(),
            sol_agg3.as_slice(),
            "aggregate3 ABI mismatch"
        );

        let mut valued_calls = zero_value_calls;
        if let Some(second) = valued_calls.get_mut(1) {
            second.value = U256::from(12345u64);
        }
        let fast_agg3v = encode_multicall3_envelope(&valued_calls);
        let sol_agg3v = aggregate3ValueCall {
            calls: valued_calls
                .iter()
                .map(|c| Call3Value {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    value: c.value,
                    callData: alloy_primitives::Bytes::from(c.call_data.slice(..)),
                })
                .collect(),
        }
        .abi_encode();
        assert_eq!(
            fast_agg3v.as_ref(),
            sol_agg3v.as_slice(),
            "aggregate3Value ABI mismatch"
        );
    }

    #[test]
    fn zero_alloc_erc20_return_check_handles_mainnet_usdt() {
        assert!(
            verify_multicall3_erc20_return_data(
                MAINNET_USDT_ADDRESS,
                0,
                ERC20_TRANSFER_SELECTOR,
                &[],
            )
            .is_ok(),
            "Mainnet USDT empty return must be accepted"
        );
        assert!(
            verify_multicall3_erc20_return_data(
                Address::repeat_byte(0x55),
                0,
                ERC20_TRANSFER_SELECTOR,
                &[],
            )
            .is_err(),
            "non-USDT empty return must be rejected"
        );
    }
}
