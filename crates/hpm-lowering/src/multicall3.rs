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

fn invalid_multicall3_return_data(detail: &'static str) -> LoweringError {
    LoweringError::InvalidCallSpec(format!("invalid Multicall3 Result[] return data: {detail}"))
}

fn read_abi_usize(slice: &[u8], offset: usize) -> Option<usize> {
    const USIZE_BYTES: usize = size_of::<usize>();
    const ZERO_PREFIX: usize = 32usize.saturating_sub(USIZE_BYTES);
    let end = offset.checked_add(32)?;
    let word = slice.get(offset..end)?;
    let prefix = word.get(..ZERO_PREFIX)?;
    if prefix.iter().any(|&b| b != 0) {
        return None;
    }
    let tail = word.last_chunk::<USIZE_BYTES>()?;
    Some(usize::from_be_bytes(*tail))
}

fn parse_multicall3_result_element(
    elements_base: &[u8],
    index: usize,
) -> Result<(bool, &[u8]), LoweringError> {
    let head_offset = index
        .checked_mul(32)
        .ok_or_else(|| invalid_multicall3_return_data("element head offset overflow"))?;
    let elem_offset = read_abi_usize(elements_base, head_offset)
        .ok_or_else(|| invalid_multicall3_return_data("invalid element offset"))?;
    let elem_buf = elements_base
        .get(elem_offset..)
        .ok_or_else(|| invalid_multicall3_return_data("element offset out of bounds"))?;
    let success_word = elem_buf
        .first_chunk::<32>()
        .ok_or_else(|| invalid_multicall3_return_data("truncated Result.success word"))?;
    let (bool_prefix, bool_byte) = success_word
        .split_first_chunk::<31>()
        .ok_or_else(|| invalid_multicall3_return_data("truncated Result.success word"))?;
    let last_byte = bool_byte
        .first()
        .copied()
        .ok_or_else(|| invalid_multicall3_return_data("truncated Result.success word"))?;
    if *bool_prefix != [0u8; 31] || last_byte > 1 {
        return Err(invalid_multicall3_return_data(
            "non-canonical Result.success bool word",
        ));
    }
    let success = last_byte == 1;

    let data_offset = read_abi_usize(elem_buf, 32)
        .ok_or_else(|| invalid_multicall3_return_data("invalid Result.returnData offset"))?;
    let data_tail = elem_buf
        .get(data_offset..)
        .ok_or_else(|| invalid_multicall3_return_data("Result.returnData offset out of bounds"))?;
    let data_len = read_abi_usize(data_tail, 0)
        .ok_or_else(|| invalid_multicall3_return_data("invalid Result.returnData length"))?;
    let data_body = data_tail
        .get(32..)
        .ok_or_else(|| invalid_multicall3_return_data("truncated Result.returnData header"))?;
    let return_data = data_body
        .get(..data_len)
        .ok_or_else(|| invalid_multicall3_return_data("truncated Result.returnData bytes"))?;
    Ok((success, return_data))
}

fn validate_multicall3_result_elements(
    elements_base: &[u8],
    range: core::ops::Range<usize>,
) -> Result<(), LoweringError> {
    for index in range {
        let _ = parse_multicall3_result_element(elements_base, index)?;
    }
    Ok(())
}

/// Verifies top-level ABI-encoded `Multicall3.Result[]` return bytes against the per-call manifest.
///
/// Walks the ABI-encoded `Result[]` envelope directly without intermediate `Vec`/`Bytes`
/// allocations, enforcing canonical 32-byte `usize` offsets, canonical `bool` words, and exact
/// ABI-before-semantic error precedence.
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
    let outer_offset = read_abi_usize(batch_return_data, 0)
        .ok_or_else(|| invalid_multicall3_return_data("invalid outer array offset"))?;
    let array_section = batch_return_data
        .get(outer_offset..)
        .ok_or_else(|| invalid_multicall3_return_data("outer array offset out of bounds"))?;
    let count = read_abi_usize(array_section, 0)
        .ok_or_else(|| invalid_multicall3_return_data("invalid Result[] length"))?;
    let elements_base = array_section
        .get(32..)
        .ok_or_else(|| invalid_multicall3_return_data("truncated Result[] length header"))?;
    let head_bytes = count
        .checked_mul(32)
        .ok_or_else(|| invalid_multicall3_return_data("Result[] head table length overflow"))?;
    if elements_base.len() < head_bytes {
        return Err(invalid_multicall3_return_data(
            "truncated Result[] offset table",
        ));
    }
    if count != calls.len() {
        validate_multicall3_result_elements(elements_base, 0..count)?;
        return Err(LoweringError::InvalidCallSpec(format!(
            "Multicall3 Result[] count {count} != call count {}",
            calls.len()
        )));
    }
    let mut optional_failed = Vec::new();
    for (call_index, call) in calls.iter().enumerate() {
        let (success, return_data) = parse_multicall3_result_element(elements_base, call_index)?;
        if !success {
            if call.allow_failure {
                optional_failed.push(call_index);
                continue;
            }
            validate_multicall3_result_elements(
                elements_base,
                call_index.saturating_add(1)..count,
            )?;
            return Err(LoweringError::InvalidCallSpec(format!(
                "mandatory Multicall3 call #{call_index} to {} returned success=false",
                call.target
            )));
        }
        if let Some(&sel) = call.call_data.first_chunk::<4>()
            && is_erc20_bool_return_selector(sel)
            && let Err(err) = verify_multicall3_erc20_return_data_with_allowlist(
                chain,
                call.target,
                call_index,
                sel,
                return_data,
                void_return_erc20s,
            )
        {
            validate_multicall3_result_elements(
                elements_base,
                call_index.saturating_add(1)..count,
            )?;
            return Err(err);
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

    #[derive(Debug, PartialEq, Eq)]
    enum BatchVerifyClass {
        Ok(Vec<usize>),
        AbiDecodeErr,
        CountMismatchErr,
        MandatoryFailedErr,
        Erc20False {
            target: Address,
            call_index: usize,
            selector: [u8; 4],
        },
        OtherErr,
    }

    fn classify_verify_result(
        res: &Result<Vec<usize>, crate::error::LoweringError>,
    ) -> BatchVerifyClass {
        match res {
            Ok(v) => BatchVerifyClass::Ok(v.clone()),
            Err(crate::error::LoweringError::InvalidCallSpec(msg)) => {
                if msg.starts_with("invalid Multicall3 Result[] return data:") {
                    BatchVerifyClass::AbiDecodeErr
                } else if msg.starts_with("Multicall3 Result[] count ") {
                    BatchVerifyClass::CountMismatchErr
                } else if msg.starts_with("mandatory Multicall3 call #") {
                    BatchVerifyClass::MandatoryFailedErr
                } else {
                    BatchVerifyClass::OtherErr
                }
            }
            Err(crate::error::LoweringError::Erc20FalseReturn {
                target,
                call_index,
                selector,
            }) => BatchVerifyClass::Erc20False {
                target: *target,
                call_index: *call_index,
                selector: *selector,
            },
            Err(_) => BatchVerifyClass::OtherErr,
        }
    }

    #[derive(Clone, Copy)]
    enum OracleDecodeMode {
        Raw,
        Validated,
    }

    #[derive(Clone, Copy)]
    enum CallMode {
        Mandatory,
        Optional,
    }

    #[derive(Clone, Copy)]
    enum BoolWord {
        False,
        True,
    }

    fn oracle_verify_returns(
        chain: hpm_domain::Chain,
        calls: &[Multicall3Call],
        batch_return_data: &[u8],
        void_return_erc20s: &std::collections::BTreeSet<(hpm_domain::Chain, Address)>,
        mode: OracleDecodeMode,
    ) -> Result<Vec<usize>, crate::error::LoweringError> {
        let decoded = match mode {
            OracleDecodeMode::Validated => {
                aggregate3Call::abi_decode_returns_validate(batch_return_data)
            }
            OracleDecodeMode::Raw => aggregate3Call::abi_decode_returns(batch_return_data),
        }
        .map_err(|err| {
            crate::error::LoweringError::InvalidCallSpec(format!(
                "invalid Multicall3 Result[] return data: {err}"
            ))
        })?;
        if decoded.len() != calls.len() {
            return Err(crate::error::LoweringError::InvalidCallSpec(format!(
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
                return Err(crate::error::LoweringError::InvalidCallSpec(format!(
                    "mandatory Multicall3 call #{call_index} to {} returned success=false",
                    call.target
                )));
            }
            if let Some(&sel) = call.call_data.first_chunk::<4>()
                && super::is_erc20_bool_return_selector(sel)
            {
                super::verify_multicall3_erc20_return_data_with_allowlist(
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

    fn assert_oracle_parity(
        chain: hpm_domain::Chain,
        calls: &[Multicall3Call],
        data: &[u8],
        allowlist: &std::collections::BTreeSet<(hpm_domain::Chain, Address)>,
        label: &str,
    ) {
        let fast =
            super::verify_multicall3_batch_results_with_allowlist(chain, calls, data, allowlist);
        let oracle_raw =
            oracle_verify_returns(chain, calls, data, allowlist, OracleDecodeMode::Raw);
        let oracle_validated =
            oracle_verify_returns(chain, calls, data, allowlist, OracleDecodeMode::Validated);
        assert_eq!(
            classify_verify_result(&fast),
            classify_verify_result(&oracle_validated),
            "validated oracle parity mismatch on {label}"
        );
        assert_eq!(
            classify_verify_result(&fast),
            classify_verify_result(&oracle_raw),
            "raw abi_decode_returns oracle parity mismatch on {label}"
        );
    }

    fn abi_bool_word(val: BoolWord) -> alloy_primitives::Bytes {
        let mut w = [0u8; 32];
        w[31] = match val {
            BoolWord::False => 0,
            BoolWord::True => 1,
        };
        alloy_primitives::Bytes::from(w)
    }

    fn make_call(idx: u16, mode: CallMode, sel: [u8; 4]) -> Multicall3Call {
        let mut raw = [0u8; 20];
        let be = idx.to_be_bytes();
        raw[0] = 0x33;
        raw[18] = be[0];
        raw[19] = be[1];
        Multicall3Call {
            target: Address::from(raw),
            allow_failure: matches!(mode, CallMode::Optional),
            value: U256::ZERO,
            call_data: Bytes::copy_from_slice(&sel),
        }
    }

    #[test]
    fn differential_multicall3_empty_normal_250_call_non_standard_offset_and_trailing() {
        let chain = hpm_domain::Chain::EthereumMainnet;
        let mut allowlist = std::collections::BTreeSet::new();
        allowlist.insert((chain, MAINNET_USDT_ADDRESS));

        // 1. Empty batch (0 calls) + trailing bytes.
        let empty_ret = aggregate3Call::abi_encode_returns(&Vec::new());
        assert_oracle_parity(chain, &[], &empty_ret, &allowlist, "empty");
        let mut empty_trailing = empty_ret;
        empty_trailing.extend_from_slice(&[0xFFu8; 37]);
        assert_oracle_parity(chain, &[], &empty_trailing, &allowlist, "empty_trailing");

        // 2. Normal mixed batch: standard call, optional failure, ERC-20 true, Mainnet USDT empty return.
        let mut usdt_call = make_call(4, CallMode::Mandatory, ERC20_TRANSFER_SELECTOR);
        usdt_call.target = MAINNET_USDT_ADDRESS;
        let normal_calls = vec![
            make_call(1, CallMode::Mandatory, [0xde, 0xad, 0xbe, 0xef]),
            make_call(2, CallMode::Optional, [0xca, 0xfe, 0xba, 0xbe]),
            make_call(3, CallMode::Mandatory, super::ERC20_APPROVE_SELECTOR),
            usdt_call,
        ];
        let normal_results = vec![
            super::Multicall3Result {
                success: true,
                returnData: alloy_primitives::Bytes::from_static(&[1, 2, 3]),
            },
            super::Multicall3Result {
                success: false,
                returnData: alloy_primitives::Bytes::new(),
            },
            super::Multicall3Result {
                success: true,
                returnData: abi_bool_word(BoolWord::True),
            },
            super::Multicall3Result {
                success: true,
                returnData: alloy_primitives::Bytes::new(),
            },
        ];
        let normal_ret = aggregate3Call::abi_encode_returns(&normal_results);
        assert_oracle_parity(chain, &normal_calls, &normal_ret, &allowlist, "normal_4");

        // 3. Non-standard valid outer offset (offset = 64 with 32 bytes padding before length word).
        let mut offset64 = Vec::with_capacity(normal_ret.len().saturating_add(32));
        offset64.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
        offset64.extend_from_slice(&[0xABu8; 32]);
        offset64.extend_from_slice(normal_ret.get(32..).unwrap_or(&[]));
        assert_oracle_parity(
            chain,
            &normal_calls,
            &offset64,
            &allowlist,
            "outer_offset_64",
        );

        // 4. Trailing bytes (+1, +31, +32, +64).
        for extra in [1usize, 31, 32, 64] {
            let mut trailing = normal_ret.clone();
            trailing.extend(core::iter::repeat_n(0xEEu8, extra));
            assert_oracle_parity(
                chain,
                &normal_calls,
                &trailing,
                &allowlist,
                &format!("normal_trailing_{extra}"),
            );
        }

        // 5. Unpadded exact-length returnData at end of buffer (matching alloy abi_decode_returns!).
        let single_call = vec![make_call(1, CallMode::Mandatory, [0xaa, 0xbb, 0xcc, 0xdd])];
        let mut unpadded = Vec::new();
        unpadded.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        unpadded.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
        unpadded.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        unpadded.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
        unpadded.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
        unpadded.extend_from_slice(&U256::from(3u64).to_be_bytes::<32>());
        unpadded.extend_from_slice(&[0x11, 0x22, 0x33]);
        assert_oracle_parity(
            chain,
            &single_call,
            &unpadded,
            &allowlist,
            "unpadded_exact_len",
        );
    }

    #[test]
    fn differential_multicall3_250_call_batch() {
        let chain = hpm_domain::Chain::EthereumMainnet;
        let allowlist = std::collections::BTreeSet::new();
        let mut calls_250 = Vec::with_capacity(250);
        let mut results_250 = Vec::with_capacity(250);
        let mut expected_opt_failed = Vec::new();
        for idx in 0_u16..250 {
            let opt = idx % 25 == 0;
            let erc20 = idx % 5 == 1;
            let sel = if erc20 {
                super::ERC20_TRANSFER_FROM_SELECTOR
            } else {
                [0x12, 0x34, 0x56, 0x78]
            };
            calls_250.push(make_call(
                idx.saturating_add(1),
                if opt {
                    CallMode::Optional
                } else {
                    CallMode::Mandatory
                },
                sel,
            ));
            if opt {
                expected_opt_failed.push(usize::from(idx));
                results_250.push(super::Multicall3Result {
                    success: false,
                    returnData: alloy_primitives::Bytes::new(),
                });
            } else if erc20 {
                results_250.push(super::Multicall3Result {
                    success: true,
                    returnData: abi_bool_word(BoolWord::True),
                });
            } else {
                results_250.push(super::Multicall3Result {
                    success: true,
                    returnData: alloy_primitives::Bytes::from(vec![0x5Au8; 64]),
                });
            }
        }
        let ret_250 = aggregate3Call::abi_encode_returns(&results_250);
        let got_250 = super::verify_multicall3_batch_results_with_allowlist(
            chain, &calls_250, &ret_250, &allowlist,
        )
        .expect("250-call batch passes");
        assert_eq!(got_250, expected_opt_failed);
        assert_oracle_parity(chain, &calls_250, &ret_250, &allowlist, "batch_250");
    }

    #[test]
    fn differential_multicall3_dirty_bools_truncation_and_overflows() {
        let chain = hpm_domain::Chain::Base;
        let allowlist = std::collections::BTreeSet::new();
        let single_call = vec![make_call(1, CallMode::Mandatory, [0xaa, 0xbb, 0xcc, 0xdd])];
        let valid_single = aggregate3Call::abi_encode_returns(&vec![super::Multicall3Result {
            success: true,
            returnData: alloy_primitives::Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
        }]);

        // Dirty bool words (0x02 in byte 31, non-zero byte 0, non-zero byte 15) MUST fail closed
        // matching abi_decode_returns_validate!
        for (label, byte_pos, val) in [
            ("dirty_bool_0x02", 127usize, 0x02u8),
            ("dirty_bool_high_byte", 96usize, 0x01u8),
            ("dirty_bool_mid_byte", 110usize, 0xFFu8),
        ] {
            let mut dirty = valid_single.clone();
            if let Some(b) = dirty.get_mut(byte_pos) {
                *b = val;
            }
            let fast = super::verify_multicall3_batch_results_with_allowlist(
                chain,
                &single_call,
                &dirty,
                &allowlist,
            );
            let oracle_val = oracle_verify_returns(
                chain,
                &single_call,
                &dirty,
                &allowlist,
                OracleDecodeMode::Validated,
            );
            assert_eq!(
                classify_verify_result(&fast),
                BatchVerifyClass::AbiDecodeErr,
                "{label} must fail closed as ABI decode error"
            );
            assert_eq!(
                classify_verify_result(&fast),
                classify_verify_result(&oracle_val),
                "{label} must match abi_decode_returns_validate"
            );
        }

        // Truncations at every key offset & overflowing offsets/lengths.
        for cut in [
            0usize, 1, 31, 32, 63, 64, 95, 96, 127, 128, 159, 160, 191, 192, 195,
        ] {
            if let Some(prefix) = valid_single.get(..cut) {
                assert_oracle_parity(
                    chain,
                    &single_call,
                    prefix,
                    &allowlist,
                    &format!("trunc_{cut}"),
                );
            }
        }
        for (label, words) in [
            ("outer_oob", vec![U256::from(9999u64)]),
            ("outer_high_bit", vec![U256::MAX]),
            (
                "count_u64_max",
                vec![U256::from(32u64), U256::from(u64::MAX)],
            ),
            (
                "count_mul_overflow",
                vec![
                    U256::from(32u64),
                    U256::from((usize::MAX / 32).saturating_add(1)),
                ],
            ),
            (
                "elem_offset_oob",
                vec![U256::from(32u64), U256::from(1u64), U256::from(9999u64)],
            ),
            (
                "elem_offset_high_bit",
                vec![U256::from(32u64), U256::from(1u64), U256::MAX],
            ),
            (
                "data_len_u64_max",
                vec![
                    U256::from(32u64),
                    U256::from(1u64),
                    U256::from(32u64),
                    U256::from(1u64),
                    U256::from(64u64),
                    U256::from(u64::MAX),
                ],
            ),
        ] {
            let mut buf = Vec::with_capacity(words.len().saturating_mul(32));
            for w in words {
                buf.extend_from_slice(&w.to_be_bytes::<32>());
            }
            assert_oracle_parity(chain, &single_call, &buf, &allowlist, label);
        }
    }

    #[test]
    fn differential_multicall3_corrupt_abi_beats_earlier_semantic_errors() {
        let chain = hpm_domain::Chain::Base;
        let allowlist = std::collections::BTreeSet::new();
        let single_call = vec![make_call(1, CallMode::Mandatory, [0xaa, 0xbb, 0xcc, 0xdd])];
        let two_calls = vec![
            make_call(1, CallMode::Mandatory, ERC20_TRANSFER_SELECTOR),
            make_call(2, CallMode::Mandatory, [0xaa, 0xbb, 0xcc, 0xdd]),
        ];
        let tail_ok = super::Multicall3Result {
            success: true,
            returnData: alloy_primitives::Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]),
        };

        // Case 1: call #0 returns ERC-20 false, call #1 has truncated returnData -> ABI error MUST win!
        let erc20_false_valid = aggregate3Call::abi_encode_returns(&vec![
            super::Multicall3Result {
                success: true,
                returnData: abi_bool_word(BoolWord::False),
            },
            tail_ok.clone(),
        ]);
        let truncated_tail = erc20_false_valid
            .get(..erc20_false_valid.len().saturating_sub(30))
            .expect("truncated tail");
        assert_oracle_parity(
            chain,
            &two_calls,
            truncated_tail,
            &allowlist,
            "erc20_false_followed_by_truncated_elem1",
        );
        assert_eq!(
            classify_verify_result(&super::verify_multicall3_batch_results_with_allowlist(
                chain,
                &two_calls,
                truncated_tail,
                &allowlist,
            )),
            BatchVerifyClass::AbiDecodeErr
        );

        // Case 2 & 3: mandatory fail & count mismatch followed by truncated call #1 -> ABI error wins!
        let mandatory_fail_valid = aggregate3Call::abi_encode_returns(&vec![
            super::Multicall3Result {
                success: false,
                returnData: alloy_primitives::Bytes::new(),
            },
            tail_ok,
        ]);
        let truncated_tail2 = mandatory_fail_valid
            .get(..mandatory_fail_valid.len().saturating_sub(30))
            .expect("truncated tail2");
        assert_oracle_parity(
            chain,
            &two_calls,
            truncated_tail2,
            &allowlist,
            "mandatory_fail_followed_by_truncated_elem1",
        );
        assert_oracle_parity(
            chain,
            &single_call,
            truncated_tail2,
            &allowlist,
            "count_mismatch_with_corrupt_elem1",
        );

        // Case 4 & 5: clean ABI count mismatch and clean ABI ERC-20 false.
        assert_oracle_parity(
            chain,
            &single_call,
            &mandatory_fail_valid,
            &allowlist,
            "count_mismatch_clean_abi",
        );
        assert_oracle_parity(
            chain,
            &two_calls,
            &erc20_false_valid,
            &allowlist,
            "erc20_false_clean_abi",
        );
    }

    #[test]
    fn differential_multicall3_dirty_bool_beats_earlier_erc20_false() {
        let chain = hpm_domain::Chain::Base;
        let allowlist = std::collections::BTreeSet::new();
        let two_calls = vec![
            make_call(1, CallMode::Mandatory, ERC20_TRANSFER_SELECTOR),
            make_call(2, CallMode::Mandatory, [0xaa, 0xbb, 0xcc, 0xdd]),
        ];
        let mut erc20_false_then_dirty_bool = aggregate3Call::abi_encode_returns(&vec![
            super::Multicall3Result {
                success: true,
                returnData: abi_bool_word(BoolWord::False),
            },
            super::Multicall3Result {
                success: true,
                returnData: alloy_primitives::Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]),
            },
        ]);
        let elem1_off = super::read_abi_usize(&erc20_false_then_dirty_bool, 96).expect("elem1 off");
        let elem1_bool_last = 64usize.saturating_add(elem1_off).saturating_add(31);
        if let Some(b) = erc20_false_then_dirty_bool.get_mut(elem1_bool_last) {
            *b = 0x02;
        }
        let fast_dirty = super::verify_multicall3_batch_results_with_allowlist(
            chain,
            &two_calls,
            &erc20_false_then_dirty_bool,
            &allowlist,
        );
        let oracle_dirty = oracle_verify_returns(
            chain,
            &two_calls,
            &erc20_false_then_dirty_bool,
            &allowlist,
            OracleDecodeMode::Validated,
        );
        assert_eq!(
            classify_verify_result(&fast_dirty),
            BatchVerifyClass::AbiDecodeErr
        );
        assert_eq!(
            classify_verify_result(&fast_dirty),
            classify_verify_result(&oracle_dirty)
        );
    }
}
