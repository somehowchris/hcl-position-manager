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
use crate::spec::{
    CallArg, CallFailureMode, CallKind, CallerContextRequirement, LoweringCall, LoweringPolicy,
    LoweringRequest, MAINNET_USDT_ADDRESS, OptionalClaimPolicy, SafeErc20ReturnPolicy,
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
    if !is_erc20_bool_return_selector(selector) {
        return Ok(());
    }
    if return_data.is_empty() {
        if void_return_erc20s.contains(&(chain, target)) {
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
    let mut default_void = BTreeSet::new();
    default_void.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
    verify_multicall3_erc20_return_data_with_allowlist(
        Chain::EthereumMainnet,
        target,
        call_index,
        selector,
        return_data,
        &default_void,
    )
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
            let selector = call.call_data.get(0..4).map(|s| {
                [
                    s.first().copied().unwrap_or(0),
                    s.get(1).copied().unwrap_or(0),
                    s.get(2).copied().unwrap_or(0),
                    s.get(3).copied().unwrap_or(0),
                ]
            });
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
    let manifest = extract_multicall3_call_manifest(calls);
    let mut optional_failed = Vec::new();
    for (entry, res) in manifest.iter().zip(decoded.iter()) {
        if !res.success {
            if entry.allow_failure {
                optional_failed.push(entry.call_index);
                continue;
            }
            return Err(LoweringError::InvalidCallSpec(format!(
                "mandatory Multicall3 call #{} to {} returned success=false",
                entry.call_index, entry.target
            )));
        }
        if entry.requires_erc20_bool_check
            && let Some(sel) = entry.selector
        {
            verify_multicall3_erc20_return_data_with_allowlist(
                chain,
                entry.target,
                entry.call_index,
                sel,
                res.returnData.as_ref(),
                void_return_erc20s,
            )?;
        }
    }
    Ok(optional_failed)
}

/// Encodes concrete `Multicall3Call` entries into exact `aggregate3` (when all `value == 0`) or
/// `aggregate3Value` (when any `value > 0`) ABI calldata.
#[must_use]
pub fn encode_multicall3_envelope(calls: &[Multicall3Call]) -> Bytes {
    let any_value = calls.iter().any(|c| !c.value.is_zero());
    if any_value {
        let encoded_calls: Vec<Call3Value> = calls
            .iter()
            .map(|c| Call3Value {
                target: c.target,
                allowFailure: c.allow_failure,
                value: c.value,
                callData: alloy_primitives::Bytes::from(c.call_data.slice(..)),
            })
            .collect();
        Bytes::from(
            aggregate3ValueCall {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    } else {
        let encoded_calls: Vec<Call3> = calls
            .iter()
            .map(|c| Call3 {
                target: c.target,
                allowFailure: c.allow_failure,
                callData: alloy_primitives::Bytes::from(c.call_data.slice(..)),
            })
            .collect();
        Bytes::from(
            aggregate3Call {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    }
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
    let mut head: Vec<u8> = Vec::with_capacity(head_bytes);
    let mut tail: Vec<u8> = Vec::new();

    for (arg_idx, arg) in call.args.iter().enumerate() {
        let _effective_role =
            enforce_call_arg_fc03(call_idx, arg_idx, call.target, selector, arg, policy)?;
        match arg {
            CallArg::StaticWord { word, .. } => {
                head.extend_from_slice(word.as_slice());
            }
            CallArg::DynamicBytes { data, .. } => {
                let offset = head_bytes.saturating_add(tail.len());
                head.extend_from_slice(&U256::from(offset).to_be_bytes::<32>());
                tail.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
                tail.extend_from_slice(data);
                let rem = data.len() % 32;
                if rem != 0 {
                    let pad = 32usize.saturating_sub(rem);
                    tail.resize(tail.len().saturating_add(pad), 0u8);
                }
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                let offset = head_bytes.saturating_add(tail.len());
                head.extend_from_slice(&U256::from(offset).to_be_bytes::<32>());
                tail.extend_from_slice(data);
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

    let mut out = Vec::with_capacity(4usize.saturating_add(head.len()).saturating_add(tail.len()));
    out.extend_from_slice(&selector);
    out.extend_from_slice(&head);
    out.extend_from_slice(&tail);
    Ok((Bytes::from(out), Some(selector)))
}

/// Lowers a [`LoweringRequest`] targeting `ExecutionTarget::Multicall3`.
pub(crate) fn lower_multicall3(
    request: &LoweringRequest,
    calls: &[LoweringCall],
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    if calls.is_empty() {
        return Err(LoweringError::InvalidCallSpec(
            "cannot lower empty Multicall3 batch".to_owned(),
        ));
    }

    let caps = backend_capabilities(ExecutionTarget::Multicall3);
    let preserves_sender = caps
        .flags
        .contains(BackendCapFlags::PRESERVES_ORIGIN_MSG_SENDER);

    let mut warnings = Vec::new();
    if !preserves_sender {
        warnings.push(LoweringWarning::Multicall3CallerContext {
            multicall3: MULTICALL3_ADDRESS,
            call_count: calls.len(),
        });
    }

    let mut mc_calls = Vec::with_capacity(calls.len());
    let mut sum_value = U256::ZERO;
    let sender_ctx = if preserves_sender {
        SenderPreservation::Preserved
    } else {
        SenderPreservation::IntermediaryMulticall3
    };

    for (idx, call) in calls.iter().enumerate() {
        let entry = lower_single_multicall3_entry(
            idx,
            call,
            request.chain,
            policy,
            sender_ctx,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum SenderPreservation {
    Preserved,
    IntermediaryMulticall3,
}

fn lower_single_multicall3_entry(
    idx: usize,
    call: &LoweringCall,
    chain: Chain,
    policy: &LoweringPolicy,
    sender_ctx: SenderPreservation,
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

    if call.caller_context == CallerContextRequirement::RequiresOriginMsgSender
        && sender_ctx == SenderPreservation::IntermediaryMulticall3
    {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: ExecutionTarget::Multicall3,
            capability: "PRESERVES_ORIGIN_MSG_SENDER",
            detail: format!(
                "call #{idx} to {} requires msg.sender == originating EOA, but Multicall3 invokes targets with msg.sender == {MULTICALL3_ADDRESS}; use RawCalldata or smart account",
                call.target
            ),
        });
    }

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

    let (call_data, sel_opt) =
        encode_static_calldata(idx, call, ExecutionTarget::Multicall3, policy)?;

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
