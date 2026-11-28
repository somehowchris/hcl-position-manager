//! Ordered sequential EIP-1559 EOA `RawCalldata` transaction envelope emitter (`SPEC-02 §3.1`).

use alloy_primitives::U256;
use bytes::Bytes;
use hpm_domain::{DiagCode, ExecutionTarget, RawCalldataPolicy};
use hpm_execution_ir::{BackendCapFlags, LoweredPayload, RawCallTx, backend_capabilities};

use crate::error::{LoweringError, LoweringWarning};
use crate::multicall3::encode_static_calldata;
use crate::spec::{AtomicityRequirement, CallKind, LoweringPolicy, LoweringRequest};

/// Lowers a [`LoweringRequest`] targeting `ExecutionTarget::RawCalldata` into an ordered sequence
/// of concrete EIP-1559 transaction envelopes (`LoweredPayload::RawCalldata`).
///
/// Enforces:
/// 1. `BackendCapFlags::ATOMIC_MULTI_CALL` absence -> rejects multi-call bundles requiring
///    `AtomicityRequirement::AtomicSingleTx` (`E4005`);
/// 2. Zero `RUNTIME_RETURN_WIRING` and zero `DELEGATECALL` (`E4005`);
/// 3. Selector pinning unless `policy.raw_calldata == RawCalldataPolicy::Allowed` (`E5005`);
/// 4. Exact `native_value == sum(tx.value)` conservation.
pub(crate) fn lower_raw_calldata(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    if request.calls.is_empty() {
        return Err(LoweringError::InvalidCallSpec(
            "cannot lower empty RawCalldata bundle".to_owned(),
        ));
    }

    let caps = backend_capabilities(ExecutionTarget::RawCalldata);
    if request.calls.len() > 1
        && request.atomicity == AtomicityRequirement::AtomicSingleTx
        && !caps.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL)
    {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: ExecutionTarget::RawCalldata,
            capability: "ATOMIC_MULTI_CALL",
            detail: format!(
                "RawCalldata emits sequential EOA transactions and cannot execute {} calls atomically; select Weiroll, Makina, or Multicall3",
                request.calls.len()
            ),
        });
    }

    let mut txs = Vec::with_capacity(request.calls.len());
    let mut sum_value = U256::ZERO;

    for (idx, call) in request.calls.iter().enumerate() {
        if call.target.is_zero() {
            return Err(LoweringError::InvalidCallSpec(format!(
                "RawCalldata tx #{idx} target cannot be address(0)"
            )));
        }
        if call.call_kind == CallKind::DelegateCall {
            return Err(LoweringError::UnsupportedCapability {
                code: DiagCode::E4005,
                target: ExecutionTarget::RawCalldata,
                capability: "SUPPORTS_DELEGATECALL",
                detail: format!("RawCalldata EOA transactions cannot DELEGATECALL (tx #{idx})"),
            });
        }

        let call_data = if let Some(raw) = &call.raw_calldata_override {
            if policy.raw_calldata != RawCalldataPolicy::Allowed {
                return Err(LoweringError::ForbiddenUnpinnedCommand {
                    code: DiagCode::E5005,
                    detail: format!(
                        "tx #{idx} supplied raw calldata override while RiskMandate raw_calldata policy is Disallowed"
                    ),
                });
            }
            if let Some(allowed) = &policy.allowed_selectors {
                let prefix = raw.get(0..4).ok_or_else(|| {
                    LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "tx #{idx} raw calldata shorter than 4-byte selector under allowed_selectors policy"
                        ),
                    }
                })?;
                let sel = [
                    prefix.first().copied().unwrap_or(0),
                    prefix.get(1).copied().unwrap_or(0),
                    prefix.get(2).copied().unwrap_or(0),
                    prefix.get(3).copied().unwrap_or(0),
                ];
                if !allowed.contains(&sel) {
                    return Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "tx #{idx} raw calldata effective selector 0x{} is not in allowed_selectors",
                            hex::encode(sel)
                        ),
                    });
                }
            }
            raw.clone()
        } else if call.selector.is_none() && call.args.is_empty() && !call.native_value.is_zero() {
            // Plain native ETH transfer with empty calldata.
            Bytes::new()
        } else {
            let (encoded, _) =
                encode_static_calldata(idx, call, ExecutionTarget::RawCalldata, policy)?;
            encoded
        };

        sum_value = sum_value.checked_add(call.native_value).ok_or_else(|| {
            LoweringError::InvalidCallSpec("native ETH value sum overflow".to_owned())
        })?;

        txs.push(RawCallTx {
            to: call.target,
            value: call.native_value,
            call_data,
        });
    }

    if sum_value != request.native_value {
        return Err(LoweringError::NativeValueMismatch {
            expected_total: request.native_value,
            actual_sum: sum_value,
        });
    }

    let first_envelope = txs
        .first()
        .map_or_else(Bytes::new, |tx| tx.call_data.clone());
    let payload = LoweredPayload::RawCalldata { txs };
    Ok((payload, first_envelope, Vec::new()))
}
