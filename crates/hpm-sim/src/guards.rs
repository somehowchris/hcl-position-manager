//! Evaluation of all 7 mandatory scam/drain & safety invariant guards (`SPEC-03 §3.2`, `E5010`).
//!
//! Uses `hpm-kernel`'s Creusot-aligned cross-multiplied drain, slippage, spread, and health-factor
//! guards (zero integer-division truncation bypasses!).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AlertSeverity, AnomalyAlert, AnomalyKind, ApprovalDeltaDto, AssetId, DualValuation,
    InefficiencyStatus, RiskMandate,
};
use hpm_kernel::{
    BPS_DENOMINATOR, Rounding, checked_mul_div_u256, exceeds_drain_guard_u128,
    exceeds_slippage_guard_u128, health_ratio_ge_bps, inefficiency_gap_bps_u128,
};

use crate::decode::DecodedErc20Transfer;
use crate::error::SimError;
use crate::inspector::{CallFrame, CallFrameKind, SafeModuleFailure, SelfDestructRecord};

/// Threshold at or above which an ERC-20 allowance is classified as unlimited (`>= U256::MAX / 2`).
const UNLIMITED_ALLOWANCE_THRESHOLD: U256 = U256::from_limbs([
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

/// Observed post-simulation lending health reading for an account/protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthReading {
    /// Protocol name (e.g., `"aave_v3"`, `"moonwell_core"`).
    pub protocol: String,
    /// Collateral value in smallest base units.
    pub collateral_base: u128,
    /// Debt value in smallest base units (`0` means `Health::NoDebt`).
    pub debt_base: u128,
}

/// Expected minimum output or post-condition balance-delta assertion checked offchain in REVM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedOutputCheck {
    /// Expected asset received.
    pub asset: AssetId,
    /// Recipient account whose post-minus-pre gain is checked.
    pub recipient: Address,
    /// Expected output amount in smallest asset units.
    pub expected_output: u128,
    /// Actual post-minus-pre positive gain in smallest asset units (`0` if decreased).
    pub actual_output: u128,
}

/// Reconciled transfer-log vs actual `balanceOf` delta entry for hidden-tax detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceReconciliationEntry {
    /// Account whose balance changed.
    pub account: Address,
    /// ERC-20 token asset identifier.
    pub asset: AssetId,
    /// Net signed delta implied by emitted `Transfer` logs (`in - out`).
    pub logged_net_in: U256,
    /// Actual post-minus-pre positive gain measured by `balanceOf`.
    pub actual_net_in: U256,
}

/// All inputs required to run the 7 mandatory scam/drain & invariant guards (`SPEC-03 §3.2`).
#[derive(Clone, Debug)]
pub struct GuardEvalContext<'a> {
    /// Governing operator [`RiskMandate`].
    pub mandate: &'a RiskMandate,
    /// Pre-simulation portfolio value in smallest units of `base_currency`.
    pub pre_base_value: u128,
    /// Post-simulation portfolio value in smallest units of `base_currency`.
    pub post_base_value: u128,
    /// Post-simulation [`DualValuation`].
    pub dual_valuation: &'a DualValuation,
    /// Observed ERC-20 allowance mutations.
    pub approval_deltas: &'a [ApprovalDeltaDto],
    /// Allowlisted spenders permitted to retain non-zero bounded allowance (empty = zero residual
    /// approval policy).
    pub allowed_spenders: &'a BTreeSet<Address>,
    /// Allowlisted recipients permitted to receive positive token/ETH outflows.
    pub allowed_recipients: &'a BTreeSet<Address>,
    /// Verified runtime codehashes for called targets (`address -> expected codehash`).
    pub verified_codehashes: &'a BTreeMap<Address, B256>,
    /// Captured REVM call frames.
    pub call_frames: &'a [CallFrame],
    /// Detected Gnosis Safe `ExecutionFromModuleFailure` logs.
    pub safe_module_failures: &'a [SafeModuleFailure],
    /// Detected runtime `SELFDESTRUCT` records.
    pub selfdestructs: &'a [SelfDestructRecord],
    /// Decoded ERC-20 `Transfer` logs.
    pub erc20_transfers: &'a [DecodedErc20Transfer],
    /// Optional balance-vs-log reconciliation entries for hidden fee-on-transfer detection.
    pub reconciliations: &'a [BalanceReconciliationEntry],
    /// Optional post-simulation lending health readings.
    pub health_readings: &'a [HealthReading],
    /// Optional expected swap/post-condition output checks.
    pub expected_outputs: &'a [ExpectedOutputCheck],
    /// Transaction chain used to construct canonical [`AssetId`]s for transfer logs.
    pub chain: hpm_domain::Chain,
    /// Transaction sender address (excluded from unauthorized-recipient alerts when receiving).
    pub sender: Address,
    /// Transaction executor address (excluded from unauthorized-recipient alerts when receiving).
    pub executor: Address,
}

/// Evaluates all 7 `AnomalyKind` scam/drain guards plus slippage and Safe silent-failure checks.
///
/// # Errors
///
/// Returns [`SimError::Math`] if checked kernel basis-point math encounters an invalid parameter.
pub fn evaluate_all_guards(ctx: &GuardEvalContext<'_>) -> Result<Vec<AnomalyAlert>, SimError> {
    let mut alerts = Vec::new();
    let mut alert_seq: u32 = 1;

    check_net_base_drain(ctx, &mut alerts, &mut alert_seq)?;
    check_valuation_spread(ctx, &mut alerts, &mut alert_seq);
    check_unexpected_approvals(ctx, &mut alerts, &mut alert_seq);
    check_untrusted_code_and_safe_failures(ctx, &mut alerts, &mut alert_seq);
    check_recipient_mismatch(ctx, &mut alerts, &mut alert_seq);
    check_health_factors(ctx, &mut alerts, &mut alert_seq)?;
    check_hidden_transfer_tax(ctx, &mut alerts, &mut alert_seq)?;
    check_expected_output_slippage(ctx, &mut alerts, &mut alert_seq)?;

    Ok(alerts)
}

fn next_id(prefix: &str, seq: &mut u32) -> String {
    let id = format!("{prefix}-{seq:04}");
    *seq = seq.saturating_add(1);
    id
}

fn check_net_base_drain(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    let threshold_bps = ctx.mandate.max_drain_bps.raw();
    let breached =
        exceeds_drain_guard_u128(ctx.pre_base_value, ctx.post_base_value, threshold_bps)?;
    if breached {
        let loss = ctx.pre_base_value.saturating_sub(ctx.post_base_value);
        let loss_bps = inefficiency_gap_bps_u128(ctx.pre_base_value, ctx.post_base_value)?;
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-DRAIN", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::NetBaseValueDrain {
                pre_base_raw: ctx.pre_base_value.to_string(),
                post_base_raw: ctx.post_base_value.to_string(),
                loss_base_raw: loss.to_string(),
                loss_bps,
                threshold_bps,
            },
            summary: format!(
                "net base-currency value dropped by {loss_bps} bps (exceeds mandate max_drain_bps={threshold_bps})"
            ),
            blocks_approval: true,
        });
    }
    Ok(())
}

fn check_valuation_spread(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let threshold_bps = ctx.mandate.max_drain_bps.raw();
    let spread_breached = ctx
        .dual_valuation
        .inefficiency_gap_bps
        .is_some_and(|bps| bps > threshold_bps || bps > 500);
    let is_trap = ctx.dual_valuation.status == InefficiencyStatus::CriticalAnomalyOrTrap;

    if spread_breached || is_trap {
        let mark = ctx
            .dual_valuation
            .onchain_mark_base
            .clone()
            .unwrap_or_else(|| "0".to_owned());
        let realizable = ctx
            .dual_valuation
            .swap_realizable_base
            .clone()
            .unwrap_or_else(|| "0".to_owned());
        let spread_bps = ctx
            .dual_valuation
            .inefficiency_gap_bps
            .unwrap_or(BPS_DENOMINATOR);
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-SPREAD", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::ValuationSpreadAnomaly {
                onchain_mark_base_raw: mark,
                swap_realizable_base_raw: realizable,
                spread_bps,
                threshold_bps,
            },
            summary: format!(
                "dual-valuation exit spread {spread_bps} bps exceeds safe threshold {threshold_bps} bps (potential exit trap/illiquidity)"
            ),
            blocks_approval: true,
        });
    }
}

fn check_unexpected_approvals(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for delta in ctx.approval_deltas {
        let next_val = U256::from_str_radix(&delta.next_raw, 10).unwrap_or(U256::MAX);
        if next_val.is_zero() {
            continue;
        }
        let is_unlimited = next_val >= UNLIMITED_ALLOWANCE_THRESHOLD;
        let is_unallowlisted = !ctx.allowed_spenders.contains(&delta.spender);
        if is_unlimited || is_unallowlisted {
            let reason = if is_unlimited {
                "residual unlimited ERC-20 approval"
            } else {
                "non-zero residual ERC-20 approval to unallowlisted spender"
            };
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-APPROVAL", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::UnexpectedApproval {
                    token: delta.token,
                    spender: delta.spender,
                    allowance_raw: delta.next_raw.clone(),
                    is_unlimited,
                },
                summary: format!(
                    "{reason}: token={}, spender={}, allowance={}",
                    delta.token, delta.spender, delta.next_raw
                ),
                blocks_approval: true,
            });
        }
    }
}

fn check_untrusted_code_and_safe_failures(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    // 1. Gnosis Safe silent ExecutionFromModuleFailure (never let outer success=true mask it!)
    for failure in ctx.safe_module_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E7001-SAFE-MOD", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: failure.safe_address,
                call_type: "SAFE_EXECUTION_FROM_MODULE_FAILURE".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "Gnosis Safe {} emitted ExecutionFromModuleFailure for module {}",
                failure.safe_address, failure.module_address
            ),
            blocks_approval: true,
        });
    }

    // 2. Runtime SELFDESTRUCT observation
    for sd in ctx.selfdestructs {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E3033-SELFDESTRUCT", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: sd.contract,
                call_type: "SELFDESTRUCT".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "runtime SELFDESTRUCT executed by {} sending {} wei to {}",
                sd.contract, sd.value, sd.beneficiary
            ),
            blocks_approval: true,
        });
    }

    // 3. Unverified code execution / DELEGATECALL / codehash drift
    // Note: DELEGATECALL/CALLCODE to an unverified target is ALWAYS blocked even when
    // `verified_codehashes` is empty!
    for frame in ctx.call_frames {
        // Plain ETH transfers to EOAs have empty codehash; skip if no bytecode executed.
        if frame.codehash == B256::ZERO || frame.codehash == revm::primitives::KECCAK_EMPTY {
            continue;
        }
        // Skip Ethereum precompile range 0x01..=0x13 and OP/Base predeploys if explicitly zero-code.
        if is_standard_evm_precompile(frame.bytecode_address) {
            continue;
        }
        let is_delegate = matches!(
            frame.kind,
            CallFrameKind::DelegateCall | CallFrameKind::CallCode
        );
        if ctx.verified_codehashes.is_empty() && !is_delegate {
            continue;
        }
        match ctx.verified_codehashes.get(&frame.bytecode_address) {
            Some(&expected) if expected == frame.codehash => {}
            Some(&expected) => {
                alerts.push(AnomalyAlert {
                    alert_id: next_id("E3031-DRIFT", seq),
                    severity: AlertSeverity::Critical,
                    kind: AnomalyKind::UntrustedCodeExecution {
                        target: frame.bytecode_address,
                        call_type: frame.kind.as_str().to_owned(),
                        observed_codehash: frame.codehash,
                    },
                    summary: format!(
                        "{} to {} observed codehash {} (expected {expected})",
                        frame.kind.as_str(),
                        frame.bytecode_address,
                        frame.codehash
                    ),
                    blocks_approval: true,
                });
            }
            None => {
                // DELEGATECALL/CALLCODE to unverified code is ALWAYS critical; regular calls to
                // unverified contracts when a verification map was supplied are also blocked.
                let label = if matches!(
                    frame.kind,
                    CallFrameKind::DelegateCall | CallFrameKind::CallCode
                ) {
                    "E3032-UNVERIFIED-DELEGATE"
                } else {
                    "E3031-UNVERIFIED-CALL"
                };
                alerts.push(AnomalyAlert {
                    alert_id: next_id(label, seq),
                    severity: AlertSeverity::Critical,
                    kind: AnomalyKind::UntrustedCodeExecution {
                        target: frame.bytecode_address,
                        call_type: frame.kind.as_str().to_owned(),
                        observed_codehash: frame.codehash,
                    },
                    summary: format!(
                        "{} invoked unverified contract {} (codehash {})",
                        frame.kind.as_str(),
                        frame.bytecode_address,
                        frame.codehash
                    ),
                    blocks_approval: true,
                });
            }
        }
    }
}

fn check_recipient_mismatch(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    if ctx.allowed_recipients.is_empty() {
        return;
    }
    // Check ERC-20 transfers where tokens exit the sender/executor to an unexpected address.
    for xfer in ctx.erc20_transfers {
        if xfer.amount.is_zero() || xfer.to.is_zero() {
            continue;
        }
        let is_allowed = xfer.to == ctx.sender
            || xfer.to == ctx.executor
            || ctx.allowed_recipients.contains(&xfer.to);
        if !is_allowed {
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-RECIPIENT", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::RecipientMismatch {
                    asset: AssetId::erc20(ctx.chain, xfer.token),
                    expected_recipient: ctx.sender,
                    actual_recipient: xfer.to,
                    amount_raw: xfer.amount.to_string(),
                },
                summary: format!(
                    "ERC-20 token {} transferred {} to undeclared recipient {}",
                    xfer.token, xfer.amount, xfer.to
                ),
                blocks_approval: true,
            });
        }
    }

    // Check internal native ETH value transfers exiting to an undeclared recipient.
    for frame in ctx.call_frames {
        if frame.value.is_zero() || !frame.succeeded {
            continue;
        }
        let is_allowed = frame.target == ctx.sender
            || frame.target == ctx.executor
            || ctx.allowed_recipients.contains(&frame.target);
        if !is_allowed {
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-ETH-RECIP", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::RecipientMismatch {
                    asset: AssetId::native(ctx.chain),
                    expected_recipient: ctx.sender,
                    actual_recipient: frame.target,
                    amount_raw: frame.value.to_string(),
                },
                summary: format!(
                    "native ETH value {} wei exited to undeclared recipient {}",
                    frame.value, frame.target
                ),
                blocks_approval: true,
            });
        }
    }
}

fn check_health_factors(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    let required_min_bps = ctx.mandate.health.intermediate_floor_bps();
    for reading in ctx.health_readings {
        let healthy =
            health_ratio_ge_bps(reading.collateral_base, reading.debt_base, required_min_bps)?;
        if !healthy {
            let observed_hf_bps = if reading.debt_base == 0 {
                u32::MAX
            } else {
                let raw = hpm_kernel::checked_mul_div_u128(
                    reading.collateral_base,
                    u128::from(BPS_DENOMINATOR),
                    reading.debt_base,
                    Rounding::Down,
                )?;
                u32::try_from(raw).unwrap_or(u32::MAX)
            };
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5001-HEALTH", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::HealthFactorViolation {
                    protocol: reading.protocol.clone(),
                    observed_hf_bps,
                    required_min_bps,
                },
                summary: format!(
                    "protocol {} health factor {} bps fell below required floor {} bps",
                    reading.protocol, observed_hf_bps, required_min_bps
                ),
                blocks_approval: true,
            });
        }
    }
    Ok(())
}

fn check_hidden_transfer_tax(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    for entry in ctx.reconciliations {
        if entry.logged_net_in.is_zero() || entry.actual_net_in >= entry.logged_net_in {
            continue;
        }
        let missing = entry.logged_net_in.saturating_sub(entry.actual_net_in);
        let bps_limbs = checked_mul_div_u256(
            *missing.as_limbs(),
            [u64::from(BPS_DENOMINATOR), 0, 0, 0],
            *entry.logged_net_in.as_limbs(),
            Rounding::Up,
        )?;
        let bps_u256 = U256::from_limbs(bps_limbs);
        let unexplained_bps = u32::try_from(bps_u256).unwrap_or(u32::MAX);
        if unexplained_bps > 0 {
            let severe = unexplained_bps > ctx.mandate.max_slippage_bps.raw();
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-TAX", seq),
                severity: if severe {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                },
                kind: AnomalyKind::HiddenTransferTax {
                    asset: entry.asset,
                    logged_delta_raw: entry.logged_net_in.to_string(),
                    actual_delta_raw: entry.actual_net_in.to_string(),
                    unexplained_bps,
                },
                summary: format!(
                    "balanceOf gain ({}) fell short of ERC-20 Transfer logs ({}) by {unexplained_bps} bps on {}",
                    entry.actual_net_in, entry.logged_net_in, entry.asset
                ),
                blocks_approval: severe,
            });
        }
    }
    Ok(())
}

fn check_expected_output_slippage(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    let max_slip_bps = ctx.mandate.max_slippage_bps.raw();
    for check in ctx.expected_outputs {
        let breached =
            exceeds_slippage_guard_u128(check.expected_output, check.actual_output, max_slip_bps)?;
        if breached {
            let loss = check.expected_output.saturating_sub(check.actual_output);
            let loss_bps = inefficiency_gap_bps_u128(check.expected_output, check.actual_output)?;
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-SLIPPAGE", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::NetBaseValueDrain {
                    pre_base_raw: check.expected_output.to_string(),
                    post_base_raw: check.actual_output.to_string(),
                    loss_base_raw: loss.to_string(),
                    loss_bps,
                    threshold_bps: max_slip_bps,
                },
                summary: format!(
                    "post-condition output for {} on {} slipped by {loss_bps} bps (max_slippage_bps={max_slip_bps})",
                    check.asset, check.recipient
                ),
                blocks_approval: true,
            });
        }
    }
    Ok(())
}

fn is_standard_evm_precompile(addr: Address) -> bool {
    let bytes = addr.as_slice();
    let prefix_zero = bytes.get(0..19).is_some_and(|p| p.iter().all(|&b| b == 0));
    let last = bytes.get(19).copied().unwrap_or(0);
    prefix_zero && (1..=0x13).contains(&last)
}
