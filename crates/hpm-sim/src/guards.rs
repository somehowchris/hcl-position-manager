//! Evaluation of all 7 mandatory scam/drain & safety invariant guards (`SPEC-03 §3.2`, `E5010`).
//!
//! Uses `hpm-kernel`'s checked cross-multiplied drain, slippage, spread, and health-factor guards
//! (zero integer-division truncation bypasses!).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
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
use crate::inspector::{
    CallFrame, CallFrameKind, Erc20SilentFalseReturn, HpmInspector, SafeModuleFailure,
    SelfDestructRecord,
};

/// Threshold at or above which an ERC-20 allowance is classified as unlimited (`>= U256::MAX / 2`).
const UNLIMITED_ALLOWANCE_THRESHOLD: U256 = U256::from_limbs([
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

/// Lifecycle stage at which a lending health reading was captured (`FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed health-factor evaluation stage ontology (intermediate vs final band)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HealthCheckStage {
    /// Intermediate step inside a multi-step batch (enforces `mandate.health.intermediate_floor_bps()`).
    Intermediate,
    /// Terminal post-execution portfolio state (enforces the final band lower bound
    /// `max(target_bps - tolerance_bps, intermediate_floor_bps)`).
    Final,
}

/// Observed post-simulation lending health reading for an account/protocol (`FC-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthReading {
    /// Protocol name (e.g., `"aave_v3"`, `"moonwell_core"`).
    pub protocol: String,
    /// Collateral value in smallest base units.
    pub collateral_base: u128,
    /// Debt value in smallest base units (`0` means `Health::NoDebt`).
    pub debt_base: u128,
    /// Protocol liquidation threshold in basis points (`0..=10_000`; e.g., `8_000` for 80% LT so
    /// effective risk-adjusted collateral = `floor(collateral_base * 8_000 / 10_000)`).
    pub liquidation_threshold_bps: u32,
    /// Intermediate-step vs. terminal final-band evaluation stage.
    pub stage: HealthCheckStage,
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

/// Observed mandatory sub-call failure or a non-reverting ERC-20
/// `transfer`, `transferFrom` or `approve` call returning `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multicall3SubcallFailure {
    /// Zero-based index of the failing sub-call or committed call frame.
    pub call_index: usize,
    /// Target contract address of the failing sub-call.
    pub target: Address,
    /// Optional 4-byte function selector of the failing sub-call.
    pub selector: Option<[u8; 4]>,
    /// Human-readable failure description.
    pub reason: String,
}

impl From<Erc20SilentFalseReturn> for Multicall3SubcallFailure {
    fn from(silent: Erc20SilentFalseReturn) -> Self {
        Self {
            call_index: silent.frame_index,
            target: silent.token,
            selector: Some(silent.selector),
            reason: format!(
                "ERC-20 call (0x{}) to {} silently returned false",
                hex::encode(silent.selector),
                silent.token
            ),
        }
    }
}

/// Whether the simulation state backend carries an explicitly pinned [`hpm_rpc::SnapshotHeader`]
/// (`FC-08` / `M13`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed witness pinning status ontology for FC-08 certification gating"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessPinningStatus {
    /// State backend is pinned to a verified header matching `req.header` & `bundle.block_ref`.
    Pinned,
    /// Offline witness snapshot was constructed without a pinned header — certification is denied!
    Unpinned,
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
    /// Verified EIP-7702 delegated EOA runtime delegate codehashes
    /// (`eoa_address -> expected_delegate_runtime_codehash`) so REVM frames targeting an EIP-7702
    /// EOA validate against the delegate bytecode hash rather than the 23-byte designator hash.
    pub verified_eip7702_delegates: &'a BTreeMap<Address, B256>,
    /// When `true` (e.g. under `RegistryEnforcement::RequireManifestForCertification`), an empty
    /// `verified_codehashes` map NEVER skips `CALL`/`STATICCALL` frame verification.
    pub require_all_contract_frames_verified: bool,
    /// Captured REVM call frames.
    pub call_frames: &'a [CallFrame],
    /// Detected Gnosis Safe `ExecutionFromModuleFailure` logs.
    pub safe_module_failures: &'a [SafeModuleFailure],
    /// Detected silent `Multicall3` sub-call / ERC-20 `false`-return failures.
    pub multicall3_failures: &'a [Multicall3SubcallFailure],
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
    /// Transaction sender address.
    pub sender: Address,
    /// Transaction executor address.
    pub executor: Address,
    /// Full protected custody account set (`{sender, executor} ∪ managed_accounts`) used to scope
    /// outbound transfer & ETH recipient checks accurately.
    pub custody_accounts: &'a BTreeSet<Address>,
    /// Any held assets on managed custody accounts that lacked valuation evidence in `asset_prices`
    /// (MUST block certification — zero silent `$0` pricing!).
    pub unpriced_custody_assets: &'a [AssetId],
    /// Pre-state verified contracts whose proxy/implementation drift set `requires_reapproval = true`
    /// (`FC-02`: MUST block certification until resealed & reapproved!).
    pub reapproval_required_addresses: &'a [Address],
    /// Live post-simulation protocol health probe failures (e.g., Compound v2 shortfall > 0 or
    /// reverted `getUserAccountData` / `getAccountLiquidity` probe).
    pub protocol_probe_failures: &'a [(String, String)],
    /// Mandatory onchain post-condition guard enforcement failures (`FC-10` / Blocker #4).
    pub postcondition_failures: &'a [String],
    /// Custody ERC-20 `balanceOf` verification failures on tokens touched by committed `Transfer`
    /// logs (`M14`: fail closed, never substitute log totals!).
    pub balance_of_failures: &'a [(Address, Address, String)],
    /// Custody ERC-20 `allowance` verification failures on `(owner, token, spender)` triples
    /// touched by committed `Approval` logs or `approve`/`increaseAllowance`/`permit` frames
    /// (fail closed, never fall back to `0` or `last_logged`!).
    pub allowance_failures: &'a [(Address, Address, Address, String)],
    /// Whether the simulation state DB carries an explicit pinned header (`FC-08` / `M13`).
    pub witness_pinning: WitnessPinningStatus,
}

/// Evaluates all 7 `AnomalyKind` scam/drain guards plus slippage and Safe silent-failure checks.
///
/// # Errors
///
/// Returns [`SimError::Math`] if checked kernel basis-point math encounters an invalid parameter.
pub fn evaluate_all_guards(ctx: &GuardEvalContext<'_>) -> Result<Vec<AnomalyAlert>, SimError> {
    evaluate_all_guards_with_precomputed(ctx, None, None)
}

/// Evaluates all guards while reusing pre-collected [`Erc20SilentFalseReturn`] records and
/// numeric `U256` approval allowances from the simulation pipeline to avoid redundant
/// `call_frames` scans and decimal string round-trips.
pub(crate) fn evaluate_all_guards_with_precomputed(
    ctx: &GuardEvalContext<'_>,
    precomputed_erc20_false: Option<&[Erc20SilentFalseReturn]>,
    approval_next_values: Option<&[U256]>,
) -> Result<Vec<AnomalyAlert>, SimError> {
    let mut alerts = Vec::new();
    let mut alert_seq: u32 = 1;

    check_witness_pinning(ctx, &mut alerts, &mut alert_seq);
    check_balance_of_failures(ctx, &mut alerts, &mut alert_seq);
    check_allowance_failures(ctx, &mut alerts, &mut alert_seq);
    check_net_base_drain(ctx, &mut alerts, &mut alert_seq)?;
    check_unpriced_custody_assets(ctx, &mut alerts, &mut alert_seq);
    check_postcondition_enforcement(ctx, &mut alerts, &mut alert_seq);
    check_valuation_spread(ctx, &mut alerts, &mut alert_seq);
    check_unexpected_approvals(ctx, approval_next_values, &mut alerts, &mut alert_seq);
    check_untrusted_code_and_safe_failures(
        ctx,
        precomputed_erc20_false,
        &mut alerts,
        &mut alert_seq,
    );
    check_recipient_mismatch(ctx, &mut alerts, &mut alert_seq);
    check_health_factors(ctx, &mut alerts, &mut alert_seq)?;
    check_hidden_transfer_tax(ctx, &mut alerts, &mut alert_seq)?;
    check_expected_output_slippage(ctx, &mut alerts, &mut alert_seq)?;

    Ok(alerts)
}

fn check_allowance_failures(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for (owner, token, spender, detail) in ctx.allowance_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-ALLOWANCE-FAILED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UnexpectedApproval {
                token: AssetId::erc20(ctx.chain, *token),
                spender: *spender,
                allowance_raw: U256::MAX.to_string(),
                is_unlimited: true,
            },
            summary: format!(
                "ERC-20 allowance({owner}, {spender}) failed on token {token} ({detail}); refusing fail-open fallback"
            ),
            blocks_approval: true,
        });
    }
}

fn check_balance_of_failures(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for (account, token, detail) in ctx.balance_of_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-BALANCEOF-FAILED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: *token,
                call_type: "ERC20_BALANCEOF_FAILED".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "M14: ERC-20 balanceOf failed for custody account {account} on token {token} touched by committed Transfer log ({detail}); refusing Transfer-log fallback"
            ),
            blocks_approval: true,
        });
    }
}

fn check_witness_pinning(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    if ctx.witness_pinning == WitnessPinningStatus::Unpinned {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-FC08-UNPINNED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: ctx.executor,
                call_type: "UNPINNED_OFFLINE_WITNESS".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: "FC-08: unpinned OfflineWitnessSnapshot cannot certify a bundle; pin snapshot with OfflineWitnessSnapshot::pinned_to(header)".to_owned(),
            blocks_approval: true,
        });
    }
}

fn check_postcondition_enforcement(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for detail in ctx.postcondition_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-FC10-GUARD", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: ctx.executor,
                call_type: "MISSING_OR_UNEXECUTED_POSTCONDITION_GUARD".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: detail.clone(),
            blocks_approval: true,
        });
    }
}

fn check_unpriced_custody_assets(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let threshold_bps = ctx.mandate.max_drain_bps.raw();
    for asset in ctx.unpriced_custody_assets {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-UNPRICED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::ValuationSpreadAnomaly {
                onchain_mark_base_raw: "0".to_owned(),
                swap_realizable_base_raw: "0".to_owned(),
                spread_bps: BPS_DENOMINATOR,
                threshold_bps,
            },
            summary: format!(
                "managed custody holds non-zero balance of unpriced asset {asset}; certification denied due to missing valuation evidence"
            ),
            blocks_approval: true,
        });
    }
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
            .as_deref()
            .unwrap_or("0")
            .to_owned();
        let realizable = ctx
            .dual_valuation
            .swap_realizable_base
            .as_deref()
            .unwrap_or("0")
            .to_owned();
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
    approval_next_values: Option<&[U256]>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for (idx, delta) in ctx.approval_deltas.iter().enumerate() {
        if !ctx.custody_accounts.contains(&delta.owner) {
            continue;
        }
        let next_val = approval_next_values
            .and_then(|vals| vals.get(idx))
            .copied()
            .unwrap_or_else(|| U256::from_str_radix(&delta.next_raw, 10).unwrap_or(U256::MAX));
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
    precomputed_erc20_false: Option<&[Erc20SilentFalseReturn]>,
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

    // 1b. Silent Multicall3 sub-call failures / non-reverting ERC-20 `false` returns
    let mut reported_subcall_failures: BTreeSet<(usize, Address)> = BTreeSet::new();
    for failure in ctx.multicall3_failures {
        reported_subcall_failures.insert((failure.call_index, failure.target));
        alerts.push(AnomalyAlert {
            alert_id: next_id("E7002-MC3-FALSE", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: failure.target,
                call_type: "MULTICALL3_SUBCALL_FAILURE".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: failure.reason.clone(),
            blocks_approval: true,
        });
    }

    // 1b-ii. Committed ERC-20 silent `false` returns directly from `CallFrame`s (defense-in-depth
    // when `evaluate_all_guards` is invoked outside the Multicall3 return decoder).
    let erc20_false_slice: std::borrow::Cow<'_, [Erc20SilentFalseReturn]> = precomputed_erc20_false
        .map_or_else(
            || {
                std::borrow::Cow::Owned(HpmInspector::detect_erc20_silent_false_returns(
                    ctx.call_frames,
                ))
            },
            std::borrow::Cow::Borrowed,
        );
    for silent in erc20_false_slice.as_ref() {
        if reported_subcall_failures.contains(&(silent.frame_index, silent.token)) {
            continue;
        }
        alerts.push(AnomalyAlert {
            alert_id: next_id("E7002-ERC20-FALSE", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: silent.token,
                call_type: "ERC20_SILENT_FALSE_RETURN".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "committed ERC-20 call (0x{}) from {} to {} silently returned bool(false)",
                hex::encode(silent.selector),
                silent.caller,
                silent.token
            ),
            blocks_approval: true,
        });
    }

    // 1c. Proxy/implementation drift requiring operator reapproval (`FC-02`)
    for &addr in ctx.reapproval_required_addresses {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E3032-REAPPROVAL", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: addr,
                call_type: "PROXY_REAPPROVAL_REQUIRED".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "pre-state contract {addr} detected proxy/implementation drift requiring resealing and reapproval (FC-02)"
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
    check_call_frame_codehashes(ctx, alerts, seq);
}

fn check_call_frame_codehashes(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    // Note: DELEGATECALL/CALLCODE to an unverified target is ALWAYS blocked even when
    // `verified_codehashes` is empty!
    for frame in ctx.call_frames {
        // Plain ETH transfers to EOAs have empty codehash; skip if no bytecode executed.
        if frame.codehash == B256::ZERO || frame.codehash == KECCAK256_EMPTY {
            continue;
        }
        // Skip Ethereum precompile range 0x01..=0x13 and RIP-7212/EIP-7951 P256VERIFY (0x0100).
        if is_standard_evm_precompile(frame.bytecode_address) {
            continue;
        }
        let is_delegate = matches!(
            frame.kind,
            CallFrameKind::DelegateCall | CallFrameKind::CallCode
        );
        if !ctx.require_all_contract_frames_verified
            && ctx.verified_codehashes.is_empty()
            && ctx.verified_eip7702_delegates.is_empty()
            && !is_delegate
        {
            continue;
        }
        // In `evm2`, calls to verified EIP-7702 delegated EOAs resolve `bytecode_address` to the
        // delegate implementation address (verified in `verified_codehashes`) while setting
        // `codehash = keccak256(delegate_runtime_code)`. We also check `verified_eip7702_delegates`
        // first so frames keying on the delegated EOA address validate against the delegate
        // runtime hash rather than the 23-byte `0xef0100 || delegate` designator hash.
        let expected_hash = ctx
            .verified_eip7702_delegates
            .get(&frame.bytecode_address)
            .or_else(|| ctx.verified_codehashes.get(&frame.bytecode_address))
            .copied();
        match expected_hash {
            Some(expected) if expected == frame.codehash => {}
            Some(expected) => {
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
    // Check outbound ERC-20 transfers FROM managed custody accounts to destinations outside
    // `custody_accounts ∪ allowed_recipients` (NEVER skipping when `allowed_recipients` is empty,
    // and NEVER false-flagging third-party AMM internal transfers!).
    for xfer in ctx.erc20_transfers {
        if xfer.amount.is_zero() || xfer.to.is_zero() {
            continue;
        }
        if !ctx.custody_accounts.contains(&xfer.from) {
            continue;
        }
        let is_allowed =
            ctx.custody_accounts.contains(&xfer.to) || ctx.allowed_recipients.contains(&xfer.to);
        if !is_allowed {
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-RECIPIENT", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::RecipientMismatch {
                    asset: AssetId::erc20(ctx.chain, xfer.token),
                    expected_recipient: xfer.from,
                    actual_recipient: xfer.to,
                    amount_raw: xfer.amount.to_string(),
                },
                summary: format!(
                    "ERC-20 token {} transferred {} from managed custody {} to undeclared recipient {}",
                    xfer.token, xfer.amount, xfer.from, xfer.to
                ),
                blocks_approval: true,
            });
        }
    }

    // Check committed outbound native ETH value transfers FROM managed custody accounts
    // (skipping reverted or ancestor-rolled-back frames).
    for frame in ctx.call_frames {
        if frame.value.is_zero() || !frame.committed {
            continue;
        }
        if !ctx.custody_accounts.contains(&frame.caller) {
            continue;
        }
        let is_allowed = ctx.custody_accounts.contains(&frame.target)
            || ctx.allowed_recipients.contains(&frame.target);
        if !is_allowed {
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-ETH-RECIP", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::RecipientMismatch {
                    asset: AssetId::native(ctx.chain),
                    expected_recipient: frame.caller,
                    actual_recipient: frame.target,
                    amount_raw: frame.value.to_string(),
                },
                summary: format!(
                    "native ETH value {} wei exited managed custody {} to undeclared recipient {}",
                    frame.value, frame.caller, frame.target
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
    let intermediate_floor = ctx.mandate.health.intermediate_floor_bps();
    let final_floor = ctx
        .mandate
        .health
        .target_bps()
        .saturating_sub(ctx.mandate.health.tolerance_bps())
        .max(intermediate_floor);

    for (protocol, detail) in ctx.protocol_probe_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5001-HEALTH-PROBE", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::HealthFactorViolation {
                protocol: protocol.clone(),
                observed_hf_bps: 0,
                required_min_bps: final_floor,
            },
            summary: format!("post-simulation lending health probe failed on {protocol}: {detail}"),
            blocks_approval: true,
        });
    }

    for reading in ctx.health_readings {
        if reading.liquidation_threshold_bps > BPS_DENOMINATOR {
            return Err(SimError::Math(hpm_kernel::KernelMathError::InvalidInput));
        }
        let required_min_bps = match reading.stage {
            HealthCheckStage::Intermediate => intermediate_floor,
            HealthCheckStage::Final => final_floor,
        };
        let risk_adjusted_collateral = hpm_kernel::checked_mul_div_u128(
            reading.collateral_base,
            u128::from(reading.liquidation_threshold_bps),
            u128::from(BPS_DENOMINATOR),
            Rounding::Down,
        )?;
        let healthy = health_ratio_ge_bps(
            risk_adjusted_collateral,
            reading.debt_base,
            required_min_bps,
        )?;
        if !healthy {
            let observed_hf_bps = if reading.debt_base == 0 {
                u32::MAX
            } else {
                let raw = hpm_kernel::checked_mul_div_u128(
                    risk_adjusted_collateral,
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
                    "protocol {} risk-adjusted health factor {} bps (LT={} bps, stage={:?}) fell below required floor {} bps",
                    reading.protocol,
                    observed_hf_bps,
                    reading.liquidation_threshold_bps,
                    reading.stage,
                    required_min_bps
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
    let prefix_18_zero = bytes.get(0..18).is_some_and(|p| p.iter().all(|&b| b == 0));
    let byte18 = bytes.get(18).copied().unwrap_or(0);
    let byte19 = bytes.get(19).copied().unwrap_or(0);
    prefix_18_zero
        && ((byte18 == 0 && (1..=0x13).contains(&byte19)) || (byte18 == 1 && byte19 == 0))
}
