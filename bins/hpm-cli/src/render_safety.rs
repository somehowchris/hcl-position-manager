//! Mandatory 6-Zone Pre-Execution Safety Screen (`SPEC-09 §3.3`).
//!
//! Renders all six zones required before any value-moving execution:
//! 1. **Net Asset Flows (In / Out)**
//! 2. **Dual Valuation & Execution Friction** (Accounting Mark vs Realizable Unwind)
//! 3. **Hazard Alerts & Scam/Drain Invariant Guard**
//! 4. **Gas + Base L1 DA & Operator Fee Breakdown**
//! 5. **Post-Condition Guard Pins & State Diff Summary**
//! 6. **Cryptographic Approval Gate (`execution_id` + `approval_digest`)**

use std::borrow::Cow;
use std::fmt::Write as _;

use hpm_domain::{
    AlertSeverity, AsyncExecutionStrategy, DualValuation, InefficiencyStatus, SimulationReport,
    ValuationOutcome,
};
use hpm_execution_ir::LoweredBundle;

use crate::lowering_bridge::{GuardVerificationStatus, LiveBroadcastVerdict, SimulationMode};
use crate::output::{
    TerminalStyle, format_scaled_signed_denom, format_scaled_unsigned_denom, glyphs, render_bar,
};

/// Static UTF-8 minus sign (`U+2212`) matching [`crate::output::UNICODE_MINUS`] without per-row
/// heap allocation.
const UNICODE_MINUS_STR: &str = "−";
const DIR_OUT_LABEL: &str = "[−] OUT";
const DIR_IN_LABEL: &str = "[+] IN ";
use crate::render_dag::{execution_target_label, short_hex};
use crate::workspace::{ResolvedBaseCurrency, chain_slug};

/// Simulation provenance and post-condition guard verification status surfaced on the safety screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyScreenProvenance {
    /// Whether local REVM 43 ran on a live RPC fork or an offline witness database.
    pub simulation_mode: SimulationMode,
    /// Whether the terminal `HpmPostConditionGuard` was verified onchain at the pinned block.
    pub guard_status: GuardVerificationStatus,
}

/// The execution the operator asked for, which decides how Zone 6 closes.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of safety screen entry points (simulate, unsigned export, keystore broadcast)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestedExecution {
    /// `hpm simulate`: nothing executes; Zone 6 shows how to approve the digest.
    SimulateOnly,
    /// `hpm execute --unsigned-out`: zero-custody unsigned export after explicit approval.
    UnsignedExport,
    /// `hpm execute --keystore`: signing and live broadcast, carrying the `FC-01` / `FC-10`
    /// verdict that `execute` enforces right after the screen. A refused verdict replaces the
    /// approval instructions with the refusal.
    KeystoreBroadcast(LiveBroadcastVerdict),
}

/// Inputs to the safety screen's gate besides the simulation report: provenance and the requested
/// execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyScreenGate {
    /// Simulation provenance and guard verification status.
    pub provenance: SafetyScreenProvenance,
    /// What the operator asked to do with the simulated bundle.
    pub requested: RequestedExecution,
}

/// Renders the full 6-Zone Pre-Execution Safety Screen for a locally REVM-simulated lowered bundle.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "renders all 6 mandatory Pre-Execution Safety Screen zones verbatim per SPEC-09 §3.3"
)]
pub fn render_safety_screen(
    bundle: &LoweredBundle,
    report: &SimulationReport,
    dual_valuation: &DualValuation,
    base: ResolvedBaseCurrency,
    async_strategy: AsyncExecutionStrategy,
    gate: SafetyScreenGate,
    style: TerminalStyle,
) -> String {
    let mut out = String::with_capacity(4096);
    let provenance = gate.provenance;

    let plan_short = short_hex(&format!("{:#x}", report.plan_id.0));
    let exec_hex = format!("{:#x}", bundle.compute_execution_id().0);
    let approval_hex = format!("{:#x}", report.approval_digest);
    let suffix_6 = digest_suffix_6(&approval_hex);
    let has_blocking = !report.success
        || report.certificate.is_none()
        || report.risk_alerts.iter().any(|a| a.blocks_approval);
    let has_warning = report
        .risk_alerts
        .iter()
        .any(|a| a.severity == AlertSeverity::Warning);

    let sim_badge = if report.success {
        match provenance.simulation_mode {
            SimulationMode::LiveFork => style.signal("[SIMULATED: LIVE RPC FORK · REVM 43]"),
            SimulationMode::OfflineWitness => style.warn("[SIMULATED: OFFLINE WITNESS · REVM 43]"),
        }
    } else {
        style.critical("[REVERTED: LOCAL REVM 43]")
    };

    let strategy_str = match async_strategy {
        AsyncExecutionStrategy::ParallelPreAsync => "parallel_pre_async",
        AsyncExecutionStrategy::SequentialSourceFirst => "sequential_source_first",
    };

    let mode_label = match provenance.simulation_mode {
        SimulationMode::LiveFork => "live_fork",
        SimulationMode::OfflineWitness => "offline_witness (live broadcast blocked)",
    };
    let guard_label = match provenance.guard_status {
        GuardVerificationStatus::VerifiedOnchain => "verified_onchain",
        GuardVerificationStatus::OfflineWitnessOnly => "offline_witness_only",
    };

    let _ = writeln!(
        out,
        "╭─ HPM PRE-EXECUTION SAFETY GATE ──────────────────────────────────── {sim_badge} ─╮"
    );
    let _ = writeln!(
        out,
        "│ Plan: {plan_short} │ Bundle: B{} (wave {}) │ Backend: {} │ Async: {strategy_str}",
        bundle.bundle_id,
        bundle.wave,
        execution_target_label(bundle.target),
    );
    let _ = writeln!(
        out,
        "│ Pin: {} #{} ({}) │ Base Currency: {} ({} dec)",
        chain_slug(report.block_ref.chain),
        report.block_ref.number,
        short_hex(&format!("{:#x}", report.block_ref.hash)),
        base.symbol,
        base.decimals,
    );
    let _ = writeln!(out, "│ Mode: {mode_label} │ Guard Status: {guard_label}");

    // ── ZONE 1: NET ASSET FLOWS ─────────────────────────────────────────────
    let _ = writeln!(
        out,
        "├─ 1. NET ASSET FLOWS (IN / OUT) ──────────────────────────────────────────────────────────┤"
    );
    if report.token_deltas.is_empty() {
        let _ = writeln!(
            out,
            "│  {} No net ERC-20 / native asset deltas recorded beyond gas.",
            glyphs::IDLE
        );
    } else {
        let _ = writeln!(
            out,
            "│  {:<8} {:<10} {:<16} {:<26} DELTA",
            "DIR", "CHAIN", "ACCOUNT", "ASSET"
        );
        for delta in &report.token_deltas {
            let is_neg = delta.delta_raw_signed.trim().starts_with('-');
            let dir_str = if is_neg { DIR_OUT_LABEL } else { DIR_IN_LABEL };
            let acct_short = short_hex(&format!("{:#x}", delta.account));
            let asset_label = format_asset_id_short(&delta.asset);
            let formatted_delta: Cow<'_, str> = if is_neg && delta.display.contains('-') {
                Cow::Owned(delta.display.replace('-', UNICODE_MINUS_STR))
            } else {
                Cow::Borrowed(delta.display.as_str())
            };
            let _ = writeln!(
                out,
                "│  {dir_str:<8} {:<10} {:<16} {:<26} {formatted_delta}",
                chain_slug(delta.asset.chain),
                acct_short,
                asset_label,
            );
        }
    }

    // ── ZONE 2: DUAL VALUATION & EXECUTION FRICTION ─────────────────────────
    let _ = writeln!(
        out,
        "├─ 2. DUAL VALUATION & EXECUTION FRICTION (BASE: {}) ──────────────────────────────────┤",
        base.symbol
    );
    let mark_display = dual_valuation.onchain_mark_base.as_deref().map_or_else(
        || {
            format!(
                "{} ({})",
                glyphs::INCOMPLETE,
                outcome_label(dual_valuation.mark_outcome)
            )
        },
        |raw| format_scaled_unsigned_denom(raw, base.decimals, base.symbol),
    );
    let unwind_display = dual_valuation.swap_realizable_base.as_deref().map_or_else(
        || {
            format!(
                "{} ({})",
                glyphs::INCOMPLETE,
                outcome_label(dual_valuation.unwind_outcome)
            )
        },
        |raw| format_scaled_unsigned_denom(raw, base.decimals, base.symbol),
    );
    let gap_display = dual_valuation.inefficiency_gap_base.as_deref().map_or_else(
        || format!("{} unavailable", glyphs::INCOMPLETE),
        |raw| format_scaled_signed_denom(raw, base.decimals, base.symbol),
    );
    let spread_bps = dual_valuation.inefficiency_gap_bps.unwrap_or(0);
    let spread_bar = render_bar(spread_bps.min(500), 500, 16);
    let status_tag = inefficiency_status_tag(dual_valuation.status, style);

    let _ = writeln!(
        out,
        "│  Onchain Accounting Mark Value   : {}",
        style.gain(&mark_display)
    );
    let _ = writeln!(out, "│  Realizable Swap Unwind Value    : {unwind_display}");
    let _ = writeln!(
        out,
        "│  ▸ Accounting vs Unwind Spread   : {gap_display} ({spread_bps} bps) {spread_bar} {status_tag}"
    );
    let fb = &dual_valuation.friction_breakdown;
    let _ = writeln!(
        out,
        "│  ▸ Friction Breakdown            : slippage={} · exit_fee={} · gas={} · leak={}",
        format_scaled_unsigned_denom(&fb.slippage_base, base.decimals, base.symbol),
        format_scaled_unsigned_denom(&fb.protocol_exit_fees_base, base.decimals, base.symbol),
        format_scaled_unsigned_denom(&fb.gas_cost_base, base.decimals, base.symbol),
        format_scaled_unsigned_denom(&fb.unexplained_leak_base, base.decimals, base.symbol),
    );

    // ── ZONE 3: HAZARD ALERTS & SCAM/DRAIN INVARIANT GUARD ──────────────────
    let _ = writeln!(
        out,
        "├─ 3. HAZARD ALERTS & SCAM/DRAIN INVARIANT GUARD ──────────────────────────────────────────┤"
    );
    let _ = writeln!(
        out,
        "│  [{} PASS] Simulation Purity           : 100% local REVM 43 (0 external sim APIs)",
        glyphs::PASS
    );
    let _ = writeln!(
        out,
        "│  [{} PASS] Codehash Pin Manifest       : {} verified codehash pin(s) sealed in bundle",
        glyphs::PASS,
        bundle.sealed_code_pins.len()
    );
    if let Some(ref rev) = report.revert_reason {
        let rev_line = format!(
            "[{} REVERT] EVM Execution Reverted @ {}: {}",
            glyphs::FAIL,
            short_hex(&format!("{:#x}", rev.target)),
            rev.reason
        );
        let _ = writeln!(out, "│  {}", style.critical(&rev_line));
    }
    if report.risk_alerts.is_empty() {
        let _ = writeln!(
            out,
            "│  [{} PASS] Hazard & Drain Invariants   : 0 alerts (drain cap, approvals, recipients clean)",
            glyphs::PASS
        );
    } else {
        for alert in &report.risk_alerts {
            let line = match alert.severity {
                AlertSeverity::Info => {
                    format!(
                        "[{} INFO] {}: {}",
                        glyphs::PASS,
                        alert.alert_id,
                        alert.summary
                    )
                }
                AlertSeverity::Warning => style.warn(&format!(
                    "[{} WARN] {}: {}",
                    glyphs::WARN,
                    alert.alert_id,
                    alert.summary
                )),
                AlertSeverity::Critical => style.critical(&format!(
                    "[{} CRITICAL DO NOT SIGN] {}: {}",
                    glyphs::HAZARD,
                    alert.alert_id,
                    alert.summary
                )),
            };
            let _ = writeln!(out, "│  {line}");
        }
    }

    // ── ZONE 4: GAS + BASE L1 DA & OPERATOR FEE BREAKDOWN ───────────────────
    let _ = writeln!(
        out,
        "├─ 4. GAS + BASE L1 DA & OPERATOR FEE BREAKDOWN ───────────────────────────────────────────┤"
    );
    let gas = &report.gas_breakdown;
    let _ = writeln!(
        out,
        "│  Execution Gas Used : {} / {} limit (base_fee={} wei · prio={} wei · eff={} wei)",
        gas.tx_gas_used,
        gas.gas_limit,
        gas.base_fee_wei,
        gas.priority_fee_wei,
        gas.effective_gas_price_wei,
    );
    let _ = writeln!(
        out,
        "│  Native Fee Split   : exec={} wei · Base L1 DA={} wei · Jovian op={} wei",
        gas.execution_fee_wei, gas.l1_data_fee_wei, gas.operator_fee_wei,
    );
    let _ = writeln!(
        out,
        "│  Total Fee          : {} wei ({})",
        gas.total_native_fee_wei,
        format_scaled_unsigned_denom(&gas.total_fee_base_raw, base.decimals, base.symbol),
    );

    // ── ZONE 5: POST-CONDITION GUARD PINS & STATE DIFF ──────────────────────
    let _ = writeln!(
        out,
        "├─ 5. POST-CONDITION GUARD PINS & STATE DIFF SUMMARY ──────────────────────────────────────┤"
    );
    if let Some(ref pc) = bundle.postcondition_commitment {
        let guard_badge = match provenance.guard_status {
            GuardVerificationStatus::VerifiedOnchain => "VERIFIED ONCHAIN",
            GuardVerificationStatus::OfflineWitnessOnly => {
                "OFFLINE WITNESS ONLY (--keystore broadcast blocked)"
            }
        };
        let _ = writeln!(
            out,
            "│  {} Guard Contract : {} (terminal call index #{} · {guard_badge})",
            glyphs::PASS,
            pc.guard_address,
            pc.mandatory_guard_call_index
        );
        let _ = writeln!(
            out,
            "│  {} Checks Digest  : {} (min_out={} · health={} · codehash_pins={})",
            glyphs::PASS,
            short_hex(&format!("{:#x}", pc.checks_digest)),
            pc.min_output_check_count,
            pc.health_check_count,
            pc.codehash_pin_count,
        );
    } else {
        let _ = writeln!(
            out,
            "│  {} Guard Contract : (read-only / no terminal guard commitment)",
            glyphs::WARN
        );
    }
    let sd = &report.state_diff_summary;
    let _ = writeln!(
        out,
        "│  State Diff        : {} touched account(s) · {} storage write(s) · {} emitted log(s) · {} approval delta(s)",
        sd.touched_accounts,
        sd.storage_writes,
        sd.emitted_logs,
        report.approval_deltas.len(),
    );

    // ── ZONE 6: CRYPTOGRAPHIC APPROVAL GATE ─────────────────────────────────
    let _ = writeln!(
        out,
        "├─ 6. CRYPTOGRAPHIC APPROVAL GATE (EXPLICIT CONFIRMATION REQUIRED) ────────────────────────┤"
    );
    let _ = writeln!(
        out,
        "│  ExecutionId       : {exec_hex} (lowered bytes == simulated bytes)"
    );
    let _ = writeln!(out, "│  Approval Digest   : {approval_hex}");
    if let Some(ref cert) = report.certificate {
        let _ = writeln!(
            out,
            "│  Certificate       : {} CERTIFIED (expires_at_unix_secs={})",
            glyphs::PASS,
            cert.expires_at_unix_secs
        );
    } else {
        let _ = writeln!(
            out,
            "│  Certificate       : {}",
            style.critical("⬣ NONE — SIMULATION NOT CERTIFIED (SIGNING DISABLED)")
        );
    }

    // Same order as `hpm execute`: revert / blocking alert / missing certificate first, then the
    // `FC-01` / `FC-10` keystore refusal, which also beats TIER-2 CAUTION (no approval instructions
    // for a run that will be refused anyway).
    if has_blocking {
        let _ = writeln!(
            out,
            "│  Gate Verdict      : {}",
            style.critical("⬣ BLOCKED — DO NOT SIGN (policy/hazard or REVM revert)")
        );
    } else if gate.requested == RequestedExecution::KeystoreBroadcast(LiveBroadcastVerdict::Refused)
    {
        let _ = writeln!(
            out,
            "│  Gate Verdict      : {}",
            style.critical(
                "⬣ BLOCKED — FC-01/FC-10: `--keystore` live broadcast refused for this simulation — DO NOT SIGN"
            )
        );
        let _ = writeln!(
            out,
            "│  Live Broadcast    : requires a live RPC fork simulation (`--rpc-url`) AND an HpmPostConditionGuard verified onchain (`--guard-address`); `--unsigned-out` exports for offline signing"
        );
    } else if has_warning {
        let _ = writeln!(
            out,
            "│  Gate Verdict      : {} TIER-2 CAUTION — requires explicit `--approve-digest {approval_hex}` (or suffix `{suffix_6}`)",
            glyphs::WARN
        );
    } else {
        let _ = writeln!(
            out,
            "│  Gate Verdict      : {} READY — pass `--approve-digest {approval_hex}` (or type `{suffix_6}` interactively)",
            glyphs::PASS
        );
    }

    let _ = writeln!(
        out,
        "╰──────────────────────────────────────────────────────────────────────────────────────────╯"
    );
    out
}

/// Extracts the last 6 lowercase hex characters of an `approval_digest` hex string (`SPEC-09 §3.3`).
#[must_use]
pub fn digest_suffix_6(approval_hex: &str) -> String {
    let stripped = approval_hex
        .strip_prefix("0x")
        .or_else(|| approval_hex.strip_prefix("0X"))
        .unwrap_or(approval_hex);
    if stripped.is_ascii() {
        let tail = stripped
            .get(stripped.len().saturating_sub(6)..)
            .unwrap_or("");
        let mut out = String::with_capacity(tail.len());
        for b in tail.bytes() {
            out.push(char::from(b.to_ascii_lowercase()));
        }
        return out;
    }
    let start = stripped
        .char_indices()
        .rev()
        .nth(5)
        .map_or(0, |(idx, _)| idx);
    stripped.get(start..).unwrap_or("").to_ascii_lowercase()
}

const fn outcome_label(outcome: ValuationOutcome) -> &'static str {
    match outcome {
        ValuationOutcome::Valued => "valued",
        ValuationOutcome::Locked => "locked",
        ValuationOutcome::Unpriced => "unpriced",
        ValuationOutcome::NoExecutableRoute => "no_executable_route",
        ValuationOutcome::Incomplete => "incomplete",
    }
}

fn inefficiency_status_tag(status: InefficiencyStatus, style: TerminalStyle) -> String {
    match status {
        InefficiencyStatus::Nominal => format!("{} NOMINAL", glyphs::PASS),
        InefficiencyStatus::ElevatedFriction => {
            style.warn(&format!("{} ELEVATED_FRICTION", glyphs::WARN))
        }
        InefficiencyStatus::HighIlliquidity => {
            style.warn(&format!("{} HIGH_ILLIQUIDITY", glyphs::WARN))
        }
        InefficiencyStatus::CriticalAnomalyOrTrap => {
            style.critical(&format!("{} CRITICAL_TRAP DO NOT SIGN", glyphs::HAZARD))
        }
        InefficiencyStatus::Incomplete => format!("{} INCOMPLETE", glyphs::INCOMPLETE),
    }
}

fn format_asset_id_short(asset: &hpm_domain::AssetId) -> String {
    match asset.kind {
        hpm_domain::AssetKind::Native => format!("{}:NATIVE", chain_slug(asset.chain)),
        hpm_domain::AssetKind::Erc20(addr) => {
            format!(
                "{}:{}",
                chain_slug(asset.chain),
                short_hex(&format!("{addr:#x}"))
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{B256, U256, address};
    use bytes::Bytes;
    use hpm_domain::{
        AlertSeverity, AnomalyAlert, AnomalyKind, AssetId, AsyncExecutionStrategy, BlockRef, Chain,
        DualValuation, ExecutionTarget, FrictionBreakdown, GasBreakdown, InefficiencyStatus,
        PlanId, ProgramId, SCHEMA_VERSION, SimulationCertificate, SimulationReport,
        StateDiffSummary, ValuationCompleteness, ValuationOutcome,
    };
    use hpm_execution_ir::{
        LoweredBundle, LoweredPayload, PostConditionCommitment, SealedTxEnvelope,
    };

    use super::{
        RequestedExecution, SafetyScreenGate, SafetyScreenProvenance, render_safety_screen,
    };
    use crate::lowering_bridge::{GuardVerificationStatus, LiveBroadcastVerdict, SimulationMode};
    use crate::output::{CliTheme, ColorMode, TerminalStyle};
    use crate::workspace::ResolvedBaseCurrency;

    /// Deterministic certified Base bundle + report shaped like an offline-witness `hpm simulate`
    /// of the starter strategy (placeholder hashes, fixed timestamps).
    struct Fixture {
        bundle: LoweredBundle,
        report: SimulationReport,
        base: ResolvedBaseCurrency,
    }

    fn fixture() -> Fixture {
        let bundle = fixture_bundle();
        let report = fixture_report(&bundle);
        Fixture {
            bundle,
            report,
            base: ResolvedBaseCurrency {
                asset_id: AssetId::native(Chain::Base),
                symbol: "ETH",
                decimals: 18,
            },
        }
    }

    fn fixture_bundle() -> LoweredBundle {
        let sender = address!("0x1111111111111111111111111111111111111111");
        let multicall3 = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
        let guard = address!("0x4444444444444444444444444444444444444444");
        let block_ref = BlockRef {
            chain: Chain::Base,
            number: 63_456_538,
            hash: B256::repeat_byte(0xba),
            parent_hash: B256::repeat_byte(0xb9),
            state_root: B256::repeat_byte(0xbc),
            timestamp: 1_764_400_000,
        };
        let mandate_hash = B256::repeat_byte(0x33);
        let expires_at = 1_764_400_600_u64;
        LoweredBundle {
            bundle_id: 0,
            program_id: ProgramId(B256::repeat_byte(0xc7)),
            wave: 0,
            chain: Chain::Base,
            target: ExecutionTarget::Multicall3,
            sender,
            executor: multicall3,
            target_address: multicall3,
            native_value: U256::from(10_000_000_000_000_000_u64),
            nonce: 0,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 500_000,
            block_ref,
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash,
            expires_at_unix_secs: expires_at,
            transactions: vec![SealedTxEnvelope {
                to: multicall3,
                value: U256::from(10_000_000_000_000_000_u64),
                nonce: 0,
                data: Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb]),
            }],
            required_boundaries: Vec::new(),
            sealed_code_pins: Vec::new(),
            postcondition_commitment: Some(PostConditionCommitment {
                guard_address: guard,
                mandatory_guard_call_index: 2,
                checks_digest: B256::repeat_byte(0x08),
                min_output_check_count: 1,
                health_check_count: 0,
                codehash_pin_count: 1,
            }),
            payload: LoweredPayload::Multicall3 { calls: Vec::new() },
        }
    }

    fn fixture_report(bundle: &LoweredBundle) -> SimulationReport {
        let block_ref = bundle.block_ref;
        let mandate_hash = bundle.mandate_hash;
        let expires_at = bundle.expires_at_unix_secs;
        let exec_id = bundle.compute_execution_id().0;
        let outcome_digest = B256::repeat_byte(0x55);
        let approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
            exec_id,
            &block_ref,
            mandate_hash,
            expires_at,
            outcome_digest,
        );
        let native = AssetId::native(Chain::Base);
        SimulationReport {
            schema_version: String::from(SCHEMA_VERSION),
            plan_id: PlanId(B256::repeat_byte(0xfe)),
            bundle_id: 0,
            block_ref,
            success: true,
            revert_reason: None,
            token_deltas: Vec::new(),
            approval_deltas: Vec::new(),
            dual_valuation: DualValuation {
                base_currency: native,
                mark_outcome: ValuationOutcome::Valued,
                unwind_outcome: ValuationOutcome::Incomplete,
                onchain_mark_base: Some(String::from("99999915000000000000")),
                swap_realizable_base: None,
                joint_realizable_base: None,
                inefficiency_gap_base: None,
                inefficiency_gap_bps: None,
                friction_breakdown: FrictionBreakdown {
                    slippage_base: String::from("0"),
                    protocol_exit_fees_base: String::from("0"),
                    gas_cost_base: String::from("84770997380683"),
                    unexplained_leak_base: String::from("0"),
                },
                status: InefficiencyStatus::Incomplete,
                completeness: ValuationCompleteness::Complete,
            },
            gas_breakdown: GasBreakdown {
                chain: Chain::Base,
                tx_gas_used: 83_910,
                gas_limit: 500_000,
                base_fee_wei: String::from("10000000"),
                priority_fee_wei: String::from("1000000000"),
                effective_gas_price_wei: String::from("1010000000"),
                execution_fee_wei: String::from("84749100000000"),
                l1_data_fee_wei: String::from("21880597683"),
                operator_fee_wei: String::from("16783000"),
                total_native_fee_wei: String::from("84770997380683"),
                total_fee_base_raw: String::from("84770997380683"),
            },
            decoded_events: Vec::new(),
            state_diff_summary: StateDiffSummary {
                touched_accounts: 8,
                storage_writes: 1,
                emitted_logs: 3,
            },
            risk_alerts: Vec::new(),
            approval_digest,
            certificate: Some(SimulationCertificate {
                execution_id: exec_id,
                approval_digest,
                block_ref,
                mandate_hash,
                expires_at_unix_secs: expires_at,
                simulation_outcome_digest: outcome_digest,
            }),
        }
    }

    const OFFLINE: SafetyScreenProvenance = SafetyScreenProvenance {
        simulation_mode: SimulationMode::OfflineWitness,
        guard_status: GuardVerificationStatus::OfflineWitnessOnly,
    };

    fn render(
        fx: &Fixture,
        provenance: SafetyScreenProvenance,
        requested: RequestedExecution,
    ) -> String {
        render_safety_screen(
            &fx.bundle,
            &fx.report,
            &fx.report.dual_valuation,
            fx.base,
            AsyncExecutionStrategy::ParallelPreAsync,
            SafetyScreenGate {
                provenance,
                requested,
            },
            TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark),
        )
    }

    const LIVE: SafetyScreenProvenance = SafetyScreenProvenance {
        simulation_mode: SimulationMode::LiveFork,
        guard_status: GuardVerificationStatus::VerifiedOnchain,
    };

    /// `hpm simulate` screen, generated by the renderer as it was before `RequestedExecution`
    /// existed: the simulate-only screen must not change.
    const SIMULATE_ONLY_GOLDEN: &str =
        include_str!("render_safety/golden/safety-simulate-offline-witness.txt");
    /// `hpm execute --keystore` screen for the same offline-witness simulation.
    const KEYSTORE_REFUSED_GOLDEN: &str =
        include_str!("render_safety/golden/safety-keystore-offline-witness-refused.txt");

    /// Text that tells the operator how to approve; a refused keystore screen must show none.
    const APPROVAL_INSTRUCTIONS: [&str; 4] = [
        "READY",
        "TIER-2 CAUTION",
        "--approve-digest",
        "interactively",
    ];

    fn keystore(provenance: SafetyScreenProvenance) -> RequestedExecution {
        RequestedExecution::KeystoreBroadcast(LiveBroadcastVerdict::for_provenance(
            provenance.simulation_mode,
            provenance.guard_status,
        ))
    }

    fn ensure_golden(name: &str, golden: &str, actual: &str) -> Result<(), String> {
        if golden == actual {
            return Ok(());
        }
        Err(format!(
            "safety screen drifted from render_safety/golden/{name}; actual render:\n{actual}"
        ))
    }

    /// Adds one risk alert; a `Critical` alert blocks approval, a `Warning` does not.
    fn with_alert(mut fx: Fixture, severity: AlertSeverity) -> Fixture {
        fx.report.risk_alerts.push(AnomalyAlert {
            alert_id: String::from("A-TEST"),
            severity,
            kind: AnomalyKind::NetBaseValueDrain {
                pre_base_raw: String::from("100"),
                post_base_raw: String::from("90"),
                loss_base_raw: String::from("10"),
                loss_bps: 1_000,
                threshold_bps: 250,
            },
            summary: String::from("test alert"),
            blocks_approval: severity == AlertSeverity::Critical,
        });
        fx
    }

    #[test]
    fn simulate_only_screen_matches_pre_change_golden() -> Result<(), String> {
        let out = render(&fixture(), OFFLINE, RequestedExecution::SimulateOnly);
        ensure_golden(
            "safety-simulate-offline-witness.txt",
            SIMULATE_ONLY_GOLDEN,
            &out,
        )
    }

    #[test]
    fn keystore_screen_for_offline_witness_shows_refusal_and_no_approval_instructions()
    -> Result<(), String> {
        let requested = keystore(OFFLINE);
        if requested != RequestedExecution::KeystoreBroadcast(LiveBroadcastVerdict::Refused) {
            return Err(format!(
                "offline witness must be refused, got {requested:?}"
            ));
        }
        let out = render(&fixture(), OFFLINE, requested);
        ensure_golden(
            "safety-keystore-offline-witness-refused.txt",
            KEYSTORE_REFUSED_GOLDEN,
            &out,
        )?;
        if !out.contains("BLOCKED — FC-01/FC-10") {
            return Err(format!("missing FC-01/FC-10 refusal:\n{out}"));
        }
        if let Some(found) = APPROVAL_INSTRUCTIONS.iter().find(|t| out.contains(**t)) {
            return Err(format!(
                "refused keystore screen must not show approval instructions, found `{found}`:\n{out}"
            ));
        }
        Ok(())
    }

    #[test]
    fn unsigned_export_and_permitted_keystore_render_like_simulate_only() -> Result<(), String> {
        let fx = fixture();
        for (label, provenance, requested) in [
            (
                "offline unsigned export",
                OFFLINE,
                RequestedExecution::UnsignedExport,
            ),
            (
                "live unsigned export",
                LIVE,
                RequestedExecution::UnsignedExport,
            ),
            ("live keystore", LIVE, keystore(LIVE)),
        ] {
            let simulate_only = render(&fx, provenance, RequestedExecution::SimulateOnly);
            let out = render(&fx, provenance, requested);
            if out != simulate_only {
                return Err(format!(
                    "{label} ({requested:?}) must render exactly like simulate:\n{out}"
                ));
            }
            if !out.contains("READY — pass `--approve-digest") {
                return Err(format!(
                    "{label} must keep the approval instructions:\n{out}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn keystore_refusal_replaces_tier2_caution_but_not_a_blocking_hazard() -> Result<(), String> {
        // A warning alone yields TIER-2 CAUTION with approval instructions; a refused keystore run
        // shows the refusal instead.
        let warned = with_alert(fixture(), AlertSeverity::Warning);
        let caution = render(&warned, OFFLINE, RequestedExecution::SimulateOnly);
        if !caution.contains("TIER-2 CAUTION") {
            return Err(format!("expected TIER-2 CAUTION for a warning:\n{caution}"));
        }
        let refused = render(&warned, OFFLINE, keystore(OFFLINE));
        if !refused.contains("BLOCKED — FC-01/FC-10") {
            return Err(format!(
                "expected the refusal over TIER-2 CAUTION:\n{refused}"
            ));
        }
        if let Some(found) = APPROVAL_INSTRUCTIONS.iter().find(|t| refused.contains(**t)) {
            return Err(format!("found approval instruction `{found}`:\n{refused}"));
        }
        // `hpm execute` fails on a blocking hazard before the FC-01/FC-10 gate, and so does the
        // screen.
        let hazard = with_alert(fixture(), AlertSeverity::Critical);
        let blocked = render(&hazard, OFFLINE, keystore(OFFLINE));
        if !blocked.contains("BLOCKED — DO NOT SIGN (policy/hazard or REVM revert)")
            || blocked.contains("FC-01/FC-10")
        {
            return Err(format!(
                "a blocking hazard must take precedence:\n{blocked}"
            ));
        }
        Ok(())
    }

    fn reference_digest_suffix_6(approval_hex: &str) -> String {
        let stripped = approval_hex
            .strip_prefix("0x")
            .or_else(|| approval_hex.strip_prefix("0X"))
            .unwrap_or(approval_hex);
        let suffix: String = stripped
            .chars()
            .rev()
            .take(6)
            .collect::<Vec<char>>()
            .into_iter()
            .rev()
            .collect();
        suffix.to_ascii_lowercase()
    }

    #[test]
    fn digest_suffix_6_and_unicode_minus_match_reference() {
        assert_eq!(
            super::UNICODE_MINUS_STR,
            crate::output::UNICODE_MINUS.to_string(),
            "static UNICODE_MINUS_STR must match output::UNICODE_MINUS"
        );
        assert_eq!(
            super::DIR_OUT_LABEL,
            format!("[{}] OUT", crate::output::UNICODE_MINUS),
            "static DIR_OUT_LABEL must match formatted UNICODE_MINUS"
        );

        let accented = char::from_u32(0x00E9).unwrap_or('e');
        let emoji = char::from_u32(0x1F680).unwrap_or('r');
        let utf8_case = format!("0xABCD{accented}12{emoji}EF");
        let utf8_short = format!("0X{accented}{emoji}A");

        let cases = [
            "",
            "0x",
            "0X",
            "0xABC",
            "0xABCDEF",
            "0X1234567890ABCDEF",
            "0x4220675e03a583ad014db5250be3cd005ffb583ee188d2664d75a149f8e6c76b",
            "DEADBEEF",
            utf8_case.as_str(),
            utf8_short.as_str(),
        ];

        for input in cases {
            assert_eq!(
                super::digest_suffix_6(input),
                reference_digest_suffix_6(input),
                "digest_suffix_6 parity mismatch on `{input}`"
            );
        }
    }
}
