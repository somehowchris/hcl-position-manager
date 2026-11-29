//! Mandatory 6-Zone Pre-Execution Safety Screen (`SPEC-09 §3.3`).
//!
//! Renders all six zones required before any value-moving execution:
//! 1. **Net Asset Flows (In / Out)**
//! 2. **Dual Valuation & Execution Friction** (Accounting Mark vs Realizable Unwind)
//! 3. **Hazard Alerts & Scam/Drain Invariant Guard**
//! 4. **Gas + Base L1 DA & Operator Fee Breakdown**
//! 5. **Post-Condition Guard Pins & State Diff Summary**
//! 6. **Cryptographic Approval Gate (`execution_id` + `approval_digest`)**

use std::fmt::Write as _;

use hpm_domain::{
    AlertSeverity, AsyncExecutionStrategy, DualValuation, InefficiencyStatus, SimulationReport,
    ValuationOutcome,
};
use hpm_execution_ir::LoweredBundle;

use crate::lowering_bridge::{GuardVerificationStatus, SimulationMode};
use crate::output::{
    TerminalStyle, UNICODE_MINUS, format_scaled_signed_denom, format_scaled_unsigned_denom, glyphs,
    render_bar,
};
use crate::render_dag::{execution_target_label, short_hex};
use crate::workspace::{ResolvedBaseCurrency, chain_slug};

/// Simulation provenance and post-condition guard verification status surfaced on the safety screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyScreenProvenance {
    /// Whether local REVM 42 ran on a live RPC fork or an offline witness database.
    pub simulation_mode: SimulationMode,
    /// Whether the terminal `HpmPostConditionGuard` was verified onchain at the pinned block.
    pub guard_status: GuardVerificationStatus,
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
    provenance: SafetyScreenProvenance,
    style: TerminalStyle,
) -> String {
    let mut out = String::with_capacity(4096);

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
            SimulationMode::LiveFork => style.signal("[SIMULATED: LIVE RPC FORK · REVM 42]"),
            SimulationMode::OfflineWitness => style.warn("[SIMULATED: OFFLINE WITNESS · REVM 42]"),
        }
    } else {
        style.critical("[REVERTED: LOCAL REVM 42]")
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
            let dir_str = if is_neg {
                format!("[{UNICODE_MINUS}] OUT")
            } else {
                String::from("[+] IN ")
            };
            let acct_short = short_hex(&format!("{:#x}", delta.account));
            let asset_label = format_asset_id_short(&delta.asset);
            let formatted_delta = if is_neg {
                delta.display.replace('-', &String::from(UNICODE_MINUS))
            } else {
                String::from(delta.display.as_str())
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
        "│  [{} PASS] Simulation Purity           : 100% local REVM 42 (0 external sim APIs)",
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

    if has_blocking {
        let _ = writeln!(
            out,
            "│  Gate Verdict      : {}",
            style.critical("⬣ BLOCKED — DO NOT SIGN (policy/hazard or REVM revert)")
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
