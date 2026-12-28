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

use alloy_primitives::{Address, B256};
use hpm_domain::{
    AlertSeverity, AssetId, AssetKind, AsyncExecutionStrategy, Chain, DualValuation,
    InefficiencyStatus, SimulationReport, ValuationOutcome,
};
use hpm_execution_ir::LoweredBundle;

use crate::lowering_bridge::{GuardVerificationStatus, LiveBroadcastVerdict, SimulationMode};
use crate::output::{
    TerminalStyle, glyphs, push_bar, push_scaled_signed_denom, push_scaled_unsigned_denom,
};
use crate::render_dag::execution_target_label;
use crate::workspace::{ResolvedBaseCurrency, chain_slug};

/// Static UTF-8 minus sign (`U+2212`) matching [`crate::output::UNICODE_MINUS`] without per-row
/// heap allocation.
const UNICODE_MINUS_STR: &str = "−";
#[cfg(test)]
const DIR_OUT_LABEL: &str = "[−] OUT";
const DIR_OUT_ROW_PREFIX: &str = "│  [−] OUT  ";
const DIR_IN_ROW_PREFIX: &str = "│  [+] IN   ";
const PADDING_SPACES_27: &str = "                           ";

#[inline]
const fn hex_nibble(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0'.saturating_add(nibble)
    } else {
        b'a'.saturating_add(nibble.saturating_sub(10))
    }
}

#[inline]
fn push_short_hex_bytes(out: &mut String, bytes: &[u8]) {
    let mut buf = [0u8; 19];
    buf[0] = b'0';
    buf[1] = b'x';
    for (idx, &byte) in bytes.get(0..4).unwrap_or(&[]).iter().enumerate() {
        let pos = 2usize.saturating_add(idx.saturating_mul(2));
        if let Some(hi) = buf.get_mut(pos) {
            *hi = hex_nibble(byte >> 4);
        }
        if let Some(lo) = buf.get_mut(pos.saturating_add(1)) {
            *lo = hex_nibble(byte & 0x0F);
        }
    }
    // UTF-8 encoding of '…' (U+2026) is [0xE2, 0x80, 0xA6].
    buf[10] = 0xE2;
    buf[11] = 0x80;
    buf[12] = 0xA6;
    let tail_start = bytes.len().saturating_sub(3);
    for (idx, &byte) in bytes.get(tail_start..).unwrap_or(&[]).iter().enumerate() {
        let pos = 13usize.saturating_add(idx.saturating_mul(2));
        if let Some(hi) = buf.get_mut(pos) {
            *hi = hex_nibble(byte >> 4);
        }
        if let Some(lo) = buf.get_mut(pos.saturating_add(1)) {
            *lo = hex_nibble(byte & 0x0F);
        }
    }
    if let Ok(short) = core::str::from_utf8(&buf) {
        out.push_str(short);
    }
}

#[inline]
fn push_short_b256_hex(out: &mut String, hash: B256) {
    push_short_hex_bytes(out, hash.as_slice());
}

#[inline]
fn push_short_address_hex(out: &mut String, addr: Address) {
    push_short_hex_bytes(out, addr.as_slice());
}

#[inline]
fn format_b256_lower_hex_stack(hash: B256) -> [u8; 66] {
    let mut buf = [0u8; 66];
    buf[0] = b'0';
    buf[1] = b'x';
    for (idx, &byte) in hash.as_slice().iter().enumerate() {
        let pos = 2usize.saturating_add(idx.saturating_mul(2));
        if let Some(hi) = buf.get_mut(pos) {
            *hi = hex_nibble(byte >> 4);
        }
        if let Some(lo) = buf.get_mut(pos.saturating_add(1)) {
            *lo = hex_nibble(byte & 0x0F);
        }
    }
    buf
}

#[inline]
fn push_u64(out: &mut String, mut value: u64) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut cursor = buf.len();
    while value > 0 {
        cursor = cursor.saturating_sub(1);
        let digit = u8::try_from(value % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(cursor) {
            *slot = b'0'.saturating_add(digit);
        }
        value /= 10;
    }
    if let Some(slice) = buf.get(cursor..)
        && let Ok(digits) = core::str::from_utf8(slice)
    {
        out.push_str(digits);
    }
}

#[inline]
const fn chain_slug_col11(chain: Chain) -> &'static str {
    match chain {
        Chain::EthereumMainnet => "mainnet    ",
        Chain::Base => "base       ",
        Chain::Optimism => "optimism   ",
        Chain::ArbitrumOne => "arbitrum   ",
    }
}

#[inline]
fn push_asset_id_short_col27(out: &mut String, asset: &AssetId) {
    let slug = chain_slug(asset.chain);
    out.push_str(slug);
    let char_len = match asset.kind {
        AssetKind::Native => {
            out.push_str(":NATIVE");
            slug.len().saturating_add(7)
        }
        AssetKind::Erc20(addr) => {
            out.push(':');
            push_short_address_hex(out, addr);
            slug.len().saturating_add(18)
        }
    };
    let pad_with_sep = 26usize.saturating_sub(char_len).saturating_add(1);
    if let Some(spaces) = PADDING_SPACES_27.get(..pad_with_sep) {
        out.push_str(spaces);
    } else {
        for _ in 0..pad_with_sep {
            out.push(' ');
        }
    }
}

#[inline]
fn push_delta_display_replacing_minus(out: &mut String, display: &str) {
    let mut first = true;
    for part in display.split('-') {
        if !first {
            out.push_str(UNICODE_MINUS_STR);
        }
        first = false;
        out.push_str(part);
    }
}

fn estimate_safety_screen_capacity(report: &SimulationReport) -> usize {
    let mut cap = 3_584usize;
    for delta in &report.token_deltas {
        cap = cap
            .saturating_add(96)
            .saturating_add(delta.display.len().saturating_mul(3));
    }
    if let Some(ref rev) = report.revert_reason {
        cap = cap.saturating_add(96).saturating_add(rev.reason.len());
    }
    for alert in &report.risk_alerts {
        cap = cap
            .saturating_add(64)
            .saturating_add(alert.alert_id.len())
            .saturating_add(alert.summary.len());
    }
    cap
}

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
    let mut out = String::with_capacity(estimate_safety_screen_capacity(report));
    let provenance = gate.provenance;

    let exec_buf = format_b256_lower_hex_stack(bundle.compute_execution_id().0);
    let exec_hex = core::str::from_utf8(&exec_buf).unwrap_or("");
    let approval_buf = format_b256_lower_hex_stack(report.approval_digest);
    let approval_hex = core::str::from_utf8(&approval_buf).unwrap_or("");
    let suffix_6 = approval_hex.get(60..66).unwrap_or("");
    let has_blocking = !report.success
        || report.certificate.is_none()
        || report.risk_alerts.iter().any(|a| a.blocks_approval);
    let has_warning = report
        .risk_alerts
        .iter()
        .any(|a| a.severity == AlertSeverity::Warning);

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

    out.push_str("╭─ HPM PRE-EXECUTION SAFETY GATE ──────────────────────────────────── ");
    if report.success {
        match provenance.simulation_mode {
            SimulationMode::LiveFork => {
                style.push_signal(&mut out, "[SIMULATED: LIVE RPC FORK · REVM 43]");
            }
            SimulationMode::OfflineWitness => {
                style.push_warn(&mut out, "[SIMULATED: OFFLINE WITNESS · REVM 43]");
            }
        }
    } else {
        style.push_critical(&mut out, "[REVERTED: LOCAL REVM 43]");
    }
    out.push_str(" ─╮\n│ Plan: ");
    push_short_b256_hex(&mut out, report.plan_id.0);
    out.push_str(" │ Bundle: B");
    push_u64(&mut out, u64::from(bundle.bundle_id));
    out.push_str(" (wave ");
    push_u64(&mut out, u64::from(bundle.wave));
    out.push_str(") │ Backend: ");
    out.push_str(execution_target_label(bundle.target));
    out.push_str(" │ Async: ");
    out.push_str(strategy_str);
    out.push_str("\n│ Pin: ");
    out.push_str(chain_slug(report.block_ref.chain));
    out.push_str(" #");
    push_u64(&mut out, report.block_ref.number);
    out.push_str(" (");
    push_short_b256_hex(&mut out, report.block_ref.hash);
    out.push_str(") │ Base Currency: ");
    out.push_str(base.symbol);
    out.push_str(" (");
    push_u64(&mut out, u64::from(base.decimals));
    out.push_str(" dec)\n│ Mode: ");
    out.push_str(mode_label);
    out.push_str(" │ Guard Status: ");
    out.push_str(guard_label);
    out.push('\n');

    // ── ZONE 1: NET ASSET FLOWS ─────────────────────────────────────────────
    out.push_str(
        "├─ 1. NET ASSET FLOWS (IN / OUT) ──────────────────────────────────────────────────────────┤\n",
    );
    if report.token_deltas.is_empty() {
        out.push_str("│  ");
        out.push_str(glyphs::IDLE);
        out.push_str(" No net ERC-20 / native asset deltas recorded beyond gas.\n");
    } else {
        out.push_str("│  DIR      CHAIN      ACCOUNT          ASSET                      DELTA\n");
        for delta in &report.token_deltas {
            let is_neg = delta.delta_raw_signed.trim().starts_with('-');
            out.push_str(if is_neg {
                DIR_OUT_ROW_PREFIX
            } else {
                DIR_IN_ROW_PREFIX
            });
            out.push_str(chain_slug_col11(delta.asset.chain));
            push_short_address_hex(&mut out, delta.account);
            out.push(' ');
            push_asset_id_short_col27(&mut out, &delta.asset);
            if is_neg && delta.display.contains('-') {
                push_delta_display_replacing_minus(&mut out, delta.display.as_str());
            } else {
                out.push_str(delta.display.as_str());
            }
            out.push('\n');
        }
    }

    // ── ZONE 2: DUAL VALUATION & EXECUTION FRICTION ─────────────────────────
    out.push_str("├─ 2. DUAL VALUATION & EXECUTION FRICTION (BASE: ");
    out.push_str(base.symbol);
    out.push_str(") ──────────────────────────────────┤\n│  Onchain Accounting Mark Value   : ");
    if let Some(raw) = dual_valuation.onchain_mark_base.as_deref() {
        push_scaled_unsigned_denom(&mut out, raw, base.decimals, base.symbol);
    } else {
        out.push_str(glyphs::INCOMPLETE);
        out.push_str(" (");
        out.push_str(outcome_label(dual_valuation.mark_outcome));
        out.push(')');
    }
    out.push_str("\n│  Realizable Swap Unwind Value    : ");
    if let Some(raw) = dual_valuation.swap_realizable_base.as_deref() {
        push_scaled_unsigned_denom(&mut out, raw, base.decimals, base.symbol);
    } else {
        out.push_str(glyphs::INCOMPLETE);
        out.push_str(" (");
        out.push_str(outcome_label(dual_valuation.unwind_outcome));
        out.push(')');
    }
    out.push_str("\n│  ▸ Accounting vs Unwind Spread   : ");
    if let Some(raw) = dual_valuation.inefficiency_gap_base.as_deref() {
        push_scaled_signed_denom(&mut out, raw, base.decimals, base.symbol);
    } else {
        out.push_str(glyphs::INCOMPLETE);
        out.push_str(" unavailable");
    }
    let spread_bps = dual_valuation.inefficiency_gap_bps.unwrap_or(0);
    out.push_str(" (");
    push_u64(&mut out, u64::from(spread_bps));
    out.push_str(" bps) ");
    push_bar(&mut out, spread_bps.min(500), 500, 16);
    out.push(' ');
    push_inefficiency_status_tag(&mut out, dual_valuation.status, style);
    let fb = &dual_valuation.friction_breakdown;
    out.push_str("\n│  ▸ Friction Breakdown            : slippage=");
    push_scaled_unsigned_denom(&mut out, &fb.slippage_base, base.decimals, base.symbol);
    out.push_str(" · exit_fee=");
    push_scaled_unsigned_denom(
        &mut out,
        &fb.protocol_exit_fees_base,
        base.decimals,
        base.symbol,
    );
    out.push_str(" · gas=");
    push_scaled_unsigned_denom(&mut out, &fb.gas_cost_base, base.decimals, base.symbol);
    out.push_str(" · leak=");
    push_scaled_unsigned_denom(
        &mut out,
        &fb.unexplained_leak_base,
        base.decimals,
        base.symbol,
    );
    out.push('\n');

    // ── ZONE 3: HAZARD ALERTS & SCAM/DRAIN INVARIANT GUARD ──────────────────
    out.push_str(
        "├─ 3. HAZARD ALERTS & SCAM/DRAIN INVARIANT GUARD ──────────────────────────────────────────┤\n│  [",
    );
    out.push_str(glyphs::PASS);
    out.push_str(
        " PASS] Simulation Purity           : 100% local REVM 43 (0 external sim APIs)\n│  [",
    );
    out.push_str(glyphs::PASS);
    out.push_str(" PASS] Codehash Pin Manifest       : ");
    push_u64(
        &mut out,
        u64::try_from(bundle.sealed_code_pins.len()).unwrap_or(u64::MAX),
    );
    out.push_str(" verified codehash pin(s) sealed in bundle\n");
    if let Some(ref rev) = report.revert_reason {
        out.push_str("│  ");
        style.push_critical_start(&mut out);
        out.push('[');
        out.push_str(glyphs::FAIL);
        out.push_str(" REVERT] EVM Execution Reverted @ ");
        push_short_address_hex(&mut out, rev.target);
        out.push_str(": ");
        out.push_str(&rev.reason);
        style.push_reset(&mut out);
        out.push('\n');
    }
    if report.risk_alerts.is_empty() {
        out.push_str("│  [");
        out.push_str(glyphs::PASS);
        out.push_str(
            " PASS] Hazard & Drain Invariants   : 0 alerts (drain cap, approvals, recipients clean)\n",
        );
    } else {
        for alert in &report.risk_alerts {
            out.push_str("│  ");
            match alert.severity {
                AlertSeverity::Info => {
                    out.push('[');
                    out.push_str(glyphs::PASS);
                    out.push_str(" INFO] ");
                    out.push_str(&alert.alert_id);
                    out.push_str(": ");
                    out.push_str(&alert.summary);
                }
                AlertSeverity::Warning => {
                    style.push_warn_start(&mut out);
                    out.push('[');
                    out.push_str(glyphs::WARN);
                    out.push_str(" WARN] ");
                    out.push_str(&alert.alert_id);
                    out.push_str(": ");
                    out.push_str(&alert.summary);
                    style.push_reset(&mut out);
                }
                AlertSeverity::Critical => {
                    style.push_critical_start(&mut out);
                    out.push('[');
                    out.push_str(glyphs::HAZARD);
                    out.push_str(" CRITICAL DO NOT SIGN] ");
                    out.push_str(&alert.alert_id);
                    out.push_str(": ");
                    out.push_str(&alert.summary);
                    style.push_reset(&mut out);
                }
            }
            out.push('\n');
        }
    }

    // ── ZONE 4: GAS + BASE L1 DA & OPERATOR FEE BREAKDOWN ───────────────────
    out.push_str(
        "├─ 4. GAS + BASE L1 DA & OPERATOR FEE BREAKDOWN ───────────────────────────────────────────┤\n",
    );
    let gas = &report.gas_breakdown;
    out.push_str("│  Execution Gas Used : ");
    push_u64(&mut out, gas.tx_gas_used);
    out.push_str(" / ");
    push_u64(&mut out, gas.gas_limit);
    out.push_str(" limit (base_fee=");
    out.push_str(&gas.base_fee_wei);
    out.push_str(" wei · prio=");
    out.push_str(&gas.priority_fee_wei);
    out.push_str(" wei · eff=");
    out.push_str(&gas.effective_gas_price_wei);
    out.push_str(" wei)\n│  Native Fee Split   : exec=");
    out.push_str(&gas.execution_fee_wei);
    out.push_str(" wei · Base L1 DA=");
    out.push_str(&gas.l1_data_fee_wei);
    out.push_str(" wei · Jovian op=");
    out.push_str(&gas.operator_fee_wei);
    out.push_str(" wei\n│  Total Fee          : ");
    out.push_str(&gas.total_native_fee_wei);
    out.push_str(" wei (");
    push_scaled_unsigned_denom(
        &mut out,
        &gas.total_fee_base_raw,
        base.decimals,
        base.symbol,
    );
    out.push_str(")\n");

    // ── ZONE 5: POST-CONDITION GUARD PINS & STATE DIFF ──────────────────────
    out.push_str(
        "├─ 5. POST-CONDITION GUARD PINS & STATE DIFF SUMMARY ──────────────────────────────────────┤\n",
    );
    if let Some(ref pc) = bundle.postcondition_commitment {
        let guard_badge = match provenance.guard_status {
            GuardVerificationStatus::VerifiedOnchain => "VERIFIED ONCHAIN",
            GuardVerificationStatus::OfflineWitnessOnly => {
                "OFFLINE WITNESS ONLY (--keystore broadcast blocked)"
            }
        };
        out.push_str("│  ");
        out.push_str(glyphs::PASS);
        out.push_str(" Guard Contract : ");
        // Preserves exact EIP-55 checksummed formatting via `Address::Display`.
        let _ = write!(out, "{}", pc.guard_address);
        out.push_str(" (terminal call index #");
        push_u64(&mut out, u64::from(pc.mandatory_guard_call_index));
        out.push_str(" · ");
        out.push_str(guard_badge);
        out.push_str(")\n│  ");
        out.push_str(glyphs::PASS);
        out.push_str(" Checks Digest  : ");
        push_short_b256_hex(&mut out, pc.checks_digest);
        out.push_str(" (min_out=");
        push_u64(&mut out, u64::from(pc.min_output_check_count));
        out.push_str(" · health=");
        push_u64(&mut out, u64::from(pc.health_check_count));
        out.push_str(" · codehash_pins=");
        push_u64(&mut out, u64::from(pc.codehash_pin_count));
        out.push_str(")\n");
    } else {
        out.push_str("│  ");
        out.push_str(glyphs::WARN);
        out.push_str(" Guard Contract : (read-only / no terminal guard commitment)\n");
    }
    let sd = &report.state_diff_summary;
    out.push_str("│  State Diff        : ");
    push_u64(&mut out, u64::from(sd.touched_accounts));
    out.push_str(" touched account(s) · ");
    push_u64(&mut out, u64::from(sd.storage_writes));
    out.push_str(" storage write(s) · ");
    push_u64(&mut out, u64::from(sd.emitted_logs));
    out.push_str(" emitted log(s) · ");
    push_u64(
        &mut out,
        u64::try_from(report.approval_deltas.len()).unwrap_or(u64::MAX),
    );
    out.push_str(" approval delta(s)\n");

    // ── ZONE 6: CRYPTOGRAPHIC APPROVAL GATE ─────────────────────────────────
    out.push_str(
        "├─ 6. CRYPTOGRAPHIC APPROVAL GATE (EXPLICIT CONFIRMATION REQUIRED) ────────────────────────┤\n│  ExecutionId       : ",
    );
    out.push_str(exec_hex);
    out.push_str(" (lowered bytes == simulated bytes)\n│  Approval Digest   : ");
    out.push_str(approval_hex);
    out.push('\n');
    out.push_str("│  Certificate       : ");
    if let Some(ref cert) = report.certificate {
        out.push_str(glyphs::PASS);
        out.push_str(" CERTIFIED (expires_at_unix_secs=");
        push_u64(&mut out, cert.expires_at_unix_secs);
        out.push_str(")\n");
    } else {
        style.push_critical(
            &mut out,
            "⬣ NONE — SIMULATION NOT CERTIFIED (SIGNING DISABLED)",
        );
        out.push('\n');
    }

    // Same order as `hpm execute`: revert / blocking alert / missing certificate first, then the
    // `FC-01` / `FC-10` keystore refusal, which also beats TIER-2 CAUTION (no approval instructions
    // for a run that will be refused anyway).
    out.push_str("│  Gate Verdict      : ");
    if has_blocking {
        style.push_critical(
            &mut out,
            "⬣ BLOCKED — DO NOT SIGN (policy/hazard or REVM revert)",
        );
        out.push('\n');
    } else if gate.requested == RequestedExecution::KeystoreBroadcast(LiveBroadcastVerdict::Refused)
    {
        style.push_critical(
            &mut out,
            "⬣ BLOCKED — FC-01/FC-10: `--keystore` live broadcast refused for this simulation — DO NOT SIGN",
        );
        out.push_str("\n│  Live Broadcast    : requires a live RPC fork simulation (`--rpc-url`) AND an HpmPostConditionGuard verified onchain (`--guard-address`); `--unsigned-out` exports for offline signing\n");
    } else if has_warning {
        out.push_str(glyphs::WARN);
        out.push_str(" TIER-2 CAUTION — requires explicit `--approve-digest ");
        out.push_str(approval_hex);
        out.push_str("` (or suffix `");
        out.push_str(suffix_6);
        out.push_str("`)\n");
    } else {
        out.push_str(glyphs::PASS);
        out.push_str(" READY — pass `--approve-digest ");
        out.push_str(approval_hex);
        out.push_str("` (or type `");
        out.push_str(suffix_6);
        out.push_str("` interactively)\n");
    }

    out.push_str(
        "╰──────────────────────────────────────────────────────────────────────────────────────────╯\n",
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

fn push_inefficiency_status_tag(
    out: &mut String,
    status: InefficiencyStatus,
    style: TerminalStyle,
) {
    match status {
        InefficiencyStatus::Nominal => {
            out.push_str(glyphs::PASS);
            out.push_str(" NOMINAL");
        }
        InefficiencyStatus::ElevatedFriction => {
            style.push_warn_start(out);
            out.push_str(glyphs::WARN);
            out.push_str(" ELEVATED_FRICTION");
            style.push_reset(out);
        }
        InefficiencyStatus::HighIlliquidity => {
            style.push_warn_start(out);
            out.push_str(glyphs::WARN);
            out.push_str(" HIGH_ILLIQUIDITY");
            style.push_reset(out);
        }
        InefficiencyStatus::CriticalAnomalyOrTrap => {
            style.push_critical_start(out);
            out.push_str(glyphs::HAZARD);
            out.push_str(" CRITICAL_TRAP DO NOT SIGN");
            style.push_reset(out);
        }
        InefficiencyStatus::Incomplete => {
            out.push_str(glyphs::INCOMPLETE);
            out.push_str(" INCOMPLETE");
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

    fn rich_fixture() -> Fixture {
        use hpm_domain::{DecodedRevert, TokenDeltaDto};

        let mut fx = fixture();
        fx.bundle.postcondition_commitment = Some(PostConditionCommitment {
            guard_address: address!("0xcA11bde05977b3631167028862bE2a173976CA11"),
            mandatory_guard_call_index: 7,
            checks_digest: B256::repeat_byte(0xab),
            min_output_check_count: 3,
            health_check_count: 2,
            codehash_pin_count: 4,
        });
        fx.report.token_deltas = vec![
            TokenDeltaDto {
                asset: AssetId::native(Chain::Base),
                account: address!("0x1111111111111111111111111111111111111111"),
                delta_raw_signed: String::from(" -1000000000000000000"),
                display: String::from("-1.00 ETH (fee-adjusted)"),
            },
            TokenDeltaDto {
                asset: AssetId::erc20(
                    Chain::EthereumMainnet,
                    address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
                ),
                account: address!("0x2222222222222222222222222222222222222222"),
                delta_raw_signed: String::from("+2500000000"),
                display: String::from("+2,500 USDC"),
            },
            TokenDeltaDto {
                asset: AssetId::erc20(
                    Chain::Optimism,
                    address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
                ),
                account: address!("0x3333333333333333333333333333333333333333"),
                delta_raw_signed: String::from("-500000"),
                display: String::from("--500-USDC-€"),
            },
            TokenDeltaDto {
                asset: AssetId::erc20(
                    Chain::ArbitrumOne,
                    address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
                ),
                account: address!("0x4444444444444444444444444444444444444444"),
                delta_raw_signed: String::from("0"),
                display: String::from("0.00 USDC"),
            },
        ];
        fx.report.dual_valuation.swap_realizable_base = Some(String::from("99500000000000000000"));
        fx.report.dual_valuation.inefficiency_gap_base = Some(String::from("-499915000000000000"));
        fx.report.dual_valuation.inefficiency_gap_bps = Some(50);
        fx.report.revert_reason = Some(DecodedRevert {
            target: address!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            selector: None,
            reason: String::from("SlippageExceeded(min=100, got=90)"),
            raw_data_hex: String::from("0x"),
            source_span: None,
        });
        let sample_kind = || AnomalyKind::NetBaseValueDrain {
            pre_base_raw: String::from("100"),
            post_base_raw: String::from("90"),
            loss_base_raw: String::from("10"),
            loss_bps: 1_000,
            threshold_bps: 250,
        };
        fx.report.risk_alerts = vec![
            AnomalyAlert {
                alert_id: String::from("A-INFO"),
                severity: AlertSeverity::Info,
                kind: sample_kind(),
                summary: String::from("informational note"),
                blocks_approval: false,
            },
            AnomalyAlert {
                alert_id: String::from("A-WARN"),
                severity: AlertSeverity::Warning,
                kind: sample_kind(),
                summary: String::from("caution note"),
                blocks_approval: false,
            },
            AnomalyAlert {
                alert_id: String::from("A-CRIT"),
                severity: AlertSeverity::Critical,
                kind: sample_kind(),
                summary: String::from("critical drain alert"),
                blocks_approval: true,
            },
        ];
        fx
    }

    #[test]
    fn safety_screen_streaming_covers_all_zones_chains_colors_and_edge_cases() -> Result<(), String>
    {
        let mut fx = rich_fixture();

        for status in [
            InefficiencyStatus::Nominal,
            InefficiencyStatus::ElevatedFriction,
            InefficiencyStatus::HighIlliquidity,
            InefficiencyStatus::CriticalAnomalyOrTrap,
            InefficiencyStatus::Incomplete,
        ] {
            fx.report.dual_valuation.status = status;
            for color_mode in [ColorMode::Never, ColorMode::Always] {
                let style = TerminalStyle::resolve(color_mode, CliTheme::GlacierDark);
                let out = render_safety_screen(
                    &fx.bundle,
                    &fx.report,
                    &fx.report.dual_valuation,
                    fx.base,
                    AsyncExecutionStrategy::SequentialSourceFirst,
                    SafetyScreenGate {
                        provenance: LIVE,
                        requested: RequestedExecution::SimulateOnly,
                    },
                    style,
                );
                // Verify EIP-55 checksum casing on guard_address is preserved verbatim.
                if !out.contains("0xcA11bde05977b3631167028862bE2a173976CA11") {
                    return Err(format!("EIP-55 guard address missing:\n{out}"));
                }
                // Verify exact Zone 1 alignment & minus-sign replacement.
                if !out.contains("│  [−] OUT  base       0x11111111…111111 base:NATIVE                −1.00 ETH (fee−adjusted)") {
                    return Err(format!("Zone 1 Base native row mismatch:\n{out}"));
                }
                if !out.contains("│  [+] IN   mainnet    0x22222222…222222 mainnet:0xa0b86991…06eb48  +2,500 USDC") {
                    return Err(format!("Zone 1 Mainnet ERC20 row mismatch:\n{out}"));
                }
                if !out.contains("│  [−] OUT  optimism   0x33333333…333333 optimism:0x0b2c639c…97ff85 −−500−USDC−€") {
                    return Err(format!("Zone 1 Optimism multi-hyphen Unicode row mismatch:\n{out}"));
                }
                if !out.contains(
                    "│  [+] IN   arbitrum   0x44444444…444444 arbitrum:0xaf88d065…8e5831 0.00 USDC",
                ) {
                    return Err(format!("Zone 1 Arbitrum row mismatch:\n{out}"));
                }
                // Verify ANSI escapes appear iff ColorMode::Always.
                let has_ansi = out.contains("\x1b[");
                if has_ansi != (color_mode == ColorMode::Always) {
                    return Err(format!(
                        "ANSI presence mismatch for color_mode={color_mode:?} status={status:?}"
                    ));
                }
            }
        }
        Ok(())
    }
}
