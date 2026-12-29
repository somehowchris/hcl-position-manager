//! ASCII / Unicode Flow DAG & Optimization Telemetry Renderer (`SPEC-09 §3.2 #4 & §3.3`).
//!
//! Renders multi-position waves, atomic bundles (`⟦ ⟧`), member flow nodes, typed dependency edges
//! (`─▶`, `┊`), cross-chain `AsyncBoundary` pause barriers (`════`), convex routing splits, and
//! optimization telemetry cleanly for both 80-col and 120-col terminals (100% readable under
//! `NO_COLOR`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hpm_domain::{
    AsyncBoundary, AsyncExecutionStrategy, AtomicBundle, DependencyKind, ExecutionTarget, FlowEdge,
    FlowNode, FlowNodeKind, MakinaDialect, NodeStateDto, PlanResponse,
};
use hpm_routing::RoutingResult;

use crate::output::{TerminalStyle, glyphs};
use crate::workspace::chain_slug;

enum NodeLookup<'a> {
    Dense(Vec<Option<&'a FlowNode>>),
    Sparse(BTreeMap<u32, &'a FlowNode>),
}

impl<'a> NodeLookup<'a> {
    fn build(nodes: &'a [FlowNode]) -> Self {
        let max_idx = nodes.iter().map(|n| n.idx.0).max().unwrap_or(0);
        let dense_len = usize::try_from(max_idx).ok().and_then(|m| m.checked_add(1));
        if let Some(len) = dense_len
            && len <= nodes.len().saturating_mul(2).saturating_add(64)
        {
            let mut table = vec![None; len];
            for node in nodes {
                if let Ok(idx) = usize::try_from(node.idx.0)
                    && let Some(slot) = table.get_mut(idx)
                {
                    *slot = Some(node);
                }
            }
            return Self::Dense(table);
        }
        let mut map = BTreeMap::new();
        for node in nodes {
            map.insert(node.idx.0, node);
        }
        Self::Sparse(map)
    }

    #[inline]
    fn get(&self, id: u32) -> Option<&'a FlowNode> {
        match self {
            Self::Dense(table) => usize::try_from(id)
                .ok()
                .and_then(|idx| table.get(idx).copied().flatten()),
            Self::Sparse(map) => map.get(&id).copied(),
        }
    }
}

#[inline]
const fn hex_nibble(n: u8) -> u8 {
    if n < 10 {
        b'0'.saturating_add(n)
    } else {
        b'a'.saturating_add(n.saturating_sub(10))
    }
}

#[inline]
fn write_short_b256_hex(out: &mut String, hash: alloy_primitives::B256) {
    let b = hash.as_slice();
    let mut buf = [0u8; 19];
    buf[0] = b'0';
    buf[1] = b'x';
    for (i, &byte) in b.get(0..4).unwrap_or(&[]).iter().enumerate() {
        let pos = 2usize.saturating_add(i.saturating_mul(2));
        if let Some(hi) = buf.get_mut(pos) {
            *hi = hex_nibble(byte >> 4);
        }
        if let Some(lo) = buf.get_mut(pos.saturating_add(1)) {
            *lo = hex_nibble(byte & 0x0f);
        }
    }
    // UTF-8 encoding of '…' (U+2026) is [0xE2, 0x80, 0xA6].
    buf[10] = 0xE2;
    buf[11] = 0x80;
    buf[12] = 0xA6;
    for (i, &byte) in b.get(29..32).unwrap_or(&[]).iter().enumerate() {
        let pos = 13usize.saturating_add(i.saturating_mul(2));
        if let Some(hi) = buf.get_mut(pos) {
            *hi = hex_nibble(byte >> 4);
        }
        if let Some(lo) = buf.get_mut(pos.saturating_add(1)) {
            *lo = hex_nibble(byte & 0x0f);
        }
    }
    if let Ok(s) = core::str::from_utf8(&buf) {
        out.push_str(s);
    }
}

#[inline]
fn push_signal_start(out: &mut String, style: TerminalStyle) {
    if style.is_color_enabled() {
        out.push_str("\x1b[96m");
    }
}

#[inline]
fn push_warn_start(out: &mut String, style: TerminalStyle) {
    if style.is_color_enabled() {
        out.push_str("\x1b[33m");
    }
}

#[inline]
fn push_style_reset(out: &mut String, style: TerminalStyle) {
    if style.is_color_enabled() {
        out.push_str("\x1b[0m");
    }
}

/// Renders a complete [`PlanResponse`] (plus optional 5-stage convex [`RoutingResult`]) into a
/// Glacier Ledger ASCII/Unicode Flow DAG report.
#[must_use]
pub fn render_plan_dag(
    plan: &PlanResponse,
    route: Option<&RoutingResult>,
    style: TerminalStyle,
) -> String {
    let est_cap = 2048usize
        .saturating_add(plan.dag.nodes.len().saturating_mul(144))
        .saturating_add(plan.dag.atomic_bundles.len().saturating_mul(280))
        .saturating_add(plan.dag.async_boundaries.len().saturating_mul(320));
    let mut out = String::with_capacity(est_cap);
    let strategy_label = match plan.async_strategy {
        AsyncExecutionStrategy::ParallelPreAsync => "parallel_pre_async (DEFAULT)",
        AsyncExecutionStrategy::SequentialSourceFirst => "sequential_source_first",
    };

    out.push_str("╭─ ");
    push_signal_start(&mut out, style);
    out.push_str("HPM FLOW EXECUTION DAG");
    push_style_reset(&mut out, style);
    out.push_str(" ───────────────────────────────────────────────╮\n");

    out.push_str("│ Plan: ");
    write_short_b256_hex(&mut out, plan.plan_id.0);
    let (approval_glyph, approval_text) = if plan.can_approve {
        (glyphs::PASS, "READY")
    } else {
        (glyphs::PAUSED, "SIMULATION REQUIRED")
    };
    let _ = writeln!(
        out,
        " │ Strategy: {strategy_label} │ Approval: {approval_glyph} {approval_text} │",
    );

    // Optimization telemetry summary
    let opt = &plan.optimization_summary;
    out.push_str(
        "├─ OPTIMIZATION TELEMETRY (5-PASS COMPILER) ───────────────────────────────────────────┤\n",
    );
    let _ = writeln!(
        out,
        "│  {} Pooled RPC reads: {}   │ Coalesced approvals: {}   │ Merged swaps: {}",
        glyphs::PASS,
        opt.pooled_reads_count,
        opt.coalesced_approvals_count,
        opt.merged_swap_groups,
    );
    let _ = writeln!(
        out,
        "│  {} Netted flows: {}       │ Eliminated bridges: {}    │ Est. gas saved: {} units",
        glyphs::PASS,
        opt.netted_flows.len(),
        opt.eliminated_bridges_count,
        opt.estimated_gas_saved_units,
    );

    let nodes_by_idx = NodeLookup::build(&plan.dag.nodes);

    let _ = writeln!(
        out,
        "├─ FLOW GRAPH TOPOLOGY ({} nodes · {} edges · {} atomic bundles · {} async boundaries) ─┤",
        plan.dag.nodes.len(),
        plan.dag.edges.len(),
        plan.dag.atomic_bundles.len(),
        plan.dag.async_boundaries.len(),
    );

    if plan.dag.atomic_bundles.is_empty() {
        render_unbundled_nodes(&mut out, &plan.dag.nodes, style);
    } else {
        render_waves_section(
            &mut out,
            &plan.dag.atomic_bundles,
            &plan.dag.async_boundaries,
            &nodes_by_idx,
            strategy_label,
            style,
        );
    }

    if !plan.dag.edges.is_empty() {
        render_edges_section(&mut out, &plan.dag.edges, &nodes_by_idx);
    }

    if let Some(routing) = route {
        render_convex_route_section(&mut out, routing, style);
    }

    out.push_str(
        "╰──────────────────────────────────────────────────────────────────────────────────────╯\n",
    );
    out
}

fn render_wave_header(out: &mut String, wave: u16, strategy_label: &str, style: TerminalStyle) {
    out.push_str("│  ");
    push_signal_start(out, style);
    if wave == 0 {
        let _ = write!(out, "WAVE 0 — PRE-ASYNC ({strategy_label})");
    } else {
        let _ = write!(
            out,
            "WAVE {wave} — POST-ASYNC (REQUIRES FRESH RE-SIMULATION & RE-APPROVAL)"
        );
    }
    push_style_reset(out, style);
    out.push('\n');
}

fn build_wave_buckets<'a, T>(
    items: &'a [T],
    wave_slots: usize,
    wave_of: impl Fn(&T) -> usize,
) -> (Vec<usize>, Vec<Option<&'a T>>) {
    let mut offsets = vec![0usize; wave_slots.saturating_add(1)];
    if items.is_empty() {
        return (offsets, Vec::new());
    }
    let mut counts = vec![0usize; wave_slots];
    let mut total_in_range = 0usize;
    for item in items {
        if let Some(c) = counts.get_mut(wave_of(item)) {
            *c = c.saturating_add(1);
            total_in_range = total_in_range.saturating_add(1);
        }
    }
    let mut run = 0usize;
    for (i, &c) in counts.iter().enumerate() {
        if let Some(slot) = offsets.get_mut(i) {
            *slot = run;
        }
        run = run.saturating_add(c);
    }
    if let Some(last) = offsets.get_mut(wave_slots) {
        *last = run;
    }
    let mut cursor = offsets.get(..wave_slots).unwrap_or(&[]).to_vec();
    let mut flat: Vec<Option<&'a T>> = vec![None; total_in_range];
    for item in items {
        if let Some(pos) = cursor.get_mut(wave_of(item)) {
            if let Some(slot) = flat.get_mut(*pos) {
                *slot = Some(item);
            }
            *pos = pos.saturating_add(1);
        }
    }
    (offsets, flat)
}

fn render_waves_section(
    out: &mut String,
    atomic_bundles: &[AtomicBundle],
    async_boundaries: &[AsyncBoundary],
    nodes_by_idx: &NodeLookup<'_>,
    strategy_label: &str,
    style: TerminalStyle,
) {
    const MAX_DENSE_WAVES: usize = 4_096;
    let max_wave = atomic_bundles.iter().map(|b| b.wave).max().unwrap_or(0);
    let wave_slots = usize::from(max_wave).saturating_add(1);

    if wave_slots <= MAX_DENSE_WAVES {
        let (bundle_offsets, flat_bundles) =
            build_wave_buckets(atomic_bundles, wave_slots, |b| usize::from(b.wave));
        let (bnd_offsets, flat_boundaries) =
            build_wave_buckets(async_boundaries, wave_slots, |b| usize::from(b.from_wave));

        for w in 0..wave_slots {
            let b_start = bundle_offsets.get(w).copied().unwrap_or(0);
            let b_end = bundle_offsets
                .get(w.saturating_add(1))
                .copied()
                .unwrap_or(b_start);
            if b_start == b_end {
                continue;
            }
            let wave_u16 = u16::try_from(w).unwrap_or(u16::MAX);
            render_wave_header(out, wave_u16, strategy_label, style);
            for bundle in flat_bundles
                .get(b_start..b_end)
                .unwrap_or(&[])
                .iter()
                .flatten()
            {
                render_atomic_bundle_box(out, bundle, nodes_by_idx, style);
            }
            let a_start = bnd_offsets.get(w).copied().unwrap_or(0);
            let a_end = bnd_offsets
                .get(w.saturating_add(1))
                .copied()
                .unwrap_or(a_start);
            for boundary in flat_boundaries
                .get(a_start..a_end)
                .unwrap_or(&[])
                .iter()
                .flatten()
            {
                render_async_boundary(out, boundary, style);
            }
        }
        return;
    }

    let mut bundles_by_wave: BTreeMap<u16, Vec<&AtomicBundle>> = BTreeMap::new();
    for bundle in atomic_bundles {
        bundles_by_wave.entry(bundle.wave).or_default().push(bundle);
    }
    let mut boundaries_by_wave: BTreeMap<u16, Vec<&AsyncBoundary>> = BTreeMap::new();
    for boundary in async_boundaries {
        boundaries_by_wave
            .entry(boundary.from_wave)
            .or_default()
            .push(boundary);
    }
    for (wave, bundles) in &bundles_by_wave {
        render_wave_header(out, *wave, strategy_label, style);
        for bundle in bundles {
            render_atomic_bundle_box(out, bundle, nodes_by_idx, style);
        }
        if let Some(wave_boundaries) = boundaries_by_wave.get(wave) {
            for boundary in wave_boundaries {
                render_async_boundary(out, boundary, style);
            }
        }
    }
}

fn render_unbundled_nodes(out: &mut String, nodes: &[FlowNode], style: TerminalStyle) {
    if nodes.is_empty() {
        let _ = writeln!(
            out,
            "│  {} (no executable flow nodes — declarative check-only workspace)",
            glyphs::IDLE
        );
        return;
    }
    for node in nodes {
        let icon = node_state_glyph(node.state);
        let kind = node_kind_label(node.kind);
        let _ = write!(out, "│  {icon} [#{}] {kind:<14} ", node.idx.0);
        push_signal_start(out, style);
        out.push_str(&node.label);
        push_style_reset(out, style);
        let _ = writeln!(out, " ({})", chain_slug(node.chain));
    }
}

fn render_atomic_bundle_box(
    out: &mut String,
    bundle: &AtomicBundle,
    nodes_by_idx: &NodeLookup<'_>,
    style: TerminalStyle,
) {
    let target_label = execution_target_label(bundle.target);
    let chain_label = chain_slug(bundle.chain);
    out.push_str("│  ┌─ ");
    push_signal_start(out, style);
    let _ = write!(
        out,
        "⟦ B{}: {chain_label} · {target_label} · Atomic · exec=",
        bundle.bundle_id
    );
    write_short_b256_hex(out, bundle.execution_id);
    out.push_str(" ⟧");
    push_style_reset(out, style);
    out.push_str(" ─┐\n");

    if !bundle.required_boundaries.is_empty() {
        let _ = write!(out, "│  │  {} Gated by boundaries: [", glyphs::BRIDGE_OPEN);
        for (i, b) in bundle.required_boundaries.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "AB-{}", b.0);
        }
        out.push_str("]\n");
    }
    if bundle.node_indices.is_empty() {
        let _ = writeln!(out, "│  │  {} (empty bundle)", glyphs::IDLE);
    } else {
        for (pos, idx) in bundle.node_indices.iter().enumerate() {
            let connector = if pos.saturating_add(1) < bundle.node_indices.len() {
                "├─▶"
            } else {
                "└─▶"
            };
            if let Some(node) = nodes_by_idx.get(idx.0) {
                let icon = node_state_glyph(node.state);
                let kind = node_kind_label(node.kind);
                let _ = write!(
                    out,
                    "│  │  {connector} {icon} [#{id}] {kind}: {label}",
                    id = node.idx.0,
                    label = node.label,
                );
                write_node_token_hint(out, node);
                out.push('\n');
            } else {
                let _ = writeln!(out, "│  │  {connector} [#{id}]", id = idx.0);
            }
        }
    }
    out.push_str(
        "│  └─────────────────────────────────────────────────────────────────────────────┘\n",
    );
}

fn render_async_boundary(out: &mut String, boundary: &AsyncBoundary, style: TerminalStyle) {
    out.push_str("│          │\n│          ▼\n│  ");
    push_warn_start(out, style);
    let _ = write!(
        out,
        "═══ {} ASYNC BRIDGE BOUNDARY [AB-{}]: {} ({} -> {}, est. {}s–{}s) ═══",
        glyphs::BRIDGE_SOLID,
        boundary.boundary_id,
        boundary.bridge_protocol,
        chain_slug(boundary.source_chain),
        chain_slug(boundary.dest_chain),
        boundary.expected_arrival_p50_secs,
        boundary.expected_arrival_p95_secs,
    );
    push_style_reset(out, style);
    let _ = writeln!(
        out,
        "\n│  {} [PAUSE: RPC arrival check -> fresh pool sync -> local REVM re-sim -> explicit re-approval]\n│          ▼",
        glyphs::PAUSED
    );
}

fn render_edges_section(out: &mut String, edges: &[FlowEdge], nodes_by_idx: &NodeLookup<'_>) {
    out.push_str(
        "├─ DEPENDENCY EDGES ───────────────────────────────────────────────────────────────────┤\n",
    );
    for edge in edges.iter().take(24) {
        let (arrow, kind_label) = match edge.kind {
            DependencyKind::TokenFlow => ("──▶", "token_flow"),
            DependencyKind::RuntimeBinding => ("══▶", "runtime_binding"),
            DependencyKind::ResourceOrder => ("┊─▶", "resource_order"),
            DependencyKind::AsyncBridgeArrival => ("◆═▶", "async_bridge_arrival"),
            DependencyKind::SnapshotGuard => ("┄─▶", "snapshot_guard"),
        };
        let from_lbl = nodes_by_idx
            .get(edge.from.0)
            .map_or("node", |n| n.label.as_str());
        let to_lbl = nodes_by_idx
            .get(edge.to.0)
            .map_or("node", |n| n.label.as_str());
        let _ = write!(
            out,
            "│  [#{}] {from_lbl} {arrow} [#{}] {to_lbl}  [{kind_label}]",
            edge.from.0, edge.to.0
        );
        if let Some(a) = edge.amount_raw.as_deref() {
            let _ = write!(out, " (raw={a})");
        }
        out.push('\n');
    }
    if edges.len() > 24 {
        let _ = writeln!(
            out,
            "│  … and {} more edge(s)",
            edges.len().saturating_sub(24)
        );
    }
}

fn render_convex_route_section(out: &mut String, routing: &RoutingResult, style: TerminalStyle) {
    out.push_str(
        "├─ 5-STAGE CONVEX CFMM ROUTER SUMMARY ─────────────────────────────────────────────────┤\n",
    );
    let _ = writeln!(
        out,
        "│  {} Solver: {:?} │ Finalists: {} │ Est. gas: {} units │ Netted CoW records: {}",
        glyphs::PASS,
        routing.best.telemetry.solver_backend,
        routing.finalists.len(),
        routing.best.expected_gas_units,
        routing.best.cow_netting.len(),
    );
    let gross_out = routing
        .best
        .net_out_by_token
        .first()
        .map_or(alloy_primitives::U256::ZERO, |(_, amt)| *amt);
    out.push_str("│  ");
    push_signal_start(out, style);
    out.push('▸');
    push_style_reset(out, style);
    let _ = writeln!(
        out,
        " Gross out: {} │ Net out (after gas): {} │ Price impact: {} bps",
        gross_out, routing.best.net_output_after_gas, routing.best.price_impact_bps,
    );
    for (idx, leg) in routing.best.legs.iter().enumerate() {
        let _ = writeln!(
            out,
            "│     leg #{idx}: pool={:#x} ({:?}) in={} -> out={} (min={})",
            leg.pool_address,
            leg.protocol_tag,
            leg.amount_in,
            leg.expected_amount_out,
            leg.min_amount_out,
        );
    }
}

fn write_node_token_hint(out: &mut String, node: &FlowNode) {
    if let Some(first_in) = node.token_in.first() {
        let _ = write!(out, " [in: {}]", first_in.display);
    }
    if let Some(first_out) = node.token_out.first() {
        let is_duplicate_min = node
            .min_amount_out
            .as_ref()
            .is_some_and(|min_out| first_out == min_out || first_out.display == min_out.display);
        if !is_duplicate_min {
            let _ = write!(out, " [out: {}]", first_out.display);
        }
    }
    if let Some(min_out) = &node.min_amount_out {
        let _ = write!(out, " [{}]", min_out.display);
    }
}

#[cfg(test)]
fn format_node_token_hint(node: &FlowNode) -> String {
    let mut hint = String::new();
    write_node_token_hint(&mut hint, node);
    hint
}

#[cfg(test)]
mod render_dag_csr_parity_tests {
    use super::*;
    use crate::output::{CliTheme, ColorMode};
    use alloy_primitives::{Address, B256};
    use hpm_domain::{
        AssetId, AsyncBoundaryStatus, BoundaryId, Chain, DiagnosticEnvelope, ExecutionDag,
        GraphIdx, OptimizationSummary, PlanId, Stage, TokenAmountDto,
    };

    fn reference_render_plan_dag(plan: &PlanResponse, style: TerminalStyle) -> String {
        let mut out = String::new();
        let plan_hex = format!("{:#x}", plan.plan_id.0);
        let short_plan = short_hex(&plan_hex);
        let strategy_label = match plan.async_strategy {
            AsyncExecutionStrategy::ParallelPreAsync => "parallel_pre_async (DEFAULT)",
            AsyncExecutionStrategy::SequentialSourceFirst => "sequential_source_first",
        };
        let _ = writeln!(
            out,
            "╭─ {} ───────────────────────────────────────────────╮",
            style.signal("HPM FLOW EXECUTION DAG")
        );
        let _ = writeln!(
            out,
            "│ Plan: {short_plan} │ Strategy: {strategy_label} │ Approval: {} │",
            if plan.can_approve {
                format!("{} READY", glyphs::PASS)
            } else {
                format!("{} SIMULATION REQUIRED", glyphs::PAUSED)
            }
        );
        let opt = &plan.optimization_summary;
        let _ = writeln!(
            out,
            "├─ OPTIMIZATION TELEMETRY (5-PASS COMPILER) ───────────────────────────────────────────┤"
        );
        let _ = writeln!(
            out,
            "│  {} Pooled RPC reads: {}   │ Coalesced approvals: {}   │ Merged swaps: {}",
            glyphs::PASS,
            opt.pooled_reads_count,
            opt.coalesced_approvals_count,
            opt.merged_swap_groups,
        );
        let _ = writeln!(
            out,
            "│  {} Netted flows: {}       │ Eliminated bridges: {}    │ Est. gas saved: {} units",
            glyphs::PASS,
            opt.netted_flows.len(),
            opt.eliminated_bridges_count,
            opt.estimated_gas_saved_units,
        );

        let mut bundles_by_wave: BTreeMap<u16, Vec<&AtomicBundle>> = BTreeMap::new();
        for bundle in &plan.dag.atomic_bundles {
            bundles_by_wave.entry(bundle.wave).or_default().push(bundle);
        }
        let mut nodes_by_idx: BTreeMap<u32, &FlowNode> = BTreeMap::new();
        for node in &plan.dag.nodes {
            nodes_by_idx.insert(node.idx.0, node);
        }
        let _ = writeln!(
            out,
            "├─ FLOW GRAPH TOPOLOGY ({} nodes · {} edges · {} atomic bundles · {} async boundaries) ─┤",
            plan.dag.nodes.len(),
            plan.dag.edges.len(),
            plan.dag.atomic_bundles.len(),
            plan.dag.async_boundaries.len(),
        );
        if bundles_by_wave.is_empty() {
            reference_unbundled(&mut out, &plan.dag.nodes, style);
        } else {
            for (wave, bundles) in &bundles_by_wave {
                let phase_header = if *wave == 0 {
                    format!("WAVE 0 — PRE-ASYNC ({strategy_label})")
                } else {
                    format!("WAVE {wave} — POST-ASYNC (REQUIRES FRESH RE-SIMULATION & RE-APPROVAL)")
                };
                let _ = writeln!(out, "│  {}", style.signal(&phase_header));
                for bundle in bundles {
                    reference_bundle_box(&mut out, bundle, &nodes_by_idx, style);
                }
                for boundary in &plan.dag.async_boundaries {
                    if boundary.from_wave == *wave {
                        reference_boundary(&mut out, boundary, style);
                    }
                }
            }
        }
        if !plan.dag.edges.is_empty() {
            reference_edges(&mut out, &plan.dag.edges, &nodes_by_idx);
        }
        let _ = writeln!(
            out,
            "╰──────────────────────────────────────────────────────────────────────────────────────╯"
        );
        out
    }

    fn reference_unbundled(out: &mut String, nodes: &[FlowNode], style: TerminalStyle) {
        if nodes.is_empty() {
            let _ = writeln!(
                out,
                "│  {} (no executable flow nodes — declarative check-only workspace)",
                glyphs::IDLE
            );
            return;
        }
        for node in nodes {
            let icon = node_state_glyph(node.state);
            let kind = node_kind_label(node.kind);
            let _ = writeln!(
                out,
                "│  {icon} [#{idx}] {kind:<14} {} ({})",
                style.signal(&node.label),
                chain_slug(node.chain),
                idx = node.idx.0,
            );
        }
    }

    fn reference_bundle_box(
        out: &mut String,
        bundle: &AtomicBundle,
        nodes_by_idx: &BTreeMap<u32, &FlowNode>,
        style: TerminalStyle,
    ) {
        let target_label = execution_target_label(bundle.target);
        let chain_label = chain_slug(bundle.chain);
        let exec_hex = format!("{:#x}", bundle.execution_id);
        let short_exec = short_hex(&exec_hex);
        let header = format!(
            "⟦ B{}: {chain_label} · {target_label} · Atomic · exec={short_exec} ⟧",
            bundle.bundle_id
        );
        let _ = writeln!(out, "│  ┌─ {} ─┐", style.signal(&header));
        if !bundle.required_boundaries.is_empty() {
            let mut req_list = String::new();
            for (i, b) in bundle.required_boundaries.iter().enumerate() {
                if i > 0 {
                    req_list.push_str(", ");
                }
                let _ = write!(req_list, "AB-{}", b.0);
            }
            let _ = writeln!(
                out,
                "│  │  {} Gated by boundaries: [{req_list}]",
                glyphs::BRIDGE_OPEN
            );
        }
        if bundle.node_indices.is_empty() {
            let _ = writeln!(out, "│  │  {} (empty bundle)", glyphs::IDLE);
        } else {
            for (i, idx) in bundle.node_indices.iter().enumerate() {
                let connector = if i.saturating_add(1) < bundle.node_indices.len() {
                    "├─▶"
                } else {
                    "└─▶"
                };
                if let Some(node) = nodes_by_idx.get(&idx.0) {
                    let icon = node_state_glyph(node.state);
                    let kind = node_kind_label(node.kind);
                    let flow_hint = format_node_token_hint(node);
                    let _ = writeln!(
                        out,
                        "│  │  {connector} {icon} [#{id}] {kind}: {label}{flow_hint}",
                        id = node.idx.0,
                        label = node.label,
                    );
                } else {
                    let _ = writeln!(out, "│  │  {connector} [#{id}]", id = idx.0);
                }
            }
        }
        let _ = writeln!(
            out,
            "│  └─────────────────────────────────────────────────────────────────────────────┘"
        );
    }

    fn reference_boundary(out: &mut String, boundary: &AsyncBoundary, style: TerminalStyle) {
        let _ = writeln!(out, "│          │");
        let _ = writeln!(out, "│          ▼");
        let banner = format!(
            "═══ {} ASYNC BRIDGE BOUNDARY [AB-{}]: {} ({} -> {}, est. {}s–{}s) ═══",
            glyphs::BRIDGE_SOLID,
            boundary.boundary_id,
            boundary.bridge_protocol,
            chain_slug(boundary.source_chain),
            chain_slug(boundary.dest_chain),
            boundary.expected_arrival_p50_secs,
            boundary.expected_arrival_p95_secs,
        );
        let _ = writeln!(out, "│  {}", style.warn(&banner));
        let _ = writeln!(
            out,
            "│  {} [PAUSE: RPC arrival check -> fresh pool sync -> local REVM re-sim -> explicit re-approval]",
            glyphs::PAUSED
        );
        let _ = writeln!(out, "│          ▼");
    }

    fn reference_edges(
        out: &mut String,
        edges: &[FlowEdge],
        nodes_by_idx: &BTreeMap<u32, &FlowNode>,
    ) {
        let _ = writeln!(
            out,
            "├─ DEPENDENCY EDGES ───────────────────────────────────────────────────────────────────┤"
        );
        for edge in edges.iter().take(24) {
            let (arrow, kind_label) = match edge.kind {
                DependencyKind::TokenFlow => ("──▶", "token_flow"),
                DependencyKind::RuntimeBinding => ("══▶", "runtime_binding"),
                DependencyKind::ResourceOrder => ("┊─▶", "resource_order"),
                DependencyKind::AsyncBridgeArrival => ("◆═▶", "async_bridge_arrival"),
                DependencyKind::SnapshotGuard => ("┄─▶", "snapshot_guard"),
            };
            let from_lbl = nodes_by_idx
                .get(&edge.from.0)
                .map_or("node", |n| n.label.as_str());
            let to_lbl = nodes_by_idx
                .get(&edge.to.0)
                .map_or("node", |n| n.label.as_str());
            let amt = edge
                .amount_raw
                .as_deref()
                .map_or_else(String::new, |a| format!(" (raw={a})"));
            let _ = writeln!(
                out,
                "│  [#{}] {from_lbl} {arrow} [#{}] {to_lbl}  [{kind_label}]{amt}",
                edge.from.0, edge.to.0
            );
        }
        if edges.len() > 24 {
            let _ = writeln!(
                out,
                "│  … and {} more edge(s)",
                edges.len().saturating_sub(24)
            );
        }
    }

    fn mk_node(id: u32, wave: u16, label: &str, chain: Chain) -> FlowNode {
        let eth = AssetId::native(chain);
        FlowNode {
            idx: GraphIdx(id),
            label: String::from(label),
            kind: FlowNodeKind::ConvexSwap,
            chain,
            position_id: None,
            pool_id: None,
            wave,
            bundle_id: Some(u32::from(wave)),
            stage: Stage::Transaction,
            state: NodeStateDto::Ready,
            token_in: vec![TokenAmountDto {
                asset: eth,
                amount_raw: String::from("100"),
                display: String::from("100 ETH"),
            }],
            token_out: vec![TokenAmountDto {
                asset: eth,
                amount_raw: String::from("99"),
                display: String::from("99 WETH"),
            }],
            min_amount_out: Some(TokenAmountDto {
                asset: eth,
                amount_raw: String::from("98"),
                display: String::from("min 98 WETH"),
            }),
            source_span: None,
        }
    }

    fn mk_bundle(
        bundle_id: u32,
        wave: u16,
        chain: Chain,
        node_indices: Vec<GraphIdx>,
    ) -> AtomicBundle {
        let mut id_bytes = [0u8; 32];
        if let Some(tail) = id_bytes.get_mut(28..) {
            tail.copy_from_slice(&bundle_id.to_be_bytes());
        }
        AtomicBundle {
            bundle_id,
            execution_id: B256::from(id_bytes),
            wave,
            chain,
            target: ExecutionTarget::Weiroll,
            sender: Address::repeat_byte(0x11),
            executor: Address::repeat_byte(0x22),
            node_indices,
            required_boundaries: if wave > 0 {
                vec![BoundaryId(u32::from(wave))]
            } else {
                Vec::new()
            },
            calldata_hash: B256::repeat_byte(0xaa),
            approval_digest: B256::repeat_byte(0xbb),
            simulation: None,
        }
    }

    fn mk_boundary(id: u32, from_wave: u16, to_wave: u16) -> AsyncBoundary {
        AsyncBoundary {
            boundary_id: id,
            from_wave,
            to_wave,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            bridge_protocol: String::from("across_v3"),
            source_bundle_id: u32::from(from_wave),
            dependent_bundle_ids: vec![u32::from(to_wave)],
            expected_arrival_p50_secs: 15,
            expected_arrival_p95_secs: 45,
            requires_fresh_resimulation: true,
            requires_explicit_approval: true,
            status: AsyncBoundaryStatus::Pending,
        }
    }

    #[derive(Clone, Copy)]
    enum ApprovalState {
        Ready,
        Pending,
    }

    fn mk_plan(
        strategy: AsyncExecutionStrategy,
        approval: ApprovalState,
        dag: ExecutionDag,
    ) -> PlanResponse {
        PlanResponse {
            schema_version: String::from("1.0.0"),
            plan_id: PlanId(B256::from([
                0x42, 0x20, 0x67, 0x5e, 0x03, 0xa5, 0x83, 0xad, 0x01, 0x4d, 0xb5, 0x25, 0x0b, 0xe3,
                0xcd, 0x00, 0x5f, 0xfb, 0x58, 0x3e, 0xe1, 0x88, 0xd2, 0x66, 0x4d, 0x75, 0xa1, 0x49,
                0xf8, 0xe6, 0xc7, 0x6b,
            ])),
            async_strategy: strategy,
            base_currency: AssetId::native(Chain::EthereumMainnet),
            dag,
            optimization_summary: OptimizationSummary {
                pooled_reads_count: 3,
                coalesced_approvals_count: 2,
                netted_flows: Vec::new(),
                merged_swap_groups: 1,
                eliminated_bridges_count: 1,
                estimated_gas_saved_units: 125_000,
                estimated_slippage_saved_base_raw: String::from("0"),
            },
            simulations: Vec::new(),
            diagnostics: DiagnosticEnvelope::default(),
            can_approve: matches!(approval, ApprovalState::Ready),
        }
    }

    fn assert_plain_and_ansi_parity(plan: &PlanResponse) {
        let plain_style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let ansi_style = TerminalStyle::resolve(ColorMode::Always, CliTheme::GlacierDark);
        assert_eq!(
            render_plan_dag(plan, None, plain_style),
            reference_render_plan_dag(plan, plain_style),
            "plain output parity mismatch"
        );
        assert_eq!(
            render_plan_dag(plan, None, ansi_style),
            reference_render_plan_dag(plan, ansi_style),
            "ANSI output parity mismatch"
        );
    }

    #[test]
    fn render_plan_dag_exact_parity_empty_unbundled_and_single_wave() {
        let empty = mk_plan(
            AsyncExecutionStrategy::ParallelPreAsync,
            ApprovalState::Ready,
            ExecutionDag {
                nodes: Vec::new(),
                edges: Vec::new(),
                atomic_bundles: Vec::new(),
                async_boundaries: Vec::new(),
            },
        );
        assert_plain_and_ansi_parity(&empty);

        let unbundled = mk_plan(
            AsyncExecutionStrategy::SequentialSourceFirst,
            ApprovalState::Pending,
            ExecutionDag {
                nodes: vec![
                    mk_node(0, 0, "read_pool", Chain::EthereumMainnet),
                    mk_node(1, 0, "swap_weth", Chain::Base),
                ],
                edges: Vec::new(),
                atomic_bundles: Vec::new(),
                async_boundaries: Vec::new(),
            },
        );
        assert_plain_and_ansi_parity(&unbundled);

        let single_wave = mk_plan(
            AsyncExecutionStrategy::ParallelPreAsync,
            ApprovalState::Ready,
            ExecutionDag {
                nodes: vec![
                    mk_node(0, 0, "n0", Chain::Base),
                    mk_node(1, 0, "n1", Chain::Base),
                ],
                edges: vec![FlowEdge {
                    from: GraphIdx(0),
                    to: GraphIdx(1),
                    kind: DependencyKind::TokenFlow,
                    asset: None,
                    amount_raw: Some(String::from("100")),
                    base_value_raw: None,
                }],
                atomic_bundles: vec![
                    mk_bundle(0, 0, Chain::Base, vec![GraphIdx(0), GraphIdx(1)]),
                    mk_bundle(1, 0, Chain::Base, Vec::new()),
                ],
                async_boundaries: Vec::new(),
            },
        );
        assert_plain_and_ansi_parity(&single_wave);
    }

    #[test]
    fn render_plan_dag_exact_parity_diamond() {
        let diamond = mk_plan(
            AsyncExecutionStrategy::SequentialSourceFirst,
            ApprovalState::Pending,
            ExecutionDag {
                nodes: vec![
                    mk_node(0, 0, "root", Chain::EthereumMainnet),
                    mk_node(1, 0, "left", Chain::EthereumMainnet),
                    mk_node(2, 0, "right", Chain::EthereumMainnet),
                    mk_node(3, 1, "join", Chain::Base),
                ],
                edges: vec![
                    FlowEdge {
                        from: GraphIdx(0),
                        to: GraphIdx(1),
                        kind: DependencyKind::TokenFlow,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    },
                    FlowEdge {
                        from: GraphIdx(0),
                        to: GraphIdx(2),
                        kind: DependencyKind::RuntimeBinding,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    },
                    FlowEdge {
                        from: GraphIdx(1),
                        to: GraphIdx(3),
                        kind: DependencyKind::AsyncBridgeArrival,
                        asset: None,
                        amount_raw: Some(String::from("50")),
                        base_value_raw: None,
                    },
                    FlowEdge {
                        from: GraphIdx(2),
                        to: GraphIdx(3),
                        kind: DependencyKind::SnapshotGuard,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    },
                ],
                atomic_bundles: vec![
                    mk_bundle(
                        0,
                        0,
                        Chain::EthereumMainnet,
                        vec![GraphIdx(0), GraphIdx(1), GraphIdx(2)],
                    ),
                    mk_bundle(1, 1, Chain::Base, vec![GraphIdx(3)]),
                ],
                async_boundaries: vec![mk_boundary(1, 0, 1)],
            },
        );
        assert_plain_and_ansi_parity(&diamond);
    }

    #[test]
    fn render_plan_dag_exact_parity_cyclic_disconnected_sparse_and_500_waves() {
        // 1. Cyclic + disconnected + missing node indices + sparse GraphIdx + sparse wave > 4096.
        let mut edges = vec![
            FlowEdge {
                from: GraphIdx(0),
                to: GraphIdx(0),
                kind: DependencyKind::ResourceOrder,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            },
            FlowEdge {
                from: GraphIdx(99_999),
                to: GraphIdx(777),
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: Some(String::from("42")),
                base_value_raw: None,
            },
        ];
        for i in 0..28u32 {
            edges.push(FlowEdge {
                from: GraphIdx(i),
                to: GraphIdx(i.saturating_add(1)),
                kind: DependencyKind::ResourceOrder,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            });
        }
        let sparse_cyclic = mk_plan(
            AsyncExecutionStrategy::ParallelPreAsync,
            ApprovalState::Pending,
            ExecutionDag {
                nodes: vec![
                    mk_node(0, 0, "self_loop", Chain::Base),
                    mk_node(99_999, 5_000, "sparse_high_node", Chain::ArbitrumOne),
                ],
                edges,
                atomic_bundles: vec![
                    mk_bundle(0, 0, Chain::Base, vec![GraphIdx(0), GraphIdx(777)]),
                    mk_bundle(1, 5_000, Chain::ArbitrumOne, vec![GraphIdx(99_999)]),
                ],
                async_boundaries: vec![mk_boundary(1, 0, 5_000), mk_boundary(2, 99, 100)],
            },
        );
        assert_plain_and_ansi_parity(&sparse_cyclic);

        // 2. 500-wave DAG (dense CSR path, 500 waves, 1,000 nodes, 499 boundaries).
        let mut nodes = Vec::with_capacity(1_000);
        let mut bundles = Vec::with_capacity(500);
        let mut boundaries = Vec::with_capacity(499);
        let mut wave_edges = Vec::with_capacity(500);
        for w in 0..500u16 {
            let n0 = u32::from(w).saturating_mul(2);
            let n1 = n0.saturating_add(1);
            nodes.push(mk_node(n0, w, "leg_a", Chain::Base));
            nodes.push(mk_node(n1, w, "leg_b", Chain::Base));
            bundles.push(mk_bundle(
                u32::from(w),
                w,
                Chain::Base,
                vec![GraphIdx(n0), GraphIdx(n1)],
            ));
            wave_edges.push(FlowEdge {
                from: GraphIdx(n0),
                to: GraphIdx(n1),
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: Some(String::from("10")),
                base_value_raw: None,
            });
            if w < 499 {
                boundaries.push(mk_boundary(
                    u32::from(w).saturating_add(1),
                    w,
                    w.saturating_add(1),
                ));
            }
        }
        let stress_500 = mk_plan(
            AsyncExecutionStrategy::ParallelPreAsync,
            ApprovalState::Ready,
            ExecutionDag {
                nodes,
                edges: wave_edges,
                atomic_bundles: bundles,
                async_boundaries: boundaries,
            },
        );
        assert_plain_and_ansi_parity(&stress_500);
    }
}

const fn node_state_glyph(state: NodeStateDto) -> &'static str {
    match state {
        NodeStateDto::Ready => glyphs::PASS,
        NodeStateDto::OptimizedAway => glyphs::SKIPPED,
        NodeStateDto::Blocked => glyphs::WARN,
        NodeStateDto::Failed => glyphs::FAIL,
    }
}

const fn node_kind_label(kind: FlowNodeKind) -> &'static str {
    match kind {
        FlowNodeKind::CompilePure => "compile_pure",
        FlowNodeKind::OffchainRead => "offchain_read",
        FlowNodeKind::ConvexSwap => "convex_swap",
        FlowNodeKind::ExternalQuote => "external_quote",
        FlowNodeKind::Deposit => "deposit",
        FlowNodeKind::Update => "update",
        FlowNodeKind::Withdraw => "withdraw",
        FlowNodeKind::Claim => "claim",
        FlowNodeKind::Borrow => "borrow",
        FlowNodeKind::Repay => "repay",
        FlowNodeKind::Bridge => "bridge",
        FlowNodeKind::Assert => "assert",
    }
}

/// Formats an [`ExecutionTarget`] as a concise human label.
#[must_use]
pub const fn execution_target_label(target: ExecutionTarget) -> &'static str {
    match target {
        ExecutionTarget::Weiroll => "Weiroll",
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        } => "Makina (Medici v1)",
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        } => "Makina (Core v2)",
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        } => "Makina (MakinaX)",
        ExecutionTarget::Multicall3 => "Multicall3",
        ExecutionTarget::RawCalldata => "RawCalldata",
    }
}

/// Compacts a 0x-prefixed hex hash into `0x123456…abcdef` for readable terminal tables.
#[must_use]
pub fn short_hex(hex_str: &str) -> String {
    if hex_str.len() <= 16 {
        return String::from(hex_str);
    }
    if hex_str.is_ascii() {
        let prefix = hex_str.get(..10).unwrap_or("");
        let suffix = hex_str.get(hex_str.len().saturating_sub(6)..).unwrap_or("");
        let mut out = String::with_capacity(19);
        out.push_str(prefix);
        out.push('…');
        out.push_str(suffix);
        return out;
    }
    let prefix_end = hex_str
        .char_indices()
        .nth(10)
        .map_or(hex_str.len(), |(idx, _)| idx);
    let suffix_start = hex_str
        .char_indices()
        .rev()
        .nth(5)
        .map_or(0, |(idx, _)| idx);
    let prefix = hex_str.get(..prefix_end).unwrap_or("");
    let suffix = hex_str.get(suffix_start..).unwrap_or("");
    let mut out = String::with_capacity(
        prefix
            .len()
            .saturating_add('…'.len_utf8())
            .saturating_add(suffix.len()),
    );
    out.push_str(prefix);
    out.push('…');
    out.push_str(suffix);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::{AssetId, Chain, GraphIdx, Stage, TokenAmountDto};

    fn sample_swap_node(
        token_out: Vec<TokenAmountDto>,
        min_amount_out: Option<TokenAmountDto>,
    ) -> FlowNode {
        let eth = AssetId::native(Chain::EthereumMainnet);
        FlowNode {
            idx: GraphIdx(0),
            label: String::from("swap.test"),
            kind: FlowNodeKind::ConvexSwap,
            chain: Chain::EthereumMainnet,
            position_id: None,
            pool_id: None,
            wave: 0,
            bundle_id: Some(0),
            stage: Stage::Transaction,
            state: NodeStateDto::Ready,
            token_in: vec![TokenAmountDto {
                asset: eth,
                amount_raw: String::from("1000"),
                display: String::from("in 1000"),
            }],
            token_out,
            min_amount_out,
            source_span: None,
        }
    }

    #[test]
    fn token_hint_formats_floor_only_and_estimate_plus_floor_without_duplication() {
        let eth = AssetId::native(Chain::EthereumMainnet);
        let floor = TokenAmountDto {
            asset: eth,
            amount_raw: String::from("2900"),
            display: String::from("min_out 2900"),
        };

        // 1. Floor-only (e.g. Example 14 / route_fill): renders ONLY `[min_out ...]`, never `[out: ...]`.
        let floor_only = sample_swap_node(Vec::new(), Some(floor.clone()));
        assert_eq!(
            format_node_token_hint(&floor_only),
            " [in: in 1000] [min_out 2900]"
        );

        // 2. Distinct estimate + floor: renders BOTH `[out: ...]` and `[min_out ...]`.
        let estimate_plus_floor = sample_swap_node(
            vec![TokenAmountDto {
                asset: eth,
                amount_raw: String::from("3000"),
                display: String::from("out 3000"),
            }],
            Some(floor.clone()),
        );
        assert_eq!(
            format_node_token_hint(&estimate_plus_floor),
            " [in: in 1000] [out: out 3000] [min_out 2900]"
        );

        // 3. Defensive dedup: identical `token_out` and `min_amount_out` MUST NOT duplicate.
        let duplicate = sample_swap_node(vec![floor.clone()], Some(floor));
        assert_eq!(
            format_node_token_hint(&duplicate),
            " [in: in 1000] [min_out 2900]"
        );
    }

    fn reference_short_hex(hex_str: &str) -> String {
        if hex_str.len() <= 16 {
            return String::from(hex_str);
        }
        let prefix: String = hex_str.chars().take(10).collect();
        let suffix: String = hex_str
            .chars()
            .rev()
            .take(6)
            .collect::<Vec<char>>()
            .into_iter()
            .rev()
            .collect();
        format!("{prefix}…{suffix}")
    }

    #[test]
    fn short_hex_matches_reference_for_ascii_and_multibyte_utf8() {
        let accented = char::from_u32(0x00E9).unwrap_or('e');
        let cjk = char::from_u32(0x4E2D).unwrap_or('c');
        let emoji = char::from_u32(0x1F680).unwrap_or('r');

        let utf8_short_chars = std::iter::repeat_n(emoji, 5).collect::<String>();
        let utf8_ten_chars = std::iter::repeat_n(accented, 10).collect::<String>();
        let utf8_long = format!("0x{accented}{cjk}34567890abcdef{emoji}{accented}{cjk}123456");

        let cases = [
            "",
            "0x1234",
            "0x1234567890abcd",
            "0x1234567890abcde",
            "0x4220675e03a583ad014db5250be3cd005ffb583ee188d2664d75a149f8e6c76b",
            utf8_short_chars.as_str(),
            utf8_ten_chars.as_str(),
            utf8_long.as_str(),
        ];

        for input in cases {
            assert_eq!(
                short_hex(input),
                reference_short_hex(input),
                "short_hex parity mismatch on `{input}`"
            );
        }
    }
}
