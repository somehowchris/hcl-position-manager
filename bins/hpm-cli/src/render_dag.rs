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

/// Renders a complete [`PlanResponse`] (plus optional 5-stage convex [`RoutingResult`]) into a
/// Glacier Ledger ASCII/Unicode Flow DAG report.
#[must_use]
pub fn render_plan_dag(
    plan: &PlanResponse,
    route: Option<&RoutingResult>,
    style: TerminalStyle,
) -> String {
    let mut out = String::with_capacity(2048);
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

    // Optimization telemetry summary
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

    // Group atomic bundles by execution wave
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
        render_unbundled_nodes(&mut out, &plan.dag.nodes, style);
    } else {
        for (wave, bundles) in &bundles_by_wave {
            let phase_header = if *wave == 0 {
                format!("WAVE 0 — PRE-ASYNC ({strategy_label})")
            } else {
                format!("WAVE {wave} — POST-ASYNC (REQUIRES FRESH RE-SIMULATION & RE-APPROVAL)")
            };
            let _ = writeln!(out, "│  {}", style.signal(&phase_header));

            for bundle in bundles {
                render_atomic_bundle_box(&mut out, bundle, &nodes_by_idx, style);
            }

            // Render any async boundaries departing this wave
            for boundary in &plan.dag.async_boundaries {
                if boundary.from_wave == *wave {
                    render_async_boundary(&mut out, boundary, style);
                }
            }
        }
    }

    if !plan.dag.edges.is_empty() {
        render_edges_section(&mut out, &plan.dag.edges, &nodes_by_idx);
    }

    if let Some(routing) = route {
        render_convex_route_section(&mut out, routing, style);
    }

    let _ = writeln!(
        out,
        "╰──────────────────────────────────────────────────────────────────────────────────────╯"
    );
    out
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
        let _ = writeln!(
            out,
            "│  {icon} [#{idx}] {kind:<14} {} ({})",
            style.signal(&node.label),
            chain_slug(node.chain),
            idx = node.idx.0,
        );
    }
}

fn render_atomic_bundle_box(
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
        for (pos, idx) in bundle.node_indices.iter().enumerate() {
            let connector = if pos.saturating_add(1) < bundle.node_indices.len() {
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

fn render_async_boundary(out: &mut String, boundary: &AsyncBoundary, style: TerminalStyle) {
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

fn render_edges_section(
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

fn render_convex_route_section(out: &mut String, routing: &RoutingResult, style: TerminalStyle) {
    let _ = writeln!(
        out,
        "├─ 5-STAGE CONVEX CFMM ROUTER SUMMARY ─────────────────────────────────────────────────┤"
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
    let _ = writeln!(
        out,
        "│  {} Gross out: {} │ Net out (after gas): {} │ Price impact: {} bps",
        style.signal("▸"),
        gross_out,
        routing.best.net_output_after_gas,
        routing.best.price_impact_bps,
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

fn format_node_token_hint(node: &FlowNode) -> String {
    let mut hint = String::new();
    if let Some(first_in) = node.token_in.first() {
        let _ = write!(hint, " [in: {}]", first_in.display);
    }
    if let Some(first_out) = node.token_out.first() {
        let is_duplicate_min = node
            .min_amount_out
            .as_ref()
            .is_some_and(|min_out| first_out == min_out || first_out.display == min_out.display);
        if !is_duplicate_min {
            let _ = write!(hint, " [out: {}]", first_out.display);
        }
    }
    if let Some(min_out) = &node.min_amount_out {
        let _ = write!(hint, " [{}]", min_out.display);
    }
    hint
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
