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
    Identity(&'a [FlowNode]),
    Dense(Vec<Option<&'a FlowNode>>),
    Sparse(BTreeMap<u32, &'a FlowNode>),
}

impl<'a> NodeLookup<'a> {
    fn build(nodes: &'a [FlowNode]) -> Self {
        let mut is_identity = true;
        let mut max_idx = 0u32;
        for (pos, node) in nodes.iter().enumerate() {
            let id = node.idx.0;
            if usize::try_from(id) != Ok(pos) {
                is_identity = false;
            }
            if id > max_idx {
                max_idx = id;
            }
        }
        if is_identity {
            return Self::Identity(nodes);
        }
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
            Self::Identity(nodes) => usize::try_from(id).ok().and_then(|idx| nodes.get(idx)),
            Self::Dense(table) => usize::try_from(id)
                .ok()
                .and_then(|idx| table.get(idx).copied().flatten()),
            Self::Sparse(map) => map.get(&id).copied(),
        }
    }
}

const DEC_SMALL_STR: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];

const DEC_PAIR_STR: [&str; 100] = [
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15",
    "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31",
    "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47",
    "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63",
    "64", "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79",
    "80", "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95",
    "96", "97", "98", "99",
];

#[inline]
fn push_u64(out: &mut String, mut n: u64) {
    if n < 100 {
        if let Some(&s) = DEC_SMALL_STR.get(usize::try_from(n).unwrap_or(0)) {
            out.push_str(s);
        }
        return;
    }
    if n < 10_000 {
        let hi = usize::try_from(n / 100).unwrap_or(0);
        let lo = usize::try_from(n % 100).unwrap_or(0);
        if let Some(&s) = DEC_SMALL_STR.get(hi) {
            out.push_str(s);
        }
        if let Some(&s) = DEC_PAIR_STR.get(lo) {
            out.push_str(s);
        }
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while n >= 100 {
        let pair_idx = usize::try_from(n % 100).unwrap_or(0);
        n /= 100;
        pos = pos.saturating_sub(2);
        if let (Some(&pair_str), Some(dst)) = (
            DEC_PAIR_STR.get(pair_idx),
            buf.get_mut(pos..pos.saturating_add(2)),
        ) {
            dst.copy_from_slice(pair_str.as_bytes());
        }
    }
    if n >= 10 {
        let pair_idx = usize::try_from(n).unwrap_or(0);
        pos = pos.saturating_sub(2);
        if let (Some(&pair_str), Some(dst)) = (
            DEC_PAIR_STR.get(pair_idx),
            buf.get_mut(pos..pos.saturating_add(2)),
        ) {
            dst.copy_from_slice(pair_str.as_bytes());
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(dst) = buf.get_mut(pos) {
            *dst = b'0'.saturating_add(u8::try_from(n).unwrap_or(0));
        }
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(s) = core::str::from_utf8(slice)
    {
        out.push_str(s);
    }
}

#[inline]
fn push_u32(out: &mut String, n: u32) {
    push_u64(out, u64::from(n));
}

#[inline]
fn push_u16(out: &mut String, n: u16) {
    push_u64(out, u64::from(n));
}

#[inline]
fn push_usize(out: &mut String, n: usize) {
    if let Ok(v) = u64::try_from(n) {
        push_u64(out, v);
    } else {
        let _ = write!(out, "{n}");
    }
}

#[inline]
fn push_u256_dec(out: &mut String, val: alloy_primitives::U256) {
    if let Ok(v) = u64::try_from(val) {
        push_u64(out, v);
    } else {
        let _ = write!(out, "{val}");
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
    let [b0, b1, b2, b3, .., b29, b30, b31] = hash.0;
    let buf: [u8; 19] = [
        b'0',
        b'x',
        hex_nibble(b0 >> 4),
        hex_nibble(b0 & 0x0f),
        hex_nibble(b1 >> 4),
        hex_nibble(b1 & 0x0f),
        hex_nibble(b2 >> 4),
        hex_nibble(b2 & 0x0f),
        hex_nibble(b3 >> 4),
        hex_nibble(b3 & 0x0f),
        // UTF-8 encoding of '…' (U+2026) is [0xE2, 0x80, 0xA6].
        0xE2,
        0x80,
        0xA6,
        hex_nibble(b29 >> 4),
        hex_nibble(b29 & 0x0f),
        hex_nibble(b30 >> 4),
        hex_nibble(b30 & 0x0f),
        hex_nibble(b31 >> 4),
        hex_nibble(b31 & 0x0f),
    ];
    if let Ok(s) = core::str::from_utf8(&buf) {
        out.push_str(s);
    }
}

#[inline]
fn write_address_hex(out: &mut String, addr: alloy_primitives::Address) {
    let bytes = addr.as_slice();
    let mut buf = [0u8; 42];
    buf[0] = b'0';
    buf[1] = b'x';
    for (i, &byte) in bytes.iter().enumerate() {
        let pos = 2usize.saturating_add(i.saturating_mul(2));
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
    let ansi_extra = if style.is_color_enabled() {
        20usize
    } else {
        0usize
    };
    let route_est = route.map_or(0, |r| {
        512usize.saturating_add(r.best.legs.len().saturating_mul(128))
    });
    let est_cap = 1024usize
        .saturating_add(plan.dag.nodes.len().saturating_mul(112))
        .saturating_add(
            plan.dag
                .atomic_bundles
                .len()
                .saturating_mul(464usize.saturating_add(ansi_extra)),
        )
        .saturating_add(
            plan.dag
                .async_boundaries
                .len()
                .saturating_mul(280usize.saturating_add(ansi_extra)),
        )
        .saturating_add(plan.dag.edges.len().min(24).saturating_mul(96))
        .saturating_add(route_est);
    let mut out = String::with_capacity(est_cap);
    let strategy_label = match plan.async_strategy {
        AsyncExecutionStrategy::ParallelPreAsync => "parallel_pre_async (DEFAULT)",
        AsyncExecutionStrategy::SequentialSourceFirst => "sequential_source_first",
    };

    out.push_str("╭─ ");
    push_signal_start(&mut out, style);
    out.push_str("HPM FLOW EXECUTION DAG");
    push_style_reset(&mut out, style);
    out.push_str(" ───────────────────────────────────────────────╮\n│ Plan: ");
    write_short_b256_hex(&mut out, plan.plan_id.0);
    out.push_str(" │ Strategy: ");
    out.push_str(strategy_label);
    out.push_str(" │ Approval: ");
    if plan.can_approve {
        out.push_str(glyphs::PASS);
        out.push_str(" READY │\n");
    } else {
        out.push_str(glyphs::PAUSED);
        out.push_str(" SIMULATION REQUIRED │\n");
    }

    render_telemetry_and_topology_header(&mut out, plan);

    let nodes_by_idx = NodeLookup::build(&plan.dag.nodes);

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

fn render_telemetry_and_topology_header(out: &mut String, plan: &PlanResponse) {
    let opt = &plan.optimization_summary;
    out.push_str(
        "├─ OPTIMIZATION TELEMETRY (5-PASS COMPILER) ───────────────────────────────────────────┤\n│  ",
    );
    out.push_str(glyphs::PASS);
    out.push_str(" Pooled RPC reads: ");
    push_u32(out, opt.pooled_reads_count);
    out.push_str("   │ Coalesced approvals: ");
    push_u32(out, opt.coalesced_approvals_count);
    out.push_str("   │ Merged swaps: ");
    push_u32(out, opt.merged_swap_groups);
    out.push_str("\n│  ");
    out.push_str(glyphs::PASS);
    out.push_str(" Netted flows: ");
    push_usize(out, opt.netted_flows.len());
    out.push_str("       │ Eliminated bridges: ");
    push_u32(out, opt.eliminated_bridges_count);
    out.push_str("    │ Est. gas saved: ");
    push_u64(out, opt.estimated_gas_saved_units);
    out.push_str(" units\n├─ FLOW GRAPH TOPOLOGY (");
    push_usize(out, plan.dag.nodes.len());
    out.push_str(" nodes · ");
    push_usize(out, plan.dag.edges.len());
    out.push_str(" edges · ");
    push_usize(out, plan.dag.atomic_bundles.len());
    out.push_str(" atomic bundles · ");
    push_usize(out, plan.dag.async_boundaries.len());
    out.push_str(" async boundaries) ─┤\n");
}

#[inline]
fn render_wave_header(out: &mut String, wave: u16, strategy_label: &str, style: TerminalStyle) {
    out.push_str("│  ");
    push_signal_start(out, style);
    if wave == 0 {
        out.push_str("WAVE 0 — PRE-ASYNC (");
        out.push_str(strategy_label);
        out.push(')');
    } else {
        out.push_str("WAVE ");
        push_u16(out, wave);
        out.push_str(" — POST-ASYNC (REQUIRES FRESH RE-SIMULATION & RE-APPROVAL)");
    }
    push_style_reset(out, style);
    out.push('\n');
}

fn build_wave_buckets<'a, T>(
    items: &'a [T],
    wave_slots: usize,
    wave_of: impl Fn(&T) -> usize,
) -> (Vec<usize>, Vec<Option<&'a T>>) {
    let mut ends = vec![0usize; wave_slots.saturating_add(1)];
    if items.is_empty() {
        return (ends, Vec::new());
    }
    let mut total_in_range = 0usize;
    for item in items {
        let slot_idx = wave_of(item).saturating_add(1);
        if let Some(c) = ends.get_mut(slot_idx) {
            *c = c.saturating_add(1);
            total_in_range = total_in_range.saturating_add(1);
        }
    }
    let mut run = 0usize;
    for slot in &mut ends {
        run = run.saturating_add(*slot);
        *slot = run;
    }
    let mut flat: Vec<Option<&'a T>> = vec![None; total_in_range];
    for item in items {
        let w = wave_of(item);
        if w < wave_slots
            && let Some(pos) = ends.get_mut(w)
        {
            if let Some(slot) = flat.get_mut(*pos) {
                *slot = Some(item);
            }
            *pos = pos.saturating_add(1);
        }
    }
    (ends, flat)
}

fn render_waves_sorted(
    out: &mut String,
    atomic_bundles: &[AtomicBundle],
    async_boundaries: &[AsyncBoundary],
    nodes_by_idx: &NodeLookup<'_>,
    strategy_label: &str,
    style: TerminalStyle,
) {
    let mut b_idx = 0usize;
    let mut a_idx = 0usize;
    while let Some(first_bundle) = atomic_bundles.get(b_idx) {
        let wave = first_bundle.wave;
        render_wave_header(out, wave, strategy_label, style);
        while let Some(bundle) = atomic_bundles.get(b_idx)
            && bundle.wave == wave
        {
            render_atomic_bundle_box(out, bundle, nodes_by_idx, style);
            b_idx = b_idx.saturating_add(1);
        }
        while let Some(boundary) = async_boundaries.get(a_idx)
            && boundary.from_wave < wave
        {
            a_idx = a_idx.saturating_add(1);
        }
        while let Some(boundary) = async_boundaries.get(a_idx)
            && boundary.from_wave == wave
        {
            render_async_boundary(out, boundary, style);
            a_idx = a_idx.saturating_add(1);
        }
    }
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
    let bundles_sorted = atomic_bundles
        .windows(2)
        .all(|w| matches!(w, [a, b] if a.wave <= b.wave));
    let boundaries_sorted = async_boundaries
        .windows(2)
        .all(|w| matches!(w, [a, b] if a.from_wave <= b.from_wave));
    if bundles_sorted && boundaries_sorted {
        render_waves_sorted(
            out,
            atomic_bundles,
            async_boundaries,
            nodes_by_idx,
            strategy_label,
            style,
        );
        return;
    }

    let max_wave = atomic_bundles.iter().map(|b| b.wave).max().unwrap_or(0);
    let wave_slots = usize::from(max_wave).saturating_add(1);

    if wave_slots <= MAX_DENSE_WAVES {
        let (bundle_ends, flat_bundles) =
            build_wave_buckets(atomic_bundles, wave_slots, |b| usize::from(b.wave));
        let (bnd_ends, flat_boundaries) =
            build_wave_buckets(async_boundaries, wave_slots, |b| usize::from(b.from_wave));

        for w in 0..wave_slots {
            let b_start = if w == 0 {
                0
            } else {
                bundle_ends.get(w.saturating_sub(1)).copied().unwrap_or(0)
            };
            let b_end = bundle_ends.get(w).copied().unwrap_or(b_start);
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
            let a_start = if w == 0 {
                0
            } else {
                bnd_ends.get(w.saturating_sub(1)).copied().unwrap_or(0)
            };
            let a_end = bnd_ends.get(w).copied().unwrap_or(a_start);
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
        out.push_str("│  ");
        out.push_str(glyphs::IDLE);
        out.push_str(" (no executable flow nodes — declarative check-only workspace)\n");
        return;
    }
    for node in nodes {
        out.push_str("│  ");
        out.push_str(node_state_glyph(node.state));
        out.push_str(" [#");
        push_u32(out, node.idx.0);
        out.push_str(node_kind_unbundled_suffix(node.kind));
        push_signal_start(out, style);
        out.push_str(&node.label);
        push_style_reset(out, style);
        out.push_str(" (");
        out.push_str(chain_slug(node.chain));
        out.push_str(")\n");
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
    out.push_str("⟦ B");
    push_u32(out, bundle.bundle_id);
    out.push_str(": ");
    out.push_str(chain_label);
    out.push_str(" · ");
    out.push_str(target_label);
    out.push_str(" · Atomic · exec=");
    write_short_b256_hex(out, bundle.execution_id);
    out.push_str(" ⟧");
    push_style_reset(out, style);
    out.push_str(" ─┐\n");

    if !bundle.required_boundaries.is_empty() {
        out.push_str("│  │  ");
        out.push_str(glyphs::BRIDGE_OPEN);
        out.push_str(" Gated by boundaries: [");
        for (i, b) in bundle.required_boundaries.iter().enumerate() {
            if i > 0 {
                out.push_str(", AB-");
            } else {
                out.push_str("AB-");
            }
            push_u32(out, b.0);
        }
        out.push_str("]\n");
    }
    if bundle.node_indices.is_empty() {
        out.push_str("│  │  ");
        out.push_str(glyphs::IDLE);
        out.push_str(" (empty bundle)\n");
    } else {
        let last_pos = bundle.node_indices.len().saturating_sub(1);
        for (pos, idx) in bundle.node_indices.iter().enumerate() {
            let prefix = if pos < last_pos {
                "│  │  ├─▶ "
            } else {
                "│  │  └─▶ "
            };
            out.push_str(prefix);
            if let Some(node) = nodes_by_idx.get(idx.0) {
                out.push_str(node_state_glyph(node.state));
                out.push_str(" [#");
                push_u32(out, node.idx.0);
                out.push_str(node_kind_bundle_suffix(node.kind));
                out.push_str(&node.label);
                write_node_token_hint(out, node);
                out.push('\n');
            } else {
                out.push_str("[#");
                push_u32(out, idx.0);
                out.push_str("]\n");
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
    out.push_str("═══ ");
    out.push_str(glyphs::BRIDGE_SOLID);
    out.push_str(" ASYNC BRIDGE BOUNDARY [AB-");
    push_u32(out, boundary.boundary_id);
    out.push_str("]: ");
    out.push_str(&boundary.bridge_protocol);
    out.push_str(" (");
    out.push_str(chain_slug(boundary.source_chain));
    out.push_str(" -> ");
    out.push_str(chain_slug(boundary.dest_chain));
    out.push_str(", est. ");
    push_u64(out, boundary.expected_arrival_p50_secs);
    out.push_str("s–");
    push_u64(out, boundary.expected_arrival_p95_secs);
    out.push_str("s) ═══");
    push_style_reset(out, style);
    out.push_str("\n│  ");
    out.push_str(glyphs::PAUSED);
    out.push_str(
        " [PAUSE: RPC arrival check -> fresh pool sync -> local REVM re-sim -> explicit re-approval]\n│          ▼\n",
    );
}

fn render_edges_section(out: &mut String, edges: &[FlowEdge], nodes_by_idx: &NodeLookup<'_>) {
    out.push_str(
        "├─ DEPENDENCY EDGES ───────────────────────────────────────────────────────────────────┤\n",
    );
    for edge in edges.iter().take(24) {
        let (arrow_spaced, kind_bracketed) = match edge.kind {
            DependencyKind::TokenFlow => (" ──▶ [#", "  [token_flow]"),
            DependencyKind::RuntimeBinding => (" ══▶ [#", "  [runtime_binding]"),
            DependencyKind::ResourceOrder => (" ┊─▶ [#", "  [resource_order]"),
            DependencyKind::AsyncBridgeArrival => (" ◆═▶ [#", "  [async_bridge_arrival]"),
            DependencyKind::SnapshotGuard => (" ┄─▶ [#", "  [snapshot_guard]"),
        };
        let from_lbl = nodes_by_idx
            .get(edge.from.0)
            .map_or("node", |n| n.label.as_str());
        let to_lbl = nodes_by_idx
            .get(edge.to.0)
            .map_or("node", |n| n.label.as_str());
        out.push_str("│  [#");
        push_u32(out, edge.from.0);
        out.push_str("] ");
        out.push_str(from_lbl);
        out.push_str(arrow_spaced);
        push_u32(out, edge.to.0);
        out.push_str("] ");
        out.push_str(to_lbl);
        out.push_str(kind_bracketed);
        if let Some(a) = edge.amount_raw.as_deref() {
            out.push_str(" (raw=");
            out.push_str(a);
            out.push(')');
        }
        out.push('\n');
    }
    if edges.len() > 24 {
        out.push_str("│  … and ");
        push_usize(out, edges.len().saturating_sub(24));
        out.push_str(" more edge(s)\n");
    }
}

fn render_convex_route_section(out: &mut String, routing: &RoutingResult, style: TerminalStyle) {
    out.push_str(
        "├─ 5-STAGE CONVEX CFMM ROUTER SUMMARY ─────────────────────────────────────────────────┤\n│  ",
    );
    out.push_str(glyphs::PASS);
    out.push_str(" Solver: ");
    let _ = write!(out, "{:?}", routing.best.telemetry.solver_backend);
    out.push_str(" │ Finalists: ");
    push_usize(out, routing.finalists.len());
    out.push_str(" │ Est. gas: ");
    push_u64(out, routing.best.expected_gas_units);
    out.push_str(" units │ Netted CoW records: ");
    push_usize(out, routing.best.cow_netting.len());
    out.push_str("\n│  ");
    let gross_out = routing
        .best
        .net_out_by_token
        .first()
        .map_or(alloy_primitives::U256::ZERO, |(_, amt)| *amt);
    push_signal_start(out, style);
    out.push('▸');
    push_style_reset(out, style);
    out.push_str(" Gross out: ");
    push_u256_dec(out, gross_out);
    out.push_str(" │ Net out (after gas): ");
    push_u256_dec(out, routing.best.net_output_after_gas);
    out.push_str(" │ Price impact: ");
    push_u32(out, routing.best.price_impact_bps);
    out.push_str(" bps\n");
    for (idx, leg) in routing.best.legs.iter().enumerate() {
        out.push_str("│     leg #");
        push_usize(out, idx);
        out.push_str(": pool=");
        write_address_hex(out, leg.pool_address);
        out.push_str(" (");
        let _ = write!(out, "{:?}", leg.protocol_tag);
        out.push_str(") in=");
        push_u256_dec(out, leg.amount_in);
        out.push_str(" -> out=");
        push_u256_dec(out, leg.expected_amount_out);
        out.push_str(" (min=");
        push_u256_dec(out, leg.min_amount_out);
        out.push_str(")\n");
    }
}

#[inline]
fn write_node_token_hint(out: &mut String, node: &FlowNode) {
    if let Some(first_in) = node.token_in.first() {
        out.push_str(" [in: ");
        out.push_str(&first_in.display);
        out.push(']');
    }
    if let Some(first_out) = node.token_out.first() {
        let is_duplicate_min = node
            .min_amount_out
            .as_ref()
            .is_some_and(|min_out| first_out == min_out || first_out.display == min_out.display);
        if !is_duplicate_min {
            out.push_str(" [out: ");
            out.push_str(&first_out.display);
            out.push(']');
        }
    }
    if let Some(min_out) = &node.min_amount_out {
        out.push_str(" [");
        out.push_str(&min_out.display);
        out.push(']');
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

    #[test]
    fn render_plan_dag_exact_parity_unsorted_dense_sparse_and_orphan_boundaries() {
        // 1. Unsorted bundles & boundaries exercising dense CSR bucket path + non-identity Dense NodeLookup.
        let unsorted_dense = mk_plan(
            AsyncExecutionStrategy::SequentialSourceFirst,
            ApprovalState::Ready,
            ExecutionDag {
                nodes: vec![
                    mk_node(5, 2, "five", Chain::ArbitrumOne),
                    mk_node(2, 0, "two", Chain::Base),
                    mk_node(3, 1, "three", Chain::Optimism),
                ],
                edges: Vec::new(),
                atomic_bundles: vec![
                    mk_bundle(20, 3, Chain::ArbitrumOne, vec![GraphIdx(5)]),
                    mk_bundle(10, 0, Chain::Base, vec![GraphIdx(2)]),
                    mk_bundle(15, 3, Chain::Optimism, vec![GraphIdx(3)]),
                ],
                async_boundaries: vec![
                    mk_boundary(9, 4, 5),
                    mk_boundary(2, 3, 4),
                    mk_boundary(1, 0, 3),
                    mk_boundary(7, 1, 2),
                ],
            },
        );
        assert_plain_and_ansi_parity(&unsorted_dense);

        // 2. Unsorted sparse (> 4096) waves exercising BTreeMap fallback.
        let unsorted_sparse = mk_plan(
            AsyncExecutionStrategy::ParallelPreAsync,
            ApprovalState::Pending,
            ExecutionDag {
                nodes: vec![mk_node(0, 0, "n0", Chain::Base)],
                edges: Vec::new(),
                atomic_bundles: vec![
                    mk_bundle(2, 6_000, Chain::Base, vec![GraphIdx(0)]),
                    mk_bundle(1, 10, Chain::Base, vec![GraphIdx(0)]),
                ],
                async_boundaries: vec![
                    mk_boundary(3, 6_000, 6_001),
                    mk_boundary(1, 5, 6),
                    mk_boundary(2, 10, 6_000),
                ],
            },
        );
        assert_plain_and_ansi_parity(&unsorted_sparse);

        // 3. Sorted bundles with orphan boundaries before, between, and after bundle waves.
        let sorted_orphans = mk_plan(
            AsyncExecutionStrategy::ParallelPreAsync,
            ApprovalState::Ready,
            ExecutionDag {
                nodes: vec![mk_node(0, 2, "n0", Chain::Base)],
                edges: Vec::new(),
                atomic_bundles: vec![
                    mk_bundle(1, 2, Chain::Base, vec![GraphIdx(0)]),
                    mk_bundle(2, 5, Chain::Base, vec![GraphIdx(0)]),
                ],
                async_boundaries: vec![
                    mk_boundary(1, 0, 1),
                    mk_boundary(2, 2, 5),
                    mk_boundary(3, 3, 4),
                    mk_boundary(4, 5, 6),
                    mk_boundary(5, 9, 10),
                ],
            },
        );
        assert_plain_and_ansi_parity(&sorted_orphans);
    }

    #[test]
    fn fast_decimal_and_address_formatters_match_std_fmt() {
        let mut buf = String::new();
        for n in [
            0u64,
            1,
            9,
            10,
            42,
            99,
            100,
            101,
            999,
            1_000,
            9_999,
            10_000,
            99_999,
            125_000,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            buf.clear();
            push_u64(&mut buf, n);
            assert_eq!(buf, n.to_string(), "push_u64 mismatch for {n}");
        }
        for v in [
            alloy_primitives::U256::ZERO,
            alloy_primitives::U256::from(u64::MAX),
            alloy_primitives::U256::from(u128::MAX),
            alloy_primitives::U256::MAX,
        ] {
            buf.clear();
            push_u256_dec(&mut buf, v);
            assert_eq!(buf, v.to_string(), "push_u256_dec mismatch for {v}");
        }
        let addr = Address::from([
            0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x01, 0x23, 0x45, 0x67,
        ]);
        buf.clear();
        write_address_hex(&mut buf, addr);
        assert_eq!(buf, format!("{addr:#x}"));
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

#[cfg(test)]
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

const fn node_kind_bundle_suffix(kind: FlowNodeKind) -> &'static str {
    match kind {
        FlowNodeKind::CompilePure => "] compile_pure: ",
        FlowNodeKind::OffchainRead => "] offchain_read: ",
        FlowNodeKind::ConvexSwap => "] convex_swap: ",
        FlowNodeKind::ExternalQuote => "] external_quote: ",
        FlowNodeKind::Deposit => "] deposit: ",
        FlowNodeKind::Update => "] update: ",
        FlowNodeKind::Withdraw => "] withdraw: ",
        FlowNodeKind::Claim => "] claim: ",
        FlowNodeKind::Borrow => "] borrow: ",
        FlowNodeKind::Repay => "] repay: ",
        FlowNodeKind::Bridge => "] bridge: ",
        FlowNodeKind::Assert => "] assert: ",
    }
}

const fn node_kind_unbundled_suffix(kind: FlowNodeKind) -> &'static str {
    match kind {
        FlowNodeKind::CompilePure => "] compile_pure   ",
        FlowNodeKind::OffchainRead => "] offchain_read  ",
        FlowNodeKind::ConvexSwap => "] convex_swap    ",
        FlowNodeKind::ExternalQuote => "] external_quote ",
        FlowNodeKind::Deposit => "] deposit        ",
        FlowNodeKind::Update => "] update         ",
        FlowNodeKind::Withdraw => "] withdraw       ",
        FlowNodeKind::Claim => "] claim          ",
        FlowNodeKind::Borrow => "] borrow         ",
        FlowNodeKind::Repay => "] repay          ",
        FlowNodeKind::Bridge => "] bridge         ",
        FlowNodeKind::Assert => "] assert         ",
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
