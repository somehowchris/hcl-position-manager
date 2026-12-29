//! Route 2: **Lonser Rail Map** (`SPEC-16 §5.3 #5`, `SPEC-17 §1.3`).
//!
//! Renders the vector pan/zoom execution DAG canvas alongside zoom controls, atomic bundle chips,
//! and a synchronized accessible Steps Table (`hpm.railmap.steps-grid`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use hpm_app_core::{PrivacyMode, RailEdgeView, RailMapSlice, RailNodeView, StatusTone};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, GlowClaimant};
use hpm_desktop_ui::{
    BadgeTone, RailEdgeItem, RailNodeItem, SharedRailMapGraph, font_mono, font_sans,
    font_sans_medium, map_status_tone, rail_map_canvas_shared, redact_monetary_tokens,
    status_badge, to_iced,
};
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};
use parking_lot::Mutex;

use crate::store::{
    A11Y_FULL_EMISSION_LIMIT, DEFAULT_A11Y_WINDOW_ROWS, DesktopMessage, HpmDesktopApp,
};
use crate::views::{
    dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, operate_hero_band, page_body,
    section_rule,
};

/// Maximum per-instance cached Rail Map DAG projections retained process-wide.
const MAX_TRACKED_RAIL_CACHES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RailNodeSig {
    id: String,
    label: String,
    chain: String,
    wave: u16,
    protocol: String,
    bundle_id: Option<String>,
    is_async_boundary: bool,
    tone: StatusTone,
}

impl RailNodeSig {
    fn from_node(n: &RailNodeView) -> Self {
        Self {
            id: n.id.clone(),
            label: n.label.clone(),
            chain: n.chain.clone(),
            wave: n.wave,
            protocol: n.protocol.clone(),
            bundle_id: n.bundle_id.clone(),
            is_async_boundary: n.is_async_boundary,
            tone: n.tone,
        }
    }

    fn matches(&self, n: &RailNodeView) -> bool {
        self.id == n.id
            && self.label == n.label
            && self.chain == n.chain
            && self.wave == n.wave
            && self.protocol == n.protocol
            && self.bundle_id == n.bundle_id
            && self.is_async_boundary == n.is_async_boundary
            && self.tone == n.tone
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RailEdgeSig {
    from_id: String,
    to_id: String,
    label: String,
    amount_display: String,
}

impl RailEdgeSig {
    fn from_edge(e: &RailEdgeView) -> Self {
        Self {
            from_id: e.from_id.clone(),
            to_id: e.to_id.clone(),
            label: e.label.clone(),
            amount_display: e.amount_display.clone(),
        }
    }

    fn matches(&self, e: &RailEdgeView) -> bool {
        self.from_id == e.from_id
            && self.to_id == e.to_id
            && self.label == e.label
            && self.amount_display == e.amount_display
    }
}

fn node_sig_matches(sig: Option<&RailNodeSig>, node: Option<&RailNodeView>) -> bool {
    match (sig, node) {
        (Some(s), Some(n)) => s.matches(n),
        (None, None) => true,
        _ => false,
    }
}

fn edge_sig_matches(sig: Option<&RailEdgeSig>, edge: Option<&RailEdgeView>) -> bool {
    match (sig, edge) {
        (Some(s), Some(e)) => s.matches(e),
        (None, None) => true,
        _ => false,
    }
}

struct CachedRailMapGraph {
    rail_map_rev: u64,
    glow_live: bool,
    layout_hash: String,
    chains_ptr: usize,
    chains: Vec<String>,
    nodes_ptr: usize,
    nodes_len: usize,
    edges_ptr: usize,
    edges_len: usize,
    first_node: Option<RailNodeSig>,
    mid_node: Option<RailNodeSig>,
    last_node: Option<RailNodeSig>,
    first_edge: Option<RailEdgeSig>,
    mid_edge: Option<RailEdgeSig>,
    last_edge: Option<RailEdgeSig>,
    graph: Arc<SharedRailMapGraph>,
}

static RAIL_MAP_GRAPH_CACHES: OnceLock<Mutex<HashMap<usize, CachedRailMapGraph>>> = OnceLock::new();

fn rail_map_graph_cache_store() -> &'static Mutex<HashMap<usize, CachedRailMapGraph>> {
    RAIL_MAP_GRAPH_CACHES.get_or_init(|| Mutex::new(HashMap::new()))
}

const INLINE_LANE_CAP: usize = 16;
const INLINE_ASYNC_CAP: usize = 8;

#[inline]
fn resolve_edge_dedup_label<'a>(amount_display: &str, raw_label: &'a str) -> &'a str {
    let trimmed_label = raw_label.trim();
    amount_display
        .split_whitespace()
        .last()
        .and_then(|unit| {
            trimmed_label
                .strip_prefix(unit)
                .filter(|rest| rest.is_empty() || !rest.starts_with(char::is_alphanumeric))
                .map(str::trim)
        })
        .unwrap_or(trimmed_label)
}

#[inline]
fn format_u16_stack(mut v: u16, buf: &mut [u8; 5]) -> &str {
    let mut pos = buf.len();
    loop {
        pos = pos.saturating_sub(1);
        let digit = u8::try_from(v % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    buf.get(pos..)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("0")
}

fn eq_humanize_snake_words(target: &str, raw: &str) -> bool {
    let mut target_chars = target.chars();
    let mut wrote_any = false;
    for word in raw.split(['_', '-']).filter(|w| !w.is_empty()) {
        if wrote_any && target_chars.next() != Some(' ') {
            return false;
        }
        let mut word_chars = word.chars();
        if let Some(first) = word_chars.next() {
            if wrote_any {
                if target_chars.next() != Some(first) {
                    return false;
                }
            } else {
                for uc in first.to_uppercase() {
                    if target_chars.next() != Some(uc) {
                        return false;
                    }
                }
            }
            for ch in word_chars {
                if target_chars.next() != Some(ch) {
                    return false;
                }
            }
            wrote_any = true;
        }
    }
    if wrote_any {
        target_chars.next().is_none()
    } else {
        target == raw
    }
}

#[inline]
fn known_chain_label(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("ethereum") || trimmed.eq_ignore_ascii_case("eth") {
        Some("Ethereum")
    } else if trimmed.eq_ignore_ascii_case("base") {
        Some("Base")
    } else if trimmed.eq_ignore_ascii_case("arbitrum") || trimmed.eq_ignore_ascii_case("arb") {
        Some("Arbitrum")
    } else if trimmed.eq_ignore_ascii_case("optimism") || trimmed.eq_ignore_ascii_case("op") {
        Some("Optimism")
    } else {
        None
    }
}

#[inline]
fn known_protocol_label(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("aave_v3") || trimmed.eq_ignore_ascii_case("aave-v3") {
        Some("Aave v3")
    } else if trimmed.eq_ignore_ascii_case("across_v3") || trimmed.eq_ignore_ascii_case("across-v3")
    {
        Some("Across v3")
    } else if trimmed.eq_ignore_ascii_case("aerodrome") {
        Some("Aerodrome")
    } else if trimmed.eq_ignore_ascii_case("hpm_guard") {
        Some("GuardV2")
    } else if trimmed.eq_ignore_ascii_case("pendle_v4") || trimmed.eq_ignore_ascii_case("pendle-v4")
    {
        Some("Pendle v4")
    } else {
        None
    }
}

#[inline]
fn eq_chain(target: &str, raw: &str) -> bool {
    known_chain_label(raw).map_or_else(
        || eq_humanize_snake_words(target, raw),
        |known| target == known,
    )
}

#[inline]
fn eq_node_subtitle(target: &str, protocol: &str, wave: u16) -> bool {
    let mut wave_buf = [0u8; 5];
    let wave_str = format_u16_stack(wave, &mut wave_buf);
    let Some(before_wave) = target.strip_suffix(wave_str) else {
        return false;
    };
    let Some(proto_part) = before_wave.strip_suffix(" · Wave ") else {
        return false;
    };
    known_protocol_label(protocol).map_or_else(
        || eq_humanize_snake_words(proto_part, protocol),
        |known| proto_part == known,
    )
}

#[inline]
fn eq_edge_label(target: &str, amount_display: &str, raw_label: &str) -> bool {
    let dedup = resolve_edge_dedup_label(amount_display, raw_label);
    if dedup.is_empty() {
        target == amount_display
    } else if amount_display.trim().is_empty() {
        target == dedup
    } else {
        target
            .strip_prefix(amount_display)
            .and_then(|rest| rest.strip_prefix(' '))
            == Some(dedup)
    }
}

/// Zero-allocation full equality verification between a cached [`SharedRailMapGraph`] and a live
/// [`RailMapSlice`] (used when `rail_map_rev` bumps for non-structural changes like
/// `SelectRailNode` or status updates so the entire graph & pre-indexed layout reuse `O(1)`).
fn graph_matches_slice(graph: &SharedRailMapGraph, rm: &RailMapSlice, glow_live: bool) -> bool {
    let cached_nodes = graph.nodes();
    let cached_edges = graph.edges();
    if cached_nodes.len() != rm.nodes.len() || cached_edges.len() != rm.edges.len() {
        return false;
    }
    let mut lane_inline = [0usize; INLINE_LANE_CAP];
    let mut lane_overflow: Vec<usize> = if rm.chains.len() > INLINE_LANE_CAP {
        vec![0; rm.chains.len()]
    } else {
        Vec::new()
    };
    let per_lane_col: &mut [usize] = if lane_overflow.is_empty() {
        &mut lane_inline
    } else {
        &mut lane_overflow
    };
    let mut live_assigned = false;
    for (n, cn) in rm.nodes.iter().zip(cached_nodes.iter()) {
        let lane = rm
            .chains
            .iter()
            .position(|c| c.eq_ignore_ascii_case(&n.chain))
            .unwrap_or(0);
        let col = usize::from(n.wave).max(per_lane_col.get(lane).copied().unwrap_or(0));
        if let Some(slot) = per_lane_col.get_mut(lane) {
            *slot = col.saturating_add(1);
        }
        let is_live_glow =
            if glow_live && !live_assigned && matches!(n.tone, hpm_app_core::StatusTone::Active) {
                live_assigned = true;
                true
            } else {
                false
            };
        let symbol = if n.is_async_boundary {
            GlacierSymbol::BridgeAttested
        } else {
            HpmDesktopApp::symbol_for_tone(n.tone)
        };
        if cn.lane != lane
            || cn.column != col
            || cn.is_live_glow != is_live_glow
            || cn.symbol != symbol
            || cn.is_bridge != n.is_async_boundary
            || cn.id != n.id
            || cn.title != n.label
            || cn.bundle_id != n.bundle_id
            || !eq_chain(&cn.chain, &n.chain)
            || !eq_node_subtitle(&cn.subtitle, &n.protocol, n.wave)
        {
            return false;
        }
    }
    // Since every node `(id, is_async_boundary)` matched verbatim, `async_node_ids` is identical,
    // so checking `(from_id, to_id, label)` guarantees `ce.is_async` is bit-exact too.
    for (e, ce) in rm.edges.iter().zip(cached_edges.iter()) {
        if ce.from_id != e.from_id
            || ce.to_id != e.to_id
            || !eq_edge_label(&ce.label, &e.amount_display, &e.label)
        {
            return false;
        }
    }
    true
}

fn build_shared_rail_map_graph(rm: &RailMapSlice, glow_live: bool) -> Arc<SharedRailMapGraph> {
    let mut lane_inline = [0usize; INLINE_LANE_CAP];
    let mut lane_overflow: Vec<usize> = if rm.chains.len() > INLINE_LANE_CAP {
        vec![0; rm.chains.len()]
    } else {
        Vec::new()
    };
    let per_lane_col: &mut [usize] = if lane_overflow.is_empty() {
        &mut lane_inline
    } else {
        &mut lane_overflow
    };
    let mut live_assigned = false;
    let mut async_inline = [""; INLINE_ASYNC_CAP];
    let mut async_inline_len = 0usize;
    let mut async_overflow: Option<HashSet<&str>> = None;

    let mut nodes = Vec::with_capacity(rm.nodes.len());
    for n in &rm.nodes {
        let lane = rm
            .chains
            .iter()
            .position(|c| c.eq_ignore_ascii_case(&n.chain))
            .unwrap_or(0);
        let col = usize::from(n.wave).max(per_lane_col.get(lane).copied().unwrap_or(0));
        if let Some(slot) = per_lane_col.get_mut(lane) {
            *slot = col.saturating_add(1);
        }
        let is_live_glow =
            if glow_live && !live_assigned && matches!(n.tone, hpm_app_core::StatusTone::Active) {
                live_assigned = true;
                true
            } else {
                false
            };
        let symbol = if n.is_async_boundary {
            if let Some(set) = async_overflow.as_mut() {
                set.insert(n.id.as_str());
            } else if let Some(slot) = async_inline.get_mut(async_inline_len) {
                *slot = n.id.as_str();
                async_inline_len = async_inline_len.saturating_add(1);
            } else {
                let mut set = HashSet::with_capacity(INLINE_ASYNC_CAP.saturating_mul(2));
                for &id in &async_inline {
                    set.insert(id);
                }
                set.insert(n.id.as_str());
                async_overflow = Some(set);
            }
            GlacierSymbol::BridgeAttested
        } else {
            HpmDesktopApp::symbol_for_tone(n.tone)
        };
        nodes.push(RailNodeItem {
            id: n.id.clone(),
            title: n.label.clone(),
            subtitle: format!("{} · Wave {}", humanize_protocol_cow(&n.protocol), n.wave),
            chain: humanize_chain(&n.chain),
            lane,
            column: col,
            symbol,
            is_bridge: n.is_async_boundary,
            bundle_id: n.bundle_id.clone(),
            is_live_glow,
        });
    }

    let async_slice = async_inline.get(..async_inline_len).unwrap_or(&[]);
    let is_async_node = |id: &str| -> bool {
        if let Some(set) = async_overflow.as_ref() {
            set.contains(id)
        } else {
            !async_slice.is_empty() && async_slice.contains(&id)
        }
    };

    let mut edges = Vec::with_capacity(rm.edges.len());
    for e in &rm.edges {
        let is_async = is_async_node(e.from_id.as_str()) || is_async_node(e.to_id.as_str());
        let dedup_label = resolve_edge_dedup_label(&e.amount_display, &e.label);
        let label = if dedup_label.is_empty() {
            e.amount_display.clone()
        } else if e.amount_display.trim().is_empty() {
            dedup_label.to_owned()
        } else {
            format!("{} {dedup_label}", e.amount_display)
        };
        edges.push(RailEdgeItem {
            from_id: e.from_id.clone(),
            to_id: e.to_id.clone(),
            label,
            is_async,
        });
    }

    let lanes = if rm.chains.is_empty() {
        vec!["Ethereum".to_owned(), "Base".to_owned()]
    } else {
        rm.chains.iter().map(|c| humanize_chain(c)).collect()
    };

    Arc::new(SharedRailMapGraph::new(
        lanes,
        rm.layout_hash.clone(),
        nodes,
        edges,
    ))
}

fn cached_shared_rail_map_graph(app: &HpmDesktopApp, glow_live: bool) -> Arc<SharedRailMapGraph> {
    let rm = &app.snapshot.rail_map;
    let rail_map_rev = app.snapshot.slice_revs.rail_map_rev;
    let chains_ptr = rm.chains.as_ptr().addr();
    let nodes_ptr = rm.nodes.as_ptr().addr();
    let nodes_len = rm.nodes.len();
    let edges_ptr = rm.edges.as_ptr().addr();
    let edges_len = rm.edges.len();
    let first_node = rm.nodes.first();
    let mid_node = rm.nodes.get(nodes_len / 2);
    let last_node = rm.nodes.last();
    let first_edge = rm.edges.first();
    let mid_edge = rm.edges.get(edges_len / 2);
    let last_edge = rm.edges.last();
    let key = Arc::as_ptr(&app.core).addr();

    {
        let mut map = rail_map_graph_cache_store().lock();
        if let Some(entry) = map.get_mut(&key)
            && entry.glow_live == glow_live
            && entry.layout_hash == rm.layout_hash
            && entry.chains == rm.chains
            && entry.nodes_len == nodes_len
            && entry.edges_len == edges_len
            && node_sig_matches(entry.first_node.as_ref(), first_node)
            && node_sig_matches(entry.mid_node.as_ref(), mid_node)
            && node_sig_matches(entry.last_node.as_ref(), last_node)
            && edge_sig_matches(entry.first_edge.as_ref(), first_edge)
            && edge_sig_matches(entry.mid_edge.as_ref(), mid_edge)
            && edge_sig_matches(entry.last_edge.as_ref(), last_edge)
        {
            if entry.rail_map_rev == rail_map_rev
                && entry.chains_ptr == chains_ptr
                && entry.nodes_ptr == nodes_ptr
                && entry.edges_ptr == edges_ptr
            {
                return Arc::clone(&entry.graph);
            }
            if graph_matches_slice(&entry.graph, rm, glow_live) {
                entry.rail_map_rev = rail_map_rev;
                entry.chains_ptr = chains_ptr;
                entry.nodes_ptr = nodes_ptr;
                entry.edges_ptr = edges_ptr;
                return Arc::clone(&entry.graph);
            }
        }
    }

    let graph = build_shared_rail_map_graph(rm, glow_live);
    let mut map = rail_map_graph_cache_store().lock();
    if map.len() >= MAX_TRACKED_RAIL_CACHES && !map.contains_key(&key) {
        map.clear();
    }
    let _ = map.insert(
        key,
        CachedRailMapGraph {
            rail_map_rev,
            glow_live,
            layout_hash: rm.layout_hash.clone(),
            chains_ptr,
            chains: rm.chains.clone(),
            nodes_ptr,
            nodes_len,
            edges_ptr,
            edges_len,
            first_node: first_node.map(RailNodeSig::from_node),
            mid_node: mid_node.map(RailNodeSig::from_node),
            last_node: last_node.map(RailNodeSig::from_node),
            first_edge: first_edge.map(RailEdgeSig::from_edge),
            mid_edge: mid_edge.map(RailEdgeSig::from_edge),
            last_edge: last_edge.map(RailEdgeSig::from_edge),
            graph: Arc::clone(&graph),
        },
    );
    graph
}

/// Render the Rail Map route.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let rm = &app.snapshot.rail_map;
    let glow_live = app.glow_arbitrator().winner() == Some(GlowClaimant::LiveNode);

    let zoom_controls = row![
        status_badge(
            GlacierSymbol::AtomicBundle,
            humanize_async_strategy_cow(&rm.async_strategy),
            BadgeTone::Neutral,
            theme,
        ),
        ghost_chip_button("Zoom −", false, DesktopMessage::ZoomRailMap(-0.15), theme),
        ghost_chip_button(
            format!("{:.0}%", app.rail_zoom * 100.0),
            false,
            DesktopMessage::ResetRailZoom,
            theme,
        ),
        ghost_chip_button("Zoom +", false, DesktopMessage::ZoomRailMap(0.15), theme),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let sub_bar = dark_sub_bar(
        &[
            (
                "HCL Editor",
                false,
                DesktopMessage::Navigate(hpm_app_core::Route::Score),
            ),
            (
                "Rail Map",
                true,
                DesktopMessage::Navigate(hpm_app_core::Route::RailMap),
            ),
        ],
        theme,
    );

    let short_hash = rm.layout_hash.get(..12).unwrap_or(&rm.layout_hash);
    let header = operate_hero_band(
        "Rail Map",
        format!(
            "Execution legs, atomicity boundaries, and settlement checks · layout {short_hash}…"
        ),
        Some(zoom_controls.into()),
        theme,
    );

    let graph = cached_shared_rail_map_graph(app, glow_live);
    let dag = rail_map_canvas_shared(
        graph,
        rm.selected_node_id.clone(),
        app.rail_zoom,
        theme,
        DesktopMessage::SelectRailNode,
    );

    // Synchronized accessible Steps Table (`hpm.railmap.steps-grid`)
    let mut table = column![
        text("Synchronized Execution Steps")
            .size(theme.type_scale.title_px)
            .font(font_sans_medium())
            .color(to_iced(p.ink)),
        row![
            text("Step")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(3)),
            text("Chain / Wave")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(2)),
            text("Lowered ABI summary")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(4)),
            text("Status")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(2)),
        ]
        .padding([6, 8]),
        section_rule(theme),
    ]
    .spacing(4);

    let total_steps = rm.nodes.len();
    let (win_start, win_end) = rail_steps_window(total_steps, app.rail_a11y_window_start);
    let visible_steps = visible_rail_steps(app);

    let sig_wash = to_iced(p.signal_wash);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let redacted = app.snapshot.shell.privacy == PrivacyMode::Redacted;
    for n in visible_steps {
        let selected = rm.selected_node_id.as_deref() == Some(n.id.as_str());
        let abi_display: Cow<'a, str> = if redacted {
            Cow::Owned(redact_monetary_tokens(&n.abi_summary))
        } else {
            Cow::Borrowed(n.abi_summary.as_str())
        };
        let step_row = button(
            row![
                column![
                    text(n.label.as_str())
                        .size(theme.type_scale.body_px)
                        .font(font_sans_medium())
                        .color(ink_c),
                    text(format!(
                        "{} · {}",
                        humanize_protocol_cow(&n.protocol),
                        humanize_kind_cow(&n.kind)
                    ))
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_sans())
                    .color(ink3_c),
                ]
                .width(Length::FillPortion(3)),
                text(format!("{} · W{}", humanize_chain_cow(&n.chain), n.wave))
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(ink2_c)
                    .width(Length::FillPortion(2)),
                text(abi_display)
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_mono())
                    .color(ink2_c)
                    .width(Length::FillPortion(4)),
                container(status_badge(
                    if n.is_async_boundary {
                        GlacierSymbol::BridgeAttested
                    } else {
                        HpmDesktopApp::symbol_for_tone(n.tone)
                    },
                    humanize_node_status_cow(&n.status),
                    map_status_tone(n.tone),
                    theme,
                ))
                .width(Length::FillPortion(2)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .on_press(DesktopMessage::SelectRailNode(n.id.clone()))
        .width(Length::Fill)
        .padding([8, 8])
        .style(move |_t, status| {
            let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: if selected || hovered {
                    Some(Background::Color(sig_wash))
                } else {
                    None
                },
                text_color: ink_c,
                border: Border::default(),
                ..button::Style::default()
            }
        });
        table = table.push(step_row).push(section_rule(theme));
    }

    if total_steps > A11Y_FULL_EMISSION_LIMIT {
        let can_prev = win_start > 0;
        let can_next = win_end < total_steps;
        let page_step = isize::try_from(DEFAULT_A11Y_WINDOW_ROWS).unwrap_or(40);
        table = table.push(
            container(
                row![
                    text(format!(
                        "Showing steps {}–{} of {total_steps}",
                        win_start.saturating_add(1),
                        win_end
                    ))
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_mono())
                    .color(ink3_c),
                    container(text("")).width(Length::Fill),
                    ghost_chip_button_opt(
                        "Prev",
                        false,
                        can_prev.then_some(DesktopMessage::A11yWindowStep(-page_step)),
                        theme,
                    ),
                    ghost_chip_button_opt(
                        "Next",
                        false,
                        can_next.then_some(DesktopMessage::A11yWindowStep(page_step)),
                        theme,
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([6, 8]),
        );
    }

    column![
        sub_bar,
        header,
        page_body(
            container(
                column![dag, table]
                    .spacing(18)
                    .max_width(1_240.0)
                    .width(Length::Fill),
            )
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .into(),
        ),
    ]
    .width(Length::Fill)
    .into()
}

/// Computes the half-open `[start, end)` step slice rendered in the Synchronized Execution Steps
/// table: full `0..total_steps` when `total_steps <= A11Y_FULL_EMISSION_LIMIT` (`64`), otherwise
/// a `DEFAULT_A11Y_WINDOW_ROWS` (`40`)-row window anchored at the clamped navigation offset
/// `window_start` (`app.rail_a11y_window_start`), staying synchronized with `MainCanvasScrolled`,
/// `A11yWindowStep`, and `SelectRailNode`.
const fn rail_steps_window(total_steps: usize, window_start: usize) -> (usize, usize) {
    if total_steps <= A11Y_FULL_EMISSION_LIMIT {
        return (0, total_steps);
    }
    let max_start = total_steps.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
    let start = if window_start < max_start {
        window_start
    } else {
        max_start
    };
    let raw_end = start.saturating_add(DEFAULT_A11Y_WINDOW_ROWS);
    let end = if raw_end < total_steps {
        raw_end
    } else {
        total_steps
    };
    (start, end)
}

/// Returns the visible step slice currently rendered in the Synchronized Execution Steps table.
fn visible_rail_steps(app: &HpmDesktopApp) -> &[hpm_app_core::RailNodeView] {
    let nodes = &app.snapshot.rail_map.nodes;
    let (win_start, win_end) = rail_steps_window(nodes.len(), app.rail_a11y_window_start);
    nodes.get(win_start..win_end).unwrap_or(&[])
}

fn humanize_async_strategy_cow(raw: &str) -> Cow<'static, str> {
    match raw.trim() {
        "parallel_pre_async" => Cow::Borrowed("Parallel pre-async"),
        "sequential_source_first" => Cow::Borrowed("Sequential source-first"),
        other => Cow::Owned(humanize_snake_words(other)),
    }
}

#[cfg(test)]
fn humanize_async_strategy(raw: &str) -> String {
    humanize_async_strategy_cow(raw).into_owned()
}

fn humanize_kind_cow(raw: &str) -> Cow<'static, str> {
    match raw {
        "position" => Cow::Borrowed("Position"),
        "swap" => Cow::Borrowed("Swap"),
        "bridge" => Cow::Borrowed("Bridge"),
        "guard" => Cow::Borrowed("Guard"),
        "call" => Cow::Borrowed("Call"),
        "swap_and_deposit" => Cow::Borrowed("Swap and deposit"),
        "approve" => Cow::Borrowed("Approve"),
        "deposit" => Cow::Borrowed("Deposit"),
        "withdraw" => Cow::Borrowed("Withdraw"),
        "rebalance" => Cow::Borrowed("Rebalance"),
        "harvest" => Cow::Borrowed("Harvest"),
        _ => Cow::Owned(humanize_snake_words(raw)),
    }
}

fn humanize_chain_cow(raw: &str) -> Cow<'static, str> {
    known_chain_label(raw).map_or_else(|| Cow::Owned(humanize_snake_words(raw)), Cow::Borrowed)
}

fn humanize_chain(raw: &str) -> String {
    humanize_chain_cow(raw).into_owned()
}

fn humanize_protocol_cow(raw: &str) -> Cow<'static, str> {
    known_protocol_label(raw).map_or_else(|| Cow::Owned(humanize_snake_words(raw)), Cow::Borrowed)
}

#[cfg(test)]
fn humanize_protocol(raw: &str) -> String {
    humanize_protocol_cow(raw).into_owned()
}

fn humanize_node_status_cow(raw: &str) -> std::borrow::Cow<'static, str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("ready") {
        std::borrow::Cow::Borrowed("Ready")
    } else if trimmed.eq_ignore_ascii_case("async_boundary") {
        std::borrow::Cow::Borrowed("Async boundary")
    } else if trimmed.eq_ignore_ascii_case("awaiting_resim") {
        std::borrow::Cow::Borrowed("Awaiting re-sim")
    } else if trimmed.eq_ignore_ascii_case("enforced") {
        std::borrow::Cow::Borrowed("Enforced")
    } else if trimmed.eq_ignore_ascii_case("settled") {
        std::borrow::Cow::Borrowed("Settled")
    } else if trimmed.eq_ignore_ascii_case("pending") {
        std::borrow::Cow::Borrowed("Pending")
    } else if trimmed.eq_ignore_ascii_case("blocked") {
        std::borrow::Cow::Borrowed("Blocked")
    } else {
        std::borrow::Cow::Owned(humanize_snake_words(raw))
    }
}

fn humanize_snake_words(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (idx, word) in raw.split(['_', '-']).filter(|w| !w.is_empty()).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            if idx == 0 {
                out.extend(first.to_uppercase());
            } else {
                out.push(first);
            }
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() { raw.to_owned() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_app_core::{RailNodeView, StatusTone, TestHarnessConfig};
    use std::borrow::Cow;

    fn make_steps_app(count: usize, selected: Option<&str>) -> HpmDesktopApp {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::default(), None, true);
        let _ = app.update(DesktopMessage::Navigate(hpm_app_core::Route::RailMap));
        app.rail_a11y_window_start = 0;
        app.snapshot.rail_map.chains = vec!["ethereum".to_owned(), "base".to_owned()];
        app.snapshot.rail_map.edges.clear();
        app.snapshot.rail_map.nodes = (0..count)
            .map(|i| RailNodeView {
                id: format!("step-{i}"),
                label: format!("Leg #{i}"),
                chain: if i.is_multiple_of(2) {
                    "ethereum".to_owned()
                } else {
                    "base".to_owned()
                },
                wave: u16::try_from(i % 4).unwrap_or(0),
                kind: "swap_and_deposit".to_owned(),
                protocol: "aave_v3".to_owned(),
                bundle_id: None,
                status: "ready".to_owned(),
                abi_summary: format!("swap({i})"),
                is_async_boundary: false,
                tone: StatusTone::Lagoon,
            })
            .collect();
        app.snapshot.rail_map.selected_node_id = selected.map(str::to_owned);
        app
    }

    #[test]
    fn rail_steps_window_renders_full_table_up_to_64_steps() {
        for total in [0usize, 1, 4, 32, 63, 64] {
            assert_eq!(rail_steps_window(total, 0), (0, total));
            assert_eq!(rail_steps_window(total, 20), (0, total));
            assert_eq!(rail_steps_window(total, total), (0, total));
        }
        let app = make_steps_app(64, Some("step-32"));
        assert_eq!(visible_rail_steps(&app).len(), 64);
        let theme = app.desktop_theme();
        let _ = view(&app, &theme);
    }

    #[test]
    fn rail_steps_window_clamps_navigation_start_above_64() {
        assert_eq!(rail_steps_window(1_000, 0), (0, 40));
        assert_eq!(rail_steps_window(1_000, 40), (40, 80));
        assert_eq!(rail_steps_window(1_000, 480), (480, 520));
        assert_eq!(rail_steps_window(1_000, 960), (960, 1_000));
        assert_eq!(rail_steps_window(1_000, 999), (960, 1_000));
        // Out-of-bounds window start clamps cleanly to the trailing 40-row window.
        assert_eq!(rail_steps_window(1_000, 5_000), (960, 1_000));

        // Exhaustive invariant across every start offset on a 200-step DAG.
        for start_in in 0..=220usize {
            let (start, end) = rail_steps_window(200, start_in);
            assert_eq!(end.saturating_sub(start), DEFAULT_A11Y_WINDOW_ROWS);
            assert!(end <= 200);
            assert_eq!(end.saturating_sub(start), end - (start + 1) + 1);
        }
    }

    #[test]
    fn rail_steps_window_tracks_navigation_without_selection_and_selection_slides_window() {
        let mut app = make_steps_app(300, None);
        assert!(app.snapshot.rail_map.selected_node_id.is_none());

        // Initial window shows steps 0..40.
        let initial = visible_rail_steps(&app);
        assert_eq!(initial.len(), DEFAULT_A11Y_WINDOW_ROWS);
        assert_eq!(initial.first().map(|n| n.id.as_str()), Some("step-0"));
        assert_eq!(initial.last().map(|n| n.id.as_str()), Some("step-39"));

        // PageDown (A11yWindowStep(+40)) with NO selection advances visible slice to steps 40..80.
        let page_step = isize::try_from(DEFAULT_A11Y_WINDOW_ROWS).unwrap_or(40);
        let _ = app.update(DesktopMessage::A11yWindowStep(page_step));
        assert_eq!(app.rail_a11y_window_start, 40);
        let page2 = visible_rail_steps(&app);
        assert_eq!(page2.first().map(|n| n.id.as_str()), Some("step-40"));
        assert_eq!(page2.last().map(|n| n.id.as_str()), Some("step-79"));

        // MainCanvasScrolled at 50% with NO selection advances visible slice to middle steps.
        let _ = app.update(DesktopMessage::MainCanvasScrolled {
            offset_y_px: 4_000.0,
            content_height_px: 8_800.0,
            viewport_height_px: 800.0,
        });
        assert_eq!(app.rail_a11y_window_start, 130);
        let mid = visible_rail_steps(&app);
        assert_eq!(mid.first().map(|n| n.id.as_str()), Some("step-130"));
        assert_eq!(mid.last().map(|n| n.id.as_str()), Some("step-169"));

        // End (A11yWindowStep(isize::MAX)) with NO selection reveals the final steps 260..300!
        let _ = app.update(DesktopMessage::A11yWindowStep(isize::MAX));
        assert_eq!(app.rail_a11y_window_start, 260);
        let tail = visible_rail_steps(&app);
        assert_eq!(tail.len(), DEFAULT_A11Y_WINDOW_ROWS);
        assert_eq!(tail.first().map(|n| n.id.as_str()), Some("step-260"));
        assert_eq!(tail.last().map(|n| n.id.as_str()), Some("step-299"));

        // Home returns cleanly to steps 0..40.
        let _ = app.update(DesktopMessage::A11yWindowStep(isize::MIN));
        assert_eq!(app.rail_a11y_window_start, 0);
        assert_eq!(
            visible_rail_steps(&app).first().map(|n| n.id.as_str()),
            Some("step-0")
        );

        // Selecting a far step slides rail_a11y_window_start so the rendered table centers on it.
        // Restore the synthetic 300-step list after `dispatch_core` clones the empty demo core snapshot.
        let synthetic_nodes = app.snapshot.rail_map.nodes.clone();
        let _ = app.update(DesktopMessage::SelectRailNode("step-180".to_owned()));
        app.snapshot.rail_map.nodes = synthetic_nodes;
        assert_eq!(app.rail_a11y_window_start, 160);
        assert_eq!(
            app.snapshot.rail_map.selected_node_id.as_deref(),
            Some("step-180")
        );
        let selected_slice = visible_rail_steps(&app);
        assert_eq!(
            selected_slice.first().map(|n| n.id.as_str()),
            Some("step-160")
        );
        assert_eq!(
            selected_slice.last().map(|n| n.id.as_str()),
            Some("step-199")
        );

        // Navigating with End while a mid step remains selected still reveals the final steps.
        let _ = app.update(DesktopMessage::A11yWindowStep(isize::MAX));
        assert_eq!(app.rail_a11y_window_start, 260);
        assert_eq!(
            visible_rail_steps(&app).last().map(|n| n.id.as_str()),
            Some("step-299")
        );

        // Render smoke check at start, middle, and tail windows.
        for start in [0usize, 130, 260] {
            app.rail_a11y_window_start = start;
            let theme = app.desktop_theme();
            let _ = view(&app, &theme);
        }
    }

    #[test]
    fn cow_humanizers_zero_alloc_for_known_slugs_and_match_fallback_verbatim() {
        let chain_cases = [
            ("ethereum", "Ethereum", true),
            ("ETH", "Ethereum", true),
            ("  Base ", "Base", true),
            ("Arbitrum", "Arbitrum", true),
            ("arb", "Arbitrum", true),
            ("OPTIMISM", "Optimism", true),
            ("op", "Optimism", true),
            ("polygon_zkevm", "Polygon zkevm", false),
            (" custom_chain ", " custom chain ", false),
            ("", "", false),
        ];
        for (input, expected, expect_borrowed) in chain_cases {
            let got = humanize_chain_cow(input);
            assert_eq!(got.as_ref(), expected, "chain input={input:?}");
            assert_eq!(matches!(got, Cow::Borrowed(_)), expect_borrowed);
            assert_eq!(humanize_chain(input), expected);
        }

        let proto_cases = [
            ("aave_v3", "Aave v3", true),
            ("AAVE-V3", "Aave v3", true),
            ("across_v3", "Across v3", true),
            ("Across-V3", "Across v3", true),
            ("aerodrome", "Aerodrome", true),
            ("HPM_GUARD", "GuardV2", true),
            ("pendle_v4", "Pendle v4", true),
            ("pendle-v4", "Pendle v4", true),
            ("morpho_blue", "Morpho blue", false),
            (" base ", " base ", false),
        ];
        for (input, expected, expect_borrowed) in proto_cases {
            let got = humanize_protocol_cow(input);
            assert_eq!(got.as_ref(), expected, "protocol input={input:?}");
            assert_eq!(matches!(got, Cow::Borrowed(_)), expect_borrowed);
            assert_eq!(humanize_protocol(input), expected);
        }

        let status_cases = [
            ("ready", "Ready", true),
            ("ASYNC_BOUNDARY", "Async boundary", true),
            ("awaiting_resim", "Awaiting re-sim", true),
            ("enforced", "Enforced", true),
            ("Settled", "Settled", true),
            ("pending", "Pending", true),
            ("BLOCKED", "Blocked", true),
            ("custom_state", "Custom state", false),
            ("", "", false),
        ];
        for (input, expected, expect_borrowed) in status_cases {
            let got = humanize_node_status_cow(input);
            assert_eq!(got.as_ref(), expected, "status input={input:?}");
            assert_eq!(matches!(got, Cow::Borrowed(_)), expect_borrowed);
        }

        assert_eq!(
            humanize_async_strategy("parallel_pre_async"),
            "Parallel pre-async"
        );
        assert_eq!(
            humanize_async_strategy("sequential_source_first"),
            "Sequential source-first"
        );
        assert_eq!(humanize_async_strategy("custom_mode"), "Custom mode");
    }

    #[test]
    fn cached_rail_map_graph_reuses_arc_across_zoom_and_invalidates_on_mutations() {
        let mut app = make_steps_app(80, Some("step-1"));
        app.snapshot.rail_map.edges.push(RailEdgeView {
            id: "edge-0".to_owned(),
            from_id: "step-0".to_owned(),
            to_id: "step-1".to_owned(),
            label: "USDC".to_owned(),
            amount_display: "10,000 USDC".to_owned(),
        });

        let g1 = cached_shared_rail_map_graph(&app, false);
        app.rail_zoom = 1.45;
        app.rail_a11y_window_start = 20;
        let g2 = cached_shared_rail_map_graph(&app, false);
        assert!(
            Arc::ptr_eq(&g1, &g2),
            "zoom and table paging must reuse cached Arc<SharedRailMapGraph>"
        );
        let expected = build_shared_rail_map_graph(&app.snapshot.rail_map, false);
        assert_eq!(g1.as_ref(), expected.as_ref());

        // Live glow toggle must invalidate immediately.
        let g_glow = cached_shared_rail_map_graph(&app, true);
        assert!(!Arc::ptr_eq(&g1, &g_glow));

        // Direct in-place node mutation WITHOUT bumping rail_map_rev still self-validates.
        if let Some(first) = app.snapshot.rail_map.nodes.first_mut() {
            first.label = "Mutated Leg #0".to_owned();
        }
        let g_node_mut = cached_shared_rail_map_graph(&app, true);
        assert!(!Arc::ptr_eq(&g_glow, &g_node_mut));
        assert_eq!(
            g_node_mut.nodes().first().map(|n| n.title.as_str()),
            Some("Mutated Leg #0")
        );

        // Direct in-place edge mutation WITHOUT bumping rail_map_rev still self-validates.
        if let Some(edge) = app.snapshot.rail_map.edges.first_mut() {
            edge.amount_display = "25,000 USDC".to_owned();
        }
        let g_edge_mut = cached_shared_rail_map_graph(&app, true);
        assert!(!Arc::ptr_eq(&g_node_mut, &g_edge_mut));
        assert_eq!(
            g_edge_mut.edges().first().map(|e| e.label.as_str()),
            Some("25,000 USDC")
        );
    }

    #[test]
    fn rev_bump_selection_reuses_cached_graph_and_detects_middle_mutations() {
        let mut app = make_steps_app(300, Some("step-0"));
        if let Some(n) = app.snapshot.rail_map.nodes.get_mut(10) {
            n.is_async_boundary = true;
        }
        if let Some(n) = app.snapshot.rail_map.nodes.get_mut(20) {
            n.protocol = "custom_dex_v2".to_owned();
            n.chain = "custom_l2".to_owned();
        }
        app.snapshot.rail_map.edges = (0..299)
            .map(|i| RailEdgeView {
                id: format!("edge-{i}"),
                from_id: format!("step-{i}"),
                to_id: format!("step-{}", i + 1),
                label: if i % 3 == 0 {
                    "USDC bridge".to_owned()
                } else {
                    String::new()
                },
                amount_display: format!("{} USDC", 1_000 + i),
            })
            .collect();

        let g0 = cached_shared_rail_map_graph(&app, false);
        assert_eq!(
            g0.as_ref(),
            build_shared_rail_map_graph(&app.snapshot.rail_map, false).as_ref()
        );

        // Simulate SelectRailNode: rev bumps + Vec reallocation via clone, graph data identical.
        app.snapshot.slice_revs.rail_map_rev = app.snapshot.slice_revs.rail_map_rev.wrapping_add(1);
        app.snapshot.rail_map.selected_node_id = Some("step-123".to_owned());
        app.snapshot.rail_map.nodes = app.snapshot.rail_map.nodes.clone();
        app.snapshot.rail_map.edges = app.snapshot.rail_map.edges.clone();
        let g1 = cached_shared_rail_map_graph(&app, false);
        assert!(
            Arc::ptr_eq(&g0, &g1),
            "rev-bump selection with unchanged graph must reuse Arc<SharedRailMapGraph>"
        );

        // Middle-index node mutation on rev bump (not first/mid/last sentinel!) must invalidate.
        app.snapshot.slice_revs.rail_map_rev = app.snapshot.slice_revs.rail_map_rev.wrapping_add(1);
        if let Some(n) = app.snapshot.rail_map.nodes.get_mut(77) {
            n.wave = 9;
        }
        let g2 = cached_shared_rail_map_graph(&app, false);
        assert!(!Arc::ptr_eq(&g1, &g2));
        assert_eq!(
            g2.as_ref(),
            build_shared_rail_map_graph(&app.snapshot.rail_map, false).as_ref()
        );

        // Middle-index async boundary flip on rev bump must invalidate edge is_async too.
        app.snapshot.slice_revs.rail_map_rev = app.snapshot.slice_revs.rail_map_rev.wrapping_add(1);
        if let Some(n) = app.snapshot.rail_map.nodes.get_mut(77) {
            n.is_async_boundary = true;
        }
        let g3 = cached_shared_rail_map_graph(&app, false);
        assert!(!Arc::ptr_eq(&g2, &g3));
        assert_eq!(
            g3.as_ref(),
            build_shared_rail_map_graph(&app.snapshot.rail_map, false).as_ref()
        );

        // Middle-index edge mutation on rev bump must invalidate.
        app.snapshot.slice_revs.rail_map_rev = app.snapshot.slice_revs.rail_map_rev.wrapping_add(1);
        if let Some(e) = app.snapshot.rail_map.edges.get_mut(77) {
            e.label = "ETH".to_owned();
        }
        let g4 = cached_shared_rail_map_graph(&app, false);
        assert!(!Arc::ptr_eq(&g3, &g4));
        assert_eq!(
            g4.as_ref(),
            build_shared_rail_map_graph(&app.snapshot.rail_map, false).as_ref()
        );
    }

    #[test]
    fn eq_humanize_snake_words_and_async_spillover_match_reference() {
        for raw in [
            "",
            "___",
            "aave_v3",
            "swap_and_deposit",
            "__leading-and--double__",
            " custom_chain ",
            "straße_v2",
            "polygon_zkevm",
        ] {
            let expected = humanize_snake_words(raw);
            assert!(eq_humanize_snake_words(&expected, raw), "raw={raw:?}");
            assert!(!eq_humanize_snake_words(&format!("{expected}!"), raw));
        }

        // Verify inline (<= 8) and spilled (> 8) async boundary node sets match identically.
        for async_count in [0usize, 1, 8, 9, 14] {
            let mut app = make_steps_app(20, None);
            for node in app.snapshot.rail_map.nodes.iter_mut().take(async_count) {
                node.is_async_boundary = true;
            }
            app.snapshot.rail_map.edges = (0..19)
                .map(|i| RailEdgeView {
                    id: format!("e-{i}"),
                    from_id: format!("step-{i}"),
                    to_id: format!("step-{}", i + 1),
                    label: String::new(),
                    amount_display: "100 USDC".to_owned(),
                })
                .collect();
            let g = build_shared_rail_map_graph(&app.snapshot.rail_map, false);
            for (i, edge) in g.edges().iter().enumerate() {
                let want_async = i < async_count || (i + 1) < async_count;
                assert_eq!(edge.is_async, want_async, "async_count={async_count} i={i}");
            }
        }
    }
}
