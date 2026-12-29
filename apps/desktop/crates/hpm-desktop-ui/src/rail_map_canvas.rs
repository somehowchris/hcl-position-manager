//! `RailMapCanvas` — Hardware-accelerated Lonser Rail Map DAG (`SPEC-16 §5.3`).
//!
//! Renders whisper-tinted chain swimlanes (`lane_tint_a` / `lane_tint_b`), `12px`-radius pill
//! nodes, `90°/45°` edges with circular port dots, corner-tick atomic bundle brackets
//! (`[ATOMIC · WEIROLL]`), bridge diamonds (`parallel_pre_async` vs `sequential_source_first`),
//! deterministic DAG-hash layout (`0px` shift on status ticks), and `>= 11px` semantic zoom floor.

use std::cell::Cell;
use std::sync::Arc;

use hpm_desktop_theme::{
    ContrastPreference, CvdPreference, DesktopTheme, GlacierAppearance, GlacierPalette,
    GlacierSymbol, ThemeConfig, TransparencyPreference,
};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Event, Geometry, Path, Stroke, Text};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::color::{font_mono, font_sans_medium, to_iced};

const FX_K: u64 = 0x517c_c1b7_2722_0a95;
const EMPTY_SLOT: u32 = u32::MAX;

#[inline]
const fn mix_u64(state: u64, word: u64) -> u64 {
    (state.rotate_left(5) ^ word).wrapping_mul(FX_K)
}

#[inline]
fn mix_u32_pair(state: u64, lo: u32, hi: u32) -> u64 {
    mix_u64(state, u64::from(lo) | (u64::from(hi) << 32))
}

#[inline]
fn mix_bytes(mut state: u64, bytes: &[u8]) -> u64 {
    let len = bytes.len();
    if len <= 16 {
        if let (Some(head), Some(tail)) = (bytes.first_chunk::<8>(), bytes.last_chunk::<8>()) {
            state = mix_u64(state, u64::from_le_bytes(*head));
            if len > 8 {
                state = mix_u64(state, u64::from_le_bytes(*tail));
            }
            return mix_u64(state, u64::try_from(len).unwrap_or(u64::MAX));
        }
        let mut word = 0u64;
        if let Some((&[b0, b1, b2, b3], rest)) = bytes.split_first_chunk::<4>() {
            word = u64::from(u32::from_le_bytes([b0, b1, b2, b3]));
            for (idx, &byte) in rest.iter().enumerate() {
                let shift = u32::try_from(idx.saturating_mul(8).saturating_add(32)).unwrap_or(32);
                word |= u64::from(byte) << shift;
            }
        } else {
            for (idx, &byte) in bytes.iter().enumerate() {
                let shift = u32::try_from(idx.saturating_mul(8)).unwrap_or(0);
                word |= u64::from(byte) << shift;
            }
        }
        state = mix_u64(state, word);
        return mix_u64(state, u64::try_from(len).unwrap_or(u64::MAX));
    }
    let (chunks, tail) = bytes.as_chunks::<8>();
    for chunk in chunks {
        state = mix_u64(state, u64::from_le_bytes(*chunk));
    }
    if !tail.is_empty()
        && let Some(last8) = bytes.last_chunk::<8>()
    {
        state = mix_u64(state, u64::from_le_bytes(*last8));
    }
    mix_u64(state, u64::try_from(len).unwrap_or(u64::MAX))
}

#[inline]
fn hash_str_u64(s: &str) -> u64 {
    mix_bytes(0x9e37_79b9_7f4a_7c15, s.as_bytes())
}

#[inline]
fn fold_hash_u32(h: u64) -> u32 {
    let folded = h ^ (h >> 32);
    u32::try_from(folded & 0xFFFF_FFFF).unwrap_or(0)
}

#[inline]
fn hash_str_u32(s: &str) -> u32 {
    fold_hash_u32(hash_str_u64(s))
}

#[inline]
const fn theme_config_bits(cfg: ThemeConfig) -> u64 {
    let b0: u64 = match cfg.appearance {
        GlacierAppearance::Dark => 1,
        _ => 0,
    };
    let b1: u64 = match cfg.contrast {
        ContrastPreference::More => 2,
        _ => 0,
    };
    let b2: u64 = match cfg.cvd {
        CvdPreference::Plus => 4,
        _ => 0,
    };
    let b3: u64 = match cfg.transparency {
        TransparencyPreference::Reduce => 8,
        _ => 0,
    };
    b0 | b1 | b2 | b3
}

#[inline]
const fn symbol_tag(symbol: GlacierSymbol) -> u64 {
    match symbol {
        GlacierSymbol::NotStarted => 1,
        GlacierSymbol::Simulated => 2,
        GlacierSymbol::Queued => 3,
        GlacierSymbol::Live => 4,
        GlacierSymbol::AwaitingApproval => 5,
        GlacierSymbol::Succeeded => 6,
        GlacierSymbol::FinalSealed => 7,
        GlacierSymbol::Caution => 8,
        GlacierSymbol::Failed => 9,
        GlacierSymbol::Critical => 10,
        GlacierSymbol::Incomplete => 11,
        GlacierSymbol::Skipped => 12,
        GlacierSymbol::BridgePending => 13,
        GlacierSymbol::BridgeAttested => 14,
        GlacierSymbol::BridgeFinalized => 15,
        GlacierSymbol::AtomicBundle => 16,
        GlacierSymbol::AlpinePeak => 17,
        _ => 18,
    }
}

/// Compact power-of-two open-addressed string index storing `(hash32, index)` pairs (8 B/slot)
/// with zero `RandomState` syscall overhead.
struct StrSlotTable {
    slots: Vec<(u32, u32)>,
    mask: usize,
    len: usize,
}

impl StrSlotTable {
    fn with_capacity(expected_items: usize) -> Self {
        let cap = expected_items
            .saturating_mul(2)
            .max(16)
            .checked_next_power_of_two()
            .unwrap_or(1 << 20);
        Self {
            slots: vec![(0, EMPTY_SLOT); cap],
            mask: cap.saturating_sub(1),
            len: 0,
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = self.slots.len().saturating_mul(2).max(16);
        let new_mask = new_cap.saturating_sub(1);
        let mut new_slots = vec![(0u32, EMPTY_SLOT); new_cap];
        for &(slot_h, slot_v) in &self.slots {
            if slot_v == EMPTY_SLOT {
                continue;
            }
            let mut idx = usize::try_from(slot_h).unwrap_or(0) & new_mask;
            for _ in 0..=new_mask {
                if let Some(dst) = new_slots.get_mut(idx)
                    && dst.1 == EMPTY_SLOT
                {
                    *dst = (slot_h, slot_v);
                    break;
                }
                idx = idx.wrapping_add(1) & new_mask;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    fn insert_first(&mut self, key: &str, value: u32, matches_key: impl Fn(u32) -> bool) {
        let _ = self.get_or_insert_hashed(hash_str_u32(key), value, matches_key);
    }

    #[inline]
    fn insert_first_hashed(&mut self, hash: u32, value: u32, matches_key: impl Fn(u32) -> bool) {
        let _ = self.get_or_insert_hashed(hash, value, matches_key);
    }

    #[inline]
    fn get_or_insert(
        &mut self,
        key: &str,
        next_value: u32,
        matches_key: impl Fn(u32) -> bool,
    ) -> (u32, bool) {
        self.get_or_insert_hashed(hash_str_u32(key), next_value, matches_key)
    }

    #[inline]
    fn get_or_insert_hashed(
        &mut self,
        hash: u32,
        next_value: u32,
        matches_key: impl Fn(u32) -> bool,
    ) -> (u32, bool) {
        if self.len.saturating_mul(2) >= self.slots.len() {
            self.grow();
        }
        let mut idx = usize::try_from(hash).unwrap_or(0) & self.mask;
        for _ in 0..=self.mask {
            let Some(&(slot_h, slot_v)) = self.slots.get(idx) else {
                return (next_value, false);
            };
            if slot_v == EMPTY_SLOT {
                if let Some(dst) = self.slots.get_mut(idx) {
                    *dst = (hash, next_value);
                    self.len = self.len.saturating_add(1);
                }
                return (next_value, true);
            }
            if slot_h == hash && matches_key(slot_v) {
                return (slot_v, false);
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
        (next_value, false)
    }

    #[inline]
    fn get(&self, key: &str, matches_key: impl Fn(u32) -> bool) -> Option<usize> {
        self.get_hashed(hash_str_u32(key), matches_key)
    }

    #[inline]
    fn get_hashed(&self, hash: u32, matches_key: impl Fn(u32) -> bool) -> Option<usize> {
        let mut idx = usize::try_from(hash).unwrap_or(0) & self.mask;
        for _ in 0..=self.mask {
            let &(slot_h, slot_v) = self.slots.get(idx)?;
            if slot_v == EMPTY_SLOT {
                return None;
            }
            if slot_h == hash && matches_key(slot_v) {
                return usize::try_from(slot_v).ok();
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
        None
    }
}

#[inline]
fn node_id_eq(nodes: &[RailNodeItem], ni: u32, key: &str) -> bool {
    usize::try_from(ni)
        .ok()
        .and_then(|u| nodes.get(u))
        .is_some_and(|n| n.id.as_str() == key)
}

/// Compact power-of-two `(column, lane) -> first_node_idx` table (8 B/slot) for `O(1)` hit-testing.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GridHitIndex {
    /// Each slot stores `(packed_u16_col_lane, node_idx)` (`EMPTY_SLOT` when unoccupied).
    slots: Vec<(u32, u32)>,
    mask: usize,
    complete: bool,
}

impl GridHitIndex {
    #[inline]
    fn pack_key(column: usize, lane: usize) -> Option<u32> {
        let col_u16 = u16::try_from(column).ok()?;
        let lane_u16 = u16::try_from(lane).ok()?;
        Some(u32::from(col_u16) | (u32::from(lane_u16) << 16))
    }

    #[inline]
    fn slot_pos(packed: u32, mask: usize) -> usize {
        let mixed = packed.wrapping_mul(0x9e37_79b1);
        let spread = mixed ^ (mixed >> 16);
        usize::try_from(spread).unwrap_or(0) & mask
    }

    fn build(nodes: &[RailNodeItem]) -> Self {
        if nodes.is_empty() {
            return Self {
                slots: Vec::new(),
                mask: 0,
                complete: true,
            };
        }
        let cap = nodes
            .len()
            .saturating_mul(2)
            .max(8)
            .checked_next_power_of_two()
            .unwrap_or(1 << 20);
        let mask = cap.saturating_sub(1);
        let mut slots = vec![(0u32, EMPTY_SLOT); cap];
        let mut complete = true;
        for (i, node) in nodes.iter().enumerate() {
            let (Some(packed), Ok(idx_u32)) =
                (Self::pack_key(node.column, node.lane), u32::try_from(i))
            else {
                complete = false;
                continue;
            };
            let mut pos = Self::slot_pos(packed, mask);
            for _ in 0..=mask {
                let Some(&(slot_k, slot_v)) = slots.get(pos) else {
                    break;
                };
                if slot_v == EMPTY_SLOT {
                    if let Some(dst) = slots.get_mut(pos) {
                        *dst = (packed, idx_u32);
                    }
                    break;
                }
                if slot_k == packed {
                    break;
                }
                pos = pos.wrapping_add(1) & mask;
            }
        }
        Self {
            slots,
            mask,
            complete,
        }
    }

    #[inline]
    fn get(&self, column: usize, lane: usize) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let packed = Self::pack_key(column, lane)?;
        let mut pos = Self::slot_pos(packed, self.mask);
        for _ in 0..=self.mask {
            let &(slot_k, slot_v) = self.slots.get(pos)?;
            if slot_v == EMPTY_SLOT {
                return None;
            }
            if slot_k == packed {
                return usize::try_from(slot_v).ok();
            }
            pos = pos.wrapping_add(1) & self.mask;
        }
        None
    }
}

fn f32_to_usize_floor(val: f32) -> usize {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let bits = val.to_bits();
    let exp_raw = (bits >> 23) & 0xFF;
    let Some(unbiased) = exp_raw.checked_sub(127) else {
        return 0;
    };
    let mantissa = (bits & 0x007F_FFFF) | 0x0080_0000;
    let raw_u32 = if unbiased <= 23 {
        mantissa >> (23 - unbiased)
    } else if unbiased < 31 {
        mantissa << (unbiased - 23)
    } else {
        u32::MAX
    };
    usize::try_from(raw_u32).unwrap_or(usize::MAX)
}

/// Single execution DAG node positioned in deterministic `(lane_index, column_index)` space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RailNodeItem {
    /// Stable step identifier (`hpm.railmap.node.<id>`).
    pub id: String,
    /// Human-readable step title (e.g. `"Aave v3 Withdraw"`).
    pub title: String,
    /// Short protocol / selector subtitle (`"withdraw(USDC, 50,000)"`).
    pub subtitle: String,
    /// Target chain label (`"Ethereum"`, `"Base"`, `"Arbitrum"`, `"Optimism"`).
    pub chain: String,
    /// Vertical swimlane index (`0..lanes.len()`).
    pub lane: usize,
    /// Horizontal topological column index (`0..N`).
    pub column: usize,
    /// Canonical status symbol (`SPEC-16 §5.1`).
    pub symbol: GlacierSymbol,
    /// True if this node is a cross-chain async bridge boundary (drawn with diamond marker).
    pub is_bridge: bool,
    /// Optional atomic bundle ID grouping sibling steps under corner-tick brackets.
    pub bundle_id: Option<String>,
    /// True if this node currently holds the live execution glow (via `GlowArbitrator`).
    pub is_live_glow: bool,
}

/// Directed dependency edge connecting two [`RailNodeItem`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RailEdgeItem {
    /// Source step ID.
    pub from_id: String,
    /// Destination step ID.
    pub to_id: String,
    /// Optional edge flow label (`"50,000 USDC"`).
    pub label: String,
    /// True for cross-chain async transit edges (dashed).
    pub is_async: bool,
}

/// Props for [`rail_map_canvas`].
#[derive(Clone, Debug, PartialEq)]
pub struct RailMapProps {
    /// Ordered chain swimlane titles.
    pub lanes: Vec<String>,
    /// Content-addressed DAG layout hash (`0px` shift on tick).
    pub layout_hash: String,
    /// Execution nodes.
    pub nodes: Vec<RailNodeItem>,
    /// Directed edges.
    pub edges: Vec<RailEdgeItem>,
    /// Currently selected step ID (rendered with `signal-ink` border & synced with Inspector).
    pub selected_id: Option<String>,
    /// Zoom factor (`0.35..=2.0`; labels automatically hide below `0.5` instead of shrinking `< 11px`).
    pub zoom: f32,
}

/// Pre-hashed, `Arc`-shareable Rail Map DAG graph for `120 Hz` canvas redraws.
///
/// Shared across frames so zoom, hover, selection, and table paging perform `O(1)` cloning and
/// `O(1)` `canvas::Cache` key checks instead of re-cloning and re-hashing every node and edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedRailMapGraph {
    lanes: Vec<String>,
    layout_hash: String,
    nodes: Vec<RailNodeItem>,
    edges: Vec<RailEdgeItem>,
    col_count: usize,
    graph_hash: u64,
    /// Precomputed `(edge_index, src_node_index, dst_node_index)` triples (independent of zoom/bounds).
    resolved_edges: Vec<(usize, usize, usize)>,
    /// Index of the first node carrying each distinct `bundle_id` in first-appearance order.
    bundle_first_node: Vec<usize>,
    /// Per-node bundle slot (`EMPTY_SLOT` when unbundled).
    node_bundle_slot: Vec<u32>,
    /// Precomputed `O(1)` `(column, lane) -> first_node_idx` table for canvas click hit-testing.
    grid_index: GridHitIndex,
}

impl SharedRailMapGraph {
    /// Construct a pre-hashed and pre-indexed [`SharedRailMapGraph`] from projected swimlanes,
    /// nodes, and edges.
    #[must_use]
    pub fn new(
        lanes: Vec<String>,
        layout_hash: String,
        nodes: Vec<RailNodeItem>,
        edges: Vec<RailEdgeItem>,
    ) -> Self {
        let mut max_col = 0usize;
        let mut h = mix_bytes(0x9e37_79b9_7f4a_7c15, layout_hash.as_bytes());
        h = mix_u64(h, u64::try_from(lanes.len()).unwrap_or(u64::MAX));
        for lane in &lanes {
            h = mix_bytes(h, lane.as_bytes());
        }
        h = mix_u64(h, u64::try_from(nodes.len()).unwrap_or(u64::MAX));
        h = mix_u64(h, u64::try_from(edges.len()).unwrap_or(u64::MAX));

        let mut id_table = StrSlotTable::with_capacity(nodes.len());
        let mut bundle_table: Option<StrSlotTable> = None;
        let mut bundle_first_node: Vec<usize> = Vec::new();
        let mut node_bundle_slot = vec![EMPTY_SLOT; nodes.len()];
        let mut last_bundle: Option<(&str, u32)> = None;

        for (idx, node) in nodes.iter().enumerate() {
            if node.column > max_col {
                max_col = node.column;
            }
            let id_h = hash_str_u64(node.id.as_str());
            h = mix_u64(h, id_h);
            h = mix_bytes(h, node.title.as_bytes());
            h = mix_bytes(h, node.subtitle.as_bytes());
            let pos_word = (u64::try_from(node.lane).unwrap_or(u64::MAX) << 32)
                | (u64::try_from(node.column).unwrap_or(u64::MAX) & 0xFFFF_FFFF);
            let flag_word = symbol_tag(node.symbol)
                | (u64::from(node.is_bridge) << 8)
                | (u64::from(node.is_live_glow) << 9);
            h = mix_u64(h, pos_word);
            h = mix_u64(h, flag_word);
            if let Some(bid) = node.bundle_id.as_deref() {
                let bid_h = hash_str_u64(bid);
                h = mix_u64(h, bid_h);
                let slot = match last_bundle {
                    Some((cached_bid, cached_slot)) if cached_bid == bid => cached_slot,
                    _ => {
                        let next_slot =
                            u32::try_from(bundle_first_node.len()).unwrap_or(EMPTY_SLOT);
                        if next_slot == EMPTY_SLOT {
                            EMPTY_SLOT
                        } else {
                            let table =
                                bundle_table.get_or_insert_with(|| StrSlotTable::with_capacity(16));
                            let (resolved, inserted) =
                                table.get_or_insert_hashed(fold_hash_u32(bid_h), next_slot, |s| {
                                    usize::try_from(s)
                                        .ok()
                                        .and_then(|si| bundle_first_node.get(si).copied())
                                        .and_then(|ni| nodes.get(ni))
                                        .and_then(|n| n.bundle_id.as_deref())
                                        == Some(bid)
                                });
                            if inserted {
                                bundle_first_node.push(idx);
                            }
                            last_bundle = Some((bid, resolved));
                            resolved
                        }
                    }
                };
                if let Some(dst) = node_bundle_slot.get_mut(idx) {
                    *dst = slot;
                }
            } else {
                h = mix_u64(h, 0);
            }
            if let Ok(idx_u32) = u32::try_from(idx) {
                id_table.insert_first_hashed(fold_hash_u32(id_h), idx_u32, |ni| {
                    node_id_eq(&nodes, ni, node.id.as_str())
                });
            }
        }

        let col_count = if nodes.is_empty() {
            1
        } else {
            max_col.saturating_add(1)
        };

        let mut resolved_edges = Vec::with_capacity(edges.len());
        let mut last_src: Option<(&str, usize, u64)> = None;
        let mut last_dst: Option<(&str, usize, u64)> = None;
        for (edge_idx, edge) in edges.iter().enumerate() {
            let from_s = edge.from_id.as_str();
            let (from_h, src_opt) = match (last_src, last_dst) {
                (Some((cs, ci, ch)), _) if cs == from_s => (ch, Some(ci)),
                (_, Some((cd, ci, ch))) if cd == from_s => (ch, Some(ci)),
                _ => {
                    let fh = hash_str_u64(from_s);
                    let found =
                        id_table.get_hashed(fold_hash_u32(fh), |ni| node_id_eq(&nodes, ni, from_s));
                    (fh, found)
                }
            };
            let to_s = edge.to_id.as_str();
            let to_h = hash_str_u64(to_s);
            h = mix_u64(h, from_h);
            h = mix_u64(h, to_h);
            h = mix_bytes(h, edge.label.as_bytes());
            h = mix_u64(h, u64::from(edge.is_async));
            if let Some(src_idx) = src_opt
                && let Some(dst_idx) =
                    id_table.get_hashed(fold_hash_u32(to_h), |ni| node_id_eq(&nodes, ni, to_s))
            {
                resolved_edges.push((edge_idx, src_idx, dst_idx));
                last_src = Some((from_s, src_idx, from_h));
                last_dst = Some((to_s, dst_idx, to_h));
            }
        }

        let grid_index = GridHitIndex::build(&nodes);

        Self {
            lanes,
            layout_hash,
            nodes,
            edges,
            col_count,
            graph_hash: h,
            resolved_edges,
            bundle_first_node,
            node_bundle_slot,
            grid_index,
        }
    }

    /// Borrow the ordered chain swimlane titles.
    #[must_use]
    pub fn lanes(&self) -> &[String] {
        &self.lanes
    }

    /// Borrow the content-addressed DAG layout hash.
    #[must_use]
    pub fn layout_hash(&self) -> &str {
        &self.layout_hash
    }

    /// Borrow the projected execution nodes.
    #[must_use]
    pub fn nodes(&self) -> &[RailNodeItem] {
        &self.nodes
    }

    /// Borrow the projected directed edges.
    #[must_use]
    pub fn edges(&self) -> &[RailEdgeItem] {
        &self.edges
    }
}

#[derive(Clone, Copy)]
struct RailMapColors {
    palette_key: u64,
    surface: Color,
    raised: Color,
    lane_tint_a: Color,
    lane_tint_b: Color,
    ink: Color,
    ink_2: Color,
    ink_3: Color,
    line_hair: Color,
    line_control: Color,
    glacier: Color,
    signal_core: Color,
    signal_ink: Color,
    signal_wash: Color,
    lagoon_mark: Color,
    saffron_mark: Color,
    ember_mark: Color,
    garnet_mark: Color,
    garnet_wash: Color,
    garnet_ink: Color,
}

impl RailMapColors {
    fn from_palette(p: &GlacierPalette) -> Self {
        let mut h = mix_u64(0x517c_c1b7_2722_0a95, theme_config_bits(p.config));
        h = mix_u32_pair(h, p.surface.argb_u32, p.raised.argb_u32);
        h = mix_u32_pair(h, p.lane_tint_a.argb_u32, p.lane_tint_b.argb_u32);
        h = mix_u32_pair(h, p.ink.argb_u32, p.ink_2.argb_u32);
        h = mix_u32_pair(h, p.ink_3.argb_u32, p.line_hair.argb_u32);
        h = mix_u32_pair(h, p.line_control.argb_u32, p.glacier.argb_u32);
        h = mix_u32_pair(h, p.signal_core.argb_u32, p.signal_ink.argb_u32);
        h = mix_u32_pair(h, p.signal_wash.argb_u32, p.lagoon_mark.argb_u32);
        h = mix_u32_pair(h, p.saffron_mark.argb_u32, p.ember_mark.argb_u32);
        h = mix_u32_pair(h, p.garnet_mark.argb_u32, p.garnet_wash.argb_u32);
        h = mix_u64(h, u64::from(p.garnet_ink.argb_u32));
        Self {
            palette_key: h,
            surface: to_iced(p.surface),
            raised: to_iced(p.raised),
            lane_tint_a: to_iced(p.lane_tint_a),
            lane_tint_b: to_iced(p.lane_tint_b),
            ink: to_iced(p.ink),
            ink_2: to_iced(p.ink_2),
            ink_3: to_iced(p.ink_3),
            line_hair: to_iced(p.line_hair),
            line_control: to_iced(p.line_control),
            glacier: to_iced(p.glacier),
            signal_core: to_iced(p.signal_core),
            signal_ink: to_iced(p.signal_ink),
            signal_wash: to_iced(p.signal_wash),
            lagoon_mark: to_iced(p.lagoon_mark),
            saffron_mark: to_iced(p.saffron_mark),
            ember_mark: to_iced(p.ember_mark),
            garnet_mark: to_iced(p.garnet_mark),
            garnet_wash: to_iced(p.garnet_wash),
            garnet_ink: to_iced(p.garnet_ink),
        }
    }
}

/// Render the interactive Lonser Rail Map DAG (`hpm.railmap.canvas`).
#[must_use]
pub fn rail_map_canvas<'a, Message: Clone + 'a>(
    props: &RailMapProps,
    theme: &DesktopTheme,
    on_select: fn(String) -> Message,
) -> Element<'a, Message> {
    let graph = Arc::new(SharedRailMapGraph::new(
        props.lanes.clone(),
        props.layout_hash.clone(),
        props.nodes.clone(),
        props.edges.clone(),
    ));
    rail_map_canvas_shared(
        graph,
        props.selected_id.clone(),
        props.zoom,
        theme,
        on_select,
    )
}

/// Zero-copy `O(1)` Lonser Rail Map DAG canvas backed by a cached [`SharedRailMapGraph`].
#[must_use]
pub fn rail_map_canvas_shared<'a, Message: Clone + 'a>(
    graph: Arc<SharedRailMapGraph>,
    selected_id: Option<String>,
    zoom: f32,
    theme: &DesktopTheme,
    on_select: fn(String) -> Message,
) -> Element<'a, Message> {
    Canvas::new(RailMapProgram {
        graph,
        selected_id,
        zoom,
        colors: RailMapColors::from_palette(&theme.palette),
        on_select,
    })
    .width(Length::Fill)
    .height(Length::Fixed(310.0))
    .into()
}

struct RailMapProgram<Message> {
    graph: Arc<SharedRailMapGraph>,
    selected_id: Option<String>,
    zoom: f32,
    colors: RailMapColors,
    on_select: fn(String) -> Message,
}

#[derive(Clone, Copy, Debug)]
struct NodeLayoutMetrics {
    pad_left: f32,
    col_step: f32,
    node_w: f32,
    lane_h: f32,
    node_h: f32,
}

impl NodeLayoutMetrics {
    fn new(col_count: usize, lane_count: usize, zoom: f32, bounds: Rectangle) -> Self {
        let z = zoom.clamp(0.4, 2.0);
        let cols = col_count.max(1);
        let cols_f = f32::from(u16::try_from(cols).unwrap_or(1));
        let pad_left = 108.0 * z.min(1.05);
        let pad_right = 28.0;
        let avail_w = (bounds.width - pad_left - pad_right).max(240.0);
        let gap_w = if cols > 1 {
            (avail_w * 0.065).clamp(40.0, 76.0) * z
        } else {
            0.0
        };
        let total_gaps = gap_w * f32::from(u16::try_from(cols.saturating_sub(1)).unwrap_or(0));
        let fit_node_w = (avail_w * z - total_gaps) / cols_f;
        let min_w = (112.0 * z).max(88.0);
        let max_w = (380.0 * z).max(min_w);
        let node_w = fit_node_w.clamp(min_w, max_w);
        let col_step = node_w + gap_w;

        let lane_count_f = f32::from(u16::try_from(lane_count.max(1)).unwrap_or(1));
        let lane_h = (bounds.height / lane_count_f).max(96.0);
        let node_h = (58.0 * z).clamp(32.0, 74.0);
        Self {
            pad_left,
            col_step,
            node_w,
            lane_h,
            node_h,
        }
    }

    fn rect_for(self, column: usize, lane: usize) -> Rectangle {
        let col_f = f32::from(u16::try_from(column).unwrap_or(0));
        let lane_f = f32::from(u16::try_from(lane).unwrap_or(0));
        let x = self.pad_left + col_f * self.col_step;
        let y = lane_f * self.lane_h + (self.lane_h - self.node_h) * 0.5;
        Rectangle {
            x,
            y,
            width: self.node_w,
            height: self.node_h,
        }
    }
}

fn compute_col_count(nodes: &[RailNodeItem]) -> usize {
    nodes
        .iter()
        .map(|n| n.column)
        .max()
        .map_or(1, |m| m.saturating_add(1))
}

#[derive(Default)]
struct CachedRailMapState {
    cache: canvas::Cache,
    last_key: Cell<Option<u64>>,
}

impl<Message> RailMapProgram<Message> {
    #[inline]
    fn cache_key(&self) -> u64 {
        let mut h = mix_u64(self.colors.palette_key, self.graph.graph_hash);
        h = mix_u64(h, u64::from(self.zoom.to_bits()));
        if let Some(sel) = self.selected_id.as_deref() {
            h = mix_bytes(h, sel.as_bytes());
        } else {
            h = mix_u64(h, 0);
        }
        h
    }
}

fn intersects_viewport(min_x: f32, min_y: f32, max_x: f32, max_y: f32, w: f32, h: f32) -> bool {
    const MARGIN: f32 = 24.0;
    max_x >= -MARGIN && min_x <= w + MARGIN && max_y >= -MARGIN && min_y <= h + MARGIN
}

/// Precomputed atomic bundle corner-tick bounding box in first-appearance order.
#[derive(Clone, Debug, PartialEq)]
pub struct BundleBounds<'a> {
    /// Atomic bundle identifier.
    pub bundle_id: &'a str,
    /// Leftmost bracket X coordinate.
    pub min_x: f32,
    /// Topmost bracket Y coordinate.
    pub min_y: f32,
    /// Rightmost bracket X coordinate.
    pub max_x: f32,
    /// Bottommost bracket Y coordinate.
    pub max_y: f32,
}

/// Pre-indexed `O(N + E)` layout computed once per `RailMapCanvas::draw` pass.
#[derive(Clone, Debug, PartialEq)]
pub struct RailMapLayout<'a> {
    /// Bounding rectangle for each node at the matching index in `props.nodes`.
    pub node_rects: Vec<Rectangle>,
    /// Ordered atomic bundle brackets in first-appearance node order.
    pub bundles: Vec<BundleBounds<'a>>,
    /// Resolved `(edge_index, src_node_index, dst_node_index)` triples for valid edges.
    pub resolved_edges: Vec<(usize, usize, usize)>,
}

/// Build the pre-indexed `O(N + E)` node, bundle, and edge layout for [`RailMapProps`].
#[must_use]
pub fn build_rail_map_layout(props: &RailMapProps, bounds: Rectangle) -> RailMapLayout<'_> {
    build_rail_map_layout_slices(
        &props.lanes,
        &props.nodes,
        &props.edges,
        compute_col_count(&props.nodes),
        props.zoom,
        bounds,
    )
}

fn build_rail_map_layout_slices<'a>(
    lanes: &[String],
    nodes: &'a [RailNodeItem],
    edges: &[RailEdgeItem],
    col_count: usize,
    zoom: f32,
    bounds: Rectangle,
) -> RailMapLayout<'a> {
    let lane_count = lanes.len().max(1);
    let metrics = NodeLayoutMetrics::new(col_count, lane_count, zoom, bounds);

    let mut node_rects = Vec::with_capacity(nodes.len());
    let mut id_table = StrSlotTable::with_capacity(nodes.len());
    let mut bundle_table: Option<StrSlotTable> = None;
    let mut bundles: Vec<BundleBounds<'a>> = Vec::new();
    let mut last_bundle: Option<(&str, usize)> = None;

    for (idx, node) in nodes.iter().enumerate() {
        let r = metrics.rect_for(node.column, node.lane);
        node_rects.push(r);
        if let Ok(idx_u32) = u32::try_from(idx) {
            id_table.insert_first(node.id.as_str(), idx_u32, |ni| {
                node_id_eq(nodes, ni, node.id.as_str())
            });
        }

        if let Some(bid) = node.bundle_id.as_deref() {
            let (b_min_x, b_min_y, b_max_x, b_max_y) = (
                r.x - 10.0,
                r.y - 16.0,
                r.x + r.width + 10.0,
                r.y + r.height + 10.0,
            );
            if let Some((cached_bid, cached_slot)) = last_bundle
                && cached_bid == bid
                && let Some(entry) = bundles.get_mut(cached_slot)
            {
                entry.min_x = entry.min_x.min(b_min_x);
                entry.min_y = entry.min_y.min(b_min_y);
                entry.max_x = entry.max_x.max(b_max_x);
                entry.max_y = entry.max_y.max(b_max_y);
            } else if let Ok(next_slot) = u32::try_from(bundles.len())
                && next_slot != EMPTY_SLOT
            {
                let table = bundle_table.get_or_insert_with(|| StrSlotTable::with_capacity(16));
                let (slot_u32, inserted) = table.get_or_insert(bid, next_slot, |s| {
                    usize::try_from(s)
                        .ok()
                        .and_then(|si| bundles.get(si))
                        .is_some_and(|b| b.bundle_id == bid)
                });
                if inserted {
                    if bundles.is_empty() {
                        bundles.reserve(16);
                    }
                    let slot_idx = bundles.len();
                    bundles.push(BundleBounds {
                        bundle_id: bid,
                        min_x: f32::MAX.min(b_min_x),
                        min_y: f32::MAX.min(b_min_y),
                        max_x: f32::MIN.max(b_max_x),
                        max_y: f32::MIN.max(b_max_y),
                    });
                    last_bundle = Some((bid, slot_idx));
                } else if let Ok(slot) = usize::try_from(slot_u32)
                    && let Some(entry) = bundles.get_mut(slot)
                {
                    entry.min_x = entry.min_x.min(b_min_x);
                    entry.min_y = entry.min_y.min(b_min_y);
                    entry.max_x = entry.max_x.max(b_max_x);
                    entry.max_y = entry.max_y.max(b_max_y);
                    last_bundle = Some((bid, slot));
                }
            }
        }
    }

    let mut resolved_edges = Vec::with_capacity(edges.len());
    let mut last_src: Option<(&str, usize)> = None;
    let mut last_dst: Option<(&str, usize)> = None;
    for (edge_idx, edge) in edges.iter().enumerate() {
        let from_s = edge.from_id.as_str();
        let src_opt = match (last_src, last_dst) {
            (Some((cs, ci)), _) if cs == from_s => Some(ci),
            (_, Some((cd, ci))) if cd == from_s => Some(ci),
            _ => id_table.get(from_s, |ni| node_id_eq(nodes, ni, from_s)),
        };
        if let Some(src_idx) = src_opt
            && let Some(dst_idx) = id_table.get(edge.to_id.as_str(), |ni| {
                node_id_eq(nodes, ni, edge.to_id.as_str())
            })
        {
            resolved_edges.push((edge_idx, src_idx, dst_idx));
            last_src = Some((from_s, src_idx));
            last_dst = Some((edge.to_id.as_str(), dst_idx));
        }
    }

    RailMapLayout {
        node_rects,
        bundles,
        resolved_edges,
    }
}

/// Resolves the unique grid cell `(column, lane)` whose exact `metrics.rect_for` contains `pos`,
/// returning `None` in `O(1)` whenever `pos` falls in margins or inter-node gaps.
#[inline]
fn hit_test_grid_cell(
    metrics: NodeLayoutMetrics,
    col_count: usize,
    pos: Point,
) -> Option<(usize, usize)> {
    if pos.x < metrics.pad_left || pos.y < 0.0 || metrics.col_step <= 0.0 || metrics.lane_h <= 0.0 {
        return None;
    }
    let rel_x = pos.x - metrics.pad_left;
    let cand_col = f32_to_usize_floor(rel_x / metrics.col_step);
    let cand_lane = f32_to_usize_floor(pos.y / metrics.lane_h);
    if cand_col < col_count && metrics.rect_for(cand_col, cand_lane).contains(pos) {
        return Some((cand_col, cand_lane));
    }
    // Check adjacent cells only when floating-point rounding places `pos` on a cell boundary.
    let col_lo = cand_col.saturating_sub(1);
    let col_hi = cand_col.saturating_add(1).min(col_count.saturating_sub(1));
    let lane_lo = cand_lane.saturating_sub(1);
    let lane_hi = cand_lane.saturating_add(1);
    for col in col_lo..=col_hi {
        for lane in lane_lo..=lane_hi {
            if (col != cand_col || lane != cand_lane) && metrics.rect_for(col, lane).contains(pos) {
                return Some((col, lane));
            }
        }
    }
    None
}

/// `O(1)` column-independent vertical-gap & left-margin screen before scanning `props.nodes`.
#[inline]
fn precheck_hit_vertical_and_margin(
    lane_count: usize,
    zoom: f32,
    bounds: Rectangle,
    pos: Point,
) -> bool {
    let z = zoom.clamp(0.4, 2.0);
    let pad_left = 108.0 * z.min(1.05);
    if pos.x < pad_left || pos.y < 0.0 {
        return false;
    }
    let lane_count_f = f32::from(u16::try_from(lane_count.max(1)).unwrap_or(1));
    let lane_h = (bounds.height / lane_count_f).max(96.0);
    let node_h = (58.0 * z).clamp(32.0, 74.0);
    let pad_y = (lane_h - node_h) * 0.5;
    let cand_lane = f32_to_usize_floor(pos.y / lane_h);
    let lane_f = f32::from(u16::try_from(cand_lane).unwrap_or(0));
    let y0 = lane_f * lane_h + pad_y;
    if pos.y >= y0 && pos.y <= y0 + node_h {
        return true;
    }
    // Guard boundary rounding on adjacent lanes.
    let lo = cand_lane.saturating_sub(1);
    let hi = cand_lane.saturating_add(1);
    for lane in [lo, hi] {
        let lf = f32::from(u16::try_from(lane).unwrap_or(0));
        let ly = lf * lane_h + pad_y;
        if pos.y >= ly && pos.y <= ly + node_h {
            return true;
        }
    }
    false
}

/// Zero-allocation hit-test finding the first node rectangle containing `pos` with `O(1)` gap and
/// margin rejection.
#[must_use]
pub fn hit_test_rail_map(props: &RailMapProps, bounds: Rectangle, pos: Point) -> Option<&str> {
    let lane_count = props.lanes.len().max(1);
    if !precheck_hit_vertical_and_margin(lane_count, props.zoom, bounds, pos) {
        return None;
    }
    hit_test_rail_map_slices(
        lane_count,
        &props.nodes,
        compute_col_count(&props.nodes),
        props.zoom,
        bounds,
        pos,
    )
}

fn hit_test_rail_map_slices(
    lane_count: usize,
    nodes: &[RailNodeItem],
    col_count: usize,
    zoom: f32,
    bounds: Rectangle,
    pos: Point,
) -> Option<&str> {
    let metrics = NodeLayoutMetrics::new(col_count, lane_count, zoom, bounds);
    if u16::try_from(col_count).is_ok() {
        let (hit_col, hit_lane) = hit_test_grid_cell(metrics, col_count, pos)?;
        for node in nodes {
            if node.column == hit_col && node.lane == hit_lane {
                return Some(node.id.as_str());
            }
        }
        return None;
    }
    for node in nodes {
        if metrics.rect_for(node.column, node.lane).contains(pos) {
            return Some(node.id.as_str());
        }
    }
    None
}

fn hit_test_shared_graph(
    graph: &SharedRailMapGraph,
    zoom: f32,
    bounds: Rectangle,
    pos: Point,
) -> Option<&str> {
    let lane_count = graph.lanes.len().max(1);
    let metrics = NodeLayoutMetrics::new(graph.col_count, lane_count, zoom, bounds);
    if graph.grid_index.complete && u16::try_from(graph.col_count).is_ok() {
        let (hit_col, hit_lane) = hit_test_grid_cell(metrics, graph.col_count, pos)?;
        let node_idx = graph.grid_index.get(hit_col, hit_lane)?;
        return graph.nodes.get(node_idx).map(|n| n.id.as_str());
    }
    hit_test_rail_map_slices(lane_count, &graph.nodes, graph.col_count, zoom, bounds, pos)
}

impl<Message: Clone> canvas::Program<Message> for RailMapProgram<Message> {
    type State = CachedRailMapState;

    fn update(
        &self,
        _state: &mut Self::State,
        event: &Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<Message>> {
        if matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
        ) && let Some(pos) = cursor.position_in(bounds)
            && let Some(node_id) = hit_test_shared_graph(&self.graph, self.zoom, bounds, pos)
        {
            return Some(
                canvas::Action::publish((self.on_select)(node_id.to_owned())).and_capture(),
            );
        }
        None
    }

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = self.cache_key();
        if state.last_key.get() != Some(key) {
            state.cache.clear();
            state.last_key.set(Some(key));
        }

        let geometry = state.cache.draw(renderer, bounds.size(), |frame| {
            let c = self.colors;
            let w = bounds.width.max(1.0);
            let h = bounds.height.max(1.0);
            let show_labels = self.zoom >= 0.5;
            let lane_count = self.graph.lanes.len().max(1);
            let metrics =
                NodeLayoutMetrics::new(self.graph.col_count, lane_count, self.zoom, bounds);

            // Compute node rectangles and bundle bounding boxes in O(N) using pre-indexed topology
            // (zero HashMap allocations on zoom, selection, or resize!).
            let mut node_rects = Vec::with_capacity(self.graph.nodes.len());
            let mut bundle_boxes: Vec<(f32, f32, f32, f32)> =
                vec![(f32::MAX, f32::MAX, f32::MIN, f32::MIN); self.graph.bundle_first_node.len()];
            for (node, &slot_u32) in self
                .graph
                .nodes
                .iter()
                .zip(self.graph.node_bundle_slot.iter())
            {
                let r = metrics.rect_for(node.column, node.lane);
                node_rects.push(r);
                if slot_u32 != EMPTY_SLOT
                    && let Ok(slot) = usize::try_from(slot_u32)
                    && let Some(bb) = bundle_boxes.get_mut(slot)
                {
                    bb.0 = bb.0.min(r.x - 10.0);
                    bb.1 = bb.1.min(r.y - 16.0);
                    bb.2 = bb.2.max(r.x + r.width + 10.0);
                    bb.3 = bb.3.max(r.y + r.height + 10.0);
                }
            }

            // Opaque Layer B canvas ground
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), c.surface);

            // 1. Chain swimlanes (`lane_tint_a` / `lane_tint_b` alternating)
            let lane_count_f = f32::from(u16::try_from(lane_count).unwrap_or(1));
            let lane_h = h / lane_count_f;
            for (i, lane_name) in self.graph.lanes.iter().enumerate() {
                let y = f32::from(u16::try_from(i).unwrap_or(0)) * lane_h;
                let tint = if i % 2 == 0 {
                    c.lane_tint_a
                } else {
                    c.lane_tint_b
                };
                frame.fill_rectangle(Point::new(0.0, y), Size::new(w, lane_h), tint);
                frame.fill_text(Text {
                    content: lane_name.clone(),
                    position: Point::new(14.0, y + 14.0),
                    color: c.ink_2,
                    size: 12.0.into(),
                    font: font_sans_medium(),
                    ..Text::default()
                });
            }
            if self.graph.lanes.len() > 1 {
                let dividers = Path::new(|b| {
                    for i in 1..self.graph.lanes.len() {
                        let y = f32::from(u16::try_from(i).unwrap_or(0)) * lane_h;
                        b.move_to(Point::new(0.0, y));
                        b.line_to(Point::new(w, y));
                    }
                });
                frame.stroke(
                    &dividers,
                    Stroke::default().with_color(c.line_hair).with_width(1.0),
                );
            }

            // 2. Corner-tick atomic bundle brackets (`[ATOMIC]`), O(V) precomputed + viewport-culled + batched!
            let mut visible_bundle_labels: Vec<(f32, f32, &str)> = Vec::new();
            let mut has_visible_brackets = false;
            let brackets_path = Path::new(|pb| {
                let tick = 10.0;
                for (&(min_x, min_y, max_x, max_y), &first_node_idx) in
                    bundle_boxes.iter().zip(self.graph.bundle_first_node.iter())
                {
                    if max_x > min_x && intersects_viewport(min_x, min_y, max_x, max_y, w, h) {
                        has_visible_brackets = true;
                        let corners = [
                            (
                                Point::new(min_x, min_y + tick),
                                Point::new(min_x, min_y),
                                Point::new(min_x + tick, min_y),
                            ),
                            (
                                Point::new(min_x, max_y - tick),
                                Point::new(min_x, max_y),
                                Point::new(min_x + tick, max_y),
                            ),
                            (
                                Point::new(max_x - tick, min_y),
                                Point::new(max_x, min_y),
                                Point::new(max_x, min_y + tick),
                            ),
                            (
                                Point::new(max_x - tick, max_y),
                                Point::new(max_x, max_y),
                                Point::new(max_x, max_y - tick),
                            ),
                        ];
                        for (a, b_pt, c_pt) in corners {
                            pb.move_to(a);
                            pb.line_to(b_pt);
                            pb.line_to(c_pt);
                        }
                        if show_labels
                            && let Some(bid) = self
                                .graph
                                .nodes
                                .get(first_node_idx)
                                .and_then(|n| n.bundle_id.as_deref())
                        {
                            visible_bundle_labels.push((min_x + 14.0, min_y - 2.0, bid));
                        }
                    }
                }
            });
            if has_visible_brackets {
                frame.stroke(
                    &brackets_path,
                    Stroke::default().with_color(c.line_control).with_width(1.4),
                );
                for (lx, ly, bid) in visible_bundle_labels {
                    let mut content = String::with_capacity(11usize.saturating_add(bid.len()));
                    content.push_str("ATOMIC · ");
                    content.push_str(bid);
                    frame.fill_text(Text {
                        content,
                        position: Point::new(lx, ly),
                        color: c.ink_3,
                        size: 11.0.into(), // semantic floor >= 11px
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }

            // 3. Edges (90°/45° elbow paths + circular port dots), O(E) pre-indexed + viewport-culled + batched!
            let mut normal_edges: Vec<(Point, f32, Point)> = Vec::new();
            let mut async_edges: Vec<(Point, f32, Point)> = Vec::new();
            let mut edge_label_candidates: Vec<(f32, f32, &str)> = Vec::new();

            for &(edge_idx, src_idx, dst_idx) in &self.graph.resolved_edges {
                let (Some(edge), Some(&rs), Some(&rd)) = (
                    self.graph.edges.get(edge_idx),
                    node_rects.get(src_idx),
                    node_rects.get(dst_idx),
                ) else {
                    continue;
                };
                let p0 = Point::new(rs.x + rs.width, rs.y + rs.height * 0.5);
                let p1 = Point::new(rd.x, rd.y + rd.height * 0.5);
                let min_x = p0.x.min(p1.x);
                let max_x = p0.x.max(p1.x);
                let min_y = p0.y.min(p1.y);
                let max_y = p0.y.max(p1.y);
                if !intersects_viewport(min_x, min_y, max_x, max_y, w, h) {
                    continue;
                }
                let mid_x = f32::midpoint(p0.x, p1.x);
                if edge.is_async {
                    async_edges.push((p0, mid_x, p1));
                } else {
                    normal_edges.push((p0, mid_x, p1));
                }
                if show_labels
                    && !edge.label.is_empty()
                    && (p0.y - p1.y).abs() > 12.0
                    && mid_x >= -40.0
                    && mid_x <= w + 40.0
                {
                    let cy = f32::midpoint(p0.y, p1.y);
                    let display_chars = truncated_char_len(&edge.label, 30);
                    let approx_edge_w = f32::from(u16::try_from(display_chars).unwrap_or(16)) * 6.4;
                    let label_x = (mid_x + 12.0).min((w - approx_edge_w - 12.0).max(12.0));
                    edge_label_candidates.push((label_x, cy - 7.0, edge.label.as_str()));
                }
            }

            if !normal_edges.is_empty() {
                draw_edge_batch(frame, &normal_edges, c.line_control);
            }

            if !async_edges.is_empty() {
                draw_edge_batch(frame, &async_edges, c.signal_ink);
                let diamonds = Path::new(|b| {
                    for &(p0, mid_x, p1) in &async_edges {
                        let cy = f32::midpoint(p0.y, p1.y);
                        b.move_to(Point::new(mid_x, cy - 6.0));
                        b.line_to(Point::new(mid_x + 6.0, cy));
                        b.line_to(Point::new(mid_x, cy + 6.0));
                        b.line_to(Point::new(mid_x - 6.0, cy));
                        b.close();
                    }
                });
                frame.fill(&diamonds, c.signal_wash);
                frame.stroke(
                    &diamonds,
                    Stroke::default().with_color(c.signal_ink).with_width(1.4),
                );
            }

            let suppress_dense_edge_labels = self.graph.edges.len() > 24;
            let mut placed_edge_labels: Vec<(f32, f32)> = Vec::new();
            for (lx, ly, raw_label) in edge_label_candidates {
                if suppress_dense_edge_labels
                    && placed_edge_labels
                        .iter()
                        .any(|&(px, py)| (px - lx).abs() < 92.0 && (py - ly).abs() < 16.0)
                {
                    continue;
                }
                placed_edge_labels.push((lx, ly));
                frame.fill_text(Text {
                    content: truncate_label(raw_label, 30),
                    position: Point::new(lx, ly),
                    color: c.ink_3,
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }

            // 4. Pill nodes (`12px` radius), precomputed O(N) rects + strictly viewport-culled!
            // Hoist per-node text character budgets once outside the loop (all pills share `metrics.node_w`).
            let text_avail = (metrics.node_w - 38.0).max(32.0);
            let title_max = if show_labels {
                chars_for_width(text_avail, 6.6, 10, 56)
            } else {
                0
            };
            let sub_max = if show_labels {
                chars_for_width(text_avail, 6.5, 10, 60)
            } else {
                0
            };

            for (node, &r) in self.graph.nodes.iter().zip(node_rects.iter()) {
                if !intersects_viewport(r.x, r.y, r.x + r.width, r.y + r.height, w, h) {
                    continue;
                }
                let selected = self.selected_id.as_deref() == Some(node.id.as_str());
                let (fill, border_c, border_w) = node_colors(&c, node, selected);

                // Optional rationed single glow halo (`<= 1` globally via GlowArbitrator)
                if node.is_live_glow {
                    let halo = Path::rounded_rectangle(
                        Point::new(r.x - 3.0, r.y - 3.0),
                        Size::new(r.width + 6.0, r.height + 6.0),
                        15.0.into(),
                    );
                    frame.stroke(
                        &halo,
                        Stroke::default()
                            .with_color(c.signal_core.scale_alpha(0.55))
                            .with_width(3.0),
                    );
                }

                let pill = Path::rounded_rectangle(
                    Point::new(r.x, r.y),
                    Size::new(r.width, r.height),
                    12.0.into(),
                );
                frame.fill(&pill, fill);
                frame.stroke(
                    &pill,
                    Stroke::default().with_color(border_c).with_width(border_w),
                );

                // Status indicator dot / diamond on leading edge
                let dot_pt = Point::new(r.x + 14.0, r.y + r.height * 0.5);
                let dot_color = status_dot_color(&c, node.symbol);
                if node.is_bridge {
                    let d = Path::new(|b| {
                        b.move_to(Point::new(dot_pt.x, dot_pt.y - 5.0));
                        b.line_to(Point::new(dot_pt.x + 5.0, dot_pt.y));
                        b.line_to(Point::new(dot_pt.x, dot_pt.y + 5.0));
                        b.line_to(Point::new(dot_pt.x - 5.0, dot_pt.y));
                        b.close();
                    });
                    frame.fill(&d, dot_color);
                } else {
                    frame.fill(&Path::circle(dot_pt, 4.5), dot_color);
                }

                if show_labels {
                    let short_title = truncate_label(&node.title, title_max);
                    let short_sub = truncate_label(&node.subtitle, sub_max);
                    frame.fill_text(Text {
                        content: short_title,
                        position: Point::new(r.x + 26.0, r.y + 12.0),
                        color: c.ink,
                        size: 12.0.into(),
                        font: font_sans_medium(),
                        ..Text::default()
                    });
                    frame.fill_text(Text {
                        content: short_sub,
                        position: Point::new(r.x + 26.0, r.y + 32.0),
                        color: c.ink_3,
                        size: 11.0.into(), // Semantic zoom floor >= 11px
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }

            // Bottom-right layout hash stamp (`0px` shift guarantee)
            let short_hash = truncate_label(&self.graph.layout_hash, 12);
            frame.fill_text(Text {
                content: format!("DAG {short_hash} · {:.0}%", self.zoom * 100.0),
                position: Point::new((w - 188.0).max(12.0), h - 20.0),
                color: c.ink_3,
                size: 11.0.into(),
                font: font_mono(),
                ..Text::default()
            });

            // Outer frame hairline
            frame.stroke(
                &Path::rectangle(Point::new(0.5, 0.5), Size::new(w - 1.0, h - 1.0)),
                Stroke::default().with_color(c.line_hair).with_width(1.0),
            );
        });

        vec![geometry]
    }
}

const fn node_colors(
    c: &RailMapColors,
    node: &RailNodeItem,
    selected: bool,
) -> (Color, Color, f32) {
    if matches!(node.symbol, GlacierSymbol::Critical) {
        (c.garnet_wash, c.garnet_ink, 2.0)
    } else if selected {
        (c.signal_wash, c.signal_ink, 2.0)
    } else if node.is_live_glow {
        (c.raised, c.glacier, 1.8)
    } else {
        (c.raised, c.line_control, 1.2)
    }
}

const fn status_dot_color(c: &RailMapColors, symbol: GlacierSymbol) -> Color {
    match symbol {
        GlacierSymbol::Succeeded | GlacierSymbol::FinalSealed | GlacierSymbol::BridgeFinalized => {
            c.lagoon_mark
        }
        GlacierSymbol::Live | GlacierSymbol::AwaitingApproval | GlacierSymbol::BridgeAttested => {
            c.signal_core
        }
        GlacierSymbol::Caution => c.saffron_mark,
        GlacierSymbol::Failed => c.ember_mark,
        GlacierSymbol::Critical => c.garnet_mark,
        _ => c.ink_3,
    }
}

fn chars_for_width(avail_px: f32, char_w_px: f32, min_chars: usize, max_chars: usize) -> usize {
    let mut count = min_chars;
    while count < max_chars {
        let next = count.saturating_add(1);
        let needed = f32::from(u16::try_from(next).unwrap_or(u16::MAX)) * char_w_px;
        if needed > avail_px {
            break;
        }
        count = next;
    }
    count
}

fn draw_edge_batch(frame: &mut canvas::Frame, edges: &[(Point, f32, Point)], color: Color) {
    let lines = Path::new(|b| {
        for &(p0, mid_x, p1) in edges {
            b.move_to(p0);
            b.line_to(Point::new(mid_x, p0.y));
            b.line_to(Point::new(mid_x, p1.y));
            b.line_to(p1);
        }
    });
    let dots = Path::new(|b| {
        for &(p0, _, p1) in edges {
            b.circle(p0, 3.0);
            b.circle(p1, 3.0);
        }
    });
    frame.stroke(&lines, Stroke::default().with_color(color).with_width(1.4));
    frame.fill(&dots, color);
}

#[inline]
fn truncated_char_len(raw: &str, max_chars: usize) -> usize {
    if raw.is_ascii() {
        raw.len().min(max_chars)
    } else {
        raw.chars().take(max_chars).count()
    }
}

fn truncate_label(raw: &str, max_chars: usize) -> String {
    let keep = max_chars.saturating_sub(1);
    let cut_byte = if raw.is_ascii() {
        if raw.len() <= max_chars {
            return String::from(raw);
        }
        keep
    } else {
        let mut chars = raw.char_indices();
        let mut cut = raw.len();
        for i in 0..=max_chars {
            let Some((byte_idx, _)) = chars.next() else {
                return String::from(raw);
            };
            if i == keep {
                cut = byte_idx;
            }
        }
        cut
    };
    let mut out = String::with_capacity(cut_byte.saturating_add('…'.len_utf8()));
    if let Some(prefix) = raw.get(..cut_byte) {
        out.push_str(prefix);
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, GlacierAppearance, GlacierPalette, GlacierSymbol,
        ThemeConfig,
    };

    use super::{
        NodeLayoutMetrics, Point, RailEdgeItem, RailMapColors, RailMapProgram, RailMapProps,
        RailNodeItem, Rectangle, SharedRailMapGraph, build_rail_map_layout, chars_for_width,
        compute_col_count, hit_test_rail_map,
    };

    fn compute_node_rect(
        column: usize,
        lane: usize,
        col_count: usize,
        lane_count: usize,
        zoom: f32,
        bounds: Rectangle,
    ) -> Rectangle {
        NodeLayoutMetrics::new(col_count, lane_count, zoom, bounds).rect_for(column, lane)
    }

    #[test]
    fn node_rects_fill_wide_canvas_proportionally_without_overlap() {
        let bounds = Rectangle {
            x: 0.0,
            y: 0.0,
            width: 1_240.0,
            height: 310.0,
        };
        let c0 = compute_node_rect(0, 0, 3, 2, 1.0, bounds);
        let c1 = compute_node_rect(1, 0, 3, 2, 1.0, bounds);
        let c2 = compute_node_rect(2, 1, 3, 2, 1.0, bounds);

        // Wide enough that 30-char execution titles do not truncate
        assert!(c0.width >= 300.0);
        assert!(chars_for_width(c0.width - 38.0, 6.6, 10, 56) >= 34);
        // Distinct horizontal separation between columns and clean right margin
        assert!(c1.x - (c0.x + c0.width) >= 40.0);
        assert!(c2.x - (c1.x + c1.width) >= 40.0);
        assert!(c2.x + c2.width <= bounds.width - 20.0);
        assert!(c2.x + c2.width >= bounds.width - 40.0);
    }

    #[test]
    fn preindexed_layout_and_hit_test_match_naive_reference_bit_for_bit() {
        let lanes = vec![
            "Ethereum".to_owned(),
            "Base".to_owned(),
            "Arbitrum".to_owned(),
        ];
        let mut nodes = Vec::new();
        for i in 0..36_usize {
            let bundle_id = match i % 6 {
                0 | 2 => Some("weiroll-a".to_owned()),
                1 | 4 => Some("weiroll-b".to_owned()),
                3 => Some(format!("bndl-{}", i / 6)),
                _ => None,
            };
            nodes.push(RailNodeItem {
                id: format!("n{i}"),
                title: format!("Step {i}"),
                subtitle: "call()".to_owned(),
                chain: lanes.get(i % lanes.len()).cloned().unwrap_or_default(),
                lane: i % lanes.len(),
                column: i / lanes.len(),
                symbol: GlacierSymbol::Succeeded,
                is_bridge: i % 5 == 0,
                bundle_id,
                is_live_glow: i == 3,
            });
        }
        let mut edges = Vec::new();
        for i in 1..nodes.len() {
            edges.push(RailEdgeItem {
                from_id: format!("n{}", i - 1),
                to_id: format!("n{i}"),
                label: "1,000 USDC".to_owned(),
                is_async: i % 5 == 0,
            });
        }
        // Add a dangling edge to verify graceful skip parity
        edges.push(RailEdgeItem {
            from_id: "n0".to_owned(),
            to_id: "missing-node".to_owned(),
            label: "orphan".to_owned(),
            is_async: false,
        });

        let bounds = Rectangle {
            x: 0.0,
            y: 0.0,
            width: 1_240.0,
            height: 310.0,
        };

        for zoom in [0.4_f32, 1.0, 1.6] {
            let props = RailMapProps {
                lanes: lanes.clone(),
                layout_hash: "deadbeef".to_owned(),
                nodes: nodes.clone(),
                edges: edges.clone(),
                selected_id: Some("n5".to_owned()),
                zoom,
            };
            let layout = build_rail_map_layout(&props, bounds);
            let cols = compute_col_count(&props.nodes);
            let lane_count = props.lanes.len().max(1);

            // 1. Exact bit-for-bit node rect parity
            assert_eq!(layout.node_rects.len(), props.nodes.len());
            for (node, &rect) in props.nodes.iter().zip(&layout.node_rects) {
                let expected =
                    compute_node_rect(node.column, node.lane, cols, lane_count, zoom, bounds);
                assert_eq!(rect.x.to_bits(), expected.x.to_bits());
                assert_eq!(rect.y.to_bits(), expected.y.to_bits());
                assert_eq!(rect.width.to_bits(), expected.width.to_bits());
                assert_eq!(rect.height.to_bits(), expected.height.to_bits());
            }

            // 2. Exact first-appearance bundle order and bit-for-bit bounds parity
            let mut expected_bundles: Vec<&str> = Vec::new();
            for n in &props.nodes {
                if let Some(bid) = n.bundle_id.as_deref()
                    && !expected_bundles.contains(&bid)
                {
                    expected_bundles.push(bid);
                }
            }
            assert_eq!(layout.bundles.len(), expected_bundles.len());
            for (actual, &expected_bid) in layout.bundles.iter().zip(&expected_bundles) {
                assert_eq!(actual.bundle_id, expected_bid);
                let mut min_x = f32::MAX;
                let mut min_y = f32::MAX;
                let mut max_x = f32::MIN;
                let mut max_y = f32::MIN;
                for n in &props.nodes {
                    if n.bundle_id.as_deref() == Some(expected_bid) {
                        let r = compute_node_rect(n.column, n.lane, cols, lane_count, zoom, bounds);
                        min_x = min_x.min(r.x - 10.0);
                        min_y = min_y.min(r.y - 16.0);
                        max_x = max_x.max(r.x + r.width + 10.0);
                        max_y = max_y.max(r.y + r.height + 10.0);
                    }
                }
                assert_eq!(actual.min_x.to_bits(), min_x.to_bits());
                assert_eq!(actual.min_y.to_bits(), min_y.to_bits());
                assert_eq!(actual.max_x.to_bits(), max_x.to_bits());
                assert_eq!(actual.max_y.to_bits(), max_y.to_bits());
            }

            // 3. Exact edge resolution parity (dangling edge omitted)
            assert_eq!(layout.resolved_edges.len(), props.nodes.len() - 1);
            for &(edge_idx, src_idx, dst_idx) in &layout.resolved_edges {
                let edge = props.edges.get(edge_idx);
                let src = props.nodes.get(src_idx);
                let dst = props.nodes.get(dst_idx);
                assert_eq!(edge.map(|e| e.from_id.as_str()), src.map(|n| n.id.as_str()));
                assert_eq!(edge.map(|e| e.to_id.as_str()), dst.map(|n| n.id.as_str()));
            }

            // 4. Exact hit-test parity on node centers and empty gaps
            for (node, &r) in props.nodes.iter().zip(&layout.node_rects) {
                let center = Point::new(r.x + r.width * 0.5, r.y + r.height * 0.5);
                assert_eq!(
                    hit_test_rail_map(&props, bounds, center),
                    Some(node.id.as_str())
                );
            }
            assert_eq!(
                hit_test_rail_map(&props, bounds, Point::new(4.0, 4.0)),
                None
            );
        }
    }

    #[test]
    fn rail_map_cache_key_invalidates_on_cvd_and_contrast_toggles() {
        let props = RailMapProps {
            lanes: vec!["Ethereum".to_owned(), "Base".to_owned()],
            nodes: vec![
                RailNodeItem {
                    id: "n0".to_owned(),
                    title: "Approve USDC".to_owned(),
                    subtitle: "0x1234".to_owned(),
                    chain: "Ethereum".to_owned(),
                    lane: 0,
                    column: 0,
                    symbol: GlacierSymbol::Succeeded,
                    is_bridge: false,
                    is_live_glow: false,
                    bundle_id: Some("b0".to_owned()),
                },
                RailNodeItem {
                    id: "n1".to_owned(),
                    title: "Bridge Across".to_owned(),
                    subtitle: "0x5678".to_owned(),
                    chain: "Base".to_owned(),
                    lane: 1,
                    column: 1,
                    symbol: GlacierSymbol::Failed,
                    is_bridge: true,
                    is_live_glow: false,
                    bundle_id: None,
                },
            ],
            edges: vec![RailEdgeItem {
                from_id: "n0".to_owned(),
                to_id: "n1".to_owned(),
                label: "Across v3".to_owned(),
                is_async: true,
            }],
            selected_id: None,
            zoom: 1.0,
            layout_hash: "abc123def456".to_owned(),
        };

        let shared_graph = Arc::new(SharedRailMapGraph::new(
            props.lanes,
            props.layout_hash,
            props.nodes,
            props.edges,
        ));
        assert!(
            std::mem::size_of::<RailMapProgram<String>>() <= 384,
            "RailMapProgram must stay compact without embedding GlacierPalette (got {} B)",
            std::mem::size_of::<RailMapProgram<String>>()
        );

        let make_key = |cfg: ThemeConfig, selected: Option<String>, zoom: f32| {
            let palette = GlacierPalette::resolve(cfg);
            let program = RailMapProgram {
                graph: Arc::clone(&shared_graph),
                selected_id: selected,
                zoom,
                colors: RailMapColors::from_palette(&palette),
                on_select: |id: String| id,
            };
            program.cache_key()
        };

        for appearance in [GlacierAppearance::Light, GlacierAppearance::Dark] {
            let base_cfg = ThemeConfig {
                appearance,
                contrast: ContrastPreference::Standard,
                cvd: CvdPreference::Off,
                ..ThemeConfig::LIGHT
            };
            let cvd_cfg = ThemeConfig {
                cvd: CvdPreference::Plus,
                ..base_cfg
            };
            let hc_cfg = ThemeConfig {
                contrast: ContrastPreference::More,
                ..base_cfg
            };

            let base_key = make_key(base_cfg, None, 1.0);
            let cvd_key = make_key(cvd_cfg, None, 1.0);
            let hc_key = make_key(hc_cfg, None, 1.0);
            let sel_key = make_key(base_cfg, Some("n0".to_owned()), 1.0);
            let zoom_key = make_key(base_cfg, None, 1.25);
            assert_ne!(
                base_key, cvd_key,
                "toggling CVD+ must invalidate RailMap canvas::Cache in {appearance:?}"
            );
            assert_ne!(
                base_key, hc_key,
                "toggling ContrastPreference::More must invalidate RailMap canvas::Cache in {appearance:?}"
            );
            assert_ne!(
                base_key, sel_key,
                "changing selected_id must invalidate RailMap canvas::Cache in {appearance:?}"
            );
            assert_ne!(
                base_key, zoom_key,
                "changing zoom must invalidate RailMap canvas::Cache in {appearance:?}"
            );
        }
    }

    #[test]
    fn shared_graph_hit_test_and_large_bundle_count_match_naive_reference() {
        let lanes = vec![
            "Ethereum".to_owned(),
            "Base".to_owned(),
            "Arbitrum".to_owned(),
            "Optimism".to_owned(),
        ];
        let mut nodes = Vec::new();
        for i in 0..160usize {
            nodes.push(RailNodeItem {
                id: format!("node-{i}"),
                title: format!("Action {i}"),
                subtitle: "exec()".to_owned(),
                chain: lanes.get(i % 4).cloned().unwrap_or_default(),
                lane: i % 4,
                column: i / 4,
                symbol: GlacierSymbol::Live,
                is_bridge: i % 7 == 0,
                bundle_id: Some(format!("unique-bundle-{i}")),
                is_live_glow: false,
            });
        }
        // Duplicate (col=0, lane=0) later in slice: hit-test must still return first node ("node-0").
        nodes.push(RailNodeItem {
            id: "dup-later".to_owned(),
            title: "Dup".to_owned(),
            subtitle: "dup()".to_owned(),
            chain: "Ethereum".to_owned(),
            lane: 0,
            column: 0,
            symbol: GlacierSymbol::Caution,
            is_bridge: false,
            bundle_id: None,
            is_live_glow: false,
        });
        let props = RailMapProps {
            lanes: lanes.clone(),
            layout_hash: "cafebabe".to_owned(),
            nodes: nodes.clone(),
            edges: Vec::new(),
            selected_id: None,
            zoom: 1.0,
        };
        let bounds = Rectangle {
            x: 0.0,
            y: 0.0,
            width: 1_240.0,
            height: 400.0,
        };
        let layout = build_rail_map_layout(&props, bounds);
        assert_eq!(layout.bundles.len(), 160);
        let shared = SharedRailMapGraph::new(lanes, "cafebabe".to_owned(), nodes, Vec::new());

        for (idx, r) in layout.node_rects.iter().enumerate().take(40) {
            let center = Point::new(r.x + r.width * 0.5, r.y + r.height * 0.5);
            let expected = props.nodes.get(idx).map(|n| n.id.as_str());
            assert_eq!(hit_test_rail_map(&props, bounds, center), expected);
            assert_eq!(
                super::hit_test_shared_graph(&shared, 1.0, bounds, center),
                expected
            );
            // Click in vertical gap below node must return None.
            let gap_pt = Point::new(r.x + r.width * 0.5, r.y + r.height + 4.0);
            assert_eq!(hit_test_rail_map(&props, bounds, gap_pt), None);
            assert_eq!(
                super::hit_test_shared_graph(&shared, 1.0, bounds, gap_pt),
                None
            );
        }
    }

    #[test]
    fn truncate_label_matches_reference_for_ascii_and_utf8() {
        let accented = char::from_u32(0x00E9).unwrap_or('e');
        let cjk = char::from_u32(0x4E2D).unwrap_or('c');
        let samples = [
            "",
            "short",
            "exactly_ten",
            "this_is_a_very_long_ascii_label_that_truncates",
            &format!("{accented}{cjk}abcdef{accented}{cjk}1234567890"),
        ];
        for raw in samples {
            for max_chars in [1usize, 4, 10, 12, 30] {
                let expected = if raw.chars().count() <= max_chars {
                    raw.to_owned()
                } else {
                    let mut s: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
                    s.push('…');
                    s
                };
                assert_eq!(super::truncate_label(raw, max_chars), expected);
                assert_eq!(
                    super::truncated_char_len(raw, max_chars),
                    expected.chars().count().min(max_chars)
                );
            }
        }
    }
}
