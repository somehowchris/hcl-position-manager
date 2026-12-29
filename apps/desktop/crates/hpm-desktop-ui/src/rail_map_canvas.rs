//! `RailMapCanvas` — Hardware-accelerated Lonser Rail Map DAG (`SPEC-16 §5.3`).
//!
//! Renders whisper-tinted chain swimlanes (`lane_tint_a` / `lane_tint_b`), `12px`-radius pill
//! nodes, `90°/45°` edges with circular port dots, corner-tick atomic bundle brackets
//! (`[ATOMIC · WEIROLL]`), bridge diamonds (`parallel_pre_async` vs `sequential_source_first`),
//! deterministic DAG-hash layout (`0px` shift on status ticks), and `>= 11px` semantic zoom floor.

use std::cell::Cell;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use hpm_desktop_theme::{DesktopTheme, GlacierPalette, GlacierSymbol};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Event, Geometry, Path, Stroke, Text};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::color::{font_mono, font_sans_medium, to_iced};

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
}

impl SharedRailMapGraph {
    /// Construct a pre-hashed [`SharedRailMapGraph`] from projected swimlanes, nodes, and edges.
    #[must_use]
    pub fn new(
        lanes: Vec<String>,
        layout_hash: String,
        nodes: Vec<RailNodeItem>,
        edges: Vec<RailEdgeItem>,
    ) -> Self {
        let col_count = compute_col_count(&nodes);
        let mut h = DefaultHasher::new();
        layout_hash.hash(&mut h);
        lanes.hash(&mut h);
        nodes.len().hash(&mut h);
        edges.len().hash(&mut h);
        for node in &nodes {
            node.id.hash(&mut h);
            node.title.hash(&mut h);
            node.subtitle.hash(&mut h);
            node.lane.hash(&mut h);
            node.column.hash(&mut h);
            node.is_bridge.hash(&mut h);
            node.is_live_glow.hash(&mut h);
            node.bundle_id.hash(&mut h);
            std::mem::discriminant(&node.symbol).hash(&mut h);
        }
        for edge in &edges {
            edge.from_id.hash(&mut h);
            edge.to_id.hash(&mut h);
            edge.label.hash(&mut h);
            edge.is_async.hash(&mut h);
        }
        let graph_hash = h.finish();
        Self {
            lanes,
            layout_hash,
            nodes,
            edges,
            col_count,
            graph_hash,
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
        let mut h = DefaultHasher::new();
        p.config.hash(&mut h);
        [
            p.surface.argb_u32,
            p.raised.argb_u32,
            p.lane_tint_a.argb_u32,
            p.lane_tint_b.argb_u32,
            p.ink.argb_u32,
            p.ink_2.argb_u32,
            p.ink_3.argb_u32,
            p.line_hair.argb_u32,
            p.line_control.argb_u32,
            p.glacier.argb_u32,
            p.signal_core.argb_u32,
            p.signal_ink.argb_u32,
            p.signal_wash.argb_u32,
            p.lagoon_mark.argb_u32,
            p.saffron_mark.argb_u32,
            p.ember_mark.argb_u32,
            p.garnet_mark.argb_u32,
            p.garnet_wash.argb_u32,
            p.garnet_ink.argb_u32,
        ]
        .hash(&mut h);
        Self {
            palette_key: h.finish(),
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
    fn cache_key(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.graph.graph_hash.hash(&mut h);
        self.zoom.to_bits().hash(&mut h);
        self.selected_id.hash(&mut h);
        self.colors.palette_key.hash(&mut h);
        h.finish()
    }
}

fn intersects_viewport(min_x: f32, min_y: f32, max_x: f32, max_y: f32, w: f32, h: f32) -> bool {
    const MARGIN: f32 = 24.0;
    max_x >= -MARGIN && min_x <= w + MARGIN && max_y >= -MARGIN && min_y <= h + MARGIN
}

#[cfg(test)]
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
    let mut id_to_idx: HashMap<&'a str, usize> = HashMap::with_capacity(nodes.len());
    let mut bundle_to_slot: HashMap<&'a str, usize> = HashMap::new();
    let mut bundles: Vec<BundleBounds<'a>> = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        let r = metrics.rect_for(node.column, node.lane);
        node_rects.push(r);
        id_to_idx.entry(node.id.as_str()).or_insert(idx);

        if let Some(bid) = node.bundle_id.as_deref() {
            let b_min_x = r.x - 10.0;
            let b_min_y = r.y - 16.0;
            let b_max_x = r.x + r.width + 10.0;
            let b_max_y = r.y + r.height + 10.0;
            if let Some(&slot) = bundle_to_slot.get(bid) {
                if let Some(entry) = bundles.get_mut(slot) {
                    entry.min_x = entry.min_x.min(b_min_x);
                    entry.min_y = entry.min_y.min(b_min_y);
                    entry.max_x = entry.max_x.max(b_max_x);
                    entry.max_y = entry.max_y.max(b_max_y);
                }
            } else {
                let slot = bundles.len();
                bundle_to_slot.insert(bid, slot);
                bundles.push(BundleBounds {
                    bundle_id: bid,
                    min_x: f32::MAX.min(b_min_x),
                    min_y: f32::MAX.min(b_min_y),
                    max_x: f32::MIN.max(b_max_x),
                    max_y: f32::MIN.max(b_max_y),
                });
            }
        }
    }

    let mut resolved_edges = Vec::with_capacity(edges.len());
    for (edge_idx, edge) in edges.iter().enumerate() {
        if let (Some(&src_idx), Some(&dst_idx)) = (
            id_to_idx.get(edge.from_id.as_str()),
            id_to_idx.get(edge.to_id.as_str()),
        ) {
            resolved_edges.push((edge_idx, src_idx, dst_idx));
        }
    }

    RailMapLayout {
        node_rects,
        bundles,
        resolved_edges,
    }
}

/// Zero-allocation `O(N)` hit-test finding the first node rectangle containing `pos`.
#[must_use]
pub fn hit_test_rail_map(props: &RailMapProps, bounds: Rectangle, pos: Point) -> Option<&str> {
    hit_test_rail_map_slices(
        props.lanes.len().max(1),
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
    for node in nodes {
        if metrics.rect_for(node.column, node.lane).contains(pos) {
            return Some(node.id.as_str());
        }
    }
    None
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
            && let Some(node_id) = hit_test_rail_map_slices(
                self.graph.lanes.len().max(1),
                &self.graph.nodes,
                self.graph.col_count,
                self.zoom,
                bounds,
                pos,
            )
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
            let layout = build_rail_map_layout_slices(
                &self.graph.lanes,
                &self.graph.nodes,
                &self.graph.edges,
                self.graph.col_count,
                self.zoom,
                bounds,
            );

            // Opaque Layer B canvas ground
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), c.surface);

            // 1. Chain swimlanes (`lane_tint_a` / `lane_tint_b` alternating)
            let lane_count_f = f32::from(u16::try_from(lane_count).unwrap_or(1));
            let lane_h = h / lane_count_f;
            let mut divider_ys: Vec<f32> = Vec::new();
            for (i, lane_name) in self.graph.lanes.iter().enumerate() {
                let y = f32::from(u16::try_from(i).unwrap_or(0)) * lane_h;
                let tint = if i % 2 == 0 {
                    c.lane_tint_a
                } else {
                    c.lane_tint_b
                };
                frame.fill_rectangle(Point::new(0.0, y), Size::new(w, lane_h), tint);
                if i > 0 {
                    divider_ys.push(y);
                }
                frame.fill_text(Text {
                    content: lane_name.clone(),
                    position: Point::new(14.0, y + 14.0),
                    color: c.ink_2,
                    size: 12.0.into(),
                    font: font_sans_medium(),
                    ..Text::default()
                });
            }
            if !divider_ys.is_empty() {
                let dividers = Path::new(|b| {
                    for &y in &divider_ys {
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
                for bundle in &layout.bundles {
                    let min_x = bundle.min_x;
                    let min_y = bundle.min_y;
                    let max_x = bundle.max_x;
                    let max_y = bundle.max_y;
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
                        if show_labels {
                            visible_bundle_labels.push((
                                min_x + 14.0,
                                min_y - 2.0,
                                bundle.bundle_id,
                            ));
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
                    frame.fill_text(Text {
                        content: format!("ATOMIC · {bid}"),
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
            let mut edge_labels: Vec<(f32, f32, String)> = Vec::new();

            for &(edge_idx, src_idx, dst_idx) in &layout.resolved_edges {
                let (Some(edge), Some(&rs), Some(&rd)) = (
                    self.graph.edges.get(edge_idx),
                    layout.node_rects.get(src_idx),
                    layout.node_rects.get(dst_idx),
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
                    let short_edge = truncate_label(&edge.label, 30);
                    let cy = f32::midpoint(p0.y, p1.y);
                    let approx_edge_w =
                        f32::from(u16::try_from(short_edge.chars().count().min(30)).unwrap_or(16))
                            * 6.4;
                    let label_x = (mid_x + 12.0).min((w - approx_edge_w - 12.0).max(12.0));
                    edge_labels.push((label_x, cy - 7.0, short_edge));
                }
            }

            if !normal_edges.is_empty() {
                let edge_color = c.line_control;
                let lines = Path::new(|b| {
                    for &(p0, mid_x, p1) in &normal_edges {
                        b.move_to(p0);
                        b.line_to(Point::new(mid_x, p0.y));
                        b.line_to(Point::new(mid_x, p1.y));
                        b.line_to(p1);
                    }
                });
                let dots = Path::new(|b| {
                    for &(p0, _, p1) in &normal_edges {
                        b.circle(p0, 3.0);
                        b.circle(p1, 3.0);
                    }
                });
                frame.stroke(
                    &lines,
                    Stroke::default().with_color(edge_color).with_width(1.4),
                );
                frame.fill(&dots, edge_color);
            }

            if !async_edges.is_empty() {
                let edge_color = c.signal_ink;
                let lines = Path::new(|b| {
                    for &(p0, mid_x, p1) in &async_edges {
                        b.move_to(p0);
                        b.line_to(Point::new(mid_x, p0.y));
                        b.line_to(Point::new(mid_x, p1.y));
                        b.line_to(p1);
                    }
                });
                let dots = Path::new(|b| {
                    for &(p0, _, p1) in &async_edges {
                        b.circle(p0, 3.0);
                        b.circle(p1, 3.0);
                    }
                });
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
                frame.stroke(
                    &lines,
                    Stroke::default().with_color(edge_color).with_width(1.4),
                );
                frame.fill(&dots, edge_color);
                frame.fill(&diamonds, c.signal_wash);
                frame.stroke(
                    &diamonds,
                    Stroke::default().with_color(edge_color).with_width(1.4),
                );
            }

            let suppress_dense_edge_labels = self.graph.edges.len() > 24;
            let mut placed_edge_labels: Vec<(f32, f32)> = Vec::new();
            for (lx, ly, short_edge) in edge_labels {
                if suppress_dense_edge_labels
                    && placed_edge_labels
                        .iter()
                        .any(|&(px, py)| (px - lx).abs() < 92.0 && (py - ly).abs() < 16.0)
                {
                    continue;
                }
                placed_edge_labels.push((lx, ly));
                frame.fill_text(Text {
                    content: short_edge,
                    position: Point::new(lx, ly),
                    color: c.ink_3,
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }

            // 4. Pill nodes (`12px` radius), precomputed O(N) rects + strictly viewport-culled!
            for (node, &r) in self.graph.nodes.iter().zip(layout.node_rects.iter()) {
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
                    let text_avail = (r.width - 38.0).max(32.0);
                    let title_max = chars_for_width(text_avail, 6.6, 10, 56);
                    let sub_max = chars_for_width(text_avail, 6.5, 10, 60);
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

fn truncate_label(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    let mut out: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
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
        Point, RailEdgeItem, RailMapColors, RailMapProgram, RailMapProps, RailNodeItem, Rectangle,
        SharedRailMapGraph, build_rail_map_layout, chars_for_width, compute_col_count,
        compute_node_rect, hit_test_rail_map,
    };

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
}
