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

/// Render the interactive Lonser Rail Map DAG (`hpm.railmap.canvas`).
#[must_use]
pub fn rail_map_canvas<'a, Message: Clone + 'a>(
    props: &RailMapProps,
    theme: &DesktopTheme,
    on_select: fn(String) -> Message,
) -> Element<'a, Message> {
    Canvas::new(RailMapProgram {
        props: props.clone(),
        palette: theme.palette,
        on_select,
    })
    .width(Length::Fill)
    .height(Length::Fixed(310.0))
    .into()
}

struct RailMapProgram<Message> {
    props: RailMapProps,
    palette: GlacierPalette,
    on_select: fn(String) -> Message,
}

#[derive(Default)]
struct CachedRailMapState {
    cache: canvas::Cache,
    last_key: Cell<Option<u64>>,
}

impl<Message> RailMapProgram<Message> {
    fn col_count(&self) -> usize {
        self.props
            .nodes
            .iter()
            .map(|n| n.column)
            .max()
            .map_or(1, |m| m.saturating_add(1))
    }

    fn cache_key(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.props.layout_hash.hash(&mut h);
        self.props.zoom.to_bits().hash(&mut h);
        self.props.selected_id.hash(&mut h);
        self.props.lanes.hash(&mut h);
        self.props.nodes.len().hash(&mut h);
        self.props.edges.len().hash(&mut h);
        for node in &self.props.nodes {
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
        for edge in &self.props.edges {
            edge.from_id.hash(&mut h);
            edge.to_id.hash(&mut h);
            edge.label.hash(&mut h);
            edge.is_async.hash(&mut h);
        }
        hash_rail_map_palette(&self.palette, &mut h);
        h.finish()
    }
}

fn hash_rail_map_palette(p: &GlacierPalette, h: &mut DefaultHasher) {
    p.config.hash(h);
    p.surface.hex.hash(h);
    p.raised.hex.hash(h);
    p.lane_tint_a.hex.hash(h);
    p.lane_tint_b.hex.hash(h);
    p.ink.hex.hash(h);
    p.ink_2.hex.hash(h);
    p.ink_3.hex.hash(h);
    p.line_hair.hex.hash(h);
    p.line_control.hex.hash(h);
    p.glacier.hex.hash(h);
    p.signal_core.hex.hash(h);
    p.signal_ink.hex.hash(h);
    p.signal_wash.hex.hash(h);
    p.lagoon_mark.hex.hash(h);
    p.saffron_mark.hex.hash(h);
    p.ember_mark.hex.hash(h);
    p.garnet_mark.hex.hash(h);
    p.garnet_wash.hex.hash(h);
    p.garnet_ink.hex.hash(h);
}

fn intersects_viewport(min_x: f32, min_y: f32, max_x: f32, max_y: f32, w: f32, h: f32) -> bool {
    const MARGIN: f32 = 24.0;
    max_x >= -MARGIN && min_x <= w + MARGIN && max_y >= -MARGIN && min_y <= h + MARGIN
}

fn compute_node_rect(
    column: usize,
    lane: usize,
    col_count: usize,
    lane_count: usize,
    zoom: f32,
    bounds: Rectangle,
) -> Rectangle {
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

    let col_f = f32::from(u16::try_from(column).unwrap_or(0));
    let lane_f = f32::from(u16::try_from(lane).unwrap_or(0));

    let x = pad_left + col_f * col_step;
    let y = lane_f * lane_h + (lane_h - node_h) * 0.5;
    Rectangle {
        x,
        y,
        width: node_w,
        height: node_h,
    }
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
        {
            let col_count = self.col_count();
            let lane_count = self.props.lanes.len().max(1);
            for node in &self.props.nodes {
                let rect = compute_node_rect(
                    node.column,
                    node.lane,
                    col_count,
                    lane_count,
                    self.props.zoom,
                    bounds,
                );
                if rect.contains(pos) {
                    return Some(
                        canvas::Action::publish((self.on_select)(node.id.clone())).and_capture(),
                    );
                }
            }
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
            let p = &self.palette;
            let w = bounds.width.max(1.0);
            let h = bounds.height.max(1.0);
            let show_labels = self.props.zoom >= 0.5;
            let col_count = self.col_count();
            let lane_count = self.props.lanes.len().max(1);

            // Precompute all node rects and an O(1) ID -> index map ONCE (`O(V)`, zero `O(E*V + V^2)` rescans!)
            let mut node_rects: Vec<Rectangle> = Vec::with_capacity(self.props.nodes.len());
            let mut id_to_idx: HashMap<&str, usize> =
                HashMap::with_capacity(self.props.nodes.len());
            let mut bundle_order: Vec<&str> = Vec::new();
            let mut bundle_bounds: HashMap<&str, (f32, f32, f32, f32)> = HashMap::new();

            for (idx, node) in self.props.nodes.iter().enumerate() {
                let r = compute_node_rect(
                    node.column,
                    node.lane,
                    col_count,
                    lane_count,
                    self.props.zoom,
                    bounds,
                );
                node_rects.push(r);
                id_to_idx.insert(node.id.as_str(), idx);
                if let Some(bid) = node.bundle_id.as_deref() {
                    let entry = bundle_bounds.entry(bid).or_insert_with(|| {
                        bundle_order.push(bid);
                        (f32::MAX, f32::MAX, f32::MIN, f32::MIN)
                    });
                    entry.0 = entry.0.min(r.x - 10.0);
                    entry.1 = entry.1.min(r.y - 16.0);
                    entry.2 = entry.2.max(r.x + r.width + 10.0);
                    entry.3 = entry.3.max(r.y + r.height + 10.0);
                }
            }

            // Opaque Layer B canvas ground
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), to_iced(p.surface));

            // 1. Chain swimlanes (`lane_tint_a` / `lane_tint_b` alternating)
            let lane_count_f = f32::from(u16::try_from(lane_count).unwrap_or(1));
            let lane_h = h / lane_count_f;
            let mut divider_ys: Vec<f32> = Vec::new();
            for (i, lane_name) in self.props.lanes.iter().enumerate() {
                let y = f32::from(u16::try_from(i).unwrap_or(0)) * lane_h;
                let tint = if i % 2 == 0 {
                    to_iced(p.lane_tint_a)
                } else {
                    to_iced(p.lane_tint_b)
                };
                frame.fill_rectangle(Point::new(0.0, y), Size::new(w, lane_h), tint);
                if i > 0 {
                    divider_ys.push(y);
                }
                frame.fill_text(Text {
                    content: lane_name.clone(),
                    position: Point::new(14.0, y + 14.0),
                    color: to_iced(p.ink_2),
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
                    Stroke::default()
                        .with_color(to_iced(p.line_hair))
                        .with_width(1.0),
                );
            }

            // 2. Corner-tick atomic bundle brackets (`[ATOMIC]`), O(V) precomputed + viewport-culled + batched!
            let mut visible_bundle_labels: Vec<(f32, f32, &str)> = Vec::new();
            let mut has_visible_brackets = false;
            let brackets_path = Path::new(|pb| {
                let tick = 10.0;
                for &bid in &bundle_order {
                    if let Some(&(min_x, min_y, max_x, max_y)) = bundle_bounds.get(bid)
                        && max_x > min_x
                        && intersects_viewport(min_x, min_y, max_x, max_y, w, h)
                    {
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
                        for (a, b_pt, c) in corners {
                            pb.move_to(a);
                            pb.line_to(b_pt);
                            pb.line_to(c);
                        }
                        if show_labels {
                            visible_bundle_labels.push((min_x + 14.0, min_y - 2.0, bid));
                        }
                    }
                }
            });
            if has_visible_brackets {
                frame.stroke(
                    &brackets_path,
                    Stroke::default()
                        .with_color(to_iced(p.line_control))
                        .with_width(1.4),
                );
                for (lx, ly, bid) in visible_bundle_labels {
                    frame.fill_text(Text {
                        content: format!("ATOMIC · {bid}"),
                        position: Point::new(lx, ly),
                        color: to_iced(p.ink_3),
                        size: 11.0.into(), // semantic floor >= 11px
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }

            // 3. Edges (90°/45° elbow paths + circular port dots), O(E) lookup + viewport-culled + batched!
            let mut normal_edges: Vec<(Point, f32, Point)> = Vec::new();
            let mut async_edges: Vec<(Point, f32, Point)> = Vec::new();
            let mut edge_labels: Vec<(f32, f32, String)> = Vec::new();

            for edge in &self.props.edges {
                let Some(&src_idx) = id_to_idx.get(edge.from_id.as_str()) else {
                    continue;
                };
                let Some(&dst_idx) = id_to_idx.get(edge.to_id.as_str()) else {
                    continue;
                };
                let (Some(&rs), Some(&rd)) = (node_rects.get(src_idx), node_rects.get(dst_idx))
                else {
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
                let edge_color = to_iced(p.line_control);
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
                let edge_color = to_iced(p.signal_ink);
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
                frame.fill(&diamonds, to_iced(p.signal_wash));
                frame.stroke(
                    &diamonds,
                    Stroke::default().with_color(edge_color).with_width(1.4),
                );
            }

            let suppress_dense_edge_labels = self.props.edges.len() > 24;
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
                    color: to_iced(p.ink_3),
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }

            // 4. Pill nodes (`12px` radius), strictly viewport-culled!
            for (node, &r) in self.props.nodes.iter().zip(node_rects.iter()) {
                if !intersects_viewport(r.x, r.y, r.x + r.width, r.y + r.height, w, h) {
                    continue;
                }
                let selected = self.props.selected_id.as_deref() == Some(node.id.as_str());
                let (fill, border_c, border_w) = node_colors(p, node, selected);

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
                            .with_color(to_iced(p.signal_core).scale_alpha(0.55))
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
                let dot_color = status_dot_color(p, node.symbol);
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
                        color: to_iced(p.ink),
                        size: 12.0.into(),
                        font: font_sans_medium(),
                        ..Text::default()
                    });
                    frame.fill_text(Text {
                        content: short_sub,
                        position: Point::new(r.x + 26.0, r.y + 32.0),
                        color: to_iced(p.ink_3),
                        size: 11.0.into(), // Semantic zoom floor >= 11px
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }

            // Bottom-right layout hash stamp (`0px` shift guarantee)
            let short_hash = truncate_label(&self.props.layout_hash, 12);
            frame.fill_text(Text {
                content: format!("DAG {short_hash} · {:.0}%", self.props.zoom * 100.0),
                position: Point::new((w - 188.0).max(12.0), h - 20.0),
                color: to_iced(p.ink_3),
                size: 11.0.into(),
                font: font_mono(),
                ..Text::default()
            });

            // Outer frame hairline
            frame.stroke(
                &Path::rectangle(Point::new(0.5, 0.5), Size::new(w - 1.0, h - 1.0)),
                Stroke::default()
                    .with_color(to_iced(p.line_hair))
                    .with_width(1.0),
            );
        });

        vec![geometry]
    }
}

const fn node_colors(
    p: &GlacierPalette,
    node: &RailNodeItem,
    selected: bool,
) -> (Color, Color, f32) {
    if matches!(node.symbol, GlacierSymbol::Critical) {
        (to_iced(p.garnet_wash), to_iced(p.garnet_ink), 2.0)
    } else if selected {
        (to_iced(p.signal_wash), to_iced(p.signal_ink), 2.0)
    } else if node.is_live_glow {
        (to_iced(p.raised), to_iced(p.glacier), 1.8)
    } else {
        (to_iced(p.raised), to_iced(p.line_control), 1.2)
    }
}

const fn status_dot_color(p: &GlacierPalette, symbol: GlacierSymbol) -> Color {
    match symbol {
        GlacierSymbol::Succeeded | GlacierSymbol::FinalSealed | GlacierSymbol::BridgeFinalized => {
            to_iced(p.lagoon_mark)
        }
        GlacierSymbol::Live | GlacierSymbol::AwaitingApproval | GlacierSymbol::BridgeAttested => {
            to_iced(p.signal_core)
        }
        GlacierSymbol::Caution => to_iced(p.saffron_mark),
        GlacierSymbol::Failed => to_iced(p.ember_mark),
        GlacierSymbol::Critical => to_iced(p.garnet_mark),
        _ => to_iced(p.ink_3),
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
    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, GlacierAppearance, GlacierPalette, GlacierSymbol,
        ThemeConfig,
    };

    use super::{
        RailEdgeItem, RailMapProgram, RailMapProps, RailNodeItem, Rectangle, chars_for_width,
        compute_node_rect,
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

        let make_key = |cfg: ThemeConfig| {
            let program = RailMapProgram {
                props: props.clone(),
                palette: GlacierPalette::resolve(cfg),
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

            let base_key = make_key(base_cfg);
            let cvd_key = make_key(cvd_cfg);
            let hc_key = make_key(hc_cfg);
            assert_ne!(
                base_key, cvd_key,
                "toggling CVD+ must invalidate RailMap canvas::Cache in {appearance:?}"
            );
            assert_ne!(
                base_key, hc_key,
                "toggling ContrastPreference::More must invalidate RailMap canvas::Cache in {appearance:?}"
            );
        }
    }
}
