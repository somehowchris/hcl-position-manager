//! `RailMapCanvas` — Hardware-accelerated Lonser Rail Map DAG (`SPEC-16 §5.3`).
//!
//! Renders whisper-tinted chain swimlanes (`lane_tint_a` / `lane_tint_b`), `12px`-radius pill
//! nodes, `90°/45°` edges with circular port dots, corner-tick atomic bundle brackets
//! (`[ATOMIC · WEIROLL]`), bridge diamonds (`parallel_pre_async` vs `sequential_source_first`),
//! deterministic DAG-hash layout (`0px` shift on status ticks), and `>= 11px` semantic zoom floor.

use hpm_desktop_theme::{DesktopTheme, GlacierPalette, GlacierSymbol};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Event, Frame, Geometry, Path, Stroke, Text};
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

impl<Message> RailMapProgram<Message> {
    fn col_count(&self) -> usize {
        self.props
            .nodes
            .iter()
            .map(|n| n.column)
            .max()
            .map_or(1, |m| m.saturating_add(1))
    }

    fn node_rect(&self, node: &RailNodeItem, bounds: Rectangle) -> Rectangle {
        compute_node_rect(
            node.column,
            node.lane,
            self.col_count(),
            self.props.lanes.len().max(1),
            self.props.zoom,
            bounds,
        )
    }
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
    type State = ();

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
            for node in &self.props.nodes {
                let rect = self.node_rect(node, bounds);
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
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let p = &self.palette;
        let w = bounds.width.max(1.0);
        let h = bounds.height.max(1.0);
        let show_labels = self.props.zoom >= 0.5;

        // Opaque Layer B canvas ground
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), to_iced(p.surface));

        // 1. Chain swimlanes (`lane_tint_a` / `lane_tint_b` alternating)
        let lane_count = self.props.lanes.len().max(1);
        let lane_count_f = f32::from(u16::try_from(lane_count).unwrap_or(1));
        let lane_h = h / lane_count_f;
        for (i, lane_name) in self.props.lanes.iter().enumerate() {
            let y = f32::from(u16::try_from(i).unwrap_or(0)) * lane_h;
            let tint = if i % 2 == 0 {
                to_iced(p.lane_tint_a)
            } else {
                to_iced(p.lane_tint_b)
            };
            frame.fill_rectangle(Point::new(0.0, y), Size::new(w, lane_h), tint);
            if i > 0 {
                frame.stroke(
                    &Path::line(Point::new(0.0, y), Point::new(w, y)),
                    Stroke::default()
                        .with_color(to_iced(p.line_hair))
                        .with_width(1.0),
                );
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

        // 2. Corner-tick atomic bundle brackets (`[ATOMIC]`)
        let mut seen_bundles: Vec<&str> = Vec::new();
        for node in &self.props.nodes {
            if let Some(bid) = node.bundle_id.as_deref()
                && !seen_bundles.contains(&bid)
            {
                seen_bundles.push(bid);
            }
        }
        for bid in seen_bundles {
            let mut min_x = f32::MAX;
            let mut min_y = f32::MAX;
            let mut max_x = f32::MIN;
            let mut max_y = f32::MIN;
            for node in &self.props.nodes {
                if node.bundle_id.as_deref() == Some(bid) {
                    let r = self.node_rect(node, bounds);
                    min_x = min_x.min(r.x - 10.0);
                    min_y = min_y.min(r.y - 16.0);
                    max_x = max_x.max(r.x + r.width + 10.0);
                    max_y = max_y.max(r.y + r.height + 10.0);
                }
            }
            if max_x > min_x {
                let tick = 10.0;
                let bracket_stroke = Stroke::default()
                    .with_color(to_iced(p.line_control))
                    .with_width(1.4);
                // Top-left & bottom-left & top-right & bottom-right corner ticks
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
                for (a, b, c) in corners {
                    let path = Path::new(|pb| {
                        pb.move_to(a);
                        pb.line_to(b);
                        pb.line_to(c);
                    });
                    frame.stroke(&path, bracket_stroke);
                }
                if show_labels {
                    frame.fill_text(Text {
                        content: format!("ATOMIC · {bid}"),
                        position: Point::new(min_x + 14.0, min_y - 2.0),
                        color: to_iced(p.ink_3),
                        size: 11.0.into(), // semantic floor >= 11px
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }
        }

        // 3. Edges (90°/45° elbow paths + circular port dots)
        for edge in &self.props.edges {
            let from = self.props.nodes.iter().find(|n| n.id == edge.from_id);
            let to = self.props.nodes.iter().find(|n| n.id == edge.to_id);
            if let (Some(src), Some(dst)) = (from, to) {
                let rs = self.node_rect(src, bounds);
                let rd = self.node_rect(dst, bounds);
                let p0 = Point::new(rs.x + rs.width, rs.y + rs.height * 0.5);
                let p1 = Point::new(rd.x, rd.y + rd.height * 0.5);
                let mid_x = f32::midpoint(p0.x, p1.x);
                let edge_color = if edge.is_async {
                    to_iced(p.signal_ink)
                } else {
                    to_iced(p.line_control)
                };
                let path = Path::new(|b| {
                    b.move_to(p0);
                    b.line_to(Point::new(mid_x, p0.y));
                    b.line_to(Point::new(mid_x, p1.y));
                    b.line_to(p1);
                });
                frame.stroke(
                    &path,
                    Stroke::default().with_color(edge_color).with_width(1.4),
                );
                frame.fill(&Path::circle(p0, 3.0), edge_color);
                frame.fill(&Path::circle(p1, 3.0), edge_color);

                // Async bridge midpoint diamond
                if edge.is_async {
                    let cy = f32::midpoint(p0.y, p1.y);
                    let d = Path::new(|b| {
                        b.move_to(Point::new(mid_x, cy - 6.0));
                        b.line_to(Point::new(mid_x + 6.0, cy));
                        b.line_to(Point::new(mid_x, cy + 6.0));
                        b.line_to(Point::new(mid_x - 6.0, cy));
                        b.close();
                    });
                    frame.fill(&d, to_iced(p.signal_wash));
                    frame.stroke(&d, Stroke::default().with_color(edge_color).with_width(1.4));
                }

                if show_labels && !edge.label.is_empty() && (p0.y - p1.y).abs() > 12.0 {
                    let short_edge = truncate_label(&edge.label, 30);
                    let cy = f32::midpoint(p0.y, p1.y);
                    let approx_edge_w =
                        f32::from(u16::try_from(short_edge.chars().count().min(30)).unwrap_or(16))
                            * 6.4;
                    let label_x = (mid_x + 12.0).min((w - approx_edge_w - 12.0).max(12.0));
                    frame.fill_text(Text {
                        content: short_edge,
                        position: Point::new(label_x, cy - 7.0),
                        color: to_iced(p.ink_3),
                        size: 11.0.into(),
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }
        }

        // 4. Pill nodes (`12px` radius)
        for node in &self.props.nodes {
            let r = self.node_rect(node, bounds);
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

        vec![frame.into_geometry()]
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
    use super::{Rectangle, chars_for_width, compute_node_rect};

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
}
