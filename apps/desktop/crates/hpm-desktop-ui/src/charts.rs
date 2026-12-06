//! `120 Hz` Glacier Ledger financial visualizations rendered natively on `iced::widget::canvas`
//! (`SPEC-16 §5.3`, Fable 5.2 upgrades F2 & F6):
//! - **3-Segment Fixed-Zero Strata Return Microbar** (costs `▓` | earned `█` | hollow
//!   incentives `░`, omitting sub-`2px` slivers!)
//! - **History Equity Curve + aligned `bps` Exit-Gap Strip** (NEVER dual y-axis! Honest
//!   **No-Interpolation Gap Rule** breaks both curves cleanly at `Unpriced` checkpoints)
//! - **Open Unboxed Fleet Exit Friction Scatter** (`ui-v3/fleet-1440.png` parity: dashed
//!   `250 bps default cap` line, shape-coded `●` Nominal / `△` Caution / `◆` Critical markers,
//!   direct outlier labels, zero outer card box!)
//! - **Cross-Chain Saga `PearlChain`** (`Wave 0 -> Transit -> Finality -> Wave 1 -> Settled`).
//!
//! All coordinates arrive as integer basis points / scaled integers (zero monetary floats!).

use hpm_desktop_theme::{DesktopTheme, GlacierPalette};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, Path, Stroke, Text};
use iced::{Element, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::color::{font_mono, font_sans, font_sans_medium, to_iced};

/// Minimum visible width in logical pixels for a microbar segment (`< 2px` slivers omitted, F6).
pub const MICROBAR_MIN_SLIVER_PX: f32 = 2.0;

/// 3-segment fixed-zero Strata return microbar input (integer `0..=10_000` bps, F6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrataMicrobarData {
    /// Costs / debt / exit friction rendered left of fixed zero (`▓` hatched `ember-mark`).
    pub cost_bps: u32,
    /// Native earned yield & realized fees right of fixed zero (`█` solid `lagoon-mark`).
    pub earned_bps: u32,
    /// Protocol incentive emissions right of earned (`░` hollow outlined `lilac-mark`).
    pub incentive_bps: u32,
}

/// Backward-compatible alias helper input mapping into [`StrataMicrobarData`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompositionBarData {
    /// Principal share (retained for compatibility; 3-segment microbar focuses on return quality).
    pub principal_bps: u32,
    /// Native yield + swap fees share right of zero (`lagoon-mark` / `cvd-gain-mark`).
    pub yield_bps: u32,
    /// Incentive emissions right of zero (`lilac-mark` hollow `░`).
    pub incentives_bps: u32,
    /// Debt / fees / exit cost left of zero (`ember-mark` / `cvd-loss-mark` hatch `▓`).
    pub debt_bps: u32,
}

impl From<CompositionBarData> for StrataMicrobarData {
    fn from(c: CompositionBarData) -> Self {
        Self {
            cost_bps: c.debt_bps,
            earned_bps: c.yield_bps,
            incentive_bps: c.incentives_bps,
        }
    }
}

/// Compute exact pixel widths `(cost_px, earned_px, incentive_px)` for the 3-segment fixed-zero
/// Strata return microbar, strictly omitting slivers `< 2.0px` (testable without GUI).
#[must_use]
pub fn compute_strata_microbar_px(data: StrataMicrobarData, width_px: f32) -> (f32, f32, f32, f32) {
    let w = width_px.max(48.0);
    let zero_x = w * 0.30;
    let left_max = (zero_x - 2.0).max(1.0);
    let right_max = (w - zero_x - 2.0).max(1.0);

    let max_scale = data
        .cost_bps
        .max(data.earned_bps.saturating_add(data.incentive_bps))
        .max(2_500);

    let scale_side = |bps: u32, avail: f32| -> f32 {
        if bps == 0 {
            return 0.0;
        }
        let permille = u64::from(bps).saturating_mul(1_000) / u64::from(max_scale);
        let raw =
            avail * (f32::from(u16::try_from(permille.min(1_000)).unwrap_or(1_000)) / 1_000.0);
        if raw < MICROBAR_MIN_SLIVER_PX {
            0.0
        } else {
            raw.min(avail)
        }
    };

    let cost_px = scale_side(data.cost_bps, left_max);
    let earned_px = scale_side(data.earned_bps, right_max);
    let incentive_px = scale_side(data.incentive_bps, (right_max - earned_px).max(0.0));
    (zero_x, cost_px, earned_px, incentive_px)
}

/// Render a crisp **3-segment fixed-zero Strata return microbar** (`▓ costs | █ earned | ░ incentives`),
/// omitting slivers `< 2px` (Fable 5.2 F6).
#[must_use]
pub fn strata_microbar<'a, Message: 'a>(
    data: StrataMicrobarData,
    theme: &DesktopTheme,
    width_px: f32,
) -> Element<'a, Message> {
    Canvas::new(StrataMicrobarProgram {
        data,
        palette: theme.palette,
    })
    .width(Length::Fixed(width_px))
    .height(Length::Fixed(18.0))
    .into()
}

/// Render a zero-centered 3-segment Strata return microbar from [`CompositionBarData`].
#[must_use]
pub fn composition_bar<'a, Message: 'a>(
    data: CompositionBarData,
    theme: &DesktopTheme,
    width_px: f32,
) -> Element<'a, Message> {
    strata_microbar(StrataMicrobarData::from(data), theme, width_px)
}

#[derive(Clone, Copy)]
struct StrataMicrobarProgram {
    data: StrataMicrobarData,
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for StrataMicrobarProgram {
    type State = ();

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
        let w = bounds.width.max(48.0);
        let h = bounds.height.max(12.0);
        let bar_y = 4.0;
        let bar_h = (h - 8.0).max(6.0);
        let (zero_x, cost_px, earned_px, incentive_px) = compute_strata_microbar_px(self.data, w);

        // Quiet recessed baseline rule (open editorial, zero heavy box)
        frame.fill_rectangle(
            Point::new(0.0, bar_y + bar_h * 0.5 - 0.5),
            Size::new(w, 1.0),
            to_iced(p.line_hair),
        );

        // Segment 1: Costs left of zero (`▓` cross-hatched ember-mark, omitted if < 2px)
        if cost_px >= MICROBAR_MIN_SLIVER_PX {
            let x0 = zero_x - cost_px;
            frame.fill_rectangle(
                Point::new(x0, bar_y),
                Size::new(cost_px, bar_h),
                to_iced(p.ember_wash),
            );
            let hatch = Stroke::default()
                .with_color(to_iced(p.ember_mark))
                .with_width(1.3);
            let mut hx = x0 - bar_h;
            while hx < zero_x + bar_h {
                let lx0 = hx.max(x0);
                let ly0 = bar_y + (lx0 - hx);
                let lx1 = (hx + bar_h).min(zero_x);
                let ly1 = bar_y + (lx1 - hx);
                if lx1 > lx0 {
                    frame.stroke(
                        &Path::line(Point::new(lx0, ly0), Point::new(lx1, ly1)),
                        hatch,
                    );
                }
                hx += 3.5;
            }
            frame.stroke(
                &Path::rectangle(Point::new(x0, bar_y), Size::new(cost_px, bar_h)),
                Stroke::default()
                    .with_color(to_iced(p.ember_ink))
                    .with_width(0.9),
            );
        }

        // Segment 2: Earned native yield right of zero (`█` solid lagoon-mark, omitted if < 2px)
        let mut cx = zero_x;
        if earned_px >= MICROBAR_MIN_SLIVER_PX {
            frame.fill_rectangle(
                Point::new(cx, bar_y),
                Size::new(earned_px, bar_h),
                to_iced(p.lagoon_mark),
            );
            cx += earned_px;
        }

        // Segment 3: Hollow incentives right of earned (`░` hollow lilac outline + stipple dots)
        if incentive_px >= MICROBAR_MIN_SLIVER_PX {
            frame.fill_rectangle(
                Point::new(cx, bar_y),
                Size::new(incentive_px, bar_h),
                to_iced(p.canvas),
            );
            let dot_c = to_iced(p.lilac_ink).scale_alpha(0.75);
            let mut dx = cx + 2.5;
            while dx < cx + incentive_px - 1.5 {
                frame.fill(
                    &Path::circle(Point::new(dx, bar_y + bar_h * 0.5), 0.9),
                    dot_c,
                );
                dx += 4.0;
            }
            frame.stroke(
                &Path::rectangle(
                    Point::new(cx + 0.5, bar_y + 0.5),
                    Size::new((incentive_px - 1.0).max(0.5), bar_h - 1.0),
                ),
                Stroke::default()
                    .with_color(to_iced(p.lilac_ink))
                    .with_width(1.1),
            );
        }

        // Fixed zero-origin hairline tick
        frame.stroke(
            &Path::line(Point::new(zero_x, 1.0), Point::new(zero_x, h - 1.0)),
            Stroke::default().with_color(to_iced(p.ink)).with_width(1.4),
        );

        vec![frame.into_geometry()]
    }
}

/// Single checkpoint on the History Equity Curve (`None` = honest `Unpriced` gap break!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryChartPoint {
    /// Short axis date/block label (`"Nov 21"`).
    pub label: String,
    /// Optional scaled accounting mark (`0..=10_000` normalized index; `None` breaks line!).
    pub mark_scaled: Option<u32>,
    /// Optional scaled realizable exit (`0..=10_000`; `None` breaks line!).
    pub realizable_scaled: Option<u32>,
    /// Optional integer exit gap in `bps` (`None` leaves blank column in aligned strip!).
    pub gap_bps: Option<u32>,
    /// True if operator pinned this checkpoint.
    pub pinned: bool,
}

/// Render the top History Equity Curve canvas (`dashed mark` vs `solid realizable`, with honest
/// `Unpriced` gap breaks — `SPEC-16 §5.3 #6`).
#[must_use]
pub fn equity_curve_canvas<'a, Message: 'a>(
    points: &[HistoryChartPoint],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(EquityCurveProgram {
        points: points.to_vec(),
        palette: theme.palette,
    })
    .width(Length::Fill)
    .height(Length::Fixed(190.0))
    .into()
}

/// Render the directly aligned bottom `bps` Exit-Gap Strip (NEVER a dual y-axis!).
#[must_use]
pub fn exit_gap_strip_canvas<'a, Message: 'a>(
    points: &[HistoryChartPoint],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(ExitGapStripProgram {
        points: points.to_vec(),
        palette: theme.palette,
    })
    .width(Length::Fill)
    .height(Length::Fixed(74.0))
    .into()
}

struct EquityCurveProgram {
    points: Vec<HistoryChartPoint>,
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for EquityCurveProgram {
    type State = ();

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
        let w = bounds.width.max(40.0);
        let h = bounds.height.max(40.0);
        let pad_l = 44.0;
        let pad_r = 16.0;
        let pad_t = 16.0;
        let pad_b = 26.0;
        let plot_w = (w - pad_l - pad_r).max(10.0);
        let plot_h = (h - pad_t - pad_b).max(10.0);

        // Open unboxed canvas directly on `canvas` ground
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), to_iced(p.canvas));

        let grid_stroke = Stroke::default()
            .with_color(to_iced(p.line_hair))
            .with_width(1.0);
        for i in 0..=3_u8 {
            let fy = f32::from(i) / 3.0;
            let y = pad_t + plot_h * fy;
            frame.stroke(
                &Path::line(Point::new(pad_l, y), Point::new(pad_l + plot_w, y)),
                grid_stroke,
            );
        }

        let n = self.points.len();
        if n < 2 {
            return vec![frame.into_geometry()];
        }
        let denom = f32::from(u16::try_from(n - 1).unwrap_or(1));
        let x_for = |idx: usize| -> f32 {
            pad_l + (f32::from(u16::try_from(idx).unwrap_or(0)) / denom) * plot_w
        };
        let y_for = |scaled: u32| -> f32 { pad_t + plot_h * (1.0 - bps_to_unit(scaled)) };

        // Dashed Mark series (`ink-2`, broken cleanly at `None`!)
        let mark_stroke = Stroke::default()
            .with_color(to_iced(p.ink_2))
            .with_width(1.5);
        for i in 0..(n - 1) {
            if let (Some(a), Some(b)) = (
                self.points.get(i).and_then(|pt| pt.mark_scaled),
                self.points.get(i + 1).and_then(|pt| pt.mark_scaled),
            ) {
                draw_dashed_segment(
                    &mut frame,
                    Point::new(x_for(i), y_for(a)),
                    Point::new(x_for(i + 1), y_for(b)),
                    5.0,
                    4.0,
                    mark_stroke,
                );
            }
        }

        // Solid Ice Realizable series (`lagoon-mark` / `cvd-gain-mark`, broken cleanly at `None`!)
        let ice_stroke = Stroke::default()
            .with_color(to_iced(p.lagoon_mark))
            .with_width(2.4);
        for i in 0..(n - 1) {
            if let (Some(a), Some(b)) = (
                self.points.get(i).and_then(|pt| pt.realizable_scaled),
                self.points.get(i + 1).and_then(|pt| pt.realizable_scaled),
            ) {
                frame.stroke(
                    &Path::line(
                        Point::new(x_for(i), y_for(a)),
                        Point::new(x_for(i + 1), y_for(b)),
                    ),
                    ice_stroke,
                );
            }
        }

        for (i, pt) in self.points.iter().enumerate() {
            let x = x_for(i);
            if pt.realizable_scaled.is_none() || pt.mark_scaled.is_none() {
                frame.fill_rectangle(
                    Point::new(x - 6.0, pad_t),
                    Size::new(12.0, plot_h),
                    to_iced(p.well).scale_alpha(0.85),
                );
                frame.fill_text(Text {
                    content: "gap".to_owned(),
                    position: Point::new(x - 10.0, pad_t + 4.0),
                    color: to_iced(p.ink_3),
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }
            if pt.pinned {
                frame.stroke(
                    &Path::line(Point::new(x, pad_t), Point::new(x, pad_t + plot_h)),
                    Stroke::default()
                        .with_color(to_iced(p.signal_ink))
                        .with_width(1.5),
                );
                if let Some(val) = pt.realizable_scaled {
                    frame.fill(
                        &Path::circle(Point::new(x, y_for(val)), 4.5),
                        to_iced(p.signal_core),
                    );
                    frame.stroke(
                        &Path::circle(Point::new(x, y_for(val)), 4.5),
                        Stroke::default()
                            .with_color(to_iced(p.signal_ink))
                            .with_width(1.5),
                    );
                }
            }
            if i == 0 || i == n - 1 || i % 2 == 0 {
                frame.fill_text(Text {
                    content: pt.label.clone(),
                    position: Point::new((x - 18.0).max(4.0), h - 18.0),
                    color: to_iced(p.ink_3),
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }
        }

        frame.fill_text(Text {
            content: "100".to_owned(),
            position: Point::new(8.0, pad_t - 4.0),
            color: to_iced(p.ink_3),
            size: 11.0.into(),
            font: font_mono(),
            ..Text::default()
        });
        frame.fill_text(Text {
            content: "0".to_owned(),
            position: Point::new(22.0, pad_t + plot_h - 8.0),
            color: to_iced(p.ink_3),
            size: 11.0.into(),
            font: font_mono(),
            ..Text::default()
        });

        vec![frame.into_geometry()]
    }
}

struct ExitGapStripProgram {
    points: Vec<HistoryChartPoint>,
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for ExitGapStripProgram {
    type State = ();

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
        let w = bounds.width.max(40.0);
        let h = bounds.height.max(24.0);
        let pad_l = 44.0;
        let pad_r = 16.0;
        let plot_w = (w - pad_l - pad_r).max(10.0);
        let plot_h = (h - 22.0).max(10.0);

        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), to_iced(p.well));
        let max_bps = self
            .points
            .iter()
            .filter_map(|pt| pt.gap_bps)
            .max()
            .unwrap_or(100)
            .max(50);
        let n = self.points.len().max(1);
        let step_w = plot_w / f32::from(u16::try_from(n).unwrap_or(1));
        let bar_w = (step_w * 0.56).clamp(4.0, 26.0);

        for (i, pt) in self.points.iter().enumerate() {
            if let Some(bps) = pt.gap_bps {
                let permille = u64::from(bps).saturating_mul(1_000) / u64::from(max_bps);
                let frac = f32::from(u16::try_from(permille.min(1_000)).unwrap_or(1_000)) / 1_000.0;
                let bh = (plot_h * frac).max(2.0);
                let x = pad_l
                    + f32::from(u16::try_from(i).unwrap_or(0)) * step_w
                    + (step_w - bar_w) * 0.5;
                let y = 10.0 + (plot_h - bh);
                let fill = if bps >= 100 {
                    to_iced(p.ember_mark)
                } else {
                    to_iced(p.slate_mark)
                };
                frame.fill_rectangle(Point::new(x, y), Size::new(bar_w, bh), fill);
            }
        }

        frame.fill_text(Text {
            content: "bps".to_owned(),
            position: Point::new(8.0, 8.0),
            color: to_iced(p.ink_3),
            size: 11.0.into(),
            font: font_mono(),
            ..Text::default()
        });
        frame.fill_text(Text {
            content: format!("{max_bps}"),
            position: Point::new(8.0, 24.0),
            color: to_iced(p.ink_3),
            size: 11.0.into(),
            font: font_mono(),
            ..Text::default()
        });
        frame.stroke(
            &Path::line(Point::new(0.0, 0.5), Point::new(w, 0.5)),
            Stroke::default()
                .with_color(to_iced(p.line_hair))
                .with_width(1.0),
        );

        vec![frame.into_geometry()]
    }
}

/// Cross-chain Saga `PearlChain` phase descriptor (`SPEC-17 §1.3 & §3.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PearlStage {
    /// Short phase label (`"Wave 0"`, `"Transit"`, `"Finality"`, `"Wave 1"`, `"Settled"`).
    pub label: String,
    /// `0` = pending, `1` = active, `2` = completed, `3` = caution/reorg.
    pub state: u8,
    /// True to draw a 45° diamond (`AsyncBoundary` bridge phase).
    pub is_diamond: bool,
}

/// Render a horizontal `PearlChain` timeline for a cross-chain Bridge Saga.
#[must_use]
pub fn pearl_chain_canvas<'a, Message: 'a>(
    stages: &[PearlStage],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(PearlChainProgram {
        stages: stages.to_vec(),
        palette: theme.palette,
    })
    .width(Length::Fill)
    .height(Length::Fixed(58.0))
    .into()
}

struct PearlChainProgram {
    stages: Vec<PearlStage>,
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for PearlChainProgram {
    type State = ();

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
        let w = bounds.width.max(120.0);
        let cy = 22.0;
        let pad_x = 46.0;
        let n = self.stages.len().max(1);
        let span = (w - pad_x * 2.0).max(20.0);
        let denom = if n > 1 {
            f32::from(u16::try_from(n - 1).unwrap_or(1))
        } else {
            1.0
        };
        let x_of = |i: usize| pad_x + (f32::from(u16::try_from(i).unwrap_or(0)) / denom) * span;

        for i in 0..n.saturating_sub(1) {
            let st_curr = self.stages.get(i).map_or(0, |s| s.state);
            let seg_color = match st_curr {
                2 => to_iced(p.lagoon_mark),
                1 => to_iced(p.signal_ink),
                3 => to_iced(p.saffron_mark),
                _ => to_iced(p.line_hair),
            };
            frame.stroke(
                &Path::line(Point::new(x_of(i), cy), Point::new(x_of(i + 1), cy)),
                Stroke::default().with_color(seg_color).with_width(2.2),
            );
        }

        for (i, stage) in self.stages.iter().enumerate() {
            let cx = x_of(i);
            let (fill, stroke_c) = match stage.state {
                2 => (to_iced(p.lagoon_mark), to_iced(p.lagoon_ink)),
                1 => (to_iced(p.signal_core), to_iced(p.signal_ink)),
                3 => (to_iced(p.saffron_mark), to_iced(p.saffron_ink)),
                _ => (to_iced(p.surface), to_iced(p.line_control)),
            };
            if stage.is_diamond {
                let d = Path::new(|b| {
                    b.move_to(Point::new(cx, cy - 8.5));
                    b.line_to(Point::new(cx + 8.5, cy));
                    b.line_to(Point::new(cx, cy + 8.5));
                    b.line_to(Point::new(cx - 8.5, cy));
                    b.close();
                });
                frame.fill(&d, fill);
                frame.stroke(&d, Stroke::default().with_color(stroke_c).with_width(1.6));
            } else {
                frame.fill(&Path::circle(Point::new(cx, cy), 7.5), fill);
                frame.stroke(
                    &Path::circle(Point::new(cx, cy), 7.5),
                    Stroke::default().with_color(stroke_c).with_width(1.6),
                );
            }

            let approx_half =
                f32::from(u16::try_from(stage.label.len().min(20)).unwrap_or(6)) * 3.1;
            frame.fill_text(Text {
                content: stage.label.clone(),
                position: Point::new((cx - approx_half).max(2.0), cy + 14.0),
                color: if stage.state == 1 {
                    to_iced(p.ink)
                } else {
                    to_iced(p.ink_2)
                },
                size: 11.0.into(),
                font: font_sans_medium(),
                ..Text::default()
            });
        }

        vec![frame.into_geometry()]
    }
}

/// Fleet Exit-Friction Gap Map scatter dot (integer normalized `0..=10_000` size & `bps` gap).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapMapDot {
    /// Short ticker / position tag.
    pub label: String,
    /// Horizontal normalized position size (`0..=10_000`, log-scaled).
    pub size_scaled: u32,
    /// Exit friction gap in basis points.
    pub gap_bps: u32,
    /// True if position requires operator attention (`"Needs You"`).
    pub needs_attention: bool,
    /// True if critical outlier (`>= 250 bps` cap or critical health).
    pub is_critical: bool,
    /// True if currently selected row.
    pub is_selected: bool,
}

/// Render the open, unboxed Fleet Exit Friction scatter plot (`ui-v3/fleet-1440.png` parity,
/// `hpm.fleet.gap-map`): directly on `canvas`, dashed `250 bps default cap`, shape-coded marks.
#[must_use]
pub fn gap_map_canvas<'a, Message: 'a>(
    dots: &[GapMapDot],
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    Canvas::new(GapMapProgram {
        dots: dots.to_vec(),
        palette: theme.palette,
    })
    .width(Length::Fill)
    .height(Length::Fixed(218.0))
    .into()
}

struct GapMapProgram {
    dots: Vec<GapMapDot>,
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for GapMapProgram {
    type State = ();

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
        let w = bounds.width.max(120.0);
        let h = bounds.height.max(100.0);
        let pad_l = 36.0;
        let pad_r = 18.0;
        let pad_t = 34.0;
        let pad_b = 34.0;
        let pw = (w - pad_l - pad_r).max(20.0);
        let ph = (h - pad_t - pad_b).max(20.0);

        // Open editorial — renders straight onto opaque `canvas` with ZERO outer border box!
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), to_iced(p.canvas));

        let data_max = self.dots.iter().map(|d| d.gap_bps).max().unwrap_or(0);
        let max_bps = data_max.max(350);
        let y_for_bps = |bps: u32| -> f32 {
            let permille = u64::from(bps.min(max_bps)).saturating_mul(1_000) / u64::from(max_bps);
            let fy = f32::from(u16::try_from(permille.min(1_000)).unwrap_or(1_000)) / 1_000.0;
            pad_t + ph * (1.0 - fy)
        };

        let hair = Stroke::default()
            .with_color(to_iced(p.line_hair))
            .with_width(1.0);
        for tick_bps in [0_u32, 100, 250, max_bps] {
            let y = y_for_bps(tick_bps);
            if tick_bps == 250 {
                draw_dashed_segment(
                    &mut frame,
                    Point::new(pad_l, y),
                    Point::new(pad_l + pw, y),
                    4.0,
                    3.5,
                    Stroke::default()
                        .with_color(to_iced(p.saffron_ink).scale_alpha(0.75))
                        .with_width(1.15),
                );
                frame.fill_text(Text {
                    content: "250 bps default cap".to_owned(),
                    position: Point::new(pad_l + 4.0, y - 15.0),
                    color: to_iced(p.saffron_ink),
                    size: 11.0.into(),
                    font: font_sans(),
                    ..Text::default()
                });
            } else {
                frame.stroke(
                    &Path::line(Point::new(pad_l, y), Point::new(pad_l + pw, y)),
                    hair,
                );
            }
            frame.fill_text(Text {
                content: format!("{tick_bps}"),
                position: Point::new(if tick_bps == 0 { 22.0 } else { 8.0 }, y - 6.0),
                color: to_iced(p.ink_3),
                size: 11.0.into(),
                font: font_mono(),
                ..Text::default()
            });
        }

        // X-axis log ticks matching `ui-v3/fleet-1440.png`
        let x_ticks: [(&str, f32); 6] = [
            ("2.5k", 0.05),
            ("5k", 0.21),
            ("10k", 0.37),
            ("25k", 0.58),
            ("50k", 0.74),
            ("100k", 0.90),
        ];
        for (lbl, frac) in x_ticks {
            let x = pad_l + pw * frac;
            frame.fill_text(Text {
                content: lbl.to_owned(),
                position: Point::new(x - 10.0, pad_t + ph + 6.0),
                color: to_iced(p.ink_3),
                size: 11.0.into(),
                font: font_mono(),
                ..Text::default()
            });
        }
        frame.fill_text(Text {
            content: "Realizable size (USDC, log scale) · exit gap (bps)".to_owned(),
            position: Point::new(pad_l + (pw * 0.28).max(0.0), h - 13.0),
            color: to_iced(p.ink_3),
            size: 11.0.into(),
            font: font_sans(),
            ..Text::default()
        });

        // Shape-coded scatter markers: ● Nominal, △ Caution, ◆ Critical
        let mut labeled_outliers: Vec<(f32, f32, String)> = Vec::new();
        for dot in &self.dots {
            let x = pad_l + pw * (0.04 + 0.92 * bps_to_unit(dot.size_scaled));
            let y = y_for_bps(dot.gap_bps);
            if dot.is_critical || dot.gap_bps >= 250 {
                let d = Path::new(|b| {
                    b.move_to(Point::new(x, y - 5.2));
                    b.line_to(Point::new(x + 5.2, y));
                    b.line_to(Point::new(x, y + 5.2));
                    b.line_to(Point::new(x - 5.2, y));
                    b.close();
                });
                frame.fill(&d, to_iced(p.garnet_mark));
                if labeled_outliers.len() < 2 {
                    labeled_outliers.push((x, y, format!("{} · {} bps", dot.label, dot.gap_bps)));
                }
            } else if dot.needs_attention {
                let tri = Path::new(|b| {
                    b.move_to(Point::new(x, y - 4.8));
                    b.line_to(Point::new(x + 4.6, y + 4.0));
                    b.line_to(Point::new(x - 4.6, y + 4.0));
                    b.close();
                });
                frame.stroke(
                    &tri,
                    Stroke::default()
                        .with_color(to_iced(p.saffron_ink))
                        .with_width(1.3),
                );
            } else {
                frame.fill(
                    &Path::circle(Point::new(x, y), 3.6),
                    to_iced(p.lagoon_mark).scale_alpha(0.78),
                );
            }
            if dot.is_selected {
                frame.stroke(
                    &Path::circle(Point::new(x, y), 8.0),
                    Stroke::default()
                        .with_color(to_iced(p.signal_ink))
                        .with_width(1.8),
                );
            }
        }

        // Direct callout labels for up to 2 largest critical outliers above the cap
        for (idx, (ox, oy, caption)) in labeled_outliers.iter().enumerate() {
            let label_y = if idx == 0 { 2.0 } else { 15.0 };
            let approx_w = f32::from(u16::try_from(caption.len().min(38)).unwrap_or(18)) * 5.8;
            let lx = (*ox - approx_w - 6.0).clamp(pad_l + 4.0, (pad_l + pw - approx_w).max(pad_l));
            frame.stroke(
                &Path::line(Point::new(*ox, oy - 6.0), Point::new(*ox, label_y + 11.0)),
                Stroke::default()
                    .with_color(to_iced(p.ink_3).scale_alpha(0.65))
                    .with_width(0.9),
            );
            frame.fill_text(Text {
                content: caption.clone(),
                position: Point::new(lx, label_y),
                color: to_iced(p.ink),
                size: 11.0.into(),
                font: font_sans_medium(),
                ..Text::default()
            });
        }

        vec![frame.into_geometry()]
    }
}

fn bps_to_unit(bps: u32) -> f32 {
    f32::from(u16::try_from(bps.min(10_000)).unwrap_or(10_000)) / 10_000.0
}

fn draw_dashed_segment(
    frame: &mut Frame,
    a: Point,
    b: Point,
    dash: f32,
    gap: f32,
    stroke: Stroke<'_>,
) {
    let dx = b.x - a.x;
    let dy = b.y - a.y;
    let dist = dx.hypot(dy);
    if dist < 0.5 {
        return;
    }
    let ux = dx / dist;
    let uy = dy / dist;
    let mut t = 0.0;
    while t < dist {
        let t_end = (t + dash).min(dist);
        frame.stroke(
            &Path::line(
                Point::new(a.x + ux * t, a.y + uy * t),
                Point::new(a.x + ux * t_end, a.y + uy * t_end),
            ),
            stroke,
        );
        t += dash + gap;
    }
}
