//! `FirnIceBar` & **Shared Log Exit-Gap Ruler** (`1 bps | 10 bps | 1% | 10% | 100%`, Fable 5.2 F2,
//! `SPEC-16 §5.3`).
//!
//! Replaces the broken-axis Gap Lens with a single fixed-scale logarithmic ruler powered by
//! `hpm_app_core::format::log_exit_gap_position_bps` (pure integer math, zero floats in domain
//! logic!):
//! - `1 bps -> 0`, `10 bps -> 2_500`, `100 bps (1%) -> 5_000`, `1_000 bps (10%) -> 7_500`,
//!   `10_000 bps (100%) -> 10_000`
//! - Plots `●` exit-gap dot + `╎` `risk_mandate` cap tick at identical coordinates across
//!   Review Desk, Fleet, and Strata rows!
//! - **Honesty Rule:** When `exit_available == false` (`Locked` / `NoExecutableRoute`), renders
//!   `"Exit unavailable"` and NEVER substitutes the accounting mark!

use std::cell::Cell;

use hpm_app_core::format::log_exit_gap_position_bps;
use hpm_desktop_theme::{DesktopTheme, GlacierPalette, GlacierSymbol, ThemeConfig};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Geometry, LineDash, Path, Stroke, Text};
use iced::widget::{column, container, row, text};
use iced::{
    Alignment, Background, Color, Element, Length, Point, Rectangle, Renderer, Size, Theme,
};

use crate::color::{font_mono, font_sans, font_sans_medium, to_iced};
use crate::glyph::status_glyph;

/// Default `risk_mandate` exit-gap cap displayed as a `╎` dashed reference tick (`250 bps = 2.5%`).
pub const DEFAULT_MANDATE_CAP_BPS: u32 = 250;

/// Legacy threshold constant retained for API compatibility (`15%` = `1,500 bps`).
pub const GAP_LENS_THRESHOLD_BPS: u32 = 1_500;

/// Props for [`firn_ice_bar`]. All numeric values are pre-formatted or integer bps (zero monetary floats!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirnIceProps {
    /// Section heading (e.g. `"Solo Valuation · Firn vs Ice"`).
    pub title: String,
    /// Pre-formatted `onchain_mark_base` (e.g. `"42,804.01 USDC"`).
    pub firn_mark_display: String,
    /// Pre-formatted `swap_realizable_base` (e.g. `"42,630.50 USDC"` or `"—"` when unavailable).
    pub ice_realizable_display: String,
    /// Pre-formatted exit friction delta (e.g. `"−173.51 USDC"`).
    pub gap_delta_display: String,
    /// Integer exit gap in basis points (`0..=10_000`, e.g. `41` = `0.41%`).
    pub gap_bps: u32,
    /// Strategy `risk_mandate` maximum exit gap in basis points (`250` default).
    pub mandate_cap_bps: u32,
    /// False when position is `Locked` or `NoExecutableRoute` (NEVER substitute mark!).
    pub exit_available: bool,
    /// Optional explicit reason when `exit_available == false`.
    pub unavailable_reason: Option<String>,
}

impl FirnIceProps {
    /// Whether the shared logarithmic Exit-Gap Ruler renders (`exit_available == true`).
    #[must_use]
    pub const fn shows_log_ruler(&self) -> bool {
        self.exit_available
    }
}

/// Convert `gap_bps` to normalized `0.0..=1.0` screen coordinate via shared `hpm-app-core` log10.
#[must_use]
pub fn log_ruler_unit_x(gap_bps: u32) -> f32 {
    f32::from(log_exit_gap_position_bps(gap_bps)) / 10_000.0
}

/// Render the full-width **Shared Log Exit-Gap Ruler** (`1 bps | 10 bps | 1% | 10% | 100%`) plotting
/// `●` gap dot + `╎` `risk_mandate` cap tick (`hpm.review.gap-lens`, Fable 5.2 F2).
#[must_use]
pub fn log_exit_gap_ruler<'a, Message: 'a>(
    gap_bps: u32,
    mandate_cap_bps: u32,
    gap_delta_display: &str,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    log_exit_gap_ruler_inner(gap_bps, mandate_cap_bps, gap_delta_display, false, theme)
}

fn log_exit_gap_ruler_inner<'a, Message: 'a>(
    gap_bps: u32,
    mandate_cap_bps: u32,
    gap_delta_display: &str,
    stale_offline: bool,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let exceeds_cap = gap_bps > mandate_cap_bps;
    let delta_color = if stale_offline {
        to_iced(p.ink_3)
    } else if exceeds_cap {
        to_iced(p.garnet_ink)
    } else if gap_bps >= mandate_cap_bps.saturating_mul(75) / 100 {
        to_iced(p.saffron_ink)
    } else {
        to_iced(p.ink)
    };

    let canvas = Canvas::new(LogGapRulerProgram {
        colors: LogGapRulerColors::from_palette(p),
        gap_bps,
        mandate_cap_bps,
        compact: false,
        dimmed: stale_offline,
    })
    .width(Length::Fill)
    .height(Length::Fixed(54.0));

    column![
        row![
            text("Exit-gap ruler")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(if stale_offline { p.ink_2 } else { p.ink })),
            text("Shared log scale · 1 bps to 100%  ·  ╎ mandate cap")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(to_iced(p.ink_3)),
            container(text("")).width(Length::Fill),
            text(format!(
                "{gap_delta_display}  ({gap_bps} bps / cap {mandate_cap_bps} bps)"
            ))
            .size(theme.type_scale.axis_tick_px)
            .font(font_mono())
            .color(delta_color),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        canvas,
    ]
    .spacing(4)
    .width(Length::Fill)
    .into()
}

/// Compact inline **Shared Log Exit-Gap Ruler** (`1 bps..100%`) for aligned Fleet / Strata rows
/// so every row plots `●` gap dot and `╎` mandate cap tick on the exact same horizontal scale!
#[must_use]
pub fn log_exit_gap_ruler_inline<'a, Message: 'a>(
    gap_bps: u32,
    mandate_cap_bps: u32,
    theme: &DesktopTheme,
    width_px: f32,
) -> Element<'a, Message> {
    Canvas::new(LogGapRulerProgram {
        colors: LogGapRulerColors::from_palette(&theme.palette),
        gap_bps,
        mandate_cap_bps,
        compact: true,
        dimmed: false,
    })
    .width(Length::Fixed(width_px))
    .height(Length::Fixed(18.0))
    .into()
}

/// Render the Firn & Ice dual-valuation comparator + Shared Log Exit-Gap Ruler (`e0` open layout).
#[must_use]
pub fn firn_ice_bar<'a, Message: 'a>(
    props: &FirnIceProps,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    firn_ice_bar_with_staleness(props, false, theme)
}

/// Render [`firn_ice_bar`] with optional offline cached-snapshot dimming (`ink_3`) so stale
/// figures cannot be mistaken for live realizable quotes.
#[must_use]
pub fn firn_ice_bar_with_staleness<'a, Message: 'a>(
    props: &FirnIceProps,
    stale_offline: bool,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let reflow = theme.type_scale.preset.requires_vertical_reflow();
    let figure_color = to_iced(if stale_offline { p.ink_3 } else { p.ink });
    let heading_color = to_iced(if stale_offline { p.ink_2 } else { p.ink });

    let mark_block = column![
        text("Firn · Accounting mark (stippled)")
            .size(theme.type_scale.label_px)
            .font(font_sans())
            .color(to_iced(if stale_offline { p.ink_3 } else { p.ink_2 })),
        text(props.firn_mark_display.clone())
            .size(theme.type_scale.title_px)
            .font(font_sans_medium())
            .color(figure_color),
    ]
    .spacing(2);

    let ice_value = if props.exit_available {
        props.ice_realizable_display.clone()
    } else {
        "— · Exit unavailable".to_owned()
    };
    let ice_block = column![
        text(if stale_offline {
            "Ice · Cached exit (stale)"
        } else {
            "Ice · Realizable exit (solid)"
        })
        .size(theme.type_scale.label_px)
        .font(font_sans())
        .color(to_iced(if stale_offline { p.ink_3 } else { p.ink_2 })),
        text(ice_value)
            .size(theme.type_scale.title_px)
            .font(font_sans_medium())
            .color(figure_color),
    ]
    .spacing(2);

    let gap_label = if props.exit_available {
        format!("{} ({} bps)", props.gap_delta_display, props.gap_bps)
    } else {
        "Unpriced route".to_owned()
    };
    let gap_block = column![
        text("Exit friction gap")
            .size(theme.type_scale.label_px)
            .font(font_sans())
            .color(to_iced(if stale_offline { p.ink_3 } else { p.ink_2 })),
        text(gap_label)
            .size(theme.type_scale.body_px)
            .font(font_mono())
            .color(figure_color),
    ]
    .spacing(2);

    let figures_row: Element<'a, Message> = if reflow {
        column![mark_block, ice_block, gap_block].spacing(8).into()
    } else {
        row![
            container(mark_block).width(Length::FillPortion(4)),
            container(ice_block).width(Length::FillPortion(4)),
            container(gap_block).width(Length::FillPortion(3)),
        ]
        .spacing(12)
        .align_y(Alignment::End)
        .into()
    };

    let bar_canvas = Canvas::new(FirnIceCanvasProgram {
        colors: FirnIceColors::from_palette(p),
        is_dark: theme.is_dark(),
        gap_bps: props.gap_bps.min(10_000),
        exit_available: props.exit_available,
        dimmed: stale_offline,
    })
    .width(Length::Fill)
    .height(Length::Fixed(58.0));

    let mut content = column![
        row![
            text(props.title.clone())
                .size(theme.type_scale.title_px)
                .font(font_sans_medium())
                .color(heading_color),
            container(text("")).width(Length::Fill),
            text(if stale_offline {
                "Cached snapshot · stale"
            } else if p.is_cvd_plus() {
                "CVD+ high-separation"
            } else {
                "Shared 0–100% track"
            })
            .size(theme.type_scale.axis_tick_px)
            .font(font_mono())
            .color(to_iced(p.ink_3)),
        ]
        .align_y(Alignment::Center),
        figures_row,
        bar_canvas,
    ]
    .spacing(10);

    if props.shows_log_ruler() {
        content = content.push(
            container(log_exit_gap_ruler_inner(
                props.gap_bps,
                props.mandate_cap_bps.max(1),
                &props.gap_delta_display,
                stale_offline,
                theme,
            ))
            .padding([6, 0]),
        );
    } else {
        let note = props
            .unavailable_reason
            .clone()
            .unwrap_or_else(|| {
                "Exit unavailable — locked or no executable route; accounting mark is never substituted."
                    .to_owned()
            });
        content = content.push(
            row![
                status_glyph(GlacierSymbol::Incomplete, theme, 16.0),
                text(note)
                    .size(theme.type_scale.label_px)
                    .font(font_sans())
                    .color(to_iced(p.ink_2)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
    }

    let rule = to_iced(p.line_hair);
    column![
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(theme.materials.tokens.control_border_px))
            .style(move |_t| container::Style {
                background: Some(Background::Color(rule)),
                ..container::Style::default()
            }),
        container(content).padding([16, 0]),
    ]
    .width(Length::Fill)
    .into()
}

#[inline]
const fn color_bits(c: Color) -> [u32; 4] {
    [c.r.to_bits(), c.g.to_bits(), c.b.to_bits(), c.a.to_bits()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogRulerStaticKey {
    config: ThemeConfig,
    mandate_cap_bps: u32,
    compact: bool,
    dimmed: bool,
    line_control: [u32; 4],
    ink_3: [u32; 4],
    saffron_ink: [u32; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogRulerDynamicKey {
    config: ThemeConfig,
    gap_bps: u32,
    mandate_cap_bps: u32,
    compact: bool,
    dimmed: bool,
    ink_3: [u32; 4],
    saffron_ink: [u32; 4],
    saffron_mark: [u32; 4],
    garnet_mark: [u32; 4],
    garnet_ink: [u32; 4],
    lagoon_mark: [u32; 4],
    lagoon_ink: [u32; 4],
}

#[derive(Default)]
struct LogGapRulerState {
    static_cache: canvas::Cache,
    last_static_key: Cell<Option<LogRulerStaticKey>>,
    dynamic_cache: canvas::Cache,
    last_dynamic_key: Cell<Option<LogRulerDynamicKey>>,
}

#[derive(Debug, Clone, Copy)]
struct LogGapRulerColors {
    config: ThemeConfig,
    line_control: Color,
    ink_3: Color,
    saffron_ink: Color,
    saffron_mark: Color,
    garnet_mark: Color,
    garnet_ink: Color,
    lagoon_mark: Color,
    lagoon_ink: Color,
}

impl LogGapRulerColors {
    const fn from_palette(p: &GlacierPalette) -> Self {
        Self {
            config: p.config,
            line_control: to_iced(p.line_control),
            ink_3: to_iced(p.ink_3),
            saffron_ink: to_iced(p.saffron_ink),
            saffron_mark: to_iced(p.saffron_mark),
            garnet_mark: to_iced(p.garnet_mark),
            garnet_ink: to_iced(p.garnet_ink),
            lagoon_mark: to_iced(p.lagoon_mark),
            lagoon_ink: to_iced(p.lagoon_ink),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct LogGapRulerProgram {
    colors: LogGapRulerColors,
    gap_bps: u32,
    mandate_cap_bps: u32,
    compact: bool,
    dimmed: bool,
}

impl LogGapRulerProgram {
    const fn static_key(&self) -> LogRulerStaticKey {
        let c = self.colors;
        LogRulerStaticKey {
            config: c.config,
            mandate_cap_bps: self.mandate_cap_bps,
            compact: self.compact,
            dimmed: self.dimmed,
            line_control: color_bits(c.line_control),
            ink_3: color_bits(c.ink_3),
            saffron_ink: color_bits(c.saffron_ink),
        }
    }

    const fn dynamic_key(&self) -> LogRulerDynamicKey {
        let c = self.colors;
        LogRulerDynamicKey {
            config: c.config,
            gap_bps: self.gap_bps,
            mandate_cap_bps: self.mandate_cap_bps,
            compact: self.compact,
            dimmed: self.dimmed,
            ink_3: color_bits(c.ink_3),
            saffron_ink: color_bits(c.saffron_ink),
            saffron_mark: color_bits(c.saffron_mark),
            garnet_mark: color_bits(c.garnet_mark),
            garnet_ink: color_bits(c.garnet_ink),
            lagoon_mark: color_bits(c.lagoon_mark),
            lagoon_ink: color_bits(c.lagoon_ink),
        }
    }

    #[cfg(test)]
    const fn cache_key(&self) -> (LogRulerStaticKey, LogRulerDynamicKey) {
        (self.static_key(), self.dynamic_key())
    }
}

impl<Message> canvas::Program<Message> for LogGapRulerProgram {
    type State = LogGapRulerState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let s_key = self.static_key();
        if state.last_static_key.get() != Some(s_key) {
            state.static_cache.clear();
            state.last_static_key.set(Some(s_key));
        }
        let d_key = self.dynamic_key();
        if state.last_dynamic_key.get() != Some(d_key) {
            state.dynamic_cache.clear();
            state.last_dynamic_key.set(Some(d_key));
        }

        let w = bounds.width.max(48.0);
        let h = bounds.height.max(14.0);
        let pad_x = if self.compact { 6.0 } else { 14.0 };
        let span = (w - pad_x * 2.0).max(20.0);
        let axis_y = if self.compact { h * 0.5 } else { 28.0 };

        let static_geometry = state.static_cache.draw(renderer, bounds.size(), |frame| {
            let c = self.colors;

            // Subtle base horizontal track
            frame.stroke(
                &Path::line(Point::new(pad_x, axis_y), Point::new(pad_x + span, axis_y)),
                Stroke::default()
                    .with_color(c.line_control)
                    .with_width(if self.compact { 1.0 } else { 1.5 }),
            );

            // 5 fixed logarithmic decade ticks batched into 1 Path: 1 bps | 10 bps | 1% | 10% | 100%
            let decades: [(u32, &str); 5] = [
                (1, "1 bps"),
                (10, "10 bps"),
                (100, "1%"),
                (1_000, "10%"),
                (10_000, "100%"),
            ];
            let half_t = if self.compact { 3.0 } else { 5.0 };
            let ticks_path = Path::new(|b| {
                for &(bps, _) in &decades {
                    let x = pad_x + span * log_ruler_unit_x(bps);
                    b.move_to(Point::new(x, axis_y - half_t));
                    b.line_to(Point::new(x, axis_y + half_t));
                }
            });
            frame.stroke(
                &ticks_path,
                Stroke::default().with_color(c.line_control).with_width(1.0),
            );
            if !self.compact {
                for (idx, &(bps, lbl)) in decades.iter().enumerate() {
                    let x = pad_x + span * log_ruler_unit_x(bps);
                    let lx = match idx {
                        0 => x,
                        1 => (x - 20.0).max(pad_x),
                        2 => x - 7.0,
                        3 => x - 11.0,
                        _ => (x - 28.0).max(pad_x),
                    };
                    frame.fill_text(Text {
                        content: lbl.to_owned(),
                        position: Point::new(lx, axis_y + 10.0),
                        color: c.ink_3,
                        size: 11.0.into(),
                        font: font_mono(),
                        ..Text::default()
                    });
                }
            }

            // Dashed `╎` risk_mandate cap tick via native LineDash
            let cap_x = pad_x + span * log_ruler_unit_x(self.mandate_cap_bps.max(1));
            let cap_color = if self.dimmed { c.ink_3 } else { c.saffron_ink };
            let cap_top = if self.compact { 1.5 } else { 16.0 };
            let cap_bot = if self.compact { h - 1.5 } else { axis_y + 8.0 };
            frame.stroke(
                &Path::line(Point::new(cap_x, cap_top), Point::new(cap_x, cap_bot)),
                Stroke {
                    width: 1.5,
                    line_dash: LineDash {
                        segments: &[2.8, 2.0],
                        offset: 0,
                    },
                    ..Stroke::default()
                }
                .with_color(cap_color),
            );
            if !self.compact {
                let cap_label = format!("cap: {} bps", self.mandate_cap_bps);
                let est_w = f32::from(u16::try_from(cap_label.len()).unwrap_or(12)) * 6.7;
                let cap_lx = if cap_x + 6.0 + est_w <= w - pad_x {
                    cap_x + 6.0
                } else {
                    (cap_x - 6.0 - est_w).max(pad_x)
                };
                frame.fill_text(Text {
                    content: cap_label,
                    position: Point::new(cap_lx, 1.0),
                    color: cap_color,
                    size: 11.0.into(),
                    font: font_mono(),
                    ..Text::default()
                });
            }
        });

        let dynamic_geometry = state.dynamic_cache.draw(renderer, bounds.size(), |frame| {
            let c = self.colors;
            // Filled active bar from 1 bps origin to gap dot
            let gap_x = pad_x + span * log_ruler_unit_x(self.gap_bps.max(1));
            let (dot_fill, dot_stroke) = if self.dimmed {
                (c.ink_3.scale_alpha(0.55), c.ink_3)
            } else if self.gap_bps > self.mandate_cap_bps {
                (c.garnet_mark, c.garnet_ink)
            } else if self.gap_bps >= self.mandate_cap_bps.saturating_mul(75) / 100 {
                (c.saffron_mark, c.saffron_ink)
            } else {
                (c.lagoon_mark, c.lagoon_ink)
            };
            if gap_x > pad_x {
                frame.stroke(
                    &Path::line(Point::new(pad_x, axis_y), Point::new(gap_x, axis_y)),
                    Stroke::default()
                        .with_color(dot_fill)
                        .with_width(if self.compact { 2.4 } else { 3.2 }),
                );
            }

            // `●` exit-gap dot (or `◆` diamond when breaching cap for color-independent shape cue!)
            let r = if self.compact { 3.6 } else { 5.2 };
            if self.gap_bps > self.mandate_cap_bps {
                let d = Path::new(|b| {
                    b.move_to(Point::new(gap_x, axis_y - r - 0.8));
                    b.line_to(Point::new(gap_x + r + 0.8, axis_y));
                    b.line_to(Point::new(gap_x, axis_y + r + 0.8));
                    b.line_to(Point::new(gap_x - r - 0.8, axis_y));
                    b.close();
                });
                frame.fill(&d, dot_fill);
                frame.stroke(&d, Stroke::default().with_color(dot_stroke).with_width(1.3));
            } else {
                let dot = Path::circle(Point::new(gap_x, axis_y), r);
                frame.fill(&dot, dot_fill);
                frame.stroke(
                    &dot,
                    Stroke::default().with_color(dot_stroke).with_width(1.3),
                );
            }
        });

        vec![static_geometry, dynamic_geometry]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FirnLayerKey {
    config: ThemeConfig,
    is_dark: bool,
    canvas: [u32; 4],
    ink_2: [u32; 4],
    ink_3: [u32; 4],
    line_control: [u32; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IceLayerKey {
    config: ThemeConfig,
    gap_bps: u32,
    exit_available: bool,
    dimmed: bool,
    well: [u32; 4],
    ink_3: [u32; 4],
    line_control: [u32; 4],
    lagoon_mark: [u32; 4],
    lagoon_ink: [u32; 4],
}

#[derive(Default)]
struct FirnIceCanvasState {
    firn_cache: canvas::Cache,
    last_firn_key: Cell<Option<FirnLayerKey>>,
    ice_cache: canvas::Cache,
    last_ice_key: Cell<Option<IceLayerKey>>,
}

#[derive(Debug, Clone, Copy)]
struct FirnIceColors {
    config: ThemeConfig,
    canvas: Color,
    well: Color,
    ink_2: Color,
    ink_3: Color,
    line_control: Color,
    lagoon_mark: Color,
    lagoon_ink: Color,
}

impl FirnIceColors {
    const fn from_palette(p: &GlacierPalette) -> Self {
        Self {
            config: p.config,
            canvas: to_iced(p.canvas),
            well: to_iced(p.well),
            ink_2: to_iced(p.ink_2),
            ink_3: to_iced(p.ink_3),
            line_control: to_iced(p.line_control),
            lagoon_mark: to_iced(p.lagoon_mark),
            lagoon_ink: to_iced(p.lagoon_ink),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FirnIceCanvasProgram {
    colors: FirnIceColors,
    is_dark: bool,
    gap_bps: u32,
    exit_available: bool,
    dimmed: bool,
}

impl FirnIceCanvasProgram {
    const fn firn_key(&self) -> FirnLayerKey {
        let c = self.colors;
        FirnLayerKey {
            config: c.config,
            is_dark: self.is_dark,
            canvas: color_bits(c.canvas),
            ink_2: color_bits(c.ink_2),
            ink_3: color_bits(c.ink_3),
            line_control: color_bits(c.line_control),
        }
    }

    const fn ice_key(&self) -> IceLayerKey {
        let c = self.colors;
        IceLayerKey {
            config: c.config,
            gap_bps: self.gap_bps,
            exit_available: self.exit_available,
            dimmed: self.dimmed,
            well: color_bits(c.well),
            ink_3: color_bits(c.ink_3),
            line_control: color_bits(c.line_control),
            lagoon_mark: color_bits(c.lagoon_mark),
            lagoon_ink: color_bits(c.lagoon_ink),
        }
    }

    #[cfg(test)]
    const fn cache_key(&self) -> (FirnLayerKey, IceLayerKey) {
        (self.firn_key(), self.ice_key())
    }
}

impl<Message> canvas::Program<Message> for FirnIceCanvasProgram {
    type State = FirnIceCanvasState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let f_key = self.firn_key();
        if state.last_firn_key.get() != Some(f_key) {
            state.firn_cache.clear();
            state.last_firn_key.set(Some(f_key));
        }
        let i_key = self.ice_key();
        if state.last_ice_key.get() != Some(i_key) {
            state.ice_cache.clear();
            state.last_ice_key.set(Some(i_key));
        }

        let w = bounds.width.max(1.0);
        let firn_y = 2.0;
        let bar_h = 20.0;

        let firn_geometry = state.firn_cache.draw(renderer, bounds.size(), |frame| {
            let c = self.colors;
            frame.fill_rectangle(Point::new(0.0, firn_y), Size::new(w, bar_h), c.canvas);
            let dot_alpha_1 = if self.is_dark { 0.82 } else { 0.48 };
            let dot_alpha_2 = if self.is_dark { 0.72 } else { 0.38 };
            let dot_c1 = c.ink_2.scale_alpha(dot_alpha_1);
            let dot_c2 = c.ink_3.scale_alpha(dot_alpha_2);

            // Render crisp 1–2px Firn stipple grain with fast non-AA pixel rects (zero Bézier
            // flattening / scanline AA overhead; cached independently of live `gap_bps` ticks).
            let mut x = 2.0_f32;
            while x < w - 1.0 {
                let mut y = firn_y + 2.0;
                while y < firn_y + bar_h - 1.0 {
                    frame.fill_rectangle(
                        Point::new(x - 0.85, y - 0.85),
                        Size::new(1.7, 1.7),
                        dot_c1,
                    );
                    if x + 3.0 < w - 1.0 && y + 3.0 < firn_y + bar_h - 1.0 {
                        frame.fill_rectangle(
                            Point::new(x + 2.25, y + 2.25),
                            Size::new(1.5, 1.5),
                            dot_c2,
                        );
                    }
                    y += 6.0;
                }
                x += 6.0;
            }
            frame.stroke(
                &Path::rectangle(
                    Point::new(0.5, firn_y + 0.5),
                    Size::new(w - 1.0, bar_h - 1.0),
                ),
                Stroke::default().with_color(c.line_control).with_width(1.0),
            );
        });

        let ice_geometry = state.ice_cache.draw(renderer, bounds.size(), |frame| {
            let c = self.colors;
            let ice_y = firn_y + bar_h + 7.0;
            if self.exit_available {
                let gap_frac =
                    f32::from(u16::try_from(self.gap_bps.min(10_000)).unwrap_or(10_000)) / 10_000.0;
                let ice_w = (w * (1.0 - gap_frac)).clamp(0.0, w);
                let gap_w = (w - ice_w).max(0.0);

                let (ice_fill, ice_stroke) = if self.dimmed {
                    (c.ink_3.scale_alpha(0.32), c.line_control)
                } else {
                    (c.lagoon_mark, c.lagoon_ink)
                };
                frame.fill_rectangle(Point::new(0.0, ice_y), Size::new(ice_w, bar_h), ice_fill);
                frame.stroke(
                    &Path::rectangle(
                        Point::new(0.5, ice_y + 0.5),
                        Size::new((ice_w - 1.0).max(0.0), bar_h - 1.0),
                    ),
                    Stroke::default().with_color(ice_stroke).with_width(1.0),
                );

                if gap_w >= 1.5 {
                    frame.fill_rectangle(Point::new(ice_w, ice_y), Size::new(gap_w, bar_h), c.well);
                    let hatch_path = Path::new(|b| {
                        let mut hx = ice_w - bar_h;
                        while hx < w + bar_h {
                            let x0 = hx.max(ice_w);
                            let y0 = ice_y + (x0 - hx);
                            let x1 = (hx + bar_h).min(w);
                            let y1 = ice_y + (x1 - hx);
                            if x1 > x0 && y0 <= ice_y + bar_h && y1 >= ice_y {
                                b.move_to(Point::new(x0, y0));
                                b.line_to(Point::new(x1, y1));
                            }
                            hx += 6.0;
                        }
                    });
                    frame.stroke(
                        &hatch_path,
                        Stroke::default().with_color(c.ink_3).with_width(1.25),
                    );
                }

                let tick_y0 = ice_y + bar_h + 2.0;
                let tick_y1 = tick_y0 + 6.0;
                let ticks_path = Path::new(|b| {
                    b.move_to(Point::new(0.5, tick_y0));
                    b.line_to(Point::new(0.5, tick_y1));
                    b.move_to(Point::new(ice_w.max(1.0), tick_y0));
                    b.line_to(Point::new(ice_w.max(1.0), tick_y1));
                    b.move_to(Point::new(w - 0.5, tick_y0));
                    b.line_to(Point::new(w - 0.5, tick_y1));
                    b.move_to(Point::new(0.5, tick_y1 - 3.0));
                    b.line_to(Point::new(w - 0.5, tick_y1 - 3.0));
                });
                frame.stroke(
                    &ticks_path,
                    Stroke::default().with_color(c.line_control).with_width(1.0),
                );
            } else {
                frame.fill_rectangle(Point::new(0.0, ice_y), Size::new(w, bar_h), c.well);
                frame.stroke(
                    &Path::rectangle(
                        Point::new(0.5, ice_y + 0.5),
                        Size::new(w - 1.0, bar_h - 1.0),
                    ),
                    Stroke::default().with_color(c.line_control).with_width(1.0),
                );
            }
        });

        vec![firn_geometry, ice_geometry]
    }
}

#[cfg(test)]
mod tests {
    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, GlacierAppearance, GlacierPalette, ThemeConfig,
    };

    use super::{FirnIceCanvasProgram, FirnIceColors, LogGapRulerColors, LogGapRulerProgram};

    #[test]
    fn firn_ice_and_log_ruler_cache_keys_invalidate_on_cvd_and_contrast_toggles() {
        assert!(
            std::mem::size_of::<LogGapRulerProgram>() <= 200,
            "LogGapRulerProgram must never embed GlacierPalette (got {} B)",
            std::mem::size_of::<LogGapRulerProgram>()
        );
        assert!(
            std::mem::size_of::<FirnIceCanvasProgram>() <= 200,
            "FirnIceCanvasProgram must never embed GlacierPalette (got {} B)",
            std::mem::size_of::<FirnIceCanvasProgram>()
        );
        for appearance in [GlacierAppearance::Light, GlacierAppearance::Dark] {
            let is_dark = appearance == GlacierAppearance::Dark;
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

            let base_p = GlacierPalette::resolve(base_cfg);
            let cvd_p = GlacierPalette::resolve(cvd_cfg);
            let hc_p = GlacierPalette::resolve(hc_cfg);

            let bar_base = FirnIceCanvasProgram {
                colors: FirnIceColors::from_palette(&base_p),
                is_dark,
                gap_bps: 120,
                exit_available: true,
                dimmed: false,
            }
            .cache_key();
            let bar_cvd = FirnIceCanvasProgram {
                colors: FirnIceColors::from_palette(&cvd_p),
                is_dark,
                gap_bps: 120,
                exit_available: true,
                dimmed: false,
            }
            .cache_key();
            let bar_hc = FirnIceCanvasProgram {
                colors: FirnIceColors::from_palette(&hc_p),
                is_dark,
                gap_bps: 120,
                exit_available: true,
                dimmed: false,
            }
            .cache_key();
            assert_ne!(bar_base, bar_cvd);
            assert_ne!(bar_base, bar_hc);

            let ruler_base = LogGapRulerProgram {
                colors: LogGapRulerColors::from_palette(&base_p),
                gap_bps: 120,
                mandate_cap_bps: 250,
                compact: false,
                dimmed: false,
            }
            .cache_key();
            let ruler_cvd = LogGapRulerProgram {
                colors: LogGapRulerColors::from_palette(&cvd_p),
                gap_bps: 120,
                mandate_cap_bps: 250,
                compact: false,
                dimmed: false,
            }
            .cache_key();
            let ruler_hc = LogGapRulerProgram {
                colors: LogGapRulerColors::from_palette(&hc_p),
                gap_bps: 120,
                mandate_cap_bps: 250,
                compact: false,
                dimmed: false,
            }
            .cache_key();
            assert_ne!(ruler_base, ruler_cvd);
            assert_ne!(ruler_base, ruler_hc);
        }
    }

    #[test]
    fn dual_layer_keys_isolate_static_firn_and_ruler_layers_from_live_gap_ticks() {
        let light = GlacierPalette::resolve(ThemeConfig::LIGHT);
        let dark = GlacierPalette::resolve(ThemeConfig::DARK);

        let bar_a = FirnIceCanvasProgram {
            colors: FirnIceColors::from_palette(&light),
            is_dark: false,
            gap_bps: 41,
            exit_available: true,
            dimmed: false,
        };
        let bar_b = FirnIceCanvasProgram {
            gap_bps: 420,
            exit_available: false,
            dimmed: true,
            ..bar_a
        };
        let bar_dark = FirnIceCanvasProgram {
            colors: FirnIceColors::from_palette(&dark),
            is_dark: true,
            ..bar_a
        };
        // Static Firn stipple layer must NEVER invalidate on live gap_bps, exit_available, or dimmed changes.
        assert_eq!(bar_a.firn_key(), bar_b.firn_key());
        assert_ne!(bar_a.ice_key(), bar_b.ice_key());
        // Theme/appearance toggle MUST invalidate both layers.
        assert_ne!(bar_a.firn_key(), bar_dark.firn_key());
        assert_ne!(bar_a.ice_key(), bar_dark.ice_key());

        let ruler_a = LogGapRulerProgram {
            colors: LogGapRulerColors::from_palette(&light),
            gap_bps: 41,
            mandate_cap_bps: 250,
            compact: false,
            dimmed: false,
        };
        let ruler_tick = LogGapRulerProgram {
            gap_bps: 420,
            ..ruler_a
        };
        let ruler_dimmed = LogGapRulerProgram {
            dimmed: true,
            ..ruler_a
        };
        let ruler_cap = LogGapRulerProgram {
            mandate_cap_bps: 500,
            ..ruler_a
        };
        // Static ruler track/ticks/labels/cap must NEVER invalidate on live gap_bps ticks.
        assert_eq!(ruler_a.static_key(), ruler_tick.static_key());
        assert_ne!(ruler_a.dynamic_key(), ruler_tick.dynamic_key());
        // `dimmed` and `mandate_cap_bps` MUST invalidate BOTH static and dynamic layers.
        assert_ne!(ruler_a.static_key(), ruler_dimmed.static_key());
        assert_ne!(ruler_a.dynamic_key(), ruler_dimmed.dynamic_key());
        assert_ne!(ruler_a.static_key(), ruler_cap.static_key());
        assert_ne!(ruler_a.dynamic_key(), ruler_cap.dynamic_key());
    }
}
