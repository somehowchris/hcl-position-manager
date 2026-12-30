//! `HazardSlab` — Top-level critical danger surface (`SPEC-16 §5.4`).
//!
//! **GARNET AUTHORITY INVARIANT (`SPEC-16 §2.2`):**
//! Garnet (`garnet-wash`, `garnet-ink`, `garnet-mark`) is strictly reserved for:
//! 1. `blocks_approval == true` hazards (`HazardReason::BlocksApproval`)
//! 2. Expired `SimulationCertificate` (`HazardReason::CertificateExpired`).
//!
//! `HazardSlab` **replaces** [`crate::verdict_band::verdict_band`] at top level (never nested
//! inside a card), presenting:
//! - 4-sided `2px` `garnet-ink` border over opaque `garnet-wash`
//! - Top `6px` `45°` `garnet-mark` diagonal hazard hatch bar
//! - True regular 8-vertex octagon (`GlacierSymbol::Critical`)
//! - Decoded call / selector & counterfactual `"If signed, you lose:"` readout
//! - Single `"Open step in Score"` action deep-linking directly to the offending HCL line.

use std::cell::Cell;
use std::sync::OnceLock;

use hpm_desktop_theme::{DesktopTheme, radius, spacing};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Geometry, LineCap, Path, Stroke};
use iced::widget::{button, column, container, row, text};
use iced::{
    Alignment, Background, Border, Color, Element, Length, Point, Rectangle, Renderer, Size, Theme,
};

use crate::color::{font_display, font_mono, font_sans, font_sans_medium, to_iced};

/// Closed trigger enum enforcing Garnet Authority (`SPEC-16 §2.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HazardAuthority {
    /// Simulation guard reported `blocks_approval == true`.
    BlocksApproval,
    /// `SimulationCertificate` TTL reached `0s` (`Expired — Do not sign`).
    CertificateExpired,
}

/// Props for [`hazard_slab`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HazardSlabProps {
    /// Enforced Garnet authority reason (`BlocksApproval` or `CertificateExpired`).
    pub authority: HazardAuthority,
    /// Headline (e.g. `"Do not sign."` or `"Expired — Do not sign."`).
    pub headline: String,
    /// Primary blocking reason code & plain-language explanation.
    pub summary: String,
    /// Additional blocking hazard descriptions.
    pub reasons: Vec<String>,
    /// Optional real decoded calldata / target summary (omitted when unavailable — never synthesized!).
    pub decoded_call: Option<String>,
    /// Counterfactual loss readout shown next to `"If signed, you lose:"`.
    pub counterfactual_loss: String,
    /// Optional 1-based HCL source line number to jump to in Strategy Score.
    pub score_focus_line: Option<u32>,
    /// Explicit action button label matching the wired callback (e.g. `"Re-simulate"` on expired certs).
    pub action_label: Option<String>,
    /// Explicit recovery instruction explaining how to unlock signing.
    pub recovery_hint: String,
}

/// Render the top-level 4-sided Garnet `HazardSlab` (`hpm.review.hazard-slab`).
#[must_use]
pub fn hazard_slab<'a, Message: Clone + 'a>(
    props: &HazardSlabProps,
    theme: &DesktopTheme,
    on_open_in_score: Option<Message>,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let wash = to_iced(p.garnet_wash);
    let ink = to_iced(p.garnet_ink);
    let body_ink = to_iced(p.ink);
    let surface = to_iced(p.surface);

    let hatch_band = Canvas::new(HazardBandProgram {
        garnet_wash: wash,
        garnet_mark: to_iced(p.garnet_mark),
    })
    .width(Length::Fill)
    .height(Length::Fixed(spacing::HAZARD_BAND_PT));

    let tag_text = match props.authority {
        HazardAuthority::BlocksApproval => "CRITICAL HAZARD · APPROVAL BLOCKED",
        HazardAuthority::CertificateExpired => "CERTIFICATE EXPIRED · DO NOT SIGN",
    };

    let oct_icon = Canvas::new(FilledOctagonProgram {
        garnet_ink: ink,
        surface,
    })
    .width(Length::Fixed(24.0))
    .height(Length::Fixed(24.0));

    let mut body = column![
        row![
            oct_icon,
            text(tag_text)
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        text(props.headline.clone())
            .size(theme.type_scale.verdict_px)
            .font(font_display())
            .color(ink),
        text(props.summary.clone())
            .size(theme.type_scale.body_lg_px)
            .font(font_sans())
            .color(body_ink),
    ]
    .spacing(8);

    for reason in props.reasons.iter().take(4) {
        body = body.push(
            text(format!("· {reason}"))
                .size(theme.type_scale.body_px)
                .font(font_sans_medium())
                .color(ink),
        );
    }

    let mut detail_col = column![].spacing(6);
    if let Some(decoded) = props
        .decoded_call
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        detail_col = detail_col.push(
            row![
                text("Decoded call:")
                    .size(theme.type_scale.label_px)
                    .font(font_sans_medium())
                    .color(to_iced(p.ink_2)),
                text(decoded.to_owned())
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(body_ink),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    detail_col = detail_col.push(
        row![
            text("If signed, you lose:")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink),
            text(props.counterfactual_loss.clone())
                .size(theme.type_scale.title_px)
                .font(font_sans_medium())
                .color(body_ink),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    let detail_box = container(detail_col)
        .width(Length::Fill)
        .padding([10, 14])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: ink,
                width: 1.0,
                radius: radius::INPUT.into(),
            },
            ..container::Style::default()
        });

    body = body.push(detail_box);

    let mut footer = row![
        text(props.recovery_hint.clone())
            .size(theme.type_scale.label_px)
            .font(font_sans())
            .color(to_iced(p.ink_2))
            .width(Length::Fill),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    if let Some(msg) = on_open_in_score {
        let btn_label = props.action_label.clone().unwrap_or_else(|| {
            props.score_focus_line.map_or_else(
                || "Open in Strategy Score".to_owned(),
                |line| format!("Open step in Score (line {line})"),
            )
        });
        let btn = button(
            text(btn_label)
                .size(theme.type_scale.body_px)
                .font(font_sans_medium())
                .color(ink),
        )
        .on_press(msg)
        .padding([8, 16])
        .style(move |_t, status| {
            let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hovered { wash } else { surface })),
                text_color: ink,
                border: Border {
                    color: ink,
                    width: 1.5,
                    radius: radius::PILL.into(),
                },
                ..button::Style::default()
            }
        });
        footer = footer.push(btn);
    }

    body = body.push(footer);

    container(
        column![
            hatch_band,
            container(container(body).max_width(1_060.0).width(Length::Fill))
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([24, 32]),
        ]
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .style(move |_t| container::Style {
        background: Some(Background::Color(wash)),
        border: Border {
            color: ink,
            width: 2.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    })
    .into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TwoColorKey {
    a: [u32; 4],
    b: [u32; 4],
}

#[derive(Default)]
struct CachedHazardState {
    cache: canvas::Cache,
    last_key: Cell<Option<TwoColorKey>>,
}

#[inline]
const fn color_bits(c: Color) -> [u32; 4] {
    [c.r.to_bits(), c.g.to_bits(), c.b.to_bits(), c.a.to_bits()]
}

fn octagon_unit_vertices() -> &'static [(f32, f32); 8] {
    static LUT: OnceLock<[(f32, f32); 8]> = OnceLock::new();
    LUT.get_or_init(|| {
        std::array::from_fn(|idx| {
            let i = u8::try_from(idx).unwrap_or(0);
            let angle =
                (f32::from(i) * (std::f32::consts::PI / 4.0)) + (std::f32::consts::PI / 8.0);
            (angle.cos(), angle.sin())
        })
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct FilledOctagonProgram {
    garnet_ink: Color,
    surface: Color,
}

impl FilledOctagonProgram {
    #[inline]
    const fn cache_key(&self) -> TwoColorKey {
        TwoColorKey {
            a: color_bits(self.garnet_ink),
            b: color_bits(self.surface),
        }
    }
}

impl<Message> canvas::Program<Message> for FilledOctagonProgram {
    type State = CachedHazardState;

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
        let size = bounds.size();
        vec![state.cache.draw(renderer, size, |frame| {
            let side = size.width.min(size.height);
            let s = side / 24.0;
            let cx = size.width * 0.5;
            let cy = size.height * 0.5;
            let r = 10.2 * s;
            let oct = Path::new(|b| {
                for (i, &(c, sn)) in octagon_unit_vertices().iter().enumerate() {
                    let v = Point::new(cx + r * c, cy + r * sn);
                    if i == 0 {
                        b.move_to(v);
                    } else {
                        b.line_to(v);
                    }
                }
                b.close();
            });
            frame.fill(&oct, self.garnet_ink);
            let knockout = self.surface;
            frame.stroke(
                &Path::line(Point::new(cx, cy - 5.4 * s), Point::new(cx, cy + 1.4 * s)),
                Stroke {
                    width: 2.3 * s,
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                }
                .with_color(knockout),
            );
            frame.fill(
                &Path::circle(Point::new(cx, cy + 4.9 * s), 1.35 * s),
                knockout,
            );
        })]
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct HazardBandProgram {
    garnet_wash: Color,
    garnet_mark: Color,
}

impl HazardBandProgram {
    #[inline]
    const fn cache_key(&self) -> TwoColorKey {
        TwoColorKey {
            a: color_bits(self.garnet_wash),
            b: color_bits(self.garnet_mark),
        }
    }
}

/// Build a single batched [`Path`] containing all `45°` diagonal hazard hatch stripes across a
/// `width × height` band (`x = -height` stepping by `12.0` while `x < width + 2 * height`).
fn build_hazard_hatch_path(width: f32, height: f32) -> Path {
    Path::new(|b| {
        let mut x = -height;
        let limit = width + height * 2.0;
        while x < limit {
            b.move_to(Point::new(x, height));
            b.line_to(Point::new(x + height, 0.0));
            x += 12.0;
        }
    })
}

impl<Message> canvas::Program<Message> for HazardBandProgram {
    type State = CachedHazardState;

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
        let size = bounds.size();
        vec![state.cache.draw(renderer, size, |frame| {
            let w = size.width;
            let h = size.height;
            frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), self.garnet_wash);

            let stripe = Stroke::default()
                .with_color(self.garnet_mark)
                .with_width(6.0);
            frame.stroke(&build_hazard_hatch_path(w, h), stripe);
        })]
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, DesktopPlatform, DesktopTheme, GlacierAppearance,
        MotionPolicy, ThemeConfig, TransparencyPreference, TypeScalePreset, spacing,
    };
    use iced::Element;

    use super::{
        FilledOctagonProgram, HazardAuthority, HazardBandProgram, HazardSlabProps,
        build_hazard_hatch_path, hazard_slab,
    };
    use crate::color::to_iced;

    #[test]
    fn hazard_programs_stay_compact() {
        assert!(
            size_of::<FilledOctagonProgram>() <= 64,
            "FilledOctagonProgram must stay <= 64 B (got {} B)",
            size_of::<FilledOctagonProgram>()
        );
        assert!(
            size_of::<HazardBandProgram>() <= 64,
            "HazardBandProgram must stay <= 64 B (got {} B)",
            size_of::<HazardBandProgram>()
        );
        assert!(size_of::<FilledOctagonProgram>() <= 128);
        assert!(size_of::<HazardBandProgram>() <= 128);
    }

    #[test]
    fn hazard_programs_match_palette_colors_and_batched_hatch_geometry() {
        let props = HazardSlabProps {
            authority: HazardAuthority::BlocksApproval,
            headline: "Do not sign.".to_owned(),
            summary: "Blocked hazard.".to_owned(),
            reasons: vec!["Unlimited approval".to_owned()],
            decoded_call: Some("USDC.approve(...)".to_owned()),
            counterfactual_loss: "1,560.00 USDC".to_owned(),
            score_focus_line: Some(12),
            action_label: None,
            recovery_hint: "Remove offending step.".to_owned(),
        };

        for appearance in [GlacierAppearance::Light, GlacierAppearance::Dark] {
            for contrast in [ContrastPreference::Standard, ContrastPreference::More] {
                for cvd in [CvdPreference::Off, CvdPreference::Plus] {
                    let theme = DesktopTheme::resolve(
                        ThemeConfig {
                            appearance,
                            contrast,
                            cvd,
                            transparency: TransparencyPreference::Allow,
                        },
                        DesktopPlatform::Linux,
                        true,
                        TypeScalePreset::Default,
                        MotionPolicy::frozen_settled(),
                    );
                    let p = &theme.palette;
                    let oct = FilledOctagonProgram {
                        garnet_ink: to_iced(p.garnet_ink),
                        surface: to_iced(p.surface),
                    };
                    let band = HazardBandProgram {
                        garnet_wash: to_iced(p.garnet_wash),
                        garnet_mark: to_iced(p.garnet_mark),
                    };
                    assert_eq!(oct.garnet_ink, to_iced(p.garnet_ink));
                    assert_eq!(oct.surface, to_iced(p.surface));
                    assert_eq!(band.garnet_wash, to_iced(p.garnet_wash));
                    assert_eq!(band.garnet_mark, to_iced(p.garnet_mark));

                    let _el: Element<'_, u8> = hazard_slab(&props, &theme, Some(1_u8));
                }
            }
        }

        // Verify batched hatch path produces exact segment count and endpoint coordinates matching
        // the original per-stripe loop (`x = -h; while x < w + 2*h { x += 12.0 }`).
        let h = spacing::HAZARD_BAND_PT;
        for w in [320.0_f32, 1_060.0_f32, 1_440.0_f32] {
            let batched = build_hazard_hatch_path(w, h);
            let mut expected_segments = 0_usize;
            let mut x = -h;
            while x < w + h * 2.0 {
                expected_segments += 1;
                x += 12.0;
            }
            let raw = batched.raw();
            let mut move_tos = 0_usize;
            let mut line_tos = 0_usize;
            let mut cur_x = -h;
            for ev in raw {
                match ev {
                    iced::widget::canvas::path::lyon_path::Event::Begin { at } => {
                        move_tos += 1;
                        assert_eq!(at.x.to_bits(), cur_x.to_bits());
                        assert_eq!(at.y.to_bits(), h.to_bits());
                    }
                    iced::widget::canvas::path::lyon_path::Event::Line { from, to } => {
                        line_tos += 1;
                        assert_eq!(from.x.to_bits(), cur_x.to_bits());
                        assert_eq!(from.y.to_bits(), h.to_bits());
                        assert_eq!(to.x.to_bits(), (cur_x + h).to_bits());
                        assert_eq!(to.y.to_bits(), 0.0_f32.to_bits());
                        cur_x += 12.0;
                    }
                    iced::widget::canvas::path::lyon_path::Event::End { .. }
                    | iced::widget::canvas::path::lyon_path::Event::Quadratic { .. }
                    | iced::widget::canvas::path::lyon_path::Event::Cubic { .. } => {}
                }
            }
            assert_eq!(move_tos, expected_segments);
            assert_eq!(line_tos, expected_segments);
        }

        // Verify octagon unit LUT is 0-ULP bit-exact against direct sin/cos.
        for (idx, &(c, sn)) in super::octagon_unit_vertices().iter().enumerate() {
            let angle = (f32::from(u8::try_from(idx).unwrap_or(0)) * (std::f32::consts::PI / 4.0))
                + (std::f32::consts::PI / 8.0);
            assert_eq!(c.to_bits(), angle.cos().to_bits());
            assert_eq!(sn.to_bits(), angle.sin().to_bits());
        }

        // Verify cache keys invalidate on Light vs Dark theme transitions.
        let light = DesktopTheme::resolve(
            ThemeConfig {
                appearance: GlacierAppearance::Light,
                contrast: ContrastPreference::Standard,
                cvd: CvdPreference::Off,
                transparency: TransparencyPreference::Allow,
            },
            DesktopPlatform::Linux,
            true,
            TypeScalePreset::Default,
            MotionPolicy::frozen_settled(),
        );
        let dark = DesktopTheme::resolve(
            ThemeConfig {
                appearance: GlacierAppearance::Dark,
                contrast: ContrastPreference::Standard,
                cvd: CvdPreference::Off,
                transparency: TransparencyPreference::Allow,
            },
            DesktopPlatform::Linux,
            true,
            TypeScalePreset::Default,
            MotionPolicy::frozen_settled(),
        );
        let oct_light = FilledOctagonProgram {
            garnet_ink: to_iced(light.palette.garnet_ink),
            surface: to_iced(light.palette.surface),
        };
        let oct_dark = FilledOctagonProgram {
            garnet_ink: to_iced(dark.palette.garnet_ink),
            surface: to_iced(dark.palette.surface),
        };
        assert_ne!(oct_light.cache_key(), oct_dark.cache_key());
        let band_light = HazardBandProgram {
            garnet_wash: to_iced(light.palette.garnet_wash),
            garnet_mark: to_iced(light.palette.garnet_mark),
        };
        let band_dark = HazardBandProgram {
            garnet_wash: to_iced(dark.palette.garnet_wash),
            garnet_mark: to_iced(dark.palette.garnet_mark),
        };
        assert_ne!(band_light.cache_key(), band_dark.cache_key());
    }
}
