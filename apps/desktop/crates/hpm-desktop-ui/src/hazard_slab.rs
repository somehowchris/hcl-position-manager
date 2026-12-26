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

use hpm_desktop_theme::{DesktopTheme, GlacierPalette, radius, spacing};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, LineCap, Path, Stroke};
use iced::widget::{button, column, container, row, text};
use iced::{
    Alignment, Background, Border, Element, Length, Point, Rectangle, Renderer, Size, Theme,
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

    let hatch_band = Canvas::new(HazardBandProgram { palette: *p })
        .width(Length::Fill)
        .height(Length::Fixed(spacing::HAZARD_BAND_PT));

    let tag_text = match props.authority {
        HazardAuthority::BlocksApproval => "CRITICAL HAZARD · APPROVAL BLOCKED",
        HazardAuthority::CertificateExpired => "CERTIFICATE EXPIRED · DO NOT SIGN",
    };

    let oct_icon = Canvas::new(FilledOctagonProgram { palette: *p })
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

#[derive(Debug, Clone, Copy)]
struct FilledOctagonProgram {
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for FilledOctagonProgram {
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
        let side = bounds.width.min(bounds.height);
        let s = side / 24.0;
        let cx = bounds.width * 0.5;
        let cy = bounds.height * 0.5;
        let r = 10.2 * s;
        let oct = Path::new(|b| {
            for i in 0..8_u8 {
                let angle =
                    (f32::from(i) * (std::f32::consts::PI / 4.0)) + (std::f32::consts::PI / 8.0);
                let v = Point::new(cx + r * angle.cos(), cy + r * angle.sin());
                if i == 0 {
                    b.move_to(v);
                } else {
                    b.line_to(v);
                }
            }
            b.close();
        });
        frame.fill(&oct, to_iced(p.garnet_ink));
        let knockout = to_iced(p.surface);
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
        vec![frame.into_geometry()]
    }
}

#[derive(Debug, Clone, Copy)]
struct HazardBandProgram {
    palette: GlacierPalette,
}

impl<Message> canvas::Program<Message> for HazardBandProgram {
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
        let w = bounds.width;
        let h = bounds.height;
        frame.fill_rectangle(Point::ORIGIN, Size::new(w, h), to_iced(p.garnet_wash));

        let stripe = Stroke::default()
            .with_color(to_iced(p.garnet_mark))
            .with_width(6.0);
        let mut x = -h;
        while x < w + h * 2.0 {
            frame.stroke(
                &Path::line(Point::new(x, h), Point::new(x + h, 0.0)),
                stripe,
            );
            x += 12.0;
        }
        vec![frame.into_geometry()]
    }
}
