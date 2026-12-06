//! `VerdictBand` — Full-bleed panoramic `Clean` (`glacier-field`), `Caution` (`saffron`),
//! and `Pending` Review Desk hero surfaces (`SPEC-16 §5.4`, `ui-v3/review-1440.png` parity).
//!
//! When a `blocks_approval == true` hazard or expired certificate is active, callers MUST render
//! [`crate::hazard_slab::hazard_slab`] at the top level instead of nesting it inside `VerdictBand`!

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol};
use iced::widget::{button, column, container, row, stack, text};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};

use crate::color::{font_display, font_mono, font_sans, font_sans_medium, to_iced};
use crate::glyph::status_glyph;
use crate::horizon::{contour_horizon_band, latch_ring};

/// Non-blocking verdict band appearance (`HazardSlab` replaces this band on `blocks_approval`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerdictBandKind {
    /// Clean certified verdict on full-bleed dark velvet `glacier-field` (`#211120` / `#381e31`).
    Clean,
    /// Caution / incomplete verdict on opaque `surface` framed by `saffron-ink`-stroked `saffron-mark`.
    Caution,
    /// Pending / offline / unsimulated neutral verdict on opaque `surface` with hairline border.
    Pending,
}

/// Props for [`verdict_band`].
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictBandProps {
    /// Visual tone (`Clean`, `Caution`, `Pending`).
    pub kind: VerdictBandKind,
    /// Display headline (e.g. `"Ready to export."`, `"Review cautions."`).
    pub headline: String,
    /// Concise 1-sentence subtitle explaining the certified verdict.
    pub subtitle: String,
    /// Short pinned block / plan / expiry mono metadata line.
    pub pin_summary: String,
    /// Triggering caution reasons (1–3 concise sentences shown inline under `Caution`).
    pub caution_reasons: Vec<String>,
    /// Pre-formatted certified primary exit figure (`tnum`).
    pub net_exit_display: String,
    /// Short 6-hex `approval_digest` tail if certified (`"bc8299"`).
    pub digest_hex6: Option<String>,
    /// Live animation progress (`0.0..=1.0`) for **The Latch** ring (overridden by `MotionPolicy`).
    pub seal_progress: f32,
    /// Remaining certificate TTL fraction (`0.0..=1.0`) for **The Latch** counterclockwise arc.
    pub ttl_fraction: f32,
}

/// Render the full-bleed `ui-v3` panoramic `Clean` hero band.
///
/// Combines dark velvet `glacier-field`, centered `"Ready to export."`, twin flat `6px`-radius
/// CTAs seated directly astride the rising stippled concentric monolith horizon.
#[must_use]
pub fn panoramic_clean_hero<'a, Message: Clone + 'a>(
    props: &VerdictBandProps,
    primary_label: String,
    primary_on_press: Option<Message>,
    secondary_label: String,
    secondary_on_press: Message,
    horizon_height_px: f32,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let field_bg = to_iced(p.glacier_field);
    let fg = to_iced(p.on_glacier_field);
    let fg_sub = fg.scale_alpha(0.82);
    let fg_meta = fg.scale_alpha(0.68);

    // Primary CTA uses semantic `action` / `on_action` role tokens (Fable 5.2):
    // - Light: rich dusk-plum `#4a1d3e` with `#fcf8f2` text (AAA 12.89:1) + whisper rim on dark sky
    // - Dark: crisp luminous parchment `#f7f2eb` with `#150c13` text (AAA 17.18:1) — ZERO coral/ember!
    let action_bg = to_iced(p.action);
    let action_fg = to_iced(p.on_action);
    // Light primary `#4a1d3e` on `#211120` dark sky uses high-contrast rim (`>= 4.5:1` WCAG 1.4.11)
    let action_border = if theme.is_dark() {
        action_bg
    } else {
        fg.scale_alpha(0.55)
    };
    let is_dark = theme.is_dark();

    let mut primary_btn = button(
        container(
            text(primary_label)
                .size(13.5)
                .font(font_sans_medium())
                .color(action_fg),
        )
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center),
    )
    .height(Length::Fixed(42.0))
    .padding([0, 24])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let eff_bg = if hovered {
            if is_dark {
                Color {
                    r: action_bg.r * 0.94,
                    g: action_bg.g * 0.94,
                    b: action_bg.b * 0.94,
                    a: 1.0,
                }
            } else {
                Color {
                    r: (action_bg.r + 0.06).min(1.0),
                    g: (action_bg.g + 0.04).min(1.0),
                    b: (action_bg.b + 0.06).min(1.0),
                    a: 1.0,
                }
            }
        } else {
            action_bg
        };
        button::Style {
            background: Some(Background::Color(eff_bg)),
            text_color: action_fg,
            border: Border {
                color: action_border,
                width: if is_dark { 0.0 } else { 1.0 },
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    });
    if let Some(msg) = primary_on_press {
        primary_btn = primary_btn.on_press(msg);
    }

    // Secondary CTA (`"View certificate"`):
    // - Light: luminous crisp parchment `#fcf8f2` with dark plum `#211120` text (`ui-v3/review-1440.png`!)
    // - Dark: translucent velvet outline with crisp `#fbf7f2` text so primary parchment dominates!
    let sec_bg = if is_dark {
        field_bg
    } else {
        to_iced(p.on_glacier_field)
    };
    let sec_fg = if is_dark {
        to_iced(p.on_glacier_field)
    } else {
        to_iced(p.glacier_field)
    };
    let sec_border = if is_dark {
        fg.scale_alpha(0.38)
    } else {
        to_iced(p.line_hair).scale_alpha(0.35)
    };
    let secondary_btn = button(
        container(
            text(secondary_label)
                .size(13.5)
                .font(font_sans_medium())
                .color(sec_fg),
        )
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center),
    )
    .on_press(secondary_on_press)
    .height(Length::Fixed(42.0))
    .padding([0, 22])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                if is_dark {
                    fg.scale_alpha(0.10)
                } else {
                    sec_bg.scale_alpha(0.92)
                }
            } else {
                sec_bg
            })),
            text_color: sec_fg,
            border: Border {
                color: sec_border,
                width: 1.0,
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    });

    let cta_row = row![primary_btn, secondary_btn]
        .spacing(12)
        .align_y(Alignment::Center);

    let copy_stack = column![
        text(props.headline.clone())
            .size(theme.type_scale.verdict_px)
            .font(font_display())
            .color(fg)
            .align_x(Alignment::Center),
        container(
            text(props.subtitle.clone())
                .size(14.5)
                .font(font_sans())
                .color(fg_sub)
                .align_x(Alignment::Center),
        )
        .max_width(640.0)
        .align_x(Alignment::Center),
        text(props.pin_summary.clone())
            .size(11.8)
            .font(font_mono())
            .color(fg_meta)
            .align_x(Alignment::Center),
    ]
    .spacing(10)
    .align_x(Alignment::Center);

    let top_copy = container(copy_stack)
        .width(Length::Fill)
        .height(Length::Fixed(164.0))
        .align_x(Alignment::Center)
        .align_y(Alignment::End)
        .padding(Padding {
            top: 24.0,
            right: 24.0,
            bottom: 18.0,
            left: 24.0,
        })
        .style(move |_t| container::Style {
            background: Some(Background::Color(field_bg)),
            snap: true,
            ..container::Style::default()
        });

    if theme.materials.omit_decorative_artwork {
        // Under High Contrast or CVD+, omit decorative horizon art cleanly while keeping the
        // lifted dark velvet `glacier-field` band and crisp bottom accent rule.
        let rule_c = if is_dark {
            to_iced(p.glacier)
        } else {
            to_iced(p.line_control)
        };
        let cta_band = container(cta_row)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .padding(Padding {
                top: 4.0,
                right: 24.0,
                bottom: 28.0,
                left: 24.0,
            })
            .style(move |_t| container::Style {
                background: Some(Background::Color(field_bg)),
                ..container::Style::default()
            });
        let bottom_rule = container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(1.5))
            .style(move |_t| container::Style {
                background: Some(Background::Color(rule_c)),
                ..container::Style::default()
            });
        return column![top_copy, cta_band, bottom_rule]
            .width(Length::Fill)
            .into();
    }

    // Seat twin CTAs directly astride the top crest of the concentric monolith horizon!
    // In Light PNG (480px), crest peaks at y=24px (~5%); in Dark PNG (510px), glow peaks at y=58px (~11%).
    let art_pad_top = if is_dark { 0.0 } else { 18.0 };
    let horizon = column![
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(art_pad_top))
            .style(move |_t| container::Style {
                background: Some(Background::Color(field_bg)),
                snap: true,
                ..container::Style::default()
            }),
        contour_horizon_band(theme, horizon_height_px),
    ]
    .width(Length::Fill);

    let floating_ctas = container(cta_row)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .padding(Padding {
            top: if is_dark { 8.0 } else { 4.0 },
            right: 24.0,
            bottom: 0.0,
            left: 24.0,
        });

    let horizon_stage = stack![horizon, floating_ctas].width(Length::Fill);

    column![top_copy, horizon_stage].width(Length::Fill).into()
}

/// Render the Review Desk `VerdictBand` (`hpm.review.verdict-band`) for Caution / Pending / standalone Clean.
#[must_use]
pub fn verdict_band<'a, Message: 'a>(
    props: &VerdictBandProps,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;

    match props.kind {
        VerdictBandKind::Clean => {
            let bg = to_iced(p.glacier_field);
            let fg = to_iced(p.on_glacier_field);
            let fg_sub = fg.scale_alpha(0.82);
            let ring = latch_ring(
                props.seal_progress,
                props.ttl_fraction,
                false,
                false,
                true,
                theme,
                40.0,
            );
            let inner = row![
                column![
                    text(props.headline.clone())
                        .size(theme.type_scale.verdict_px)
                        .font(font_display())
                        .color(fg),
                    text(props.subtitle.clone())
                        .size(theme.type_scale.body_px)
                        .font(font_sans())
                        .color(fg_sub),
                    text(props.pin_summary.clone())
                        .size(theme.type_scale.hash_px)
                        .font(font_mono())
                        .color(fg.scale_alpha(0.72)),
                ]
                .spacing(6)
                .width(Length::Fill),
                column![
                    ring,
                    text(props.net_exit_display.clone())
                        .size(theme.type_scale.figure_px)
                        .font(font_sans_medium())
                        .color(fg),
                ]
                .spacing(6)
                .align_x(Alignment::End),
            ]
            .spacing(24)
            .align_y(Alignment::Center);

            container(container(inner).max_width(1_060.0).width(Length::Fill))
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([28, 32])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(bg)),
                    text_color: Some(fg),
                    ..container::Style::default()
                })
                .into()
        }
        VerdictBandKind::Caution => {
            // Opaque `surface` band with `1pt` `saffron-ink`-stroked `saffron-mark` top/bottom/side frame
            let bg = to_iced(p.surface);
            let border_color = to_iced(p.saffron_ink);
            let saffron_strip = to_iced(p.saffron_mark);
            let bw = if p.is_high_contrast() || p.is_cvd_plus() {
                2.0
            } else {
                1.5
            };

            let mut left = column![
                row![
                    status_glyph(GlacierSymbol::Caution, theme, theme.status_glyph_px()),
                    text("Caution — extra confirmation required")
                        .size(theme.type_scale.label_px)
                        .font(font_sans_medium())
                        .color(to_iced(p.saffron_ink)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(props.headline.clone())
                    .size(theme.type_scale.verdict_px * 0.80)
                    .font(font_display())
                    .color(to_iced(p.ink)),
                text(props.subtitle.clone())
                    .size(theme.type_scale.body_px)
                    .font(font_sans())
                    .color(to_iced(p.ink_2)),
            ]
            .spacing(6)
            .width(Length::Fill);

            for reason in props.caution_reasons.iter().take(3) {
                left = left.push(
                    text(format!("· {reason}"))
                        .size(theme.type_scale.body_px)
                        .font(font_sans())
                        .color(to_iced(p.saffron_ink)),
                );
            }

            let right = column![
                latch_ring(
                    props.seal_progress,
                    props.ttl_fraction,
                    true,
                    false,
                    false,
                    theme,
                    36.0,
                ),
                text("Solo realizable exit")
                    .size(theme.type_scale.label_px)
                    .font(font_sans())
                    .color(to_iced(p.ink_2)),
                text(props.net_exit_display.clone())
                    .size(theme.type_scale.figure_px)
                    .font(font_sans_medium())
                    .color(to_iced(p.ink)),
                text(props.pin_summary.clone())
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(to_iced(p.ink_3)),
            ]
            .spacing(4)
            .align_x(Alignment::End);

            let top_accent = container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(4.0))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(saffron_strip)),
                    border: Border {
                        color: border_color,
                        width: 1.0,
                        radius: 0.0.into(),
                    },
                    ..container::Style::default()
                });

            container(column![
                top_accent,
                container(
                    container(row![left, right].spacing(24).align_y(Alignment::Center))
                        .max_width(1_060.0)
                        .width(Length::Fill),
                )
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([24, 32]),
            ])
            .width(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(bg)),
                border: Border {
                    color: border_color,
                    width: bw,
                    radius: 0.0.into(),
                },
                ..container::Style::default()
            })
            .into()
        }
        VerdictBandKind::Pending => {
            let bg = to_iced(p.surface);
            let border_color = to_iced(p.line_control);
            let bw = theme.materials.tokens.control_border_px;

            let inner = row![
                column![
                    row![
                        status_glyph(GlacierSymbol::Incomplete, theme, 16.0),
                        text("Simulation pending or read-only")
                            .size(theme.type_scale.label_px)
                            .font(font_sans_medium())
                            .color(to_iced(p.ink_2)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                    text(props.headline.clone())
                        .size(theme.type_scale.page_title_px)
                        .font(font_display())
                        .color(to_iced(p.ink)),
                    text(props.subtitle.clone())
                        .size(theme.type_scale.body_px)
                        .font(font_sans())
                        .color(to_iced(p.ink_2)),
                ]
                .spacing(6)
                .width(Length::Fill),
                column![
                    text(props.net_exit_display.clone())
                        .size(theme.type_scale.figure_px)
                        .font(font_sans_medium())
                        .color(to_iced(p.ink)),
                    text(props.pin_summary.clone())
                        .size(theme.type_scale.hash_px)
                        .font(font_mono())
                        .color(to_iced(p.ink_3)),
                ]
                .spacing(4)
                .align_x(Alignment::End),
            ]
            .spacing(20)
            .align_y(Alignment::Center);

            container(container(inner).max_width(1_060.0).width(Length::Fill))
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([24, 32])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(bg)),
                    border: Border {
                        color: border_color,
                        width: bw,
                        radius: 0.0.into(),
                    },
                    ..container::Style::default()
                })
                .into()
        }
    }
}
