//! `VerdictBand` — Full-bleed panoramic `Clean` (`glacier-field`), `Caution` (`saffron`),
//! dedicated `Offline` read-only cache, and `Pending` Review Desk hero surfaces
//! (`SPEC-16 §5.4`, `ui-v3/review-1440.png` parity).
//!
//! When a `blocks_approval == true` hazard or expired certificate is active, callers MUST render
//! [`crate::hazard_slab::hazard_slab`] at the top level instead of nesting it inside `VerdictBand`!

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, TypeScalePreset};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, Path};
use iced::widget::{button, column, container, mouse_area, row, stack, text};
use iced::{
    Alignment, Background, Border, Color, Element, Length, Padding, Point, Rectangle, Renderer,
    Size, Theme,
};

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
    /// Offline read-only cached snapshot (`HTTP 503` / local `eRPC` unreachable) on calm neutral `surface`.
    Offline,
    /// Pending / unsimulated neutral verdict on opaque `surface` with hairline border.
    Pending,
}

/// Props for [`verdict_band`], [`panoramic_clean_hero`], and [`offline_review_band`].
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictBandProps {
    /// Visual tone (`Clean`, `Caution`, `Offline`, `Pending`).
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

/// Primary CTA press-and-hold (`720 ms`) configuration for [`panoramic_clean_hero_hold`].
#[derive(Clone, Debug)]
pub struct HeroHoldAction<Message> {
    /// Button label rendered inside the luminous parchment primary CTA.
    pub label: String,
    /// Fired on pointer press (`HoldToArmPress`). `None` keeps the CTA strictly locked.
    pub on_press: Option<Message>,
    /// Fired on pointer release or pointer exit (`HoldToArmRelease`).
    pub on_release: Option<Message>,
    /// Active hold-to-arm linear progress in basis points (`0..=10_000`).
    pub progress_bps: u16,
    /// True while pointer/keyboard press-and-hold timer is actively ticking.
    pub active: bool,
    /// True when reduced-motion two-step confirmation is awaiting the second click.
    pub confirm_step: bool,
    /// True when signing export is locked (fixture preview, hazard, expired, stale, offline).
    pub locked: bool,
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
    let locked = primary_on_press.is_none();
    panoramic_clean_hero_hold(
        props,
        HeroHoldAction {
            label: primary_label,
            on_press: primary_on_press,
            on_release: None,
            progress_bps: 0,
            active: false,
            confirm_step: false,
            locked,
        },
        secondary_label,
        secondary_on_press,
        horizon_height_px,
        theme,
    )
}

/// Render the full-bleed `ui-v3` panoramic `Clean` hero band with real `720 ms` press-and-hold
/// progress overlay and Latch ring coupling on the primary CTA.
///
/// Uses intrinsic dynamic height on the headline/subtitle/provenance block so `AX3` and `AX5`
/// Dynamic Type presets expand gracefully without clipping `"expires in 02:00"`.
#[must_use]
pub fn panoramic_clean_hero_hold<'a, Message: Clone + 'a>(
    props: &VerdictBandProps,
    primary: HeroHoldAction<Message>,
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
    let is_dark = theme.is_dark();
    let reflow = theme.type_scale.preset.requires_vertical_reflow();
    let btn_h = 42.0_f32.max(theme.type_scale.body_px + 24.0);
    let cta_font_px = theme.type_scale.body_px;

    // Primary CTA on dark velvet `glacier-field`:
    // Always uses luminous parchment (`on_glacier_field`) with dark `glacier_field` text in BOTH
    // Light (16.96:1 AAA) and Dark (14.06:1 AAA) so the primary action unmistakably leads and never
    // collapses plum-on-plum beneath a bright secondary button.
    let action_bg = if primary.locked {
        fg.scale_alpha(0.84)
    } else {
        fg
    };
    let action_fg = field_bg;
    let sweep_color = if is_dark {
        to_iced(p.signal_core).scale_alpha(0.28)
    } else {
        to_iced(p.signal_ink).scale_alpha(0.18)
    };
    let bar_color = to_iced(p.signal_ink);

    let mut primary_label_row = row![].spacing(8).align_y(Alignment::Center);
    if !primary.locked && (primary.active || primary.confirm_step || primary.progress_bps > 0) {
        let hold_phase = f32::from(primary.progress_bps.min(10_000)) / 10_000.0;
        primary_label_row = primary_label_row.push(latch_ring(
            hold_phase,
            props.ttl_fraction,
            false,
            false,
            false,
            theme,
            16.0,
        ));
    }
    primary_label_row = primary_label_row.push(
        text(primary.label)
            .size(cta_font_px)
            .font(font_sans_medium())
            .color(action_fg),
    );

    let primary_el: Element<'a, Message> = match (primary.on_press, primary.on_release) {
        (Some(press_msg), Some(release_msg)) => {
            let rim_c = if primary.active || primary.confirm_step {
                bar_color
            } else {
                action_bg
            };
            let rim_w = if primary.active || primary.confirm_step {
                1.5
            } else {
                0.0
            };
            let base = container(primary_label_row)
                .height(Length::Fixed(btn_h))
                .padding([0, 24])
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(action_bg)),
                    text_color: Some(action_fg),
                    border: Border {
                        color: rim_c,
                        width: rim_w,
                        radius: 6.0.into(),
                    },
                    snap: true,
                    ..container::Style::default()
                });

            let surface: Element<'a, Message> = if primary.progress_bps > 0 {
                let overlay = Canvas::new(HeroHoldOverlayProgram {
                    progress_bps: primary.progress_bps.min(10_000),
                    sweep_color,
                    bar_color,
                })
                .width(Length::Fill)
                .height(Length::Fill);
                container(stack![base, overlay]).clip(true).into()
            } else {
                base.into()
            };

            mouse_area(surface)
                .on_press(press_msg)
                .on_release(release_msg.clone())
                .on_exit(release_msg)
                .interaction(mouse::Interaction::Pointer)
                .into()
        }
        (maybe_press, _) => {
            let is_locked = primary.locked || maybe_press.is_none();
            let mut primary_btn = button(
                container(primary_label_row)
                    .height(Length::Fill)
                    .align_x(Alignment::Center)
                    .align_y(Alignment::Center),
            )
            .height(Length::Fixed(btn_h))
            .padding([0, 24])
            .style(move |_t, status| {
                let hovered = !is_locked
                    && matches!(status, button::Status::Hovered | button::Status::Pressed);
                let eff_bg = if hovered {
                    Color {
                        r: action_bg.r * 0.93,
                        g: action_bg.g * 0.93,
                        b: action_bg.b * 0.93,
                        a: action_bg.a,
                    }
                } else {
                    action_bg
                };
                button::Style {
                    background: Some(Background::Color(eff_bg)),
                    text_color: action_fg,
                    border: Border {
                        color: action_bg,
                        width: 0.0,
                        radius: 6.0.into(),
                    },
                    ..button::Style::default()
                }
            });
            if let Some(msg) = maybe_press {
                primary_btn = primary_btn.on_press(msg);
            }
            primary_btn.into()
        }
    };

    // Secondary CTA (`"View certificate"`): consistent calm velvet outline in both themes
    // so the luminous parchment primary CTA always dominates.
    let sec_bg = field_bg;
    let sec_fg = fg;
    let sec_border = fg.scale_alpha(0.42);
    let secondary_btn = button(
        container(
            text(secondary_label)
                .size(cta_font_px)
                .font(font_sans_medium())
                .color(sec_fg),
        )
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center),
    )
    .on_press(secondary_on_press)
    .height(Length::Fixed(btn_h))
    .padding([0, 22])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                fg.scale_alpha(0.10)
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

    let cta_row: Element<'a, Message> = if theme.type_scale.preset == TypeScalePreset::Ax5 {
        column![primary_el, secondary_btn]
            .spacing(10)
            .align_x(Alignment::Center)
            .into()
    } else {
        row![primary_el, secondary_btn]
            .spacing(12)
            .align_y(Alignment::Center)
            .into()
    };

    let subtitle_max_w = if reflow { 780.0 } else { 640.0 };
    let copy_stack = column![
        text(props.headline.clone())
            .size(theme.type_scale.verdict_px)
            .font(font_display())
            .color(fg)
            .align_x(Alignment::Center),
        container(
            text(props.subtitle.clone())
                .size(theme.type_scale.body_lg_px)
                .font(font_sans())
                .color(fg_sub)
                .align_x(Alignment::Center),
        )
        .max_width(subtitle_max_w)
        .align_x(Alignment::Center),
        container(
            text(props.pin_summary.clone())
                .size(theme.type_scale.hash_px)
                .font(font_mono())
                .color(fg_meta)
                .align_x(Alignment::Center),
        )
        .max_width(subtitle_max_w)
        .align_x(Alignment::Center),
    ]
    .spacing(if reflow { 12 } else { 10 })
    .align_x(Alignment::Center);

    // Intrinsic height (no fixed 164px box!) so Dynamic Type AX3/AX5 expands smoothly without
    // clipping the `"expires in 02:00"` provenance line.
    let top_copy = container(copy_stack)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .padding(Padding {
            top: if reflow { 28.0 } else { 26.0 },
            right: 24.0,
            bottom: if reflow { 22.0 } else { 18.0 },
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

/// Render the dedicated calm **Offline — Cached snapshot (read-only)** Review Desk band
/// with a single `"Retry local eRPC"` action and dimmed stale realizable figure (`ink_3`).
///
/// Replaces the reused `"Caution — extra confirmation required"` band whenever local `eRPC`
/// reports `Offline503` so there is no active 6-hex input, no repeated error prose, and no
/// conflicting `"Expired"` badge stack.
#[must_use]
pub fn offline_review_band<'a, Message: Clone + 'a>(
    props: &VerdictBandProps,
    retry_label: String,
    on_retry: Message,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    render_offline_band(props, Some((retry_label, on_retry)), theme)
}

fn render_offline_band<'a, Message: Clone + 'a>(
    props: &VerdictBandProps,
    retry: Option<(String, Message)>,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let bg = to_iced(p.surface);
    let well = to_iced(p.well);
    let border_color = to_iced(p.line_control);
    let strip_color = to_iced(p.slate_mark);
    let ink = to_iced(p.ink);
    let ink2 = to_iced(p.ink_2);
    let ink3 = to_iced(p.ink_3);
    let bw = theme.materials.tokens.control_border_px;
    let reflow = theme.type_scale.preset.requires_vertical_reflow();

    let mut left = column![
        row![
            status_glyph(GlacierSymbol::Incomplete, theme, theme.status_glyph_px()),
            text("Offline \u{2014} Cached snapshot (read-only)")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink2),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        text(props.headline.clone())
            .size(theme.type_scale.page_title_px)
            .font(font_display())
            .color(ink),
        text(props.subtitle.clone())
            .size(theme.type_scale.body_px)
            .font(font_sans())
            .color(ink2),
    ]
    .spacing(6);

    if let Some((retry_label, on_retry)) = retry {
        let retry_btn = button(
            text(retry_label)
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink),
        )
        .on_press(on_retry)
        .padding([8, 16])
        .style(move |_t, status| {
            let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hov { well } else { bg })),
                text_color: ink,
                border: Border {
                    color: border_color,
                    width: bw.max(1.0),
                    radius: 6.0.into(),
                },
                ..button::Style::default()
            }
        });
        left = left.push(container(retry_btn).padding(Padding {
            top: 8.0,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        }));
    }

    let right_align = if reflow {
        Alignment::Start
    } else {
        Alignment::End
    };
    let right = column![
        text("Cached realizable exit (stale)")
            .size(theme.type_scale.label_px)
            .font(font_sans())
            .color(ink3),
        text(props.net_exit_display.clone())
            .size(theme.type_scale.figure_px)
            .font(font_sans_medium())
            .color(ink3),
        text(props.pin_summary.clone())
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .color(ink3),
    ]
    .spacing(4)
    .align_x(right_align);

    let body: Element<'a, Message> = if reflow {
        column![left, right].spacing(16).into()
    } else {
        row![left.width(Length::Fill), right]
            .spacing(24)
            .align_y(Alignment::Center)
            .into()
    };

    let top_strip = container(text(""))
        .width(Length::Fill)
        .height(Length::Fixed(3.0))
        .style(move |_t| container::Style {
            background: Some(Background::Color(strip_color)),
            ..container::Style::default()
        });

    container(column![
        top_strip,
        container(container(body).max_width(1_060.0).width(Length::Fill))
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

/// Render the Review Desk `VerdictBand` (`hpm.review.verdict-band`) for Caution / Offline / Pending / standalone Clean.
#[must_use]
pub fn verdict_band<'a, Message: Clone + 'a>(
    props: &VerdictBandProps,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let reflow = theme.type_scale.preset.requires_vertical_reflow();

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
            let left = column![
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
            .spacing(6);
            let right = column![
                ring,
                text(props.net_exit_display.clone())
                    .size(theme.type_scale.figure_px)
                    .font(font_sans_medium())
                    .color(fg),
            ]
            .spacing(6)
            .align_x(if reflow {
                Alignment::Start
            } else {
                Alignment::End
            });
            let inner: Element<'a, Message> = if reflow {
                column![left, right].spacing(16).into()
            } else {
                row![left.width(Length::Fill), right]
                    .spacing(24)
                    .align_y(Alignment::Center)
                    .into()
            };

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
                    text("Caution \u{2014} extra confirmation required")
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
            .spacing(6);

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
            .align_x(if reflow {
                Alignment::Start
            } else {
                Alignment::End
            });

            let body: Element<'a, Message> = if reflow {
                column![left, right].spacing(16).into()
            } else {
                row![left.width(Length::Fill), right]
                    .spacing(24)
                    .align_y(Alignment::Center)
                    .into()
            };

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
                container(container(body).max_width(1_060.0).width(Length::Fill))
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
        VerdictBandKind::Offline => render_offline_band(props, None, theme),
        VerdictBandKind::Pending => {
            let bg = to_iced(p.surface);
            let border_color = to_iced(p.line_control);
            let bw = theme.materials.tokens.control_border_px;

            let left = column![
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
            .spacing(6);

            let right = column![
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
            .align_x(if reflow {
                Alignment::Start
            } else {
                Alignment::End
            });

            let inner: Element<'a, Message> = if reflow {
                column![left, right].spacing(16).into()
            } else {
                row![left.width(Length::Fill), right]
                    .spacing(20)
                    .align_y(Alignment::Center)
                    .into()
            };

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

#[derive(Clone, Copy)]
struct HeroHoldOverlayProgram {
    progress_bps: u16,
    sweep_color: Color,
    bar_color: Color,
}

impl<Message> canvas::Program<Message> for HeroHoldOverlayProgram {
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
        let frac = f32::from(self.progress_bps.min(10_000)) / 10_000.0;
        let fill_w = (bounds.width * frac).clamp(0.0, bounds.width);
        if fill_w > 0.5 {
            let sweep = Path::rounded_rectangle(
                Point::ORIGIN,
                Size::new(fill_w, bounds.height),
                6.0.into(),
            );
            frame.fill(&sweep, self.sweep_color);
            frame.fill_rectangle(
                Point::new(0.0, (bounds.height - 3.0).max(0.0)),
                Size::new(fill_w, 3.0),
                self.bar_color,
            );
        }
        vec![frame.into_geometry()]
    }
}
