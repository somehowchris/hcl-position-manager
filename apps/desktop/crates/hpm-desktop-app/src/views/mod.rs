//! Route view modules for all Glacier Ledger desktop surfaces (`ADR-031`, `SPEC-16`, `SPEC-17`).

pub mod fleet;
pub mod history;
pub mod onboarding;
pub mod rail_map;
pub mod review;
pub mod sagas;
pub mod score;
pub mod sentinel;
pub mod strata;

use hpm_desktop_theme::DesktopTheme;
use hpm_desktop_ui::{font_display, font_mono, font_sans, font_sans_medium, to_iced};
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length, Padding};

use crate::store::DesktopMessage;

/// Crisp `1px` (`1.5px` in High Contrast / `CVD+`) horizontal editorial rule (`e0` sheet divider).
#[must_use]
pub fn section_rule<'a>(theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let c = to_iced(theme.palette.line_hair);
    let h = theme.materials.tokens.control_border_px;
    container(text(""))
        .width(Length::Fill)
        .height(Length::Fixed(h))
        .style(move |_t| container::Style {
            background: Some(Background::Color(c)),
            ..container::Style::default()
        })
        .into()
}

/// Full-bleed dark velvet `glacier-field` editorial header band (`ui-v3/fleet-1440.png` parity),
/// flowing seamlessly beneath the dark top bar across operate routes.
#[must_use]
pub fn operate_hero_band<'a>(
    title: impl Into<String>,
    subtitle: impl Into<String>,
    trailing: Option<Element<'a, DesktopMessage>>,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let field_bg = to_iced(p.glacier_field);
    let fg = to_iced(p.on_glacier_field);
    let fg_sub = fg.scale_alpha(0.76);
    let accent_line = if theme.is_dark() {
        to_iced(p.glacier).scale_alpha(0.45)
    } else {
        to_iced(p.line_hair).scale_alpha(0.25)
    };

    let left = column![
        text(title.into()).size(34.0).font(font_display()).color(fg),
        text(subtitle.into())
            .size(13.5)
            .font(font_sans())
            .color(fg_sub),
    ]
    .spacing(5)
    .width(Length::Fill);

    let mut inner = row![left].spacing(24).align_y(Alignment::End);
    if let Some(el) = trailing {
        inner = inner.push(el);
    }

    column![
        container(inner)
            .width(Length::Fill)
            .padding(Padding {
                top: 18.0,
                right: 40.0,
                bottom: 22.0,
                left: 40.0,
            })
            .style(move |_t| container::Style {
                background: Some(Background::Color(field_bg)),
                text_color: Some(fg),
                ..container::Style::default()
            }),
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(1.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(accent_line)),
                ..container::Style::default()
            }),
    ]
    .width(Length::Fill)
    .into()
}

/// Compact borderless underline sub-route tab bar integrated cleanly into multi-surface
/// destinations (`Positions`: Fleet / Strata / History, `Score`: HCL / Rail Map, `Protection`:
/// Sentinel / Sagas).
#[must_use]
pub fn dark_sub_bar<'a>(
    items: &[(&'static str, bool, DesktopMessage)],
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let field_bg = to_iced(p.glacier_field);
    let fg = to_iced(p.on_glacier_field);
    let fg_dim = fg.scale_alpha(0.60);
    let underline_active = to_iced(hpm_desktop_theme::GlacierPalette::DARK.glacier);

    let mut r = row![].spacing(22).align_y(Alignment::Center);
    for (label, active, msg) in items {
        let is_active = *active;
        let text_c = if is_active { fg } else { fg_dim };
        let line_c = if is_active {
            underline_active
        } else {
            iced::Color::TRANSPARENT
        };
        let approx_w = f32::from(u16::try_from(label.len().min(20)).unwrap_or(6)) * 6.8;
        r = r.push(
            button(
                column![
                    text(*label)
                        .size(12.2)
                        .font(if is_active {
                            font_sans_medium()
                        } else {
                            font_sans()
                        })
                        .color(text_c),
                    container(text(""))
                        .width(Length::Fixed(approx_w.max(24.0)))
                        .height(Length::Fixed(1.5))
                        .style(move |_t| container::Style {
                            background: Some(Background::Color(line_c)),
                            ..container::Style::default()
                        }),
                ]
                .spacing(4)
                .align_x(Alignment::Center),
            )
            .on_press(msg.clone())
            .padding([4, 2])
            .style(move |_t, status| {
                let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: None,
                    text_color: if hovered { fg } else { text_c },
                    border: Border::default(),
                    ..button::Style::default()
                }
            }),
        );
    }

    container(r)
        .width(Length::Fill)
        .height(Length::Fixed(34.0))
        .align_y(Alignment::Center)
        .padding(Padding {
            top: 0.0,
            right: 40.0,
            bottom: 4.0,
            left: 40.0,
        })
        .style(move |_t| container::Style {
            background: Some(Background::Color(field_bg)),
            snap: true,
            ..container::Style::default()
        })
        .into()
}

/// Right-aligned tabular key/value row separated by a quiet editorial hairline (`SPEC-16 §4.2`).
/// Automatically stacks vertically at Dynamic Type `AX3`/`AX5`.
#[must_use]
pub fn hairline_kv_row<'a>(
    label: impl Into<String>,
    value: impl Into<String>,
    mono: bool,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let l = text(label.into())
        .size(theme.type_scale.body_px)
        .font(font_sans())
        .color(to_iced(p.ink_2));
    let v = text(value.into())
        .size(if mono {
            theme.type_scale.hash_px
        } else {
            theme.type_scale.body_px
        })
        .font(if mono {
            font_mono()
        } else {
            font_sans_medium()
        })
        .color(to_iced(p.ink));

    let inner: Element<'a, DesktopMessage> = if theme.type_scale.preset.requires_vertical_reflow() {
        column![l, v].spacing(2).into()
    } else {
        row![l, container(text("")).width(Length::Fill), v]
            .spacing(12)
            .align_y(Alignment::Center)
            .into()
    };

    column![container(inner).padding([8, 0]), section_rule(theme)]
        .width(Length::Fill)
        .into()
}

/// Quiet flat borderless tonal chip button (`radius = 4px`, matching `ui-v3/fleet-1440.png`
/// quick-filter chips — ZERO chunky bordered beige oval pills!).
#[must_use]
pub fn ghost_chip_button<'a>(
    label: impl Into<String>,
    active: bool,
    msg: DesktopMessage,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let bg = if active {
        to_iced(p.signal_wash)
    } else {
        to_iced(p.well)
    };
    let fg = if active {
        to_iced(p.ink)
    } else {
        to_iced(p.ink_2)
    };
    let hover_bg = to_iced(p.surface);
    let border_c = if active {
        to_iced(p.signal_ink)
    } else {
        iced::Color::TRANSPARENT
    };
    let bw = if active { 1.0 } else { 0.0 };

    button(
        text(label.into())
            .size(12.0)
            .font(if active {
                font_sans_medium()
            } else {
                font_sans()
            })
            .color(fg),
    )
    .on_press(msg)
    .padding([5, 10])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered && !active {
                hover_bg
            } else {
                bg
            })),
            text_color: fg,
            border: Border {
                color: border_c,
                width: bw,
                radius: 4.0.into(),
            },
            ..button::Style::default()
        }
    })
    .into()
}

/// High-contrast luminous parchment primary CTA for dark velvet `glacier-field` bands
/// (`16.96:1` Light / `14.06:1` Dark AAA — never collapses plum-on-plum!).
#[must_use]
pub fn primary_on_dark_field_button<'a>(
    label: impl Into<String>,
    msg: DesktopMessage,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let bg = to_iced(p.on_glacier_field);
    let fg = to_iced(p.glacier_field);
    button(
        text(label.into())
            .size(13.0)
            .font(font_sans_medium())
            .color(fg),
    )
    .on_press(msg)
    .padding([9, 18])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                bg.scale_alpha(0.92)
            } else {
                bg
            })),
            text_color: fg,
            border: Border {
                color: bg,
                width: 0.0,
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    })
    .into()
}

/// Minimal flat primary editorial button styled with canonical `action` / `on_action` tokens
/// (`#4a1d3e`/`#fcf8f2` Light, crisp luminous parchment `#f7f2eb`/`#150c13` Dark!).
#[must_use]
pub fn primary_action_button<'a>(
    label: impl Into<String>,
    msg: DesktopMessage,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let bg = to_iced(p.action);
    let fg = to_iced(p.on_action);
    let rim = if theme.is_dark() {
        bg
    } else {
        to_iced(p.on_glacier_field).scale_alpha(0.50)
    };
    let is_dark = theme.is_dark();
    button(
        text(label.into())
            .size(13.0)
            .font(font_sans_medium())
            .color(fg),
    )
    .on_press(msg)
    .padding([9, 18])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                bg.scale_alpha(0.90)
            } else {
                bg
            })),
            text_color: fg,
            border: Border {
                color: rim,
                width: if is_dark { 0.0 } else { 1.0 },
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    })
    .into()
}

/// Centered editorial page body wrapper (`padding [20, 40]`) beneath a full-bleed dark hero band.
#[must_use]
pub fn page_body(content: Element<'_, DesktopMessage>) -> Element<'_, DesktopMessage> {
    container(content)
        .width(Length::Fill)
        .padding(Padding {
            top: 22.0,
            right: 40.0,
            bottom: 36.0,
            left: 40.0,
        })
        .into()
}
