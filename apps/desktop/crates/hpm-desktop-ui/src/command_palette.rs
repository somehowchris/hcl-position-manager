//! `CommandPalette` — `Ctrl/Cmd+K` floating `e3` quick-jump overlay (`SPEC-16 §5.2.1`).
//!
//! Safety law: signing operations appear strictly as navigation jumps to Review Desk —
//! **NEVER 1-keystroke blind execution!**

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Background, Border, Element, Length, Shadow, Vector};

use crate::color::{
    font_mono, font_sans, font_sans_medium, glacier_input_style, to_iced, to_iced_alpha,
};
use crate::glyph::status_glyph;

/// Single searchable entry inside [`command_palette`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaletteEntry<Action> {
    /// Unique identifier (`hpm.shell.palette-item.<id>`).
    pub id: String,
    /// Category tag (`"Route"`, `"Position"`, `"Module"`, `"View"`).
    pub category: String,
    /// Display title.
    pub title: String,
    /// Concise secondary metadata (e.g. `"gap 34 bps · Base"`).
    pub subtitle: String,
    /// Optional shortcut badge (`"Ctrl+1"`).
    pub shortcut: Option<String>,
    /// Geometric status glyph.
    pub symbol: GlacierSymbol,
    /// Action dispatched when activated.
    pub action: Action,
}

/// Filter [`PaletteEntry`] items with deterministic case-insensitive token matching.
#[must_use]
pub fn filter_palette_entries<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    query: &str,
) -> Vec<&'a PaletteEntry<Action>> {
    let trimmed = query.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return entries.iter().collect();
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    entries
        .iter()
        .filter(|entry| {
            let hay = format!(
                "{} {} {}",
                entry.category.to_ascii_lowercase(),
                entry.title.to_ascii_lowercase(),
                entry.subtitle.to_ascii_lowercase()
            );
            tokens.iter().all(|tok| hay.contains(tok))
        })
        .collect()
}

/// Render the floating `e3` Command Palette dialog (`hpm.shell.command-palette`).
#[must_use]
pub fn command_palette<'a, Message: Clone + 'a>(
    query: &str,
    entries: &[PaletteEntry<Message>],
    theme: &DesktopTheme,
    on_query_change: fn(String) -> Message,
    on_close: Message,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let overlay_bg = to_iced_alpha(p.raised, theme.materials.overlay_alpha);
    let border_c = to_iced(p.line_control);
    let rule_c = to_iced(p.line_hair);
    let well_c = to_iced(p.well);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let sig_wash = to_iced(p.signal_wash);
    let bw = theme.materials.tokens.control_border_px;

    let matches = filter_palette_entries(entries, query);

    let input = text_input("Jump to route, position, HCL module, or toggle…", query)
        .on_input(on_query_change)
        .padding([10, 12])
        .size(theme.type_scale.body_px)
        .font(font_sans())
        .style(glacier_input_style(theme));

    let esc_btn = button(
        text("Esc")
            .size(theme.type_scale.axis_tick_px)
            .font(font_mono())
            .color(ink2_c),
    )
    .on_press(on_close)
    .padding([6, 10])
    .style(move |_t, _s| button::Style {
        background: Some(Background::Color(well_c)),
        text_color: ink2_c,
        border: Border {
            color: rule_c,
            width: 1.0,
            radius: radius::CHIP.into(),
        },
        ..button::Style::default()
    });

    let mut list = column![].spacing(4);
    if matches.is_empty() {
        list = list.push(
            container(
                text("No matching routes, positions, or safe actions.")
                    .size(theme.type_scale.body_px)
                    .font(font_sans())
                    .color(ink3_c),
            )
            .padding([16, 12]),
        );
    } else {
        for entry in matches.into_iter().take(12) {
            let mut item_row = row![
                status_glyph(entry.symbol, theme, 16.0),
                column![
                    text(entry.title.clone())
                        .size(theme.type_scale.body_px)
                        .font(font_sans_medium())
                        .color(ink_c),
                    text(format!("{} · {}", entry.category, entry.subtitle))
                        .size(theme.type_scale.label_px)
                        .font(font_sans())
                        .color(ink3_c),
                ]
                .spacing(1)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if let Some(sc) = &entry.shortcut {
                item_row = item_row.push(
                    container(
                        text(sc.clone())
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(ink2_c),
                    )
                    .padding([3, 7])
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(well_c)),
                        border: Border {
                            color: rule_c,
                            width: 1.0,
                            radius: radius::CHIP.into(),
                        },
                        ..container::Style::default()
                    }),
                );
            }

            let row_btn = button(item_row)
                .on_press(entry.action.clone())
                .width(Length::Fill)
                .padding([8, 12])
                .style(move |_t, status| {
                    let hovered =
                        matches!(status, button::Status::Hovered | button::Status::Pressed);
                    button::Style {
                        background: if hovered {
                            Some(Background::Color(sig_wash))
                        } else {
                            None
                        },
                        text_color: ink_c,
                        border: Border {
                            radius: radius::INPUT.into(),
                            ..Border::default()
                        },
                        ..button::Style::default()
                    }
                });
            list = list.push(row_btn);
        }
    }

    let shadow_c = ink_c.scale_alpha(0.22);
    let scrim_c = ink_c.scale_alpha(0.32);

    let panel = container(
        column![
            row![input, esc_btn].spacing(8).align_y(Alignment::Center),
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(1.0))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(rule_c)),
                    ..container::Style::default()
                }),
            scrollable(list).height(Length::Fixed(300.0)),
            text("Read-only navigation & view toggles — signing always requires Review Desk verification.")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink3_c),
        ]
        .spacing(10),
    )
    .width(Length::Fixed(560.0))
    .padding(16)
    .style(move |_t| container::Style {
        background: Some(Background::Color(overlay_bg)),
        border: Border {
            color: border_c,
            width: bw,
            radius: radius::PANEL.into(),
        },
        shadow: Shadow {
            color: shadow_c,
            offset: Vector::new(0.0, 14.0),
            blur_radius: 28.0,
        },
        ..container::Style::default()
    });

    container(panel)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .padding([72, 24])
        .style(move |_t| container::Style {
            background: Some(Background::Color(scrim_c)),
            ..container::Style::default()
        })
        .into()
}
