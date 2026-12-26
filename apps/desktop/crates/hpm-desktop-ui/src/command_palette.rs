//! `CommandPalette` — `Ctrl/Cmd+K` floating `e3` quick-jump overlay (`SPEC-16 §5.2.1`).
//!
//! Safety law: signing operations appear strictly as navigation jumps to Review Desk —
//! **NEVER 1-keystroke blind execution!**

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, TypeScalePreset, radius};
use iced::widget::{
    Id, button, column, container, mouse_area, row, scrollable, stack, text, text_input,
};
use iced::{Alignment, Background, Border, Color, Element, Length, Shadow, Vector};

use crate::color::{
    font_mono, font_sans, font_sans_medium, glacier_input_style, to_iced, to_iced_alpha,
};
use crate::glyph::status_glyph;

/// Maximum filtered entries surfaced inside [`command_palette`] at once.
pub const MAX_PALETTE_RESULTS: usize = 12;

/// Canonical widget ID for focusing the Command Palette search input on open (`P1-15`).
pub const PALETTE_SEARCH_INPUT_ID: &str = "hpm.shell.palette-search";

/// Canonical widget ID for scrolling the Command Palette result list to keep selection visible.
pub const PALETTE_SCROLL_ID: &str = "hpm.shell.palette-scroll";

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
///
/// Highlights `selected_index` with `signal_wash`, a left `signal_ink` accent bar, and
/// `signal_ink` title typography, and sizes the viewport cleanly to exact whole rows so the
/// 6th row is never clipped mid-line.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "stateless modal dialog component accepting explicit query, entries, selection, and message callbacks"
)]
pub fn command_palette<'a, Message: Clone + 'a>(
    query: &str,
    entries: &[PaletteEntry<Message>],
    selected_index: usize,
    theme: &DesktopTheme,
    on_query_change: fn(String) -> Message,
    on_activate: fn(usize) -> Message,
    on_submit: Message,
    on_close: Message,
    on_absorb: Message,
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
    let sig_ink = to_iced(p.signal_ink);
    let high_sep = p.is_high_contrast() || p.is_cvd_plus();
    let bw = theme.materials.tokens.control_border_px;

    let matches = filter_palette_entries(entries, query);
    let visible: Vec<&PaletteEntry<Message>> =
        matches.into_iter().take(MAX_PALETTE_RESULTS).collect();
    let visible_count = visible.len();
    let active_idx = selected_index.min(visible_count.saturating_sub(1));

    let row_h = (theme.type_scale.body_px * 1.42 + theme.type_scale.label_px * 1.42 + 18.0)
        .ceil()
        .max(54.0);
    let row_gap = 4.0_f32;
    let max_visible_rows: usize = if theme.type_scale.preset == TypeScalePreset::Ax5 {
        4
    } else {
        6
    };

    let input = text_input(
        "Jump to route, position, HCL module, or toggle\u{2026}",
        query,
    )
    .id(Id::new(PALETTE_SEARCH_INPUT_ID))
    .on_input(on_query_change)
    .on_submit(on_submit)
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
    .on_press(on_close.clone())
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

    let mut list = column![].spacing(row_gap);
    if visible.is_empty() {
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
        for (idx, entry) in visible.into_iter().enumerate() {
            let is_selected = idx == active_idx;
            let bar_color = if is_selected {
                sig_ink
            } else {
                Color::TRANSPARENT
            };
            let title_color = if is_selected { sig_ink } else { ink_c };
            let sub_color = if is_selected { ink2_c } else { ink3_c };
            let accent_bar = container(text(""))
                .width(Length::Fixed(3.0))
                .height(Length::Fixed((row_h - 20.0).max(24.0)))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(bar_color)),
                    border: Border {
                        radius: 2.0.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                });

            let mut item_row = row![
                accent_bar,
                status_glyph(entry.symbol, theme, 16.0),
                column![
                    text(entry.title.clone())
                        .size(theme.type_scale.body_px)
                        .font(font_sans_medium())
                        .color(title_color),
                    text(format!("{} · {}", entry.category, entry.subtitle))
                        .size(theme.type_scale.label_px)
                        .font(font_sans())
                        .color(sub_color),
                ]
                .spacing(1)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if let Some(sc) = &entry.shortcut {
                let chip_border = if is_selected {
                    sig_ink.scale_alpha(0.45)
                } else {
                    rule_c
                };
                item_row = item_row.push(
                    container(
                        text(sc.clone())
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(if is_selected { sig_ink } else { ink2_c }),
                    )
                    .padding([3, 7])
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(well_c)),
                        border: Border {
                            color: chip_border,
                            width: 1.0,
                            radius: radius::CHIP.into(),
                        },
                        ..container::Style::default()
                    }),
                );
            }

            let sel_border = if high_sep {
                sig_ink
            } else {
                sig_ink.scale_alpha(0.32)
            };
            let row_btn = button(
                container(item_row)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .align_y(Alignment::Center),
            )
            .on_press(on_activate(idx))
            .width(Length::Fill)
            .height(Length::Fixed(row_h))
            .padding([6, 10])
            .style(move |_t, status| {
                let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: if is_selected || hovered {
                        Some(Background::Color(sig_wash))
                    } else {
                        None
                    },
                    text_color: title_color,
                    border: Border {
                        color: if is_selected {
                            sel_border
                        } else {
                            Color::TRANSPARENT
                        },
                        width: if is_selected { 1.0 } else { 0.0 },
                        radius: radius::INPUT.into(),
                    },
                    ..button::Style::default()
                }
            });
            list = list.push(row_btn);
        }
    }

    // Exact whole-row list height so the 6th row is NEVER clipped mid-line.
    let list_h = if visible_count == 0 {
        56.0
    } else {
        let shown = visible_count.min(max_visible_rows);
        let n = f32::from(u16::try_from(shown).unwrap_or(6));
        n * row_h + (n - 1.0).max(0.0) * row_gap
    };

    let footer_hint = if visible_count > max_visible_rows {
        format!(
            "Up/Down navigate · Enter open · Esc close ({max_visible_rows} of {visible_count} shown)"
        )
    } else {
        "Up/Down navigate · Enter open · Esc close \u{2014} signing requires Review Desk."
            .to_owned()
    };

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
            {
                let sc_c = ink3_c.scale_alpha(if theme.is_dark() { 0.34 } else { 0.26 });
                let sc_h = ink2_c.scale_alpha(0.55);
                scrollable(list)
                    .id(Id::new(PALETTE_SCROLL_ID))
                    .direction(scrollable::Direction::Vertical(
                        scrollable::Scrollbar::new()
                            .width(5)
                            .scroller_width(5)
                            .margin(1),
                    ))
                    .style(move |t, status| {
                        let mut st = scrollable::default(t, status);
                        let active = matches!(
                            status,
                            scrollable::Status::Hovered {
                                is_vertical_scrollbar_hovered: true,
                                ..
                            } | scrollable::Status::Dragged {
                                is_vertical_scrollbar_dragged: true,
                                ..
                            }
                        );
                        st.container = container::Style::default();
                        st.vertical_rail.background = None;
                        st.vertical_rail.border = Border::default();
                        st.vertical_rail.scroller.background =
                            Background::Color(if active { sc_h } else { sc_c });
                        st.vertical_rail.scroller.border = Border {
                            radius: 2.5.into(),
                            width: 0.0,
                            color: iced::Color::TRANSPARENT,
                        };
                        st
                    })
                    .height(Length::Fixed(list_h))
            },
            text(footer_hint)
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

    let backdrop = mouse_area(
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(scrim_c)),
                ..container::Style::default()
            }),
    )
    .on_press(on_close);

    let panel_foreground = container(mouse_area(panel).on_press(on_absorb))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .padding([56, 24]);

    stack![backdrop, panel_foreground]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}
