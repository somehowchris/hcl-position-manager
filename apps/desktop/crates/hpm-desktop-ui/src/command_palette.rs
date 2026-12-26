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

const STACK_QUERY_BYTES: usize = 256;
const STACK_TOKEN_CAP: usize = 8;

/// Zero-allocation ASCII case-insensitive substring matcher where `needle_lower` is already
/// ASCII-lowercased. Mathematically equivalent to `haystack.to_ascii_lowercase().contains(needle_lower)`
/// across all valid UTF-8 strings (non-ASCII bytes `>= 0x80` are untouched by ASCII case folding).
#[inline]
fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = needle_lower.as_bytes();
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    let n_len = needle.len();
    if hay.len() < n_len {
        return false;
    }
    let first_upper = first.to_ascii_uppercase();
    let last_start = hay.len().saturating_sub(n_len);
    let Some(scan) = hay.get(..=last_start) else {
        return false;
    };
    for (idx, &b) in scan.iter().enumerate() {
        if b == first || b == first_upper {
            let tail_start = idx.saturating_add(1);
            let tail_end = idx.saturating_add(n_len);
            if let Some(tail) = hay.get(tail_start..tail_end)
                && tail.eq_ignore_ascii_case(rest)
            {
                return true;
            }
        }
    }
    false
}

#[inline]
fn entry_matches_tokens<Action>(entry: &PaletteEntry<Action>, tokens: &[&str]) -> bool {
    // Tokens produced by `split_whitespace()` contain no `' '` separator, so a match inside
    // `"{category} {title} {subtitle}"` is equivalent to matching any of the three fields.
    tokens.iter().all(|tok| {
        contains_ascii_ci(&entry.category, tok)
            || contains_ascii_ci(&entry.title, tok)
            || contains_ascii_ci(&entry.subtitle, tok)
    })
}

fn collect_matching_entries<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    tokens: &[&str],
    limit: Option<usize>,
) -> Vec<&'a PaletteEntry<Action>> {
    let mut out = Vec::new();
    let initial_cap = limit.unwrap_or(MAX_PALETTE_RESULTS).min(entries.len());
    for entry in entries {
        if entry_matches_tokens(entry, tokens) {
            if out.is_empty() && initial_cap > 0 {
                out.reserve_exact(initial_cap);
            }
            out.push(entry);
            if let Some(max) = limit
                && out.len() >= max
            {
                break;
            }
        }
    }
    out
}

fn filter_with_lowercased_query<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    lower_query: &str,
    limit: Option<usize>,
) -> Vec<&'a PaletteEntry<Action>> {
    let mut stack_tokens = [""; STACK_TOKEN_CAP];
    let mut count = 0_usize;
    let mut overflow = false;
    for tok in lower_query.split_whitespace() {
        if let Some(slot) = stack_tokens.get_mut(count) {
            *slot = tok;
            count = count.saturating_add(1);
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        let tokens = stack_tokens.get(..count).unwrap_or(&[]);
        return collect_matching_entries(entries, tokens, limit);
    }
    let heap_tokens: Vec<&str> = lower_query.split_whitespace().collect();
    collect_matching_entries(entries, &heap_tokens, limit)
}

fn filter_palette_entries_inner<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    query: &str,
    limit: Option<usize>,
) -> Vec<&'a PaletteEntry<Action>> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        let take_len = limit.map_or(entries.len(), |max| max.min(entries.len()));
        return entries.iter().take(take_len).collect();
    }
    if limit == Some(0) {
        return Vec::new();
    }

    if trimmed.len() <= STACK_QUERY_BYTES {
        let mut lower_buf = [0_u8; STACK_QUERY_BYTES];
        let raw = trimmed.as_bytes();
        if let Some(dst) = lower_buf.get_mut(..raw.len()) {
            for (out_byte, &in_byte) in dst.iter_mut().zip(raw.iter()) {
                *out_byte = in_byte.to_ascii_lowercase();
            }
        }
        if let Some(lower_slice) = lower_buf.get(..raw.len())
            && let Ok(lower_str) = std::str::from_utf8(lower_slice)
        {
            return filter_with_lowercased_query(entries, lower_str, limit);
        }
    }

    let lower_owned = trimmed.to_ascii_lowercase();
    filter_with_lowercased_query(entries, &lower_owned, limit)
}

/// Filter [`PaletteEntry`] items with deterministic case-insensitive token matching.
#[must_use]
pub fn filter_palette_entries<'a, Action>(
    entries: &'a [PaletteEntry<Action>],
    query: &str,
) -> Vec<&'a PaletteEntry<Action>> {
    filter_palette_entries_inner(entries, query, None)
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

    let visible = filter_palette_entries_inner(entries, query, Some(MAX_PALETTE_RESULTS));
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

#[cfg(test)]
mod tests {
    use hpm_desktop_theme::GlacierSymbol;

    use super::{
        MAX_PALETTE_RESULTS, PaletteEntry, filter_palette_entries, filter_palette_entries_inner,
    };

    /// Naive reference implementation matching the original allocating algorithm.
    fn naive_filter<'a, Action>(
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

    fn make_entry(id: usize, category: &str, title: &str, subtitle: &str) -> PaletteEntry<usize> {
        PaletteEntry {
            id: format!("entry.{id}"),
            category: String::from(category),
            title: String::from(title),
            subtitle: String::from(subtitle),
            shortcut: None,
            symbol: GlacierSymbol::Live,
            action: id,
        }
    }

    #[test]
    fn filter_palette_entries_matches_naive_across_ascii_unicode_long_and_limit_cases() {
        let long_subtitle = format!("{} target_tail_token", "alpha beta gamma delta ".repeat(14));
        let mut entries = vec![
            make_entry(0, "Route", "Review Desk", "Pre-execution gate · Base"),
            make_entry(
                1,
                "Position",
                "Aerodrome CL",
                "gap −12.5% · Base · ExEx 200ms",
            ),
            make_entry(2, "Module", "Café Vault", "yield élan · Mainnet"),
            make_entry(3, "Module", "CAFÉ Upper", "yield ÉLAN · Arbitrum"),
            make_entry(
                4,
                "Action",
                "t1 t2 t3 t4 t5",
                "t6 t7 t8 t9 t10 t11 multi-token",
            ),
            make_entry(5, "View", "Long Query Target", &long_subtitle),
            make_entry(6, "", "EmptyCat", "boundary"),
            make_entry(7, "Route", "", "EmptyTitle"),
            make_entry(8, "Route", "EmptySub", ""),
        ];
        // Add 20 more matching entries to exercise MAX_PALETTE_RESULTS (12) truncation.
        for idx in 9..29 {
            entries.push(make_entry(
                idx,
                "Position",
                &format!("Pendle v4 Strategy #{idx}"),
                "gap 34 bps · Base · ExEx",
            ));
        }

        let long_matching_query = format!(
            "{} TARGET_TAIL_TOKEN",
            "alpha beta ".repeat(26) // > 256 bytes and > 8 tokens
        );
        assert!(
            long_matching_query.len() > 256,
            "long query test case must exceed 256-byte stack buffer"
        );
        let long_single_token_query = format!("{}target_tail_token", "x".repeat(260));
        assert!(
            long_single_token_query.len() > 256,
            "long single-token query must exceed 256-byte stack buffer"
        );

        let queries = [
            "",
            "   \t\n  ",
            "base",
            "BASE exex",
            "rOuTe ReViEw GaTe",
            "−12.5%",
            "gap −12.5% BASE",
            "café",
            "CAFÉ",
            "élan",
            "ÉLAN",
            "t1 t2 t3 t4 t5 t6 t7 t8",
            "t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11",
            "t1 T2 t3 T4 t5 T6 t7 T8 t9 T10 t11 multi-token",
            long_matching_query.as_str(),
            long_single_token_query.as_str(),
            "position pendle base",
            "emptycat",
            "emptytitle",
            "emptysub",
            "no_such_entry_anywhere_zzz",
            "base\u{00A0}exex", // non-breaking space split_whitespace edge case
        ];

        for query in queries {
            let expected = naive_filter(&entries, query);
            let actual = filter_palette_entries(&entries, query);
            assert_eq!(
                actual, expected,
                "filter_palette_entries diverged from naive reference for query {query:?}"
            );

            // Verify bounded top-K early-exit parity for 0, 1, 5, MAX_PALETTE_RESULTS, and len+5.
            for limit in [0_usize, 1, 5, MAX_PALETTE_RESULTS, entries.len() + 5] {
                let expected_limited: Vec<_> = expected.iter().copied().take(limit).collect();
                let actual_limited = filter_palette_entries_inner(&entries, query, Some(limit));
                assert_eq!(
                    actual_limited, expected_limited,
                    "limited filter (limit={limit}) diverged from naive reference for query {query:?}"
                );
            }
        }
    }
}
