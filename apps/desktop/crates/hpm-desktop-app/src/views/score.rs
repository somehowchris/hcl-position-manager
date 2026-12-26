//! Route 6: **Strategy Score** — Live offline HCL IDE (`SPEC-16 §4.4`, `SPEC-17 §1.3`).
//!
//! Backed synchronously by `hpm-app-core::intel` (`hpm-hcl`, `< 5 ms` zero-I/O diagnostics!).
//! Combines:
//! - Single spacious interactive `iced::widget::text_editor` (`hpm.score.editor`) showing the
//!   editable HCL source without duplicating identical code side-by-side
//! - Paired structured **Diagnostics, Outline & Plan Summary** pane (`hpm.score.diagnostics-list`,
//!   semantic block outline, flow summary, and verified protocol catalog `hpm.score.module-catalog`).

use hpm_app_core::{HclDiagSeverity, Route, abbreviate_hex_id, format_grouped_u128};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{BadgeTone, font_mono, font_sans, font_sans_medium, status_badge, to_iced};
use iced::widget::{button, column, container, row, scrollable, text, text_editor};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, hairline_kv_row, operate_hero_band, page_body, section_rule,
};

/// Render the Strategy Score live offline HCL editor route.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let sc = &app.snapshot.score;
    let an = &sc.analysis;
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let well = to_iced(p.well);
    let rule = to_iced(p.line_hair);
    let border_c = to_iced(p.line_control);
    let bw = theme.materials.tokens.control_border_px;

    let latency_label = if app.last_intel_micros >= 1_000 {
        format!(
            "{}.{} ms",
            app.last_intel_micros / 1_000,
            (app.last_intel_micros % 1_000) / 100
        )
    } else {
        format!("{} µs", app.last_intel_micros)
    };

    // Luminous parchment primary CTA seated on the always-dark velvet hero (`16.96:1` L / `14.06:1` D AAA)
    let sim_bg = to_iced(p.on_glacier_field);
    let sim_fg = to_iced(p.glacier_field);
    let sim_btn = button(
        text("Simulate (evm2)")
            .size(13.0)
            .font(font_sans_medium())
            .color(sim_fg),
    )
    .on_press(DesktopMessage::RequestSimulation)
    .padding([9, 18])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                sim_bg.scale_alpha(0.92)
            } else {
                sim_bg
            })),
            text_color: sim_fg,
            border: Border {
                color: sim_bg,
                width: 0.0,
                radius: 6.0.into(),
            },
            ..button::Style::default()
        }
    });

    let locale = app.snapshot.shell.locale;
    let trailing = row![
        status_badge(
            if an.ok {
                GlacierSymbol::Succeeded
            } else {
                GlacierSymbol::Failed
            },
            if an.ok {
                format!("Valid · {latency_label}")
            } else {
                format!(
                    "{} · {latency_label}",
                    pluralize(an.error_count, "error", "errors")
                )
            },
            if an.ok {
                BadgeTone::Lagoon
            } else {
                BadgeTone::Ember
            },
            theme,
        ),
        sim_btn,
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let sub_bar = dark_sub_bar(
        &[
            ("HCL Editor", true, DesktopMessage::Navigate(Route::Score)),
            ("Rail Map", false, DesktopMessage::Navigate(Route::RailMap)),
        ],
        theme,
    );

    let mode_label = humanize_score_mode(&an.flow_summary.mode);
    let header = operate_hero_band(
        "Strategy Score",
        format!(
            "{} · rev {} · schema {} · {mode_label} · digest {}…",
            sc.file_path,
            sc.document_version,
            an.flow_summary.schema_generation,
            an.source_blake3_hex.get(..12).unwrap_or("")
        ),
        Some(trailing.into()),
        theme,
    );

    // Single spacious interactive opaque Layer B HCL text editor (`hpm.score.editor`)
    let line_count = score_line_count(&sc.buffer, app.hcl_editor.line_count());
    let editor_widget = text_editor(&app.hcl_editor)
        .on_action(DesktopMessage::ScoreEditorAction)
        .key_binding(|key_press| {
            if key_press.modifiers.command()
                && matches!(
                    key_press.key,
                    iced::keyboard::Key::Named(iced::keyboard::key::Named::Enter)
                )
            {
                Some(text_editor::Binding::Custom(
                    DesktopMessage::RequestSimulation,
                ))
            } else {
                text_editor::Binding::from_key_press(key_press)
            }
        })
        .font(font_mono())
        .size(theme.type_scale.code_px)
        .padding(14)
        .height(Length::Fixed(460.0));

    let mut editor_header = row![
        text(sc.file_path.clone())
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(ink2_c),
        container(text("")).width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if app.snapshot.review.source_stale {
        editor_header = editor_header.push(status_badge(
            GlacierSymbol::Caution,
            "Review stale — re-simulate",
            BadgeTone::Saffron,
            theme,
        ));
    }

    if let Some(focus_line) = app.score_focus_line {
        editor_header = editor_header.push(status_badge(
            GlacierSymbol::Live,
            format!("Line {focus_line}"),
            BadgeTone::Signal,
            theme,
        ));
    }

    editor_header = editor_header.push(
        text(format!(
            "{} · {} bytes",
            pluralize(line_count, "line", "lines"),
            format_grouped_u128(u128::try_from(sc.buffer.len()).unwrap_or(0), locale)
        ))
        .size(theme.type_scale.axis_tick_px)
        .font(font_mono())
        .color(ink3_c),
    );

    let editor_pane = container(column![
        editor_header.padding([8, 14]),
        section_rule(theme),
        editor_widget,
    ])
    .width(Length::FillPortion(7))
    .style(move |_t| container::Style {
        background: Some(Background::Color(surface)),
        border: Border {
            color: border_c,
            width: bw,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    // Structured Diagnostics, Semantic Outline & Plan Summary side pane (no duplicate HCL!)
    let graph_counts = format!(
        "{} · {}",
        pluralize(an.flow_summary.node_count, "node", "nodes"),
        pluralize(an.flow_summary.edge_count, "edge", "edges")
    );
    let chains_label = if an.flow_summary.chains.is_empty() {
        "none".to_owned()
    } else {
        an.flow_summary.chains.join(", ")
    };

    let mut summary_body = column![
        text("Plan Summary")
            .size(13.5)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
        hairline_kv_row("Compilation", mode_label, false, theme),
        hairline_kv_row("Graph topology", graph_counts.clone(), true, theme),
        hairline_kv_row(
            "Declared blocks",
            format!(
                "{} · {}",
                pluralize(an.flow_summary.position_count, "position", "positions"),
                pluralize(an.flow_summary.action_count, "action", "actions")
            ),
            true,
            theme,
        ),
        hairline_kv_row("Target chains", chains_label, true, theme),
    ]
    .spacing(4);

    if let Some(pid) = an.flow_summary.program_id.as_deref() {
        summary_body = summary_body.push(hairline_kv_row(
            "Program digest",
            abbreviate_hex_id(pid),
            true,
            theme,
        ));
    }

    // Diagnostics list (`hpm.score.diagnostics-list`)
    let mut diag_col = column![
        text(format!(
            "Diagnostics ({} · {})",
            pluralize(an.error_count, "error", "errors"),
            pluralize(an.warning_count, "warning", "warnings")
        ))
        .size(13.5)
        .font(font_sans_medium())
        .color(ink_c),
        section_rule(theme),
    ]
    .spacing(6);

    if an.diagnostics.is_empty() {
        diag_col = diag_col.push(
            container(status_badge(
                GlacierSymbol::Succeeded,
                "Clean — ready for local simulation",
                BadgeTone::Lagoon,
                theme,
            ))
            .padding([4, 0]),
        );
    } else {
        for d in an.diagnostics.iter().take(10) {
            let (sym, tone) = match d.severity {
                HclDiagSeverity::Error => (GlacierSymbol::Failed, BadgeTone::Ember),
                HclDiagSeverity::Warning => (GlacierSymbol::Caution, BadgeTone::Saffron),
                HclDiagSeverity::Info => (GlacierSymbol::Simulated, BadgeTone::Neutral),
            };
            let mut detail_col = column![
                text(d.message.clone())
                    .size(12.2)
                    .font(font_sans())
                    .color(ink_c),
            ]
            .spacing(2)
            .width(Length::Fill);
            if let Some(help) = d.help.as_deref().filter(|s| !s.trim().is_empty()) {
                detail_col = detail_col.push(
                    text(help.to_owned())
                        .size(11.0)
                        .font(font_sans())
                        .color(ink3_c),
                );
            }
            diag_col = diag_col
                .push(
                    button(
                        column![
                            row![
                                status_badge(sym, d.hpm_code.clone(), tone, theme),
                                text(format!("L{}:{}", d.line, d.col))
                                    .size(11.0)
                                    .font(font_mono())
                                    .color(ink3_c),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                            detail_col,
                        ]
                        .spacing(4),
                    )
                    .on_press(DesktopMessage::FocusScoreLine(d.line))
                    .width(Length::Fill)
                    .padding([4, 2])
                    .style(move |_t, status| {
                        let hov =
                            matches!(status, button::Status::Hovered | button::Status::Pressed);
                        button::Style {
                            background: if hov {
                                Some(Background::Color(well))
                            } else {
                                None
                            },
                            text_color: ink_c,
                            border: Border::default(),
                            ..button::Style::default()
                        }
                    }),
                )
                .push(section_rule(theme));
        }
    }

    // Semantic block outline
    let mut outline_col = column![
        text(format!(
            "Block Outline ({})",
            pluralize(an.symbols.len(), "block", "blocks")
        ))
        .size(13.5)
        .font(font_sans_medium())
        .color(ink_c),
        section_rule(theme),
    ]
    .spacing(4);

    if an.symbols.is_empty() {
        outline_col = outline_col.push(
            text("No top-level HCL blocks yet.")
                .size(12.0)
                .font(font_sans())
                .color(ink3_c),
        );
    } else {
        for sym in an.symbols.iter().take(12) {
            outline_col = outline_col
                .push(
                    button(
                        row![
                            text(sym.kind.clone())
                                .size(11.5)
                                .font(font_mono())
                                .color(to_iced(p.hcl_keyword)),
                            text(sym.name.clone())
                                .size(12.0)
                                .font(font_sans_medium())
                                .color(ink_c)
                                .width(Length::Fill),
                            text(format!("L{}", sym.line))
                                .size(11.0)
                                .font(font_mono())
                                .color(ink3_c),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .on_press(DesktopMessage::FocusScoreLine(sym.line))
                    .width(Length::Fill)
                    .padding([4, 2])
                    .style(move |_t, status| {
                        let hov =
                            matches!(status, button::Status::Hovered | button::Status::Pressed);
                        button::Style {
                            background: if hov {
                                Some(Background::Color(well))
                            } else {
                                None
                            },
                            text_color: ink_c,
                            border: Border::default(),
                            ..button::Style::default()
                        }
                    }),
                )
                .push(section_rule(theme));
        }
    }

    let catalog_summary = container(
        column![
            text("Verified Protocol Catalog")
                .size(12.0)
                .font(font_sans_medium())
                .color(ink_c),
            text(format!(
                "{} · {} (SHA-256 pinned)",
                pluralize(
                    usize::try_from(sc.catalog_module_count).unwrap_or(0),
                    "module",
                    "modules"
                ),
                pluralize(
                    usize::try_from(sc.catalog_contract_count).unwrap_or(0),
                    "contract pin",
                    "contract pins"
                ),
            ))
            .size(11.2)
            .font(font_mono())
            .color(to_iced(p.lagoon_ink)),
        ]
        .spacing(3),
    )
    .width(Length::Fill)
    .padding([10, 12])
    .style(move |_t| container::Style {
        background: Some(Background::Color(well)),
        border: Border {
            color: rule,
            width: 1.0,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    let summary_pane = container(column![
        row![
            text("Analysis & Outline")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink2_c),
            container(text("")).width(Length::Fill),
            text(graph_counts)
                .size(theme.type_scale.axis_tick_px)
                .font(font_mono())
                .color(ink3_c),
        ]
        .align_y(Alignment::Center)
        .padding([8, 14]),
        section_rule(theme),
        {
            let sc_c = to_iced(p.ink_3).scale_alpha(if theme.is_dark() { 0.34 } else { 0.26 });
            let sc_h = to_iced(p.ink_2).scale_alpha(0.55);
            scrollable(
                container(
                    column![diag_col, summary_body, outline_col, catalog_summary].spacing(16),
                )
                .padding([12, 14]),
            )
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
            .height(Length::Fixed(460.0))
        },
    ])
    .width(Length::FillPortion(5))
    .style(move |_t| container::Style {
        background: Some(Background::Color(surface)),
        border: Border {
            color: rule,
            width: bw,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    // Quick-insert completion chips (from `hpm-app-core::intel`)
    let mut comp_row = row![
        text("Insert block:")
            .size(theme.type_scale.axis_tick_px)
            .font(font_sans_medium())
            .color(ink3_c),
    ]
    .spacing(6)
    .align_y(Alignment::Center);
    for item in an.completions.iter().take(6) {
        comp_row = comp_row.push(ghost_chip_button(
            item.label.clone(),
            false,
            DesktopMessage::InsertScoreSnippet(item.insert_text.clone()),
            theme,
        ));
    }

    column![
        sub_bar,
        header,
        page_body(
            container(
                column![row![editor_pane, summary_pane].spacing(14), comp_row,]
                    .spacing(12)
                    .max_width(1_240.0)
                    .width(Length::Fill),
            )
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .into(),
        ),
    ]
    .width(Length::Fill)
    .into()
}

/// O(1) line count derived from `text_editor::Content::line_count()` while preserving exact
/// `str::lines().count()` semantics for empty buffers and trailing newlines.
#[inline]
fn score_line_count(buffer: &str, editor_line_count: usize) -> usize {
    if buffer.is_empty() {
        0
    } else if buffer.as_bytes().last() == Some(&b'\n') {
        editor_line_count.saturating_sub(1)
    } else {
        editor_line_count
    }
}

fn pluralize(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn humanize_score_mode(raw: &str) -> String {
    match raw.trim() {
        "solved" => "Solved".to_owned(),
        "ast_fallback" => "Syntax preview".to_owned(),
        "empty" => "Empty".to_owned(),
        other => other.replace('_', " "),
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::text_editor;

    use super::{pluralize, score_line_count};

    #[test]
    fn pluralize_handles_zero_singular_and_plural() {
        assert_eq!(
            format!(
                "{} · {}",
                pluralize(1, "node", "nodes"),
                pluralize(0, "edge", "edges")
            ),
            "1 node · 0 edges"
        );
        assert_eq!(pluralize(2, "error", "errors"), "2 errors");
        assert_eq!(pluralize(1, "warning", "warnings"), "1 warning");
    }

    #[test]
    fn score_line_count_matches_str_lines_across_edge_cases_and_10k_lines() {
        let mut ten_k_trailing = String::with_capacity(10_000 * 32);
        for i in 0..10_000_usize {
            ten_k_trailing.push_str("# line ");
            ten_k_trailing.push_str(&i.to_string());
            ten_k_trailing.push('\n');
        }
        let ten_k_no_trailing = ten_k_trailing.trim_end_matches('\n').to_owned();

        let cases = [
            "",
            "single line without newline",
            "\n",
            "\r\n",
            "one\n",
            "one\r\n",
            "one\ntwo",
            "one\ntwo\n",
            "one\r\ntwo\r\n",
            "one\n\nthree\n",
            ten_k_trailing.as_str(),
            ten_k_no_trailing.as_str(),
        ];

        for sample in cases {
            let content = text_editor::Content::<iced::Renderer>::with_text(sample);
            assert_eq!(
                score_line_count(sample, content.line_count()),
                sample.lines().count(),
                "O(1) score_line_count diverged from str::lines().count() for len={}",
                sample.len()
            );
        }
    }
}
