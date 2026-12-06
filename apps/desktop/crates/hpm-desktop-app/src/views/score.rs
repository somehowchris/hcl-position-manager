//! Route 6: **Strategy Score** — Live offline HCL IDE (`SPEC-16 §4.4`, `SPEC-17 §1.3`).
//!
//! Backed synchronously by `hpm-app-core::intel` (`hpm-hcl`, `< 5 ms` zero-I/O diagnostics!).
//! Combines:
//! - Interactive multi-line `iced::widget::text_editor` (`hpm.score.editor`)
//! - Side-by-side monochrome-by-weight Glacier Ink syntax gutter preview (showing `saffron-wash`
//!   deep-linked `focusLine` jumps from `HazardSlab` + `ember`/`saffron` diagnostic line ticks!)
//! - Real-time diagnostics list (`hpm.score.diagnostics-list`), semantic outline, completions,
//!   and `ADR-025` verified protocol catalog summary (`hpm.score.module-catalog`).

use hpm_app_core::HclDiagSeverity;
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{
    BadgeTone, HclTokenKind, font_mono, font_sans, font_sans_medium, status_badge, to_iced,
    tokenize_hcl_line,
};
use iced::widget::{column, container, rich_text, row, scrollable, span, text, text_editor};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, operate_hero_band, page_body, primary_action_button,
    section_rule,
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

    let sim_btn =
        primary_action_button("Simulate (evm2)", DesktopMessage::RequestSimulation, theme);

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
                format!("{} errors · {latency_label}", an.error_count)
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
            (
                "HCL Editor",
                true,
                DesktopMessage::Navigate(hpm_app_core::Route::Score),
            ),
            (
                "Rail Map",
                false,
                DesktopMessage::Navigate(hpm_app_core::Route::RailMap),
            ),
        ],
        theme,
    );

    let header = operate_hero_band(
        "Strategy Score",
        format!(
            "{} · rev {} · schema {} · mode {} · blake3 {}…",
            sc.file_path,
            sc.document_version,
            an.flow_summary.schema_generation,
            an.flow_summary.mode,
            an.source_blake3_hex.get(..12).unwrap_or("")
        ),
        Some(trailing.into()),
        theme,
    );

    // Interactive opaque Layer B HCL text editor (`hpm.score.editor`)
    let editor_widget = text_editor(&app.hcl_editor)
        .on_action(DesktopMessage::ScoreEditorAction)
        .font(font_mono())
        .size(theme.type_scale.code_px)
        .padding(12)
        .height(Length::Fixed(276.0));

    let editor_pane = container(column![
        row![
            text("Live HCL Buffer (editable)")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink2_c),
            container(text("")).width(Length::Fill),
            text(format!("{} bytes", sc.buffer.len()))
                .size(theme.type_scale.axis_tick_px)
                .font(font_mono())
                .color(ink3_c),
        ]
        .padding([6, 12]),
        section_rule(theme),
        editor_widget,
    ])
    .width(Length::FillPortion(6))
    .style(move |_t| container::Style {
        background: Some(Background::Color(surface)),
        border: Border {
            color: border_c,
            width: bw,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    // Monochrome-by-weight Glacier Ink highlighted preview w/ line numbers & focusLine wash
    let mut syntax_lines = column![].spacing(1);
    for (idx, raw_line) in sc.buffer.lines().enumerate().take(48) {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let is_focus = app.score_focus_line == Some(line_no);
        let has_err = an
            .diagnostics
            .iter()
            .any(|d| d.line == line_no && d.severity == HclDiagSeverity::Error);
        let has_warn = an
            .diagnostics
            .iter()
            .any(|d| d.line == line_no && d.severity == HclDiagSeverity::Warning);

        let tokens = tokenize_hcl_line(raw_line);
        let mut rich_spans: Vec<iced::widget::text::Span<'_, ()>> =
            Vec::with_capacity(tokens.len().max(1));
        if tokens.is_empty() {
            rich_spans.push(span(" ").font(font_mono()).color(ink_c));
        } else {
            for tok in tokens {
                let slice = raw_line.get(tok.start..tok.end).unwrap_or("").to_owned();
                let (col, fnt) = match tok.kind {
                    // Luminous mauve `#eccde2` in Dark / dusk-plum `#4a1d3e` in Light (Fable 5.2)
                    HclTokenKind::Keyword => (to_iced(p.hcl_keyword), font_sans_medium()),
                    HclTokenKind::StringLiteral => (to_iced(p.lagoon_ink), font_mono()),
                    HclTokenKind::Number | HclTokenKind::Plain => (ink_c, font_mono()),
                    HclTokenKind::Comment => (ink3_c, font_mono()),
                    HclTokenKind::Punctuation => (ink2_c, font_mono()),
                };
                rich_spans.push(span(slice).font(fnt).color(col));
            }
        }

        // Ice `focus_line_wash` (`signal-wash`) for deep-linked focusLine (fixes saffron leak!)
        let row_bg = if has_err {
            Some(Background::Color(to_iced(p.ember_wash)))
        } else if is_focus {
            Some(Background::Color(to_iced(p.focus_line_wash)))
        } else if has_warn {
            Some(Background::Color(to_iced(p.saffron_wash)))
        } else {
            None
        };
        let gutter_color = if has_err {
            to_iced(p.ember_ink)
        } else if is_focus {
            to_iced(p.signal_ink)
        } else if has_warn {
            to_iced(p.saffron_ink)
        } else {
            ink3_c
        };

        syntax_lines = syntax_lines.push(
            container(
                row![
                    text(format!("{line_no:>3}"))
                        .size(11.5)
                        .font(font_mono())
                        .color(gutter_color)
                        .width(Length::Fixed(28.0)),
                    rich_text(rich_spans).size(11.5),
                ]
                .spacing(8),
            )
            .width(Length::Fill)
            .padding([1, 8])
            .style(move |_t| container::Style {
                background: row_bg,
                ..container::Style::default()
            }),
        );
    }

    let preview_pane = container(column![
        row![
            text("Glacier Ink Syntax View")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink2_c),
            container(text("")).width(Length::Fill),
            text(format!(
                "{} nodes · {} edges",
                an.flow_summary.node_count, an.flow_summary.edge_count
            ))
            .size(theme.type_scale.axis_tick_px)
            .font(font_mono())
            .color(ink3_c),
        ]
        .padding([6, 10]),
        section_rule(theme),
        scrollable(syntax_lines).height(Length::Fixed(276.0)),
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

    // Diagnostics list (`hpm.score.diagnostics-list`)
    let mut diag_col = column![
        text(format!(
            "Diagnostics ({} errors · {} warnings)",
            an.error_count, an.warning_count
        ))
        .size(theme.type_scale.title_px)
        .font(font_sans_medium())
        .color(ink_c),
        section_rule(theme),
    ]
    .spacing(6);

    if an.diagnostics.is_empty() {
        diag_col = diag_col.push(
            container(status_badge(
                GlacierSymbol::Succeeded,
                "Zero compiler errors or warnings — ready for local evm2 plan & simulation",
                BadgeTone::Lagoon,
                theme,
            ))
            .padding([6, 0]),
        );
    } else {
        for d in an.diagnostics.iter().take(10) {
            let (sym, tone) = match d.severity {
                HclDiagSeverity::Error => (GlacierSymbol::Failed, BadgeTone::Ember),
                HclDiagSeverity::Warning => (GlacierSymbol::Caution, BadgeTone::Saffron),
                HclDiagSeverity::Info => (GlacierSymbol::Simulated, BadgeTone::Neutral),
            };
            diag_col = diag_col
                .push(
                    row![
                        status_badge(sym, d.hpm_code.clone(), tone, theme),
                        text(format!("L{}:{}", d.line, d.col))
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(ink3_c)
                            .width(Length::Fixed(58.0)),
                        column![
                            text(d.message.clone())
                                .size(theme.type_scale.body_px)
                                .font(font_sans())
                                .color(ink_c),
                            text(d.help.clone().unwrap_or_default())
                                .size(theme.type_scale.axis_tick_px)
                                .font(font_sans())
                                .color(ink3_c),
                        ]
                        .width(Length::Fill),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .push(section_rule(theme));
        }
    }

    // Symbol outline + ADR-025 Protocol Catalog strip (`hpm.score.module-catalog`)
    let symbols_text = if an.symbols.is_empty() {
        "No top-level HCL blocks yet.".to_owned()
    } else {
        an.symbols
            .iter()
            .take(8)
            .map(|s| format!("{} \"{}\" (L{})", s.kind, s.name, s.line))
            .collect::<Vec<_>>()
            .join("  ·  ")
    };
    let catalog_bar = container(
        row![
            column![
                text("ADR-025 Verified Protocol Catalog (SHA-256 Pinned)")
                    .size(theme.type_scale.label_px)
                    .font(font_sans_medium())
                    .color(ink_c),
                text(format!("Outline: {symbols_text}"))
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_mono())
                    .color(ink2_c),
            ]
            .spacing(3)
            .width(Length::Fill),
            text(format!(
                "{} modules · {} contract pins",
                sc.catalog_module_count, sc.catalog_contract_count
            ))
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .color(to_iced(p.lagoon_ink)),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 14])
    .style(move |_t| container::Style {
        background: Some(Background::Color(well)),
        border: Border {
            color: rule,
            width: 1.0,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    column![
        sub_bar,
        header,
        page_body(
            column![
                row![editor_pane, preview_pane].spacing(12),
                comp_row,
                diag_col,
                catalog_bar,
            ]
            .spacing(16)
            .width(Length::Fill)
            .into(),
        ),
    ]
    .width(Length::Fill)
    .into()
}
