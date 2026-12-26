//! Route 2: **Lonser Rail Map** (`SPEC-16 §5.3 #5`, `SPEC-17 §1.3`).
//!
//! Renders the vector pan/zoom execution DAG canvas alongside zoom controls, atomic bundle chips,
//! and a synchronized accessible Steps Table (`hpm.railmap.steps-grid`).

use std::collections::HashSet;

use hpm_app_core::PrivacyMode;
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, GlowClaimant};
use hpm_desktop_ui::{
    BadgeTone, RailEdgeItem, RailMapProps, RailNodeItem, font_mono, font_sans, font_sans_medium,
    map_status_tone, rail_map_canvas, redact_monetary_tokens, status_badge, to_iced,
};
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{dark_sub_bar, ghost_chip_button, operate_hero_band, page_body, section_rule};

/// Render the Rail Map route.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let rm = &app.snapshot.rail_map;
    let glow_live = app.glow_arbitrator().winner() == Some(GlowClaimant::LiveNode);

    let zoom_controls = row![
        status_badge(
            GlacierSymbol::AtomicBundle,
            humanize_async_strategy(&rm.async_strategy),
            BadgeTone::Neutral,
            theme,
        ),
        ghost_chip_button("Zoom −", false, DesktopMessage::ZoomRailMap(-0.15), theme),
        ghost_chip_button(
            format!("{:.0}%", app.rail_zoom * 100.0),
            false,
            DesktopMessage::ResetRailZoom,
            theme,
        ),
        ghost_chip_button("Zoom +", false, DesktopMessage::ZoomRailMap(0.15), theme),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let sub_bar = dark_sub_bar(
        &[
            (
                "HCL Editor",
                false,
                DesktopMessage::Navigate(hpm_app_core::Route::Score),
            ),
            (
                "Rail Map",
                true,
                DesktopMessage::Navigate(hpm_app_core::Route::RailMap),
            ),
        ],
        theme,
    );

    let short_hash = rm.layout_hash.get(..12).unwrap_or(&rm.layout_hash);
    let header = operate_hero_band(
        "Rail Map",
        format!(
            "Execution legs, atomicity boundaries, and settlement checks · layout {short_hash}…"
        ),
        Some(zoom_controls.into()),
        theme,
    );

    let mut per_lane_col: Vec<usize> = vec![0; rm.chains.len().max(1)];
    let mut live_assigned = false;
    let nodes: Vec<RailNodeItem> = rm
        .nodes
        .iter()
        .map(|n| {
            let lane = rm
                .chains
                .iter()
                .position(|c| c.eq_ignore_ascii_case(&n.chain))
                .unwrap_or(0);
            let col = usize::from(n.wave).max(per_lane_col.get(lane).copied().unwrap_or(0));
            if let Some(slot) = per_lane_col.get_mut(lane) {
                *slot = col + 1;
            }
            let is_live_glow = if glow_live
                && !live_assigned
                && matches!(n.tone, hpm_app_core::StatusTone::Active)
            {
                live_assigned = true;
                true
            } else {
                false
            };
            let symbol = if n.is_async_boundary {
                GlacierSymbol::BridgeAttested
            } else {
                HpmDesktopApp::symbol_for_tone(n.tone)
            };
            RailNodeItem {
                id: n.id.clone(),
                title: n.label.clone(),
                subtitle: format!("{} · Wave {}", humanize_protocol(&n.protocol), n.wave),
                chain: humanize_chain(&n.chain),
                lane,
                column: col,
                symbol,
                is_bridge: n.is_async_boundary,
                bundle_id: n.bundle_id.clone(),
                is_live_glow,
            }
        })
        .collect();

    let async_node_ids: HashSet<&str> = rm
        .nodes
        .iter()
        .filter(|n| n.is_async_boundary)
        .map(|n| n.id.as_str())
        .collect();

    let edges: Vec<RailEdgeItem> = rm
        .edges
        .iter()
        .map(|e| {
            let is_async = !async_node_ids.is_empty()
                && (async_node_ids.contains(e.from_id.as_str())
                    || async_node_ids.contains(e.to_id.as_str()));
            let trimmed_label = e.label.trim();
            let dedup_label = e
                .amount_display
                .split_whitespace()
                .last()
                .and_then(|unit| {
                    trimmed_label
                        .strip_prefix(unit)
                        .filter(|rest| rest.is_empty() || !rest.starts_with(char::is_alphanumeric))
                        .map(str::trim)
                })
                .unwrap_or(trimmed_label);
            let label = if dedup_label.is_empty() {
                e.amount_display.clone()
            } else if e.amount_display.trim().is_empty() {
                dedup_label.to_owned()
            } else {
                format!("{} {dedup_label}", e.amount_display)
            };
            RailEdgeItem {
                from_id: e.from_id.clone(),
                to_id: e.to_id.clone(),
                label,
                is_async,
            }
        })
        .collect();

    let props = RailMapProps {
        lanes: if rm.chains.is_empty() {
            vec!["Ethereum".to_owned(), "Base".to_owned()]
        } else {
            rm.chains.iter().map(|c| humanize_chain(c)).collect()
        },
        layout_hash: rm.layout_hash.clone(),
        nodes,
        edges,
        selected_id: rm.selected_node_id.clone(),
        zoom: app.rail_zoom,
    };

    let dag = rail_map_canvas(&props, theme, DesktopMessage::SelectRailNode);

    // Synchronized accessible Steps Table (`hpm.railmap.steps-grid`)
    let mut table = column![
        text("Synchronized Execution Steps")
            .size(theme.type_scale.title_px)
            .font(font_sans_medium())
            .color(to_iced(p.ink)),
        row![
            text("Step")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(3)),
            text("Chain / Wave")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(2)),
            text("Lowered ABI summary")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(4)),
            text("Status")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(to_iced(p.ink_2))
                .width(Length::FillPortion(2)),
        ]
        .padding([6, 8]),
        section_rule(theme),
    ]
    .spacing(4);

    let sig_wash = to_iced(p.signal_wash);
    let ink_c = to_iced(p.ink);
    let redacted = app.snapshot.shell.privacy == PrivacyMode::Redacted;
    for n in &rm.nodes {
        let selected = rm.selected_node_id.as_deref() == Some(n.id.as_str());
        let abi_display = if redacted {
            redact_monetary_tokens(&n.abi_summary)
        } else {
            n.abi_summary.clone()
        };
        let step_row = button(
            row![
                column![
                    text(n.label.clone())
                        .size(theme.type_scale.body_px)
                        .font(font_sans_medium())
                        .color(ink_c),
                    text(format!(
                        "{} · {}",
                        humanize_protocol(&n.protocol),
                        humanize_snake_words(&n.kind)
                    ))
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_sans())
                    .color(to_iced(p.ink_3)),
                ]
                .width(Length::FillPortion(3)),
                text(format!("{} · W{}", humanize_chain(&n.chain), n.wave))
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(to_iced(p.ink_2))
                    .width(Length::FillPortion(2)),
                text(abi_display)
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_mono())
                    .color(to_iced(p.ink_2))
                    .width(Length::FillPortion(4)),
                container(status_badge(
                    if n.is_async_boundary {
                        GlacierSymbol::BridgeAttested
                    } else {
                        HpmDesktopApp::symbol_for_tone(n.tone)
                    },
                    humanize_node_status(&n.status),
                    map_status_tone(n.tone),
                    theme,
                ))
                .width(Length::FillPortion(2)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .on_press(DesktopMessage::SelectRailNode(n.id.clone()))
        .width(Length::Fill)
        .padding([8, 8])
        .style(move |_t, status| {
            let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: if selected || hovered {
                    Some(Background::Color(sig_wash))
                } else {
                    None
                },
                text_color: ink_c,
                border: Border::default(),
                ..button::Style::default()
            }
        });
        table = table.push(step_row).push(section_rule(theme));
    }

    column![
        sub_bar,
        header,
        page_body(
            container(
                column![dag, table]
                    .spacing(18)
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

fn humanize_async_strategy(raw: &str) -> String {
    match raw.trim() {
        "parallel_pre_async" => "Parallel pre-async".to_owned(),
        "sequential_source_first" => "Sequential source-first".to_owned(),
        other => humanize_snake_words(other),
    }
}

fn humanize_chain(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ethereum" | "eth" => "Ethereum".to_owned(),
        "base" => "Base".to_owned(),
        "arbitrum" | "arb" => "Arbitrum".to_owned(),
        "optimism" | "op" => "Optimism".to_owned(),
        _ => humanize_snake_words(raw),
    }
}

fn humanize_protocol(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aave_v3" | "aave-v3" => "Aave v3".to_owned(),
        "across_v3" | "across-v3" => "Across v3".to_owned(),
        "aerodrome" => "Aerodrome".to_owned(),
        "hpm_guard" => "GuardV2".to_owned(),
        "pendle_v4" | "pendle-v4" => "Pendle v4".to_owned(),
        _ => humanize_snake_words(raw),
    }
}

fn humanize_node_status(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ready" => "Ready".to_owned(),
        "async_boundary" => "Async boundary".to_owned(),
        "awaiting_resim" => "Awaiting re-sim".to_owned(),
        "enforced" => "Enforced".to_owned(),
        "settled" => "Settled".to_owned(),
        "pending" => "Pending".to_owned(),
        "blocked" => "Blocked".to_owned(),
        _ => humanize_snake_words(raw),
    }
}

fn humanize_snake_words(raw: &str) -> String {
    let mut out = String::new();
    for (idx, word) in raw.split(['_', '-']).filter(|w| !w.is_empty()).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            if idx == 0 {
                out.extend(first.to_uppercase());
            } else {
                out.push(first);
            }
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() { raw.to_owned() } else { out }
}
