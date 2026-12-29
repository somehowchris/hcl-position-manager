//! Route 4: **Portfolio Fleet / Ledger Wall** (`ui-v3/fleet-1440.png` parity + Fable 5.2 upgrades).
//!
//! Layout grammar:
//! - Full-bleed dark `glacier-field` panorama header (`Portfolio Fleet` + `Realizable NAV` +
//!   vertical hairline + `Accounting mark` / `Mark-to-exit gap` + transparent **`In transit /
//!   Awaiting Wave 1`** breakdown so mid-bridge funds NEVER look like a portfolio drop!).
//! - Open hairline 2-column split (`1.72fr` `Exit friction across positions` scatter plot directly
//!   on `canvas` | `1px` vertical rule | `1fr` `Needs your review` exception rows).
//! - **Still Water** virtualized table (`hpm.fleet.table`): freezes row reorders & washes on
//!   hover/toggle showing `"N moves pending"`, values hard-cutting in place, with the **Shared
//!   Log Exit-Gap Ruler (`1bp–100%`)** inline on every row!

use std::borrow::Cow;

use hpm_app_core::{
    AmountFormatSpec, FleetRowView, FleetSlice, FleetSortBy, PrivacyMode, Route, SignDisplay,
    StatusTone, TruncateMode, format_amount_i128, format_grouped_u128, format_health_factor_bps,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol};
use hpm_desktop_ui::{
    BadgeTone, DEFAULT_MANDATE_CAP_BPS, font_display, font_mono, font_sans, font_sans_medium,
    gap_map_canvas_with_privacy, log_exit_gap_ruler_inline, status_badge, status_glyph, to_iced,
};
use iced::widget::{button, column, container, row, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};

use crate::store::{
    DEFAULT_FLEET_WINDOW_ROWS, DesktopMessage, FleetGapCounts, FleetGapProjection, HpmDesktopApp,
    OwnedFleetGapProjection, project_fleet_gap_dots,
};
use crate::views::{dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, section_rule};

/// Render the Portfolio Fleet virtualized Ledger Wall (`ui-v3/fleet-1440.png` parity).
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let fl = &app.snapshot.fleet;
    let field_bg = to_iced(p.glacier_field);
    let fg_field = to_iced(p.on_glacier_field);
    let fg_sub = fg_field.scale_alpha(0.74);
    let fg_rule = fg_field.scale_alpha(0.24);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let rule_c = to_iced(p.line_hair);
    let ctrl_c = to_iced(p.line_control);
    let sig_ink = to_iced(p.signal_ink);
    let sig_wash = to_iced(p.signal_wash);
    let well_c = to_iced(p.well);
    let accent_bottom = if theme.is_dark() {
        to_iced(p.glacier).scale_alpha(0.42)
    } else {
        rule_c.scale_alpha(0.30)
    };

    // Sub-bar inside unified `Positions` destination (`Fleet · Strata · History`)
    let sub_bar = dark_sub_bar(
        &[
            ("Fleet", true, DesktopMessage::Navigate(Route::Fleet)),
            ("Strata", false, DesktopMessage::Navigate(Route::Strata)),
            ("History", false, DesktopMessage::Navigate(Route::History)),
        ],
        theme,
    );

    if app.fleet_awaiting_snapshot() {
        return column![
            sub_bar,
            container(
                text(crate::store::FLEET_WAITING)
                    .font(font_sans())
                    .color(ink_c)
            )
            .padding([24, 40])
        ]
        .width(Length::Fill)
        .into();
    }

    let v_field_rule = || {
        container(text(""))
            .width(Length::Fixed(1.0))
            .height(Length::Fixed(58.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(fg_rule)),
                ..container::Style::default()
            })
    };

    // Split `Realizable NAV` numeric token from trailing `USDC` unit for crisp display hierarchy
    let nav_full = fl.total_ice_realizable.display.trim();
    let (nav_num, nav_unit) = nav_full
        .rsplit_once(' ')
        .map_or((nav_full, ""), |(n, u)| (n, u));

    let in_transit_str = if fl.in_transit_usdc_display.is_empty() {
        "0.00 USDC".to_owned()
    } else {
        fl.in_transit_usdc_display.clone()
    };
    let wave1_str = if fl.awaiting_wave1_usdc_display.is_empty() {
        "0.00 USDC".to_owned()
    } else {
        fl.awaiting_wave1_usdc_display.clone()
    };

    // Full-bleed dark panorama header band (`ui-v3/fleet-1440.png`)
    let locale = app.snapshot.shell.locale;
    let visible_rows = app.visible_fleet_rows();
    let chain_chips: Cow<'_, [String]> = if app.all_known_chains.is_empty() {
        Cow::Owned(collect_chain_chips(fl))
    } else {
        Cow::Borrowed(&app.all_known_chains)
    };
    let distinct_chains = chain_chips.len().max(1);
    let pos_noun = if fl.total_count == 1 {
        "position"
    } else {
        "positions"
    };
    let chain_noun = if distinct_chains == 1 {
        "chain"
    } else {
        "chains"
    };
    let hero_right = row![
        column![
            text("Realizable NAV")
                .size(11.5)
                .font(font_sans())
                .color(fg_sub),
            row![
                text(nav_num.to_owned())
                    .size(34.0)
                    .font(font_sans_medium())
                    .color(fg_field),
                text(nav_unit.to_owned())
                    .size(12.5)
                    .font(font_sans())
                    .color(fg_sub),
            ]
            .spacing(6)
            .align_y(Alignment::End),
        ]
        .spacing(2),
        v_field_rule(),
        column![
            column![
                text("Accounting mark")
                    .size(11.0)
                    .font(font_sans())
                    .color(fg_sub),
                text(fl.total_firn_mark.display.clone())
                    .size(13.0)
                    .font(font_mono())
                    .color(fg_field),
            ]
            .spacing(1),
            column![
                text("Mark-to-exit gap")
                    .size(11.0)
                    .font(font_sans())
                    .color(fg_sub),
                text(format_mark_to_exit_gap_display(fl))
                    .size(12.5)
                    .font(font_mono())
                    .color(fg_field),
            ]
            .spacing(1),
        ]
        .spacing(6),
        v_field_rule(),
        column![
            column![
                text("In transit (bridging)")
                    .size(11.0)
                    .font(font_sans())
                    .color(fg_sub),
                text(in_transit_str)
                    .size(13.0)
                    .font(font_mono())
                    .color(to_iced(p.signal_core)),
            ]
            .spacing(1),
            column![
                text("Awaiting Wave 1")
                    .size(11.0)
                    .font(font_sans())
                    .color(fg_sub),
                text(wave1_str)
                    .size(12.0)
                    .font(font_mono())
                    .color(fg_field.scale_alpha(0.86)),
            ]
            .spacing(1),
        ]
        .spacing(6),
    ]
    .spacing(18)
    .align_y(Alignment::End);

    let hero = column![
        container(
            container(
                row![
                    column![
                        text("Portfolio Fleet")
                            .size(34.0)
                            .font(font_display())
                            .color(fg_field),
                        text(format!(
                            "{} {pos_noun} on {distinct_chains} {chain_noun} · in-transit funds accounted separately",
                            fl.total_count
                        ))
                        .size(13.0)
                        .font(font_sans())
                        .color(fg_sub),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                    hero_right,
                ]
                .spacing(24)
                .align_y(Alignment::End),
            )
            .max_width(1_240.0)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .padding(Padding {
            top: 10.0,
            right: 40.0,
            bottom: 14.0,
            left: 40.0,
        })
        .style(move |_t| container::Style {
            background: Some(Background::Color(field_bg)),
            ..container::Style::default()
        }),
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(1.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(accent_bottom)),
                ..container::Style::default()
            }),
    ]
    .width(Length::Fill);

    // Reuse cached `GapMapDot` projection & legend counts invalidated only on `FLEET` mutations (`O(1)` borrow!).
    let fallback_projection: Option<OwnedFleetGapProjection> =
        if app.cached_fleet_gap_projection().is_some() {
            None
        } else {
            Some(project_fleet_gap_dots(
                visible_rows,
                app.fleet_selected_row_id.as_deref(),
            ))
        };
    let proj = if let Some(cached) = app.cached_fleet_gap_projection() {
        cached
    } else if let Some(ref fb) = fallback_projection {
        FleetGapProjection {
            dots: &fb.dots,
            counts: fb.counts,
            selected_idx: fb.selected_idx,
        }
    } else {
        FleetGapProjection {
            dots: &[],
            counts: FleetGapCounts::default(),
            selected_idx: None,
        }
    };
    let selected_row = proj.selected_idx.and_then(|idx| visible_rows.get(idx));

    let legend = row![
        text(format!("● Nominal ({})", proj.counts.nominal))
            .size(11.8)
            .font(font_sans())
            .color(to_iced(p.lagoon_ink)),
        text(format!("△ Caution ({})", proj.counts.caution))
            .size(11.8)
            .font(font_sans())
            .color(to_iced(p.saffron_ink)),
        text(format!("◆ Critical ({})", proj.counts.critical))
            .size(11.8)
            .font(font_sans())
            .color(to_iced(p.garnet_ink)),
    ]
    .spacing(18)
    .align_y(Alignment::Center);

    let privacy_redacted = app.snapshot.shell.privacy == PrivacyMode::Redacted;
    let mut scatter_col = column![
        text("Exit friction across positions")
            .size(16.5)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
        gap_map_canvas_with_privacy(proj.dots, privacy_redacted, theme),
        legend,
        text(format!(
            "Positions plotted · {}  Realizable size on a log scale against exit friction; outliers above the 250 bps cap are labeled directly.",
            visible_rows.len()
        ))
        .size(11.5)
        .font(font_sans())
        .color(ink3_c),
    ]
    .spacing(6)
    .width(Length::FillPortion(17));

    if let Some(sel) = selected_row {
        let sel_id = sel.id.clone();
        let (sel_sym, _sel_lbl, _sel_tone) = fleet_row_risk(sel);
        scatter_col = scatter_col
            .push(section_rule(theme))
            .push(
                row![
                    status_glyph(sel_sym, theme, 15.0),
                    text(sel.label.clone())
                        .size(13.0)
                        .font(font_sans_medium())
                        .color(ink_c)
                        .width(Length::Fill),
                    column![
                        text("Realizable exit")
                            .size(11.0)
                            .font(font_sans())
                            .color(ink3_c),
                        text(sel.ice_realizable.display.clone())
                            .size(12.5)
                            .font(font_mono())
                            .color(ink_c),
                    ]
                    .spacing(1),
                    column![
                        text("Gap").size(11.0).font(font_sans()).color(ink3_c),
                        text(format!(
                            "{} bps",
                            format_grouped_u128(u128::from(sel.exit_gap_bps), locale)
                        ))
                        .size(12.5)
                        .font(font_mono())
                        .color(ink_c),
                    ]
                    .spacing(1),
                    button(
                        text("Show selected row")
                            .size(12.0)
                            .font(font_sans_medium())
                            .color(sig_ink),
                    )
                    .on_press(DesktopMessage::SelectFleetRow(sel_id))
                    .padding([4, 6])
                    .style(move |_t, _s| button::Style {
                        background: None,
                        text_color: sig_ink,
                        border: Border::default(),
                        ..button::Style::default()
                    }),
                ]
                .spacing(14)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
    }

    // Right column: `Needs your review` exception queue (`ui-v3/fleet-1440.png` parity!)
    let min_hf_text = fl.min_health_factor_bps.map_or_else(
        || "—".to_owned(),
        |bps| format_health_factor_bps(bps, app.snapshot.shell.locale),
    );
    let mut total_attention = 0_usize;
    let mut top_attention: Vec<&FleetRowView> = Vec::with_capacity(4);
    for r in &fl.rows {
        if r.needs_attention {
            if top_attention.len() < 4 {
                top_attention.push(r);
            }
            total_attention += 1;
        }
    }
    let shown_attn = top_attention.len();

    let mut exc_col = column![
        row![
            text("Needs your review")
                .size(16.5)
                .font(font_sans_medium())
                .color(ink_c),
            text(format!("{}", fl.needs_attention_count))
                .size(16.5)
                .font(font_sans_medium())
                .color(if fl.needs_attention_count > 0 {
                    to_iced(p.garnet_ink)
                } else {
                    to_iced(p.lagoon_ink)
                }),
            container(text("")).width(Length::Fill),
            text(format!("{shown_attn} of {total_attention}"))
                .size(11.5)
                .font(font_sans())
                .color(ink3_c),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        text(format!("Lowest health factor {min_hf_text}"))
            .size(12.0)
            .font(font_sans())
            .color(ink2_c),
        section_rule(theme),
    ]
    .spacing(6)
    .width(Length::FillPortion(10));

    if top_attention.is_empty() {
        exc_col = exc_col.push(
            container(
                text("All positions within 250 bps exit-gap mandate.")
                    .size(13.0)
                    .font(font_sans())
                    .color(ink2_c),
            )
            .padding([12, 0]),
        );
    } else {
        for ar in top_attention {
            let is_crit =
                ar.tone == StatusTone::Garnet || ar.exit_gap_bps >= DEFAULT_MANDATE_CAP_BPS;
            let tag_c = if is_crit {
                to_iced(p.garnet_ink)
            } else {
                to_iced(p.saffron_ink)
            };
            let reason = ar
                .attention_reason
                .as_deref()
                .unwrap_or("Exit friction above mandate");
            exc_col = exc_col
                .push(
                    button(
                        row![
                            column![
                                row![
                                    status_glyph(
                                        if is_crit {
                                            GlacierSymbol::Critical
                                        } else {
                                            GlacierSymbol::Caution
                                        },
                                        theme,
                                        13.5,
                                    ),
                                    text(if is_crit { "Critical" } else { "Caution" })
                                        .size(11.8)
                                        .font(font_sans_medium())
                                        .color(tag_c),
                                    text(ar.label.clone())
                                        .size(12.5)
                                        .font(font_sans_medium())
                                        .color(ink_c),
                                ]
                                .spacing(6)
                                .align_y(Alignment::Center),
                                text(format!("{} · {} · {reason}", ar.chain, ar.protocol))
                                    .size(11.2)
                                    .font(font_sans())
                                    .color(ink3_c),
                            ]
                            .spacing(3)
                            .width(Length::Fill),
                            column![
                                text(ar.ice_realizable.display.clone())
                                    .size(12.2)
                                    .font(font_mono())
                                    .color(ink_c),
                                text(format!(
                                    "{} bps",
                                    format_grouped_u128(u128::from(ar.exit_gap_bps), locale)
                                ))
                                .size(11.2)
                                .font(font_mono())
                                .color(ink3_c),
                            ]
                            .spacing(2)
                            .align_x(Alignment::End),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                    )
                    .on_press(DesktopMessage::SelectFleetRow(ar.id.clone()))
                    .width(Length::Fill)
                    .padding([6, 2])
                    .style(move |_t, status| {
                        let hov =
                            matches!(status, button::Status::Hovered | button::Status::Pressed);
                        button::Style {
                            background: if hov {
                                Some(Background::Color(well_c.scale_alpha(0.6)))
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

    let split_v_rule = container(text(""))
        .width(Length::Fixed(1.0))
        .height(Length::Fixed(248.0))
        .style(move |_t| container::Style {
            background: Some(Background::Color(rule_c)),
            ..container::Style::default()
        });

    let top_split = row![scatter_col, split_v_rule, exc_col]
        .spacing(24)
        .align_y(Alignment::Start)
        .width(Length::Fill);

    // Bottom-ruled minimal search input + flat tonal quick chips (`ui-v3/fleet-1440.png`!)
    let search_input = text_input("Filter wallet, protocol, chain…", &fl.search_query)
        .on_input(DesktopMessage::FleetSearchChanged)
        .padding([6, 4])
        .size(13.0)
        .font(font_sans())
        .style(move |_t, status| {
            let focused = matches!(status, text_input::Status::Focused { .. });
            text_input::Style {
                background: Background::Color(Color::TRANSPARENT),
                border: Border {
                    color: if focused { sig_ink } else { ctrl_c },
                    width: 0.0,
                    radius: 0.0.into(),
                },
                icon: ink3_c,
                placeholder: ink3_c,
                value: ink_c,
                selection: sig_wash,
            }
        })
        .width(Length::Fixed(310.0));

    let underlined_search = column![
        search_input,
        container(text(""))
            .width(Length::Fixed(310.0))
            .height(Length::Fixed(1.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(ctrl_c)),
                ..container::Style::default()
            }),
    ];

    // Still Water table reorder freeze control
    let still_water_btn: Element<'a, DesktopMessage> = if app.fleet_still_water_frozen {
        ghost_chip_button(
            format!(
                "Still Water · {} moves pending · Apply",
                app.fleet_pending_moves
            ),
            true,
            DesktopMessage::FlushFleetPendingMoves,
            theme,
        )
    } else {
        ghost_chip_button(
            "Freeze order",
            false,
            DesktopMessage::SetFleetStillWater(true),
            theme,
        )
    };

    let mut chain_filter_row = row![ghost_chip_button(
        "all chains",
        fl.chain_filter.is_none(),
        DesktopMessage::FleetChainFilter(None),
        theme,
    )]
    .spacing(8)
    .align_y(Alignment::Center);

    for chain_slug in chain_chips.iter() {
        let is_active = fl
            .chain_filter
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(chain_slug));
        chain_filter_row = chain_filter_row.push(ghost_chip_button(
            format!("chain:{chain_slug}"),
            is_active,
            DesktopMessage::FleetChainFilter(Some(chain_slug.clone())),
            theme,
        ));
    }

    let matching_noun = if visible_rows.len() == 1 {
        "position"
    } else {
        "positions"
    };
    let toolbar = column![
        row![
            text("All positions")
                .size(16.0)
                .font(font_sans_medium())
                .color(ink_c),
            underlined_search,
            container(text("")).width(Length::Fill),
            still_water_btn,
            text(format!(
                "{} {matching_noun} matching filter",
                visible_rows.len()
            ))
            .size(11.8)
            .font(font_sans())
            .color(ink3_c),
        ]
        .spacing(16)
        .align_y(Alignment::Center),
        chain_filter_row,
    ]
    .spacing(7);

    // Virtualized Still Water Ledger Wall (`hpm.fleet.table`) with shared Log Exit-Gap Ruler!
    let total_visible = visible_rows.len();
    let max_page_start = if total_visible == 0 {
        0
    } else {
        ((total_visible - 1) / DEFAULT_FLEET_WINDOW_ROWS) * DEFAULT_FLEET_WINDOW_ROWS
    };
    let start = app.fleet_window_start.min(max_page_start);
    let end = (start + DEFAULT_FLEET_WINDOW_ROWS).min(total_visible);
    let slice = visible_rows.get(start..end).unwrap_or(&[]);

    let sort_header = |label: &'static str,
                       active: bool,
                       target: FleetSortBy,
                       width: Length|
     -> Element<'a, DesktopMessage> {
        let fg = if active { ink_c } else { ink2_c };
        button(text(label).size(11.6).font(font_sans_medium()).color(fg))
            .on_press(DesktopMessage::FleetSort(target))
            .width(width)
            .padding([1, 0])
            .style(move |_t, status| {
                let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: None,
                    text_color: if hovered { sig_ink } else { fg },
                    border: Border::default(),
                    ..button::Style::default()
                }
            })
            .into()
    };

    let mut table = column![
        section_rule(theme),
        row![
            sort_header(
                if fl.sort_by == FleetSortBy::LabelAsc {
                    "Position ↑"
                } else {
                    "Position"
                },
                fl.sort_by == FleetSortBy::LabelAsc,
                FleetSortBy::LabelAsc,
                Length::FillPortion(3),
            ),
            text("Chain / protocol")
                .size(11.6)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::FillPortion(2)),
            text("Mark (USDC)")
                .size(11.6)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::FillPortion(2)),
            sort_header(
                if fl.sort_by == FleetSortBy::RealizableDesc {
                    "Realizable exit ↓"
                } else {
                    "Realizable exit"
                },
                fl.sort_by == FleetSortBy::RealizableDesc,
                FleetSortBy::RealizableDesc,
                Length::FillPortion(2),
            ),
            sort_header(
                if fl.sort_by == FleetSortBy::ExitGapDesc {
                    "Exit gap ↓ (bps)"
                } else {
                    "Exit gap (bps)"
                },
                fl.sort_by == FleetSortBy::ExitGapDesc,
                FleetSortBy::ExitGapDesc,
                Length::Fixed(172.0),
            ),
            sort_header(
                if fl.sort_by == FleetSortBy::HealthFactorAsc {
                    "HF ↑"
                } else {
                    "HF"
                },
                fl.sort_by == FleetSortBy::HealthFactorAsc,
                FleetSortBy::HealthFactorAsc,
                Length::Fixed(54.0),
            ),
            text("Risk")
                .size(11.6)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::Fixed(100.0)),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .padding([7, 8]),
        section_rule(theme),
    ]
    .spacing(0);

    let sel_wash = to_iced(p.signal_wash).scale_alpha(if theme.is_dark() { 0.45 } else { 0.55 });
    let sel_accent = to_iced(p.signal_ink);
    for r in slice {
        let is_sel = selected_row.is_some_and(|s| s.id == r.id);
        let left_bar_c = if is_sel {
            sel_accent
        } else {
            Color::TRANSPARENT
        };
        let (risk_sym, risk_label, risk_tone) = fleet_row_risk(r);
        let is_crit = matches!(risk_tone, BadgeTone::Critical);

        let row_btn = button(
            row![
                container(text(""))
                    .width(Length::Fixed(3.0))
                    .height(Length::Fixed(26.0))
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(left_bar_c)),
                        ..container::Style::default()
                    }),
                row![
                    status_glyph(risk_sym, theme, 15.0),
                    text(r.label.clone())
                        .size(12.8)
                        .font(font_sans_medium())
                        .color(ink_c),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .width(Length::FillPortion(3)),
                column![
                    text(r.chain.clone())
                        .size(12.0)
                        .font(font_sans())
                        .color(ink_c),
                    text(r.protocol.clone())
                        .size(11.0)
                        .font(font_sans())
                        .color(ink3_c),
                ]
                .spacing(1)
                .width(Length::FillPortion(2)),
                text(r.firn_mark.display.clone())
                    .size(12.2)
                    .font(font_mono())
                    .color(ink2_c)
                    .width(Length::FillPortion(2)),
                text(r.ice_realizable.display.clone())
                    .size(12.2)
                    .font(font_mono())
                    .color(ink_c)
                    .width(Length::FillPortion(2)),
                row![
                    log_exit_gap_ruler_inline(r.exit_gap_bps, DEFAULT_MANDATE_CAP_BPS, theme, 96.0),
                    text(format!(
                        "{} bps",
                        format_grouped_u128(u128::from(r.exit_gap_bps), locale)
                    ))
                    .size(11.2)
                    .font(font_mono())
                    .color(if is_crit {
                        to_iced(p.garnet_ink)
                    } else {
                        ink2_c
                    }),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
                .width(Length::Fixed(172.0)),
                text(r.health_factor_display.clone())
                    .size(12.0)
                    .font(font_mono())
                    .color(ink_c)
                    .width(Length::Fixed(54.0)),
                container(status_badge(risk_sym, risk_label, risk_tone, theme))
                    .width(Length::Fixed(100.0)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .on_press(DesktopMessage::SelectFleetRow(r.id.clone()))
        .width(Length::Fill)
        .padding([5, 4])
        .style(move |_t, status| {
            let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
            // Under Still Water freeze, suppress hover wash jitter while reading values in place
            button::Style {
                background: if is_sel {
                    Some(Background::Color(sel_wash))
                } else if hov && !app.fleet_still_water_frozen {
                    Some(Background::Color(well_c.scale_alpha(0.55)))
                } else {
                    None
                },
                text_color: ink_c,
                border: Border::default(),
                ..button::Style::default()
            }
        });

        table = table.push(row_btn).push(section_rule(theme));
    }

    let can_prev = start > 0;
    let can_next = end < total_visible;
    let window_footer = row![
        text(format!(
            "Showing rows {}–{} of {} filtered ({} total) · shared log exit-gap scale 1 bps–100%",
            if total_visible == 0 { 0 } else { start + 1 },
            end,
            total_visible,
            fl.total_count
        ))
        .size(11.2)
        .font(font_mono())
        .color(ink3_c),
        container(text("")).width(Length::Fill),
        ghost_chip_button_opt(
            "Prev",
            false,
            can_prev.then_some(DesktopMessage::FleetWindowStep(
                -isize::try_from(DEFAULT_FLEET_WINDOW_ROWS).unwrap_or(20)
            )),
            theme,
        ),
        ghost_chip_button_opt(
            "Next",
            false,
            can_next.then_some(DesktopMessage::FleetWindowStep(
                isize::try_from(DEFAULT_FLEET_WINDOW_ROWS).unwrap_or(20)
            )),
            theme,
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let body = container(
        column![
            top_split,
            section_rule(theme),
            toolbar,
            table,
            window_footer
        ]
        .spacing(12)
        .max_width(1_240.0)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .padding(Padding {
        top: 14.0,
        right: 40.0,
        bottom: 24.0,
        left: 40.0,
    });

    column![sub_bar, hero, body].width(Length::Fill).into()
}

/// Unified risk presentation across every Fleet row glyph and badge so every Nominal row
/// consistently uses [`GlacierSymbol::Succeeded`] + [`BadgeTone::Lagoon`].
const fn fleet_row_risk(row: &FleetRowView) -> (GlacierSymbol, &'static str, BadgeTone) {
    if matches!(row.tone, StatusTone::Garnet) || row.exit_gap_bps >= DEFAULT_MANDATE_CAP_BPS {
        (GlacierSymbol::Critical, "Critical", BadgeTone::Critical)
    } else if row.needs_attention || matches!(row.tone, StatusTone::Saffron) {
        (GlacierSymbol::Caution, "Review", BadgeTone::Saffron)
    } else {
        (GlacierSymbol::Succeeded, "Nominal", BadgeTone::Lagoon)
    }
}

/// Collects sorted distinct lowercase chain slugs from `fl.rows` (preserving any active filter).
fn collect_chain_chips(fl: &FleetSlice) -> Vec<String> {
    let mut chips: Vec<String> = Vec::with_capacity(8);
    for r in &fl.rows {
        let trimmed = r.chain.trim();
        if !trimmed.is_empty()
            && !chips
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            chips.push(trimmed.to_ascii_lowercase());
        }
    }
    if let Some(active) = fl.chain_filter.as_deref() {
        let trimmed = active.trim();
        if !trimmed.is_empty()
            && !chips
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            chips.push(trimmed.to_ascii_lowercase());
        }
    }
    chips.sort_unstable();
    chips
}

/// Formats the fleet-wide mark-to-exit friction gap (`realizable − mark`) using exact integer
/// arithmetic, preserving locale grouping, Unicode minus (`U+2212`), and [`PrivacyMode`].
fn format_mark_to_exit_gap_display(fl: &FleetSlice) -> String {
    let ice = &fl.total_ice_realizable;
    let firn = &fl.total_firn_mark;
    if ice.decimals == firn.decimals
        && ice.unit == firn.unit
        && let (Ok(ice_raw), Ok(firn_raw)) = (
            ice.raw_signed.parse::<i128>(),
            firn.raw_signed.parse::<i128>(),
        )
        && let Some(gap_raw) = ice_raw.checked_sub(firn_raw)
    {
        let privacy =
            if ice.privacy == PrivacyMode::Redacted || firn.privacy == PrivacyMode::Redacted {
                PrivacyMode::Redacted
            } else {
                PrivacyMode::Visible
            };
        let display_decimals = if ice.decimals >= 18 {
            4
        } else {
            ice.decimals.min(2)
        };
        let formatted = format_amount_i128(
            gap_raw,
            AmountFormatSpec {
                raw_decimals: ice.decimals,
                display_decimals,
                locale: ice.locale,
                sign: SignDisplay::ExplicitPlus,
                privacy,
                rounding: TruncateMode::TowardZero,
                unit: ice.unit.as_str(),
            },
        );
        return format!("{} bps · {}", fl.aggregate_exit_gap_bps, formatted.display);
    }
    format!("{} bps", fl.aggregate_exit_gap_bps)
}

#[cfg(test)]
mod tests {
    use hpm_app_core::{AppCommand, AppCore, Locale, PrivacyMode, TestHarnessConfig};
    use hpm_desktop_theme::GlacierSymbol;
    use hpm_desktop_ui::BadgeTone;

    use super::{collect_chain_chips, fleet_row_risk, format_mark_to_exit_gap_display};

    #[test]
    fn nominal_rows_share_lagoon_succeeded_badge_and_all_chains_are_listed() {
        let core = AppCore::with_fixture_demo(TestHarnessConfig::default());
        let fleet = &core.snapshot().fleet;

        let chains = collect_chain_chips(fleet);
        assert_eq!(chains, vec!["arbitrum", "base", "ethereum", "optimism"]);

        let nominal_rows: Vec<_> = fleet.rows.iter().filter(|r| !r.needs_attention).collect();
        assert_eq!(nominal_rows.len(), 4);
        for row in nominal_rows {
            assert_eq!(
                fleet_row_risk(row),
                (GlacierSymbol::Succeeded, "Nominal", BadgeTone::Lagoon)
            );
        }
    }

    #[test]
    fn mark_to_exit_gap_computes_signed_friction_not_24h_delta() {
        let mut core = AppCore::with_fixture_demo(TestHarnessConfig::default());
        let fleet_en = core.snapshot().fleet.clone();
        assert_eq!(
            format_mark_to_exit_gap_display(&fleet_en),
            "39 bps · \u{2212}1,673.61 USDC"
        );
        assert_ne!(fleet_en.delta_24h_display, "\u{2212}1,673.61 USDC");

        let _ = core.dispatch(AppCommand::SetLocale {
            locale: Locale::DeCh,
        });
        assert_eq!(
            format_mark_to_exit_gap_display(&core.snapshot().fleet),
            "39 bps · \u{2212}1\u{2019}673.61 USDC"
        );

        let _ = core.dispatch(AppCommand::SetPrivacyMode {
            privacy: PrivacyMode::Redacted,
        });
        assert_eq!(
            format_mark_to_exit_gap_display(&core.snapshot().fleet),
            "39 bps · \u{2022}\u{2022}\u{2022}\u{2022} USDC"
        );

        let mut mismatched = fleet_en;
        mismatched.total_firn_mark.unit = String::from("ETH");
        assert_eq!(format_mark_to_exit_gap_display(&mismatched), "39 bps");
    }

    #[test]
    fn collect_chain_chips_preserves_exact_ordering_case_folding_and_active_filter() {
        let core = AppCore::with_fixture_demo(TestHarnessConfig::default());
        let mut fleet = core.snapshot().fleet.clone();
        let Some(template_row) = fleet.rows.first().cloned() else {
            assert!(!fleet.rows.is_empty(), "demo fleet must have rows");
            return;
        };
        fleet.rows.clear();
        for chain in [
            "  Base ",
            "ARBITRUM",
            "",
            "   ",
            "base",
            "Optimism",
            "Éthereum",
            "ÉTHEREUM",
            "arbitrum",
        ] {
            let mut row = template_row.clone();
            row.chain = chain.to_owned();
            fleet.rows.push(row);
        }
        fleet.chain_filter = Some("  Polygon  ".to_owned());

        let mut expected: Vec<String> = Vec::new();
        for r in &fleet.rows {
            let slug = r.chain.trim().to_ascii_lowercase();
            if !slug.is_empty() && !expected.contains(&slug) {
                expected.push(slug);
            }
        }
        if let Some(active) = fleet.chain_filter.as_deref() {
            let slug = active.trim().to_ascii_lowercase();
            if !slug.is_empty() && !expected.contains(&slug) {
                expected.push(slug);
            }
        }
        expected.sort();

        assert_eq!(collect_chain_chips(&fleet), expected);
        assert_eq!(
            expected,
            vec!["arbitrum", "base", "optimism", "polygon", "Éthereum"]
        );

        // Duplicate active filter (different casing/whitespace) is not duplicated
        fleet.chain_filter = Some(" BASE ".to_owned());
        assert_eq!(
            collect_chain_chips(&fleet),
            vec!["arbitrum", "base", "optimism", "Éthereum"]
        );
    }
}
