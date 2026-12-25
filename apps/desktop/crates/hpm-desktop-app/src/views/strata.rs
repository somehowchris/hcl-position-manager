//! Route 3: **Strata Explorer** (`SPEC-16 §5.3 #3`, Fable 5.2 F2 & F6).
//!
//! Renders the continuous 4-layer claim graph (`WETH -> wstETH -> Aerodrome/Beefy -> Pendle`),
//! strictly separating owned outermost claims (`∑`) in `ink` from `is_look_through_only`
//! exposure rows (`≈ exposure`) in `ink-3` so zero value is ever double-counted.
//!
//! Upgraded with:
//! - Crisp **3-segment fixed-zero return microbar** (`cost | yield | reward`), scaling every layer
//!   against ONE shared horizontal `shared_max_bps` basis and omitting sub-`2px` slivers!
//! - Shared **Log Exit-Gap Ruler (`1 bps–100%`)** inline per row!

use hpm_app_core::{Route, format_grouped_u128};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol};
use hpm_desktop_ui::charts::strata_microbar_scaled;
use hpm_desktop_ui::{
    BadgeTone, DEFAULT_MANDATE_CAP_BPS, StrataMicrobarData, font_mono, font_sans, font_sans_medium,
    log_exit_gap_ruler_inline, status_badge, to_iced,
};
use iced::widget::{Id, button, column, container, row, scrollable, text};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{
    DesktopMessage, HpmDesktopApp, STRATA_SCROLL_ID, VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX,
    VIRTUALIZE_TABLE_THRESHOLD, compute_virtual_window, strata_virtual_row_metrics,
};
use crate::views::{
    dark_sub_bar, ghost_chip_button_opt, operate_hero_band, page_body, section_rule,
};

/// Render the Strata 4-layer claim-graph explorer.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let st = &app.snapshot.strata;
    let fg_field = to_iced(p.on_glacier_field);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let sig_wash = to_iced(p.signal_wash);

    let sub_bar = dark_sub_bar(
        &[
            ("Fleet", false, DesktopMessage::Navigate(Route::Fleet)),
            ("Strata", true, DesktopMessage::Navigate(Route::Strata)),
            ("History", false, DesktopMessage::Navigate(Route::History)),
        ],
        theme,
    );

    let mut header_totals = row![
        column![
            text("∑ Owned realizable (Ice)")
                .size(11.0)
                .font(font_sans())
                .color(fg_field.scale_alpha(0.74)),
            text(st.owned_total_realizable.display.clone())
                .size(26.0)
                .font(font_sans_medium())
                .color(fg_field),
        ]
        .spacing(2),
        column![
            text("∑ Owned mark (Firn)")
                .size(11.0)
                .font(font_sans())
                .color(fg_field.scale_alpha(0.74)),
            text(st.owned_total_mark.display.clone())
                .size(14.0)
                .font(font_mono())
                .color(fg_field.scale_alpha(0.90)),
        ]
        .spacing(2),
    ]
    .spacing(20)
    .align_y(Alignment::End);

    if let Some(lt) = &st.look_through_total_mark {
        header_totals = header_totals.push(
            column![
                text("≈ Look-through exposure (excluded)")
                    .size(11.0)
                    .font(font_sans())
                    .color(fg_field.scale_alpha(0.66)),
                text(lt.display.clone())
                    .size(13.0)
                    .font(font_mono())
                    .color(fg_field.scale_alpha(0.78)),
            ]
            .spacing(2),
        );
    }
    if st.is_partial_total {
        header_totals = header_totals.push(status_badge(
            GlacierSymbol::Caution,
            "Partial (unpriced owned claim)",
            BadgeTone::Saffron,
            theme,
        ));
    }
    header_totals = header_totals.push(status_badge(
        GlacierSymbol::Succeeded,
        format!("{} look-through excluded", st.excluded_look_through_count),
        BadgeTone::Neutral,
        theme,
    ));

    let header = operate_hero_band(
        "Strata Explorer",
        "4-layer claim-graph decomposition · owned totals strictly exclude look-through exposure",
        Some(header_totals.into()),
        theme,
    );

    let locale = app.snapshot.shell.locale;
    let index = app.strata_index();
    let shared_max_bps = index.shared_max_bps;
    let visible_total = index.visible_indices.len();
    let virtualized = visible_total > VIRTUALIZE_TABLE_THRESHOLD;
    let (row_slot_h, row_stride) = strata_virtual_row_metrics(theme);
    let (win_start, win_end, top_spacer_px, bottom_spacer_px) = if virtualized {
        compute_virtual_window(
            visible_total,
            app.strata_scroll_y,
            app.strata_viewport_height,
            row_stride,
        )
    } else {
        (0, visible_total, 0.0, 0.0)
    };

    let tree_header = column![
        section_rule(theme),
        row![
            text("Position / Layer")
                .size(11.8)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::FillPortion(4)),
            text("Return (cost | yield | reward)")
                .size(11.4)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::Fixed(192.0)),
            text("Share")
                .size(11.8)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::Fixed(58.0)),
            text("Firn mark")
                .size(11.8)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::FillPortion(2)),
            text("Ice realizable")
                .size(11.8)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::FillPortion(2)),
            text("Exit gap (1 bps–100%)")
                .size(11.2)
                .font(font_mono())
                .color(ink3_c)
                .width(Length::Fixed(156.0)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .padding([9, 6]),
        section_rule(theme),
    ]
    .spacing(2);

    let mut rows_col = column![].spacing(if virtualized { 0 } else { 2 });
    if virtualized && top_spacer_px > 0.0 {
        rows_col = rows_col.push(
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(top_spacer_px)),
        );
    }

    let window_slice = index.visible_indices.get(win_start..win_end).unwrap_or(&[]);
    for &node_idx in window_slice {
        let Some(node) = st.nodes.get(node_idx) else {
            continue;
        };
        let has_children = index.has_children.get(node_idx).copied().unwrap_or(false);
        let indent = f32::from(node.depth) * 20.0;
        let selected = st.selected_node_id.as_deref() == Some(node.id.as_str());
        let text_color = if node.is_look_through_only {
            ink3_c
        } else {
            ink_c
        };

        // Real per-layer cost, earned yield, and protocol incentive bps on ONE shared scale
        let micro = StrataMicrobarData {
            cost_bps: node.exit_gap_bps,
            earned_bps: node.earned_yield_bps,
            incentive_bps: node.incentive_bps,
        };

        let well_c = to_iced(p.well);
        let rule_c = to_iced(p.line_hair);
        let expander: Element<'a, DesktopMessage> = if has_children {
            let sym = if node.expanded { "−" } else { "+" };
            button(text(sym).size(12.0).font(font_mono()).color(ink2_c))
                .on_press(DesktopMessage::ToggleStrataNode(node.id.clone()))
                .padding([1, 6])
                .style(move |_t, _s| button::Style {
                    background: Some(Background::Color(well_c)),
                    text_color: ink2_c,
                    border: Border {
                        color: rule_c,
                        width: 1.0,
                        radius: 4.0.into(),
                    },
                    ..button::Style::default()
                })
                .into()
        } else {
            container(
                text(if node.depth > 0 { "·" } else { " " })
                    .size(12.0)
                    .font(font_mono())
                    .color(ink3_c),
            )
            .width(Length::Fixed(20.0))
            .align_x(Alignment::Center)
            .into()
        };

        let mut name_row = row![
            container(text("")).width(Length::Fixed(indent)),
            expander,
            column![
                text(node.label.clone())
                    .size(13.0)
                    .font(if node.is_look_through_only {
                        font_sans()
                    } else {
                        font_sans_medium()
                    })
                    .color(text_color),
                text(format!(
                    "{} · {} · L{} {}",
                    node.protocol,
                    node.chain,
                    node.depth,
                    node.layer_kind.replace('_', " ")
                ))
                .size(11.0)
                .font(font_sans())
                .color(ink3_c),
            ]
            .spacing(1),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .width(Length::FillPortion(4));

        if node.is_look_through_only {
            name_row = name_row.push(
                text("≈ exposure")
                    .size(11.0)
                    .font(font_mono())
                    .color(ink3_c),
            );
        }

        let share_pct_tenths = u32::from(node.share_bps) / 10;
        let share_str = format!("{}.{}%", share_pct_tenths / 10, share_pct_tenths % 10);

        let mut row_content = row![
            name_row,
            container(strata_microbar_scaled(micro, shared_max_bps, theme, 172.0))
                .width(Length::Fixed(192.0)),
            text(share_str)
                .size(11.2)
                .font(font_mono())
                .color(ink2_c)
                .width(Length::Fixed(58.0)),
            text(node.firn_mark.display.clone())
                .size(12.2)
                .font(font_mono())
                .color(text_color)
                .width(Length::FillPortion(2)),
            text(node.ice_realizable.display.clone())
                .size(12.2)
                .font(font_mono())
                .color(text_color)
                .width(Length::FillPortion(2)),
            row![
                log_exit_gap_ruler_inline(node.exit_gap_bps, DEFAULT_MANDATE_CAP_BPS, theme, 84.0),
                text(format!(
                    "{} bps",
                    format_grouped_u128(u128::from(node.exit_gap_bps), locale)
                ))
                .size(11.2)
                .font(font_mono())
                .color(ink2_c),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
            .width(Length::Fixed(156.0)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        if virtualized {
            row_content = row_content.height(Length::Fill);
        }

        let mut r = button(row_content)
            .on_press(DesktopMessage::SelectStrataNode(node.id.clone()))
            .width(Length::Fill)
            .padding([8, 6])
            .style(move |_t, status| {
                let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: if selected || hovered {
                        Some(Background::Color(sig_wash.scale_alpha(0.55)))
                    } else {
                        None
                    },
                    text_color,
                    border: Border::default(),
                    ..button::Style::default()
                }
            });
        if virtualized {
            r = r.height(Length::Fixed(row_slot_h));
        }

        rows_col = rows_col.push(r).push(section_rule(theme));
    }

    if virtualized && bottom_spacer_px > 0.0 {
        rows_col = rows_col.push(
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(bottom_spacer_px)),
        );
    }

    let mut tree = column![tree_header].spacing(if virtualized { 0 } else { 2 });
    if virtualized {
        let can_prev = win_start > 0;
        let can_next = win_end < visible_total;
        tree = tree
            .push(
                scrollable(rows_col)
                    .id(Id::new(STRATA_SCROLL_ID))
                    .height(Length::Fixed(VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX))
                    .on_scroll(|vp| DesktopMessage::StrataScrolled {
                        offset_y: vp.absolute_offset().y,
                        viewport_h: vp.bounds().height,
                    }),
            )
            .push(
                container(
                    row![
                        text(format!(
                            "Showing rows {}–{} of {} visible layers",
                            if visible_total == 0 { 0 } else { win_start + 1 },
                            win_end,
                            visible_total
                        ))
                        .size(11.2)
                        .font(font_mono())
                        .color(ink3_c),
                        container(text("")).width(Length::Fill),
                        ghost_chip_button_opt(
                            "Prev",
                            false,
                            can_prev.then_some(DesktopMessage::StrataWindowStep(-20)),
                            theme,
                        ),
                        ghost_chip_button_opt(
                            "Next",
                            false,
                            can_next.then_some(DesktopMessage::StrataWindowStep(20)),
                            theme,
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([8, 0]),
            );
    } else {
        tree = tree.push(rows_col);
    }

    let body = page_body(
        container(
            column![
                tree,
                row![
                    text("Hatched left of 0 = Costs & friction · Solid = Earned yield · Outlined = Protocol incentives · slivers < 2px omitted")
                        .size(11.2)
                        .font(font_sans())
                        .color(ink3_c),
                    container(text("")).width(Length::Fill),
                    text(format!(
                        "Shared scale: 0–{} bps",
                        format_grouped_u128(u128::from(shared_max_bps), locale)
                    ))
                    .size(11.0)
                    .font(font_mono())
                    .color(ink3_c),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(14)
            .max_width(1_240.0)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .into(),
    );

    column![sub_bar, header, body].width(Length::Fill).into()
}
