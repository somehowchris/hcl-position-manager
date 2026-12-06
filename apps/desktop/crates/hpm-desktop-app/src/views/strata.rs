//! Route 3: **Strata Explorer** (`SPEC-16 §5.3 #3`, Fable 5.2 F2 & F6).
//!
//! Renders the continuous 4-layer claim graph (`WETH -> wstETH -> Aerodrome/Beefy -> Pendle`),
//! strictly separating owned outermost claims (`∑`) in `ink` from `is_look_through_only`
//! exposure rows (`≈ exposure`) in `ink-3` so zero value is ever double-counted.
//!
//! Upgraded with:
//! - Crisp **3-segment fixed-zero return microbar** (`▓ costs | █ earned | ░ hollow incentives`),
//!   computing normalized segments via `hpm_app_core::StrataMicrobar::from_raw_parts` and omitting
//!   sub-`2px` slivers!
//! - Shared **Log Exit-Gap Ruler (`1bp–100%`)** inline per row!

use hpm_app_core::{DEFAULT_MICROBAR_MIN_SLIVER_BPS, Route, StrataMicrobar};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol};
use hpm_desktop_ui::{
    BadgeTone, DEFAULT_MANDATE_CAP_BPS, StrataMicrobarData, font_mono, font_sans, font_sans_medium,
    log_exit_gap_ruler_inline, status_badge, strata_microbar, to_iced,
};
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{dark_sub_bar, operate_hero_band, page_body, section_rule};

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

    let header_totals = row![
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
        status_badge(
            GlacierSymbol::Succeeded,
            format!("{} look-through excluded", st.excluded_look_through_count),
            BadgeTone::Neutral,
            theme,
        ),
    ]
    .spacing(20)
    .align_y(Alignment::End);

    let header = operate_hero_band(
        "Strata Explorer",
        "4-layer claim-graph decomposition · owned totals strictly exclude look-through exposure",
        Some(header_totals.into()),
        theme,
    );

    let mut tree = column![
        section_rule(theme),
        row![
            text("Position / Layer")
                .size(11.8)
                .font(font_sans_medium())
                .color(ink2_c)
                .width(Length::FillPortion(4)),
            text("Return (▓|█|░)")
                .size(11.2)
                .font(font_mono())
                .color(ink3_c)
                .width(Length::Fixed(132.0)),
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
            text("Exit gap (1bp–100%)")
                .size(11.2)
                .font(font_mono())
                .color(ink3_c)
                .width(Length::Fixed(146.0)),
        ]
        .spacing(8)
        .padding([9, 6]),
        section_rule(theme),
    ]
    .spacing(2);

    let mut collapsed_ids: Vec<&str> = Vec::new();
    for node in &st.nodes {
        if let Some(pid) = node.parent_id.as_deref()
            && collapsed_ids.contains(&pid)
        {
            collapsed_ids.push(&node.id);
            continue;
        }
        if !node.expanded {
            collapsed_ids.push(&node.id);
        }

        let has_children = st
            .nodes
            .iter()
            .any(|cand| cand.parent_id.as_deref() == Some(node.id.as_str()));
        let indent = f32::from(node.depth) * 20.0;
        let selected = st.selected_node_id.as_deref() == Some(node.id.as_str());
        let text_color = if node.is_look_through_only {
            ink3_c
        } else {
            ink_c
        };

        // Shared core 3-segment fixed-zero return microbar (`< 2px` slivers omitted!)
        let core_bar = StrataMicrobar::from_raw_parts(
            u128::from(node.exit_gap_bps.saturating_mul(5)),
            u128::from(node.share_bps) * 16 / 100,
            u128::from(node.share_bps) * 6 / 100,
            DEFAULT_MICROBAR_MIN_SLIVER_BPS,
        );
        let micro = StrataMicrobarData {
            cost_bps: u32::from(core_bar.cost_bps),
            earned_bps: u32::from(core_bar.earned_bps),
            incentive_bps: u32::from(core_bar.incentive_bps),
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
                    node.protocol, node.chain, node.depth, node.layer_kind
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

        let r = button(
            row![
                name_row,
                container(strata_microbar(micro, theme, 120.0)).width(Length::Fixed(132.0)),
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
                    log_exit_gap_ruler_inline(
                        node.exit_gap_bps,
                        DEFAULT_MANDATE_CAP_BPS,
                        theme,
                        84.0
                    ),
                    text(format!("{} bp", node.exit_gap_bps))
                        .size(11.2)
                        .font(font_mono())
                        .color(ink2_c),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
                .width(Length::Fixed(146.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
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

        tree = tree.push(r).push(section_rule(theme));
    }

    let body = page_body(
        column![
            tree,
            text("3-segment fixed-zero return microbar:  ▓ hatched ember (left of 0) = Costs/friction  ·  █ solid lagoon = Earned yield  ·  ░ hollow lilac = Incentives  ·  slivers < 2px omitted.")
                .size(11.2)
                .font(font_sans())
                .color(ink3_c),
        ]
        .spacing(14)
        .width(Length::Fill)
        .into(),
    );

    column![sub_bar, header, body].width(Length::Fill).into()
}
