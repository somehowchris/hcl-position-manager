//! Route 5: **Historical Analytics** (`ADR-010` arbitrary wallet, `SPEC-16 §5.3 #6`).
//!
//! Reconstructs any arbitrary EVM wallet strictly via local `erpc` (zero third-party indexers):
//! - Determinate fraction backfill progress bar (`completed / total`)
//! - Dashed accounting mark vs solid realizable exit equity curve with honest `Unpriced` breaks
//! - Directly aligned bottom `bps` Exit-Gap strip (NEVER dual y-axis!).

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{
    BadgeTone, HistoryChartPoint, equity_curve_canvas, exit_gap_strip_canvas, font_mono, font_sans,
    font_sans_medium, glacier_input_style, status_badge, to_iced,
};
use iced::widget::{column, container, row, text, text_input};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{dark_sub_bar, ghost_chip_button, operate_hero_band, page_body, section_rule};

/// Render the History arbitrary-wallet analytics route.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let hi = &app.snapshot.history;
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);

    let sub_bar = dark_sub_bar(
        &[
            (
                "Fleet",
                false,
                DesktopMessage::Navigate(hpm_app_core::Route::Fleet),
            ),
            (
                "Strata",
                false,
                DesktopMessage::Navigate(hpm_app_core::Route::Strata),
            ),
            (
                "History",
                true,
                DesktopMessage::Navigate(hpm_app_core::Route::History),
            ),
        ],
        theme,
    );

    let header = operate_hero_band(
        "History",
        format!(
            "Arbitrary-wallet RPC reconstruction (ADR-010) · pin {}",
            hi.snapshot_pin_label
        ),
        Some(status_badge(
            if hi.export_ready {
                GlacierSymbol::Succeeded
            } else {
                GlacierSymbol::Incomplete
            },
            if hi.export_ready {
                "CSV/JSON ready"
            } else {
                "Backfilling"
            },
            if hi.export_ready {
                BadgeTone::Lagoon
            } else {
                BadgeTone::Neutral
            },
            theme,
        )),
        theme,
    );

    let addr_bar = row![
        text_input("0x… any EVM address", &app.history_address_input)
            .on_input(DesktopMessage::HistoryAddressChanged)
            .on_submit(DesktopMessage::SubmitHistoryQuery(hi.window_days))
            .padding([8, 12])
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .style(glacier_input_style(theme))
            .width(Length::Fill),
        ghost_chip_button(
            "30d",
            hi.window_days == 30,
            DesktopMessage::SubmitHistoryQuery(30),
            theme,
        ),
        ghost_chip_button(
            "90d",
            hi.window_days == 90,
            DesktopMessage::SubmitHistoryQuery(90),
            theme,
        ),
        ghost_chip_button(
            "180d",
            hi.window_days == 180,
            DesktopMessage::SubmitHistoryQuery(180),
            theme,
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    // Determinate fraction backfill bar (`hpm.history.fraction-progress`)
    let total = hi.backfill_total.max(1);
    let ratio = u64::from(hi.backfill_completed.min(total)).saturating_mul(1000) / u64::from(total);
    let fill_part = u16::try_from(ratio.clamp(1, 1000)).unwrap_or(1000);
    let rem_part = 1000_u16.saturating_sub(fill_part);
    let fill_c = to_iced(p.lagoon_mark);
    let track_bg = to_iced(p.well);
    let track_border = to_iced(p.line_hair);

    let prog_inner: Element<'a, DesktopMessage> = if rem_part == 0 {
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(fill_c)),
                border: Border {
                    radius: radius::PILL.into(),
                    ..Border::default()
                },
                ..container::Style::default()
            })
            .into()
    } else {
        row![
            container(text(""))
                .width(Length::FillPortion(fill_part))
                .height(Length::Fill)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(fill_c)),
                    border: Border {
                        radius: radius::PILL.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                }),
            container(text(""))
                .width(Length::FillPortion(rem_part))
                .height(Length::Fill),
        ]
        .height(Length::Fill)
        .into()
    };

    let progress = column![
        row![
            text(format!(
                "Checkpoints {}/{} · TWR {} · MWR {}",
                hi.backfill_completed, hi.backfill_total, hi.twr_display, hi.mwr_display
            ))
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .color(ink_c),
            container(text("")).width(Length::Fill),
            text(format!("Wallet {}", hi.queried_address))
                .size(theme.type_scale.axis_tick_px)
                .font(font_mono())
                .color(ink3_c),
        ],
        container(prog_inner)
            .width(Length::Fill)
            .height(Length::Fixed(7.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(track_bg)),
                border: Border {
                    color: track_border,
                    width: 1.0,
                    radius: radius::PILL.into(),
                },
                ..container::Style::default()
            }),
    ]
    .spacing(6);

    // Normalize raw checkpoint amounts strictly in integer arithmetic (`0..=10_000`)
    let mut min_v = i128::MAX;
    let mut max_v = i128::MIN;
    for pt in &hi.points {
        if let Some(m) = pt.mark_raw {
            min_v = min_v.min(m);
            max_v = max_v.max(m);
        }
        if let Some(r) = pt.realizable_raw {
            min_v = min_v.min(r);
            max_v = max_v.max(r);
        }
    }
    let span = if max_v > min_v { max_v - min_v } else { 1 };
    let norm = |opt: Option<i128>| -> Option<u32> {
        opt.map(|v| {
            let num = (v - min_v).saturating_mul(8_000) / span;
            u32::try_from((num + 1_000).clamp(500, 9_500)).unwrap_or(5_000)
        })
    };
    let last_idx = hi.points.len().saturating_sub(1);
    let chart_points: Vec<HistoryChartPoint> = hi
        .points
        .iter()
        .enumerate()
        .map(|(i, pt)| HistoryChartPoint {
            label: pt.date_label.get(5..).unwrap_or(&pt.date_label).to_owned(),
            mark_scaled: norm(pt.mark_raw),
            realizable_scaled: norm(pt.realizable_raw),
            gap_bps: pt.exit_gap_bps,
            pinned: i == last_idx && pt.realizable_raw.is_some(),
        })
        .collect();

    let curve = equity_curve_canvas(&chart_points, theme);
    let gap_strip = exit_gap_strip_canvas(&chart_points, theme);

    // Pinned checkpoint audit table
    let mut rows = column![
        text("Pinned Block Checkpoints (unpriced gaps preserved without interpolation)")
            .size(theme.type_scale.title_px)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
    ]
    .spacing(2);
    for pt in &hi.points {
        let gap_txt = pt
            .exit_gap_bps
            .map_or_else(|| "— unpriced".to_owned(), |b| format!("{b} bps"));
        rows = rows
            .push(
                container(
                    row![
                        text(pt.date_label.clone())
                            .size(theme.type_scale.hash_px)
                            .font(font_mono())
                            .color(ink2_c)
                            .width(Length::Fixed(110.0)),
                        text(pt.mark_display.clone())
                            .size(theme.type_scale.hash_px)
                            .font(font_mono())
                            .color(ink_c)
                            .width(Length::FillPortion(2)),
                        text(pt.realizable_display.clone())
                            .size(theme.type_scale.hash_px)
                            .font(font_mono())
                            .color(ink_c)
                            .width(Length::FillPortion(2)),
                        text(gap_txt)
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(if pt.exit_gap_bps.is_none() {
                                ink3_c
                            } else {
                                ink2_c
                            })
                            .width(Length::Fixed(96.0)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([6, 2]),
            )
            .push(section_rule(theme));
    }

    column![
        sub_bar,
        header,
        page_body(
            column![
                addr_bar,
                progress,
                column![
                    row![
                        text("Equity Curve · dashed = Firn mark · solid = Ice realizable")
                            .size(theme.type_scale.label_px)
                            .font(font_sans())
                            .color(ink2_c),
                        container(text("")).width(Length::Fill),
                        text("Aligned Exit-Gap strip below (never dual y-axis)")
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(ink3_c),
                    ],
                    curve,
                    gap_strip,
                ]
                .spacing(4),
                rows,
            ]
            .spacing(16)
            .width(Length::Fill)
            .into(),
        ),
    ]
    .width(Length::Fill)
    .into()
}
