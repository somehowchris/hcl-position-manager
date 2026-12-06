//! Route 5: **Historical Analytics** (`ADR-010` arbitrary wallet, `SPEC-16 §5.3 #6`).
//!
//! Reconstructs any arbitrary EVM wallet strictly via local `erpc` (zero third-party indexers):
//! - Determinate fraction backfill progress bar (`completed / total`)
//! - Dashed accounting mark vs solid realizable exit equity curve with honest `Unpriced` breaks
//! - Directly aligned bottom `bps` Exit-Gap strip (NEVER dual y-axis!).

use hpm_app_core::{
    HistoryPointView, Locale, PrivacyMode, REDACTED_MASK, Route, format_grouped_u128,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::charts::{EquityYAxisLabels, equity_curve_canvas_labeled};
use hpm_desktop_ui::{
    BadgeTone, HistoryChartPoint, exit_gap_strip_canvas, font_mono, font_sans, font_sans_medium,
    glacier_input_style, status_badge, to_iced,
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

    let locale = app.snapshot.shell.locale;
    let privacy = app.snapshot.shell.privacy;
    let sub_bar = dark_sub_bar(
        &[
            ("Fleet", false, DesktopMessage::Navigate(Route::Fleet)),
            ("Strata", false, DesktopMessage::Navigate(Route::Strata)),
            ("History", true, DesktopMessage::Navigate(Route::History)),
        ],
        theme,
    );

    let header = operate_hero_band(
        "History",
        format!(
            "Arbitrary-wallet RPC reconstruction · pin {}",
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

    let active_window_days = effective_loaded_window_days(&hi.points, hi.window_days);
    let addr_bar = row![
        text_input("0x… any EVM address", &app.history_address_input)
            .on_input(DesktopMessage::HistoryAddressChanged)
            .on_submit(DesktopMessage::SubmitHistoryQuery(active_window_days))
            .padding([8, 12])
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .style(glacier_input_style(theme))
            .width(Length::Fill),
        ghost_chip_button(
            "7d",
            active_window_days == 7,
            DesktopMessage::SubmitHistoryQuery(7),
            theme,
        ),
        ghost_chip_button(
            "30d",
            active_window_days == 30,
            DesktopMessage::SubmitHistoryQuery(30),
            theme,
        ),
        ghost_chip_button(
            "90d",
            active_window_days == 90,
            DesktopMessage::SubmitHistoryQuery(90),
            theme,
        ),
        ghost_chip_button(
            "180d",
            active_window_days == 180,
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

    // Compute real integer USDC Y-axis domain & normalize checkpoints strictly in integer math
    let (axis_domain, y_axis_labels) = compute_equity_axis(&hi.points, locale, privacy);
    let norm = |opt: Option<i128>| -> Option<u32> {
        let (axis_min, axis_max) = axis_domain?;
        let span = axis_max.saturating_sub(axis_min).max(1);
        opt.map(|v| {
            let clamped = v.clamp(axis_min, axis_max);
            let num = clamped.saturating_sub(axis_min).saturating_mul(10_000) / span;
            u32::try_from(num.clamp(0, 10_000)).unwrap_or(5_000)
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

    let curve = equity_curve_canvas_labeled(&chart_points, y_axis_labels, theme);
    let gap_strip = exit_gap_strip_canvas(&chart_points, theme);

    // Pinned checkpoint audit table with crisp aligned column headers
    let mut rows = column![
        text("Pinned Block Checkpoints (unpriced gaps preserved without interpolation)")
            .size(theme.type_scale.title_px)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
        container(
            row![
                text("Checkpoint")
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::Fixed(116.0)),
                text("Mark (USDC)")
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::FillPortion(2)),
                text("Realizable (USDC)")
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::FillPortion(2)),
                text("Exit gap")
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::Fixed(96.0)),
                text("Status")
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::Fixed(112.0)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding([7, 4]),
        section_rule(theme),
    ]
    .spacing(0);
    for pt in &hi.points {
        let is_priced = pt.mark_raw.is_some() && pt.realizable_raw.is_some();
        let gap_txt = pt.exit_gap_bps.map_or_else(
            || "—".to_owned(),
            |b| format!("{} bps", format_grouped_u128(u128::from(b), locale)),
        );
        let status_el = if is_priced {
            status_badge(GlacierSymbol::Succeeded, "Priced", BadgeTone::Lagoon, theme)
        } else {
            status_badge(
                GlacierSymbol::Incomplete,
                "Unpriced",
                BadgeTone::Neutral,
                theme,
            )
        };
        rows = rows
            .push(
                container(
                    row![
                        text(pt.date_label.clone())
                            .size(theme.type_scale.hash_px)
                            .font(font_mono())
                            .color(ink2_c)
                            .width(Length::Fixed(116.0)),
                        text(pt.mark_display.clone())
                            .size(theme.type_scale.hash_px)
                            .font(font_mono())
                            .color(if is_priced { ink_c } else { ink3_c })
                            .width(Length::FillPortion(2)),
                        text(pt.realizable_display.clone())
                            .size(theme.type_scale.hash_px)
                            .font(font_mono())
                            .color(if is_priced { ink_c } else { ink3_c })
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
                        container(status_el).width(Length::Fixed(112.0)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([6, 4]),
            )
            .push(section_rule(theme));
    }

    column![
        sub_bar,
        header,
        page_body(
            container(
                column![
                    addr_bar,
                    progress,
                    column![
                        row![
                            text(
                                "Equity Curve (USDC) · dashed = Firn mark · solid = Ice realizable"
                            )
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

/// Selects the range chip matching the actual loaded checkpoint span so a 7-day sample highlights
/// `"7d"` instead of misrepresenting itself as `"90d"`.
fn effective_loaded_window_days(points: &[HistoryPointView], requested_window_days: u16) -> u16 {
    if points.is_empty() {
        return requested_window_days;
    }
    if points.len() <= 10 {
        return 7;
    }
    let min_ts = points.iter().map(|pt| pt.timestamp_unix_ms).min();
    let max_ts = points.iter().map(|pt| pt.timestamp_unix_ms).max();
    if let (Some(lo), Some(hi)) = (min_ts, max_ts) {
        let span_days = hi.saturating_sub(lo) / 86_400_000;
        if span_days <= 10 {
            return 7;
        }
        if span_days <= 35 {
            return 30;
        }
        if span_days <= 100 {
            return 90;
        }
    }
    requested_window_days
}

/// Computes the padded integer `(axis_min, axis_max)` domain and formatted USDC Y-axis labels.
fn compute_equity_axis(
    points: &[HistoryPointView],
    locale: Locale,
    privacy: PrivacyMode,
) -> (Option<(i128, i128)>, EquityYAxisLabels) {
    let mut min_v = i128::MAX;
    let mut max_v = i128::MIN;
    for pt in points {
        if let Some(m) = pt.mark_raw {
            min_v = min_v.min(m);
            max_v = max_v.max(m);
        }
        if let Some(r) = pt.realizable_raw {
            min_v = min_v.min(r);
            max_v = max_v.max(r);
        }
    }
    if min_v > max_v {
        return (
            None,
            EquityYAxisLabels {
                max_label: "— USDC".to_owned(),
                mid_label: "—".to_owned(),
                min_label: "—".to_owned(),
            },
        );
    }

    let raw_span = max_v.saturating_sub(min_v);
    let pad = if raw_span == 0 {
        i128::try_from((min_v.unsigned_abs() / 20).max(1_000_000)).unwrap_or(1_000_000)
    } else {
        (raw_span / 10).max(1_000_000)
    };
    let axis_min = if min_v >= 0 {
        min_v.saturating_sub(pad).max(0)
    } else {
        min_v.saturating_sub(pad)
    };
    let axis_max = max_v.saturating_add(pad);
    let axis_mid = axis_min.saturating_add(axis_max.saturating_sub(axis_min) / 2);

    let labels = if privacy == PrivacyMode::Redacted {
        EquityYAxisLabels {
            max_label: format!("{REDACTED_MASK} USDC"),
            mid_label: REDACTED_MASK.to_owned(),
            min_label: REDACTED_MASK.to_owned(),
        }
    } else {
        let lo_c = format_compact_usdc(axis_min, locale);
        let mid_c = format_compact_usdc(axis_mid, locale);
        let hi_c = format_compact_usdc(axis_max, locale);
        if lo_c == hi_c {
            EquityYAxisLabels {
                max_label: format!("{} USDC", format_whole_usdc(axis_max, locale)),
                mid_label: format_whole_usdc(axis_mid, locale),
                min_label: format_whole_usdc(axis_min, locale),
            }
        } else {
            EquityYAxisLabels {
                max_label: format!("{hi_c} USDC"),
                mid_label: mid_c,
                min_label: lo_c,
            }
        }
    };

    (Some((axis_min, axis_max)), labels)
}

fn format_whole_usdc(raw: i128, locale: Locale) -> String {
    let sign = if raw < 0 { "\u{2212}" } else { "" };
    let whole = raw.unsigned_abs().saturating_add(500_000) / 1_000_000;
    format!("{sign}{}", format_grouped_u128(whole, locale))
}

fn format_compact_usdc(raw: i128, locale: Locale) -> String {
    let sign = if raw < 0 { "\u{2212}" } else { "" };
    let whole = raw.unsigned_abs() / 1_000_000;
    if whole >= 1_000_000_000 {
        let tenths = whole.saturating_add(50_000_000) / 100_000_000;
        if tenths.is_multiple_of(10) {
            format!("{sign}{}B", tenths / 10)
        } else {
            format!("{sign}{}.{}B", tenths / 10, tenths % 10)
        }
    } else if whole >= 1_000_000 {
        let tenths = whole.saturating_add(50_000) / 100_000;
        if tenths.is_multiple_of(10) {
            format!("{sign}{}M", tenths / 10)
        } else {
            format!("{sign}{}.{}M", tenths / 10, tenths % 10)
        }
    } else if whole >= 100_000 {
        let k = whole.saturating_add(500) / 1_000;
        format!("{sign}{}k", format_grouped_u128(k, locale))
    } else if whole >= 10_000 {
        let tenths = whole.saturating_add(50) / 100;
        if tenths.is_multiple_of(10) {
            format!("{sign}{}k", tenths / 10)
        } else {
            format!("{sign}{}.{}k", tenths / 10, tenths % 10)
        }
    } else {
        format!("{sign}{}", format_grouped_u128(whole, locale))
    }
}

#[cfg(test)]
mod tests {
    use hpm_app_core::{AppCore, Locale, PrivacyMode, TestHarnessConfig};

    use super::{compute_equity_axis, effective_loaded_window_days};

    #[test]
    fn demo_history_highlights_7d_and_formats_real_usdc_axis() {
        let core = AppCore::with_fixture_demo(TestHarnessConfig::default());
        let hi = &core.snapshot().history;
        assert_eq!(effective_loaded_window_days(&hi.points, hi.window_days), 7);

        let (domain, labels) = compute_equity_axis(&hi.points, Locale::EnUs, PrivacyMode::Visible);
        assert!(domain.is_some());
        assert!(labels.max_label.ends_with("k USDC"));
        assert_ne!(labels.min_label, "0");
        assert_ne!(labels.max_label, "100");
        assert_ne!(labels.min_label, labels.mid_label);

        let (_dom, redacted) = compute_equity_axis(&hi.points, Locale::EnUs, PrivacyMode::Redacted);
        assert_eq!(redacted.min_label, "\u{2022}\u{2022}\u{2022}\u{2022}");
        assert_eq!(redacted.max_label, "\u{2022}\u{2022}\u{2022}\u{2022} USDC");
    }
}
