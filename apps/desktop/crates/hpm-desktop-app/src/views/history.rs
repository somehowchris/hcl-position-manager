//! Route 5: **Historical Analytics** (`ADR-010` arbitrary wallet, `SPEC-16 §5.3 #6`).
//!
//! Reconstructs any arbitrary EVM wallet strictly via local `erpc` (zero third-party indexers):
//! - Determinate fraction backfill progress bar (`completed / total`)
//! - Dashed accounting mark vs solid realizable exit equity curve with honest `Unpriced` breaks
//! - Directly aligned bottom `bps` Exit-Gap strip (NEVER dual y-axis!).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use hpm_app_core::{
    HistoryPointView, HistoryQueryStatus, Locale, PrivacyMode, REDACTED_MASK, Route,
    format_grouped_u128,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::charts::EquityYAxisLabels;
use hpm_desktop_ui::{
    BadgeTone, HistoryChartPoint, SharedHistorySeries, equity_curve_canvas_shared,
    exit_gap_strip_canvas_shared, font_mono, font_sans, font_sans_medium, glacier_input_style,
    status_badge, to_iced,
};
use iced::widget::{Id, button, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Background, Border, Element, Length};
use parking_lot::Mutex;

use crate::store::{
    DesktopMessage, HISTORY_SCROLL_ID, HpmDesktopApp, VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX,
    VIRTUALIZE_TABLE_THRESHOLD, compute_virtual_window, history_virtual_row_metrics,
};
use crate::views::{
    dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, operate_hero_band, page_body,
    section_rule,
};

/// Maximum per-instance cached History chart projections retained process-wide.
const MAX_TRACKED_HISTORY_CACHES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
struct HistoryPointSig {
    timestamp_unix_ms: u64,
    mark_raw: Option<i128>,
    realizable_raw: Option<i128>,
    exit_gap_bps: Option<u32>,
    date_label: String,
}

impl HistoryPointSig {
    fn from_point(pt: &HistoryPointView) -> Self {
        Self {
            timestamp_unix_ms: pt.timestamp_unix_ms,
            mark_raw: pt.mark_raw,
            realizable_raw: pt.realizable_raw,
            exit_gap_bps: pt.exit_gap_bps,
            date_label: pt.date_label.clone(),
        }
    }

    fn matches(&self, pt: &HistoryPointView) -> bool {
        self.timestamp_unix_ms == pt.timestamp_unix_ms
            && self.mark_raw == pt.mark_raw
            && self.realizable_raw == pt.realizable_raw
            && self.exit_gap_bps == pt.exit_gap_bps
            && self.date_label == pt.date_label
    }
}

fn history_sig_matches(sig: Option<&HistoryPointSig>, pt: Option<&HistoryPointView>) -> bool {
    match (sig, pt) {
        (Some(s), Some(p)) => s.matches(p),
        (None, None) => true,
        _ => false,
    }
}

struct CachedHistoryChart {
    history_rev: u64,
    points_ptr: usize,
    points_len: usize,
    window_days: u16,
    locale: Locale,
    privacy: PrivacyMode,
    snapshot_pin_label: String,
    completed_address: Option<String>,
    first_sig: Option<HistoryPointSig>,
    mid_sig: Option<HistoryPointSig>,
    last_sig: Option<HistoryPointSig>,
    effective_window_days: u16,
    axis_domain: Option<(i128, i128)>,
    y_axis_labels: EquityYAxisLabels,
    series: Arc<SharedHistorySeries>,
}

static HISTORY_CHART_CACHES: OnceLock<Mutex<HashMap<usize, CachedHistoryChart>>> = OnceLock::new();

fn history_chart_cache_store() -> &'static Mutex<HashMap<usize, CachedHistoryChart>> {
    HISTORY_CHART_CACHES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[inline]
const fn window_days_from_span(
    len: usize,
    min_ts: u64,
    max_ts: u64,
    requested_window_days: u16,
) -> u16 {
    if len == 0 {
        return requested_window_days;
    }
    if len <= 10 {
        return 7;
    }
    let span_days = max_ts.saturating_sub(min_ts) / 86_400_000;
    if span_days <= 10 {
        7
    } else if span_days <= 35 {
        30
    } else if span_days <= 100 {
        90
    } else {
        requested_window_days
    }
}

#[inline]
fn axis_domain_from_bounds(min_v: i128, max_v: i128) -> Option<(i128, i128)> {
    if min_v > max_v {
        return None;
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
    Some((axis_min, axis_max))
}

#[inline]
fn normalize_value(opt: Option<i128>, axis_domain: Option<(i128, i128)>) -> Option<u32> {
    let (axis_min, axis_max) = axis_domain?;
    let span = axis_max.saturating_sub(axis_min).max(1);
    opt.map(|v| {
        let clamped = v.clamp(axis_min, axis_max);
        let delta = clamped.saturating_sub(axis_min);
        if let (Ok(d64), Ok(s64)) = (u64::try_from(delta), u64::try_from(span))
            && let Some(num64) = d64.checked_mul(10_000)
        {
            return u32::try_from((num64 / s64).min(10_000)).unwrap_or(5_000);
        }
        let num = delta.saturating_mul(10_000) / span;
        u32::try_from(num.clamp(0, 10_000)).unwrap_or(5_000)
    })
}

/// Division-free exact check for `normalize_value(opt, axis_domain) == cached`.
#[inline]
fn normalized_matches(
    opt: Option<i128>,
    cached: Option<u32>,
    axis_domain: Option<(i128, i128)>,
    span_u128: u128,
) -> bool {
    const SAFE_SPAN_LIMIT: u128 = 10_000_000_000_000_000_000_000_000_000_000_u128;
    match (opt, cached, axis_domain) {
        (Some(v), Some(s), Some((axis_min, axis_max)))
            if s <= 10_000 && span_u128 <= SAFE_SPAN_LIMIT =>
        {
            let clamped = v.clamp(axis_min, axis_max);
            let num = clamped.abs_diff(axis_min).wrapping_mul(10_000);
            let lo = u128::from(s).wrapping_mul(span_u128);
            let hi = u128::from(s.saturating_add(1)).wrapping_mul(span_u128);
            num >= lo && num < hi
        }
        (None, None, _) | (_, None, None) => true,
        _ => normalize_value(opt, axis_domain) == cached,
    }
}

/// Zero-allocation single-pass verification that a cached [`SharedHistorySeries`] and its
/// derived `(effective_window_days, axis_domain)` remain bit-exact against `points`.
fn cached_series_matches_points(
    series: &SharedHistorySeries,
    points: &[HistoryPointView],
    requested_window_days: u16,
    expected_window_days: u16,
    expected_domain: Option<(i128, i128)>,
) -> bool {
    let cached_pts = series.points();
    if cached_pts.len() != points.len() {
        return false;
    }
    let span_u128 = expected_domain.map_or(1, |(lo, hi)| hi.abs_diff(lo).max(1));
    let last_idx = points.len().saturating_sub(1);
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;
    let mut min_v = i128::MAX;
    let mut max_v = i128::MIN;

    for (i, (pt, cp)) in points.iter().zip(cached_pts.iter()).enumerate() {
        min_ts = min_ts.min(pt.timestamp_unix_ms);
        max_ts = max_ts.max(pt.timestamp_unix_ms);
        if let Some(m) = pt.mark_raw {
            min_v = min_v.min(m);
            max_v = max_v.max(m);
        }
        if let Some(r) = pt.realizable_raw {
            min_v = min_v.min(r);
            max_v = max_v.max(r);
        }
        let expected_label = pt.date_label.get(5..).unwrap_or(&pt.date_label);
        let expected_pinned = i == last_idx && pt.realizable_raw.is_some();
        if cp.gap_bps != pt.exit_gap_bps
            || cp.pinned != expected_pinned
            || cp.label != expected_label
            || !normalized_matches(pt.mark_raw, cp.mark_scaled, expected_domain, span_u128)
            || !normalized_matches(
                pt.realizable_raw,
                cp.realizable_scaled,
                expected_domain,
                span_u128,
            )
        {
            return false;
        }
    }

    let derived_window = window_days_from_span(points.len(), min_ts, max_ts, requested_window_days);
    let derived_domain = axis_domain_from_bounds(min_v, max_v);
    derived_window == expected_window_days && derived_domain == expected_domain
}

fn build_history_chart_projection_with_domain(
    points: &[HistoryPointView],
    requested_window_days: u16,
    locale: Locale,
    privacy: PrivacyMode,
) -> (
    u16,
    Option<(i128, i128)>,
    EquityYAxisLabels,
    Arc<SharedHistorySeries>,
) {
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;
    let mut min_v = i128::MAX;
    let mut max_v = i128::MIN;
    for pt in points {
        min_ts = min_ts.min(pt.timestamp_unix_ms);
        max_ts = max_ts.max(pt.timestamp_unix_ms);
        if let Some(m) = pt.mark_raw {
            min_v = min_v.min(m);
            max_v = max_v.max(m);
        }
        if let Some(r) = pt.realizable_raw {
            min_v = min_v.min(r);
            max_v = max_v.max(r);
        }
    }
    let active_window_days =
        window_days_from_span(points.len(), min_ts, max_ts, requested_window_days);
    let axis_domain = axis_domain_from_bounds(min_v, max_v);
    let y_axis_labels = format_equity_axis_labels(axis_domain, locale, privacy);
    let last_idx = points.len().saturating_sub(1);
    let chart_points: Vec<HistoryChartPoint> = points
        .iter()
        .enumerate()
        .map(|(i, pt)| HistoryChartPoint {
            label: pt.date_label.get(5..).unwrap_or(&pt.date_label).to_owned(),
            mark_scaled: normalize_value(pt.mark_raw, axis_domain),
            realizable_scaled: normalize_value(pt.realizable_raw, axis_domain),
            gap_bps: pt.exit_gap_bps,
            pinned: i == last_idx && pt.realizable_raw.is_some(),
        })
        .collect();
    (
        active_window_days,
        axis_domain,
        y_axis_labels,
        Arc::new(SharedHistorySeries::from_points(chart_points)),
    )
}

#[cfg(test)]
fn build_history_chart_projection(
    points: &[HistoryPointView],
    requested_window_days: u16,
    locale: Locale,
    privacy: PrivacyMode,
) -> (u16, EquityYAxisLabels, Arc<SharedHistorySeries>) {
    let (win, _dom, labels, series) =
        build_history_chart_projection_with_domain(points, requested_window_days, locale, privacy);
    (win, labels, series)
}

fn cached_history_chart_projection(
    app: &HpmDesktopApp,
    locale: Locale,
    privacy: PrivacyMode,
) -> (u16, EquityYAxisLabels, Arc<SharedHistorySeries>) {
    let hi = &app.snapshot.history;
    let history_rev = app.snapshot.slice_revs.history_rev;
    let points_ptr = hi.points.as_ptr().addr();
    let points_len = hi.points.len();
    let first_pt = hi.points.first();
    let mid_pt = hi.points.get(points_len / 2);
    let last_pt = hi.points.last();
    let key = Arc::as_ptr(&app.core).addr();

    {
        let mut map = history_chart_cache_store().lock();
        if let Some(entry) = map.get_mut(&key)
            && entry.points_len == points_len
            && entry.window_days == hi.window_days
            && entry.locale == locale
            && entry.privacy == privacy
            && entry.snapshot_pin_label == hi.snapshot_pin_label
            && entry.completed_address == hi.completed_address
            && history_sig_matches(entry.first_sig.as_ref(), first_pt)
            && history_sig_matches(entry.mid_sig.as_ref(), mid_pt)
            && history_sig_matches(entry.last_sig.as_ref(), last_pt)
        {
            if entry.history_rev == history_rev && entry.points_ptr == points_ptr {
                return (
                    entry.effective_window_days,
                    entry.y_axis_labels.clone(),
                    Arc::clone(&entry.series),
                );
            }
            if cached_series_matches_points(
                &entry.series,
                &hi.points,
                hi.window_days,
                entry.effective_window_days,
                entry.axis_domain,
            ) {
                entry.history_rev = history_rev;
                entry.points_ptr = points_ptr;
                return (
                    entry.effective_window_days,
                    entry.y_axis_labels.clone(),
                    Arc::clone(&entry.series),
                );
            }
        }
    }

    let (effective_window_days, axis_domain, y_axis_labels, series) =
        build_history_chart_projection_with_domain(&hi.points, hi.window_days, locale, privacy);

    let mut map = history_chart_cache_store().lock();
    if map.len() >= MAX_TRACKED_HISTORY_CACHES && !map.contains_key(&key) {
        map.clear();
    }
    let _ = map.insert(
        key,
        CachedHistoryChart {
            history_rev,
            points_ptr,
            points_len,
            window_days: hi.window_days,
            locale,
            privacy,
            snapshot_pin_label: hi.snapshot_pin_label.clone(),
            completed_address: hi.completed_address.clone(),
            first_sig: first_pt.map(HistoryPointSig::from_point),
            mid_sig: mid_pt.map(HistoryPointSig::from_point),
            last_sig: last_pt.map(HistoryPointSig::from_point),
            effective_window_days,
            axis_domain,
            y_axis_labels: y_axis_labels.clone(),
            series: Arc::clone(&series),
        },
    );
    (effective_window_days, y_axis_labels, series)
}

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

    let export_unlocked = hi.query_status == HistoryQueryStatus::Loaded
        && hi.export_ready
        && hi.completed_address.is_some();

    let mut header_badges = row![].spacing(8).align_y(Alignment::Center);
    if hi.is_fixture_data {
        header_badges = header_badges.push(status_badge(
            GlacierSymbol::Incomplete,
            "Offline demo data",
            BadgeTone::Saffron,
            theme,
        ));
    }
    let (status_sym, status_lbl, status_tone) = match &hi.query_status {
        HistoryQueryStatus::Idle => (GlacierSymbol::Queued, "Enter 0x wallet", BadgeTone::Neutral),
        HistoryQueryStatus::Loading => (GlacierSymbol::Live, "Querying RPC…", BadgeTone::Signal),
        HistoryQueryStatus::Loaded if export_unlocked => (
            GlacierSymbol::Succeeded,
            "CSV/JSON ready",
            BadgeTone::Lagoon,
        ),
        HistoryQueryStatus::Loaded => (
            GlacierSymbol::Incomplete,
            "Backfill partial",
            BadgeTone::Saffron,
        ),
        HistoryQueryStatus::Error { .. } => {
            (GlacierSymbol::Critical, "Query error", BadgeTone::Critical)
        }
    };
    header_badges = header_badges.push(status_badge(status_sym, status_lbl, status_tone, theme));

    let header = operate_hero_band(
        "History",
        format!(
            "Arbitrary-wallet RPC reconstruction · pin {}",
            hi.snapshot_pin_label
        ),
        Some(header_badges.into()),
        theme,
    );

    let (active_window_days, y_axis_labels, shared_series) =
        cached_history_chart_projection(app, locale, privacy);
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
            "Query",
            false,
            DesktopMessage::SubmitHistoryQuery(active_window_days),
            theme,
        ),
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
        ghost_chip_button_opt(
            "Export CSV",
            false,
            export_unlocked.then_some(DesktopMessage::ExportHistoryCsv),
            theme,
        ),
        ghost_chip_button_opt(
            "Export JSON",
            false,
            export_unlocked.then_some(DesktopMessage::ExportHistoryJson),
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

    let wallet_display = if privacy == PrivacyMode::Redacted {
        REDACTED_MASK.to_owned()
    } else if let Some(done_addr) = hi.completed_address.as_deref() {
        if hi.is_fixture_data {
            format!("{done_addr} (offline demo)")
        } else {
            done_addr.to_owned()
        }
    } else if !hi.queried_address.trim().is_empty() {
        format!("{} (pending)", hi.queried_address)
    } else {
        "none".to_owned()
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
            text(format!("Wallet {wallet_display}"))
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

    let status_callout: Option<Element<'a, DesktopMessage>> = match &hi.query_status {
        HistoryQueryStatus::Error { detail } => {
            let err_bg = to_iced(p.garnet_wash);
            let err_ink = to_iced(p.garnet_ink);
            Some(
                container(
                    row![
                        status_badge(
                            GlacierSymbol::Critical,
                            "Invalid or failed query",
                            BadgeTone::Critical,
                            theme
                        ),
                        text(detail.as_str())
                            .size(12.5)
                            .font(font_sans_medium())
                            .color(err_ink)
                            .width(Length::Fill),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([10, 14])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(err_bg)),
                    border: Border {
                        color: err_ink,
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..container::Style::default()
                })
                .into(),
            )
        }
        HistoryQueryStatus::Loading => {
            let wash = to_iced(p.signal_wash);
            let sig = to_iced(p.signal_ink);
            Some(
                container(
                    row![
                        status_badge(GlacierSymbol::Live, "Backfilling via local RPC", BadgeTone::Signal, theme),
                        text("Stale checkpoints cleared. Awaiting pinned historical valuation from local hpm serve.")
                            .size(12.5)
                            .font(font_sans())
                            .color(ink_c)
                            .width(Length::Fill),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([10, 14])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(wash)),
                    border: Border {
                        color: sig,
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..container::Style::default()
                })
                .into(),
            )
        }
        HistoryQueryStatus::Idle if hi.points.is_empty() => {
            let well_bg = to_iced(p.well);
            Some(
                container(
                    text("Enter any 40-hex EVM address (0x…) above to reconstruct Mark vs Realizable Exit history strictly through your local RPC node.")
                        .size(12.5)
                        .font(font_sans())
                        .color(ink2_c),
                )
                .width(Length::Fill)
                .padding([10, 14])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(well_bg)),
                    border: Border {
                        color: track_border,
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..container::Style::default()
                })
                .into(),
            )
        }
        _ => None,
    };

    // Share the pre-hashed `Arc<SharedHistorySeries>` across both aligned canvases in `O(1)`
    let curve = equity_curve_canvas_shared(Arc::clone(&shared_series), y_axis_labels, theme);
    let gap_strip = exit_gap_strip_canvas_shared(shared_series, theme);

    // Pinned checkpoint audit table with crisp aligned column headers.
    // Tables with `<= 80` checkpoints render directly (identical to small fixtures & headless
    // snapshots); larger series use scroll-windowed virtualization (`120 Hz` budget).
    let total_points = hi.points.len();
    let virtualized = total_points > VIRTUALIZE_TABLE_THRESHOLD;
    let (row_slot_h, row_stride) = history_virtual_row_metrics(theme);
    let col_scale = if virtualized && theme.type_scale.preset.requires_vertical_reflow() {
        theme.type_scale.preset.multiplier()
    } else {
        1.0
    };
    let date_col_w = (116.0 * col_scale).ceil();
    let gap_col_w = (96.0 * col_scale).ceil();
    let status_col_w = (112.0 * col_scale).ceil();
    let (win_start, win_end, top_spacer_px, bottom_spacer_px) = if virtualized {
        compute_virtual_window(
            total_points,
            app.history_scroll_y,
            app.history_viewport_height,
            row_stride,
        )
    } else {
        (0, total_points, 0.0, 0.0)
    };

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
                    .width(Length::Fixed(date_col_w)),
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
                    .width(Length::Fixed(gap_col_w)),
                text("Status")
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(ink2_c)
                    .width(Length::Fixed(status_col_w)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding([7, 4]),
        section_rule(theme),
    ]
    .spacing(0);
    let sel_wash = to_iced(p.signal_wash).scale_alpha(0.55);
    let well_hover = to_iced(p.well).scale_alpha(0.55);

    let mut rows_body = column![].spacing(0);
    if virtualized && top_spacer_px > 0.0 {
        rows_body = rows_body.push(
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(top_spacer_px)),
        );
    }

    for (offset, pt) in hi
        .points
        .get(win_start..win_end)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        let idx = win_start.saturating_add(offset);
        let is_selected = hi.selected_point_index == Some(idx);
        let is_priced = pt.mark_raw.is_some() && pt.realizable_raw.is_some();
        let gap_txt: Cow<'static, str> = pt.exit_gap_bps.map_or(Cow::Borrowed("—"), |b| {
            Cow::Owned(format!(
                "{} bps",
                format_grouped_u128(u128::from(b), locale)
            ))
        });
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
        let mut row_content = row![
            text(pt.date_label.as_str())
                .size(theme.type_scale.hash_px)
                .font(font_mono())
                .color(ink2_c)
                .width(Length::Fixed(date_col_w)),
            text(pt.mark_display.as_str())
                .size(theme.type_scale.hash_px)
                .font(font_mono())
                .color(if is_priced { ink_c } else { ink3_c })
                .width(Length::FillPortion(2)),
            text(pt.realizable_display.as_str())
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
                .width(Length::Fixed(gap_col_w)),
            container(status_el).width(Length::Fixed(status_col_w)),
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        if virtualized {
            row_content = row_content.height(Length::Fill);
        }

        let mut row_btn = button(row_content)
            .on_press(DesktopMessage::SelectHistoryPoint(Some(idx)))
            .width(Length::Fill)
            .padding([6, 4])
            .style(move |_t, status| {
                let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
                button::Style {
                    background: if is_selected {
                        Some(Background::Color(sel_wash))
                    } else if hov {
                        Some(Background::Color(well_hover))
                    } else {
                        None
                    },
                    text_color: ink_c,
                    border: Border::default(),
                    ..button::Style::default()
                }
            });
        if virtualized {
            row_btn = row_btn.height(Length::Fixed(row_slot_h));
        }

        rows_body = rows_body.push(row_btn).push(section_rule(theme));
    }

    if virtualized && bottom_spacer_px > 0.0 {
        rows_body = rows_body.push(
            container(text(""))
                .width(Length::Fill)
                .height(Length::Fixed(bottom_spacer_px)),
        );
    }

    if virtualized {
        let can_prev = win_start > 0;
        let can_next = win_end < total_points;
        rows = rows
            .push(
                scrollable(rows_body)
                    .id(Id::new(HISTORY_SCROLL_ID))
                    .height(Length::Fixed(VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX))
                    .on_scroll(|vp| DesktopMessage::HistoryScrolled {
                        offset_y: vp.absolute_offset().y,
                        viewport_h: vp.bounds().height,
                    }),
            )
            .push(
                container(
                    row![
                        text(format!(
                            "Showing checkpoints {}–{} of {} total",
                            if total_points == 0 { 0 } else { win_start + 1 },
                            win_end,
                            total_points
                        ))
                        .size(11.2)
                        .font(font_mono())
                        .color(ink3_c),
                        container(text("")).width(Length::Fill),
                        ghost_chip_button_opt(
                            "Prev",
                            false,
                            can_prev.then_some(DesktopMessage::HistoryWindowStep(-24)),
                            theme,
                        ),
                        ghost_chip_button_opt(
                            "Next",
                            false,
                            can_next.then_some(DesktopMessage::HistoryWindowStep(24)),
                            theme,
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([8, 0]),
            );
    } else {
        rows = rows.push(rows_body);
    }

    let mut content_col = column![addr_bar]
        .spacing(16)
        .max_width(1_240.0)
        .width(Length::Fill);
    if let Some(callout) = status_callout {
        content_col = content_col.push(callout);
    }
    content_col = content_col
        .push(progress)
        .push(
            column![
                row![
                    text("Equity Curve (USDC) · dashed = Firn mark · solid = Ice realizable")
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
        )
        .push(rows);

    column![
        sub_bar,
        header,
        page_body(
            container(content_col)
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
#[cfg(test)]
fn effective_loaded_window_days(points: &[HistoryPointView], requested_window_days: u16) -> u16 {
    let mut min_ts = u64::MAX;
    let mut max_ts = 0u64;
    for pt in points {
        min_ts = min_ts.min(pt.timestamp_unix_ms);
        max_ts = max_ts.max(pt.timestamp_unix_ms);
    }
    window_days_from_span(points.len(), min_ts, max_ts, requested_window_days)
}

fn format_equity_axis_labels(
    axis_domain: Option<(i128, i128)>,
    locale: Locale,
    privacy: PrivacyMode,
) -> EquityYAxisLabels {
    let Some((axis_min, axis_max)) = axis_domain else {
        return EquityYAxisLabels {
            max_label: "— USDC".to_owned(),
            mid_label: "—".to_owned(),
            min_label: "—".to_owned(),
        };
    };
    let axis_mid = axis_min.saturating_add(axis_max.saturating_sub(axis_min) / 2);

    if privacy == PrivacyMode::Redacted {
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
    }
}

/// Computes the padded integer `(axis_min, axis_max)` domain and formatted USDC Y-axis labels.
#[cfg(test)]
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
    let domain = axis_domain_from_bounds(min_v, max_v);
    (domain, format_equity_axis_labels(domain, locale, privacy))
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
    use std::sync::Arc;

    use hpm_app_core::{AppCore, Locale, PrivacyMode, TestHarnessConfig};

    use super::{
        build_history_chart_projection, cached_history_chart_projection, compute_equity_axis,
        effective_loaded_window_days,
    };
    use crate::store::HpmDesktopApp;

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

    #[test]
    fn cached_history_chart_reuses_arc_on_hit_and_invalidates_on_mutations() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        assert_ne!(app.snapshot.history.points.len(), 0);

        let (win1, labels1, series1) =
            cached_history_chart_projection(&app, Locale::EnUs, PrivacyMode::Visible);
        let (win2, labels2, series2) =
            cached_history_chart_projection(&app, Locale::EnUs, PrivacyMode::Visible);
        assert_eq!(win1, win2);
        assert_eq!(labels1, labels2);
        assert!(
            Arc::ptr_eq(&series1, &series2),
            "unchanged History slice must hit cache and share Arc<SharedHistorySeries>"
        );

        let (ref_win, ref_labels, ref_series) = build_history_chart_projection(
            &app.snapshot.history.points,
            app.snapshot.history.window_days,
            Locale::EnUs,
            PrivacyMode::Visible,
        );
        assert_eq!(win1, ref_win);
        assert_eq!(labels1, ref_labels);
        assert_eq!(series1.as_ref(), ref_series.as_ref());

        // Privacy toggle must invalidate immediately and match uncached redacted labels.
        let (_, redacted_labels, series_redacted) =
            cached_history_chart_projection(&app, Locale::EnUs, PrivacyMode::Redacted);
        assert!(!Arc::ptr_eq(&series1, &series_redacted));
        assert_eq!(
            redacted_labels.min_label,
            "\u{2022}\u{2022}\u{2022}\u{2022}"
        );

        // Locale change must invalidate immediately.
        let (_, _, series_de) =
            cached_history_chart_projection(&app, Locale::DeCh, PrivacyMode::Visible);
        assert!(!Arc::ptr_eq(&series_redacted, &series_de));

        // Direct in-place mutation of a checkpoint WITHOUT bumping history_rev still self-validates.
        if let Some(first) = app.snapshot.history.points.first_mut() {
            first.mark_raw = first.mark_raw.map(|v| v.saturating_add(50_000_000_000));
        }
        let (_, _, series_mutated) =
            cached_history_chart_projection(&app, Locale::DeCh, PrivacyMode::Visible);
        assert!(!Arc::ptr_eq(&series_de, &series_mutated));
        let (_, expected_labels, expected_series) = build_history_chart_projection(
            &app.snapshot.history.points,
            app.snapshot.history.window_days,
            Locale::DeCh,
            PrivacyMode::Visible,
        );
        assert_eq!(series_mutated.as_ref(), expected_series.as_ref());
        let (_, cached_after, _) =
            cached_history_chart_projection(&app, Locale::DeCh, PrivacyMode::Visible);
        assert_eq!(cached_after, expected_labels);
    }

    #[test]
    fn rev_bump_selection_reuses_series_and_detects_middle_point_mutations() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        app.snapshot.history.window_days = 180;
        let base_ts: u64 = 1_735_000_000_000;
        app.snapshot.history.points = (0..1_024usize)
            .map(|i| {
                let mark = 120_000_000_000_i128
                    .saturating_add(i128::try_from(i).unwrap_or(0).saturating_mul(15_000_000));
                let real = mark.saturating_sub(350_000_000);
                hpm_app_core::HistoryPointView {
                    timestamp_unix_ms: base_ts
                        .saturating_add(u64::try_from(i).unwrap_or(0).saturating_mul(3_600_000)),
                    date_label: format!("2026-01-{:02}", (i % 28) + 1),
                    mark_raw: Some(mark),
                    realizable_raw: Some(real),
                    mark_display: format!("${}.00", mark / 1_000_000),
                    realizable_display: format!("${}.00", real / 1_000_000),
                    exit_gap_bps: Some(u32::try_from(25 + (i % 15)).unwrap_or(25)),
                }
            })
            .collect();

        let (w0, l0, s0) =
            cached_history_chart_projection(&app, Locale::EnUs, PrivacyMode::Visible);

        // Simulate SelectHistoryPoint: rev bumps + Vec reallocation via clone, points unchanged.
        app.snapshot.slice_revs.history_rev = app.snapshot.slice_revs.history_rev.wrapping_add(1);
        app.snapshot.history.selected_point_index = Some(412);
        app.snapshot.history.points = app.snapshot.history.points.clone();
        let (w1, l1, s1) =
            cached_history_chart_projection(&app, Locale::EnUs, PrivacyMode::Visible);
        assert_eq!(w0, w1);
        assert_eq!(l0, l1);
        assert!(
            Arc::ptr_eq(&s0, &s1),
            "rev-bump point selection must reuse cached Arc<SharedHistorySeries>"
        );

        // Middle-index mutation (not first/mid/last sentinel!) on rev bump must invalidate.
        app.snapshot.slice_revs.history_rev = app.snapshot.slice_revs.history_rev.wrapping_add(1);
        if let Some(pt) = app.snapshot.history.points.get_mut(333) {
            pt.mark_raw = pt.mark_raw.map(|v| v.saturating_add(80_000_000_000));
        }
        let (w2, l2, s2) =
            cached_history_chart_projection(&app, Locale::EnUs, PrivacyMode::Visible);
        assert!(!Arc::ptr_eq(&s1, &s2));
        let (ref_w, ref_l, ref_s) = build_history_chart_projection(
            &app.snapshot.history.points,
            app.snapshot.history.window_days,
            Locale::EnUs,
            PrivacyMode::Visible,
        );
        assert_eq!(w2, ref_w);
        assert_eq!(l2, ref_l);
        assert_eq!(s2.as_ref(), ref_s.as_ref());
    }
}
