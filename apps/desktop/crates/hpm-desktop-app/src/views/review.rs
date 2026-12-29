//! Route 1: **Review Desk** (`ui-v3/review-1440.png` parity + Fable 5.2 Round 2 upgrades).
//!
//! Layout grammar:
//! - **Offline (`HTTP 503`):** Dedicated calm `"Offline — Cached snapshot (read-only)"` band
//!   with `"Retry local eRPC"` action, dimmed stale realizable figures (`ink_3`), zero active
//!   6-hex confirmation input, zero conflicting `"Expired"` badge stack, and zero repeated errors.
//! - **Clean verdict:** Full-bleed dark `glacier-field` (`#211120` Light / `#381e31` Dark) ->
//!   centered `"Ready to export."`, scaled subtitle & provenance line (intrinsic dynamic height
//!   for `AX3`+), twin flat `6px`-radius CTAs seated astride the curved horizon crest with real
//!   `720 ms` press-and-hold timing (plus reduced-motion 2-step fallback) -> concentric monolith
//!   horizon artwork -> quiet monochrome protocol provenance strip -> single centered seated
//!   `Unsigned export` focal card flanked by delicate diagonal hairline connector rays +
//!   **The Latch** ring coupled to `hold_to_arm_progress_bps`.
//! - **Caution verdict:** Opaque `surface` band with `1pt` `saffron-ink`-stroked `saffron-mark`
//!   frame, deduplicated calm reasons, inline 6-char plan tail input (NEVER printing the expected
//!   tail beside/above the input!), and `720 ms` Hold-to-Arm `sign_gate_hold_button`.
//! - **Hazard / Expired verdict:** Full-width top-level `2pt` `garnet-ink` **`HazardSlab`**
//!   replacing the panorama, diagonal `garnet-mark` strip, filled critical octagon, loss in
//!   currency before bps, single action button.
//! - **Proceeds & Friction Bridge:** True Unicode minus `−` (`U+2212`) on all non-zero deduction
//!   rows, visual emphasis on `"Unexplained value leak"` when it represents `>= 50%` of the gap
//!   (integer math only, zero monetary floats), and proper singular/plural guard copy.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use hpm_app_core::signing_journal::SigningIntentStatus;
use hpm_app_core::{
    ConnectivityState, FormattedAmount, GuardCheckView, HazardItem, PrivacyMode, ReviewOrigin,
    SignGateState, StatusTone, VerdictKind, abbreviate_hex_id, format_grouped_u128,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, HOLD_TO_ARM_MS, radius};
use hpm_desktop_ui::firn_ice_bar::firn_ice_bar_with_staleness;
use hpm_desktop_ui::sign_gate_button::{
    HoldToArmConfig, illuminated_fingerprint_chars, illuminated_fingerprint_row,
    sign_gate_hold_button_with_auth,
};
use hpm_desktop_ui::verdict_band::{
    HeroHoldAction, offline_review_band, panoramic_clean_hero_hold,
};
use hpm_desktop_ui::{
    BadgeTone, DEFAULT_MANDATE_CAP_BPS, FirnIceProps, HazardAuthority, HazardSlabProps,
    TtlMeterProps, VerdictBandKind, VerdictBandProps, constellation_rays_canvas, font_mono,
    font_sans, font_sans_medium, glacier_input_style, hazard_slab, latch_ring, map_status_tone,
    protocol_provenance_strip, redact_monetary_tokens, status_badge, status_glyph, to_iced,
    ttl_meter, verdict_band,
};
use iced::widget::{button, column, container, row, stack, text, text_input};
use iced::{Alignment, Background, Border, Color, Element, Length, Padding};
use parking_lot::Mutex;

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{ghost_chip_button, ghost_chip_button_opt, section_rule};

const FOCAL_CARD_WIDTH_PX: f32 = 384.0;

/// Maximum `GuardV2` verification rows rendered per frame before viewport windowing activates
/// (`120 Hz` budget). All demo fixtures hold `<= 4` guard checks and render identically.
const REVIEW_GUARDS_WINDOW_SIZE: usize = 12;

/// Maximum deduplicated caution reasons rendered by [`verdict_band`] (`VerdictBandKind::Caution`
/// renders `.take(3)`). Bounding collection to this cap avoids O(N) `HashSet` allocations and
/// string formatting when hundreds or thousands of hazards are present.
const CAUTION_REASONS_RENDER_LIMIT: usize = 3;

/// Maximum blocking hazard reasons rendered by [`hazard_slab`] (`hazard_slab` renders `.take(4)`).
const HAZARD_SLAB_REASONS_RENDER_LIMIT: usize = 4;

/// Maximum per-instance entries retained in the process-local window table.
const MAX_TRACKED_APP_WINDOWS: usize = 64;

/// Minimum collection length above which per-instance self-validated caches activate.
/// All demo fixtures hold `<= 4` items and bypass the mutex completely (`0` lock overhead).
const REVIEW_CACHE_MIN_ITEMS: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct GuardSentinel {
    label: String,
    tone: Option<StatusTone>,
}

impl GuardSentinel {
    fn from_opt(item: Option<&GuardCheckView>) -> Self {
        match item {
            Some(g) => Self {
                label: g.label.clone(),
                tone: Some(g.tone),
            },
            None => Self::default(),
        }
    }

    fn matches(&self, item: Option<&GuardCheckView>) -> bool {
        match item {
            Some(g) => self.tone == Some(g.tone) && self.label == g.label,
            None => self.tone.is_none() && self.label.is_empty(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct GuardPassCountCache {
    valid: bool,
    review_rev: u64,
    guards_ptr: usize,
    guards_len: usize,
    first: GuardSentinel,
    mid: GuardSentinel,
    last: GuardSentinel,
    passed_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HazardSentinel {
    title: String,
    detail: String,
    blocks_approval: bool,
}

impl HazardSentinel {
    fn from_opt(item: Option<&HazardItem>) -> Self {
        match item {
            Some(h) => Self {
                title: h.title.clone(),
                detail: h.detail.clone(),
                blocks_approval: h.blocks_approval,
            },
            None => Self::default(),
        }
    }

    fn matches(&self, item: Option<&HazardItem>) -> bool {
        match item {
            Some(h) => {
                self.blocks_approval == h.blocks_approval
                    && self.title == h.title
                    && self.detail == h.detail
            }
            None => !self.blocks_approval && self.title.is_empty() && self.detail.is_empty(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CautionReasonsCache {
    valid: bool,
    review_rev: u64,
    hazards_ptr: usize,
    hazards_len: usize,
    first: HazardSentinel,
    mid: HazardSentinel,
    last: HazardSentinel,
    verdict_detail: String,
    recovery_hint: Option<String>,
    reasons: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BlockingHazardsCache {
    valid: bool,
    review_rev: u64,
    hazards_ptr: usize,
    hazards_len: usize,
    first: HazardSentinel,
    mid: HazardSentinel,
    last: HazardSentinel,
    reasons: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ReviewViewState {
    guards_window_start: usize,
    guard_pass_cache: GuardPassCountCache,
    caution_reasons_cache: CautionReasonsCache,
    blocking_hazards_cache: BlockingHazardsCache,
}

static REVIEW_VIEW_STATES: OnceLock<Mutex<HashMap<usize, ReviewViewState>>> = OnceLock::new();

fn review_view_state_store() -> &'static Mutex<HashMap<usize, ReviewViewState>> {
    REVIEW_VIEW_STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn app_window_key(app: &HpmDesktopApp) -> usize {
    Arc::as_ptr(&app.core).addr()
}

/// Clamp and resolve `[start, end)` page bounds for a list of `total` guard rows.
const fn resolve_guards_window(start: usize, total: usize, window_size: usize) -> (usize, usize) {
    let page = if window_size == 0 { 1 } else { window_size };
    if total <= page {
        return (0, total);
    }
    let max_start = (total.saturating_sub(1) / page).saturating_mul(page);
    let clamped = if start > max_start { max_start } else { start };
    let end_raw = clamped.saturating_add(page);
    let end = if end_raw > total { total } else { end_raw };
    (clamped, end)
}

fn set_guards_window_start(app_key: usize, new_start: usize, total: usize) {
    let (clamped, _) = resolve_guards_window(new_start, total, REVIEW_GUARDS_WINDOW_SIZE);
    let mut map = review_view_state_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    map.entry(app_key).or_default().guards_window_start = clamped;
}

fn count_passed_guards_uncached(guards: &[GuardCheckView]) -> usize {
    guards
        .iter()
        .filter(|g| g.tone == StatusTone::Lagoon)
        .count()
}

fn cached_guard_passed_count(app: &HpmDesktopApp) -> usize {
    let guards = &app.snapshot.review.guard_checks;
    let len = guards.len();
    if len <= REVIEW_CACHE_MIN_ITEMS {
        return count_passed_guards_uncached(guards);
    }
    let review_rev = app.snapshot.slice_revs.review_rev;
    let ptr = guards.as_ptr().addr();
    let first = guards.first();
    let mid = guards.get(len / 2);
    let last = guards.last();
    let app_key = app_window_key(app);

    let mut map = review_view_state_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    let cache = &mut map.entry(app_key).or_default().guard_pass_cache;
    if cache.valid
        && cache.review_rev == review_rev
        && cache.guards_ptr == ptr
        && cache.guards_len == len
        && cache.first.matches(first)
        && cache.mid.matches(mid)
        && cache.last.matches(last)
    {
        return cache.passed_count;
    }

    let passed_count = count_passed_guards_uncached(guards);
    *cache = GuardPassCountCache {
        valid: true,
        review_rev,
        guards_ptr: ptr,
        guards_len: len,
        first: GuardSentinel::from_opt(first),
        mid: GuardSentinel::from_opt(mid),
        last: GuardSentinel::from_opt(last),
        passed_count,
    };
    passed_count
}

fn collect_blocking_hazard_reasons_uncached(hazards: &[HazardItem]) -> Vec<String> {
    hazards
        .iter()
        .filter(|h| h.blocks_approval)
        .take(HAZARD_SLAB_REASONS_RENDER_LIMIT)
        .map(|h| format!("{} \u{2014} {}", h.title, h.detail))
        .collect()
}

fn cached_blocking_hazard_reasons(app: &HpmDesktopApp) -> Vec<String> {
    let hazards = &app.snapshot.review.hazards;
    let len = hazards.len();
    if len <= REVIEW_CACHE_MIN_ITEMS {
        return collect_blocking_hazard_reasons_uncached(hazards);
    }
    let review_rev = app.snapshot.slice_revs.review_rev;
    let ptr = hazards.as_ptr().addr();
    let first = hazards.first();
    let mid = hazards.get(len / 2);
    let last = hazards.last();
    let app_key = app_window_key(app);

    let mut map = review_view_state_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    let cache = &mut map.entry(app_key).or_default().blocking_hazards_cache;
    if cache.valid
        && cache.review_rev == review_rev
        && cache.hazards_ptr == ptr
        && cache.hazards_len == len
        && cache.first.matches(first)
        && cache.mid.matches(mid)
        && cache.last.matches(last)
    {
        return cache.reasons.clone();
    }

    let reasons = collect_blocking_hazard_reasons_uncached(hazards);
    *cache = BlockingHazardsCache {
        valid: true,
        review_rev,
        hazards_ptr: ptr,
        hazards_len: len,
        first: HazardSentinel::from_opt(first),
        mid: HazardSentinel::from_opt(mid),
        last: HazardSentinel::from_opt(last),
        reasons: reasons.clone(),
    };
    reasons
}

fn cached_caution_reasons(app: &HpmDesktopApp) -> Vec<String> {
    let rev = &app.snapshot.review;
    let hazards = &rev.hazards;
    let recovery_hint = rev.sign_gate.recovery_hint();
    let len = hazards.len();
    if len <= REVIEW_CACHE_MIN_ITEMS {
        return collect_caution_reasons_capped(
            hazards,
            &rev.verdict_detail,
            recovery_hint,
            CAUTION_REASONS_RENDER_LIMIT,
        );
    }
    let review_rev = app.snapshot.slice_revs.review_rev;
    let ptr = hazards.as_ptr().addr();
    let first = hazards.first();
    let mid = hazards.get(len / 2);
    let last = hazards.last();
    let app_key = app_window_key(app);

    let mut map = review_view_state_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    let cache = &mut map.entry(app_key).or_default().caution_reasons_cache;
    if cache.valid
        && cache.review_rev == review_rev
        && cache.hazards_ptr == ptr
        && cache.hazards_len == len
        && cache.first.matches(first)
        && cache.mid.matches(mid)
        && cache.last.matches(last)
        && cache.verdict_detail == rev.verdict_detail
        && cache.recovery_hint.as_deref() == recovery_hint
    {
        return cache.reasons.clone();
    }

    let reasons = collect_caution_reasons_capped(
        hazards,
        &rev.verdict_detail,
        recovery_hint,
        CAUTION_REASONS_RENDER_LIMIT,
    );
    *cache = CautionReasonsCache {
        valid: true,
        review_rev,
        hazards_ptr: ptr,
        hazards_len: len,
        first: HazardSentinel::from_opt(first),
        mid: HazardSentinel::from_opt(mid),
        last: HazardSentinel::from_opt(last),
        verdict_detail: rev.verdict_detail.clone(),
        recovery_hint: recovery_hint.map(str::to_owned),
        reasons: reasons.clone(),
    };
    reasons
}

/// Collect up to `max_reasons` deduplicated caution reasons in O(1) extra space for small display
/// caps (`max_reasons <= 4`), preserving exact insertion order and matching
/// `collect_caution_reasons(...)[..max_reasons]` bit-for-bit.
fn collect_caution_reasons_capped(
    hazards: &[HazardItem],
    verdict_detail: &str,
    recovery_hint: Option<&str>,
    max_reasons: usize,
) -> Vec<String> {
    if max_reasons == 0 {
        return Vec::new();
    }
    if hazards.is_empty() {
        let mut out = Vec::new();
        if let Some(hint) = recovery_hint {
            let trimmed = hint.trim();
            if !trimmed.is_empty() && trimmed != verdict_detail.trim() {
                out.push(hint.to_owned());
            }
        }
        return out;
    }

    let mut out: Vec<String> = Vec::with_capacity(max_reasons.min(hazards.len().saturating_add(1)));
    let mut seen_pairs: [(&str, &str); 4] = [("", ""); 4];
    let mut seen_len = 0usize;
    let use_inline_seen = max_reasons <= seen_pairs.len();

    for h in hazards {
        if out.len() >= max_reasons {
            break;
        }
        let pair = (h.title.as_str(), h.detail.as_str());
        if use_inline_seen
            && seen_pairs
                .get(..seen_len)
                .is_some_and(|slice| slice.contains(&pair))
        {
            continue;
        }
        let formatted = format!("{} \u{2014} {}", h.title, h.detail);
        let trimmed = formatted.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing.trim() == trimmed) {
            if use_inline_seen && let Some(slot) = seen_pairs.get_mut(seen_len) {
                *slot = pair;
                seen_len += 1;
            }
            out.push(formatted);
        }
    }

    if out.len() < max_reasons
        && let Some(hint) = recovery_hint
    {
        let trimmed = hint.trim();
        if !trimmed.is_empty()
            && trimmed != verdict_detail.trim()
            && !out.iter().any(|existing| existing.trim() == trimmed)
        {
            out.push(hint.to_owned());
        }
    }
    out
}

/// Unbounded O(N) reference implementation retained for differential parity tests.
#[cfg(test)]
fn collect_caution_reasons(
    hazards: &[HazardItem],
    verdict_detail: &str,
    recovery_hint: Option<&str>,
) -> Vec<String> {
    use std::collections::HashSet;

    if hazards.is_empty() {
        let mut out = Vec::new();
        if let Some(hint) = recovery_hint {
            let trimmed = hint.trim();
            if !trimmed.is_empty() && trimmed != verdict_detail.trim() {
                out.push(hint.to_owned());
            }
        }
        return out;
    }

    let mut out = Vec::with_capacity(hazards.len().min(32).saturating_add(1));
    let mut seen_pairs: HashSet<(&str, &str)> = HashSet::with_capacity(hazards.len().min(64));
    let mut seen_formatted: HashSet<String> = HashSet::with_capacity(hazards.len().min(32));
    for h in hazards {
        if !seen_pairs.insert((h.title.as_str(), h.detail.as_str())) {
            continue;
        }
        let formatted = format!("{} \u{2014} {}", h.title, h.detail);
        let trimmed = formatted.trim();
        if !trimmed.is_empty() && !seen_formatted.contains(trimmed) {
            seen_formatted.insert(trimmed.to_owned());
            out.push(formatted);
        }
    }
    if let Some(hint) = recovery_hint {
        let trimmed = hint.trim();
        if !trimmed.is_empty()
            && trimmed != verdict_detail.trim()
            && !seen_formatted.contains(trimmed)
        {
            out.push(hint.to_owned());
        }
    }
    out
}

fn pager_chip_button<'a>(
    label: impl Into<String>,
    active: bool,
    on_press: Option<impl Fn() -> DesktopMessage + 'a>,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let enabled = on_press.is_some();
    let bg = if !enabled {
        to_iced(p.well).scale_alpha(0.55)
    } else if active {
        to_iced(p.signal_wash)
    } else {
        to_iced(p.well)
    };
    let fg = if !enabled {
        to_iced(p.ink_3)
    } else if active {
        to_iced(p.ink)
    } else {
        to_iced(p.ink_2)
    };
    let hover_bg = to_iced(p.surface);
    let border_c = if active && enabled {
        to_iced(p.signal_ink)
    } else {
        Color::TRANSPARENT
    };
    let bw = if active && enabled { 1.0 } else { 0.0 };

    let btn = button(
        text(label.into())
            .size(12.0)
            .font(if active && enabled {
                font_sans_medium()
            } else {
                font_sans()
            })
            .color(fg),
    )
    .padding([5, 10])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered && !active && enabled {
                hover_bg
            } else {
                bg
            })),
            text_color: fg,
            border: Border {
                color: border_c,
                width: bw,
                radius: 4.0.into(),
            },
            ..button::Style::default()
        }
    });

    if let Some(handler) = on_press {
        btn.on_press_with(handler).into()
    } else {
        btn.into()
    }
}

/// Select singular or plural noun form cleanly (`1 HF check` vs `2 HF checks`).
#[must_use]
const fn pluralize(count: u32, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 { singular } else { plural }
}

/// Format a monetary deduction/cost row with a leading true Unicode minus `−` (`U+2212`).
/// Leaves zero (`0.00`), redacted (`••••`), and empty/dash placeholders untouched.
#[must_use]
fn format_deduction_amount(amt: &FormattedAmount) -> String {
    let trimmed = amt.display.trim();
    if amt.privacy == PrivacyMode::Redacted
        || trimmed.contains('\u{2022}')
        || trimmed.is_empty()
        || trimmed == "\u{2014}"
    {
        return amt.display.clone();
    }
    if amt.raw_signed.trim().parse::<i128>().ok() == Some(0) {
        return amt.display.clone();
    }
    let unsigned = trimmed
        .trim_start_matches(['+', '-', '\u{2212}'])
        .trim_start();
    format!("\u{2212}{unsigned}")
}

/// Render a Proceeds & Friction Bridge row with optional offline dimming and strong emphasis.
fn bridge_kv_row<'a>(
    label: &'static str,
    value: String,
    emphasis: BridgeRowEmphasis,
    stale_offline: bool,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let reflow = theme.type_scale.preset.requires_vertical_reflow();

    let (label_color, label_font, value_color, row_bg, bar_color, share_tag) = match emphasis {
        BridgeRowEmphasis::Normal => (
            to_iced(if stale_offline { p.ink_3 } else { p.ink_2 }),
            font_sans(),
            to_iced(if stale_offline { p.ink_3 } else { p.ink }),
            None,
            None,
            None,
        ),
        BridgeRowEmphasis::ZeroCost => (
            to_iced(if stale_offline { p.ink_3 } else { p.ink_2 }),
            font_sans(),
            to_iced(p.ink_3),
            None,
            None,
            None,
        ),
        BridgeRowEmphasis::Total => (
            to_iced(if stale_offline { p.ink_2 } else { p.ink }),
            font_sans_medium(),
            to_iced(if stale_offline { p.ink_3 } else { p.ink }),
            None,
            None,
            None,
        ),
        BridgeRowEmphasis::MinorLeak => (
            to_iced(if stale_offline { p.ink_2 } else { p.ember_ink }),
            font_sans_medium(),
            to_iced(if stale_offline { p.ink_3 } else { p.ember_ink }),
            if stale_offline {
                None
            } else {
                Some(to_iced(p.ember_wash))
            },
            if stale_offline {
                None
            } else {
                Some(to_iced(p.ember_ink))
            },
            None,
        ),
        BridgeRowEmphasis::MajorLeak { pct_of_gap } => (
            to_iced(if stale_offline { p.ink_2 } else { p.garnet_ink }),
            font_sans_medium(),
            to_iced(if stale_offline { p.ink_3 } else { p.garnet_ink }),
            if stale_offline {
                None
            } else {
                Some(to_iced(p.garnet_wash))
            },
            if stale_offline {
                None
            } else {
                Some(to_iced(p.garnet_ink))
            },
            pct_of_gap.map(|pct| format!("{pct}% of gap")),
        ),
    };

    let mut label_el = row![
        text(label)
            .size(theme.type_scale.body_px)
            .font(label_font)
            .color(label_color),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if let Some(tag) = share_tag {
        let tag_fg = to_iced(if stale_offline { p.ink_3 } else { p.garnet_ink });
        let tag_border = tag_fg.scale_alpha(0.45);
        label_el = label_el.push(
            container(
                text(tag)
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_mono())
                    .color(tag_fg),
            )
            .padding([1, 6])
            .style(move |_t| container::Style {
                border: Border {
                    color: tag_border,
                    width: 1.0,
                    radius: 3.0.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    let val_el = text(value)
        .size(theme.type_scale.hash_px)
        .font(font_mono())
        .color(value_color);

    let inner: Element<'a, DesktopMessage> = if reflow {
        column![label_el, val_el].spacing(2).into()
    } else {
        row![label_el, container(text("")).width(Length::Fill), val_el]
            .spacing(12)
            .align_y(Alignment::Center)
            .into()
    };

    let content_el: Element<'a, DesktopMessage> = if let Some(accent) = bar_color {
        let bg = row_bg.unwrap_or(Color::TRANSPARENT);
        container(
            row![
                container(text(""))
                    .width(Length::Fixed(3.0))
                    .height(Length::Fixed(18.0))
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(accent)),
                        border: Border {
                            radius: 1.5.into(),
                            ..Border::default()
                        },
                        ..container::Style::default()
                    }),
                inner,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([9, 10])
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                radius: 4.0.into(),
                ..Border::default()
            },
            ..container::Style::default()
        })
        .into()
    } else {
        container(inner).padding([8, 0]).into()
    };

    column![content_el, section_rule(theme)]
        .width(Length::Fill)
        .into()
}

#[derive(Clone, Copy)]
enum BridgeRowEmphasis {
    Normal,
    ZeroCost,
    Total,
    MinorLeak,
    MajorLeak { pct_of_gap: Option<u64> },
}

/// Render the Review Desk main canvas (full-bleed edge-to-edge editorial panorama).
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let rev = &app.snapshot.review;
    let sh = &app.snapshot.shell;
    let is_offline = sh.connectivity == ConnectivityState::Offline503;
    let remaining_secs = app.review_remaining_secs();
    let ttl_fraction = f32::from(u16::try_from(remaining_secs.min(120)).unwrap_or(120)) / 120.0_f32;
    let short_plan = abbreviate_hex_id(&rev.plan_id);
    let gas_display = rev
        .friction
        .gas_cost
        .display
        .trim_start_matches(['-', '\u{2212}']);

    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let well_c = to_iced(p.well);
    let rule_c = to_iced(p.line_hair);
    let bw = theme.materials.tokens.control_border_px;

    let mut page = column![].width(Length::Fill);

    // P0-03: Prominent stale-source strip when Strategy Score HCL was modified after certification
    if rev.source_stale {
        let saf_wash = to_iced(p.saffron_wash);
        let saf_ink = to_iced(p.saffron_ink);
        page = page.push(
            container(
                row![
                    status_badge(
                        GlacierSymbol::Caution,
                        "Source edited",
                        BadgeTone::Saffron,
                        theme,
                    ),
                    text("Strategy HCL source changed since last certification. Signing and unsigned export are locked until a fresh evm2 simulation completes.")
                        .size(12.2)
                        .font(font_sans_medium())
                        .color(saf_ink)
                        .width(Length::Fill),
                    ghost_chip_button(
                        "Re-simulate now",
                        true,
                        DesktopMessage::RequestSimulation,
                        theme,
                    ),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([10, 40])
            .style(move |_t| container::Style {
                background: Some(Background::Color(saf_wash)),
                border: Border {
                    color: saf_ink,
                    width: 1.0,
                    radius: 0.0.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    // P0-07 / P0-08: Explicit provenance strip when Review Desk is bound to Sentinel Exit, Saga Wave 1, or OP Stack Step
    if let Some((origin_badge, origin_detail)) = format_review_origin_strip(&rev.review_origin) {
        let sig_wash = to_iced(p.signal_wash);
        let sig_ink = to_iced(p.signal_ink);
        page = page.push(
            container(
                row![
                    status_badge(GlacierSymbol::Live, origin_badge, BadgeTone::Signal, theme),
                    text(origin_detail)
                        .size(12.0)
                        .font(font_mono())
                        .color(ink_c)
                        .width(Length::Fill),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 40])
            .style(move |_t| container::Style {
                background: Some(Background::Color(sig_wash)),
                border: Border {
                    color: sig_ink,
                    width: 1.0,
                    radius: 0.0.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    if is_offline {
        // Dedicated calm Offline read-only band: NO Caution frame, NO active 6-hex input,
        // NO conflicting "Expired" TTL meter, NO repeated error prose!
        let props = VerdictBandProps {
            kind: VerdictBandKind::Offline,
            headline: "Local eRPC unreachable".to_owned(),
            subtitle: "Showing the last verified block snapshot. Signing and fresh evm2 simulation are paused until local eRPC responds.".to_owned(),
            pin_summary: format!(
                "Cached {} {} · {}",
                sh.block_pin.chain_label, sh.block_pin.block_display, sh.block_pin.block_hash_short
            ),
            caution_reasons: Vec::new(),
            net_exit_display: rev.ice_realizable.display.clone(),
            digest_hex6: None,
            seal_progress: 0.0,
            ttl_fraction: 0.0,
        };
        page = page.push(offline_review_band(
            &props,
            "Retry local eRPC".to_owned(),
            DesktopMessage::RequestSimulation,
            theme,
        ));
    } else {
        match rev.verdict {
            VerdictKind::HazardSlab => {
                let reasons = cached_blocking_hazard_reasons(app);
                // Currency loss ALWAYS precedes bps (Fable 5.2).
                let loss_display = format!("{}  ({})", rev.gap_amount.display, rev.gap_bps_display);
                let props = HazardSlabProps {
                    authority: HazardAuthority::BlocksApproval,
                    headline: "Blocked by hazard \u{2014} Do not sign".to_owned(),
                    summary: rev.verdict_detail.clone(),
                    reasons,
                    decoded_call: None,
                    counterfactual_loss: loss_display,
                    score_focus_line: None,
                    action_label: Some("Inspect in Strategy Score".to_owned()),
                    recovery_hint: rev
                        .sign_gate
                        .recovery_hint()
                        .unwrap_or("Resolve blocking hazard in Strategy Score and re-simulate.")
                        .to_owned(),
                };
                page = page.push(hazard_slab(
                    &props,
                    theme,
                    Some(DesktopMessage::Navigate(hpm_app_core::Route::Score)),
                ));
            }
            VerdictKind::Expired => {
                let props = HazardSlabProps {
                    authority: HazardAuthority::CertificateExpired,
                    headline: "Expired \u{2014} Do not sign".to_owned(),
                    summary: rev.verdict_detail.clone(),
                    reasons: Vec::new(),
                    decoded_call: None,
                    counterfactual_loss:
                        "Unbounded drift (stale quote \u{2014} re-simulate required)".to_owned(),
                    score_focus_line: None,
                    action_label: Some("Re-simulate".to_owned()),
                    recovery_hint: rev
                        .sign_gate
                        .recovery_hint()
                        .unwrap_or("Run a fresh local evm2 simulation to re-seal.")
                        .to_owned(),
                };
                page = page.push(hazard_slab(
                    &props,
                    theme,
                    Some(DesktopMessage::RequestSimulation),
                ));
            }
            VerdictKind::Clean => {
                let is_armed = app.is_sign_gate_armed();
                let is_holding = app.hold_to_arm_active || app.hold_to_arm_confirm_step;
                let hold_bps = app.hold_to_arm_progress_bps.min(10_000);
                let latch_seal = if is_holding {
                    f32::from(hold_bps) / 10_000.0
                } else {
                    1.0
                };
                let clean_subtitle = format!(
                    "Net {} realizable after {gas_display} gas; {} exit spread (Solo unwind).",
                    rev.ice_realizable.display, rev.gap_bps_display
                );
                let meta_line = format!(
                    "Plan {short_plan}  ·  expires in {}  ·  Pinned {} {}",
                    rev.ttl_clock_display, sh.block_pin.chain_label, sh.block_pin.block_display
                );
                let digest_hex6 = match &rev.sign_gate {
                    SignGateState::Ready {
                        approval_digest_short,
                        ..
                    } => Some(approval_digest_short.clone()),
                    _ => None,
                };
                let props = VerdictBandProps {
                    kind: VerdictBandKind::Clean,
                    headline: "Ready to export.".to_owned(),
                    subtitle: clean_subtitle,
                    pin_summary: meta_line,
                    caution_reasons: Vec::new(),
                    net_exit_display: rev.ice_realizable.display.clone(),
                    digest_hex6: digest_hex6.clone(),
                    seal_progress: latch_seal,
                    ttl_fraction,
                };
                // Size the concentric monolith horizon gracefully for both 1440x900 and 1280x800
                let horizon_h = if app.viewport_width_px >= 1_400.0 {
                    352.0
                } else {
                    296.0
                };
                let primary_action = if !is_armed {
                    HeroHoldAction {
                        label: if sh.fixture_mode {
                            "Export unsigned payload (Demo)".to_owned()
                        } else {
                            rev.export_authorization
                                .lock_reason
                                .clone()
                                .unwrap_or_else(|| rev.sign_gate.primary_label())
                        },
                        on_press: None,
                        on_release: None,
                        progress_bps: 0,
                        active: false,
                        confirm_step: false,
                        locked: true,
                    }
                } else if sh.motion_disabled {
                    HeroHoldAction {
                        label: if app.hold_to_arm_confirm_step {
                            "Confirm handoff".to_owned()
                        } else {
                            "Arm export".to_owned()
                        },
                        on_press: Some(DesktopMessage::HoldToArmPress),
                        on_release: None,
                        progress_bps: hold_bps,
                        active: false,
                        confirm_step: app.hold_to_arm_confirm_step,
                        locked: false,
                    }
                } else {
                    let rem_bps = u32::from(10_000_u16.saturating_sub(hold_bps));
                    let rem_ms = rem_bps.saturating_mul(HOLD_TO_ARM_MS) / 10_000;
                    HeroHoldAction {
                        label: if app.hold_to_arm_active {
                            format!("Hold to arm\u{2026} {rem_ms} ms")
                        } else {
                            format!("Hold {HOLD_TO_ARM_MS} ms · Export payload")
                        },
                        on_press: Some(DesktopMessage::HoldToArmPress),
                        on_release: Some(DesktopMessage::HoldToArmRelease),
                        progress_bps: hold_bps,
                        active: app.hold_to_arm_active,
                        confirm_step: false,
                        locked: false,
                    }
                };

                page = page.push(panoramic_clean_hero_hold(
                    &props,
                    primary_action,
                    "View certificate".to_owned(),
                    DesktopMessage::OpenCertificateInspect,
                    horizon_h,
                    theme,
                ));

                // Quiet centered monochrome protocol provenance strip beneath dissolved horizon
                page = page.push(protocol_provenance_strip(theme));

                // Single centered seated `Unsigned export` focal card flanked by delicate diagonal rays
                let guard_label = if rev.guard_checks.is_empty() {
                    "Solo unwind · guards \u{2014}".to_owned()
                } else {
                    let guard_count = rev.guard_checks.len();
                    let passed_count = cached_guard_passed_count(app);
                    let word = if guard_count == 1 { "guard" } else { "guards" };
                    format!("Solo unwind · {passed_count}/{guard_count} {word}")
                };

                let emblem = container(status_glyph(GlacierSymbol::AlpinePeak, theme, 15.0))
                    .width(Length::Fixed(28.0))
                    .height(Length::Fixed(28.0))
                    .align_x(Alignment::Center)
                    .align_y(Alignment::Center)
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(well_c)),
                        border: Border {
                            radius: 6.0.into(),
                            ..Border::default()
                        },
                        ..container::Style::default()
                    });

                let latch_label = if app.hold_to_arm_active {
                    "Arming\u{2026}"
                } else if app.hold_to_arm_confirm_step {
                    "Confirm"
                } else {
                    "Certified"
                };

                let card_head = container(
                    row![
                        emblem,
                        column![
                            text("Unsigned export")
                                .size(13.5)
                                .font(font_sans_medium())
                                .color(ink_c),
                            text(guard_label).size(11.0).font(font_sans()).color(ink2_c),
                        ]
                        .spacing(1)
                        .width(Length::Fill),
                        row![
                            latch_ring(latch_seal, ttl_fraction, false, false, false, theme, 15.0),
                            text(latch_label)
                                .size(11.8)
                                .font(font_sans_medium())
                                .color(ink_c),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([13, 16]);

                let mut card_body = column![
                    text(format!(
                        "Plan {short_plan}  ·  {} {}",
                        sh.block_pin.chain_label, sh.block_pin.block_display
                    ))
                    .size(11.2)
                    .font(font_mono())
                    .color(ink3_c),
                    column![
                        text("Realizable Exit")
                            .size(11.5)
                            .font(font_sans())
                            .color(ink2_c),
                        text(rev.ice_realizable.display.clone())
                            .size(24.0)
                            .font(font_sans_medium())
                            .color(ink_c),
                    ]
                    .spacing(2),
                    row![
                        text("Exit spread")
                            .size(11.8)
                            .font(font_sans())
                            .color(ink2_c)
                            .width(Length::Fill),
                        text(format!(
                            "{}  ({})",
                            rev.gap_amount.display, rev.gap_bps_display
                        ))
                        .size(11.8)
                        .font(font_mono())
                        .color(ink_c),
                    ]
                    .align_y(Alignment::Center),
                    ttl_meter(&TtlMeterProps::new(remaining_secs, 120), theme),
                ]
                .spacing(10);

                // Couple live 6-char progressive fingerprint illumination while holding / step-2 armed.
                if is_armed
                    && (is_holding || hold_bps > 0)
                    && let Some(hex6) = digest_hex6.as_deref()
                {
                    let lit = illuminated_fingerprint_chars(hold_bps);
                    let mut fp_row = row![
                        text(format!("Seal {lit}/6"))
                            .size(11.0)
                            .font(font_sans_medium())
                            .color(ink2_c),
                        illuminated_fingerprint_row(hex6, hold_bps, false, theme),
                        container(text("")).width(Length::Fill),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center);
                    if app.hold_to_arm_confirm_step {
                        fp_row = fp_row.push(ghost_chip_button(
                            "Cancel",
                            false,
                            DesktopMessage::CancelHoldToArm,
                            theme,
                        ));
                    }
                    card_body = card_body.push(fp_row);
                }

                // Clean verdict NEVER shows a 6-hex text input by default; only revealed when explicitly opened.
                if app.arming_revealed && !app.hold_to_arm_confirm_step {
                    card_body = card_body.push(build_hold_to_arm_panel(app, theme));
                } else {
                    let foot_hint = if sh.fixture_mode {
                        "Demo preview · zero custody"
                    } else if sh.motion_disabled {
                        if app.hold_to_arm_confirm_step {
                            "Step 2/2: click Confirm handoff"
                        } else {
                            "Two-step export · Space/Enter"
                        }
                    } else {
                        "Hold 720 ms · Space/Enter"
                    };
                    card_body = card_body.push(
                        row![
                            text(foot_hint)
                                .size(11.0)
                                .font(font_sans())
                                .color(ink3_c)
                                .width(Length::Fill),
                            ghost_chip_button(
                                "Re-simulate",
                                false,
                                DesktopMessage::RequestSimulation,
                                theme,
                            ),
                            ghost_chip_button_opt(
                                if app.unsigned_json_copied {
                                    "JSON copied"
                                } else {
                                    "Copy JSON"
                                },
                                app.unsigned_json_copied,
                                rev.export_authorization
                                    .can_export_unsigned_json
                                    .then_some(DesktopMessage::CopyUnsignedJson),
                                theme,
                            ),
                            ghost_chip_button(
                                "Inspect preflight",
                                false,
                                DesktopMessage::OpenCertificateInspect,
                                theme,
                            ),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    );
                }

                let focal_card = container(
                    column![
                        card_head,
                        section_rule(theme),
                        container(card_body).padding([14, 16]),
                    ]
                    .width(Length::Fill),
                )
                .width(Length::Fixed(FOCAL_CARD_WIDTH_PX))
                .style(move |_t| container::Style {
                    background: Some(Background::Color(surface)),
                    border: Border {
                        color: rule_c,
                        width: bw,
                        radius: 10.0.into(),
                    },
                    ..container::Style::default()
                });

                let rays = constellation_rays_canvas(
                    format!(
                        "Pinned {} {}",
                        sh.block_pin.chain_label, sh.block_pin.block_display
                    ),
                    format!("Gas & L1 · {gas_display}"),
                    FOCAL_CARD_WIDTH_PX,
                    theme,
                );
                // Focal card MUST be the base child of `stack!` so the stack adopts its full intrinsic
                // height (never clipping the TTL meter or action row!).
                let seated_stage = stack![
                    container(focal_card)
                        .width(Length::Fill)
                        .align_x(Alignment::Center)
                        .padding(Padding {
                            top: 6.0,
                            right: 24.0,
                            bottom: 12.0,
                            left: 24.0,
                        }),
                    rays,
                ]
                .width(Length::Fill);

                page = page.push(container(seated_stage).padding(Padding {
                    top: 14.0,
                    right: 0.0,
                    bottom: 24.0,
                    left: 0.0,
                }));
            }
            _ => {
                let kind = match rev.verdict {
                    VerdictKind::Caution | VerdictKind::Stale => VerdictBandKind::Caution,
                    _ => VerdictBandKind::Pending,
                };
                let caution_reasons = if kind == VerdictBandKind::Caution {
                    cached_caution_reasons(app)
                } else {
                    Vec::new()
                };
                let latch_seal = if app.hold_to_arm_active || app.hold_to_arm_confirm_step {
                    f32::from(app.hold_to_arm_progress_bps.min(10_000)) / 10_000.0
                } else {
                    1.0
                };
                let props = VerdictBandProps {
                    kind,
                    headline: rev.verdict_headline.clone(),
                    subtitle: rev.verdict_detail.clone(),
                    pin_summary: format!(
                        "Plan {short_plan} · {} {} · {}",
                        sh.block_pin.chain_label,
                        sh.block_pin.block_display,
                        sh.block_pin.block_hash_short
                    ),
                    caution_reasons,
                    net_exit_display: rev.ice_realizable.display.clone(),
                    // Never expose expected 6-hex tail on Caution header beside the confirmation box.
                    digest_hex6: None,
                    seal_progress: latch_seal,
                    ttl_fraction,
                };
                page = page.push(verdict_band(&props, theme));

                // Inline confirmation + real 720 ms Hold-to-Arm CTA on Caution / online Stale
                let hold_cfg = HoldToArmConfig {
                    glow: app.glow_arbitrator(),
                    active: app.hold_to_arm_active,
                    progress_bps: app.hold_to_arm_progress_bps,
                    confirm_step: app.hold_to_arm_confirm_step,
                    reduced_motion: sh.motion_disabled,
                    reveal_fingerprint: false,
                    ttl_fraction,
                };
                let caution_rail = container(
                    column![
                        row![
                            column![
                                text(rev.plan_title.clone())
                                    .size(theme.type_scale.title_px)
                                    .font(font_sans_medium())
                                    .color(ink_c),
                                text(format!("Plan {short_plan} · Zero custody"))
                                    .size(theme.type_scale.axis_tick_px)
                                    .font(font_mono())
                                    .color(ink3_c),
                            ]
                            .spacing(2)
                            .width(Length::Fill),
                            ghost_chip_button(
                                "Re-simulate (evm2)",
                                false,
                                DesktopMessage::RequestSimulation,
                                theme,
                            ),
                            ghost_chip_button_opt(
                                if app.unsigned_json_copied {
                                    "JSON copied"
                                } else {
                                    "Copy JSON"
                                },
                                app.unsigned_json_copied,
                                rev.export_authorization
                                    .can_export_unsigned_json
                                    .then_some(DesktopMessage::CopyUnsignedJson),
                                theme,
                            ),
                            ghost_chip_button(
                                "Inspect preflight",
                                false,
                                DesktopMessage::OpenCertificateInspect,
                                theme,
                            ),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        ttl_meter(&TtlMeterProps::new(remaining_secs, 120), theme),
                        build_hold_to_arm_panel(app, theme),
                        sign_gate_hold_button_with_auth(
                            &rev.sign_gate,
                            &rev.export_authorization,
                            "Export unsigned payload",
                            sh.fixture_mode,
                            hold_cfg,
                            theme,
                            DesktopMessage::HoldToArmPress,
                            DesktopMessage::HoldToArmRelease,
                        ),
                    ]
                    .spacing(12),
                )
                .max_width(1_060.0)
                .width(Length::Fill)
                .padding([18, 22])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(surface)),
                    border: Border {
                        color: rule_c,
                        width: bw,
                        radius: radius::CARD.into(),
                    },
                    ..container::Style::default()
                });
                page = page.push(
                    container(caution_rail)
                        .width(Length::Fill)
                        .align_x(Alignment::Center)
                        .padding([20, 40]),
                );
            }
        }
    }

    // Open editorial below-the-fold sections (constrained cleanly to 1060px reading measure)
    let mut below = column![].spacing(18).max_width(1_060.0).width(Length::Fill);

    // Multi-Sig `CollectingSignatures` state card (shown when collecting k-of-n signatures)
    if let Some(multisig_el) = build_multisig_collecting_band(app, theme) {
        below = below.push(multisig_el);
    }

    // Shared Firn & Ice Comparator + Log Exit-Gap Ruler (`1 bps | 10 bps | 1% | 10% | 100%`)
    let firn_ice = firn_ice_bar_with_staleness(
        &FirnIceProps {
            title: "Solo Valuation · Firn vs Ice".to_owned(),
            firn_mark_display: rev.firn_mark.display.clone(),
            ice_realizable_display: rev.ice_realizable.display.clone(),
            gap_delta_display: format_deduction_amount(&rev.gap_amount),
            gap_bps: rev.gap_bps,
            mandate_cap_bps: DEFAULT_MANDATE_CAP_BPS,
            exit_available: !rev.ice_realizable.display.contains("Unpriced"),
            unavailable_reason: None,
        },
        is_offline,
        theme,
    );
    below = below.push(firn_ice);

    // Integer-only unexplained leak share classification (zero floats in monetary math!)
    let leak_abs = rev
        .friction
        .unexplained_leak
        .raw_signed
        .trim()
        .parse::<i128>()
        .map_or(0_u128, i128::unsigned_abs);
    let gap_abs = rev
        .gap_amount
        .raw_signed
        .trim()
        .parse::<i128>()
        .map_or(0_u128, i128::unsigned_abs);
    let leak_emphasis = if leak_abs == 0 {
        BridgeRowEmphasis::ZeroCost
    } else if gap_abs == 0 || leak_abs.saturating_mul(2) >= gap_abs {
        let pct_of_gap = leak_abs
            .saturating_mul(100)
            .checked_div(gap_abs)
            .and_then(|v| u64::try_from(v.min(100)).ok());
        BridgeRowEmphasis::MajorLeak { pct_of_gap }
    } else {
        BridgeRowEmphasis::MinorLeak
    };

    let row_emphasis_for_cost = |amt: &FormattedAmount| -> BridgeRowEmphasis {
        if amt.raw_signed.trim().parse::<i128>().ok() == Some(0) {
            BridgeRowEmphasis::ZeroCost
        } else {
            BridgeRowEmphasis::Normal
        }
    };

    // Proceeds & Friction Bridge (`e0` open hairline rows with true Unicode minus `−`, U+2212)
    let bridge = column![
        container(
            text("Solo Proceeds & Friction Bridge")
                .size(theme.type_scale.title_px)
                .font(font_sans_medium())
                .color(if is_offline { ink2_c } else { ink_c }),
        )
        .padding([10, 0]),
        section_rule(theme),
        bridge_kv_row(
            "Gross accounting mark (Firn)",
            rev.firn_mark.display.clone(),
            BridgeRowEmphasis::Normal,
            is_offline,
            theme,
        ),
        bridge_kv_row(
            "Execution + L1 DA gas",
            format_deduction_amount(&rev.friction.gas_cost),
            row_emphasis_for_cost(&rev.friction.gas_cost),
            is_offline,
            theme,
        ),
        bridge_kv_row(
            "Protocol exit fees",
            format_deduction_amount(&rev.friction.protocol_exit_fees),
            row_emphasis_for_cost(&rev.friction.protocol_exit_fees),
            is_offline,
            theme,
        ),
        bridge_kv_row(
            "AMM / route slippage",
            format_deduction_amount(&rev.friction.slippage),
            row_emphasis_for_cost(&rev.friction.slippage),
            is_offline,
            theme,
        ),
        bridge_kv_row(
            "Unexplained value leak",
            format_deduction_amount(&rev.friction.unexplained_leak),
            leak_emphasis,
            is_offline,
            theme,
        ),
        bridge_kv_row(
            "Solo realizable exit (Ice)",
            rev.ice_realizable.display.clone(),
            BridgeRowEmphasis::Total,
            is_offline,
            theme,
        ),
    ]
    .width(Length::Fill);
    below = below.push(bridge);

    // P0-09 / P1-11: Reconciled Joint portfolio-exit comparison strictly separated from Solo bridge!
    if let Some(jv) = &rev.joint_valuation {
        let joint_section = container(
            column![
                row![
                    text(jv.label.clone())
                        .size(theme.type_scale.title_px)
                        .font(font_sans_medium())
                        .color(if is_offline { ink2_c } else { ink_c })
                        .width(Length::Fill),
                    status_badge(
                        GlacierSymbol::AtomicBundle,
                        "Joint comparison (separate from Solo)",
                        BadgeTone::Neutral,
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                section_rule(theme),
                bridge_kv_row(
                    "Joint realizable exit (Ice)",
                    jv.realizable.display.clone(),
                    BridgeRowEmphasis::Total,
                    is_offline,
                    theme,
                ),
                bridge_kv_row(
                    "Joint exit gap (Firn − Joint Ice)",
                    format!(
                        "{}  ({})",
                        format_deduction_amount(&jv.gap_amount),
                        jv.gap_bps_display
                    ),
                    BridgeRowEmphasis::Normal,
                    is_offline,
                    theme,
                ),
                bridge_kv_row(
                    "Aggregate joint friction cost",
                    format_deduction_amount(&jv.aggregate_friction_cost),
                    row_emphasis_for_cost(&jv.aggregate_friction_cost),
                    is_offline,
                    theme,
                ),
            ]
            .spacing(4),
        )
        .width(Length::Fill)
        .padding([12, 16])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: rule_c,
                width: bw,
                radius: radius::CARD.into(),
            },
            ..container::Style::default()
        });
        below = below.push(joint_section);
    }

    // HpmPostConditionGuardV2 verification receipts (`e0` hairline rows)
    let total_guards = rev.guard_checks.len();
    let guards_windowed = total_guards > REVIEW_GUARDS_WINDOW_SIZE;
    let app_key = if guards_windowed {
        app_window_key(app)
    } else {
        0
    };
    let (guard_start, guard_end) = if guards_windowed {
        let mut map = review_view_state_store().lock();
        if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
            map.clear();
        }
        let state = map.entry(app_key).or_default();
        let (start, end) = resolve_guards_window(
            state.guards_window_start,
            total_guards,
            REVIEW_GUARDS_WINDOW_SIZE,
        );
        state.guards_window_start = start;
        (start, end)
    } else {
        (0, total_guards)
    };
    let visible_guards = rev.guard_checks.get(guard_start..guard_end).unwrap_or(&[]);

    let mut guards = column![
        container(
            text("GuardV2 Pre/Post-Condition Checks")
                .size(theme.type_scale.title_px)
                .font(font_sans_medium())
                .color(if is_offline { ink2_c } else { ink_c }),
        )
        .padding([10, 0]),
        section_rule(theme),
    ]
    .spacing(6)
    .width(Length::Fill);

    for g in visible_guards {
        guards = guards.push(
            column![
                row![
                    status_badge(
                        HpmDesktopApp::symbol_for_tone(g.tone),
                        g.status.clone(),
                        map_status_tone(g.tone),
                        theme,
                    ),
                    column![
                        text(g.label.clone())
                            .size(theme.type_scale.body_px)
                            .font(font_sans_medium())
                            .color(if is_offline { ink2_c } else { ink_c }),
                        text(format!(
                            "{} · {} {} · {} min-out · {} {}",
                            g.guard_address,
                            g.codehash_pin_count,
                            pluralize(g.codehash_pin_count, "codehash pin", "codehash pins"),
                            g.min_output_check_count,
                            g.health_check_count,
                            pluralize(g.health_check_count, "HF check", "HF checks"),
                        ))
                        .size(theme.type_scale.axis_tick_px)
                        .font(font_mono())
                        .color(ink3_c),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                section_rule(theme),
            ]
            .spacing(8),
        );
    }

    if guards_windowed {
        let locale = sh.locale;
        let page_num = guard_start / REVIEW_GUARDS_WINDOW_SIZE + 1;
        let total_pages = total_guards.div_ceil(REVIEW_GUARDS_WINDOW_SIZE);
        let max_start = total_pages
            .saturating_sub(1)
            .saturating_mul(REVIEW_GUARDS_WINDOW_SIZE);
        let can_prev = guard_start > 0;
        let can_next = guard_end < total_guards;
        let prev_start = guard_start.saturating_sub(REVIEW_GUARDS_WINDOW_SIZE);
        let next_start = guard_start
            .saturating_add(REVIEW_GUARDS_WINDOW_SIZE)
            .min(max_start);

        let guard_pager = row![
            text(format!(
                "Showing guard checks {}\u{2013}{} of {} \u{00b7} page {}/{}",
                format_grouped_u128(
                    u128::try_from(guard_start.saturating_add(1)).unwrap_or(1),
                    locale
                ),
                format_grouped_u128(u128::try_from(guard_end).unwrap_or(0), locale),
                format_grouped_u128(u128::try_from(total_guards).unwrap_or(0), locale),
                page_num,
                total_pages,
            ))
            .size(11.4)
            .font(font_mono())
            .color(ink3_c),
            container(text("")).width(Length::Fill),
            pager_chip_button(
                "First",
                false,
                can_prev.then_some(move || {
                    set_guards_window_start(app_key, 0, total_guards);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Prev",
                false,
                can_prev.then_some(move || {
                    set_guards_window_start(app_key, prev_start, total_guards);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Next",
                false,
                can_next.then_some(move || {
                    set_guards_window_start(app_key, next_start, total_guards);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Last",
                false,
                can_next.then_some(move || {
                    set_guards_window_start(app_key, max_start, total_guards);
                    DesktopMessage::Noop
                }),
                theme,
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        guards = guards.push(container(guard_pager).width(Length::Fill).padding([4, 0]));
    }
    below = below.push(guards);

    page = page.push(
        container(below)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .padding(Padding {
                top: 8.0,
                right: 40.0,
                bottom: 40.0,
                left: 40.0,
            }),
    );

    page.into()
}

/// Inline 6-character plan tail confirmation panel (shown on Caution verdicts or when explicitly
/// revealed on Clean). Intentionally NEVER prints the expected 6-hex tail beside or above the
/// input so the operator verifies against their receipt or external wallet prompt.
fn build_hold_to_arm_panel<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let expected_tail = match &app.snapshot.review.sign_gate {
        SignGateState::Ready {
            approval_digest_short,
            ..
        } => Some(approval_digest_short.as_str()),
        _ => None,
    };
    let digest_matched =
        expected_tail.is_some_and(|exp| app.digest_confirm_input.eq_ignore_ascii_case(exp));

    let status_label = if digest_matched {
        "Matched"
    } else if app.digest_confirm_input.is_empty() {
        "From receipt"
    } else if expected_tail
        .is_some_and(|t| t.starts_with(&app.digest_confirm_input.to_ascii_lowercase()))
    {
        "Matching\u{2026}"
    } else {
        "Mismatch"
    };

    let mut panel = column![
        row![
            column![
                text("Confirm 6-character plan tail")
                    .size(11.5)
                    .font(font_sans_medium())
                    .color(to_iced(p.ink_2)),
                text("Enter the 6-char plan tail from your simulation receipt or external wallet prompt.")
                    .size(11.0)
                    .font(font_sans())
                    .color(to_iced(p.ink_3)),
            ]
            .spacing(1)
            .width(Length::Fill),
            if app.arming_revealed {
                ghost_chip_button("Hide", false, DesktopMessage::CancelHoldToArm, theme)
            } else {
                container(text("")).width(Length::Fixed(0.0)).into()
            },
        ]
        .align_y(Alignment::Center),
        row![
            text_input(
                "6-char plan tail\u{2026}",
                &app.digest_confirm_input,
            )
            .on_input(DesktopMessage::UpdateDigestInput)
            .padding([7, 10])
            .size(12.0)
            .font(font_mono())
            .style(glacier_input_style(theme))
            .width(Length::Fill),
            status_badge(
                if digest_matched {
                    GlacierSymbol::Succeeded
                } else {
                    GlacierSymbol::AwaitingApproval
                },
                status_label,
                if digest_matched {
                    BadgeTone::Lagoon
                } else {
                    BadgeTone::Neutral
                },
                theme,
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(6)
    .width(Length::Fill);

    if let Some(warn) = &app.digest_input_warning {
        panel = panel.push(
            text(warn.clone())
                .size(11.0)
                .font(font_sans())
                .color(to_iced(p.saffron_ink)),
        );
    }

    panel.into()
}

/// Multi-Sig `CollectingSignatures` coordination band (`●○` signer chips, shelf-life bar,
/// copy `CoSignerBrief`, replace at same nonce).
fn build_multisig_collecting_band<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Option<Element<'a, DesktopMessage>> {
    let ho = &app.snapshot.signing_handoff;
    let (signed_count, threshold, shelf_life_ms) = match &ho.status {
        Some(SigningIntentStatus::CollectingSignatures {
            signed_count,
            threshold,
            shelf_life_unix_ms,
        }) => (*signed_count, *threshold, Some(*shelf_life_unix_ms)),
        Some(
            SigningIntentStatus::SignatureObserved {
                signed_count,
                threshold,
            }
            | SigningIntentStatus::ThresholdMet {
                signed_count,
                threshold,
            },
        ) => (*signed_count, *threshold, None),
        _ => {
            if let Some(brief) = &ho.co_signer_brief {
                let sc = u8::try_from(ho.signer_chips.len().min(255)).unwrap_or(1);
                (sc, sc.max(2), Some(brief.shelf_life_unix_ms))
            } else {
                return None;
            }
        }
    };

    let p = &theme.palette;
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let sig_ink = to_iced(p.signal_ink);
    let sig_wash = to_iced(p.signal_wash);
    let surface = to_iced(p.surface);
    let well = to_iced(p.well);
    let rule = to_iced(p.line_hair);

    let now_ms = app.snapshot.shell.now_unix_ms;
    let shelf_rem_secs = shelf_life_ms.map_or(3_600, |dl| dl.saturating_sub(now_ms) / 1_000);
    let shelf_frac = u16::try_from((shelf_rem_secs.min(14_400) * 1_000) / 14_400)
        .unwrap_or(500)
        .clamp(1, 1_000);
    let shelf_rem_part = 1_000_u16.saturating_sub(shelf_frac);

    let mut chips_row = row![].spacing(8).align_y(Alignment::Center);
    for idx in 0..threshold {
        let chip_opt = ho.signer_chips.get(usize::from(idx));
        let signed = idx < signed_count;
        let label = chip_opt.map_or_else(
            || {
                if signed {
                    format!("● Signer {}", idx + 1)
                } else {
                    format!("○ Awaiting signer {}", idx + 1)
                }
            },
            |c| format!("● {} ({})", c.label, c.signer_short),
        );
        let c_bg = if signed { to_iced(p.lagoon_wash) } else { well };
        let c_fg = if signed {
            to_iced(p.lagoon_ink)
        } else {
            ink2_c
        };
        chips_row = chips_row.push(
            container(text(label).size(11.5).font(font_mono()).color(c_fg))
                .padding([4, 9])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(c_bg)),
                    border: Border {
                        color: if signed { c_fg } else { rule },
                        width: 1.0,
                        radius: 4.0.into(),
                    },
                    ..container::Style::default()
                }),
        );
    }

    let shelf_bar: Element<'a, DesktopMessage> = if shelf_rem_part == 0 {
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(sig_ink)),
                ..container::Style::default()
            })
            .into()
    } else {
        row![
            container(text(""))
                .width(Length::FillPortion(shelf_frac))
                .height(Length::Fill)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(sig_ink)),
                    ..container::Style::default()
                }),
            container(text(""))
                .width(Length::FillPortion(shelf_rem_part))
                .height(Length::Fill),
        ]
        .height(Length::Fill)
        .into()
    };

    let nonce_label = ho.co_signer_brief.as_ref().map_or_else(
        || "Safe nonce \u{2014}".to_owned(),
        |b| format!("Safe nonce #{}", b.fixed_nonce),
    );
    let summary_raw = ho.co_signer_brief.as_ref().map_or_else(
        || "Safe multi-sig awaiting remaining co-signers.".to_owned(),
        |b| b.plain_summary.clone(),
    );
    let summary = if app.snapshot.shell.privacy == PrivacyMode::Redacted {
        redact_monetary_tokens(&summary_raw)
    } else {
        summary_raw
    };

    Some(
        container(
            column![
                row![
                    status_badge(
                        GlacierSymbol::AwaitingApproval,
                        format!("Collecting signatures · {signed_count} of {threshold}"),
                        BadgeTone::Signal,
                        theme,
                    ),
                    container(text("")).width(Length::Fill),
                    text(format!(
                        "{nonce_label} · shelf life {}m",
                        shelf_rem_secs / 60
                    ))
                    .size(11.5)
                    .font(font_mono())
                    .color(ink2_c),
                ]
                .align_y(Alignment::Center),
                text(summary).size(13.0).font(font_sans()).color(ink_c),
                chips_row,
                container(shelf_bar)
                    .width(Length::Fill)
                    .height(Length::Fixed(6.0))
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(sig_wash)),
                        border: Border {
                            color: rule,
                            width: 1.0,
                            radius: 3.0.into(),
                        },
                        ..container::Style::default()
                    }),
                row![
                    ghost_chip_button(
                        if app.co_signer_copied {
                            "Co-signer brief copied"
                        } else {
                            "Copy CoSignerBrief"
                        },
                        app.co_signer_copied,
                        DesktopMessage::CopyCoSignerBrief,
                        theme,
                    ),
                    if let Some(nonce) = ho.co_signer_brief.as_ref().map(|b| b.fixed_nonce) {
                        ghost_chip_button(
                            format!("Replace at nonce #{nonce}"),
                            false,
                            DesktopMessage::ReplaceMultisigAtNonce(nonce),
                            theme,
                        )
                    } else {
                        container(text("")).into()
                    },
                    container(text("")).width(Length::Fill),
                    button(
                        text("View Safe details")
                            .size(12.0)
                            .font(font_sans_medium())
                            .color(sig_ink),
                    )
                    .on_press(DesktopMessage::OpenCertificateInspect)
                    .padding([4, 8])
                    .style(move |_t, _s| button::Style {
                        background: None,
                        text_color: sig_ink,
                        border: Border::default(),
                        ..button::Style::default()
                    }),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding([14, 18])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: sig_ink,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..container::Style::default()
        })
        .into(),
    )
}

fn format_review_origin_strip(origin: &ReviewOrigin) -> Option<(&'static str, String)> {
    match origin {
        ReviewOrigin::Strategy { .. } => None,
        ReviewOrigin::SentinelExit {
            event_id,
            policy_id,
            chain_id,
        } => Some((
            "Sentinel Emergency Exit",
            format!("Incident {event_id} · policy {policy_id} · chain {chain_id}"),
        )),
        ReviewOrigin::SagaWave1 {
            saga_id,
            dst_chain_id,
            dst_block_hash,
            actual_delivered_amount_raw,
        } => Some((
            "Bridge Saga Wave 1",
            format!(
                "Saga {saga_id} · chain {dst_chain_id} · block {} · delivered raw {actual_delivered_amount_raw}",
                abbreviate_hex_id(dst_block_hash)
            ),
        )),
        ReviewOrigin::OpStackStep {
            saga_id,
            phase,
            chain_id,
        } => Some((
            "OP Stack Withdrawal",
            format!("Saga {saga_id} · {} · chain {chain_id}", phase.label()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use hpm_app_core::HazardItem;

    use super::{
        CAUTION_REASONS_RENDER_LIMIT, REVIEW_GUARDS_WINDOW_SIZE, collect_caution_reasons,
        collect_caution_reasons_capped, resolve_guards_window,
    };

    fn hazard(title: &str, detail: &str) -> HazardItem {
        HazardItem {
            diag_code: "HPM-CAUT-001".to_owned(),
            title: title.to_owned(),
            detail: detail.to_owned(),
            blocks_approval: false,
        }
    }

    #[test]
    fn caution_reasons_dedup_preserves_insertion_order_and_recovery_hint_rules() {
        let hazards = vec![
            hazard("Slippage", "41 bps spread"),
            hazard("TTL warning", "18s left"),
            hazard("Slippage", "41 bps spread"),
            hazard("Gas spike", "L1 DA elevated"),
        ];

        // Distinct recovery hint is appended last.
        let with_hint = collect_caution_reasons(&hazards, "Review cautions", Some("Re-simulate."));
        assert_eq!(
            with_hint,
            vec![
                "Slippage \u{2014} 41 bps spread",
                "TTL warning \u{2014} 18s left",
                "Gas spike \u{2014} L1 DA elevated",
                "Re-simulate.",
            ]
        );

        // Recovery hint duplicating verdict_detail or an existing reason is omitted.
        let dup_detail =
            collect_caution_reasons(&hazards, "  Review cautions  ", Some("Review cautions"));
        assert_eq!(dup_detail.len(), 3);

        let dup_reason = collect_caution_reasons(
            &hazards,
            "Other detail",
            Some("  TTL warning \u{2014} 18s left  "),
        );
        assert_eq!(dup_reason.len(), 3);

        // Blank hint is omitted.
        let blank_hint = collect_caution_reasons(&hazards, "Other", Some("   "));
        assert_eq!(blank_hint.len(), 3);
    }

    #[test]
    fn caution_reasons_capped_matches_unbounded_prefix_across_edge_cases() {
        let cases: Vec<(Vec<HazardItem>, &str, Option<&str>)> = vec![
            (vec![], "Detail", None),
            (vec![], "Detail", Some("Re-simulate.")),
            (vec![], "  Detail  ", Some("Detail")),
            (vec![hazard("A", "1")], "Detail", Some("Re-simulate.")),
            (
                vec![hazard("A", "1"), hazard("A", "1"), hazard("B", "2")],
                "Detail",
                Some("Re-simulate."),
            ),
            (
                vec![
                    hazard(" A", "1"),
                    hazard("A", "1 "),
                    hazard("B", "2"),
                    hazard("C", "3"),
                    hazard("D", "4"),
                ],
                "Detail",
                Some("Re-simulate."),
            ),
            (
                vec![hazard("Slippage", "41 bps"), hazard("TTL", "12s")],
                "Other",
                Some("  Slippage \u{2014} 41 bps  "),
            ),
            (
                (0..5_000usize)
                    .map(|idx| hazard(&format!("Hazard {idx}"), &format!("Detail {idx}")))
                    .collect(),
                "Many cautions",
                Some("Re-simulate."),
            ),
            (
                (0..5_000usize)
                    .map(|_| hazard("Repeated", "Same detail"))
                    .collect(),
                "Dupes",
                Some("Re-simulate."),
            ),
        ];

        for (hazards, detail, hint) in cases {
            let expected: Vec<String> = collect_caution_reasons(&hazards, detail, hint)
                .into_iter()
                .take(CAUTION_REASONS_RENDER_LIMIT)
                .collect();
            let got = collect_caution_reasons_capped(
                &hazards,
                detail,
                hint,
                CAUTION_REASONS_RENDER_LIMIT,
            );
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn review_guards_window_preserves_small_lists_and_pages_large_lists() {
        assert_eq!(
            resolve_guards_window(0, 1, REVIEW_GUARDS_WINDOW_SIZE),
            (0, 1)
        );
        assert_eq!(
            resolve_guards_window(24, 4, REVIEW_GUARDS_WINDOW_SIZE),
            (0, 4)
        );
        assert_eq!(
            resolve_guards_window(0, 500, REVIEW_GUARDS_WINDOW_SIZE),
            (0, 12)
        );
        assert_eq!(
            resolve_guards_window(492, 500, REVIEW_GUARDS_WINDOW_SIZE),
            (492, 500)
        );
        assert_eq!(
            resolve_guards_window(999, 500, REVIEW_GUARDS_WINDOW_SIZE),
            (492, 500)
        );
    }

    #[test]
    fn review_caches_match_uncached_and_invalidate_on_rev_and_sentinel_changes() {
        use super::{
            cached_blocking_hazard_reasons, cached_caution_reasons, cached_guard_passed_count,
            collect_blocking_hazard_reasons_uncached, count_passed_guards_uncached,
        };
        use crate::store::HpmDesktopApp;
        use hpm_app_core::{GuardCheckView, StatusTone, TestHarnessConfig};

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::default(), None, false);

        // 1. Small lists (<= 16) bypass cache and match uncached directly.
        assert_eq!(
            cached_guard_passed_count(&app),
            count_passed_guards_uncached(&app.snapshot.review.guard_checks)
        );
        assert_eq!(
            cached_blocking_hazard_reasons(&app),
            collect_blocking_hazard_reasons_uncached(&app.snapshot.review.hazards)
        );

        // 2. Large guard list: miss -> hit -> rev bump invalidation -> mid-sentinel invalidation.
        let mut guards: Vec<GuardCheckView> = (0..1_000usize)
            .map(|i| GuardCheckView {
                guard_address: format!("0x{i:040x}"),
                label: format!("Guard {i}"),
                status: "enforced_verified".to_owned(),
                codehash_pin_count: 2,
                min_output_check_count: 1,
                health_check_count: 1,
                tone: if i % 3 == 0 {
                    StatusTone::Saffron
                } else {
                    StatusTone::Lagoon
                },
            })
            .collect();
        app.snapshot.review.guard_checks = guards.clone();
        app.snapshot.slice_revs.review_rev = 10;
        let expected_guards = count_passed_guards_uncached(&app.snapshot.review.guard_checks);
        assert_eq!(cached_guard_passed_count(&app), expected_guards);
        assert_eq!(cached_guard_passed_count(&app), expected_guards);

        // Mutate middle sentinel in place without bumping review_rev -> must invalidate!
        if let Some(mid) = app.snapshot.review.guard_checks.get_mut(500) {
            mid.tone = if mid.tone == StatusTone::Lagoon {
                StatusTone::Garnet
            } else {
                StatusTone::Lagoon
            };
        }
        let expected_after_mid = count_passed_guards_uncached(&app.snapshot.review.guard_checks);
        assert_ne!(expected_after_mid, expected_guards);
        assert_eq!(cached_guard_passed_count(&app), expected_after_mid);

        // Bump review_rev with new vector -> must invalidate!
        guards.push(GuardCheckView {
            guard_address: "0x000000000000000000000000000000000000ffff".to_owned(),
            label: "Guard extra".to_owned(),
            status: "enforced_verified".to_owned(),
            codehash_pin_count: 2,
            min_output_check_count: 1,
            health_check_count: 1,
            tone: StatusTone::Lagoon,
        });
        app.snapshot.review.guard_checks = guards;
        app.snapshot.slice_revs.review_rev = 11;
        assert_eq!(
            cached_guard_passed_count(&app),
            count_passed_guards_uncached(&app.snapshot.review.guard_checks)
        );

        // 3. Large duplicate caution hazards + blocking hazard at tail.
        let mut hazards: Vec<HazardItem> = (0..2_000usize)
            .map(|_| hazard("Repeated caution", "Same detail"))
            .collect();
        hazards.push(HazardItem {
            diag_code: "HPM-BLK-001".to_owned(),
            title: "Tail Blocker".to_owned(),
            detail: "Must not sign".to_owned(),
            blocks_approval: true,
        });
        app.snapshot.review.hazards = hazards;
        app.snapshot.review.verdict_detail = "Caution summary".to_owned();
        app.snapshot.slice_revs.review_rev = 12;

        let expected_caution = collect_caution_reasons_capped(
            &app.snapshot.review.hazards,
            &app.snapshot.review.verdict_detail,
            app.snapshot.review.sign_gate.recovery_hint(),
            CAUTION_REASONS_RENDER_LIMIT,
        );
        let expected_blocking =
            collect_blocking_hazard_reasons_uncached(&app.snapshot.review.hazards);
        assert_eq!(cached_caution_reasons(&app), expected_caution);
        assert_eq!(cached_caution_reasons(&app), expected_caution);
        assert_eq!(cached_blocking_hazard_reasons(&app), expected_blocking);
        assert_eq!(cached_blocking_hazard_reasons(&app), expected_blocking);

        // Mutate verdict_detail without rev bump -> caution cache must invalidate cleanly.
        app.snapshot.review.verdict_detail = "Repeated caution \u{2014} Same detail".to_owned();
        let expected_caution_2 = collect_caution_reasons_capped(
            &app.snapshot.review.hazards,
            &app.snapshot.review.verdict_detail,
            app.snapshot.review.sign_gate.recovery_hint(),
            CAUTION_REASONS_RENDER_LIMIT,
        );
        assert_eq!(cached_caution_reasons(&app), expected_caution_2);
    }
}
