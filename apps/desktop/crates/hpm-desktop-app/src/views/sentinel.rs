//! Route 7: **`ExEx` Sentinel Shield Console — 3:14 AM Triage** (`SPEC-14`, `SPEC-17 §5.2`, Fable 5.2).
//!
//! Above the fold stays strictly calm (`<= 4` visual chunks!):
//! 1. Unambiguous `WhoMustAct` badge (`Guardian protected` / `Guardian rescue in flight` /
//!    `Your action needed` / `Needs 2 of 3 signers`)
//! 2. ONE plain-English verdict sentence (`alert.plain_verdict`)
//! 3. Currency value at risk (`alert.at_risk_display` BEFORE bps or hex!)
//! 4. Focused action row (primary action when user must act; secondary `Pause` strictly scoped
//!    to `1 position · 1h auto-resume` explicitly noting `"Does not cancel sent transactions"`).
//!
//! Technical `ExEx` feed liveness, ONNX Tier B `top_frame_indices`, `GuardV2` selector, rolling
//! 24h griefing budget, and full policy pause list sit calmly below the primary triage fold.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use hpm_app_core::{
    HeartbeatStatus, Locale, PolicyPauseState, Route, SentinelAlertView, SentinelSeverity,
    SentinelSlice, WhoMustAct, format_grouped_u128,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{
    BadgeTone, font_mono, font_sans, font_sans_medium, map_status_tone, status_badge, to_iced,
};
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};
use parking_lot::Mutex;

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, operate_hero_band, page_body,
    primary_action_button, section_rule,
};

/// Maximum secondary Sentinel alerts rendered per frame before windowing activates (`120 Hz` budget).
/// All demo fixtures hold `<= 2` alerts and render identically without a pager bar.
const SENTINEL_ALERTS_WINDOW_SIZE: usize = 12;

/// Maximum automation policy rows rendered per frame before windowing activates (`120 Hz` budget).
/// All demo fixtures hold `<= 2` policies and render identically without a pager bar.
const SENTINEL_POLICIES_WINDOW_SIZE: usize = 12;

/// Maximum per-instance entries retained in the process-local window table.
const MAX_TRACKED_APP_WINDOWS: usize = 64;

const SENTINEL_IDX_MASK: u32 = 0x00ff_ffff;
const SENTINEL_TAG_MASK: u32 = 0xff00_0000;
const MAX_SENTINEL_INDEXED_LEN: usize = 0x00ff_ffff;

/// Hashes an alert or policy identifier into `(initial_bucket, packed_tag_bits)` for open-addressed
/// lookup tables. Top bit of `packed_tag_bits` is always set so occupied entries are non-zero.
#[inline]
fn hash_sentinel_id(id: &str, mask: usize) -> (usize, u32) {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = u64::try_from(id.len()).unwrap_or(0).wrapping_mul(K);
    let (chunks, rem) = id.as_bytes().as_chunks::<8>();
    for &chunk in chunks {
        h = (h.rotate_left(5) ^ u64::from_le_bytes(chunk)).wrapping_mul(K);
    }
    for &b in rem {
        h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    let tag_bits = (u32::try_from((h >> 57) & 0x7f).unwrap_or(0) | 0x80) << 24;
    let mask_u64 = u64::try_from(mask).unwrap_or(0);
    let bucket = usize::try_from(h & mask_u64).unwrap_or(0);
    (bucket, tag_bits)
}

fn prepare_index_table(count: usize, table: &mut Vec<u32>) -> Option<usize> {
    if count == 0 || count > MAX_SENTINEL_INDEXED_LEN {
        table.clear();
        return None;
    }
    let cap = count.saturating_mul(2).max(8).checked_next_power_of_two()?;
    table.clear();
    table.resize(cap, 0);
    Some(cap)
}

/// Builds a flat 4-byte packed `(tag8 | raw_idx24)` open-addressed multi-index over every non-lead
/// entry in `tail_alerts` without cloning any `event_id` strings.
fn build_tail_alert_id_index(
    tail_alerts: &[SentinelAlertView],
    lead_id_str: &str,
    table: &mut Vec<u32>,
) -> bool {
    let Some(cap) = prepare_index_table(tail_alerts.len(), table) else {
        return false;
    };
    let mask = cap.saturating_sub(1);
    for (raw_idx, alert) in tail_alerts.iter().enumerate() {
        if alert.event_id.as_str() == lead_id_str {
            continue;
        }
        let Ok(idx_u32) = u32::try_from(raw_idx) else {
            table.clear();
            return false;
        };
        let (mut pos, tag_bits) = hash_sentinel_id(&alert.event_id, mask);
        for _ in 0..cap {
            let entry = table.get(pos).copied().unwrap_or(0);
            if entry == 0 {
                if let Some(dst) = table.get_mut(pos) {
                    *dst = tag_bits | idx_u32;
                }
                break;
            }
            pos = pos.wrapping_add(1) & mask;
        }
    }
    true
}

/// Resolves sorted logical (lead-deduplicated) indices for all expanded non-lead alerts in
/// `O(K log K)` using `alert_id_index`. Returns `false` if an un-bumped in-place slice mutation is
/// detected so the caller falls back cleanly to a full linear scan.
fn collect_expanded_via_index(
    tail_alerts: &[SentinelAlertView],
    lead_id_str: &str,
    dup_tail_indices: &[usize],
    alert_id_index: &[u32],
    expanded_details: &BTreeSet<String>,
    out_logical: &mut Vec<usize>,
) -> bool {
    let cap = alert_id_index.len();
    if cap == 0 {
        return false;
    }
    let mask = cap.saturating_sub(1);
    out_logical.clear();
    for key in expanded_details {
        if key.as_str() == lead_id_str {
            continue;
        }
        let (mut pos, tag_bits) = hash_sentinel_id(key, mask);
        for _ in 0..cap {
            let entry = alert_id_index.get(pos).copied().unwrap_or(0);
            if entry == 0 {
                break;
            }
            let raw_idx = usize::try_from(entry & SENTINEL_IDX_MASK).unwrap_or(usize::MAX);
            let Some(alert) = tail_alerts.get(raw_idx) else {
                out_logical.clear();
                return false;
            };
            let entry_tag = entry & SENTINEL_TAG_MASK;
            if entry_tag == tag_bits && alert.event_id == *key {
                if alert.event_id.as_str() == lead_id_str {
                    out_logical.clear();
                    return false;
                }
                let logical_idx = if dup_tail_indices.is_empty() {
                    raw_idx
                } else {
                    raw_idx.saturating_sub(dup_tail_indices.partition_point(|&d| d < raw_idx))
                };
                out_logical.push(logical_idx);
            } else if entry_tag != hash_sentinel_id(&alert.event_id, mask).1 {
                out_logical.clear();
                return false;
            }
            pos = pos.wrapping_add(1) & mask;
        }
    }
    out_logical.sort_unstable();
    true
}

/// Builds a flat 4-byte packed `(tag8 | idx24)` open-addressed first-match index over
/// `policies` without cloning any `policy_id` strings.
fn build_policy_id_index(
    policies: &[hpm_app_core::PolicyStatusView],
    table: &mut Vec<u32>,
) -> bool {
    let Some(cap) = prepare_index_table(policies.len(), table) else {
        return false;
    };
    let mask = cap.saturating_sub(1);
    for (idx, pol) in policies.iter().enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            table.clear();
            return false;
        };
        let (mut pos, tag_bits) = hash_sentinel_id(&pol.policy_id, mask);
        for _ in 0..cap {
            let entry = table.get(pos).copied().unwrap_or(0);
            if entry == 0 {
                if let Some(dst) = table.get_mut(pos) {
                    *dst = tag_bits | idx_u32;
                }
                break;
            }
            if (entry & SENTINEL_TAG_MASK) == tag_bits {
                let existing = usize::try_from(entry & SENTINEL_IDX_MASK).unwrap_or(usize::MAX);
                if policies
                    .get(existing)
                    .is_some_and(|p| p.policy_id == pol.policy_id)
                {
                    break;
                }
            }
            pos = pos.wrapping_add(1) & mask;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyIndexLookup {
    Hit(Option<usize>),
    Stale,
}

/// Looks up the first index in `policies` matching `policy_id` in `O(1)`. Returns
/// [`PolicyIndexLookup::Stale`] if an un-bumped in-place mutation is detected along the probe
/// chain so the caller can invalidate and fall back to a linear scan.
fn lookup_policy_id_index(
    policies: &[hpm_app_core::PolicyStatusView],
    policy_id_index: &[u32],
    policy_id: &str,
) -> PolicyIndexLookup {
    let cap = policy_id_index.len();
    if cap == 0 {
        return PolicyIndexLookup::Stale;
    }
    let mask = cap.saturating_sub(1);
    let (mut pos, tag_bits) = hash_sentinel_id(policy_id, mask);
    for _ in 0..cap {
        let entry = policy_id_index.get(pos).copied().unwrap_or(0);
        if entry == 0 {
            return PolicyIndexLookup::Hit(None);
        }
        let idx = usize::try_from(entry & SENTINEL_IDX_MASK).unwrap_or(usize::MAX);
        let Some(pol) = policies.get(idx) else {
            return PolicyIndexLookup::Stale;
        };
        let entry_tag = entry & SENTINEL_TAG_MASK;
        if entry_tag == tag_bits && pol.policy_id == policy_id {
            return PolicyIndexLookup::Hit(Some(idx));
        }
        if entry_tag != hash_sentinel_id(&pol.policy_id, mask).1 {
            return PolicyIndexLookup::Stale;
        }
        pos = pos.wrapping_add(1) & mask;
    }
    PolicyIndexLookup::Hit(None)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PolicyLookupCache {
    valid: bool,
    sentinel_rev: u64,
    policies_ptr: usize,
    policies_len: usize,
    lead_policy_id: String,
    first_policy_id: String,
    mid_policy_id: String,
    last_policy_id: String,
    matched_idx: Option<usize>,
    /// Lazy flat 4-byte `(tag8 | idx24)` first-match index built on repeated distinct lookups
    /// against an unchanged `policies` slice (zero `String` clones).
    policy_id_index: Vec<u32>,
    policy_id_index_built: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AlertIndexCache {
    valid: bool,
    sentinel_rev: u64,
    alerts_ptr: usize,
    alerts_len: usize,
    lead_event_id: String,
    first_tail_id: String,
    mid_tail_id: String,
    last_tail_id: String,
    /// Sorted indices inside `tail_alerts` (`alerts[1..]`) matching `lead_event_id`.
    dup_tail_indices: Vec<usize>,
    /// Lazy flat 4-byte `(tag8 | raw_idx24)` open-addressed multi-index for `O(K)` expand toggles
    /// without scanning all `tail_alerts` or cloning any `event_id` strings.
    alert_id_index: Vec<u32>,
    alert_id_index_built: bool,
    /// Exact snapshot of `expanded_sentinel_details` for which `expanded_logical_indices` is valid.
    expanded_valid: bool,
    expanded_keys: Vec<String>,
    /// Sorted logical (lead-deduplicated) indices of all expanded tail alerts.
    expanded_logical_indices: Vec<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SentinelWindowState {
    alerts_start: usize,
    policies_start: usize,
    policy_cache: PolicyLookupCache,
    alert_cache: AlertIndexCache,
}

#[derive(Clone, Copy, Debug)]
struct SentinelFramePlan {
    matching_pol_idx: Option<usize>,
    other_alerts_total: usize,
    has_dup_lead: bool,
    alerts_windowed: bool,
    policies_windowed: bool,
    app_key: usize,
    alert_start: usize,
    alert_end: usize,
    /// When `has_dup_lead` is true, holds the exact raw indices in `tail_alerts` for the
    /// `visible_raw_len` rendered secondary alerts (`<= SENTINEL_ALERTS_WINDOW_SIZE`).
    visible_raw_indices: [usize; SENTINEL_ALERTS_WINDOW_SIZE],
    visible_raw_len: usize,
    expanded_off_page_idx: Option<usize>,
    pol_start: usize,
    pol_end: usize,
}

/// Map a logical (lead-deduplicated) tail index to its exact raw index in `tail_alerts`
/// in `O(log D)` time given sorted duplicate-lead positions `dup_tail_indices`.
fn logical_to_raw_tail_index(logical_idx: usize, dup_tail_indices: &[usize]) -> usize {
    let mut lo = 0_usize;
    let mut hi = dup_tail_indices.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let p_mid = dup_tail_indices.get(mid).copied().unwrap_or(usize::MAX);
        if p_mid.saturating_sub(mid) <= logical_idx {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    logical_idx.saturating_add(lo)
}

/// Find the smallest logical index in sorted `expanded_logical_indices` outside
/// `[alert_start, alert_end)` in `O(log E)` time.
fn first_off_page_expanded(
    expanded_logical_indices: &[usize],
    alert_start: usize,
    alert_end: usize,
) -> Option<usize> {
    if let Some(&first) = expanded_logical_indices.first()
        && first < alert_start
    {
        return Some(first);
    }
    let pos = expanded_logical_indices.partition_point(|&idx| idx < alert_end);
    expanded_logical_indices.get(pos).copied()
}

fn has_non_lead_expanded(expanded_details: &BTreeSet<String>, lead_alert_id: Option<&str>) -> bool {
    match expanded_details.len() {
        0 => false,
        1 => lead_alert_id.is_none_or(|id| !expanded_details.contains(id)),
        _ => true,
    }
}

fn resolve_sentinel_frame_plan(app: &HpmDesktopApp, se: &SentinelSlice) -> SentinelFramePlan {
    let lead = se.alerts.first();
    let lead_alert_id = lead.map(|a| a.event_id.as_str());
    let tail_alerts = se.alerts.get(1..).unwrap_or(&[]);
    let needs_alert_cache = tail_alerts.len() > SENTINEL_ALERTS_WINDOW_SIZE;
    let needs_policy_cache = se.policies.len() > SENTINEL_POLICIES_WINDOW_SIZE;

    if !needs_alert_cache && !needs_policy_cache {
        let matching_pol_idx = lead.and_then(|l| {
            se.policies
                .iter()
                .position(|pol| pol.policy_id == l.policy_id)
        });
        let mut visible_raw_indices = [0_usize; SENTINEL_ALERTS_WINDOW_SIZE];
        let mut visible_raw_len = 0_usize;
        let mut has_dup_lead = false;
        for (raw_idx, a) in tail_alerts.iter().enumerate() {
            if Some(a.event_id.as_str()) == lead_alert_id {
                has_dup_lead = true;
            } else if let Some(slot) = visible_raw_indices.get_mut(visible_raw_len) {
                *slot = raw_idx;
                visible_raw_len = visible_raw_len.saturating_add(1);
            }
        }
        return SentinelFramePlan {
            matching_pol_idx,
            other_alerts_total: visible_raw_len,
            has_dup_lead,
            alerts_windowed: false,
            policies_windowed: false,
            app_key: 0,
            alert_start: 0,
            alert_end: visible_raw_len,
            visible_raw_indices,
            visible_raw_len,
            expanded_off_page_idx: None,
            pol_start: 0,
            pol_end: se.policies.len(),
        };
    }

    let sentinel_rev = app.snapshot.slice_revs.sentinel_rev;
    let app_key = app_window_key(app);
    let mut map = sentinel_window_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    let st = map.entry(app_key).or_default();

    // 1. Resolve `matching_pol_idx` in O(1) steady-state and O(1) across lead-policy changes via
    //    lazy packed index with unconditional target & tag self-validation.
    let matching_pol_idx = if let Some(l) = lead {
        if needs_policy_cache {
            let pol_ptr = se.policies.as_ptr().addr();
            let pol_len = se.policies.len();
            let first_pol_id = se.policies.first().map_or("", |p| p.policy_id.as_str());
            let mid_pol_id = se
                .policies
                .get(pol_len / 2)
                .map_or("", |p| p.policy_id.as_str());
            let last_pol_id = se.policies.last().map_or("", |p| p.policy_id.as_str());
            let pc = &mut st.policy_cache;
            let struct_same = pc.valid
                && pc.sentinel_rev == sentinel_rev
                && pc.policies_ptr == pol_ptr
                && pc.policies_len == pol_len
                && pc.first_policy_id == first_pol_id
                && pc.mid_policy_id == mid_pol_id
                && pc.last_policy_id == last_pol_id;
            let prev_spot_ok = pc.matched_idx.is_none_or(|idx| {
                se.policies
                    .get(idx)
                    .is_some_and(|p| p.policy_id == pc.lead_policy_id)
            });

            let target_policy_id = l.policy_id.as_str();
            if struct_same && prev_spot_ok && pc.lead_policy_id == target_policy_id {
                pc.matched_idx
            } else if struct_same && prev_spot_ok {
                if !pc.policy_id_index_built {
                    pc.policy_id_index_built =
                        build_policy_id_index(&se.policies, &mut pc.policy_id_index);
                }
                let found = if pc.policy_id_index_built {
                    match lookup_policy_id_index(
                        &se.policies,
                        &pc.policy_id_index,
                        target_policy_id,
                    ) {
                        PolicyIndexLookup::Hit(indexed) => indexed,
                        PolicyIndexLookup::Stale => {
                            pc.policy_id_index.clear();
                            pc.policy_id_index_built = false;
                            se.policies
                                .iter()
                                .position(|pol| pol.policy_id == target_policy_id)
                        }
                    }
                } else {
                    se.policies
                        .iter()
                        .position(|pol| pol.policy_id == target_policy_id)
                };
                pc.matched_idx = found;
                target_policy_id.clone_into(&mut pc.lead_policy_id);
                found
            } else {
                pc.policy_id_index.clear();
                pc.policy_id_index_built = false;
                pc.matched_idx = se
                    .policies
                    .iter()
                    .position(|pol| pol.policy_id == l.policy_id);
                pc.sentinel_rev = sentinel_rev;
                pc.policies_ptr = pol_ptr;
                pc.policies_len = pol_len;
                l.policy_id.clone_into(&mut pc.lead_policy_id);
                first_pol_id.clone_into(&mut pc.first_policy_id);
                mid_pol_id.clone_into(&mut pc.mid_policy_id);
                last_pol_id.clone_into(&mut pc.last_policy_id);
                pc.valid = true;
                pc.matched_idx
            }
        } else {
            se.policies
                .iter()
                .position(|pol| pol.policy_id == l.policy_id)
        }
    } else {
        None
    };

    // 2. Resolve duplicate-lead index map & counts in O(1) steady-state.
    let (
        other_alerts_total,
        has_dup_lead,
        alert_start,
        alert_end,
        visible_raw_indices,
        visible_raw_len,
        expanded_off_page_idx,
    ) = if needs_alert_cache {
        let alerts_ptr = se.alerts.as_ptr().addr();
        let alerts_len = se.alerts.len();
        let lead_id_str = lead_alert_id.unwrap_or("");
        let first_tail_id = tail_alerts.first().map_or("", |a| a.event_id.as_str());
        let mid_tail_id = tail_alerts
            .get(tail_alerts.len() / 2)
            .map_or("", |a| a.event_id.as_str());
        let last_tail_id = tail_alerts.last().map_or("", |a| a.event_id.as_str());
        let ac = &mut st.alert_cache;
        let dup_spots_valid = ac.dup_tail_indices.first().is_none_or(|&idx| {
            tail_alerts
                .get(idx)
                .is_some_and(|a| a.event_id.as_str() == lead_id_str)
        }) && ac.dup_tail_indices.last().is_none_or(|&idx| {
            tail_alerts
                .get(idx)
                .is_some_and(|a| a.event_id.as_str() == lead_id_str)
        });
        let alert_cache_hit = ac.valid
            && ac.sentinel_rev == sentinel_rev
            && ac.alerts_ptr == alerts_ptr
            && ac.alerts_len == alerts_len
            && ac.lead_event_id == lead_id_str
            && ac.first_tail_id == first_tail_id
            && ac.mid_tail_id == mid_tail_id
            && ac.last_tail_id == last_tail_id
            && dup_spots_valid;

        if !alert_cache_hit {
            ac.dup_tail_indices.clear();
            for (raw_idx, a) in tail_alerts.iter().enumerate() {
                if a.event_id.as_str() == lead_id_str {
                    ac.dup_tail_indices.push(raw_idx);
                }
            }
            ac.sentinel_rev = sentinel_rev;
            ac.alerts_ptr = alerts_ptr;
            ac.alerts_len = alerts_len;
            lead_id_str.clone_into(&mut ac.lead_event_id);
            first_tail_id.clone_into(&mut ac.first_tail_id);
            mid_tail_id.clone_into(&mut ac.mid_tail_id);
            last_tail_id.clone_into(&mut ac.last_tail_id);
            ac.alert_id_index.clear();
            ac.alert_id_index_built = false;
            ac.valid = true;
            ac.expanded_valid = false;
        }

        let has_dup = !ac.dup_tail_indices.is_empty();
        let other_total = tail_alerts.len().saturating_sub(ac.dup_tail_indices.len());
        let (a_start, a_end) =
            resolve_paged_window(st.alerts_start, other_total, SENTINEL_ALERTS_WINDOW_SIZE);
        st.alerts_start = a_start;

        let mut visible_raw_indices = [0_usize; SENTINEL_ALERTS_WINDOW_SIZE];
        let mut visible_raw_len = 0_usize;
        if has_dup {
            let page_count = a_end.saturating_sub(a_start);
            for offset in 0..page_count {
                let raw_idx =
                    logical_to_raw_tail_index(a_start.saturating_add(offset), &ac.dup_tail_indices);
                if let Some(slot) = visible_raw_indices.get_mut(visible_raw_len) {
                    *slot = raw_idx;
                    visible_raw_len = visible_raw_len.saturating_add(1);
                }
            }
        }

        // 3. Resolve `expanded_off_page_idx` in O(1) when only lead is expanded, O(log E) cached,
        //    or O(K log K) on expand/collapse toggles via the lazy packed alert-ID index.
        let expanded_off_page = if other_total <= SENTINEL_ALERTS_WINDOW_SIZE
            || !has_non_lead_expanded(&app.expanded_sentinel_details, lead_alert_id)
        {
            if ac.expanded_valid {
                ac.expanded_keys.clear();
                ac.expanded_logical_indices.clear();
                ac.expanded_valid = false;
            }
            None
        } else {
            let expanded_matches = ac.expanded_valid
                && ac.expanded_keys.len() == app.expanded_sentinel_details.len()
                && ac
                    .expanded_keys
                    .iter()
                    .zip(app.expanded_sentinel_details.iter())
                    .all(|(cached, cur)| cached == cur);
            if !expanded_matches {
                let mut key_idx = 0_usize;
                for key in &app.expanded_sentinel_details {
                    if let Some(slot) = ac.expanded_keys.get_mut(key_idx) {
                        key.clone_into(slot);
                    } else {
                        ac.expanded_keys.push(key.to_owned());
                    }
                    key_idx = key_idx.saturating_add(1);
                }
                ac.expanded_keys.truncate(key_idx);

                let use_index = tail_alerts.len() <= MAX_SENTINEL_INDEXED_LEN
                    && app.expanded_sentinel_details.len().saturating_mul(4) < tail_alerts.len();
                let mut resolved_via_index = false;
                if use_index {
                    if !ac.alert_id_index_built {
                        ac.alert_id_index_built = build_tail_alert_id_index(
                            tail_alerts,
                            lead_id_str,
                            &mut ac.alert_id_index,
                        );
                    }
                    if ac.alert_id_index_built {
                        resolved_via_index = collect_expanded_via_index(
                            tail_alerts,
                            lead_id_str,
                            &ac.dup_tail_indices,
                            &ac.alert_id_index,
                            &app.expanded_sentinel_details,
                            &mut ac.expanded_logical_indices,
                        );
                        if !resolved_via_index {
                            ac.alert_id_index.clear();
                            ac.alert_id_index_built = false;
                        }
                    }
                }
                if !resolved_via_index {
                    ac.expanded_logical_indices.clear();
                    let mut logical_idx = 0_usize;
                    for a in tail_alerts {
                        if a.event_id.as_str() == lead_id_str {
                            continue;
                        }
                        if app.expanded_sentinel_details.contains(&a.event_id) {
                            ac.expanded_logical_indices.push(logical_idx);
                        }
                        logical_idx = logical_idx.saturating_add(1);
                    }
                }
                ac.expanded_valid = true;
            }
            first_off_page_expanded(&ac.expanded_logical_indices, a_start, a_end)
        };

        (
            other_total,
            has_dup,
            a_start,
            a_end,
            visible_raw_indices,
            visible_raw_len,
            expanded_off_page,
        )
    } else {
        let mut visible_raw_indices = [0_usize; SENTINEL_ALERTS_WINDOW_SIZE];
        let mut visible_raw_len = 0_usize;
        let mut has_dup = false;
        for (raw_idx, a) in tail_alerts.iter().enumerate() {
            if Some(a.event_id.as_str()) == lead_alert_id {
                has_dup = true;
            } else if let Some(slot) = visible_raw_indices.get_mut(visible_raw_len) {
                *slot = raw_idx;
                visible_raw_len = visible_raw_len.saturating_add(1);
            }
        }
        st.alerts_start = 0;
        (
            visible_raw_len,
            has_dup,
            0,
            visible_raw_len,
            visible_raw_indices,
            visible_raw_len,
            None,
        )
    };

    let (pol_start, pol_end) = resolve_paged_window(
        st.policies_start,
        se.policies.len(),
        SENTINEL_POLICIES_WINDOW_SIZE,
    );
    st.policies_start = pol_start;

    SentinelFramePlan {
        matching_pol_idx,
        other_alerts_total,
        has_dup_lead,
        alerts_windowed: other_alerts_total > SENTINEL_ALERTS_WINDOW_SIZE,
        policies_windowed: se.policies.len() > SENTINEL_POLICIES_WINDOW_SIZE,
        app_key,
        alert_start,
        alert_end,
        visible_raw_indices,
        visible_raw_len,
        expanded_off_page_idx,
        pol_start,
        pol_end,
    }
}

static SENTINEL_WINDOWS: OnceLock<Mutex<HashMap<usize, SentinelWindowState>>> = OnceLock::new();

fn sentinel_window_store() -> &'static Mutex<HashMap<usize, SentinelWindowState>> {
    SENTINEL_WINDOWS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn app_window_key(app: &HpmDesktopApp) -> usize {
    Arc::as_ptr(&app.core).addr()
}

/// Clamp and resolve `[start, end)` page bounds for a list of `total` items with `window_size`.
const fn resolve_paged_window(start: usize, total: usize, window_size: usize) -> (usize, usize) {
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

fn set_alerts_window_start(app_key: usize, new_start: usize, total: usize) {
    let (clamped, _) = resolve_paged_window(new_start, total, SENTINEL_ALERTS_WINDOW_SIZE);
    let mut map = sentinel_window_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    map.entry(app_key).or_default().alerts_start = clamped;
}

fn set_policies_window_start(app_key: usize, new_start: usize, total: usize) {
    let (clamped, _) = resolve_paged_window(new_start, total, SENTINEL_POLICIES_WINDOW_SIZE);
    let mut map = sentinel_window_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    map.entry(app_key).or_default().policies_start = clamped;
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
        iced::Color::TRANSPARENT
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

fn who_must_act_badge_props(
    who: WhoMustAct,
    custom_label: &str,
) -> (GlacierSymbol, Cow<'_, str>, BadgeTone) {
    let label = if custom_label.trim().is_empty() {
        Cow::Borrowed(match who {
            WhoMustAct::GuardianHandled => "Guardian protected",
            WhoMustAct::GuardianInFlight => "Guardian rescue in flight",
            WhoMustAct::UserActionRequired => "Your action needed",
            WhoMustAct::MultiSigCoSignNeeded => "Needs 2 of 3 signers",
        })
    } else if custom_label.contains('_') {
        Cow::Owned(humanize_snake_title(custom_label))
    } else {
        Cow::Borrowed(custom_label)
    };
    match who {
        WhoMustAct::GuardianHandled => (GlacierSymbol::FinalSealed, label, BadgeTone::Lagoon),
        WhoMustAct::GuardianInFlight => (GlacierSymbol::Live, label, BadgeTone::Signal),
        WhoMustAct::UserActionRequired => (GlacierSymbol::Critical, label, BadgeTone::Critical),
        WhoMustAct::MultiSigCoSignNeeded => {
            (GlacierSymbol::AwaitingApproval, label, BadgeTone::Saffron)
        }
    }
}

/// Render the Sentinel Shield 3:14 AM triage console.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let se = &app.snapshot.sentinel;
    let frame_plan = resolve_sentinel_frame_plan(app, se);
    let locale = app.snapshot.shell.locale;
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let well = to_iced(p.well);
    let rule = to_iced(p.line_hair);
    let bw = theme.materials.tokens.control_border_px;

    let sub_bar = dark_sub_bar(
        &[
            (
                "Sentinel Shield",
                true,
                DesktopMessage::Navigate(Route::Sentinel),
            ),
            (
                "Bridge Sagas",
                false,
                DesktopMessage::Navigate(Route::Sagas),
            ),
        ],
        theme,
    );

    let now_ms = app.snapshot.shell.now_unix_ms;
    // P0-07: Never show nominal green while unresolved_count > 0!
    let effective_severity =
        if se.unresolved_count > 0 && se.overall_severity == SentinelSeverity::Nominal {
            SentinelSeverity::Caution
        } else {
            se.overall_severity
        };
    let overall_sym = match effective_severity {
        SentinelSeverity::Nominal => GlacierSymbol::FinalSealed,
        SentinelSeverity::Caution => GlacierSymbol::Caution,
        SentinelSeverity::High | SentinelSeverity::Critical => GlacierSymbol::Critical,
    };
    let hero_badge_label = if se.unresolved_count > 0 {
        format!(
            "{} unresolved · {} unack",
            se.unresolved_count, se.unacknowledged_count
        )
    } else if se.unacknowledged_count > 0 {
        format!("{} unacknowledged", se.unacknowledged_count)
    } else {
        "All resolved".to_owned()
    };
    let header = operate_hero_band(
        "Sentinel Shield",
        se.summary.clone(),
        Some(status_badge(
            overall_sym,
            hero_badge_label,
            map_status_tone(effective_severity.tone()),
            theme,
        )),
        theme,
    );

    // P0-07 / P1-17: Alert-pipeline heartbeat banner — silence never masquerades as safety!
    let heartbeat_banner: Option<Element<'a, DesktopMessage>> = match &se.heartbeat_status {
        Some(
            HeartbeatStatus::EmitAlert {
                label,
                silence_secs,
                ..
            }
            | HeartbeatStatus::SilentUnwatched {
                label,
                silence_secs,
                ..
            },
        ) => {
            let warn_bg = to_iced(p.garnet_wash);
            let warn_ink = to_iced(p.garnet_ink);
            Some(
                container(
                    row![
                        status_badge(
                            GlacierSymbol::Critical,
                            label.clone(),
                            BadgeTone::Critical,
                            theme,
                        ),
                        text(format!(
                            "Sentinel alert pipeline has been silent for {}s. Positions are not actively monitored until heartbeat recovers.",
                            format_grouped_u128(u128::from(*silence_secs), locale)
                        ))
                        .size(12.2)
                        .font(font_sans_medium())
                        .color(warn_ink)
                        .width(Length::Fill),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([12, 16])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(warn_bg)),
                    border: Border {
                        color: warn_ink,
                        width: 1.5,
                        radius: radius::CARD.into(),
                    },
                    ..container::Style::default()
                })
                .into(),
            )
        }
        _ => None,
    };

    // Calm overnight morning summary + wake preference toggle
    let overnight_row: Option<Element<'a, DesktopMessage>> =
        se.overnight_summary.as_ref().map(|ov| {
            container(
                row![
                    status_badge(
                        GlacierSymbol::Succeeded,
                        format!("{} handled overnight", ov.handled_count),
                        BadgeTone::Lagoon,
                        theme,
                    ),
                    text(ov.headline.as_str())
                        .size(12.5)
                        .font(font_sans())
                        .color(ink2_c)
                        .width(Length::Fill),
                    ghost_chip_button(
                        if se.wake_on_handled_guardian {
                            "Wake on Guardian saves: On"
                        } else {
                            "Wake on Guardian saves: Off"
                        },
                        se.wake_on_handled_guardian,
                        DesktopMessage::ToggleWakeOnHandledGuardian,
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([10, 14])
            .style(move |_t| container::Style {
                background: Some(Background::Color(surface)),
                border: Border {
                    color: rule,
                    width: bw,
                    radius: radius::INPUT.into(),
                },
                ..container::Style::default()
            })
            .into()
        });

    // 1. Primary 3:14 AM Triage Lead (`<= 4` calm chunks above the fold!)
    let lead_card: Element<'a, DesktopMessage> = if let Some(lead) = se.alerts.first() {
        let (who_sym, who_label, who_tone) =
            who_must_act_badge_props(lead.who_must_act, &lead.outcome_label);
        let is_crit = matches!(lead.severity, SentinelSeverity::Critical)
            && matches!(lead.who_must_act, WhoMustAct::UserActionRequired);
        let verdict_text = if lead.plain_verdict.trim().is_empty() {
            lead.summary.as_str()
        } else {
            lead.plain_verdict.as_str()
        };
        let at_risk: Cow<'_, str> = if lead.at_risk_display.trim().is_empty() {
            Cow::Owned(format!(
                "Est. {} avoided vs {} exit cost",
                format_grouped_bps(lead.avoided_loss_bps, locale),
                format_grouped_bps(lead.exit_cost_bps, locale),
            ))
        } else {
            Cow::Borrowed(lead.at_risk_display.as_str())
        };
        let lead_expanded = app.expanded_sentinel_details.contains(&lead.event_id);
        let lead_block = format_grouped_block(lead.block_number, locale);
        let lead_trigger = humanize_if_snake(&lead.trigger_kind);
        let card_bg = if is_crit {
            to_iced(p.garnet_wash)
        } else {
            surface
        };
        let card_border = if is_crit { to_iced(p.garnet_ink) } else { rule };
        // Bind pause strictly to the lead alert's owning policy — never fall back to an unrelated policy!
        let matching_pol = frame_plan
            .matching_pol_idx
            .and_then(|idx| se.policies.get(idx));

        let mut action_row = row![].spacing(10).align_y(Alignment::Center);
        if !lead.resolved
            && matches!(
                lead.who_must_act,
                WhoMustAct::UserActionRequired | WhoMustAct::MultiSigCoSignNeeded
            )
        {
            action_row = action_row.push(primary_action_button(
                "Prepare emergency exit",
                DesktopMessage::PrepareSentinelExit(lead.event_id.clone()),
                theme,
            ));
        }
        let can_snooze_lead = lead.resolved || !matches!(lead.severity, SentinelSeverity::Critical);
        action_row = action_row
            .push(ghost_chip_button(
                if lead.acknowledged {
                    "Acknowledged"
                } else {
                    "Acknowledge"
                },
                lead.acknowledged,
                DesktopMessage::AckSentinelAlert(lead.event_id.clone()),
                theme,
            ))
            .push(ghost_chip_button_opt(
                if lead.resolved {
                    "Resolved"
                } else {
                    "Mark resolved"
                },
                lead.resolved,
                (!lead.resolved)
                    .then_some(DesktopMessage::ResolveSentinelAlert(lead.event_id.clone())),
                theme,
            ))
            .push(ghost_chip_button_opt(
                if !can_snooze_lead {
                    "Critical (no snooze)"
                } else if lead.silenced_until_unix_ms.is_some() {
                    "Snoozed 1h"
                } else {
                    "Snooze 1h"
                },
                lead.silenced_until_unix_ms.is_some(),
                can_snooze_lead
                    .then_some(DesktopMessage::SilenceSentinelAlert(lead.event_id.clone())),
                theme,
            ))
            .push(ghost_chip_button(
                if lead_expanded {
                    "Hide details"
                } else {
                    "Details"
                },
                lead_expanded,
                DesktopMessage::ToggleSentinelDetails(lead.event_id.clone()),
                theme,
            ));
        if let Some(pol) = matching_pol {
            let (pause_lbl, pause_active, pause_enabled) = policy_pause_button_state(pol, now_ms);
            action_row = action_row
                .push(container(text("")).width(Length::Fill))
                .push(ghost_chip_button_opt(
                    pause_lbl,
                    pause_active,
                    pause_enabled.then_some(DesktopMessage::PausePolicy {
                        policy_id: pol.policy_id.clone(),
                        position_id: pol.position_id.clone(),
                    }),
                    theme,
                ));
        }

        let mut lead_col = column![
            // Chunk 1: Who must act badge + chain/time
            row![
                status_badge(who_sym, who_label.into_owned(), who_tone, theme),
                text(format!(
                    "{} · {lead_trigger} · Block {lead_block}",
                    lead.chain_label
                ))
                .size(12.0)
                .font(font_mono())
                .color(ink2_c),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            // Chunk 2: ONE plain-English verdict sentence
            text(verdict_text)
                .size(21.0)
                .font(font_sans_medium())
                .color(if is_crit {
                    to_iced(p.garnet_ink)
                } else {
                    ink_c
                }),
            // Chunk 3: Currency at risk BEFORE bps
            row![
                column![
                    text("Value at risk")
                        .size(11.5)
                        .font(font_sans())
                        .color(ink2_c),
                    text(at_risk)
                        .size(28.0)
                        .font(font_sans_medium())
                        .color(ink_c),
                ]
                .spacing(2),
                container(text("")).width(Length::Fixed(24.0)),
                column![
                    text("Counterfactual edge")
                        .size(11.5)
                        .font(font_sans())
                        .color(ink2_c),
                    text(format!(
                        "Saves {} vs {} exit cost",
                        format_grouped_bps(lead.avoided_loss_bps, locale),
                        format_grouped_bps(lead.exit_cost_bps, locale),
                    ))
                    .size(13.5)
                    .font(font_mono())
                    .color(ink2_c),
                ]
                .spacing(4),
            ]
            .align_y(Alignment::End),
            // Chunk 4: Focused action row + honest non-cancellation note
            action_row,
            text("Pause stops future automated triggers for 1 position and auto-resumes after 1h. Does not cancel sent transactions.")
                .size(11.2)
                .font(font_sans())
                .color(ink3_c),
        ]
        .spacing(14);

        if lead_expanded {
            let frames_str = format_frame_indices(&lead.top_frame_indices);
            lead_col = lead_col.push(
                container(
                    text(format!(
                        "Policy {}  ·  Block {lead_block}  ·  GuardV2 {}  ·  ONNX Tier B frames {frames_str}  ·  ΔL {} vs C_total {}",
                        humanize_policy_id(&lead.policy_id),
                        lead.guard_selector,
                        format_grouped_bps(lead.avoided_loss_bps, locale),
                        format_grouped_bps(lead.exit_cost_bps, locale),
                    ))
                    .size(11.2)
                    .font(font_mono())
                    .color(ink2_c),
                )
                .width(Length::Fill)
                .padding([8, 12])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(well)),
                    border: Border {
                        color: rule,
                        width: 1.0,
                        radius: radius::INPUT.into(),
                    },
                    ..container::Style::default()
                }),
            );
        }

        container(lead_col)
            .width(Length::Fill)
            .padding([22, 26])
            .style(move |_t| container::Style {
                background: Some(Background::Color(card_bg)),
                border: Border {
                    color: card_border,
                    width: if is_crit { 2.0 } else { 1.0 },
                    radius: radius::CARD.into(),
                },
                ..container::Style::default()
            })
            .into()
    } else {
        container(
            row![
                status_badge(
                    GlacierSymbol::FinalSealed,
                    "Guardian protected",
                    BadgeTone::Lagoon,
                    theme,
                ),
                text("All watched positions are within limits. Zero alerts require action.")
                    .size(16.0)
                    .font(font_sans_medium())
                    .color(ink_c),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([22, 26])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: rule,
                width: bw,
                radius: radius::CARD.into(),
            },
            ..container::Style::default()
        })
        .into()
    };

    let tail_alerts = se.alerts.get(1..).unwrap_or(&[]);
    let other_alerts_total = frame_plan.other_alerts_total;
    let alerts_windowed = frame_plan.alerts_windowed;
    let policies_windowed = frame_plan.policies_windowed;
    let app_key = frame_plan.app_key;
    let alert_start = frame_plan.alert_start;
    let alert_end = frame_plan.alert_end;
    let pol_start = frame_plan.pol_start;
    let pol_end = frame_plan.pol_end;

    // Additional open alerts & handled events (excludes lead alert above so nothing duplicates!)
    let mut alerts_list = column![
        text("Other Incidents & Handled Activity")
            .size(16.5)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
    ]
    .spacing(8);

    let mut page_alerts_buf: [Option<&SentinelAlertView>; SENTINEL_ALERTS_WINDOW_SIZE] =
        [None; SENTINEL_ALERTS_WINDOW_SIZE];
    let mut page_alerts_len = 0_usize;
    if frame_plan.has_dup_lead {
        for &raw_idx in frame_plan
            .visible_raw_indices
            .get(..frame_plan.visible_raw_len)
            .unwrap_or(&[])
        {
            if let Some(alert) = tail_alerts.get(raw_idx)
                && let Some(slot) = page_alerts_buf.get_mut(page_alerts_len)
            {
                *slot = Some(alert);
                page_alerts_len = page_alerts_len.saturating_add(1);
            }
        }
    } else {
        for alert in tail_alerts.get(alert_start..alert_end).unwrap_or(&[]) {
            if let Some(slot) = page_alerts_buf.get_mut(page_alerts_len) {
                *slot = Some(alert);
                page_alerts_len = page_alerts_len.saturating_add(1);
            }
        }
    }

    for alert in page_alerts_buf
        .get(..page_alerts_len)
        .unwrap_or(&[])
        .iter()
        .flatten()
        .copied()
    {
        let (ws, wl, wt) = who_must_act_badge_props(alert.who_must_act, &alert.outcome_label);
        let expanded = app.expanded_sentinel_details.contains(&alert.event_id);
        let plain = if alert.plain_verdict.trim().is_empty() {
            alert.summary.as_str()
        } else {
            alert.plain_verdict.as_str()
        };
        let block_txt = format_grouped_block(alert.block_number, locale);
        let policy_label = humanize_policy_id(&alert.policy_id);
        let trigger_label = humanize_if_snake(&alert.trigger_kind);

        let mut summary_col = column![
            row![
                status_badge(ws, wl.into_owned(), wt, theme),
                text(format!("{} · {trigger_label}", alert.chain_label))
                    .size(13.0)
                    .font(font_sans_medium())
                    .color(ink_c),
                text(format!("· {policy_label} · Block {block_txt}"))
                    .size(11.4)
                    .font(font_mono())
                    .color(ink3_c),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(plain).size(12.8).font(font_sans()).color(ink2_c),
        ]
        .spacing(4)
        .width(Length::Fill);

        if expanded {
            let frames_str = format_frame_indices(&alert.top_frame_indices);
            summary_col = summary_col.push(
                container(
                    text(format!(
                        "GuardV2 {}  ·  ONNX Tier B frames {frames_str}  ·  ΔL {} vs C_total {}  ·  policy {}",
                        alert.guard_selector,
                        format_grouped_bps(alert.avoided_loss_bps, locale),
                        format_grouped_bps(alert.exit_cost_bps, locale),
                        alert.policy_id,
                    ))
                    .size(11.0)
                    .font(font_mono())
                    .color(ink3_c),
                )
                .width(Length::Fill)
                .padding([6, 10])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(well)),
                    border: Border {
                        color: rule,
                        width: 1.0,
                        radius: radius::INPUT.into(),
                    },
                    ..container::Style::default()
                }),
            );
        }

        let can_snooze = alert.resolved || !matches!(alert.severity, SentinelSeverity::Critical);
        let mut alert_btns = row![
            ghost_chip_button(
                if expanded { "Hide details" } else { "Details" },
                expanded,
                DesktopMessage::ToggleSentinelDetails(alert.event_id.clone()),
                theme,
            ),
            ghost_chip_button(
                if alert.acknowledged { "Ack'd" } else { "Ack" },
                alert.acknowledged,
                DesktopMessage::AckSentinelAlert(alert.event_id.clone()),
                theme,
            ),
            ghost_chip_button_opt(
                if alert.resolved {
                    "Resolved"
                } else {
                    "Resolve"
                },
                alert.resolved,
                (!alert.resolved)
                    .then_some(DesktopMessage::ResolveSentinelAlert(alert.event_id.clone(),)),
                theme,
            ),
            ghost_chip_button_opt(
                if !can_snooze {
                    "No snooze"
                } else if alert.silenced_until_unix_ms.is_some() {
                    "Snoozed"
                } else {
                    "Snooze 1h"
                },
                alert.silenced_until_unix_ms.is_some(),
                can_snooze.then_some(DesktopMessage::SilenceSentinelAlert(alert.event_id.clone())),
                theme,
            ),
        ]
        .spacing(6);
        if !alert.resolved
            && matches!(
                alert.who_must_act,
                WhoMustAct::UserActionRequired | WhoMustAct::MultiSigCoSignNeeded
            )
        {
            alert_btns = alert_btns.push(ghost_chip_button(
                "Prepare exit",
                true,
                DesktopMessage::PrepareSentinelExit(alert.event_id.clone()),
                theme,
            ));
        }

        alerts_list = alerts_list
            .push(
                row![
                    summary_col,
                    column![
                        text(if alert.at_risk_display.is_empty() {
                            Cow::Owned(format_grouped_bps(alert.avoided_loss_bps, locale))
                        } else {
                            Cow::Borrowed(alert.at_risk_display.as_str())
                        })
                        .size(13.5)
                        .font(font_mono())
                        .color(ink_c),
                        alert_btns,
                    ]
                    .spacing(6)
                    .align_x(Alignment::End),
                ]
                .spacing(16)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
    }

    if alerts_windowed {
        let page_num = alert_start / SENTINEL_ALERTS_WINDOW_SIZE + 1;
        let total_pages = other_alerts_total.div_ceil(SENTINEL_ALERTS_WINDOW_SIZE);
        let max_start = total_pages
            .saturating_sub(1)
            .saturating_mul(SENTINEL_ALERTS_WINDOW_SIZE);
        let can_prev = alert_start > 0;
        let can_next = alert_end < other_alerts_total;
        let prev_start = alert_start.saturating_sub(SENTINEL_ALERTS_WINDOW_SIZE);
        let next_start = alert_start
            .saturating_add(SENTINEL_ALERTS_WINDOW_SIZE)
            .min(max_start);

        let expanded_off_page_idx = frame_plan.expanded_off_page_idx;

        let mut alert_pager = row![
            text(format!(
                "Showing alerts {}\u{2013}{} of {} \u{00b7} page {}/{}",
                format_grouped_u128(
                    u128::try_from(alert_start.saturating_add(1)).unwrap_or(1),
                    locale
                ),
                format_grouped_u128(u128::try_from(alert_end).unwrap_or(0), locale),
                format_grouped_u128(u128::try_from(other_alerts_total).unwrap_or(0), locale),
                page_num,
                total_pages,
            ))
            .size(11.4)
            .font(font_mono())
            .color(ink3_c),
            container(text("")).width(Length::Fill),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if let Some(exp_idx) = expanded_off_page_idx {
            let target_start =
                (exp_idx / SENTINEL_ALERTS_WINDOW_SIZE).saturating_mul(SENTINEL_ALERTS_WINDOW_SIZE);
            alert_pager = alert_pager.push(pager_chip_button(
                format!("Jump to expanded (#{})", exp_idx.saturating_add(1)),
                true,
                Some(move || {
                    set_alerts_window_start(app_key, target_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ));
        }

        alert_pager = alert_pager
            .push(pager_chip_button(
                "First",
                false,
                can_prev.then_some(move || {
                    set_alerts_window_start(app_key, 0, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Prev",
                false,
                can_prev.then_some(move || {
                    set_alerts_window_start(app_key, prev_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Next",
                false,
                can_next.then_some(move || {
                    set_alerts_window_start(app_key, next_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Last",
                false,
                can_next.then_some(move || {
                    set_alerts_window_start(app_key, max_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ));

        alerts_list = alerts_list.push(container(alert_pager).width(Length::Fill).padding([4, 0]));
    }

    // 4-chain ExEx feed liveness strip (open hairline cells below fold)
    let mut feeds_row = row![].spacing(18).width(Length::Fill);
    for feed in &se.feeds {
        feeds_row = feeds_row.push(
            column![
                section_rule(theme),
                row![
                    text(feed.chain_label.as_str())
                        .size(12.2)
                        .font(font_sans_medium())
                        .color(ink_c)
                        .width(Length::Fill),
                    text(feed.cadence_label.as_str())
                        .size(11.0)
                        .font(font_mono())
                        .color(ink3_c),
                ]
                .padding([6, 0]),
                text(format_grouped_block(feed.head_block, locale))
                    .size(13.5)
                    .font(font_mono())
                    .color(ink_c),
                text(format!(
                    "{} ms lag",
                    format_grouped_u128(u128::from(feed.lag_ms), locale)
                ))
                .size(11.2)
                .font(font_mono())
                .color(to_iced(match feed.tone {
                    hpm_app_core::StatusTone::Lagoon => p.lagoon_ink,
                    hpm_app_core::StatusTone::Saffron => p.saffron_ink,
                    hpm_app_core::StatusTone::Garnet => p.garnet_ink,
                    _ => p.ink_2,
                })),
            ]
            .spacing(3)
            .width(Length::FillPortion(1)),
        );
    }

    // Rolling 24h griefing budget gauge
    let cap = se.griefing_budget_cap_bps.max(1);
    let permille =
        u64::from(se.griefing_budget_used_bps.min(cap)).saturating_mul(1_000) / u64::from(cap);
    let used_part = u16::try_from(permille.clamp(1, 1_000)).unwrap_or(1);
    let free_part = 1_000_u16.saturating_sub(used_part);
    let bar_fill = to_iced(p.signal_ink);
    let budget_bar: Element<'a, DesktopMessage> = if free_part == 0 {
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(bar_fill)),
                ..container::Style::default()
            })
            .into()
    } else {
        row![
            container(text(""))
                .width(Length::FillPortion(used_part))
                .height(Length::Fill)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(bar_fill)),
                    ..container::Style::default()
                }),
            container(text(""))
                .width(Length::FillPortion(free_part))
                .height(Length::Fill),
        ]
        .height(Length::Fill)
        .into()
    };

    let budget_section = column![
        row![
            text("Rolling 24h protection budget")
                .size(12.2)
                .font(font_sans_medium())
                .color(ink2_c),
            container(text("")).width(Length::Fill),
            text(format!(
                "{} / {} spent",
                format_grouped_u128(u128::from(se.griefing_budget_used_bps), locale),
                format_grouped_bps(se.griefing_budget_cap_bps, locale),
            ))
            .size(11.8)
            .font(font_mono())
            .color(ink_c),
        ],
        container(budget_bar)
            .width(Length::Fill)
            .height(Length::Fixed(6.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(well)),
                border: Border {
                    color: rule,
                    width: 1.0,
                    radius: 3.0.into(),
                },
                ..container::Style::default()
            }),
    ]
    .spacing(6);

    // Non-custodial disarm-only policy pause table (`1 position · 1h auto-resume`)
    let mut pol_col = column![
        text("Watched Automation Policies")
            .size(16.5)
            .font(font_sans_medium())
            .color(ink_c),
        text("Disarm-only pause is scoped to 1 position · 1h auto-resume. Does not cancel sent transactions.")
            .size(11.5)
            .font(font_sans())
            .color(ink3_c),
        section_rule(theme),
    ]
    .spacing(6);

    let visible_policies = se.policies.get(pol_start..pol_end).unwrap_or(&[]);
    for pol in visible_policies {
        let scope_txt = pol
            .position_id
            .as_deref()
            .map_or(Cow::Borrowed("1 position"), humanize_position_id);
        let policy_title = humanize_policy_id(&pol.policy_id);
        let policy_kind = humanize_policy_kind(&pol.kind);
        let (pol_sym, pol_badge_lbl, pol_tone, pol_sub) = match &pol.pause_state {
            PolicyPauseState::Active => (
                GlacierSymbol::Succeeded,
                "Armed".to_owned(),
                BadgeTone::Lagoon,
                format!("Scope: {scope_txt} · 1h auto-resume"),
            ),
            PolicyPauseState::PendingConfirmation => (
                GlacierSymbol::Live,
                "Pause pending…".to_owned(),
                BadgeTone::Signal,
                format!("Scope: {scope_txt} · awaiting guardian confirmation"),
            ),
            PolicyPauseState::PausedConfirmed => {
                let rem_min = pol
                    .paused_until_unix_ms
                    .map_or(60, |u| u.saturating_sub(now_ms) / 60_000);
                (
                    GlacierSymbol::AwaitingApproval,
                    format!("Paused · {rem_min}m left"),
                    BadgeTone::Saffron,
                    format!("Scope: {scope_txt} · confirmed paused ({rem_min}m until auto-resume)"),
                )
            }
            PolicyPauseState::Failed { reason } => (
                GlacierSymbol::Critical,
                "Pause failed".to_owned(),
                BadgeTone::Critical,
                format!("Scope: {scope_txt} · {reason}"),
            ),
        };
        let (btn_lbl, btn_active, btn_enabled) = policy_pause_button_state(pol, now_ms);
        let sub_color = if matches!(pol.pause_state, PolicyPauseState::Failed { .. }) {
            to_iced(p.garnet_ink)
        } else {
            ink3_c
        };
        pol_col = pol_col
            .push(
                row![
                    status_badge(pol_sym, pol_badge_lbl, pol_tone, theme),
                    column![
                        text(format!("{policy_title} · {policy_kind}"))
                            .size(13.0)
                            .font(font_sans_medium())
                            .color(ink_c),
                        text(pol_sub).size(11.2).font(font_sans()).color(sub_color),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    ghost_chip_button_opt(
                        btn_lbl,
                        btn_active,
                        btn_enabled.then_some(DesktopMessage::PausePolicy {
                            policy_id: pol.policy_id.clone(),
                            position_id: pol.position_id.clone(),
                        }),
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
    }

    if policies_windowed {
        let total_policies = se.policies.len();
        let page_num = pol_start / SENTINEL_POLICIES_WINDOW_SIZE + 1;
        let total_pages = total_policies.div_ceil(SENTINEL_POLICIES_WINDOW_SIZE);
        let max_start = total_pages
            .saturating_sub(1)
            .saturating_mul(SENTINEL_POLICIES_WINDOW_SIZE);
        let can_prev = pol_start > 0;
        let can_next = pol_end < total_policies;
        let prev_start = pol_start.saturating_sub(SENTINEL_POLICIES_WINDOW_SIZE);
        let next_start = pol_start
            .saturating_add(SENTINEL_POLICIES_WINDOW_SIZE)
            .min(max_start);

        let pol_pager = row![
            text(format!(
                "Showing policies {}\u{2013}{} of {} \u{00b7} page {}/{}",
                format_grouped_u128(
                    u128::try_from(pol_start.saturating_add(1)).unwrap_or(1),
                    locale
                ),
                format_grouped_u128(u128::try_from(pol_end).unwrap_or(0), locale),
                format_grouped_u128(u128::try_from(total_policies).unwrap_or(0), locale),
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
                    set_policies_window_start(app_key, 0, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Prev",
                false,
                can_prev.then_some(move || {
                    set_policies_window_start(app_key, prev_start, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Next",
                false,
                can_next.then_some(move || {
                    set_policies_window_start(app_key, next_start, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Last",
                false,
                can_next.then_some(move || {
                    set_policies_window_start(app_key, max_start, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        pol_col = pol_col.push(container(pol_pager).width(Length::Fill).padding([4, 0]));
    }

    let mut page_col = column![].spacing(22).max_width(1_240.0).width(Length::Fill);
    if let Some(hb) = heartbeat_banner {
        page_col = page_col.push(hb);
    }
    if let Some(ov) = overnight_row {
        page_col = page_col.push(ov);
    }
    page_col = page_col
        .push(lead_card)
        .push(alerts_list)
        .push(feeds_row)
        .push(budget_section)
        .push(pol_col);

    let body = page_body(
        container(page_col)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .into(),
    );

    column![sub_bar, header, body].width(Length::Fill).into()
}

fn policy_pause_button_state(
    pol: &hpm_app_core::PolicyStatusView,
    now_ms: u64,
) -> (String, bool, bool) {
    match &pol.pause_state {
        PolicyPauseState::Active => ("Pause · 1 pos · 1h".to_owned(), false, true),
        PolicyPauseState::PendingConfirmation => ("Confirming pause…".to_owned(), true, false),
        PolicyPauseState::PausedConfirmed => {
            let rem_min = pol
                .paused_until_unix_ms
                .map_or(60, |u| u.saturating_sub(now_ms) / 60_000);
            (format!("Paused ({rem_min}m)"), true, false)
        }
        PolicyPauseState::Failed { .. } => ("Retry pause · 1h".to_owned(), false, true),
    }
}

fn format_grouped_block(block_number: u64, locale: Locale) -> String {
    format!("#{}", format_grouped_u128(u128::from(block_number), locale))
}

fn format_grouped_bps(bps: u32, locale: Locale) -> String {
    format!("{} bps", format_grouped_u128(u128::from(bps), locale))
}

fn format_frame_indices(indices: &[u16]) -> String {
    if indices.is_empty() {
        return "none".to_owned();
    }
    let mut out = String::with_capacity(indices.len().saturating_mul(6).saturating_add(2));
    out.push('[');
    for (i, idx) in indices.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "#{idx}");
    }
    out.push(']');
    out
}

fn humanize_position_id(raw: &str) -> Cow<'_, str> {
    match raw.trim() {
        "pos_base_pendle_pt" => Cow::Borrowed("Pendle v4 PT-Beefy CLM (Base)"),
        "pos_op_velodrome" => Cow::Borrowed("Velodrome Stable Vault (Optimism)"),
        "pos_base_aero_cl" => Cow::Borrowed("Aerodrome Slipstream WETH/USDC (Base)"),
        "pos_eth_aave_v3" => Cow::Borrowed("Aave v3 wstETH / USDC Carry (Ethereum)"),
        "pos_arb_morpho" => Cow::Borrowed("Morpho Blue cbBTC Vault (Arbitrum)"),
        other => {
            let trimmed = other.strip_prefix("pos_").unwrap_or(other);
            Cow::Owned(humanize_snake_title(trimmed))
        }
    }
}

fn humanize_policy_id(raw: &str) -> Cow<'_, str> {
    match raw.trim() {
        "base_clmm_shield" => Cow::Borrowed("Base CLMM Shield"),
        "op_stable_compound" => Cow::Borrowed("Optimism Stable Compound"),
        other => Cow::Owned(humanize_snake_title(other)),
    }
}

fn humanize_policy_kind(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("protect") {
        Cow::Borrowed("Protection")
    } else if trimmed.eq_ignore_ascii_case("compound") {
        Cow::Borrowed("Auto-compound")
    } else if trimmed.eq_ignore_ascii_case("rebalance") {
        Cow::Borrowed("Rebalance")
    } else {
        Cow::Owned(humanize_snake_title(raw))
    }
}

fn humanize_if_snake(raw: &str) -> Cow<'_, str> {
    if raw.contains('_') {
        Cow::Owned(humanize_snake_title(raw))
    } else {
        Cow::Borrowed(raw)
    }
}

fn humanize_snake_title(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(8));
    for (idx, word) in raw.split(['_', '-']).filter(|w| !w.is_empty()).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let mapped = if word.eq_ignore_ascii_case("clmm") {
            Some("CLMM")
        } else if word.eq_ignore_ascii_case("clm") {
            Some("CLM")
        } else if word.eq_ignore_ascii_case("usdc") {
            Some("USDC")
        } else if word.eq_ignore_ascii_case("weth") {
            Some("WETH")
        } else if word.eq_ignore_ascii_case("eth") {
            Some("Ethereum")
        } else if word.eq_ignore_ascii_case("op") {
            Some("Optimism")
        } else if word.eq_ignore_ascii_case("arb") {
            Some("Arbitrum")
        } else if word.eq_ignore_ascii_case("pt") {
            Some("PT")
        } else if word.eq_ignore_ascii_case("sy") {
            Some("SY")
        } else if word.eq_ignore_ascii_case("lp") {
            Some("LP")
        } else if word.eq_ignore_ascii_case("rpc") {
            Some("RPC")
        } else if word.eq_ignore_ascii_case("amm") {
            Some("AMM")
        } else if word.eq_ignore_ascii_case("dex") {
            Some("DEX")
        } else if word.eq_ignore_ascii_case("nft") {
            Some("NFT")
        } else if word.eq_ignore_ascii_case("btc") {
            Some("BTC")
        } else if word.eq_ignore_ascii_case("tvl") {
            Some("TVL")
        } else {
            None
        };
        if let Some(acronym) = mapped {
            out.push_str(acronym);
        } else {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                for ch in first.to_uppercase() {
                    out.push(ch);
                }
                for ch in chars {
                    out.push(ch.to_ascii_lowercase());
                }
            }
        }
    }
    if out.is_empty() { raw.to_owned() } else { out }
}

#[cfg(test)]
mod tests {
    use hpm_app_core::Locale;

    use super::{
        SENTINEL_ALERTS_WINDOW_SIZE, SENTINEL_POLICIES_WINDOW_SIZE, format_grouped_block,
        format_grouped_bps, humanize_policy_id, humanize_position_id, resolve_paged_window,
    };

    #[test]
    fn formats_blocks_and_bps_with_locale_grouping() {
        assert_eq!(
            format_grouped_block(54_218_400, Locale::EnUs),
            "#54,218,400"
        );
        assert_eq!(
            format_grouped_block(54_218_400, Locale::DeCh),
            "#54\u{2019}218\u{2019}400"
        );
        assert_eq!(format_grouped_bps(1_420, Locale::EnUs), "1,420 bps");
        assert_eq!(format_grouped_bps(1_420, Locale::DeCh), "1\u{2019}420 bps");
    }

    #[test]
    fn humanizes_known_and_fallback_policy_and_position_ids() {
        assert_eq!(
            humanize_position_id("pos_base_pendle_pt"),
            "Pendle v4 PT-Beefy CLM (Base)"
        );
        assert_eq!(
            humanize_position_id("pos_op_velodrome"),
            "Velodrome Stable Vault (Optimism)"
        );
        assert_eq!(
            humanize_position_id("pos_arb_curve_lp"),
            "Arbitrum Curve LP"
        );
        assert_eq!(humanize_policy_id("base_clmm_shield"), "Base CLMM Shield");
        assert_eq!(
            humanize_policy_id("op_stable_compound"),
            "Optimism Stable Compound"
        );
    }

    #[test]
    fn sentinel_window_bounds_cover_small_and_large_lists_without_drift() {
        // Small demo fixtures stay unwindowed from 0..len.
        assert_eq!(
            resolve_paged_window(0, 1, SENTINEL_ALERTS_WINDOW_SIZE),
            (0, 1)
        );
        assert_eq!(
            resolve_paged_window(0, 2, SENTINEL_POLICIES_WINDOW_SIZE),
            (0, 2)
        );
        assert_eq!(resolve_paged_window(32, 2, 12), (0, 2));

        // 499 secondary alerts page cleanly across 42 pages reaching the final partial page.
        assert_eq!(resolve_paged_window(0, 499, 12), (0, 12));
        assert_eq!(resolve_paged_window(12, 499, 12), (12, 24));
        assert_eq!(resolve_paged_window(492, 499, 12), (492, 499));
        // Overshoot clamps cleanly to the last page start.
        assert_eq!(resolve_paged_window(999, 499, 12), (492, 499));

        // 100 policies page cleanly across 9 pages (final partial page 96..100).
        assert_eq!(resolve_paged_window(0, 100, 12), (0, 12));
        assert_eq!(resolve_paged_window(96, 100, 12), (96, 100));
        assert_eq!(resolve_paged_window(200, 100, 12), (96, 100));
    }

    #[test]
    fn logical_to_raw_tail_index_matches_linear_filter_across_adversarial_layouts() {
        use super::logical_to_raw_tail_index;

        let cases: &[(&str, usize, &[usize])] = &[
            ("no_dups", 20, &[]),
            ("single_first", 10, &[0]),
            ("leading_run", 10, &[0, 1, 2, 3]),
            ("trailing_run", 10, &[7, 8, 9]),
            ("interleaved", 12, &[0, 2, 3, 5, 9, 11]),
            ("all_dups", 6, &[0, 1, 2, 3, 4, 5]),
        ];

        for &(name, total, dups) in cases {
            let expected_non_dups: Vec<usize> = (0..total).filter(|i| !dups.contains(i)).collect();
            for (logical, &expected_raw) in expected_non_dups.iter().enumerate() {
                assert_eq!(
                    logical_to_raw_tail_index(logical, dups),
                    expected_raw,
                    "mismatch on case {name} logical={logical}"
                );
            }
        }

        // Large adversarial layout: 4,990 duplicates scattered across 5,000 items leaving 10 non-dups.
        let mut big_dups = Vec::with_capacity(4_990);
        let mut big_non_dups = Vec::with_capacity(10);
        for i in 0..5_000_usize {
            if i % 500 == 250 {
                big_non_dups.push(i);
            } else {
                big_dups.push(i);
            }
        }
        for (logical, &expected_raw) in big_non_dups.iter().enumerate() {
            assert_eq!(logical_to_raw_tail_index(logical, &big_dups), expected_raw);
        }
    }

    #[test]
    fn first_off_page_expanded_matches_linear_scan_across_boundaries() {
        use super::first_off_page_expanded;

        let sorted_sets: &[&[usize]] = &[
            &[],
            &[0],
            &[11],
            &[12],
            &[0, 1, 2, 11],
            &[0, 1, 2, 12, 99],
            &[12, 13, 23, 24],
            &[5, 12, 15, 23, 24, 500],
        ];
        let windows = [(0, 12), (12, 24), (24, 36), (492, 504)];

        for &set in sorted_sets {
            for (start, end) in windows {
                let expected = set.iter().copied().find(|&idx| idx < start || idx >= end);
                assert_eq!(
                    first_off_page_expanded(set, start, end),
                    expected,
                    "set={set:?} window=[{start}, {end})"
                );
            }
        }
    }

    #[test]
    fn sentinel_frame_plan_matches_reference_across_mutations_paging_and_duplicates() {
        use hpm_app_core::TestHarnessConfig;

        use super::{
            app_window_key, format_frame_indices, humanize_snake_title,
            resolve_sentinel_frame_plan, set_alerts_window_start,
        };
        use crate::store::HpmDesktopApp;

        fn ref_visible_and_counts(
            app: &HpmDesktopApp,
        ) -> (Option<usize>, usize, Vec<String>, Option<usize>) {
            let se = &app.snapshot.sentinel;
            let lead = se.alerts.first();
            let lead_id = lead.map(|a| a.event_id.as_str());
            let matching_pol =
                lead.and_then(|l| se.policies.iter().position(|p| p.policy_id == l.policy_id));
            let tail = se.alerts.get(1..).unwrap_or(&[]);
            let filtered: Vec<&hpm_app_core::SentinelAlertView> = tail
                .iter()
                .filter(|a| Some(a.event_id.as_str()) != lead_id)
                .collect();
            let total = filtered.len();
            let plan = resolve_sentinel_frame_plan(app, se);
            let visible: Vec<String> = filtered
                .get(plan.alert_start..plan.alert_end)
                .unwrap_or(&[])
                .iter()
                .map(|a| a.event_id.clone())
                .collect();
            let off_page = if total > SENTINEL_ALERTS_WINDOW_SIZE
                && !app.expanded_sentinel_details.is_empty()
            {
                filtered.iter().enumerate().find_map(|(idx, a)| {
                    ((idx < plan.alert_start || idx >= plan.alert_end)
                        && app.expanded_sentinel_details.contains(&a.event_id))
                    .then_some(idx)
                })
            } else {
                None
            };
            (matching_pol, total, visible, off_page)
        }

        fn actual_visible(
            app: &HpmDesktopApp,
        ) -> (Option<usize>, usize, Vec<String>, Option<usize>) {
            let se = &app.snapshot.sentinel;
            let tail = se.alerts.get(1..).unwrap_or(&[]);
            let plan = resolve_sentinel_frame_plan(app, se);
            let visible: Vec<String> = if plan.has_dup_lead {
                plan.visible_raw_indices
                    .get(..plan.visible_raw_len)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|&idx| tail.get(idx).map(|a| a.event_id.clone()))
                    .collect()
            } else {
                tail.get(plan.alert_start..plan.alert_end)
                    .unwrap_or(&[])
                    .iter()
                    .map(|a| a.event_id.clone())
                    .collect()
            };
            (
                plan.matching_pol_idx,
                plan.other_alerts_total,
                visible,
                plan.expanded_off_page_idx,
            )
        }

        let cfg = TestHarnessConfig {
            fixture_mode: true,
            ..TestHarnessConfig::default()
        };
        let mut app = HpmDesktopApp::from_config(cfg, None, false);

        // Edge 1: Demo small fixture
        assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));

        // Edge 2: Large 200 alerts + 100 policies with duplicate lead alerts scattered
        let base_alert = app.snapshot.sentinel.alerts.first().cloned();
        let base_pol = app.snapshot.sentinel.policies.first().cloned();
        assert!(base_alert.is_some() && base_pol.is_some());
        if let (Some(a0), Some(p0)) = (base_alert, base_pol) {
            app.snapshot.sentinel.alerts.clear();
            for i in 0..200_usize {
                let mut a = a0.clone();
                a.event_id = if i == 0 || i == 1 || i == 25 || i == 199 {
                    "ev_lead".to_owned()
                } else {
                    format!("ev_{i}")
                };
                if i == 0 {
                    a.policy_id = "pol_77".to_owned();
                }
                app.snapshot.sentinel.alerts.push(a);
            }
            app.snapshot.sentinel.policies.clear();
            for i in 0..100_usize {
                let mut p = p0.clone();
                p.policy_id = format!("pol_{i}");
                app.snapshot.sentinel.policies.push(p);
            }
            app.snapshot.slice_revs.sentinel_rev += 1;

            // Warm cache + verify cold & warm parity
            assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));
            assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));

            // Lead-only expanded -> off_page stays None
            app.expanded_sentinel_details.insert("ev_lead".to_owned());
            assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));
            assert_eq!(actual_visible(&app).3, None);

            // Off-page alert expanded (without bumping sentinel_rev!)
            app.expanded_sentinel_details.insert("ev_180".to_owned());
            let res = actual_visible(&app);
            assert_eq!(res, ref_visible_and_counts(&app));
            assert!(res.3.is_some());

            // Page to last page -> expanded_off_page_idx updates cleanly without cache stale bug
            let key = app_window_key(&app);
            set_alerts_window_start(key, 192, res.1);
            assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));
            // Second frame on same page hits warm cache
            assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));

            // Page to page containing ev_180 -> off_page becomes None
            if let Some(exp_idx) = res.3 {
                let target_page =
                    (exp_idx / SENTINEL_ALERTS_WINDOW_SIZE) * SENTINEL_ALERTS_WINDOW_SIZE;
                set_alerts_window_start(key, target_page, res.1);
                assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));
                assert_eq!(actual_visible(&app).3, None);
            }

            // Direct mutation of matching policy (swapping policy 77 to index 12) + rev bump
            app.snapshot.sentinel.policies.swap(12, 77);
            app.snapshot.slice_revs.sentinel_rev += 1;
            let swapped = actual_visible(&app);
            assert_eq!(swapped, ref_visible_and_counts(&app));
            assert_eq!(swapped.0, Some(12));

            // Direct swap WITHOUT rev bump still catches invalidation via self-check!
            app.snapshot.sentinel.policies.swap(12, 55);
            let swapped_no_rev = actual_visible(&app);
            assert_eq!(swapped_no_rev, ref_visible_and_counts(&app));
            assert_eq!(swapped_no_rev.0, Some(55));

            // Empty alerts & empty policies
            app.snapshot.sentinel.alerts.clear();
            app.snapshot.sentinel.policies.clear();
            app.snapshot.slice_revs.sentinel_rev += 1;
            assert_eq!(actual_visible(&app), ref_visible_and_counts(&app));
        }

        // Formatting helpers parity (Unicode + empty + multi-frame)
        assert_eq!(format_frame_indices(&[]), "none");
        assert_eq!(format_frame_indices(&[7]), "[#7]");
        assert_eq!(format_frame_indices(&[0, 12, 999]), "[#0, #12, #999]");
        assert_eq!(humanize_snake_title("ÉTHEREUM_v2"), "Éthereum V2");
        assert_eq!(humanize_snake_title("base_clmm_usdc"), "Base CLMM USDC");
    }

    #[test]
    fn packed_alert_and_policy_indexes_match_linear_oracle_across_toggles_dups_and_unbumped_swaps()
    {
        use hpm_app_core::TestHarnessConfig;

        use super::{
            SENTINEL_ALERTS_WINDOW_SIZE, app_window_key, resolve_sentinel_frame_plan,
            set_alerts_window_start,
        };
        use crate::store::HpmDesktopApp;

        fn ref_oracle(app: &HpmDesktopApp) -> (Option<usize>, usize, Option<usize>) {
            let se = &app.snapshot.sentinel;
            let lead = se.alerts.first();
            let lead_id = lead.map(|a| a.event_id.as_str());
            let matching_pol = lead.and_then(|l| {
                se.policies
                    .iter()
                    .position(|pol| pol.policy_id == l.policy_id)
            });
            let tail = se.alerts.get(1..).unwrap_or(&[]);
            let other: Vec<&hpm_app_core::SentinelAlertView> = tail
                .iter()
                .filter(|a| Some(a.event_id.as_str()) != lead_id)
                .collect();
            let total = other.len();
            let plan = resolve_sentinel_frame_plan(app, se);
            let off_page = if total > SENTINEL_ALERTS_WINDOW_SIZE {
                other.iter().enumerate().find_map(|(idx, a)| {
                    ((idx < plan.alert_start || idx >= plan.alert_end)
                        && app.expanded_sentinel_details.contains(&a.event_id))
                    .then_some(idx)
                })
            } else {
                None
            };
            (matching_pol, total, off_page)
        }

        let cfg = TestHarnessConfig {
            fixture_mode: true,
            ..TestHarnessConfig::default()
        };
        let mut app = HpmDesktopApp::from_config(cfg, None, false);
        let a0 = app.snapshot.sentinel.alerts.first().cloned();
        let p0 = app.snapshot.sentinel.policies.first().cloned();
        assert!(a0.is_some() && p0.is_some());
        if let (Some(a0), Some(p0)) = (a0, p0) {
            app.snapshot.sentinel.alerts.clear();
            for i in 0..512_usize {
                let mut a = a0.clone();
                a.event_id = if i == 0 || i == 7 || i == 131 || i == 511 {
                    "ev_lead".to_owned()
                } else if i == 40 || i == 310 {
                    "ev_dup_non_lead".to_owned()
                } else {
                    format!("ev_{i:04}")
                };
                if i == 0 {
                    a.policy_id = "pol_0250".to_owned();
                }
                app.snapshot.sentinel.alerts.push(a);
            }
            app.snapshot.sentinel.policies.clear();
            for i in 0..512_usize {
                let mut p = p0.clone();
                p.policy_id = if i == 88 || i == 400 {
                    "pol_dup".to_owned()
                } else {
                    format!("pol_{i:04}")
                };
                app.snapshot.sentinel.policies.push(p);
            }
            app.snapshot.slice_revs.sentinel_rev += 1;

            // Rapidly toggle expanded alerts (including lead, duplicate non-lead, and missing keys).
            for target in [
                "ev_lead",
                "ev_0400",
                "ev_dup_non_lead",
                "ev_missing",
                "ev_0020",
                "ev_0400",
                "ev_dup_non_lead",
                "ev_0505",
            ] {
                if !app.expanded_sentinel_details.remove(target) {
                    app.expanded_sentinel_details.insert(target.to_owned());
                }
                let plan = resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel);
                assert_eq!(
                    (
                        plan.matching_pol_idx,
                        plan.other_alerts_total,
                        plan.expanded_off_page_idx
                    ),
                    ref_oracle(&app)
                );
            }

            // Jump page to cover the first duplicate non-lead alert and verify second occurrence is found off-page.
            app.expanded_sentinel_details.clear();
            app.expanded_sentinel_details
                .insert("ev_dup_non_lead".to_owned());
            let key = app_window_key(&app);
            let p1 = resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel);
            assert_eq!(p1.expanded_off_page_idx, Some(38));
            set_alerts_window_start(key, 36, p1.other_alerts_total);
            let p2 = resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel);
            assert_eq!(p2.expanded_off_page_idx, Some(307));
            assert_eq!(
                (
                    p2.matching_pol_idx,
                    p2.other_alerts_total,
                    p2.expanded_off_page_idx
                ),
                ref_oracle(&app)
            );

            // Step lead.policy_id across distinct, duplicate (first-match), and missing IDs.
            for pol_id in ["pol_0010", "pol_dup", "pol_missing", "pol_0511", "pol_dup"] {
                if let Some(lead) = app.snapshot.sentinel.alerts.first_mut() {
                    lead.policy_id = pol_id.to_owned();
                }
                let plan = resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel);
                assert_eq!(
                    (
                        plan.matching_pol_idx,
                        plan.other_alerts_total,
                        plan.expanded_off_page_idx
                    ),
                    ref_oracle(&app)
                );
            }
            assert_eq!(
                resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel).matching_pol_idx,
                Some(88)
            );

            // Un-bumped in-place policy swap + lead-policy change must still self-validate & match oracle.
            app.snapshot.sentinel.policies.swap(88, 222);
            let after_swap_same = resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel);
            assert_eq!(after_swap_same.matching_pol_idx, Some(222));
            app.snapshot.sentinel.policies.swap(222, 333);
            if let Some(lead) = app.snapshot.sentinel.alerts.first_mut() {
                lead.policy_id = "pol_0333".to_owned();
            }
            let after_swap_other = resolve_sentinel_frame_plan(&app, &app.snapshot.sentinel);
            assert_eq!(
                (
                    after_swap_other.matching_pol_idx,
                    after_swap_other.other_alerts_total,
                    after_swap_other.expanded_off_page_idx
                ),
                ref_oracle(&app)
            );
        }
    }
}
