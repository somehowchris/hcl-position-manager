//! Zero-PII push payload envelope validator (`NAT-008`) and non-bothering 5-tier notification
//! rate-limiter (`NAT-010`, `SPEC-17 §2.4` & `§5.5`).
//!
//! Guarantees:
//! - Unencrypted APNs/FCM envelopes contain **zero** cleartext `0x` 40-hex EVM addresses and
//!   **zero** cleartext currency/token amounts (payloads travel exclusively inside `ciphertext_b64`).
//! - At most **`2` Tier-2 Active** notifications per rolling `3,600 s` hour; excess notifications
//!   coalesce automatically via `collapse_id`.
//! - **`90 s`** multi-position correlation coalescing via `collapse_id`.
//! - Focus / Quiet Hours compliance and strictly opt-in Tier-4 `Critical-Shield` DND bypass.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::sync::Arc;

#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::de::{self, DeserializeSeed as _};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::format::format_health_factor_bps;
use crate::model::Locale;

/// Maximum unencrypted APNs/FCM envelope payload size (`4 KiB`).
pub const MAX_PUSH_ENVELOPE_BYTES: usize = 4_096;

/// Maximum non-coalesced `Active` pushes allowed per rolling hour (`SPEC-17 §5.5`).
pub const MAX_TIER2_ACTIVE_PER_HOUR: usize = 2;

/// Alias for [`MAX_TIER2_ACTIVE_PER_HOUR`] under the unambiguous `AlertLevel` namespace.
pub const MAX_ACTIVE_PER_HOUR: usize = MAX_TIER2_ACTIVE_PER_HOUR;

/// Maximum non-coalesced `Active` pushes allowed per rolling 24-hour day.
pub const MAX_ACTIVE_PER_DAY: usize = 6;

/// Maximum `TimeSensitive` pushes allowed per rolling hour (before severity-step override).
pub const MAX_TIME_SENSITIVE_PER_HOUR: usize = 2;

/// Maximum `TimeSensitive` pushes allowed per rolling 24-hour day (before severity-step override).
pub const MAX_TIME_SENSITIVE_PER_DAY: usize = 4;

/// Per-incident `TimeSensitive` cooldown window (`30 min` = `1,800,000 ms`).
pub const TIME_SENSITIVE_INCIDENT_COOLDOWN_MS: u64 = 1_800_000;

/// Maximum `Critical` pushes per incident without a required-action change (`1`).
pub const MAX_CRITICAL_PER_INCIDENT: usize = 1;

/// Rolling hour duration in milliseconds (`3,600 s`).
pub const ROLLING_HOUR_MS: u64 = 3_600_000;

/// Rolling 24-hour day duration in milliseconds (`86,400 s`).
pub const ROLLING_DAY_MS: u64 = 86_400_000;

/// Multi-position correlation coalescing window in milliseconds (`90 s`).
pub const CORRELATION_COALESCE_WINDOW_MS: u64 = 90_000;

/// Consecutive readings below trigger required before a non-imminent health alert fires (`3`).
pub const DWELL_MIN_READINGS: u8 = 3;

/// Minimum elapsed dwell span in seconds (`60 s`).
pub const DWELL_MIN_SPAN_SECS: u64 = 60;

/// Minimum elapsed dwell span in milliseconds (`60,000 ms`).
pub const DWELL_MIN_SPAN_MS: u64 = DWELL_MIN_SPAN_SECS * 1_000;

/// Projected time-to-liquidation threshold in seconds below which dwell is skipped (`15 min`).
pub const DWELL_SKIP_TTL_SECS: u64 = 900;

/// Continuous recovery hold duration in seconds required to re-arm hysteresis (`15 min`).
pub const REARM_HOLD_SECS: u64 = 900;

/// Minimum re-arm buffer above `trigger_hf_bps` (`300 bps`, or `25%` of trigger-to-liquidation gap).
pub const REARM_MIN_BUFFER_BPS: u32 = 300;

/// Silent `BackInRange` recovery banner auto-removal window in seconds (`10 min`).
pub const RECOVERY_REMOVE_AFTER_SECS: u64 = 600;

/// Watch exponential repeat backoff schedule in seconds — **action-required alerts ONLY**
/// (empty when Guardian is handling the event; cancelled immediately on cross-device ack).
pub const WATCH_REPEAT_BACKOFF_SECS: [u64; 4] = [15, 45, 120, 300];

/// Target cross-device acknowledgment propagation window (`< 2 s` = `2,000 ms`).
pub const ACK_SYNC_TARGET_MS: u64 = 2_000;

/// Re-alert offsets in seconds for acknowledged-but-unhandled action-required `Critical` alerts
/// when no exit has started (`Acknowledge != Handled`); stays silently pinned afterward.
pub const CRITICAL_UNHANDLED_REALERT_SECS: [u64; 2] = [180, 480];

/// Default snooze duration for `Active` alerts (`4 h` = `14,400 s`).
pub const SNOOZE_ACTIVE_DEFAULT_SECS: u64 = 14_400;

/// Default snooze duration for `TimeSensitive` alerts (`1 h` = `3,600 s`).
pub const SNOOZE_TIME_SENSITIVE_DEFAULT_SECS: u64 = 3_600;

/// Default local Quiet Hours start minute (`22:00` = `1,320`).
pub const QUIET_HOURS_START_MINUTE: u16 = 22 * 60;

/// Default local Quiet Hours end minute (`07:00` = `420`).
pub const QUIET_HOURS_END_MINUTE: u16 = 7 * 60;

/// Dismissals of one alert class within 7 days required to suggest demotion (`3`).
pub const AUTO_QUIET_DISMISS_THRESHOLD: u32 = 3;

/// Rolling 7-day dismissal observation window in milliseconds.
pub const AUTO_QUIET_DISMISS_WINDOW_MS: u64 = 7 * ROLLING_DAY_MS;

/// Incidents opened in 24 hours strictly above which limit-widening / Guardian is suggested (`> 3`).
pub const AUTO_QUIET_INCIDENTS_24H_THRESHOLD: u32 = 3;

/// First alert-pipeline silence threshold (`10 min` = `600 s`).
pub const HEARTBEAT_FIRST_SILENCE_SECS: u64 = 600;

/// Second (repeat) alert-pipeline silence threshold (`24 h` = `86,400 s`).
pub const HEARTBEAT_REPEAT_SILENCE_SECS: u64 = 86_400;

/// Canonical calm label emitted when the alert pipeline stops reporting heartbeats.
pub const NOT_BEING_WATCHED_LABEL: &str = "Not being watched";

/// Canonical push topic classification (`SPEC-17 §2.4`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed zero-PII push topic taxonomy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushTopicKind {
    /// Background silent cache/widget/watch sync (`content-available: 1`).
    SilentSync,
    /// Cross-chain Bridge Saga milestone or Wave-1 ready.
    Saga,
    /// Tier-3 external-wallet signing handoff transition.
    Signing,
    /// `ExEx` Sentinel threat or protection unwind event.
    Sentinel,
}

/// Non-bothering 5-tier notification hierarchy (`SPEC-17 §2.4`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-tier notification hierarchy (0..=4)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationTier {
    /// Tier 0: Silent background data push.
    Silent = 0,
    /// Tier 1: Passive summary (batched, no sound/haptic).
    Passive = 1,
    /// Tier 2: Active (subtle single tone, capped `<= 2` per rolling hour, defers in Quiet Hours).
    Active = 2,
    /// Tier 3: Time-Sensitive (signing TTL `<= 20 s`, HF breach, high Sentinel alert).
    TimeSensitive = 3,
    /// Level 4: Critical-Shield (active exploit / catastrophic hazard; DND bypass strictly opt-in).
    CriticalShield = 4,
}

/// Unambiguous namespace alias eliminating collision with `LatencyClass`, `ConfirmationGate`,
/// and `CustodyMode` (`SPEC-17 §2`).
pub type AlertLevel = NotificationTier;

/// Zero-PII encrypted push payload envelope sent through APNs / FCM / `UnifiedPush` (`NAT-008`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPiiPushEnvelope {
    /// Unique notification ID (e.g., `UUIDv7`).
    pub notification_id: String,
    /// Opaque topic kind (`silent_sync` | `saga` | `signing` | `sentinel`).
    pub topic_kind: PushTopicKind,
    /// Notification interruption tier (`0..=4`).
    pub tier: NotificationTier,
    /// OS coalescing / replacement identifier (zero addresses or amounts!).
    pub collapse_id: String,
    /// Base64-encoded AEAD ciphertext decrypted strictly on-device.
    pub ciphertext_b64: String,
    /// Optional generic unencrypted alert title (MUST contain zero addresses or currency amounts!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_generic: Option<String>,
}

/// Errors reported by [`validate_zero_pii_envelope`] and [`validate_zero_pii_json`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed zero-PII push validation error taxonomy"
)]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NotifyError {
    /// Required metadata field was empty.
    #[error("missing required push envelope field `{field}`")]
    MissingField {
        /// Empty field name.
        field: &'static str,
    },
    /// Envelope exceeded APNs/FCM 4 KiB ceiling.
    #[error("push envelope size {actual_bytes} bytes exceeds {max_bytes}-byte APNs/FCM limit")]
    EnvelopeTooLarge {
        /// Actual serialized size.
        actual_bytes: usize,
        /// Hard limit (`4,096`).
        max_bytes: usize,
    },
    /// `ciphertext_b64` failed strict base64 decoding.
    #[error("invalid base64 in ciphertext_b64")]
    InvalidCiphertextBase64,
    /// Cleartext 40-hex EVM address (`0x...`) leaked into unencrypted push metadata!
    #[error("zero-PII violation (NAT-008): cleartext EVM address detected in `{field}`")]
    CleartextAddressDetected {
        /// Offending field or `"raw_json"`.
        field: String,
    },
    /// Cleartext fiat or token currency amount leaked into unencrypted push metadata!
    #[error("zero-PII violation (NAT-008): cleartext currency amount detected in `{field}`")]
    CleartextAmountDetected {
        /// Offending field or `"raw_json"`.
        field: String,
    },
    /// Raw JSON failed to parse or re-serialize.
    #[error("push envelope codec error: {0}")]
    Codec(String),
}

/// Token symbols rejected when adjacent to numeric digits inside unencrypted push fields.
#[cfg(test)]
const CURRENCY_TOKENS: [&str; 15] = [
    "usdc", "usdt", "dai", "eth", "weth", "wsteth", "btc", "wbtc", "cbbtc", "usd", "eur", "chf",
    "gbp", "wei", "gwei",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvelopeFieldScan {
    ScanFields,
    AlreadyScanned,
}

#[inline]
fn is_b64_data_byte_u8(b: u8) -> u8 {
    u8::from((b | 0x20).wrapping_sub(b'a') < 26)
        | u8::from(b.wrapping_sub(b'0') < 10)
        | u8::from(b == b'+')
        | u8::from(b == b'/')
}

#[inline]
fn is_ascii_hex_u8(b: u8) -> u8 {
    u8::from(b.wrapping_sub(b'0') < 10) | u8::from((b | 0x20).wrapping_sub(b'a') < 6)
}

#[inline]
const fn b64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(b.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(b.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[inline]
const fn is_valid_b64_final_quad(quad: [u8; 4]) -> bool {
    let [q0, q1, q2, q3] = quad;
    if b64_sextet(q0).is_none() {
        return false;
    }
    let Some(b_val) = b64_sextet(q1) else {
        return false;
    };
    if q2 == b'=' {
        return q3 == b'=' && b_val.trailing_zeros() >= 4;
    }
    let Some(c_val) = b64_sextet(q2) else {
        return false;
    };
    if q3 == b'=' {
        return c_val.trailing_zeros() >= 2;
    }
    b64_sextet(q3).is_some()
}

/// Zero-copy strict RFC 4648 standard Base64 validator matching
/// `base64::engine::general_purpose::STANDARD.decode(s).is_ok_and(|v| !v.is_empty())`
/// (canonical `=` padding required, non-zero trailing bits rejected).
fn is_valid_nonempty_standard_base64(input: &str) -> bool {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if len < 4 || (len & 3) != 0 {
        return false;
    }
    let Some((prefix, tail)) = bytes.split_at_checked(len.saturating_sub(4)) else {
        return false;
    };
    let (chunks, remainder) = prefix.as_chunks::<16>();
    for chunk in chunks {
        let mut ok = 1u8;
        for &byte in chunk {
            ok &= is_b64_data_byte_u8(byte);
        }
        if ok == 0 {
            return false;
        }
    }
    if !remainder.iter().all(|&byte| is_b64_data_byte_u8(byte) != 0) {
        return false;
    }
    let Ok(quad) = <[u8; 4]>::try_from(tail) else {
        return false;
    };
    is_valid_b64_final_quad(quad)
}

/// Exact byte length of `s` contents after `serde_json` string escaping (excluding surrounding `"`).
fn json_escaped_str_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut extra = 0usize;
    let (chunks, remainder) = bytes.as_chunks::<16>();
    for chunk in chunks {
        let mut clean = 1u8;
        for &b in chunk {
            clean &= u8::from(b >= 0x20) & u8::from(b != b'"') & u8::from(b != b'\\');
        }
        if clean == 0 {
            for &b in chunk {
                extra = extra.saturating_add(json_escape_extra_bytes(b));
            }
        }
    }
    for &b in remainder {
        extra = extra.saturating_add(json_escape_extra_bytes(b));
    }
    bytes.len().saturating_add(extra)
}

#[inline]
const fn json_escape_extra_bytes(b: u8) -> usize {
    match b {
        b'"' | b'\\' | 0x08 | 0x09 | 0x0A | 0x0C | 0x0D => 1,
        0x00..=0x1F => 5,
        _ => 0,
    }
}

#[inline]
const fn topic_kind_wire_len(topic_kind: PushTopicKind) -> usize {
    match topic_kind {
        PushTopicKind::SilentSync => "silent_sync".len(),
        PushTopicKind::Saga => "saga".len(),
        PushTopicKind::Signing => "signing".len(),
        PushTopicKind::Sentinel => "sentinel".len(),
    }
}

#[inline]
const fn tier_wire_len(tier: NotificationTier) -> usize {
    match tier {
        NotificationTier::Silent => "silent".len(),
        NotificationTier::Passive => "passive".len(),
        NotificationTier::Active => "active".len(),
        NotificationTier::TimeSensitive => "time_sensitive".len(),
        NotificationTier::CriticalShield => "critical_shield".len(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CiphertextEscapeMode {
    PureBase64,
    NeedsEscapeScan,
}

/// Exact compact `serde_json` byte length of [`ZeroPiiPushEnvelope`] without allocating or
/// running the generic serializer.
fn exact_envelope_json_len(
    envelope: &ZeroPiiPushEnvelope,
    ciphertext_mode: CiphertextEscapeMode,
) -> usize {
    // Fixed framing for:
    // `{"notification_id":"","topic_kind":"","tier":"","collapse_id":"","ciphertext_b64":""}`
    const BASE_FRAME_BYTES: usize = 85;
    // Additional framing when `title_generic` is `Some`: `,"title_generic":""`
    const TITLE_FRAME_BYTES: usize = 19;

    let ciphertext_len = match ciphertext_mode {
        CiphertextEscapeMode::PureBase64 => envelope.ciphertext_b64.len(),
        CiphertextEscapeMode::NeedsEscapeScan => json_escaped_str_len(&envelope.ciphertext_b64),
    };
    let mut total = BASE_FRAME_BYTES
        .saturating_add(json_escaped_str_len(&envelope.notification_id))
        .saturating_add(topic_kind_wire_len(envelope.topic_kind))
        .saturating_add(tier_wire_len(envelope.tier))
        .saturating_add(json_escaped_str_len(&envelope.collapse_id))
        .saturating_add(ciphertext_len);
    if let Some(title) = envelope.title_generic.as_deref() {
        total = total
            .saturating_add(TITLE_FRAME_BYTES)
            .saturating_add(json_escaped_str_len(title));
    }
    total
}

/// Validates that a [`ZeroPiiPushEnvelope`] carries strictly encrypted payload bytes and ZERO
/// cleartext EVM addresses or currency amounts in any unencrypted metadata field (`NAT-008`).
///
/// # Errors
///
/// Returns [`NotifyError`] on missing fields, invalid base64, size `> 4,096 B`, or detected PII.
pub fn validate_zero_pii_envelope(envelope: &ZeroPiiPushEnvelope) -> Result<(), NotifyError> {
    validate_zero_pii_envelope_inner(envelope, EnvelopeFieldScan::ScanFields)
}

fn validate_zero_pii_envelope_inner(
    envelope: &ZeroPiiPushEnvelope,
    scan_mode: EnvelopeFieldScan,
) -> Result<(), NotifyError> {
    if envelope.notification_id.trim().is_empty() {
        return Err(NotifyError::MissingField {
            field: "notification_id",
        });
    }
    if envelope.collapse_id.trim().is_empty() {
        return Err(NotifyError::MissingField {
            field: "collapse_id",
        });
    }
    let trimmed_b64 = envelope.ciphertext_b64.trim();
    if trimmed_b64.is_empty() {
        return Err(NotifyError::MissingField {
            field: "ciphertext_b64",
        });
    }

    if !is_valid_nonempty_standard_base64(trimmed_b64) {
        return Err(NotifyError::InvalidCiphertextBase64);
    }

    if scan_mode == EnvelopeFieldScan::ScanFields {
        scan_unencrypted_field("notification_id", &envelope.notification_id)?;
        scan_unencrypted_field("collapse_id", &envelope.collapse_id)?;
        if let Some(title) = envelope.title_generic.as_deref() {
            scan_unencrypted_field("title_generic", title)?;
        }
    }

    let ciphertext_mode = if trimmed_b64.len() == envelope.ciphertext_b64.len() {
        CiphertextEscapeMode::PureBase64
    } else {
        CiphertextEscapeMode::NeedsEscapeScan
    };
    let actual_bytes = exact_envelope_json_len(envelope, ciphertext_mode);
    if actual_bytes > MAX_PUSH_ENVELOPE_BYTES {
        return Err(NotifyError::EnvelopeTooLarge {
            actual_bytes,
            max_bytes: MAX_PUSH_ENVELOPE_BYTES,
        });
    }
    Ok(())
}

/// Scans an unescaped RFC 8259 JSON string body starting immediately after the opening `"`.
/// Returns `Some((body, after_closing_quote))` if no `\` escape or `< 0x20` control byte appears
/// before the closing `"`, or `None` to fall back to the full `serde_json` streaming parser.
fn scan_plain_json_str(rest: &str) -> Option<(&str, &str)> {
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while let Some(chunk) = bytes.get(i..i.saturating_add(8)) {
        let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
            break;
        };
        let w = u64::from_le_bytes(arr);
        let q = w ^ 0x2222_2222_2222_2222u64;
        let s = w ^ 0x5C5C_5C5C_5C5C_5C5Cu64;
        let has_q = q.wrapping_sub(0x0101_0101_0101_0101u64) & !q;
        let has_s = s.wrapping_sub(0x0101_0101_0101_0101u64) & !s;
        let has_ctrl = w.wrapping_sub(0x2020_2020_2020_2020u64) & !w;
        let mask = (has_q | has_s | has_ctrl) & 0x8080_8080_8080_8080u64;
        if mask != 0 {
            let lane = usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0);
            let idx = i.saturating_add(lane);
            if bytes.get(idx) == Some(&b'"') {
                return Some((rest.get(..idx)?, rest.get(idx.saturating_add(1)..)?));
            }
            return None;
        }
        i = i.saturating_add(8);
    }
    while let Some(&b) = bytes.get(i) {
        if b == b'"' {
            return Some((rest.get(..i)?, rest.get(i.saturating_add(1)..)?));
        }
        if b == b'\\' || b < 0x20 {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HexPrefixSighting {
    None,
    Possible,
}

/// Fused single-pass 16-byte SIMD-friendly scanner for a canonical Base64 JSON string body
/// starting immediately after the opening `"`.
///
/// Packs Base64 invalid-byte bit (`0x01`) and `0x`/`0X` pair-hit bit (`0x02`) into one single
/// accumulator so LLVM auto-vectorizes both checks in one SSE2 pass over `ciphertext_b64`.
/// Invariant: any 42-byte EVM address (`0x` + 40 hex, all valid Base64 bytes) starting at `p`
/// satisfies `p + 42 <= end`, so chunk `p / 16` never breaks on `flags & 1` and always observes
/// `(bytes[p], bytes[p + 1])`.
fn scan_canonical_b64_json_str(rest: &str) -> Option<(&str, &str, HexPrefixSighting)> {
    let bytes = rest.as_bytes();
    let (c0s, _) = bytes.as_chunks::<16>();
    let (c1s, _) = bytes.get(1..).unwrap_or_default().as_chunks::<16>();
    let mut i = 0usize;
    let mut saw_0x = 0u8;
    for (c0, c1) in c0s.iter().zip(c1s.iter()) {
        let mut flags = 0u8;
        for (&b0, &b1) in c0.iter().zip(c1.iter()) {
            let bad = 1u8 ^ is_b64_data_byte_u8(b0);
            let h0x = (u8::from(b0 == b'0') & u8::from((b1 | 0x20) == b'x')) << 1;
            flags |= bad | h0x;
        }
        if (flags & 1) != 0 {
            break;
        }
        saw_0x |= flags;
        i = i.saturating_add(16);
    }

    let mut end = i;
    while let Some(&b) = bytes.get(end) {
        if is_b64_data_byte_u8(b) != 0 {
            end = end.saturating_add(1);
        } else {
            break;
        }
    }
    if bytes.get(end) == Some(&b'=') {
        end = end.saturating_add(1);
        if bytes.get(end) == Some(&b'=') {
            end = end.saturating_add(1);
        }
    }
    if bytes.get(end) != Some(&b'"') || end < 4 || (end & 3) != 0 {
        return None;
    }
    let tail = bytes.get(end.saturating_sub(4)..end)?;
    let quad = <[u8; 4]>::try_from(tail).ok()?;
    if !is_valid_b64_final_quad(quad) {
        return None;
    }
    let sighting = if (saw_0x & 2) != 0 {
        HexPrefixSighting::Possible
    } else {
        HexPrefixSighting::None
    };
    Some((
        rest.get(..end)?,
        rest.get(end.saturating_add(1)..)?,
        sighting,
    ))
}

/// Fast single-pass parser + validator for canonical compact [`ZeroPiiPushEnvelope`] JSON emitted
/// by `serde_json::to_string`.
///
/// Returns `Some(envelope)` **only** for 100% valid, PII-free, canonical-base64 frames within
/// `MAX_PUSH_ENVELOPE_BYTES`; returns `None` on any non-canonical shape, escape sequence, or error
/// so the caller delegates to [`RootEnvelopeSeed`] with identical error variants and precedence.
fn try_parse_zero_pii_json_fast(raw_json: &str) -> Option<ZeroPiiPushEnvelope> {
    let rest = raw_json.strip_prefix("{\"notification_id\":\"")?;
    let (notification_id, rest) = scan_plain_json_str(rest)?;
    let rest = rest.strip_prefix(",\"topic_kind\":\"")?;
    let (topic_str, rest) = scan_plain_json_str(rest)?;
    let topic_kind = match topic_str {
        "silent_sync" => PushTopicKind::SilentSync,
        "saga" => PushTopicKind::Saga,
        "signing" => PushTopicKind::Signing,
        "sentinel" => PushTopicKind::Sentinel,
        _ => return None,
    };
    let rest = rest.strip_prefix(",\"tier\":\"")?;
    let (tier_str, rest) = scan_plain_json_str(rest)?;
    let tier = match tier_str {
        "silent" => NotificationTier::Silent,
        "passive" => NotificationTier::Passive,
        "active" => NotificationTier::Active,
        "time_sensitive" => NotificationTier::TimeSensitive,
        "critical_shield" => NotificationTier::CriticalShield,
        _ => return None,
    };
    let rest = rest.strip_prefix(",\"collapse_id\":\"")?;
    let (collapse_id, rest) = scan_plain_json_str(rest)?;
    let rest = rest.strip_prefix(",\"ciphertext_b64\":\"")?;
    let (ciphertext_b64, rest, hex_sighting) = scan_canonical_b64_json_str(rest)?;

    let title_generic = if rest == "}" {
        None
    } else if let Some(after_key) = rest.strip_prefix(",\"title_generic\":\"") {
        let (title, tail) = scan_plain_json_str(after_key)?;
        if tail != "}" {
            return None;
        }
        Some(title)
    } else if rest == ",\"title_generic\":null}" {
        None
    } else {
        return None;
    };

    if notification_id.trim().is_empty() || collapse_id.trim().is_empty() {
        return None;
    }
    if scan_unencrypted_field("notification_id", notification_id).is_err()
        || scan_unencrypted_field("collapse_id", collapse_id).is_err()
    {
        return None;
    }
    if let Some(title) = title_generic
        && scan_unencrypted_field("title_generic", title).is_err()
    {
        return None;
    }
    if hex_sighting == HexPrefixSighting::Possible && contains_evm_address(ciphertext_b64) {
        return None;
    }

    // Because every parsed field is unescaped (`+0` escape bytes), re-serialized JSON length is
    // strictly `<= raw_json.len() <= MAX_PUSH_ENVELOPE_BYTES` (with `:null` strictly shorter).
    Some(ZeroPiiPushEnvelope {
        notification_id: String::from(notification_id),
        topic_kind,
        tier,
        collapse_id: String::from(collapse_id),
        ciphertext_b64: String::from(ciphertext_b64),
        title_generic: title_generic.map(String::from),
    })
}

/// Validates an arbitrary raw serialized APNs/FCM JSON string for cleartext addresses, currency
/// amounts, and schema conformance (`NAT-008`).
///
/// # Errors
///
/// Rejects raw JSON containing `0x` + 40-hex addresses or currency amounts in any string field
/// other than valid `ciphertext_b64`, or if deserialization into [`ZeroPiiPushEnvelope`] fails.
pub fn validate_zero_pii_json(raw_json: &str) -> Result<ZeroPiiPushEnvelope, NotifyError> {
    if raw_json.len() > MAX_PUSH_ENVELOPE_BYTES {
        return Err(NotifyError::EnvelopeTooLarge {
            actual_bytes: raw_json.len(),
            max_bytes: MAX_PUSH_ENVELOPE_BYTES,
        });
    }
    if let Some(envelope) = try_parse_zero_pii_json_fast(raw_json) {
        return Ok(envelope);
    }
    validate_zero_pii_json_fallback(raw_json)
}

fn validate_zero_pii_json_fallback(raw_json: &str) -> Result<ZeroPiiPushEnvelope, NotifyError> {
    let mut state = StreamingPiiState::default();
    let mut de = serde_json::Deserializer::from_str(raw_json);
    let maybe_envelope = RootEnvelopeSeed { state: &mut state }
        .deserialize(&mut de)
        .map_err(|e| NotifyError::Codec(format!("invalid JSON: {e}")))?;
    de.end()
        .map_err(|e| NotifyError::Codec(format!("invalid JSON: {e}")))?;

    if let Some(pii_err) = state.pii_err {
        return Err(pii_err);
    }
    if let Some(schema_err) = state.schema_err {
        return Err(NotifyError::Codec(format!(
            "envelope schema mismatch: {schema_err}"
        )));
    }
    let envelope = maybe_envelope.ok_or_else(|| {
        NotifyError::Codec(String::from(
            "envelope schema mismatch: expected JSON object",
        ))
    })?;
    validate_zero_pii_envelope_inner(&envelope, EnvelopeFieldScan::AlreadyScanned)?;
    Ok(envelope)
}

#[derive(Default)]
struct StreamingPiiState {
    pii_err: Option<NotifyError>,
    schema_err: Option<String>,
}

impl StreamingPiiState {
    fn scan_field(&mut self, path: &str, text: &str) {
        if self.pii_err.is_none()
            && let Err(err) = scan_unencrypted_field(path, text)
        {
            self.pii_err = Some(err);
        }
    }

    fn scan_ciphertext(&mut self, path: &str, text: &str) {
        if self.pii_err.is_none() && contains_evm_address(text) {
            self.pii_err = Some(NotifyError::CleartextAddressDetected {
                field: String::from(path),
            });
        }
    }

    fn record_schema_error(&mut self, msg: impl Into<String>) {
        if self.schema_err.is_none() {
            self.schema_err = Some(msg.into());
        }
    }
}

struct CowStrVisitor;

impl<'de> de::Visitor<'de> for CowStrVisitor {
    type Value = Cow<'de, str>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON string")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Cow::Borrowed(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Cow::Owned(String::from(v)))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Cow::Owned(v))
    }
}

struct CowStrSeed;

impl<'de> de::DeserializeSeed<'de> for CowStrSeed {
    type Value = Cow<'de, str>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_str(CowStrVisitor)
    }
}

/// Streaming recursive JSON visitor that scans every key and string value for PII without
/// constructing a `serde_json::Value` DOM tree.
struct PiiScanSeed<'a> {
    state: &'a mut StreamingPiiState,
    path: &'a str,
}

impl<'de> de::DeserializeSeed<'de> for PiiScanSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for PiiScanSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        if self.path.ends_with(".ciphertext_b64") || self.path == "ciphertext_b64" {
            self.state.scan_ciphertext(self.path, v);
        } else {
            self.state.scan_field(self.path, v);
        }
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        let mut idx = 0usize;
        let mut child_path = String::new();
        while seq
            .next_element_seed({
                child_path.clear();
                let _ = core::fmt::Write::write_fmt(
                    &mut child_path,
                    format_args!("{}[{idx}]", self.path),
                );
                PiiScanSeed {
                    state: self.state,
                    path: child_path.as_str(),
                }
            })?
            .is_some()
        {
            idx = idx.saturating_add(1);
        }
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        let mut child_path = String::new();
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            self.state.scan_field(self.path, k.as_ref());
            child_path.clear();
            if self.path != "root" {
                child_path.push_str(self.path);
                child_path.push('.');
            }
            child_path.push_str(k.as_ref());
            map.next_value_seed(PiiScanSeed {
                state: self.state,
                path: child_path.as_str(),
            })?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringFieldKind {
    PlainRequired,
    CiphertextRequired,
    PlainOptional,
}

struct StringFieldSeed<'a> {
    state: &'a mut StreamingPiiState,
    field: &'static str,
    kind: StringFieldKind,
}

impl<'de> de::DeserializeSeed<'de> for StringFieldSeed<'_> {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for StringFieldSeed<'_> {
    type Value = Option<String>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        if self.kind == StringFieldKind::CiphertextRequired {
            self.state.scan_ciphertext(self.field, v);
        } else {
            self.state.scan_field(self.field, v);
        }
        Ok(Some(String::from(v)))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        if self.kind == StringFieldKind::CiphertextRequired {
            self.state.scan_ciphertext(self.field, &v);
        } else {
            self.state.scan_field(self.field, &v);
        }
        Ok(Some(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        if self.kind != StringFieldKind::PlainOptional {
            self.state.record_schema_error(format!(
                "invalid type for `{}`: expected string",
                self.field
            ));
        }
        Ok(None)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visit_unit()
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        self.state.record_schema_error(format!(
            "invalid type for `{}`: expected string",
            self.field
        ));
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        self.state.record_schema_error(format!(
            "invalid type for `{}`: expected string",
            self.field
        ));
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        self.state.record_schema_error(format!(
            "invalid type for `{}`: expected string",
            self.field
        ));
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        self.state.record_schema_error(format!(
            "invalid type for `{}`: expected string",
            self.field
        ));
        Ok(None)
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        self.state.record_schema_error(format!(
            "invalid type for `{}`: expected string",
            self.field
        ));
        PiiScanSeed {
            state: self.state,
            path: self.field,
        }
        .visit_seq(seq)?;
        Ok(None)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        self.state.record_schema_error(format!(
            "invalid type for `{}`: expected string",
            self.field
        ));
        PiiScanSeed {
            state: self.state,
            path: self.field,
        }
        .visit_map(map)?;
        Ok(None)
    }
}

struct TopicKindSeed<'a> {
    state: &'a mut StreamingPiiState,
}

impl<'de> de::DeserializeSeed<'de> for TopicKindSeed<'_> {
    type Value = Option<PushTopicKind>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for TopicKindSeed<'_> {
    type Value = Option<PushTopicKind>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a PushTopicKind string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        match v {
            "silent_sync" => Ok(Some(PushTopicKind::SilentSync)),
            "saga" => Ok(Some(PushTopicKind::Saga)),
            "signing" => Ok(Some(PushTopicKind::Signing)),
            "sentinel" => Ok(Some(PushTopicKind::Sentinel)),
            other => {
                self.state.scan_field("topic_kind", other);
                self.state
                    .record_schema_error(format!("unknown variant `{other}` for `topic_kind`"));
                Ok(None)
            }
        }
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        Ok(None)
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        PiiScanSeed {
            state: self.state,
            path: "topic_kind",
        }
        .visit_seq(seq)?;
        Ok(None)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        self.state
            .record_schema_error("invalid type for `topic_kind`");
        PiiScanSeed {
            state: self.state,
            path: "topic_kind",
        }
        .visit_map(map)?;
        Ok(None)
    }
}

struct TierSeed<'a> {
    state: &'a mut StreamingPiiState,
}

impl<'de> de::DeserializeSeed<'de> for TierSeed<'_> {
    type Value = Option<NotificationTier>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for TierSeed<'_> {
    type Value = Option<NotificationTier>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a NotificationTier string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        match v {
            "silent" => Ok(Some(NotificationTier::Silent)),
            "passive" => Ok(Some(NotificationTier::Passive)),
            "active" => Ok(Some(NotificationTier::Active)),
            "time_sensitive" => Ok(Some(NotificationTier::TimeSensitive)),
            "critical_shield" => Ok(Some(NotificationTier::CriticalShield)),
            other => {
                self.state.scan_field("tier", other);
                self.state
                    .record_schema_error(format!("unknown variant `{other}` for `tier`"));
                Ok(None)
            }
        }
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        self.state.record_schema_error("invalid type for `tier`");
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        self.state.record_schema_error("invalid type for `tier`");
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        self.state.record_schema_error("invalid type for `tier`");
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        self.state.record_schema_error("invalid type for `tier`");
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        self.state.record_schema_error("invalid type for `tier`");
        Ok(None)
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        self.state.record_schema_error("invalid type for `tier`");
        PiiScanSeed {
            state: self.state,
            path: "tier",
        }
        .visit_seq(seq)?;
        Ok(None)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        self.state.record_schema_error("invalid type for `tier`");
        PiiScanSeed {
            state: self.state,
            path: "tier",
        }
        .visit_map(map)?;
        Ok(None)
    }
}

/// Single-pass streaming deserializer for [`ZeroPiiPushEnvelope`] that scans every key and string
/// value in-stream while populating the typed envelope without allocating a `serde_json::Value`.
struct RootEnvelopeSeed<'a> {
    state: &'a mut StreamingPiiState,
}

impl<'de> de::DeserializeSeed<'de> for RootEnvelopeSeed<'_> {
    type Value = Option<ZeroPiiPushEnvelope>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for RootEnvelopeSeed<'_> {
    type Value = Option<ZeroPiiPushEnvelope>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a ZeroPiiPushEnvelope JSON object")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        self.state.record_schema_error("expected JSON object");
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        self.state.record_schema_error("expected JSON object");
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        self.state.record_schema_error("expected JSON object");
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        self.state.record_schema_error("expected JSON object");
        Ok(None)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        self.state.record_schema_error("expected JSON object");
        Ok(None)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        self.state.scan_field("root", v);
        self.state.record_schema_error("expected JSON object");
        Ok(None)
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: de::SeqAccess<'de>,
    {
        self.state.record_schema_error("expected JSON object");
        PiiScanSeed {
            state: self.state,
            path: "root",
        }
        .visit_seq(seq)?;
        Ok(None)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        let mut notification_id: Option<String> = None;
        let mut topic_kind: Option<PushTopicKind> = None;
        let mut tier: Option<NotificationTier> = None;
        let mut collapse_id: Option<String> = None;
        let mut ciphertext_b64: Option<String> = None;
        let mut title_generic: Option<String> = None;

        while let Some(key) = map.next_key_seed(CowStrSeed)? {
            match key.as_ref() {
                "notification_id" => {
                    notification_id = map.next_value_seed(StringFieldSeed {
                        state: self.state,
                        field: "notification_id",
                        kind: StringFieldKind::PlainRequired,
                    })?;
                }
                "topic_kind" => {
                    topic_kind = map.next_value_seed(TopicKindSeed { state: self.state })?;
                }
                "tier" => {
                    tier = map.next_value_seed(TierSeed { state: self.state })?;
                }
                "collapse_id" => {
                    collapse_id = map.next_value_seed(StringFieldSeed {
                        state: self.state,
                        field: "collapse_id",
                        kind: StringFieldKind::PlainRequired,
                    })?;
                }
                "ciphertext_b64" => {
                    ciphertext_b64 = map.next_value_seed(StringFieldSeed {
                        state: self.state,
                        field: "ciphertext_b64",
                        kind: StringFieldKind::CiphertextRequired,
                    })?;
                }
                "title_generic" => {
                    title_generic = map.next_value_seed(StringFieldSeed {
                        state: self.state,
                        field: "title_generic",
                        kind: StringFieldKind::PlainOptional,
                    })?;
                }
                unknown => {
                    self.state.scan_field("root", unknown);
                    map.next_value_seed(PiiScanSeed {
                        state: self.state,
                        path: unknown,
                    })?;
                }
            }
        }

        let Some(notification_id) = notification_id else {
            self.state
                .record_schema_error("missing field `notification_id`");
            return Ok(None);
        };
        let Some(topic_kind) = topic_kind else {
            self.state.record_schema_error("missing field `topic_kind`");
            return Ok(None);
        };
        let Some(tier) = tier else {
            self.state.record_schema_error("missing field `tier`");
            return Ok(None);
        };
        let Some(collapse_id) = collapse_id else {
            self.state
                .record_schema_error("missing field `collapse_id`");
            return Ok(None);
        };
        let Some(ciphertext_b64) = ciphertext_b64 else {
            self.state
                .record_schema_error("missing field `ciphertext_b64`");
            return Ok(None);
        };

        Ok(Some(ZeroPiiPushEnvelope {
            notification_id,
            topic_kind,
            tier,
            collapse_id,
            ciphertext_b64,
            title_generic,
        }))
    }
}

fn scan_unencrypted_field(field: &str, text: &str) -> Result<(), NotifyError> {
    if contains_evm_address(text) {
        return Err(NotifyError::CleartextAddressDetected {
            field: String::from(field),
        });
    }
    if contains_currency_amount(text) {
        return Err(NotifyError::CleartextAmountDetected {
            field: String::from(field),
        });
    }
    Ok(())
}

fn count_leading_hex(bytes: &[u8]) -> usize {
    let (chunks, remainder) = bytes.as_chunks::<16>();
    let mut count = 0usize;
    for chunk in chunks {
        let mut all_hex = 1u8;
        for &byte in chunk {
            all_hex &= is_ascii_hex_u8(byte);
        }
        if all_hex == 0 {
            for &byte in chunk {
                if is_ascii_hex_u8(byte) != 0 {
                    count = count.saturating_add(1);
                } else {
                    return count;
                }
            }
        }
        count = count.saturating_add(16);
    }
    for &byte in remainder {
        if is_ascii_hex_u8(byte) != 0 {
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    count
}

/// Returns `true` if `text` contains any `0x` / `0X` followed by exactly 40 consecutive ASCII hex
/// characters (`hex_len == 40`).
///
/// Matches unencrypted 20-byte EVM addresses while ignoring longer 64-hex transaction hashes.
#[must_use]
pub fn contains_evm_address(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 42 {
        return false;
    }
    // Every valid match starts at `i <= last_start = bytes.len() - 42`, so the next 16 pairs
    // `(bytes[k], bytes[k + 1])` are strictly in-bounds (`i + 17 <= bytes.len() - 25`).
    let last_start = bytes.len().saturating_sub(42);
    let mut i = 0usize;
    while i <= last_start {
        let Some(s0) = bytes.get(i..) else {
            return false;
        };
        let Some(s1) = bytes.get(i.saturating_add(1)..) else {
            return false;
        };
        let (chunks0, _) = s0.as_chunks::<16>();
        let (chunks1, _) = s1.as_chunks::<16>();
        let mut found_offset: Option<usize> = None;
        let mut offset = 0usize;
        for (c0, c1) in chunks0.iter().zip(chunks1.iter()) {
            let mut hit = 0u8;
            for (&b0, &b1) in c0.iter().zip(c1.iter()) {
                hit |= u8::from(b0 == b'0') & u8::from((b1 | 0x20) == b'x');
            }
            if hit != 0 {
                for (lane, (&b0, &b1)) in c0.iter().zip(c1.iter()).enumerate() {
                    if b0 == b'0' && (b1 | 0x20) == b'x' {
                        found_offset = Some(offset.saturating_add(lane));
                        break;
                    }
                }
                break;
            }
            offset = offset.saturating_add(16);
            if i.saturating_add(offset) > last_start {
                return false;
            }
        }
        let Some(rel) = found_offset else {
            return false;
        };
        i = i.saturating_add(rel);
        if i > last_start {
            return false;
        }
        let hex_len = bytes
            .get(i.saturating_add(2)..)
            .map_or(0, count_leading_hex);
        if hex_len == 40 {
            return true;
        }
        let step = if hex_len == 0 {
            2usize
        } else {
            hex_len.saturating_add(1)
        };
        i = i.saturating_add(step);
    }
    false
}

/// Matches `char::from(b).is_whitespace()` across all ASCII bytes (`0x00..=0x7F`), including
/// vertical tab (`0x0B`), which `u8::is_ascii_whitespace` omits.
#[inline]
const fn is_ascii_unicode_whitespace(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b
}

const CURR_DELIM: u8 = 1;
const CURR_TRIM: u8 = 2;
const CURR_SIGN: u8 = 4;
const CURR_DIGIT: u8 = 8;
const CURR_AMT_PUNCT: u8 = 16;
const CURR_FIRST: u8 = 32;
const CURR_LAST: u8 = 64;

/// Single-lookup byte classification LUT for ASCII `contains_currency_amount`.
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time loop index 0..256 is strictly in bounds of 256-entry LUT"
)]
const CURR_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i.to_le_bytes()[0];
        let lc = b | 0x20;
        let mut cls = 0u8;
        if is_ascii_unicode_whitespace(b)
            || matches!(b, b'(' | b')' | b'[' | b']' | b':' | b';' | b'/' | b'|')
        {
            cls |= CURR_DELIM;
        }
        if matches!(b, b'.' | b',' | b'!' | b'?') {
            cls |= CURR_TRIM;
        }
        if matches!(b, b'+' | b'-') {
            cls |= CURR_SIGN;
        }
        if b.is_ascii_digit() {
            cls |= CURR_DIGIT;
        }
        if matches!(b, b',' | b'.' | b'\'' | b'_') {
            cls |= CURR_AMT_PUNCT;
        }
        if matches!(lc, b'b' | b'c' | b'd' | b'e' | b'g' | b'u' | b'w') {
            cls |= CURR_FIRST;
        }
        if matches!(lc, b'c' | b'd' | b'f' | b'h' | b'i' | b'p' | b'r' | b't') {
            cls |= CURR_LAST;
        }
        t[i] = cls;
        i += 1;
    }
    t
};

#[inline]
fn curr_cls(b: u8) -> u8 {
    CURR_LUT.get(usize::from(b)).copied().unwrap_or(0)
}

#[inline]
const fn swar8_ascii_digit(w: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    let lo = w & !HI;
    !lo.wrapping_add(0x4646_4646_4646_4646) & lo.wrapping_add(0x5050_5050_5050_5050) & !w & HI
}

#[inline]
const fn swar8_hi_or_dollar(w: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    let x = w ^ 0x2424_2424_2424_2424;
    (w & HI) | (x.wrapping_sub(0x0101_0101_0101_0101) & !x & HI)
}

#[inline]
fn first_lane8(mask: u64) -> usize {
    usize::from(u8::try_from(mask.trailing_zeros() >> 3).unwrap_or(0))
}

#[inline]
const fn is_special_unicode_curr_char(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '\u{20AC}' | '\u{00A3}' | '\u{00A5}' | '\u{2212}' | '\u{2019}'
        )
}

/// Native 64-bit 4x-unrolled SWAR scan returning the byte offset of the first ASCII digit.
#[inline]
fn find_first_ascii_digit_swar(bytes: &[u8]) -> Option<usize> {
    let (chunks32, rem32) = bytes.as_chunks::<32>();
    let mut off = 0usize;
    for chunk in chunks32 {
        if let ([a8, b8, c8, d8], []) = chunk.as_chunks::<8>() {
            let m0 = swar8_ascii_digit(u64::from_le_bytes(*a8));
            let m1 = swar8_ascii_digit(u64::from_le_bytes(*b8));
            let m2 = swar8_ascii_digit(u64::from_le_bytes(*c8));
            let m3 = swar8_ascii_digit(u64::from_le_bytes(*d8));
            if (m0 | m1 | m2 | m3) != 0 {
                let (add, m) = if m0 != 0 {
                    (0, m0)
                } else if m1 != 0 {
                    (8, m1)
                } else if m2 != 0 {
                    (16, m2)
                } else {
                    (24, m3)
                };
                return Some(off.saturating_add(add).saturating_add(first_lane8(m)));
            }
        }
        off = off.saturating_add(32);
    }
    let (chunks8, rem8) = rem32.as_chunks::<8>();
    for chunk in chunks8 {
        let m = swar8_ascii_digit(u64::from_le_bytes(*chunk));
        if m != 0 {
            return Some(off.saturating_add(first_lane8(m)));
        }
        off = off.saturating_add(8);
    }
    rem8.iter()
        .position(u8::is_ascii_digit)
        .map(|i| off.saturating_add(i))
}

/// Scans `bytes[..limit]` via 64-bit SWAR for `$` or non-ASCII bytes; returns `Some(true)` on
/// `$<ws>*<digit>`, `None` on special Unicode forcing fallback, `Some(false)` when clean.
#[inline]
fn verify_prefix_before_first_digit(text: &str, limit: usize) -> Option<bool> {
    let bytes = text.as_bytes();
    let (chunks, tail) = bytes.get(..limit)?.as_chunks::<8>();
    let mut off = 0usize;
    for chunk in chunks {
        let mut mask = swar8_hi_or_dollar(u64::from_le_bytes(*chunk));
        while mask != 0 {
            let hit = off.saturating_add(first_lane8(mask));
            let b = bytes.get(hit).copied().unwrap_or(0);
            if b == b'$' {
                if check_dollar_after(text, hit)? {
                    return Some(true);
                }
            } else if b >= 0xC0
                && text
                    .get(hit..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(is_special_unicode_curr_char)
            {
                return None;
            }
            mask &= mask.wrapping_sub(1);
        }
        off = off.saturating_add(8);
    }
    for (i, &b) in tail.iter().enumerate() {
        let hit = off.saturating_add(i);
        if b == b'$' {
            if check_dollar_after(text, hit)? {
                return Some(true);
            }
        } else if b >= 0xC0
            && text
                .get(hit..)
                .and_then(|s| s.chars().next())
                .is_some_and(is_special_unicode_curr_char)
        {
            return None;
        }
    }
    Some(false)
}

#[inline]
const fn pack4_lc(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    u32::from_le_bytes([b0 | 0x20, b1 | 0x20, b2 | 0x20, b3 | 0x20])
}

const CURR_DAI: u32 = pack4_lc(b'd', b'a', b'i', 0);
const CURR_ETH: u32 = pack4_lc(b'e', b't', b'h', 0);
const CURR_BTC: u32 = pack4_lc(b'b', b't', b'c', 0);
const CURR_USD: u32 = pack4_lc(b'u', b's', b'd', 0);
const CURR_EUR: u32 = pack4_lc(b'e', b'u', b'r', 0);
const CURR_CHF: u32 = pack4_lc(b'c', b'h', b'f', 0);
const CURR_GBP: u32 = pack4_lc(b'g', b'b', b'p', 0);
const CURR_WEI: u32 = pack4_lc(b'w', b'e', b'i', 0);
const CURR_USDC: u32 = pack4_lc(b'u', b's', b'd', b'c');
const CURR_USDT: u32 = pack4_lc(b'u', b's', b'd', b't');
const CURR_WETH: u32 = pack4_lc(b'w', b'e', b't', b'h');
const CURR_WBTC: u32 = pack4_lc(b'w', b'b', b't', b'c');
const CURR_GWEI: u32 = pack4_lc(b'g', b'w', b'e', b'i');
const CURR_BBTC: u32 = pack4_lc(b'b', b'b', b't', b'c');
const CURR_WSTE: u32 = pack4_lc(b'w', b's', b't', b'e');

#[inline]
const fn is_currency_token_bytes(tok: &[u8]) -> bool {
    match *tok {
        [b0, b1, b2] => matches!(
            pack4_lc(b0, b1, b2, 0),
            CURR_DAI | CURR_ETH | CURR_BTC | CURR_USD | CURR_EUR | CURR_CHF | CURR_GBP | CURR_WEI
        ),
        [b0, b1, b2, b3] => matches!(
            pack4_lc(b0, b1, b2, b3),
            CURR_USDC | CURR_USDT | CURR_WETH | CURR_WBTC | CURR_GWEI
        ),
        [b0, b1, b2, b3, b4] => (b0 | 0x20) == b'c' && pack4_lc(b1, b2, b3, b4) == CURR_BBTC,
        [b0, b1, b2, b3, b4, b5] => {
            pack4_lc(b0, b1, b2, b3) == CURR_WSTE && (b4 | 0x20) == b't' && (b5 | 0x20) == b'h'
        }
        _ => false,
    }
}

#[inline]
fn looks_like_amount_ascii(mut tok: &[u8]) -> bool {
    while let Some((&b, rest)) = tok.split_first() {
        if (curr_cls(b) & CURR_SIGN) != 0 {
            tok = rest;
        } else {
            break;
        }
    }
    let mut has_digit = false;
    for &b in tok {
        let c = curr_cls(b);
        if (c & CURR_DIGIT) != 0 {
            has_digit = true;
        } else if (c & CURR_AMT_PUNCT) == 0 {
            return false;
        }
    }
    has_digit
}

#[inline]
fn matches_inline_currency_ascii(tok: &[u8]) -> bool {
    let len = tok.len();
    if len < 4 {
        return false;
    }
    if tok.last().is_some_and(|&b| (curr_cls(b) & CURR_LAST) != 0) {
        for sym_len in 3..=6 {
            if len > sym_len
                && let Some((pfx, sfx)) = tok.split_at_checked(len.saturating_sub(sym_len))
                && is_currency_token_bytes(sfx)
                && looks_like_amount_ascii(pfx)
            {
                return true;
            }
        }
    }
    if tok
        .first()
        .is_some_and(|&b| (curr_cls(b) & CURR_FIRST) != 0)
    {
        for sym_len in 3..=6 {
            if len > sym_len
                && let Some((pfx, sfx)) = tok.split_at_checked(sym_len)
                && is_currency_token_bytes(pfx)
                && looks_like_amount_ascii(sfx)
            {
                return true;
            }
        }
    }
    false
}

#[inline]
fn trim_ascii_tok(mut slice: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = slice.split_first() {
        if (curr_cls(b) & CURR_TRIM) != 0 {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = slice.split_last() {
        if (curr_cls(b) & CURR_TRIM) != 0 {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

/// Checks whether `$` at `dollar_pos` is followed by optional ASCII whitespace and an ASCII digit,
/// returning `None` if a special Unicode character forces full Unicode fallback.
#[inline]
fn check_dollar_after(text: &str, dollar_pos: usize) -> Option<bool> {
    let bytes = text.as_bytes();
    let mut j = dollar_pos.saturating_add(1);
    while let Some(&b) = bytes.get(j) {
        if b.is_ascii_digit() {
            return Some(true);
        }
        if is_ascii_unicode_whitespace(b) {
            j = j.saturating_add(1);
            continue;
        }
        if b >= 0x80 && is_special_unicode_curr_char(text.get(j..)?.chars().next()?) {
            return None;
        }
        return Some(false);
    }
    Some(false)
}

/// Checks whether the immediately preceding non-empty trimmed token before `pos` is a currency
/// token (bytes `< pos` are known free of special Unicode), rejecting non-currency endings in 1B.
#[inline]
fn prev_nonempty_tok_is_currency(bytes: &[u8], pos: usize) -> bool {
    let mut rem = bytes.get(..pos).unwrap_or_default();
    loop {
        while let Some((&b, head)) = rem.split_last() {
            if (curr_cls(b) & CURR_DELIM) != 0 {
                rem = head;
            } else {
                break;
            }
        }
        if rem.is_empty() {
            return false;
        }
        while let Some((&b, head)) = rem.split_last() {
            if (curr_cls(b) & CURR_TRIM) != 0 {
                rem = head;
            } else {
                break;
            }
        }
        let Some(&last_b) = rem.last() else {
            return false;
        };
        if (curr_cls(last_b) & CURR_DELIM) != 0 {
            continue;
        }
        if (curr_cls(last_b) & CURR_LAST) == 0 {
            return false;
        }
        let end = rem.len();
        let min_start = end.saturating_sub(6);
        let mut start = end.saturating_sub(1);
        while start > min_start
            && rem
                .get(start.saturating_sub(1))
                .is_some_and(|&b| (curr_cls(b) & (CURR_DELIM | CURR_TRIM)) == 0)
        {
            start = start.saturating_sub(1);
        }
        if !is_currency_token_bytes(rem.get(start..end).unwrap_or_default()) {
            return false;
        }
        // Reject compound tokens such as `"foo.USD"` where `.` is internal, not leading.
        let mut lead = rem.get(..start).unwrap_or_default();
        while let Some((&b, head)) = lead.split_last() {
            let c = curr_cls(b);
            if (c & CURR_DELIM) != 0 {
                break;
            }
            if (c & CURR_TRIM) == 0 {
                return false;
            }
            lead = head;
        }
        return true;
    }
}

/// Checks whether the immediately following non-empty trimmed token at `>= pos` is a currency
/// token, rejecting non-currency starters in 1B and returning `None` on special Unicode.
#[inline]
fn next_nonempty_tok_is_currency(text: &str, mut pos: usize) -> Option<bool> {
    let bytes = text.as_bytes();
    loop {
        while let Some(&b) = bytes.get(pos) {
            if (curr_cls(b) & CURR_DELIM) != 0 {
                pos = pos.saturating_add(1);
            } else if b >= 0x80 {
                return (!is_special_unicode_curr_char(text.get(pos..)?.chars().next()?))
                    .then_some(false);
            } else {
                break;
            }
        }
        while let Some(&b) = bytes.get(pos) {
            if (curr_cls(b) & CURR_TRIM) != 0 {
                pos = pos.saturating_add(1);
            } else {
                break;
            }
        }
        let Some(&first_b) = bytes.get(pos) else {
            return Some(false);
        };
        let fc = curr_cls(first_b);
        if (fc & CURR_DELIM) != 0 {
            pos = pos.saturating_add(1);
            continue;
        }
        if first_b >= 0x80 {
            return (!is_special_unicode_curr_char(text.get(pos..)?.chars().next()?))
                .then_some(false);
        }
        if (fc & CURR_FIRST) == 0 {
            return Some(false);
        }
        let limit = pos.saturating_add(6).min(bytes.len());
        let mut end = pos.saturating_add(1);
        while end < limit {
            let b = bytes.get(end).copied().unwrap_or(0);
            if (curr_cls(b) & (CURR_DELIM | CURR_TRIM)) != 0 {
                break;
            }
            if b >= 0x80 {
                return (!is_special_unicode_curr_char(text.get(end..)?.chars().next()?))
                    .then_some(false);
            }
            end = end.saturating_add(1);
        }
        if !is_currency_token_bytes(bytes.get(pos..end).unwrap_or_default()) {
            return Some(false);
        }
        // Reject compound tokens such as `"USD.foo"` or `"USD....foo"`.
        let mut chk = end;
        while let Some(&b) = bytes.get(chk) {
            let c = curr_cls(b);
            if (c & CURR_DELIM) != 0 {
                break;
            }
            if b >= 0x80 {
                return (!is_special_unicode_curr_char(text.get(chk..)?.chars().next()?))
                    .then_some(false);
            }
            if (c & CURR_TRIM) == 0 {
                return Some(false);
            }
            chk = chk.saturating_add(1);
        }
        return Some(true);
    }
}

/// Evaluates the token containing an ASCII digit at `hit`, returning `Some((matched, next_pos))`
/// or `None` if a special Unicode character requires the full Unicode fallback.
#[inline]
fn inspect_digit_token(text: &str, hit: usize) -> Option<(bool, usize)> {
    let bytes = text.as_bytes();
    let mut head = bytes.get(..hit).unwrap_or_default();
    let mut has_non_amt = false;
    let mut needs_amt_verify = false;
    while let Some((&b, prev)) = head.split_last() {
        let c = curr_cls(b);
        if (c & CURR_DELIM) != 0 {
            break;
        }
        if (c & (CURR_DIGIT | CURR_AMT_PUNCT)) == 0 {
            if (c & (CURR_SIGN | CURR_TRIM)) != 0 {
                needs_amt_verify = true;
            } else {
                has_non_amt = true;
            }
        }
        head = prev;
    }
    let raw_start = head.len();
    let mut raw_end = hit.saturating_add(1);
    while let Some(&b) = bytes.get(raw_end) {
        let c = curr_cls(b);
        if (c & CURR_DELIM) != 0 {
            break;
        }
        if b == b'$' {
            if check_dollar_after(text, raw_end)? {
                return Some((true, raw_end));
            }
            has_non_amt = true;
            raw_end = raw_end.saturating_add(1);
        } else if b >= 0x80 {
            let ch = text.get(raw_end..)?.chars().next()?;
            if is_special_unicode_curr_char(ch) {
                return None;
            }
            has_non_amt = true;
            raw_end = raw_end.saturating_add(ch.len_utf8());
        } else {
            if (c & (CURR_DIGIT | CURR_AMT_PUNCT)) == 0 {
                if (c & CURR_TRIM) != 0 {
                    needs_amt_verify = true;
                } else {
                    has_non_amt = true;
                }
            }
            raw_end = raw_end.saturating_add(1);
        }
    }
    let is_amount = if has_non_amt {
        false
    } else if !needs_amt_verify {
        true
    } else {
        looks_like_amount_ascii(trim_ascii_tok(
            bytes.get(raw_start..raw_end).unwrap_or_default(),
        ))
    };
    if is_amount {
        if prev_nonempty_tok_is_currency(bytes, raw_start)
            || next_nonempty_tok_is_currency(text, raw_end)?
        {
            return Some((true, raw_end));
        }
    } else if has_non_amt
        && matches_inline_currency_ascii(trim_ascii_tok(
            bytes.get(raw_start..raw_end).unwrap_or_default(),
        ))
    {
        return Some((true, raw_end));
    }
    Some((false, raw_end))
}

/// Returns `true` if `text` contains a cleartext fiat symbol + digit (e.g., `$50,000`, `€100`,
/// `£42`) or a numeric amount adjacent to a known currency/token symbol (e.g., `50,000 USDC`,
/// `12.5 ETH`, `CHF 1’200`).
///
/// Uses a native 64-bit SWAR digit fast-exit and digit-driven scanner with `O(1)` packed currency
/// matching and 1-byte LUT neighbor rejection, delegating transparently to the full Unicode
/// scanner only when `€`/`£`/`¥`/`−`/`’` or non-ASCII whitespace appears.
#[must_use]
pub fn contains_currency_amount(text: &str) -> bool {
    let bytes = text.as_bytes();
    let Some(first_digit) = find_first_ascii_digit_swar(bytes) else {
        return false;
    };
    if first_digit > 0 {
        match verify_prefix_before_first_digit(text, first_digit) {
            Some(true) => return true,
            Some(false) => {}
            None => return contains_currency_amount_unicode(text),
        }
    }
    let mut pos = match inspect_digit_token(text, first_digit) {
        Some((true, _)) => return true,
        Some((false, next_pos)) => next_pos,
        None => return contains_currency_amount_unicode(text),
    };

    'swar: while let Some(chunk) = bytes
        .get(pos..pos.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
    {
        let w = u64::from_le_bytes(chunk);
        let mut mask = swar8_hi_or_dollar(w) | swar8_ascii_digit(w);
        while mask != 0 {
            let hit = pos.saturating_add(first_lane8(mask));
            let b = bytes.get(hit).copied().unwrap_or(0);
            if b >= 0x80 {
                let Some(ch) = text.get(hit..).and_then(|s| s.chars().next()) else {
                    return contains_currency_amount_unicode(text);
                };
                if is_special_unicode_curr_char(ch) {
                    return contains_currency_amount_unicode(text);
                }
                pos = hit.saturating_add(ch.len_utf8());
                continue 'swar;
            }
            if b == b'$' {
                match check_dollar_after(text, hit) {
                    Some(true) => return true,
                    Some(false) => mask &= mask.wrapping_sub(1),
                    None => return contains_currency_amount_unicode(text),
                }
            } else {
                match inspect_digit_token(text, hit) {
                    Some((true, _)) => return true,
                    Some((false, next_pos)) => {
                        pos = next_pos;
                        continue 'swar;
                    }
                    None => return contains_currency_amount_unicode(text),
                }
            }
        }
        pos = pos.saturating_add(8);
    }

    while let Some(&b) = bytes.get(pos) {
        if b >= 0x80 {
            let Some(ch) = text.get(pos..).and_then(|s| s.chars().next()) else {
                return contains_currency_amount_unicode(text);
            };
            if is_special_unicode_curr_char(ch) {
                return contains_currency_amount_unicode(text);
            }
            pos = pos.saturating_add(ch.len_utf8());
        } else if b == b'$' {
            match check_dollar_after(text, pos) {
                Some(true) => return true,
                Some(false) => pos = pos.saturating_add(1),
                None => return contains_currency_amount_unicode(text),
            }
        } else if b.is_ascii_digit() {
            match inspect_digit_token(text, pos) {
                Some((true, _)) => return true,
                Some((false, next_pos)) => pos = next_pos,
                None => return contains_currency_amount_unicode(text),
            }
        } else {
            pos = pos.saturating_add(1);
        }
    }
    false
}

/// Exact Unicode fallback for inputs containing `€`, `£`, `¥`, `−`, `’`, or non-ASCII whitespace.
fn contains_currency_amount_unicode(text: &str) -> bool {
    let mut saw_fiat = false;
    for ch in text.chars() {
        if matches!(ch, '$' | '\u{20AC}' | '\u{00A3}' | '\u{00A5}') {
            saw_fiat = true;
        } else if saw_fiat {
            if ch.is_ascii_digit() {
                return true;
            }
            if !ch.is_whitespace() {
                saw_fiat = false;
            }
        }
    }

    let mut prev_is_num = false;
    let mut prev_is_curr = false;
    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ':' | ';' | '/' | '|')
    }) {
        let tok = raw.trim_matches(|c: char| matches!(c, '.' | ',' | '!' | '?'));
        if tok.is_empty() {
            continue;
        }
        if looks_like_amount(tok) {
            if prev_is_curr {
                return true;
            }
            prev_is_num = true;
            prev_is_curr = false;
            continue;
        }
        if tok.as_bytes().iter().any(u8::is_ascii_digit) {
            if tok.len() >= 4 && matches_inline_currency_amount(tok) {
                return true;
            }
            prev_is_num = false;
            prev_is_curr = false;
            continue;
        }
        let is_curr = is_currency_token_bytes(tok.as_bytes());
        if is_curr && prev_is_num {
            return true;
        }
        prev_is_num = false;
        prev_is_curr = is_curr;
    }
    false
}

fn matches_inline_currency_amount(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let len = bytes.len();
    if bytes
        .last()
        .is_some_and(|&b| (curr_cls(b) & CURR_LAST) != 0)
    {
        for sym_len in 3..=6 {
            if len > sym_len
                && let Some(split) = len.checked_sub(sym_len)
                && bytes.get(split..).is_some_and(is_currency_token_bytes)
                && tok.get(..split).is_some_and(looks_like_amount)
            {
                return true;
            }
        }
    }
    if bytes
        .first()
        .is_some_and(|&b| (curr_cls(b) & CURR_FIRST) != 0)
    {
        for sym_len in 3..=6 {
            if len > sym_len
                && bytes.get(..sym_len).is_some_and(is_currency_token_bytes)
                && tok.get(sym_len..).is_some_and(looks_like_amount)
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_amount(token: &str) -> bool {
    let trimmed = token.trim_start_matches(['+', '-', '\u{2212}']);
    if trimmed.is_empty() {
        return false;
    }
    let mut has_digit = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            has_digit = true;
        } else if !matches!(ch, ',' | '.' | '\'' | '\u{2019}' | '_') {
            return false;
        }
    }
    has_digit
}

// ============================================================================
// Non-Bothering 5-Tier Notification Rate-Limiter (NAT-010)
// ============================================================================

/// Operator Quiet Hours / Focus status.
#[expect(clippy::exhaustive_enums, reason = "closed binary Quiet Hours state")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietHoursState {
    /// Normal active desk hours.
    #[default]
    Inactive,
    /// Work/Sleep Focus or Android DND is active.
    Active,
}

/// Explicit opt-in flag for Tier-4 `Critical-Shield` DND bypass (`NAT-010`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary Critical-Shield opt-in"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CriticalShieldOptIn {
    /// Default: Critical-Shield does NOT bypass OS Do-Not-Disturb / Mute.
    #[default]
    Disabled,
    /// Operator explicitly opted in per policy to bypass DND for active exploits.
    Enabled,
}

/// Explicit opt-in flag for Tier-3 Time-Sensitive alerts breaking standard Focus.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary Time-Sensitive Focus policy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeSensitiveBreakFocus {
    /// Respect Focus filter during Quiet Hours.
    #[default]
    Disabled,
    /// Allowed to break standard Focus (never bypasses hardware mute).
    Enabled,
}

/// Operator Focus, Quiet Hours, and Critical-Shield policy bundle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusPolicy {
    /// Active Focus / Quiet Hours state.
    pub quiet_hours: QuietHoursState,
    /// Whether Tier-4 `Critical-Shield` DND bypass is explicitly opted in.
    pub critical_shield: CriticalShieldOptIn,
    /// Whether Tier-3 Time-Sensitive alerts break standard Focus.
    pub time_sensitive_breaks_focus: TimeSensitiveBreakFocus,
}

/// Notification event submitted to [`NotificationRateLimiter::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationCandidate {
    /// Desired interruption tier (`0..=4`).
    pub tier: NotificationTier,
    /// Topic category.
    pub topic: PushTopicKind,
    /// OS coalescing / correlation identifier (`collapse_id`).
    pub collapse_id: String,
    /// Deterministic event timestamp (Unix ms).
    pub now_unix_ms: u64,
}

/// Rate-limiter decision returned by [`NotificationRateLimiter::evaluate`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed notification dispatch decision contract (NAT-010)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum NotificationDecision {
    /// Deliver immediately at `effective_tier` (`bypasses_dnd` is `true` strictly for opted-in Tier 4).
    Deliver {
        /// Effective tier delivered.
        effective_tier: NotificationTier,
        /// `collapse_id` passed to APNs/FCM.
        collapse_id: String,
        /// `true` iff opted-in Tier-4 `Critical-Shield` bypasses DND/Mute.
        bypasses_dnd: bool,
    },
    /// Coalesced into an existing notification via `collapse_id` (90s correlation or 2/hr Tier-2 cap).
    Coalesced {
        /// Shared `collapse_id` replacing the prior OS notification in place.
        collapse_id: String,
        /// Total correlated or summarized events merged under `collapse_id`.
        merged_count: u32,
        /// Human-readable reason for coalescing.
        reason: String,
    },
    /// Deferred during active Focus / Quiet Hours until Focus ends.
    DeferredQuietHours {
        /// Original notification tier.
        tier: NotificationTier,
        /// `collapse_id` for batched release.
        collapse_id: String,
        /// Human-readable explanation.
        reason: String,
    },
}

#[derive(Clone, Copy, Debug)]
struct CoalesceBucket {
    window_start_ms: u64,
    merged_count: u32,
}

/// Min-heap expiry entry ordered strictly by earliest timestamp (`Reverse<u64>`), avoiding
/// string comparisons during heap sifts and eliminating `O(M log M)` out-of-order queue rebuilds
/// under cross-chain clock jitter or post-skew traffic.
#[derive(Clone, Debug)]
struct ExpiryEntry {
    ts_unix_ms: u64,
    key: Arc<str>,
}

impl PartialEq for ExpiryEntry {
    fn eq(&self, other: &Self) -> bool {
        self.ts_unix_ms == other.ts_unix_ms
    }
}

impl Eq for ExpiryEntry {}

impl PartialOrd for ExpiryEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExpiryEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        other.ts_unix_ms.cmp(&self.ts_unix_ms)
    }
}

/// Adaptive expiry queue: stays an `O(1)` FIFO [`VecDeque`] on strictly monotonic streams and
/// promotes once in `O(M)` to a min-heap ([`BinaryHeap`]) on the first out-of-order timestamp,
/// eliminating `O(M log M)` rebuilds under cross-chain clock jitter or post-skew traffic.
#[derive(Clone, Debug)]
enum ExpiryQueue {
    Monotonic(VecDeque<ExpiryEntry>),
    Heap(BinaryHeap<ExpiryEntry>),
}

impl Default for ExpiryQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ExpiryQueue {
    const fn new() -> Self {
        Self::Monotonic(VecDeque::new())
    }

    fn len(&self) -> usize {
        match self {
            Self::Monotonic(q) => q.len(),
            Self::Heap(h) => h.len(),
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn peek(&self) -> Option<&ExpiryEntry> {
        match self {
            Self::Monotonic(q) => q.front(),
            Self::Heap(h) => h.peek(),
        }
    }

    fn pop(&mut self) -> Option<ExpiryEntry> {
        let popped = match self {
            Self::Monotonic(q) => q.pop_front(),
            Self::Heap(h) => h.pop(),
        };
        if matches!(self, Self::Heap(h) if h.is_empty()) {
            *self = Self::Monotonic(VecDeque::new());
        }
        popped
    }

    fn push(&mut self, entry: ExpiryEntry) {
        match self {
            Self::Monotonic(q) => {
                if q.back()
                    .is_some_and(|back| entry.ts_unix_ms < back.ts_unix_ms)
                {
                    let mut heap = BinaryHeap::from(Vec::from(std::mem::take(q)));
                    heap.push(entry);
                    *self = Self::Heap(heap);
                } else {
                    q.push_back(entry);
                }
            }
            Self::Heap(h) => h.push(entry),
        }
    }

    fn reset_from_entries(&mut self, entries: Vec<ExpiryEntry>) {
        // `entries` arrives in arbitrary map-key order; build a min-heap in `O(M)` (or reset to
        // `Monotonic` when empty) without sorting.
        if entries.is_empty() {
            *self = Self::Monotonic(VecDeque::new());
        } else {
            *self = Self::Heap(BinaryHeap::from(entries));
        }
    }

    #[cfg(test)]
    fn min_ts_invariant_holds(&self) -> bool {
        let Some(root) = self.peek() else {
            return true;
        };
        match self {
            Self::Monotonic(q) => q.iter().all(|e| e.ts_unix_ms >= root.ts_unix_ms),
            Self::Heap(h) => h.iter().all(|e| e.ts_unix_ms >= root.ts_unix_ms),
        }
    }
}

/// Stateful, pure deterministic 27-rule notification fatigue governor (`NAT-010`, `SPEC-17 §5.5`).
#[derive(Clone, Debug, Default)]
pub struct NotificationRateLimiter {
    /// Timestamps (Unix ms) of non-coalesced `Active` pushes in the rolling `3,600 s` window.
    tier2_active_history: VecDeque<u64>,
    /// Timestamps (Unix ms) of non-coalesced `Active` pushes in the rolling `86,400 s` window.
    active_day_history: VecDeque<u64>,
    /// Count of `Active` pushes coalesced into the hourly summary bucket.
    tier2_hourly_summary_count: u32,
    /// Timestamps (Unix ms) of `TimeSensitive` pushes in the rolling `3,600 s` window.
    ts_hour_history: VecDeque<u64>,
    /// Timestamps (Unix ms) of `TimeSensitive` pushes in the rolling `86,400 s` window.
    ts_day_history: VecDeque<u64>,
    /// Last `TimeSensitive` push timestamp (Unix ms) per `collapse_id` (30m per-incident cap).
    ts_last_by_collapse: BTreeMap<Arc<str>, u64>,
    /// Adaptive expiry queue (`O(1)` FIFO when monotonic, `O(k log M)` min-heap under clock skew).
    ts_expiry_queue: ExpiryQueue,
    /// Count of `CriticalShield` pushes delivered per `collapse_id` (`<= 1/incident` unless action changes).
    critical_count_by_collapse: BTreeMap<String, u32>,
    /// Per-`collapse_id` 90-second correlation windows.
    correlation_windows: BTreeMap<Arc<str>, CoalesceBucket>,
    /// Adaptive expiry queue for 90s correlation pruning.
    correlation_expiry_queue: ExpiryQueue,
    /// Latest pruning timestamp (retained for diagnostics and test observability).
    last_prune_unix_ms: u64,
    /// Open root-cause incidents keyed by [`IncidentKey`].
    open_incidents: BTreeMap<IncidentKey, OpenIncident>,
    /// Queued overnight Guardian-handled events awaiting morning summary release.
    overnight_handled: Vec<OvernightHandledEvent>,
    /// Dismissal timestamps (Unix ms) per `alert_class` over rolling 7 days.
    dismissals_by_class: BTreeMap<String, VecDeque<u64>>,
    /// Incident opening timestamps (Unix ms) over rolling 24 hours.
    incident_opened_24h: VecDeque<u64>,
}

impl NotificationRateLimiter {
    /// Creates an empty 27-rule notification rate limiter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tier2_active_history: VecDeque::new(),
            active_day_history: VecDeque::new(),
            tier2_hourly_summary_count: 0,
            ts_hour_history: VecDeque::new(),
            ts_day_history: VecDeque::new(),
            ts_last_by_collapse: BTreeMap::new(),
            ts_expiry_queue: ExpiryQueue::new(),
            critical_count_by_collapse: BTreeMap::new(),
            correlation_windows: BTreeMap::new(),
            correlation_expiry_queue: ExpiryQueue::new(),
            last_prune_unix_ms: 0,
            open_incidents: BTreeMap::new(),
            overnight_handled: Vec::new(),
            dismissals_by_class: BTreeMap::new(),
            incident_opened_24h: VecDeque::new(),
        }
    }

    /// Returns the number of `Active` deliveries still inside the rolling `3,600 s` window.
    #[must_use]
    pub fn tier2_count_in_window(&self, now_unix_ms: u64) -> usize {
        let cutoff = now_unix_ms.saturating_sub(ROLLING_HOUR_MS);
        self.tier2_active_history
            .iter()
            .filter(|&&ts| ts > cutoff)
            .count()
    }

    /// Returns the number of `Active` deliveries inside the rolling `24 h` window.
    #[must_use]
    pub fn active_count_in_day(&self, now_unix_ms: u64) -> usize {
        let cutoff = now_unix_ms.saturating_sub(ROLLING_DAY_MS);
        self.active_day_history
            .iter()
            .filter(|&&ts| ts > cutoff)
            .count()
    }

    /// Returns the number of `TimeSensitive` deliveries inside the rolling `1 h` window.
    #[must_use]
    pub fn time_sensitive_count_in_hour(&self, now_unix_ms: u64) -> usize {
        let cutoff = now_unix_ms.saturating_sub(ROLLING_HOUR_MS);
        self.ts_hour_history
            .iter()
            .filter(|&&ts| ts > cutoff)
            .count()
    }

    /// Returns the number of `TimeSensitive` deliveries inside the rolling `24 h` window.
    #[must_use]
    pub fn time_sensitive_count_in_day(&self, now_unix_ms: u64) -> usize {
        let cutoff = now_unix_ms.saturating_sub(ROLLING_DAY_MS);
        self.ts_day_history
            .iter()
            .filter(|&&ts| ts > cutoff)
            .count()
    }

    /// Borrows an open root-cause incident by [`IncidentKey`].
    #[must_use]
    pub fn open_incident(&self, key: &IncidentKey) -> Option<&OpenIncident> {
        self.open_incidents.get(key)
    }

    /// Returns the number of currently open root-cause incidents.
    #[must_use]
    pub fn open_incident_count(&self) -> usize {
        self.open_incidents.len()
    }

    /// Closes a recovered root-cause incident (e.g. after `RECOVERY_REMOVE_AFTER_SECS`).
    pub fn close_incident(&mut self, key: &IncidentKey) -> Option<OpenIncident> {
        self.open_incidents.remove(key)
    }

    /// Evaluates whether a simple `NotificationCandidate` should be delivered, coalesced (`90 s`
    /// correlation, `Active <= 2/hr & 6/day`, `TimeSensitive <= 1/30m & 2/hr & 4/day`,
    /// `Critical <= 1/incident`), or deferred for Quiet Hours under `focus`.
    #[expect(
        clippy::too_many_lines,
        reason = "single exhaustive 5-level notification fatigue and Focus policy matrix"
    )]
    pub fn evaluate(
        &mut self,
        candidate: &NotificationCandidate,
        focus: FocusPolicy,
    ) -> NotificationDecision {
        self.prune_expired(candidate.now_unix_ms);

        // Silent always passes with zero user interruption.
        if candidate.tier == NotificationTier::Silent {
            return NotificationDecision::Deliver {
                effective_tier: NotificationTier::Silent,
                collapse_id: String::from(candidate.collapse_id.as_str()),
                bypasses_dnd: false,
            };
        }

        // 90-second multi-position correlation coalescing across Levels 1..=4 (same `collapse_id`).
        if let Some(bucket) = self
            .correlation_windows
            .get_mut(candidate.collapse_id.as_str())
            && candidate.now_unix_ms.saturating_sub(bucket.window_start_ms)
                < CORRELATION_COALESCE_WINDOW_MS
        {
            bucket.merged_count = bucket.merged_count.saturating_add(1);
            return NotificationDecision::Coalesced {
                collapse_id: String::from(candidate.collapse_id.as_str()),
                merged_count: bucket.merged_count,
                reason: String::from(
                    "Correlated event merged within 90s coalescing window via collapse_id.",
                ),
            };
        }

        match candidate.tier {
            NotificationTier::Silent => NotificationDecision::Deliver {
                effective_tier: NotificationTier::Silent,
                collapse_id: String::from(candidate.collapse_id.as_str()),
                bypasses_dnd: false,
            },
            NotificationTier::Passive => {
                if focus.quiet_hours == QuietHoursState::Active {
                    return NotificationDecision::DeferredQuietHours {
                        tier: NotificationTier::Passive,
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        reason: String::from("Passive alert deferred during Focus / Quiet Hours."),
                    };
                }
                self.record_correlation(&candidate.collapse_id, candidate.now_unix_ms);
                NotificationDecision::Deliver {
                    effective_tier: NotificationTier::Passive,
                    collapse_id: String::from(candidate.collapse_id.as_str()),
                    bypasses_dnd: false,
                }
            }
            NotificationTier::Active => {
                if focus.quiet_hours == QuietHoursState::Active {
                    return NotificationDecision::DeferredQuietHours {
                        tier: NotificationTier::Active,
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        reason: String::from(
                            "Active notification deferred during Focus / Quiet Hours.",
                        ),
                    };
                }
                if self.tier2_active_history.len() >= MAX_ACTIVE_PER_HOUR {
                    self.tier2_hourly_summary_count =
                        self.tier2_hourly_summary_count.saturating_add(1);
                    let total = self
                        .tier2_hourly_summary_count
                        .saturating_add(u32::try_from(MAX_ACTIVE_PER_HOUR).unwrap_or(2));
                    return NotificationDecision::Coalesced {
                        collapse_id: String::from("hpm.tier2.hourly-summary"),
                        merged_count: total,
                        reason: String::from(
                            "Active cap (<= 2 per rolling 3600s hour) reached; coalesced into summary.",
                        ),
                    };
                }
                if self.active_day_history.len() >= MAX_ACTIVE_PER_DAY {
                    self.tier2_hourly_summary_count =
                        self.tier2_hourly_summary_count.saturating_add(1);
                    let total = u32::try_from(self.active_day_history.len())
                        .unwrap_or(6)
                        .saturating_add(self.tier2_hourly_summary_count);
                    return NotificationDecision::Coalesced {
                        collapse_id: String::from("hpm.tier2.daily-summary"),
                        merged_count: total,
                        reason: String::from(
                            "Active daily cap (<= 6 per rolling 24h) reached; coalesced into summary.",
                        ),
                    };
                }
                self.tier2_active_history.push_back(candidate.now_unix_ms);
                self.active_day_history.push_back(candidate.now_unix_ms);
                self.record_correlation(&candidate.collapse_id, candidate.now_unix_ms);
                NotificationDecision::Deliver {
                    effective_tier: NotificationTier::Active,
                    collapse_id: String::from(candidate.collapse_id.as_str()),
                    bypasses_dnd: false,
                }
            }
            NotificationTier::TimeSensitive => {
                if focus.quiet_hours == QuietHoursState::Active
                    && focus.time_sensitive_breaks_focus == TimeSensitiveBreakFocus::Disabled
                {
                    return NotificationDecision::DeferredQuietHours {
                        tier: NotificationTier::TimeSensitive,
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        reason: String::from(
                            "Time-Sensitive alert deferred because Focus break-through is disabled.",
                        ),
                    };
                }
                if let Some(&last_ms) = self.ts_last_by_collapse.get(candidate.collapse_id.as_str())
                    && candidate.now_unix_ms.saturating_sub(last_ms)
                        < TIME_SENSITIVE_INCIDENT_COOLDOWN_MS
                {
                    return NotificationDecision::Coalesced {
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        merged_count: 2,
                        reason: String::from(
                            "Time-Sensitive per-incident cap (<= 1 per 30m) reached; coalesced into open incident.",
                        ),
                    };
                }
                if self.ts_hour_history.len() >= MAX_TIME_SENSITIVE_PER_HOUR
                    || self.ts_day_history.len() >= MAX_TIME_SENSITIVE_PER_DAY
                {
                    let merged = u32::try_from(self.ts_day_history.len().saturating_add(1))
                        .unwrap_or(u32::MAX);
                    return NotificationDecision::Coalesced {
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        merged_count: merged,
                        reason: String::from(
                            "Time-Sensitive rolling cap (<= 2/hr, <= 4/day) reached; folded into open incident.",
                        ),
                    };
                }
                self.ts_hour_history.push_back(candidate.now_unix_ms);
                self.ts_day_history.push_back(candidate.now_unix_ms);
                self.record_ts_last(&candidate.collapse_id, candidate.now_unix_ms);
                self.record_correlation(&candidate.collapse_id, candidate.now_unix_ms);
                NotificationDecision::Deliver {
                    effective_tier: NotificationTier::TimeSensitive,
                    collapse_id: String::from(candidate.collapse_id.as_str()),
                    bypasses_dnd: false,
                }
            }
            NotificationTier::CriticalShield => {
                let opted_in = focus.critical_shield == CriticalShieldOptIn::Enabled;
                if focus.quiet_hours == QuietHoursState::Active && !opted_in {
                    return NotificationDecision::DeferredQuietHours {
                        tier: NotificationTier::CriticalShield,
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        reason: String::from(
                            "Critical-Shield DND bypass requires explicit operator opt-in.",
                        ),
                    };
                }
                let prev = self
                    .critical_count_by_collapse
                    .get(&candidate.collapse_id)
                    .copied()
                    .unwrap_or(0);
                if usize::try_from(prev).unwrap_or(usize::MAX) >= MAX_CRITICAL_PER_INCIDENT {
                    let next = prev.saturating_add(1);
                    self.critical_count_by_collapse
                        .insert(String::from(candidate.collapse_id.as_str()), next);
                    return NotificationDecision::Coalesced {
                        collapse_id: String::from(candidate.collapse_id.as_str()),
                        merged_count: next,
                        reason: String::from(
                            "Critical cap (<= 1 per incident unless required action changes) reached; folded in place.",
                        ),
                    };
                }
                self.critical_count_by_collapse
                    .insert(String::from(candidate.collapse_id.as_str()), 1);
                self.record_correlation(&candidate.collapse_id, candidate.now_unix_ms);
                NotificationDecision::Deliver {
                    effective_tier: if opted_in {
                        NotificationTier::CriticalShield
                    } else {
                        NotificationTier::TimeSensitive
                    },
                    collapse_id: String::from(candidate.collapse_id.as_str()),
                    bypasses_dnd: opted_in,
                }
            }
        }
    }

    /// Evaluates an incident-grouped alert under the full **27-Rule Anti-Nagging Policy**:
    /// root-cause incident grouping, rolling cross-device caps across all alert levels,
    /// severity-step escalation (`distance_to_liquidation` halves or `TTL < 15m`),
    /// coalesce-never-drop counting, snooze expiry/break-on-step, quiet-hours overnight summary
    /// batching for Guardian-handled successes, and zero suppression of loss-imminent alerts!
    #[expect(
        clippy::too_many_lines,
        reason = "authoritative 27-rule incident alert decision matrix"
    )]
    pub fn evaluate_incident(
        &mut self,
        input: &IncidentAlertInput,
        config: &AntiNagPolicyConfig,
        locale: Locale,
    ) -> IncidentDecision {
        self.prune_expired(input.now_unix_ms);
        let collapse_id = input.incident_key.collapse_id();

        let in_quiet_hours = config.focus.quiet_hours == QuietHoursState::Active
            || input.local_minute_of_day.is_some_and(|m| {
                is_within_quiet_hours_minute(
                    m,
                    config.quiet_hours_start_minute,
                    config.quiet_hours_end_minute,
                )
            });

        // Overnight Guardian-handled events batch into ONE calm morning summary by default.
        if in_quiet_hours
            && input.handling == AlertHandlingMode::GuardianHandled
            && !config.wake_on_handled_guardian
        {
            self.overnight_handled.push(OvernightHandledEvent {
                event_id: format!("ov_{}_{}", input.incident_key.driver_id, input.now_unix_ms),
                policy_id: String::from(input.alert_class.as_str()),
                chain_label: String::from(input.incident_key.driver_id.as_str()),
                summary: String::from(input.driver_summary.as_str()),
                handled_at_unix_ms: input.now_unix_ms,
            });
            let queued = u32::try_from(self.overnight_handled.len()).unwrap_or(u32::MAX);
            return IncidentDecision::BatchedOvernightSummary {
                collapse_id,
                queued_overnight_count: queued,
                reason: String::from(
                    "Guardian already handled this event during Quiet Hours; batched for morning summary.",
                ),
            };
        }

        // Open or fold into the shared root-cause incident (`IncidentKey`).
        let is_new_incident = !self.open_incidents.contains_key(&input.incident_key);
        if is_new_incident {
            self.incident_opened_24h.push_back(input.now_unix_ms);
            let mut positions = BTreeSet::new();
            if !input.position_id.is_empty() {
                positions.insert(String::from(input.position_id.as_str()));
            }
            let initial_dist = compute_distance_to_liq(input.hf_bps, input.liquidation_hf_bps);
            let headline = format_incident_headline(
                &input.driver_summary,
                positions.len().max(1),
                input.hf_bps,
                locale,
            );
            self.open_incidents.insert(
                copy_incident_key(&input.incident_key),
                OpenIncident {
                    key: copy_incident_key(&input.incident_key),
                    headline,
                    affected_positions: positions,
                    closest_hf_bps: input.hf_bps,
                    highest_level: input.level,
                    merged_event_count: 1,
                    suppressed_over_cap_count: 0,
                    opened_at_unix_ms: input.now_unix_ms,
                    last_updated_at_unix_ms: input.now_unix_ms,
                    last_time_sensitive_push_ms: None,
                    critical_push_count: 0,
                    last_critical_push_ms: None,
                    unhandled_realerts_sent: 0,
                    last_required_action: None,
                    acknowledged_at_unix_ms: None,
                    ack_device_id: None,
                    exit_started_at_unix_ms: None,
                    snoozed_until_unix_ms: None,
                    severity_step: 0,
                    last_distance_to_liq_bps: initial_dist,
                    handling: input.handling,
                },
            );
        }

        let Some(incident) = self.open_incidents.get_mut(&input.incident_key) else {
            return IncidentDecision::CoalescedIntoIncident {
                collapse_id,
                headline: String::from(input.driver_summary.as_str()),
                merged_count: 1,
                over_cap_folded_count: 0,
                reason: String::from("Incident registry unavailable."),
            };
        };

        let mut severity_stepped = false;
        if !is_new_incident {
            incident.merged_event_count = incident.merged_event_count.saturating_add(1);
            incident.last_updated_at_unix_ms = input.now_unix_ms;
            incident.handling = input.handling;
            if !input.position_id.is_empty() {
                incident
                    .affected_positions
                    .insert(String::from(input.position_id.as_str()));
            }
            if let Some(hf) = input.hf_bps {
                incident.closest_hf_bps = Some(incident.closest_hf_bps.map_or(hf, |c| c.min(hf)));
            }
            if input.level > incident.highest_level {
                incident.highest_level = input.level;
            }
            let new_dist = compute_distance_to_liq(input.hf_bps, input.liquidation_hf_bps);
            let distance_halved = match (incident.last_distance_to_liq_bps, new_dist) {
                (Some(prev), Some(curr)) if prev > 0 => curr.saturating_mul(2) <= prev,
                _ => false,
            };
            let ttl_imminent = input
                .projected_ttl_secs
                .is_some_and(|ttl| ttl < DWELL_SKIP_TTL_SECS)
                && incident.severity_step == 0;
            if distance_halved || ttl_imminent {
                incident.severity_step = incident.severity_step.saturating_add(1);
                incident.last_distance_to_liq_bps = new_dist;
                // Break any active snooze immediately on next severity step!
                incident.snoozed_until_unix_ms = None;
                severity_stepped = true;
            }
            incident.headline = format_incident_headline(
                &input.driver_summary,
                incident.affected_positions.len().max(1),
                incident.closest_hf_bps,
                locale,
            );
        }

        let headline_snapshot = String::from(incident.headline.as_str());
        let is_loss_imminent = input.loss_imminence == LossImminence::LossImminent;

        // Enforce active snooze (auto-expires; never blocks Critical or severity-stepped/imminent alerts).
        if let Some(until) = incident.snoozed_until_unix_ms {
            if input.now_unix_ms >= until {
                incident.snoozed_until_unix_ms = None;
            } else if input.level != NotificationTier::CriticalShield
                && !severity_stepped
                && !is_loss_imminent
            {
                incident.suppressed_over_cap_count =
                    incident.suppressed_over_cap_count.saturating_add(1);
                return IncidentDecision::Snoozed {
                    collapse_id,
                    snoozed_until_unix_ms: until,
                    reason: String::from(
                        "Incident snoozed; event folded with updated count (breaks on next severity step).",
                    ),
                };
            }
        }

        let backoff = watch_repeat_backoff_secs(input.handling).to_vec();

        match input.level {
            NotificationTier::Silent => IncidentDecision::Deliver {
                effective_level: NotificationTier::Silent,
                collapse_id,
                headline: headline_snapshot,
                bypasses_dnd: false,
                watch_repeat_backoff_secs: Vec::new(),
                severity_step_override: false,
            },
            NotificationTier::Passive => {
                if in_quiet_hours {
                    return IncidentDecision::DeferredQuietHours {
                        level: NotificationTier::Passive,
                        collapse_id,
                        headline: headline_snapshot,
                        reason: String::from("Passive incident alert deferred during Quiet Hours."),
                    };
                }
                if !is_new_incident {
                    incident.suppressed_over_cap_count =
                        incident.suppressed_over_cap_count.saturating_add(1);
                    return IncidentDecision::CoalescedIntoIncident {
                        collapse_id,
                        headline: headline_snapshot,
                        merged_count: incident.merged_event_count,
                        over_cap_folded_count: incident.suppressed_over_cap_count,
                        reason: String::from("Coalesced into open passive incident."),
                    };
                }
                IncidentDecision::Deliver {
                    effective_level: NotificationTier::Passive,
                    collapse_id,
                    headline: headline_snapshot,
                    bypasses_dnd: false,
                    watch_repeat_backoff_secs: Vec::new(),
                    severity_step_override: false,
                }
            }
            NotificationTier::Active => {
                if in_quiet_hours {
                    return IncidentDecision::DeferredQuietHours {
                        level: NotificationTier::Active,
                        collapse_id,
                        headline: headline_snapshot,
                        reason: String::from("Active alert deferred during Quiet Hours."),
                    };
                }
                if !is_new_incident
                    || self.tier2_active_history.len() >= MAX_ACTIVE_PER_HOUR
                    || self.active_day_history.len() >= MAX_ACTIVE_PER_DAY
                {
                    incident.suppressed_over_cap_count =
                        incident.suppressed_over_cap_count.saturating_add(1);
                    return IncidentDecision::CoalescedIntoIncident {
                        collapse_id,
                        headline: headline_snapshot,
                        merged_count: incident.merged_event_count,
                        over_cap_folded_count: incident.suppressed_over_cap_count,
                        reason: String::from(
                            "Folded into open incident under Active cap (<= 2/hr, <= 6/day).",
                        ),
                    };
                }
                self.tier2_active_history.push_back(input.now_unix_ms);
                self.active_day_history.push_back(input.now_unix_ms);
                IncidentDecision::Deliver {
                    effective_level: NotificationTier::Active,
                    collapse_id,
                    headline: headline_snapshot,
                    bypasses_dnd: false,
                    watch_repeat_backoff_secs: Vec::new(),
                    severity_step_override: false,
                }
            }
            NotificationTier::TimeSensitive => {
                if in_quiet_hours
                    && config.focus.time_sensitive_breaks_focus == TimeSensitiveBreakFocus::Disabled
                    && !is_loss_imminent
                {
                    return IncidentDecision::DeferredQuietHours {
                        level: NotificationTier::TimeSensitive,
                        collapse_id,
                        headline: headline_snapshot,
                        reason: String::from(
                            "Time-Sensitive alert deferred during Quiet Hours (Focus bypass off).",
                        ),
                    };
                }
                let in_cooldown = incident.last_time_sensitive_push_ms.is_some_and(|last| {
                    input.now_unix_ms.saturating_sub(last) < TIME_SENSITIVE_INCIDENT_COOLDOWN_MS
                });
                let at_rolling_cap = self.ts_hour_history.len() >= MAX_TIME_SENSITIVE_PER_HOUR
                    || self.ts_day_history.len() >= MAX_TIME_SENSITIVE_PER_DAY;
                let allow_step_override = severity_stepped || is_loss_imminent;

                if (in_cooldown || at_rolling_cap) && !allow_step_override {
                    incident.suppressed_over_cap_count =
                        incident.suppressed_over_cap_count.saturating_add(1);
                    return IncidentDecision::CoalescedIntoIncident {
                        collapse_id,
                        headline: headline_snapshot,
                        merged_count: incident.merged_event_count,
                        over_cap_folded_count: incident.suppressed_over_cap_count,
                        reason: String::from(
                            "Folded into open incident under Time-Sensitive cap (<= 1/incident/30m, <= 2/hr, <= 4/day).",
                        ),
                    };
                }
                incident.last_time_sensitive_push_ms = Some(input.now_unix_ms);
                self.ts_hour_history.push_back(input.now_unix_ms);
                self.ts_day_history.push_back(input.now_unix_ms);
                IncidentDecision::Deliver {
                    effective_level: NotificationTier::TimeSensitive,
                    collapse_id,
                    headline: headline_snapshot,
                    bypasses_dnd: false,
                    watch_repeat_backoff_secs: backoff,
                    severity_step_override: allow_step_override && (in_cooldown || at_rolling_cap),
                }
            }
            NotificationTier::CriticalShield => {
                let opted_in = config.focus.critical_shield == CriticalShieldOptIn::Enabled;
                let action_changed = match (
                    incident.last_required_action.as_deref(),
                    input.required_action.as_deref(),
                ) {
                    (Some(prev), Some(next)) => prev != next,
                    (None, Some(_)) => incident.critical_push_count > 0,
                    _ => false,
                };
                if incident.critical_push_count >= 1 && !action_changed {
                    incident.suppressed_over_cap_count =
                        incident.suppressed_over_cap_count.saturating_add(1);
                    return IncidentDecision::CoalescedIntoIncident {
                        collapse_id,
                        headline: headline_snapshot,
                        merged_count: incident.merged_event_count,
                        over_cap_folded_count: incident.suppressed_over_cap_count,
                        reason: String::from(
                            "Critical alert already delivered for this incident with the same required action; folded in place.",
                        ),
                    };
                }
                if in_quiet_hours && !opted_in && !is_loss_imminent {
                    return IncidentDecision::DeferredQuietHours {
                        level: NotificationTier::CriticalShield,
                        collapse_id,
                        headline: headline_snapshot,
                        reason: String::from(
                            "Critical-Shield DND bypass requires explicit operator opt-in.",
                        ),
                    };
                }
                incident.critical_push_count = incident.critical_push_count.saturating_add(1);
                incident.last_critical_push_ms = Some(input.now_unix_ms);
                incident.unhandled_realerts_sent = 0;
                incident.last_required_action = input.required_action.as_deref().map(String::from);
                IncidentDecision::Deliver {
                    effective_level: if opted_in {
                        NotificationTier::CriticalShield
                    } else {
                        NotificationTier::TimeSensitive
                    },
                    collapse_id,
                    headline: headline_snapshot,
                    bypasses_dnd: opted_in,
                    watch_repeat_backoff_secs: backoff,
                    severity_step_override: action_changed,
                }
            }
        }
    }

    /// Records cross-device acknowledgment (`< 2 s` sync target), cancelling Watch repeat backoff
    /// immediately while keeping unhandled `Critical` re-alerts armed until an exit starts.
    pub fn acknowledge_incident(
        &mut self,
        key: &IncidentKey,
        device_id: &str,
        now_unix_ms: u64,
    ) -> bool {
        let Some(inc) = self.open_incidents.get_mut(key) else {
            return false;
        };
        inc.acknowledged_at_unix_ms = Some(now_unix_ms);
        inc.ack_device_id = Some(String::from(device_id));
        true
    }

    /// Marks that an exit / mitigation transaction has started for `key`, cancelling the
    /// `180 s` and `480 s` unhandled-critical re-alerts (`Acknowledge != Handled`).
    pub fn mark_incident_exit_started(&mut self, key: &IncidentKey, now_unix_ms: u64) -> bool {
        let Some(inc) = self.open_incidents.get_mut(key) else {
            return false;
        };
        inc.exit_started_at_unix_ms = Some(now_unix_ms);
        true
    }

    /// Checks whether an action-required `Critical` incident is due for its `180 s` or `480 s`
    /// unhandled re-alert (even after acknowledgment!) when no exit has started yet.
    ///
    /// Returns `Some(180)` then `Some(480)`, then `None` (stays silently pinned).
    pub fn poll_critical_unhandled_realert(
        &mut self,
        key: &IncidentKey,
        now_unix_ms: u64,
    ) -> Option<u64> {
        let inc = self.open_incidents.get_mut(key)?;
        if inc.handling != AlertHandlingMode::UserActionRequired
            || inc.exit_started_at_unix_ms.is_some()
        {
            return None;
        }
        let pushed_at = inc.last_critical_push_ms?;
        let elapsed_secs = now_unix_ms.saturating_sub(pushed_at) / 1_000;
        let idx = usize::from(inc.unhandled_realerts_sent);
        let threshold = CRITICAL_UNHANDLED_REALERT_SECS.get(idx).copied()?;
        if elapsed_secs >= threshold {
            inc.unhandled_realerts_sent = inc.unhandled_realerts_sent.saturating_add(1);
            Some(threshold)
        } else {
            None
        }
    }

    /// Applies the canonical default snooze window (`Active = 4h`, `TimeSensitive = 1h`,
    /// `Critical = None` rejected). Snooze auto-expires and breaks on the next severity step.
    ///
    /// # Errors
    ///
    /// Returns [`SnoozeRejection`] for `CriticalShield`, `Silent`, or unknown incidents.
    pub fn snooze_incident(
        &mut self,
        key: &IncidentKey,
        level: NotificationTier,
        now_unix_ms: u64,
    ) -> Result<u64, SnoozeRejection> {
        let duration_secs = match level {
            NotificationTier::CriticalShield => {
                return Err(SnoozeRejection::CriticalCannotBeSnoozed);
            }
            NotificationTier::Silent => return Err(SnoozeRejection::SilentCannotBeSnoozed),
            other => default_snooze_secs(other).ok_or(SnoozeRejection::CriticalCannotBeSnoozed)?,
        };
        let inc = self
            .open_incidents
            .get_mut(key)
            .ok_or(SnoozeRejection::IncidentNotFound)?;
        let until = now_unix_ms.saturating_add(duration_secs.saturating_mul(1_000));
        inc.snoozed_until_unix_ms = Some(until);
        Ok(until)
    }

    /// Drains all overnight Guardian-handled events into ONE calm morning [`OvernightSummary`]
    /// (`"Overnight: N events, all handled."`), returning `None` if nothing occurred overnight.
    pub fn drain_overnight_summary(
        &mut self,
        generated_at_unix_ms: u64,
    ) -> Option<OvernightSummary> {
        if self.overnight_handled.is_empty() {
            return None;
        }
        let events = std::mem::take(&mut self.overnight_handled);
        Some(OvernightSummary::from_events(events, generated_at_unix_ms))
    }

    /// Records a user dismissal of `alert_class` and emits an auto-quieting demotion suggestion
    /// once `>= 3` dismissals occur in 7 rolling days. **NEVER suggests demoting `CriticalShield`!**
    pub fn record_dismissal(
        &mut self,
        alert_class: &str,
        level: NotificationTier,
        now_unix_ms: u64,
    ) -> Option<AutoQuietSuggestion> {
        if level == NotificationTier::CriticalShield {
            return None;
        }
        let cutoff = now_unix_ms.saturating_sub(AUTO_QUIET_DISMISS_WINDOW_MS);
        let entry = self
            .dismissals_by_class
            .entry(String::from(alert_class))
            .or_default();
        while let Some(&front) = entry.front() {
            if front <= cutoff {
                let _ = entry.pop_front();
            } else {
                break;
            }
        }
        entry.push_back(now_unix_ms);
        let count = u32::try_from(entry.len()).unwrap_or(u32::MAX);
        if count >= AUTO_QUIET_DISMISS_THRESHOLD {
            Some(AutoQuietSuggestion::SuggestDemote {
                alert_class: String::from(alert_class),
                dismissal_count_7d: count,
            })
        } else {
            None
        }
    }

    /// Evaluates whether `> 3` root-cause incidents opened in the rolling 24-hour window,
    /// suggesting widening mandate limits or enabling the isolated Guardian daemon.
    #[must_use]
    pub fn check_high_frequency_incident_suggestion(
        &self,
        now_unix_ms: u64,
    ) -> Option<AutoQuietSuggestion> {
        let cutoff = now_unix_ms.saturating_sub(ROLLING_DAY_MS);
        let count = u32::try_from(
            self.incident_opened_24h
                .iter()
                .filter(|&&ts| ts > cutoff)
                .count(),
        )
        .unwrap_or(u32::MAX);
        if count > AUTO_QUIET_INCIDENTS_24H_THRESHOLD {
            Some(AutoQuietSuggestion::SuggestWidenLimitOrGuardian {
                incident_count_24h: count,
            })
        } else {
            None
        }
    }

    fn record_ts_last(&mut self, collapse_id: &str, now_unix_ms: u64) {
        let key: Arc<str> = Arc::from(collapse_id);
        let prev = self
            .ts_last_by_collapse
            .insert(Arc::clone(&key), now_unix_ms);
        if prev == Some(now_unix_ms) {
            return;
        }
        self.ts_expiry_queue.push(ExpiryEntry {
            ts_unix_ms: now_unix_ms,
            key,
        });
        let max_len = self
            .ts_last_by_collapse
            .len()
            .saturating_mul(2)
            .saturating_add(64);
        if self.ts_expiry_queue.len() > max_len {
            self.compact_ts_expiry_queue();
        }
    }

    fn record_correlation(&mut self, collapse_id: &str, now_unix_ms: u64) {
        let key: Arc<str> = Arc::from(collapse_id);
        let prev = self.correlation_windows.insert(
            Arc::clone(&key),
            CoalesceBucket {
                window_start_ms: now_unix_ms,
                merged_count: 1,
            },
        );
        if prev.is_some_and(|b| b.window_start_ms == now_unix_ms) {
            return;
        }
        self.correlation_expiry_queue.push(ExpiryEntry {
            ts_unix_ms: now_unix_ms,
            key,
        });
        let max_len = self
            .correlation_windows
            .len()
            .saturating_mul(2)
            .saturating_add(64);
        if self.correlation_expiry_queue.len() > max_len {
            self.compact_correlation_expiry_queue();
        }
    }

    fn compact_ts_expiry_queue(&mut self) {
        let entries: Vec<ExpiryEntry> = self
            .ts_last_by_collapse
            .iter()
            .map(|(k, &ts_unix_ms)| ExpiryEntry {
                ts_unix_ms,
                key: Arc::clone(k),
            })
            .collect();
        self.ts_expiry_queue.reset_from_entries(entries);
    }

    fn compact_correlation_expiry_queue(&mut self) {
        let entries: Vec<ExpiryEntry> = self
            .correlation_windows
            .iter()
            .map(|(k, bucket)| ExpiryEntry {
                ts_unix_ms: bucket.window_start_ms,
                key: Arc::clone(k),
            })
            .collect();
        self.correlation_expiry_queue.reset_from_entries(entries);
    }

    fn prune_expired(&mut self, now_unix_ms: u64) {
        let hour_cutoff = now_unix_ms.saturating_sub(ROLLING_HOUR_MS);
        let day_cutoff = now_unix_ms.saturating_sub(ROLLING_DAY_MS);
        prune_deque(&mut self.tier2_active_history, hour_cutoff);
        prune_deque(&mut self.active_day_history, day_cutoff);
        prune_deque(&mut self.ts_hour_history, hour_cutoff);
        prune_deque(&mut self.ts_day_history, day_cutoff);
        prune_deque(&mut self.incident_opened_24h, day_cutoff);
        if self.tier2_active_history.is_empty() {
            self.tier2_hourly_summary_count = 0;
        }
        self.last_prune_unix_ms = now_unix_ms;
        // `now_unix_ms.saturating_sub(ts)` is monotonically non-increasing in `ts` across all
        // `u64` (including backward clock jumps and future timestamps where `ts > now_unix_ms`),
        // so expired keys are always a prefix popped from the min-heap root in `O(k log M)`.
        while let Some(entry) = self.ts_expiry_queue.peek() {
            if now_unix_ms.saturating_sub(entry.ts_unix_ms) >= TIME_SENSITIVE_INCIDENT_COOLDOWN_MS {
                if let Some(expired) = self.ts_expiry_queue.pop()
                    && self
                        .ts_last_by_collapse
                        .get(expired.key.as_ref())
                        .copied()
                        .is_some_and(|current_ts| current_ts == expired.ts_unix_ms)
                {
                    let _ = self.ts_last_by_collapse.remove(expired.key.as_ref());
                }
            } else {
                break;
            }
        }
        while let Some(entry) = self.correlation_expiry_queue.peek() {
            if now_unix_ms.saturating_sub(entry.ts_unix_ms) >= CORRELATION_COALESCE_WINDOW_MS {
                if let Some(expired) = self.correlation_expiry_queue.pop()
                    && self
                        .correlation_windows
                        .get(expired.key.as_ref())
                        .is_some_and(|bucket| bucket.window_start_ms == expired.ts_unix_ms)
                {
                    let _ = self.correlation_windows.remove(expired.key.as_ref());
                }
            } else {
                break;
            }
        }
    }
}

fn prune_deque(queue: &mut VecDeque<u64>, cutoff: u64) {
    while let Some(&front) = queue.front() {
        if front <= cutoff {
            let _ = queue.pop_front();
        } else {
            break;
        }
    }
}

fn copy_incident_key(key: &IncidentKey) -> IncidentKey {
    IncidentKey {
        driver_kind: key.driver_kind,
        driver_id: String::from(key.driver_id.as_str()),
    }
}

const fn compute_distance_to_liq(
    hf_bps: Option<u32>,
    liquidation_hf_bps: Option<u32>,
) -> Option<u32> {
    match (hf_bps, liquidation_hf_bps) {
        (Some(hf), Some(liq)) => Some(hf.saturating_sub(liq)),
        _ => None,
    }
}

// ============================================================================
// 27-Rule Anti-Nagging Types, Hysteresis, Grouping, Overnight & Heartbeat
// ============================================================================

/// Returns default snooze duration in seconds (`Active = 4h`, `TimeSensitive = 1h`,
/// `CriticalShield = None` because Critical alerts can never be snoozed).
#[must_use]
pub const fn default_snooze_secs(level: NotificationTier) -> Option<u64> {
    match level {
        NotificationTier::Silent | NotificationTier::CriticalShield => None,
        NotificationTier::Passive | NotificationTier::Active => Some(SNOOZE_ACTIVE_DEFAULT_SECS),
        NotificationTier::TimeSensitive => Some(SNOOZE_TIME_SENSITIVE_DEFAULT_SECS),
    }
}

/// Returns `true` if `minute_of_day` (`0..1440`) falls inside `[start_minute, end_minute)`
/// supporting overnight wraparound (e.g., `22:00` = `1320` to `07:00` = `420`).
#[must_use]
pub const fn is_within_quiet_hours_minute(
    minute_of_day: u16,
    start_minute: u16,
    end_minute: u16,
) -> bool {
    let m = minute_of_day % 1_440;
    let s = start_minute % 1_440;
    let e = end_minute % 1_440;
    if s == e {
        false
    } else if s < e {
        m >= s && m < e
    } else {
        m >= s || m < e
    }
}

/// Responsibility handling mode controlling Watch repeat backoff and overnight batching.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-mode alert handling classification (no bool fn params)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertHandlingMode {
    /// Isolated Guardian daemon already succeeded — silent overnight, zero Watch repeats.
    GuardianHandled,
    /// Isolated Guardian daemon rescue transaction is in flight — zero Watch repeats.
    GuardianInFlight,
    /// Zero-custody operator action required — enables exponential Watch backoff.
    #[default]
    UserActionRequired,
}

/// Cross-device acknowledgment state (`< 2 s` propagation target).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary acknowledgment state"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckState {
    /// Alert has not been acknowledged on any device.
    #[default]
    Unacknowledged,
    /// Alert was acknowledged on at least one paired device.
    Acknowledged,
}

/// Whether an exit or mitigation transaction has been initiated (`Acknowledge != Handled`).
#[expect(clippy::exhaustive_enums, reason = "closed binary exit progress state")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitProgressState {
    /// No exit transaction has started yet.
    #[default]
    NotStarted,
    /// Exit / mitigation transaction has started.
    ExitStarted,
}

/// Loss-imminence classification (loss-imminent alerts are NEVER suppressed by rolling caps!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary loss-imminence state"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LossImminence {
    /// Standard alert subject to rolling caps and coalescing.
    #[default]
    Standard,
    /// Active exploit or imminent liquidation — never suppressed by caps.
    LossImminent,
}

/// Returns Watch repeat backoff offsets in seconds (`[15, 45, 120, 300]` for action-required
/// alerts; empty `&[]` whenever Guardian is already handling the event).
#[must_use]
pub const fn watch_repeat_backoff_secs(handling: AlertHandlingMode) -> &'static [u64] {
    match handling {
        AlertHandlingMode::UserActionRequired => &WATCH_REPEAT_BACKOFF_SECS,
        AlertHandlingMode::GuardianHandled | AlertHandlingMode::GuardianInFlight => &[],
    }
}

/// Returns remaining Watch repeat backoff taking cross-device acknowledgment into account.
#[must_use]
pub const fn watch_repeat_schedule(ack: AckState, handling: AlertHandlingMode) -> &'static [u64] {
    match ack {
        AckState::Acknowledged => &[],
        AckState::Unacknowledged => watch_repeat_backoff_secs(handling),
    }
}

/// Returns unhandled `Critical` re-alert offsets (`[180, 480]` when user action is required and no
/// exit has started, empty otherwise).
#[must_use]
pub const fn critical_unhandled_realert_schedule(
    handling: AlertHandlingMode,
    exit_progress: ExitProgressState,
) -> &'static [u64] {
    match (handling, exit_progress) {
        (AlertHandlingMode::UserActionRequired, ExitProgressState::NotStarted) => {
            &CRITICAL_UNHANDLED_REALERT_SECS
        }
        _ => &[],
    }
}

/// Computes the exact re-arm health threshold:
/// `trigger_hf_bps + max(300 bps, 25% of (trigger_hf_bps - liquidation_hf_bps))`.
#[must_use]
pub const fn compute_rearm_threshold_bps(trigger_hf_bps: u32, liquidation_hf_bps: u32) -> u32 {
    let gap = trigger_hf_bps.saturating_sub(liquidation_hf_bps);
    let quarter_gap = gap / 4;
    let buffer = if quarter_gap > REARM_MIN_BUFFER_BPS {
        quarter_gap
    } else {
        REARM_MIN_BUFFER_BPS
    };
    trigger_hf_bps.saturating_add(buffer)
}

/// Single observed health factor sample fed into [`HealthHysteresisTracker::observe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReading {
    /// Observed health factor in integer basis points (`10_000` = `1.00`).
    pub hf_bps: u32,
    /// Optional projected time-to-liquidation in seconds (`< 900 s` skips dwell!).
    pub projected_ttl_secs: Option<u64>,
    /// Deterministic reading timestamp (Unix ms).
    pub now_unix_ms: u64,
}

/// Internal state of [`HealthHysteresisTracker`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-state health dwell & re-arm hysteresis machine"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HysteresisState {
    /// Armed and nominal (`hf_bps >= trigger_hf_bps`).
    #[default]
    Armed,
    /// Below `trigger_hf_bps`, verifying `3` consecutive readings across `>= 60 s`.
    Dwelling {
        /// Consecutive sub-trigger samples observed so far.
        consecutive_readings: u8,
        /// Timestamp (Unix ms) of the first sub-trigger sample in this streak.
        first_breach_ms: u64,
    },
    /// Alert has fired; stays latched until holding `>= rearm_threshold_bps` for `15 min`.
    Triggered {
        /// Timestamp (Unix ms) when the alert fired.
        triggered_at_ms: u64,
    },
    /// Holding at or above `rearm_threshold_bps` (silent `BackInRange`; re-arms at `900 s`).
    Recovering {
        /// Timestamp (Unix ms) when continuous hold above `rearm_threshold_bps` started.
        back_in_range_since_ms: u64,
    },
}

/// Outcome produced by [`HealthHysteresisTracker::observe`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 6-variant dwell & re-arm hysteresis outcome"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum HysteresisOutcome {
    /// Health is nominal (or bounced back before completing dwell).
    Nominal,
    /// Sub-trigger dwell still accumulating (`< 3` readings or `< 60 s`).
    Dwelling {
        /// Consecutive readings below trigger so far.
        consecutive_readings: u8,
        /// Elapsed seconds since first breach reading.
        elapsed_secs: u64,
    },
    /// Alert fired (either after `3` readings spanning `>= 60 s`, or immediate if `TTL < 900 s`).
    Fired {
        /// `true` when dwell was skipped due to imminent liquidation (`TTL < 15 min`).
        skipped_dwell_imminent: bool,
    },
    /// Already triggered; duplicate oscillation suppressed until re-armed.
    StillTriggered,
    /// Silent recovery above `rearm_threshold_bps` (banner auto-removes after `600 s`).
    BackInRange {
        /// Seconds continuously above `rearm_threshold_bps`.
        elapsed_secs: u64,
        /// `true` once `elapsed_secs >= 600 s` (`RECOVERY_REMOVE_AFTER_SECS`).
        should_remove_banner: bool,
    },
    /// Held continuously above `rearm_threshold_bps` for `900 s` (`15 min`) — tracker re-armed!
    Rearmed,
}

/// Pure integer dwell & re-arm hysteresis tracker eliminating boundary-oscillation alert spam.
///
/// - Fires ONLY after `3` consecutive readings below `trigger_hf_bps` spanning `>= 60 s`
///   (immediately skips dwell when `projected_ttl_secs < 900 s` / `15 min`).
/// - Re-arms ONLY after holding at `trigger + max(300 bps, 25% of trigger-to-liquidation gap)`
///   for `15` continuous minutes (`900 s`).
/// - Recovery is silent (`BackInRange`, banner removed after `600 s`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthHysteresisTracker {
    /// Health-factor alert trigger in bps (e.g. `12_000` = `1.20`).
    pub trigger_hf_bps: u32,
    /// Liquidation floor in bps (typically `10_000` = `1.00`).
    pub liquidation_hf_bps: u32,
    /// Computed re-arm floor in bps (`trigger + max(300, 25% of gap)`).
    pub rearm_threshold_bps: u32,
    /// Current state.
    pub state: HysteresisState,
}

impl HealthHysteresisTracker {
    /// Constructs an armed tracker computing `rearm_threshold_bps` deterministically.
    #[must_use]
    pub const fn new(trigger_hf_bps: u32, liquidation_hf_bps: u32) -> Self {
        Self {
            trigger_hf_bps,
            liquidation_hf_bps,
            rearm_threshold_bps: compute_rearm_threshold_bps(trigger_hf_bps, liquidation_hf_bps),
            state: HysteresisState::Armed,
        }
    }

    /// Feeds one deterministic [`HealthReading`] and returns the resulting [`HysteresisOutcome`].
    pub const fn observe(&mut self, reading: HealthReading) -> HysteresisOutcome {
        let ttl_imminent = match reading.projected_ttl_secs {
            Some(ttl) => ttl < DWELL_SKIP_TTL_SECS,
            None => false,
        };
        match self.state {
            HysteresisState::Armed => {
                if reading.hf_bps >= self.trigger_hf_bps {
                    return HysteresisOutcome::Nominal;
                }
                if ttl_imminent {
                    self.state = HysteresisState::Triggered {
                        triggered_at_ms: reading.now_unix_ms,
                    };
                    return HysteresisOutcome::Fired {
                        skipped_dwell_imminent: true,
                    };
                }
                self.state = HysteresisState::Dwelling {
                    consecutive_readings: 1,
                    first_breach_ms: reading.now_unix_ms,
                };
                HysteresisOutcome::Dwelling {
                    consecutive_readings: 1,
                    elapsed_secs: 0,
                }
            }
            HysteresisState::Dwelling {
                consecutive_readings,
                first_breach_ms,
            } => {
                if reading.hf_bps >= self.trigger_hf_bps {
                    self.state = HysteresisState::Armed;
                    return HysteresisOutcome::Nominal;
                }
                if ttl_imminent {
                    self.state = HysteresisState::Triggered {
                        triggered_at_ms: reading.now_unix_ms,
                    };
                    return HysteresisOutcome::Fired {
                        skipped_dwell_imminent: true,
                    };
                }
                let next_count = consecutive_readings.saturating_add(1);
                let elapsed_ms = reading.now_unix_ms.saturating_sub(first_breach_ms);
                if next_count >= DWELL_MIN_READINGS && elapsed_ms >= DWELL_MIN_SPAN_MS {
                    self.state = HysteresisState::Triggered {
                        triggered_at_ms: reading.now_unix_ms,
                    };
                    HysteresisOutcome::Fired {
                        skipped_dwell_imminent: false,
                    }
                } else {
                    self.state = HysteresisState::Dwelling {
                        consecutive_readings: next_count,
                        first_breach_ms,
                    };
                    HysteresisOutcome::Dwelling {
                        consecutive_readings: next_count,
                        elapsed_secs: elapsed_ms / 1_000,
                    }
                }
            }
            HysteresisState::Triggered { .. } => {
                if reading.hf_bps >= self.rearm_threshold_bps {
                    self.state = HysteresisState::Recovering {
                        back_in_range_since_ms: reading.now_unix_ms,
                    };
                    HysteresisOutcome::BackInRange {
                        elapsed_secs: 0,
                        should_remove_banner: false,
                    }
                } else {
                    HysteresisOutcome::StillTriggered
                }
            }
            HysteresisState::Recovering {
                back_in_range_since_ms,
            } => {
                if reading.hf_bps < self.rearm_threshold_bps {
                    self.state = HysteresisState::Triggered {
                        triggered_at_ms: reading.now_unix_ms,
                    };
                    return HysteresisOutcome::StillTriggered;
                }
                let elapsed_secs =
                    reading.now_unix_ms.saturating_sub(back_in_range_since_ms) / 1_000;
                if elapsed_secs >= REARM_HOLD_SECS {
                    self.state = HysteresisState::Armed;
                    HysteresisOutcome::Rearmed
                } else {
                    HysteresisOutcome::BackInRange {
                        elapsed_secs,
                        should_remove_banner: elapsed_secs >= RECOVERY_REMOVE_AFTER_SECS,
                    }
                }
            }
        }
    }
}

/// Shared root-cause driver category grouping correlated position alerts into ONE incident.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-category root-cause incident driver taxonomy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentDriverKind {
    /// Whole-chain anomaly (e.g. Base sequencer lag / reorg).
    Chain,
    /// Shared price/oracle driver (e.g. `"ETH"` down 12%).
    Asset,
    /// Shared protocol contract driver (e.g. `"aave_v3"`).
    Protocol,
}

impl IncidentDriverKind {
    /// Short lowercase slug used inside deterministic `collapse_id` keys.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::Asset => "asset",
            Self::Protocol => "protocol",
        }
    }
}

/// Deterministic root-cause grouping key (`chain` / `asset` / `protocol`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IncidentKey {
    /// Driver category (`chain` | `asset` | `protocol`).
    pub driver_kind: IncidentDriverKind,
    /// Zero-PII driver slug (e.g. `"ETH"`, `"base"`, `"aave_v3"` — never wallet addresses!).
    pub driver_id: String,
}

impl IncidentKey {
    /// Constructs a canonical zero-PII `collapse_id` (`"hpm.incident.<kind>.<id>"`).
    #[must_use]
    pub fn collapse_id(&self) -> String {
        let slug = self.driver_kind.slug();
        let trimmed = self.driver_id.trim();
        let mut out = String::with_capacity(
            14usize
                .saturating_add(slug.len())
                .saturating_add(trimmed.len()),
        );
        out.push_str("hpm.incident.");
        out.push_str(slug);
        out.push('.');
        if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
            out.push_str(trimmed);
        } else {
            for ch in trimmed.chars() {
                out.push(ch.to_ascii_lowercase());
            }
        }
        out
    }
}

/// Active root-cause incident folding correlated alerts with visible count (never dropped!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenIncident {
    /// Shared root-cause key.
    pub key: IncidentKey,
    /// Calm plain-English grouped summary (`"ETH is down 12%. Six positions near limits. Closest: 1.04."`).
    pub headline: String,
    /// Distinct affected position identifiers.
    pub affected_positions: BTreeSet<String>,
    /// Lowest (closest-to-liquidation) observed health factor in bps, if lending-related.
    pub closest_hf_bps: Option<u32>,
    /// Highest alert level folded into this incident.
    pub highest_level: NotificationTier,
    /// Total alert events grouped under this incident.
    pub merged_event_count: u32,
    /// Count of over-cap / cooldown / snoozed events visibly folded (coalesced, never dropped!).
    pub suppressed_over_cap_count: u32,
    /// Unix ms timestamp when the incident opened.
    pub opened_at_unix_ms: u64,
    /// Unix ms timestamp of the latest folded event.
    pub last_updated_at_unix_ms: u64,
    /// Last `TimeSensitive` push timestamp (Unix ms) for the 30m per-incident cap.
    pub last_time_sensitive_push_ms: Option<u64>,
    /// Number of `CriticalShield` pushes delivered for this incident.
    pub critical_push_count: u32,
    /// Timestamp (Unix ms) of the latest `CriticalShield` push.
    pub last_critical_push_ms: Option<u64>,
    /// Number of unhandled-critical re-alerts emitted (`0..=2`: `180s`, `480s`).
    pub unhandled_realerts_sent: u8,
    /// Last required action string for `CriticalShield` dedup (`re-fires only when action changes`).
    pub last_required_action: Option<String>,
    /// Cross-device acknowledgment timestamp (Unix ms), if acknowledged.
    pub acknowledged_at_unix_ms: Option<u64>,
    /// Opaque device ID that acknowledged the incident.
    pub ack_device_id: Option<String>,
    /// Timestamp (Unix ms) when an exit transaction started (`Acknowledge != Handled`).
    pub exit_started_at_unix_ms: Option<u64>,
    /// Active snooze expiration timestamp (Unix ms), cleared automatically on next severity step.
    pub snoozed_until_unix_ms: Option<u64>,
    /// Escalation step count (increments when distance-to-liquidation halves or `TTL < 15m`).
    pub severity_step: u8,
    /// Distance to liquidation (`hf - liq_hf`) in bps at the last escalation baseline.
    pub last_distance_to_liq_bps: Option<u32>,
    /// Active handling mode (`GuardianHandled` / `GuardianInFlight` / `UserActionRequired`).
    pub handling: AlertHandlingMode,
}

/// Formats a calm plain-English root-cause incident headline such as
/// `"ETH is down 12%. Six positions near limits. Closest: 1.04."`.
#[must_use]
pub fn format_incident_headline(
    driver_summary: &str,
    position_count: usize,
    closest_hf_bps: Option<u32>,
    locale: Locale,
) -> String {
    const COUNT_PHRASES: [&str; 10] = [
        "One position near limits.",
        "One position near limits.",
        "Two positions near limits.",
        "Three positions near limits.",
        "Four positions near limits.",
        "Five positions near limits.",
        "Six positions near limits.",
        "Seven positions near limits.",
        "Eight positions near limits.",
        "Nine positions near limits.",
    ];
    let lead = driver_summary.trim().trim_end_matches('.');
    let phrase = COUNT_PHRASES.get(position_count).copied();
    let mut out = String::with_capacity(
        lead.len()
            .saturating_add(phrase.map_or(44, str::len))
            .saturating_add(if closest_hf_bps.is_some() { 24 } else { 2 }),
    );
    out.push_str(lead);
    out.push_str(". ");
    if let Some(word_phrase) = phrase {
        out.push_str(word_phrase);
    } else {
        let mut digits = [0u8; 20];
        let mut idx = digits.len();
        let mut n = position_count;
        while n > 0 {
            idx = idx.saturating_sub(1);
            if let Some(slot) = digits.get_mut(idx) {
                *slot = b'0'.saturating_add(u8::try_from(n % 10).unwrap_or(0));
            }
            n /= 10;
        }
        if let Some(s) = digits.get(idx..).and_then(|d| core::str::from_utf8(d).ok()) {
            out.push_str(s);
        }
        out.push_str(" positions near limits.");
    }
    if let Some(hf) = closest_hf_bps {
        out.push_str(" Closest: ");
        let whole = hf / 10_000;
        if whole < 1_000 {
            let frac = (hf % 10_000) / 100;
            let buf = [
                b'0'.saturating_add(u8::try_from(whole / 100).unwrap_or(0)),
                b'0'.saturating_add(u8::try_from((whole / 10) % 10).unwrap_or(0)),
                b'0'.saturating_add(u8::try_from(whole % 10).unwrap_or(0)),
                b'.',
                b'0'.saturating_add(u8::try_from(frac / 10).unwrap_or(0)),
                b'0'.saturating_add(u8::try_from(frac % 10).unwrap_or(0)),
            ];
            let start = if whole >= 100 {
                0
            } else if whole >= 10 {
                1
            } else {
                2
            };
            if let Some(s) = buf.get(start..).and_then(|d| core::str::from_utf8(d).ok()) {
                out.push_str(s);
            }
        } else {
            out.push_str(&format_health_factor_bps(hf, locale));
        }
        out.push('.');
    }
    out
}

/// Operator policy bundle for the 27-rule anti-nagging governor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiNagPolicyConfig {
    /// Core Focus / Quiet Hours / Critical-Shield opt-in settings.
    pub focus: FocusPolicy,
    /// Default `false`: quiet overnight summary when Guardian already handled the event.
    pub wake_on_handled_guardian: bool,
    /// Quiet Hours start minute of day (`22:00` = `1_320`).
    pub quiet_hours_start_minute: u16,
    /// Quiet Hours end minute of day (`07:00` = `420`).
    pub quiet_hours_end_minute: u16,
}

impl Default for AntiNagPolicyConfig {
    fn default() -> Self {
        Self {
            focus: FocusPolicy::default(),
            wake_on_handled_guardian: false,
            quiet_hours_start_minute: QUIET_HOURS_START_MINUTE,
            quiet_hours_end_minute: QUIET_HOURS_END_MINUTE,
        }
    }
}

/// Structured incident alert submitted to [`NotificationRateLimiter::evaluate_incident`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentAlertInput {
    /// Shared root-cause key (chain / asset / protocol).
    pub incident_key: IncidentKey,
    /// Affected single position identifier.
    pub position_id: String,
    /// Plain-English driver phrase (e.g. `"ETH is down 12%"`).
    pub driver_summary: String,
    /// Alert class identifier for 7-day auto-quieting dismissal tracking.
    pub alert_class: String,
    /// Desired alert level (`Silent`..=`CriticalShield`).
    pub level: NotificationTier,
    /// Push topic kind.
    pub topic: PushTopicKind,
    /// Guardian vs user-action responsibility mode.
    pub handling: AlertHandlingMode,
    /// Loss-imminence marker (`LossImminent` alerts are never suppressed).
    pub loss_imminence: LossImminence,
    /// Required operator action string (`Critical` re-fires only when this changes).
    pub required_action: Option<String>,
    /// Observed position health factor in integer bps, if applicable.
    pub hf_bps: Option<u32>,
    /// Liquidation threshold in integer bps, if applicable (typically `10_000`).
    pub liquidation_hf_bps: Option<u32>,
    /// Projected time-to-liquidation in seconds, if applicable.
    pub projected_ttl_secs: Option<u64>,
    /// Deterministic event timestamp (Unix ms).
    pub now_unix_ms: u64,
    /// Optional local minute of day (`0..1440`) for `22:00–07:00` Quiet Hours evaluation.
    pub local_minute_of_day: Option<u16>,
}

/// Decision returned by [`NotificationRateLimiter::evaluate_incident`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-variant 27-rule incident alert decision contract"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum IncidentDecision {
    /// Deliver push immediately (`watch_repeat_backoff_secs` is empty unless user must act).
    Deliver {
        /// Effective alert level delivered.
        effective_level: NotificationTier,
        /// Canonical incident `collapse_id`.
        collapse_id: String,
        /// Calm grouped plain-English headline.
        headline: String,
        /// `true` iff opted-in `CriticalShield` bypasses DND/Mute.
        bypasses_dnd: bool,
        /// Exponential Watch repeat schedule (`[15, 45, 120, 300]` or `[]`).
        watch_repeat_backoff_secs: Vec<u64>,
        /// `true` when delivered via severity-step or required-action-change override.
        severity_step_override: bool,
    },
    /// Folded into the open incident with visible count (never silently dropped!).
    CoalescedIntoIncident {
        /// Canonical incident `collapse_id`.
        collapse_id: String,
        /// Updated grouped plain-English headline.
        headline: String,
        /// Total events grouped into the incident.
        merged_count: u32,
        /// Over-cap / cooldown events visibly folded.
        over_cap_folded_count: u32,
        /// Human-readable reason.
        reason: String,
    },
    /// Batched silently overnight because Guardian already handled it (`wake_on_handled_guardian == false`).
    BatchedOvernightSummary {
        /// Canonical incident `collapse_id`.
        collapse_id: String,
        /// Count of overnight events currently queued for the morning summary.
        queued_overnight_count: u32,
        /// Human-readable reason.
        reason: String,
    },
    /// Deferred until Quiet Hours end.
    DeferredQuietHours {
        /// Original alert level.
        level: NotificationTier,
        /// Canonical incident `collapse_id`.
        collapse_id: String,
        /// Grouped headline.
        headline: String,
        /// Human-readable reason.
        reason: String,
    },
    /// Suppressed temporarily while incident snooze is active (breaks on next severity step).
    Snoozed {
        /// Canonical incident `collapse_id`.
        collapse_id: String,
        /// Snooze expiration timestamp (Unix ms).
        snoozed_until_unix_ms: u64,
        /// Human-readable reason.
        reason: String,
    },
}

/// Reason a snooze request was refused fail-closed.
#[expect(clippy::exhaustive_enums, reason = "closed snooze rejection reasons")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnoozeRejection {
    /// `Critical` alerts have `None` snooze default and cannot be snoozed.
    CriticalCannotBeSnoozed,
    /// `Silent` sync pushes are never snoozed.
    SilentCannotBeSnoozed,
    /// Target incident is not currently open.
    IncidentNotFound,
}

/// Single overnight event handled automatically by the isolated Guardian daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvernightHandledEvent {
    /// Opaque event identifier.
    pub event_id: String,
    /// Policy identifier.
    pub policy_id: String,
    /// Short chain or driver label (zero raw addresses).
    pub chain_label: String,
    /// Concise plain-English summary.
    pub summary: String,
    /// Timestamp (Unix ms) when Guardian finished handling the event.
    pub handled_at_unix_ms: u64,
}

/// Single calm morning digest batching overnight Guardian successes (`SPEC-17 §5.5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvernightSummary {
    /// Total overnight events observed.
    pub event_count: u32,
    /// Total events already handled by Guardian.
    pub handled_count: u32,
    /// Timestamp (Unix ms) when the morning summary was generated.
    pub generated_at_unix_ms: u64,
    /// Calm single-line headline (`"Overnight: N events, all handled."`).
    pub headline: String,
    /// Ordered handled event records.
    pub events: Vec<OvernightHandledEvent>,
}

impl OvernightSummary {
    /// Builds one calm morning [`OvernightSummary`] from handled overnight events.
    #[must_use]
    pub fn from_events(events: Vec<OvernightHandledEvent>, generated_at_unix_ms: u64) -> Self {
        let count = u32::try_from(events.len()).unwrap_or(u32::MAX);
        let headline = match count {
            0 => String::from("Overnight: all quiet, zero events."),
            1 => String::from("Overnight: 1 event, handled."),
            n => format!("Overnight: {n} events, all handled."),
        };
        Self {
            event_count: count,
            handled_count: count,
            generated_at_unix_ms,
            headline,
            events,
        }
    }
}

/// Auto-quieting advisory signals emitted to prevent chronic notification fatigue.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant auto-quieting advisory suggestion"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "suggestion", rename_all = "snake_case")]
pub enum AutoQuietSuggestion {
    /// `>= 3` dismissals of a non-Critical alert class in 7 days -> suggest demoting level.
    SuggestDemote {
        /// Dismissed alert class identifier.
        alert_class: String,
        /// Dismissal count observed in the trailing 7 days.
        dismissal_count_7d: u32,
    },
    /// `> 3` root-cause incidents opened in 24 hours -> suggest widening limits or enabling Guardian.
    SuggestWidenLimitOrGuardian {
        /// Incident count observed in the trailing 24 hours.
        incident_count_24h: u32,
    },
}

/// Silence escalation stage for [`PipelineHeartbeat`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-stage pipeline heartbeat silence escalation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatSilenceStage {
    /// First silence threshold: `600 s` (`10 min`).
    TenMinutes,
    /// Second silence threshold: `86,400 s` (`24 h`).
    TwentyFourHours,
}

/// Evaluation result of [`PipelineHeartbeat::evaluate`] and [`evaluate_pipeline_heartbeat`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-variant alert-pipeline heartbeat status"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HeartbeatStatus {
    /// Last node heartbeat arrived within `< 600 s`.
    Healthy {
        /// Elapsed seconds since last heartbeat.
        silence_secs: u64,
    },
    /// Transitioned across `600 s` or `86,400 s` silence threshold — emit `"Not being watched"` ONCE!
    EmitAlert {
        /// Canonical `"Not being watched"` copy.
        label: String,
        /// Elapsed seconds since last heartbeat.
        silence_secs: u64,
        /// Escalation stage just crossed.
        stage: HeartbeatSilenceStage,
    },
    /// Still silent after the warning for `stage` was already emitted (no repeat spam!).
    SilentUnwatched {
        /// Canonical `"Not being watched"` copy.
        label: String,
        /// Elapsed seconds since last heartbeat.
        silence_secs: u64,
        /// Highest escalation stage already emitted.
        stage: HeartbeatSilenceStage,
    },
}

/// Stateful alert-pipeline heartbeat monitor ensuring silence never masquerades as safety.
///
/// Emits `"Not being watched"` strictly **once** at `600 s` (`10 min`) of silence and **once more**
/// at `86,400 s` (`24 h`). Calling [`Self::record_heartbeat`] resets silence cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineHeartbeat {
    /// Timestamp (Unix ms) of the last healthy node / `hpm-api` heartbeat.
    pub last_heartbeat_unix_ms: u64,
    /// Timestamp (Unix ms) when the `10 min` warning fired, if already emitted.
    pub warned_10m_at_ms: Option<u64>,
    /// Timestamp (Unix ms) when the `24 h` warning fired, if already emitted.
    pub warned_24h_at_ms: Option<u64>,
}

impl PipelineHeartbeat {
    /// Creates a healthy heartbeat monitor initialized at `now_unix_ms`.
    #[must_use]
    pub const fn new(now_unix_ms: u64) -> Self {
        Self {
            last_heartbeat_unix_ms: now_unix_ms,
            warned_10m_at_ms: None,
            warned_24h_at_ms: None,
        }
    }

    /// Records a fresh heartbeat and clears prior silence warnings.
    pub const fn record_heartbeat(&mut self, now_unix_ms: u64) {
        self.last_heartbeat_unix_ms = now_unix_ms;
        self.warned_10m_at_ms = None;
        self.warned_24h_at_ms = None;
    }

    /// Evaluates current silence at `now_unix_ms`, emitting once at `600 s` and once at `86,400 s`.
    pub fn evaluate(&mut self, now_unix_ms: u64) -> HeartbeatStatus {
        let prior = if self.warned_24h_at_ms.is_some() {
            Some(HeartbeatSilenceStage::TwentyFourHours)
        } else if self.warned_10m_at_ms.is_some() {
            Some(HeartbeatSilenceStage::TenMinutes)
        } else {
            None
        };
        let status = evaluate_pipeline_heartbeat(self.last_heartbeat_unix_ms, now_unix_ms, prior);
        if let HeartbeatStatus::EmitAlert { stage, .. } = &status {
            match stage {
                HeartbeatSilenceStage::TenMinutes => self.warned_10m_at_ms = Some(now_unix_ms),
                HeartbeatSilenceStage::TwentyFourHours => {
                    if self.warned_10m_at_ms.is_none() {
                        self.warned_10m_at_ms = Some(now_unix_ms);
                    }
                    self.warned_24h_at_ms = Some(now_unix_ms);
                }
            }
        }
        status
    }
}

/// Pure stateless alert-pipeline heartbeat evaluator exported cleanly over `UniFFI`.
#[must_use]
pub fn evaluate_pipeline_heartbeat(
    last_heartbeat_unix_ms: u64,
    now_unix_ms: u64,
    prior_warned_stage: Option<HeartbeatSilenceStage>,
) -> HeartbeatStatus {
    let silence_secs = now_unix_ms.saturating_sub(last_heartbeat_unix_ms) / 1_000;
    if silence_secs >= HEARTBEAT_REPEAT_SILENCE_SECS {
        if prior_warned_stage == Some(HeartbeatSilenceStage::TwentyFourHours) {
            HeartbeatStatus::SilentUnwatched {
                label: String::from(NOT_BEING_WATCHED_LABEL),
                silence_secs,
                stage: HeartbeatSilenceStage::TwentyFourHours,
            }
        } else {
            HeartbeatStatus::EmitAlert {
                label: String::from(NOT_BEING_WATCHED_LABEL),
                silence_secs,
                stage: HeartbeatSilenceStage::TwentyFourHours,
            }
        }
    } else if silence_secs >= HEARTBEAT_FIRST_SILENCE_SECS {
        if prior_warned_stage.is_some() {
            HeartbeatStatus::SilentUnwatched {
                label: String::from(NOT_BEING_WATCHED_LABEL),
                silence_secs,
                stage: HeartbeatSilenceStage::TenMinutes,
            }
        } else {
            HeartbeatStatus::EmitAlert {
                label: String::from(NOT_BEING_WATCHED_LABEL),
                silence_secs,
                stage: HeartbeatSilenceStage::TenMinutes,
            }
        }
    } else {
        HeartbeatStatus::Healthy { silence_secs }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_envelope() -> ZeroPiiPushEnvelope {
        ZeroPiiPushEnvelope {
            notification_id: String::from("0193a8b2-0001-7000-8000-000000000001"),
            topic_kind: PushTopicKind::Saga,
            tier: NotificationTier::Active,
            collapse_id: String::from("hpm.saga.milestone"),
            ciphertext_b64: String::from("aGVsbG8tZW5jcnlwdGVkLWJ5dGVz"),
            title_generic: Some(String::from("Glacier Ledger update ready")),
        }
    }

    #[test]
    fn rate_limiter_monotonic_burst_and_repeated_same_key_compaction_bound() {
        let mut limiter = NotificationRateLimiter::new();
        let focus = FocusPolicy::default();

        // 1. Monotonic burst across distinct collapse IDs expires cleanly in O(1) amortized time.
        for i in 0u64..1_000u64 {
            let decision = limiter.evaluate(
                &NotificationCandidate {
                    tier: NotificationTier::Passive,
                    topic: PushTopicKind::Sentinel,
                    collapse_id: format!("pos.{i}"),
                    now_unix_ms: 1_000_000 + i * 1_000,
                },
                focus,
            );
            assert!(
                matches!(decision, NotificationDecision::Deliver { .. }),
                "distinct passive keys must deliver at i={i}"
            );
        }
        assert!(
            limiter.correlation_windows.len() <= 95,
            "expired correlation windows must be pruned (got {})",
            limiter.correlation_windows.len()
        );
        assert!(
            limiter.correlation_expiry_queue.len()
                <= limiter
                    .correlation_windows
                    .len()
                    .saturating_mul(2)
                    .saturating_add(64),
            "correlation expiry queue must stay bounded after monotonic burst"
        );

        // 2. Repeated updates to the SAME collapse_id across windows must NEVER grow queue unboundedly.
        let mut repeat_limiter = NotificationRateLimiter::new();
        for step in 0u64..2_000u64 {
            let ts = 10_000_000 + step * (CORRELATION_COALESCE_WINDOW_MS + 1);
            let _ = repeat_limiter.evaluate(
                &NotificationCandidate {
                    tier: NotificationTier::Passive,
                    topic: PushTopicKind::Saga,
                    collapse_id: String::from("hot.same.key"),
                    now_unix_ms: ts,
                },
                focus,
            );
            assert!(
                repeat_limiter.correlation_expiry_queue.len()
                    <= repeat_limiter
                        .correlation_windows
                        .len()
                        .saturating_mul(2)
                        .saturating_add(64),
                "correlation queue exceeded O(M) compaction bound at step={step}"
            );
        }

        // 3. Direct repeated updates to the same key WITHOUT expiring still trigger compaction!
        let mut same_key_limiter = NotificationRateLimiter::new();
        for step in 0u64..500u64 {
            same_key_limiter.record_correlation("pinned.key", 5_000_000 + step);
            same_key_limiter.record_ts_last("pinned.key", 5_000_000 + step);
            assert!(
                same_key_limiter.correlation_expiry_queue.len()
                    <= same_key_limiter
                        .correlation_windows
                        .len()
                        .saturating_mul(2)
                        .saturating_add(64),
                "in-window repeat updates must compact correlation queue at step={step}"
            );
            assert!(
                same_key_limiter.ts_expiry_queue.len()
                    <= same_key_limiter
                        .ts_last_by_collapse
                        .len()
                        .saturating_mul(2)
                        .saturating_add(64),
                "in-window repeat updates must compact ts queue at step={step}"
            );
        }
    }

    #[test]
    fn rate_limiter_backward_clock_jump_matches_exact_retain_semantics() {
        let focus = FocusPolicy::default();
        let events = [
            ("k1", NotificationTier::Passive, 1_000_000u64),
            ("k2", NotificationTier::Passive, 1_050_000u64),
            ("k3", NotificationTier::Passive, 950_000u64), // backward jump
            ("k1", NotificationTier::Passive, 1_060_000u64), // still inside 90s of 1_000_000
            ("k3", NotificationTier::Passive, 1_060_000u64), // 110s after 950_000 -> expired!
            ("k2", NotificationTier::Passive, 1_139_999u64), // 89,999ms after 1_050_000 -> coalesced
            ("k2", NotificationTier::Passive, 1_140_000u64), // 90,000ms after 1_050_000 -> expired!
        ];

        let mut limiter = NotificationRateLimiter::new();
        let mut decisions = Vec::with_capacity(events.len());
        for (key, tier, ts) in events {
            decisions.push(limiter.evaluate(
                &NotificationCandidate {
                    tier,
                    topic: PushTopicKind::Sentinel,
                    collapse_id: String::from(key),
                    now_unix_ms: ts,
                },
                focus,
            ));
        }

        assert!(
            matches!(
                decisions.get(3),
                Some(NotificationDecision::Coalesced {
                    merged_count: 2,
                    ..
                })
            ),
            "k1 at 1_060_000 must still coalesce inside 90s window after backward jump"
        );
        assert!(
            matches!(decisions.get(4), Some(NotificationDecision::Deliver { .. })),
            "k3 inserted at backward timestamp 950_000 must expire by 1_060_000"
        );
        assert!(
            matches!(
                decisions.get(5),
                Some(NotificationDecision::Coalesced {
                    merged_count: 2,
                    ..
                })
            ),
            "k2 at 1_139_999 must coalesce"
        );
        assert!(
            matches!(decisions.get(6), Some(NotificationDecision::Deliver { .. })),
            "k2 at 1_140_000 must expire and deliver fresh"
        );

        // Separate limiter verifying TimeSensitive 30m per-incident cooldown across a backward jump
        // without saturating MAX_TIME_SENSITIVE_PER_HOUR (2/hr).
        let mut ts_limiter = NotificationRateLimiter::new();
        let _ = ts_limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::Passive,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("seed"),
                now_unix_ms: 2_000_000,
            },
            focus,
        );
        let d_first = ts_limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::TimeSensitive,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("t2"),
                now_unix_ms: 1_500_000, // backward jump!
            },
            focus,
        );
        assert!(
            matches!(d_first, NotificationDecision::Deliver { .. }),
            "t2 initial TimeSensitive at backward timestamp must deliver"
        );
        let d_still_cool = ts_limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::TimeSensitive,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("t2"),
                now_unix_ms: 3_299_999, // 1,799,999ms after 1_500_000 -> inside 30m cooldown
            },
            focus,
        );
        assert!(
            matches!(d_still_cool, NotificationDecision::Coalesced { .. }),
            "t2 at 3_299_999 must still coalesce under 30m per-incident cooldown"
        );
        let d_expired = ts_limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::TimeSensitive,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("t2"),
                now_unix_ms: 3_300_000, // 1,800,000ms after 1_500_000 -> cooldown expired!
            },
            focus,
        );
        assert!(
            matches!(d_expired, NotificationDecision::Deliver { .. }),
            "t2 inserted at backward timestamp 1_500_000 must expire after 30m cooldown"
        );
    }

    #[test]
    fn rate_limiter_post_backward_jump_stays_on_fast_queue_path() {
        let focus = FocusPolicy::default();

        // Verify `last_prune_unix_ms` resets on backward jump so subsequent monotonically
        // increasing timestamps stay on the fast queue-pruning path (no repeated `.retain()`
        // or queue rebuilds while timestamps remain below the pre-jump high-water mark).
        let mut fast_limiter = NotificationRateLimiter::new();
        let _ = fast_limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::Silent,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("high-water"),
                now_unix_ms: 10_000_000,
            },
            focus,
        );
        assert_eq!(fast_limiter.last_prune_unix_ms, 10_000_000);

        // Clock jumps backward to 5_000_000.
        let _ = fast_limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::Silent,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("back-jump"),
                now_unix_ms: 5_000_000,
            },
            focus,
        );
        assert_eq!(
            fast_limiter.last_prune_unix_ms, 5_000_000,
            "backward clock jump must reset last_prune_unix_ms to the jumped timestamp"
        );

        // Insert a key twice at monotonic timestamps to create one in-window stale queue entry
        // (`queue.len() == map.len() + 1`, well below the `2 * M + 64` compaction bound).
        // If any subsequent monotonic `prune_expired` erroneously re-entered the backward-jump
        // `.retain()` + `rebuild_*` branch, both queues would shrink back to `map.len()`.
        fast_limiter.record_correlation("stale.corr", 5_001_000);
        fast_limiter.record_correlation("stale.corr", 5_002_000);
        fast_limiter.record_ts_last("stale.ts", 5_001_000);
        fast_limiter.record_ts_last("stale.ts", 5_002_000);
        assert_eq!(fast_limiter.correlation_windows.len(), 1);
        assert_eq!(fast_limiter.correlation_expiry_queue.len(), 2);
        assert_eq!(fast_limiter.ts_last_by_collapse.len(), 1);
        assert_eq!(fast_limiter.ts_expiry_queue.len(), 2);

        for step in 1u64..=80u64 {
            let ts = 5_002_000 + step * 1_000; // 5_003_000 ..= 5_082_000 (all < 10_000_000)
            let _ = fast_limiter.evaluate(
                &NotificationCandidate {
                    tier: NotificationTier::Silent,
                    topic: PushTopicKind::Sentinel,
                    collapse_id: format!("mono.{step}"),
                    now_unix_ms: ts,
                },
                focus,
            );
            assert_eq!(
                fast_limiter.last_prune_unix_ms, ts,
                "monotonic timestamp below pre-jump watermark must advance last_prune_unix_ms at step={step}"
            );
            assert_eq!(
                fast_limiter.correlation_expiry_queue.len(),
                fast_limiter.correlation_windows.len() + 1,
                "fast queue path must not rebuild correlation_expiry_queue at step={step}"
            );
            assert_eq!(
                fast_limiter.ts_expiry_queue.len(),
                fast_limiter.ts_last_by_collapse.len() + 1,
                "fast queue path must not rebuild ts_expiry_queue at step={step}"
            );
        }

        // At 5_091_000 the stale correlation entry (5_001_000) pops via the fast queue path while
        // the fresh correlation entry (5_002_000) remains live, and the stale ts entry still waits
        // for its 30m cooldown.
        fast_limiter.prune_expired(5_091_000);
        assert_eq!(fast_limiter.last_prune_unix_ms, 5_091_000);
        assert_eq!(
            fast_limiter
                .correlation_windows
                .get("stale.corr")
                .map(|b| b.window_start_ms),
            Some(5_002_000)
        );
        assert_eq!(fast_limiter.correlation_expiry_queue.len(), 1);
        assert_eq!(fast_limiter.ts_expiry_queue.len(), 2);

        // At 5_092_000 the fresh correlation entry expires via the fast queue path.
        fast_limiter.prune_expired(5_092_000);
        assert!(fast_limiter.correlation_windows.is_empty());
        assert!(fast_limiter.correlation_expiry_queue.is_empty());
    }

    #[test]
    fn rate_limiter_post_backward_jump_matches_full_scan_pruning() {
        enum Op {
            Prune(u64),
            Corr(&'static str, u64),
            Ts(&'static str, u64),
        }

        // Exact parity with full-scan `.retain()` pruning across backward clock jumps followed
        // by monotonic bursts (both surviving pre-jump future keys and newly inserted keys).
        let mut limiter = NotificationRateLimiter::new();
        let mut ref_corr: BTreeMap<String, u64> = BTreeMap::new();
        let mut ref_ts: BTreeMap<String, u64> = BTreeMap::new();

        let ops = [
            // Initial monotonic climb to 5_000_000.
            Op::Corr("old_c", 3_800_000),
            Op::Ts("old_t", 2_000_000),
            Op::Corr("mid_c", 4_950_000),
            Op::Ts("mid_t", 3_900_000),
            Op::Corr("hi_c", 5_000_000),
            Op::Ts("hi_t", 5_000_000),
            // Backward jump to 4_000_000: expires old_c & old_t, retains mid_c/hi_c/mid_t/hi_t.
            Op::Prune(4_000_000),
            // Monotonic events strictly below pre-jump 5_000_000 watermark.
            Op::Corr("post_a", 4_010_000),
            Op::Ts("post_ta", 4_010_000),
            Op::Corr("post_b", 4_050_000),
            Op::Prune(4_099_999),          // post_a still live (89_999ms)
            Op::Prune(4_100_000),          // post_a expires (90_000ms), post_b/mid_c/hi_c remain
            Op::Corr("post_b", 4_120_000), // refresh post_b inside window
            Op::Prune(4_140_000), // old post_b timestamp (4_050_000) expires, refreshed 4_120_000 stays
            Op::Prune(4_210_000), // refreshed post_b expires
            // Second backward jump followed by monotonic climb past pre-jump watermark.
            Op::Prune(4_150_000),
            Op::Corr("post_c", 4_200_000),
            Op::Prune(4_290_000), // post_c expires
            Op::Prune(5_039_999), // mid_c (4_950_000) still live (89_999ms)
            Op::Prune(5_040_000), // mid_c expires, hi_c (5_000_000) still live
            Op::Prune(5_090_000), // hi_c expires
            Op::Prune(5_699_999), // mid_t (3_900_000) still live (1_799_999ms)
            Op::Prune(5_700_000), // mid_t expires, post_ta (4_010_000) & hi_t (5_000_000) remain
            Op::Prune(5_810_000), // post_ta expires, hi_t remains
            Op::Prune(6_800_000), // hi_t expires
        ];

        for (idx, op) in ops.into_iter().enumerate() {
            let ts = match op {
                Op::Prune(t) => {
                    limiter.prune_expired(t);
                    t
                }
                Op::Corr(key, t) => {
                    limiter.prune_expired(t);
                    limiter.record_correlation(key, t);
                    ref_corr.insert(String::from(key), t);
                    t
                }
                Op::Ts(key, t) => {
                    limiter.prune_expired(t);
                    limiter.record_ts_last(key, t);
                    ref_ts.insert(String::from(key), t);
                    t
                }
            };
            ref_corr.retain(|_, start| t_elapsed(ts, *start) < CORRELATION_COALESCE_WINDOW_MS);
            ref_ts.retain(|_, last| t_elapsed(ts, *last) < TIME_SENSITIVE_INCIDENT_COOLDOWN_MS);

            assert_eq!(
                limiter.last_prune_unix_ms, ts,
                "last_prune_unix_ms must match current timestamp at op={idx}"
            );
            let actual_corr: BTreeMap<String, u64> = limiter
                .correlation_windows
                .iter()
                .map(|(k, b)| (String::from(k.as_ref()), b.window_start_ms))
                .collect();
            let actual_ts: BTreeMap<String, u64> = limiter
                .ts_last_by_collapse
                .iter()
                .map(|(k, &v)| (String::from(k.as_ref()), v))
                .collect();
            assert_eq!(
                actual_corr, ref_corr,
                "correlation_windows parity mismatch at op={idx}, ts={ts}"
            );
            assert_eq!(
                actual_ts, ref_ts,
                "ts_last_by_collapse parity mismatch at op={idx}, ts={ts}"
            );

            assert!(
                limiter.correlation_expiry_queue.min_ts_invariant_holds(),
                "correlation_expiry_queue min-ts invariant broken at op={idx}"
            );
            assert!(
                limiter.ts_expiry_queue.min_ts_invariant_holds(),
                "ts_expiry_queue min-ts invariant broken at op={idx}"
            );
        }
    }

    #[test]
    fn rate_limiter_jittered_and_post_outlier_stays_o_log_m_with_exact_parity() {
        let focus = FocusPolicy::default();
        let mut limiter = NotificationRateLimiter::new();
        let mut ref_corr: BTreeMap<String, u64> = BTreeMap::new();
        let mut ref_ts: BTreeMap<String, u64> = BTreeMap::new();

        // Seed a high-timestamp outlier in BOTH queues (simulating cross-chain skew or an NTP step).
        let _ = limiter.evaluate(
            &NotificationCandidate {
                tier: NotificationTier::Passive,
                topic: PushTopicKind::Sentinel,
                collapse_id: String::from("future.outlier"),
                now_unix_ms: 10_000_000,
            },
            focus,
        );
        ref_corr.insert(String::from("future.outlier"), 10_000_000);
        limiter.record_ts_last("future.ts.outlier", 10_000_000);
        ref_ts.insert(String::from("future.ts.outlier"), 10_000_000);

        // Add one in-window stale entry per queue; if any jittered event ever triggered a full
        // queue rebuild, queue.len() would drop back to map.len().
        limiter.record_correlation("stale.sentinel", 5_001_000);
        limiter.record_correlation("stale.sentinel", 5_002_000);
        ref_corr.insert(String::from("stale.sentinel"), 5_002_000);
        limiter.record_ts_last("stale.ts.sentinel", 5_001_000);
        limiter.record_ts_last("stale.ts.sentinel", 5_002_000);
        ref_ts.insert(String::from("stale.ts.sentinel"), 5_002_000);

        // Stream 120 multi-chain jittered events strictly below `10_000_000` (with +/- 2.5s skew),
        // plus same-timestamp refreshes and u64::MAX / 0 edge cases afterward.
        for step in 0u64..120u64 {
            let jitter_ms = match step % 4 {
                0 => 2_500,
                1 => 0,
                2 => 1_750,
                _ => 500,
            };
            let ts = 5_003_000 + step * 500 + jitter_ms;
            let key = format!("chain.{}.key.{step}", step % 4);
            let _ = limiter.evaluate(
                &NotificationCandidate {
                    tier: NotificationTier::Passive,
                    topic: PushTopicKind::Sentinel,
                    collapse_id: key.clone(),
                    now_unix_ms: ts,
                },
                focus,
            );
            ref_corr.retain(|_, start| t_elapsed(ts, *start) < CORRELATION_COALESCE_WINDOW_MS);
            ref_ts.retain(|_, last| t_elapsed(ts, *last) < TIME_SENSITIVE_INCIDENT_COOLDOWN_MS);
            ref_corr.insert(key, ts);

            // Exact map parity on every jittered step.
            let actual_corr: BTreeMap<String, u64> = limiter
                .correlation_windows
                .iter()
                .map(|(k, b)| (String::from(k.as_ref()), b.window_start_ms))
                .collect();
            assert_eq!(
                actual_corr, ref_corr,
                "jitter parity mismatch at step={step}"
            );
            // Zero rebuilds occurred on `ts_expiry_queue` (stale entry survives until 5_001_000 + 30m).
            assert_eq!(
                limiter.ts_expiry_queue.len(),
                limiter.ts_last_by_collapse.len() + 1,
                "jittered events must never rebuild ts_expiry_queue at step={step}"
            );
        }

        // Same-timestamp refresh must not push duplicate heap entries.
        let before_corr_len = limiter.correlation_expiry_queue.len();
        limiter.record_correlation("future.outlier", 10_000_000);
        assert_eq!(limiter.correlation_expiry_queue.len(), before_corr_len);
        let before_ts_len = limiter.ts_expiry_queue.len();
        limiter.record_ts_last("future.ts.outlier", 10_000_000);
        assert_eq!(limiter.ts_expiry_queue.len(), before_ts_len);

        // Boundary timestamps: `0` and `u64::MAX` never overflow or panic.
        limiter.prune_expired(0);
        assert!(limiter.correlation_windows.contains_key("future.outlier"));
        limiter.prune_expired(u64::MAX);
        assert!(limiter.correlation_windows.is_empty());
        assert!(limiter.ts_last_by_collapse.is_empty());
    }

    const fn t_elapsed(now_unix_ms: u64, recorded_unix_ms: u64) -> u64 {
        now_unix_ms.saturating_sub(recorded_unix_ms)
    }

    #[test]
    fn zero_pii_single_pass_validator_matches_reference_across_edge_cases() {
        let valid = sample_valid_envelope();
        let raw_ok = serde_json::to_string(&valid).expect("serialize valid");
        let parsed = validate_zero_pii_json(&raw_ok).expect("valid envelope must pass");
        assert_eq!(parsed, valid, "round-trip envelope must match bit-for-bit");

        // Optional null and omitted title_generic both produce None.
        let with_null = r#"{"notification_id":"id-1","topic_kind":"signing","tier":"time_sensitive","collapse_id":"c.1","ciphertext_b64":"YWJj","title_generic":null}"#;
        let parsed_null = validate_zero_pii_json(with_null).expect("null title_generic allowed");
        assert_eq!(
            parsed_null.title_generic, None,
            "null title must parse as None"
        );

        // Extra unknown clean nested object/array passes while nested PII is rejected with exact path!
        let nested_clean = r#"{"notification_id":"id-1","topic_kind":"saga","tier":"passive","collapse_id":"c.1","ciphertext_b64":"YWJj","meta":{"tags":["calm","ready"],"ciphertext_b64":"500 USDC"}}"#;
        assert!(
            validate_zero_pii_json(nested_clean).is_ok(),
            "clean unknown nested fields and nested ciphertext_b64 must pass"
        );

        let nested_pii_amount = r#"{"notification_id":"id-1","topic_kind":"saga","tier":"passive","collapse_id":"c.1","ciphertext_b64":"YWJj","meta":{"items":["ok","$50,000"]}}"#;
        assert_eq!(
            validate_zero_pii_json(nested_pii_amount),
            Err(NotifyError::CleartextAmountDetected {
                field: String::from("meta.items[1]"),
            }),
            "nested currency amount must report exact field path"
        );

        let nested_pii_addr = r#"{"notification_id":"id-1","topic_kind":"saga","tier":"passive","collapse_id":"c.1","ciphertext_b64":"0x1111111111111111111111111111111111111111"}"#;
        assert_eq!(
            validate_zero_pii_json(nested_pii_addr),
            Err(NotifyError::CleartextAddressDetected {
                field: String::from("ciphertext_b64"),
            }),
            "cleartext EVM address inside ciphertext_b64 must be rejected"
        );

        let key_pii = r#"{"notification_id":"id-1","topic_kind":"saga","tier":"passive","collapse_id":"c.1","ciphertext_b64":"YWJj","$99":"x"}"#;
        assert_eq!(
            validate_zero_pii_json(key_pii),
            Err(NotifyError::CleartextAmountDetected {
                field: String::from("root"),
            }),
            "PII in JSON key must be rejected at parent path"
        );

        // Invalid base64, oversized valid base64, oversized invalid base64, and invalid JSON.
        let mut bad_b64 = valid.clone();
        bad_b64.ciphertext_b64 = String::from("!!!not-base64!!!");
        assert_eq!(
            validate_zero_pii_envelope(&bad_b64),
            Err(NotifyError::InvalidCiphertextBase64),
            "invalid base64 must return InvalidCiphertextBase64"
        );

        let mut oversized_valid_b64 = valid.clone();
        oversized_valid_b64.ciphertext_b64 = BASE64_STANDARD.encode([0x42u8; 4_200]);
        assert!(
            matches!(
                validate_zero_pii_envelope(&oversized_valid_b64),
                Err(NotifyError::EnvelopeTooLarge {
                    max_bytes: MAX_PUSH_ENVELOPE_BYTES,
                    ..
                })
            ),
            "valid oversized base64 must report EnvelopeTooLarge"
        );

        let mut oversized_bad_b64 = valid;
        oversized_bad_b64.ciphertext_b64 = "!".repeat(6_000);
        assert_eq!(
            validate_zero_pii_envelope(&oversized_bad_b64),
            Err(NotifyError::InvalidCiphertextBase64),
            "invalid oversized base64 must still report InvalidCiphertextBase64"
        );

        assert!(
            matches!(
                validate_zero_pii_json("{not valid json"),
                Err(NotifyError::Codec(_))
            ),
            "syntax error must return Codec"
        );
        assert!(
            matches!(
                validate_zero_pii_json(r#"{"notification_id":"id-1"} trailing"#),
                Err(NotifyError::Codec(_))
            ),
            "trailing tokens must return Codec"
        );
        assert_eq!(
            validate_zero_pii_json(r#""$500""#),
            Err(NotifyError::CleartextAmountDetected {
                field: String::from("root"),
            }),
            "root string PII must report CleartextAmountDetected at root"
        );
    }

    fn reference_contains_evm_address(text: &str) -> bool {
        let bytes = text.as_bytes();
        if bytes.len() < 42 {
            return false;
        }
        let last_start = bytes.len() - 42;
        let mut i = 0usize;
        while i <= last_start {
            let b0 = bytes.get(i).copied().unwrap_or(0);
            let b1 = bytes.get(i + 1).copied().unwrap_or(0);
            if b0 == b'0' && (b1 == b'x' || b1 == b'X') {
                let mut hex_len = 0usize;
                while let Some(&b) = bytes.get(i + 2 + hex_len) {
                    if b.is_ascii_hexdigit() {
                        hex_len += 1;
                    } else {
                        break;
                    }
                }
                if hex_len == 40 {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    #[test]
    fn swar_contains_evm_address_matches_reference_across_edge_cases() {
        let addr_lower = "0x1234567890abcdef1234567890abcdef12345678";
        let addr_upper = "0XABCDEF0123456789ABCDEF0123456789ABCDEF01";
        let hex39 = "0x1234567890abcdef1234567890abcdef1234567";
        let hex41 = "0x1234567890abcdef1234567890abcdef123456789";
        let tx_hash = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let cases = [
            String::new(),
            String::from("short"),
            String::from(addr_lower),
            String::from(addr_upper),
            String::from(hex39),
            String::from(hex41),
            String::from(tx_hash),
            format!("0{addr_lower}"),
            format!("0x0x{}", "a".repeat(40)),
            format!("0xabc0x{}", "b".repeat(40)),
            format!("0xabc0X{}", "C".repeat(40)),
            format!("0x{}0x{}", "d".repeat(41), "e".repeat(40)),
            format!("0x{}0x{}", "f".repeat(64), "1".repeat(40)),
            format!("0x{}g{addr_lower}", "a".repeat(41)),
            format!("0x{}", "0".repeat(4_096)),
            format!("{}0x{}", "0".repeat(17), "0".repeat(40)),
            format!("{}0x{}", "0".repeat(17), "0".repeat(41)),
            format!("prefix-\u{20AC}-{addr_lower}-suffix"),
        ];
        for case in &cases {
            assert_eq!(
                contains_evm_address(case),
                reference_contains_evm_address(case),
                "mismatch on edge case len={}",
                case.len()
            );
        }
        // Exhaustive alignment sweep across 0..64 prefix lengths and trailing characters.
        for pad in 0usize..64 {
            let p = "Z".repeat(pad);
            for sample in [addr_lower, addr_upper, hex39, hex41, tx_hash] {
                let s = format!("{p}{sample}");
                assert_eq!(
                    contains_evm_address(&s),
                    reference_contains_evm_address(&s),
                    "alignment mismatch pad={pad}"
                );
                let s_tail = format!("{p}{sample}Z");
                assert_eq!(
                    contains_evm_address(&s_tail),
                    reference_contains_evm_address(&s_tail),
                    "tail alignment mismatch pad={pad}"
                );
            }
        }
        // Deterministic PRNG differential sweep over mixed 0/x/X/hex/base64 alphabets.
        let alphabet = b"000xxXX123456789abcdefABCDEFgGhH+/=";
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for case_idx in 0usize..200 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let len = usize::try_from(seed % 320).unwrap_or(0);
            let mut buf = String::with_capacity(len.saturating_add(44));
            for _ in 0..len {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let idx =
                    usize::try_from((seed >> 33) % u64::try_from(alphabet.len()).unwrap_or(1))
                        .unwrap_or(0);
                let ch = char::from(alphabet.get(idx).copied().unwrap_or(b'A'));
                buf.push(ch);
            }
            if case_idx % 5 == 0 {
                buf.push_str(addr_lower);
            }
            assert_eq!(
                contains_evm_address(&buf),
                reference_contains_evm_address(&buf),
                "PRNG mismatch on case {case_idx}"
            );
        }
    }

    #[test]
    fn zero_copy_base64_validator_matches_crate_decoder_exhaustively() {
        let reference = |s: &str| {
            BASE64_STANDARD
                .decode(s)
                .is_ok_and(|decoded| !decoded.is_empty())
        };

        let static_cases = [
            "", "A", "AA", "AAA", "AAAA", "====", "A===", "AA==", "AAA=", "AA=A", "=AAA",
            "AA==AAAA", "AAA=AAAA", "YWJj", "YWJj=", "YWJj\n", "YWJj ", "YW-j", "YW_j", "YW+/",
            "YW+/=", "!!!!",
        ];
        for s in static_cases {
            assert_eq!(
                is_valid_nonempty_standard_base64(s),
                reference(s),
                "base64 static mismatch on `{s}`"
            );
        }

        // Exhaustively test all 64 sextet values in the trailing-bit positions for `==` and `=`.
        let b64_chars: Vec<char> =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                .chars()
                .collect();
        for &ch in &b64_chars {
            let two_pad = format!("A{ch}==");
            assert_eq!(
                is_valid_nonempty_standard_base64(&two_pad),
                reference(&two_pad),
                "2-pad trailing-bit mismatch on `{two_pad}`"
            );
            let one_pad = format!("AA{ch}=");
            assert_eq!(
                is_valid_nonempty_standard_base64(&one_pad),
                reference(&one_pad),
                "1-pad trailing-bit mismatch on `{one_pad}`"
            );
            // Multi-block with prefix > 16 bytes to exercise the 16-byte chunk loop + remainder.
            let long_two = format!("AAAAAAAAAAAAAAAAAAAA{two_pad}");
            assert_eq!(
                is_valid_nonempty_standard_base64(&long_two),
                reference(&long_two),
                "long 2-pad mismatch on `{long_two}`"
            );
            let long_one = format!("AAAAAAAAAAAAAAAAAAAA{one_pad}");
            assert_eq!(
                is_valid_nonempty_standard_base64(&long_one),
                reference(&long_one),
                "long 1-pad mismatch on `{long_one}`"
            );
        }

        // Single-byte mutation across all 128 ASCII characters inside a valid 24-byte base64 frame.
        for b in 0u8..=127u8 {
            let mut mutated = String::from("QUJDREVGR0hJSktMTU5PUFFS");
            let ch = char::from(b);
            mutated.replace_range(17..18, &ch.to_string());
            assert_eq!(
                is_valid_nonempty_standard_base64(&mutated),
                reference(&mutated),
                "ASCII mutation mismatch for byte {b}"
            );
        }

        // Valid encoded payloads of lengths 1..=300 and large 2,732-byte ciphertext.
        for raw_len in [1usize, 2, 3, 4, 15, 16, 17, 31, 32, 33, 128, 2_048, 3_072] {
            let raw: Vec<u8> = (0..raw_len)
                .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(13)) & 0xFF).unwrap_or(0))
                .collect();
            let encoded = BASE64_STANDARD.encode(&raw);
            assert!(
                is_valid_nonempty_standard_base64(&encoded),
                "valid encoded payload len={raw_len} must pass"
            );
            assert_eq!(
                is_valid_nonempty_standard_base64(&encoded),
                reference(&encoded)
            );
        }
    }

    #[test]
    fn exact_envelope_json_len_matches_serde_json_across_all_escapes() {
        let topics = [
            PushTopicKind::SilentSync,
            PushTopicKind::Saga,
            PushTopicKind::Signing,
            PushTopicKind::Sentinel,
        ];
        let tiers = [
            NotificationTier::Silent,
            NotificationTier::Passive,
            NotificationTier::Active,
            NotificationTier::TimeSensitive,
            NotificationTier::CriticalShield,
        ];
        for topic_kind in topics {
            for tier in tiers {
                for title_generic in [
                    None,
                    Some(String::new()),
                    Some(String::from(
                        "Alert \u{20AC} \u{2019} \u{2028} \u{2029} \u{1F6E1}",
                    )),
                ] {
                    let env = ZeroPiiPushEnvelope {
                        notification_id: String::from("notif-0195c0f0"),
                        topic_kind,
                        tier,
                        collapse_id: String::from("sentinel.main"),
                        ciphertext_b64: String::from("YWJjZA=="),
                        title_generic,
                    };
                    let expected = serde_json::to_vec(&env).expect("serialize").len();
                    assert_eq!(
                        exact_envelope_json_len(&env, CiphertextEscapeMode::PureBase64),
                        expected,
                        "variant length mismatch topic={topic_kind:?} tier={tier:?}"
                    );
                }
            }
        }

        // Every ASCII code point 0..=127 (control chars, quotes, backslashes, DEL) plus whitespace-padded b64.
        for byte in 0u8..=127u8 {
            let ch = char::from(byte);
            let sample = format!("0123456789abcdef{ch}tail");
            let env = ZeroPiiPushEnvelope {
                notification_id: sample.clone(),
                topic_kind: PushTopicKind::Sentinel,
                tier: NotificationTier::CriticalShield,
                collapse_id: format!("c-{ch}"),
                ciphertext_b64: format!("  YWJj{ch}"),
                title_generic: Some(sample),
            };
            let expected = serde_json::to_vec(&env).expect("serialize").len();
            assert_eq!(
                exact_envelope_json_len(&env, CiphertextEscapeMode::NeedsEscapeScan),
                expected,
                "escape length mismatch for ASCII byte {byte}"
            );
        }
    }

    #[test]
    fn fast_zero_pii_json_validator_matches_fallback_across_corpus() {
        let topics = [
            PushTopicKind::SilentSync,
            PushTopicKind::Saga,
            PushTopicKind::Signing,
            PushTopicKind::Sentinel,
        ];
        let tiers = [
            NotificationTier::Silent,
            NotificationTier::Passive,
            NotificationTier::Active,
            NotificationTier::TimeSensitive,
            NotificationTier::CriticalShield,
        ];
        let mut seed = 0x517C_C1B7_2722_0A95u64;
        for i in 0usize..120 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let payload_len = usize::try_from(1 + (seed % 512)).unwrap_or(1);
            let raw_bytes: Vec<u8> = (0..payload_len)
                .map(|j| {
                    u8::try_from((i.wrapping_mul(31).wrapping_add(j.wrapping_mul(17))) & 0xFF)
                        .unwrap_or(0)
                })
                .collect();
            let env = ZeroPiiPushEnvelope {
                notification_id: format!("notif-{i:04}-uuid"),
                topic_kind: topics
                    .get(i % topics.len())
                    .copied()
                    .unwrap_or(PushTopicKind::Saga),
                tier: tiers
                    .get(i % tiers.len())
                    .copied()
                    .unwrap_or(NotificationTier::Active),
                collapse_id: format!("cluster.region-{}.vault-{i}", i % 7),
                ciphertext_b64: BASE64_STANDARD.encode(&raw_bytes),
                title_generic: match i % 3 {
                    0 => None,
                    1 => Some(String::from("Position attention required")),
                    _ => Some(String::from("Guardian status \u{2014} ready")),
                },
            };
            let compact = serde_json::to_string(&env).expect("serialize compact");
            let fast = validate_zero_pii_json(&compact);
            let fallback = validate_zero_pii_json_fallback(&compact);
            assert_eq!(
                fast, fallback,
                "fast vs fallback mismatch on canonical case {i}"
            );
            assert_eq!(fast.expect("must succeed"), env);

            // Pretty-printed JSON must take fallback and match identically.
            let pretty = serde_json::to_string_pretty(&env).expect("serialize pretty");
            assert_eq!(
                validate_zero_pii_json(&pretty),
                validate_zero_pii_json_fallback(&pretty),
                "pretty JSON mismatch on case {i}"
            );
        }

        // Explicit adversarial & malformed frames: fast path must match fallback bit-for-bit.
        let tricky_frames = [
            // Escaped quotes / newlines in title (takes fallback)
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj","title_generic":"Line1\n\"quoted\""}"#,
            // Raw unescaped control byte (invalid RFC 8259 JSON, must return Codec error)
            "{\"notification_id\":\"id\n1\",\"topic_kind\":\"saga\",\"tier\":\"active\",\"collapse_id\":\"c-1\",\"ciphertext_b64\":\"YWJj\"}",
            // Reordered keys
            r#"{"tier":"active","topic_kind":"saga","notification_id":"id-1","collapse_id":"c-1","ciphertext_b64":"YWJj"}"#,
            // Explicit null title_generic (takes fast path)
            r#"{"notification_id":"id-1","topic_kind":"signing","tier":"time_sensitive","collapse_id":"c-1","ciphertext_b64":"YWJj","title_generic":null}"#,
            // Trailing garbage after canonical object
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj"} "#,
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj"}x"#,
            // Non-canonical trailing bits in base64 (e.g. "AB==" has low 4 bits = 1 != 0)
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"AB=="}"#,
            // PII in canonical order (must preserve exact error variant & field)
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj","title_generic":"Send 500 USDC"}"#,
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"0x1111111111111111111111111111111111111111","ciphertext_b64":"YWJj"}"#,
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"0x1111111111111111111111111111111111111111"}"#,
            // Unknown topic with PII in title (PII precedence over schema error!)
            r#"{"notification_id":"id-1","topic_kind":"unknown","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj","title_generic":"$500"}"#,
            // Empty whitespace notification_id
            r#"{"notification_id":"   ","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj"}"#,
            // Duplicate key with PII in second occurrence
            r#"{"notification_id":"id-1","topic_kind":"saga","tier":"active","collapse_id":"c-1","ciphertext_b64":"YWJj","title_generic":"ok","title_generic":"$100"}"#,
        ];
        for frame in tricky_frames {
            assert_eq!(
                validate_zero_pii_json(frame),
                validate_zero_pii_json_fallback(frame),
                "fast vs fallback mismatch on tricky frame: {frame}"
            );
        }

        // Guard invariant: every currency symbol in `CURRENCY_TOKENS` must trigger both inline
        // `<num><sym>` and `<sym><num>` detection (lowercase and uppercase).
        for sym in CURRENCY_TOKENS {
            let suffix_lower = format!("42{sym}");
            let suffix_upper = format!("42{}", sym.to_ascii_uppercase());
            let prefix_lower = format!("{sym}42");
            let prefix_upper = format!("{}42", sym.to_ascii_uppercase());
            assert!(
                contains_currency_amount(&suffix_lower),
                "suffix_lower failed for {sym}"
            );
            assert!(
                contains_currency_amount(&suffix_upper),
                "suffix_upper failed for {sym}"
            );
            assert!(
                contains_currency_amount(&prefix_lower),
                "prefix_lower failed for {sym}"
            );
            assert!(
                contains_currency_amount(&prefix_upper),
                "prefix_upper failed for {sym}"
            );
        }
    }

    #[test]
    fn zero_pii_rejects_vertical_tab_fiat_amount_and_matches_char_whitespace() {
        // Exhaustive ASCII parity: `is_ascii_unicode_whitespace` must agree with
        // `char::is_whitespace` on every byte `0x00..=0x7F` (including vertical tab `0x0B`).
        for b in 0u8..=0x7f {
            let ch = char::from(b);
            assert_eq!(
                is_ascii_unicode_whitespace(b),
                ch.is_whitespace(),
                "whitespace parity mismatch for ASCII byte {b:#04x}"
            );
            if !b.is_ascii_digit() && b != b'$' {
                let sample = format!("${ch}100");
                assert_eq!(
                    contains_currency_amount(&sample),
                    ch.is_whitespace(),
                    "fiat separator mismatch for ASCII byte {b:#04x}"
                );
            }
        }

        // Regression for escaped vertical tab in JSON title (`"$\u000b100"`).
        let json_with_escaped_vt = r#"{"notification_id":"id-vt","topic_kind":"sentinel","tier":"active","collapse_id":"c-vt","ciphertext_b64":"YWJj","title_generic":"$\u000b100"}"#;
        let expected_err = NotifyError::CleartextAmountDetected {
            field: String::from("title_generic"),
        };
        assert_eq!(
            validate_zero_pii_json(json_with_escaped_vt),
            Err(expected_err),
            "validate_zero_pii_json must reject escaped vertical-tab fiat amount"
        );
        assert_eq!(
            validate_zero_pii_json_fallback(json_with_escaped_vt),
            Err(NotifyError::CleartextAmountDetected {
                field: String::from("title_generic"),
            }),
            "validate_zero_pii_json_fallback must reject escaped vertical-tab fiat amount"
        );

        let envelope_with_vt = ZeroPiiPushEnvelope {
            notification_id: String::from("id-vt"),
            topic_kind: PushTopicKind::Sentinel,
            tier: NotificationTier::Active,
            collapse_id: String::from("c-vt"),
            ciphertext_b64: String::from("YWJj"),
            title_generic: Some(format!("${}100", char::from(0x0b))),
        };
        assert_eq!(
            validate_zero_pii_envelope(&envelope_with_vt),
            Err(NotifyError::CleartextAmountDetected {
                field: String::from("title_generic"),
            }),
            "validate_zero_pii_envelope must reject vertical-tab fiat amount"
        );
    }

    #[test]
    fn swar_currency_scanner_matches_unicode_oracle_exhaustively() {
        let edge_cases: [&str; 54] = [
            "",
            "no digits anywhere in this long ASCII alert payload at all",
            "Sentinel alert — protocol pause detected · open Review Desk…",
            "foo.USD 100",
            "100 USD.foo",
            "100 USD....foo",
            "...USD 100",
            "100 USD...",
            "USD !.! 100",
            "100 !.! USD",
            "foo!USD 100",
            "100 USD!foo",
            "... 100",
            "100 ...",
            "+100 USD",
            "-100 USD",
            "--100 USD",
            "100- USD",
            "100-USD",
            "USD-100",
            "USD+100",
            "100+200 USD",
            "100!200 USD",
            "100! USD",
            "!100 USD",
            "!USD100!",
            ".100USD.",
            "..+100.. USD",
            "+..100.. USD",
            "$100",
            "$ 100",
            "$$100",
            "$ $ 100",
            "foo$100",
            "100$5",
            "100$ 5",
            "100$foo$100",
            "100$foo",
            "1$\u{00a0}2",
            "—100 USD",
            "USD— 100",
            "—USD 100",
            "100 USD—",
            "100 —USD",
            "100 ...—... USD",
            "—100USD",
            "ETH — 100",
            "ETH 1’000",
            "CHF 1’200.50",
            "−100 USD",
            "100 ...€100",
            "100 foo€100",
            "100 .USD.€100",
            "foo 10 bar \u{00a0}100 USD",
        ];
        for case in edge_cases {
            assert_eq!(
                contains_currency_amount(case),
                contains_currency_amount_unicode(case),
                "SWAR vs Unicode oracle mismatch on edge case: {case:?}"
            );
            // Alignment sweep across 8B/16B/32B chunk boundaries.
            for pad in [1usize, 7, 8, 15, 16, 31, 32, 33] {
                let padded = format!("{} {case}", "a".repeat(pad));
                assert_eq!(
                    contains_currency_amount(&padded),
                    contains_currency_amount_unicode(&padded),
                    "SWAR vs Unicode oracle mismatch on padded({pad}) case: {padded:?}"
                );
            }
        }
    }

    #[test]
    fn swar_currency_scanner_matches_unicode_oracle_across_symbols_and_delims() {
        // All 15 symbols across delimiters, mixed case, prefix/suffix, and neighbor offsets.
        for sym in CURRENCY_TOKENS {
            for delim in [
                " ", "\t", "\n", "\u{000b}", "(", ")", "[", "]", ":", ";", "/", "|",
            ] {
                let mixed: String = sym
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if i % 2 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c
                        }
                    })
                    .collect();
                for s in [
                    format!("12.5{delim}{mixed}"),
                    format!("{mixed}{delim}12.5"),
                    format!("ok{delim}foo.{mixed}{delim}12.5"),
                    format!("12.5{delim}{mixed}.foo"),
                    format!("...{mixed}...{delim}12.5"),
                    format!("12.5{delim}...{mixed}..."),
                    format!("12.5{mixed}"),
                    format!("{mixed}12.5"),
                    format!("{mixed}-12.5"),
                    format!("12.5-{mixed}"),
                ] {
                    assert_eq!(
                        contains_currency_amount(&s),
                        contains_currency_amount_unicode(&s),
                        "symbol/delim parity mismatch for {s:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn swar_currency_scanner_matches_unicode_oracle_on_prng_fuzz() {
        // Deterministic PRNG differential fuzz (5,000 adversarial token-soup strings).
        let atoms: [&str; 38] = [
            " ", "\t", "\u{000b}", "(", ")", ":", "/", "|", ".", ",", "!", "?", "+", "-", "_", "'",
            "$", "€", "£", "¥", "—", "·", "\u{00a0}", "\u{2019}", "\u{2212}", "0", "42",
            "1,234.56", "foo", "bar", "usdc", "ETH", "wstETH", "cbBTC", "USD", "wei", "gwei",
            "0xab",
        ];
        let mut state: u64 = 0x5457_5436_a1b2_c3d4;
        for case_idx in 0..5_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len_atoms = 1 + usize::try_from(state % 12).unwrap_or(0);
            let mut s = String::with_capacity(64);
            for _ in 0..len_atoms {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let idx =
                    usize::try_from(state % u64::try_from(atoms.len()).unwrap_or(1)).unwrap_or(0);
                if let Some(atom) = atoms.get(idx) {
                    s.push_str(atom);
                }
            }
            assert_eq!(
                contains_currency_amount(&s),
                contains_currency_amount_unicode(&s),
                "PRNG fuzz case #{case_idx} mismatch on {s:?}"
            );
        }
    }

    #[test]
    fn fused_b64_scanner_detects_evm_address_at_every_chunk_alignment() {
        let addr_lower = "0x1234567890abcdef1234567890abcdef12345678";
        let addr_upper = "0XABCDEF1234567890ABCDEF1234567890ABCDEF12";
        let non_addr = "0x1234567890abcdef1234567890abcdef1234567Z";

        for (needle, expect_err) in [(addr_lower, true), (addr_upper, true), (non_addr, false)] {
            for prefix_len in 0usize..=64 {
                for pad_len in 0usize..=2 {
                    let mut b64 = "Z".repeat(prefix_len);
                    b64.push_str(needle);
                    // Append a non-hex Base64 boundary char so the 40-hex EVM address never merges
                    // into padding, then pad to canonical Base64 (`len % 4 == 0`, zero trailing bits).
                    b64.push('Z');
                    while b64.len() % 4 != 0 {
                        b64.push('Z');
                    }
                    if pad_len == 1 {
                        b64.push_str("ZZA=");
                    } else if pad_len == 2 {
                        b64.push_str("ZA==");
                    }
                    let frame = format!(
                        r#"{{"notification_id":"id-align","topic_kind":"sentinel","tier":"active","collapse_id":"c-align","ciphertext_b64":"{b64}"}}"#
                    );
                    let fast = validate_zero_pii_json(&frame);
                    let slow = validate_zero_pii_json_fallback(&frame);
                    assert_eq!(
                        fast, slow,
                        "fast vs fallback mismatch at prefix_len={prefix_len}, pad_len={pad_len}"
                    );
                    if expect_err {
                        assert_eq!(
                            fast,
                            Err(NotifyError::CleartextAddressDetected {
                                field: String::from("ciphertext_b64"),
                            }),
                            "expected CleartextAddressDetected at prefix_len={prefix_len}, pad_len={pad_len}"
                        );
                    } else {
                        assert!(
                            fast.is_ok(),
                            "expected clean canonical base64 at prefix_len={prefix_len}, pad_len={pad_len}"
                        );
                    }
                }
            }
        }
        // Tightest possible canonical Base64 frame: EVM address ends directly at `==` (`len = 44`).
        let tight = r#"{"notification_id":"id-tight","topic_kind":"sentinel","tier":"active","collapse_id":"c-tight","ciphertext_b64":"0x1234567890abcdef1234567890abcdef1234567A=="}"#;
        assert_eq!(
            validate_zero_pii_json(tight),
            Err(NotifyError::CleartextAddressDetected {
                field: String::from("ciphertext_b64"),
            })
        );
        assert_eq!(
            validate_zero_pii_json(tight),
            validate_zero_pii_json_fallback(tight)
        );
    }

    #[test]
    fn format_incident_headline_and_collapse_id_exact_parity() {
        let count_cases = [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 25, 100, 12_345];
        let hf_cases = [
            None,
            Some(0),
            Some(50),
            Some(100),
            Some(10_400),
            Some(99_999),
            Some(999_900),
            Some(9_999_999),
            Some(10_000_000),
            Some(123_456_789),
            Some(u32::MAX),
        ];
        for locale in [Locale::EnUs, Locale::DeCh, Locale::Pseudo] {
            for &count in &count_cases {
                for &hf in &hf_cases {
                    let got = format_incident_headline("  ETH is down 12%...  ", count, hf, locale);
                    let count_phrase = match count {
                        0 | 1 => String::from("One position near limits."),
                        2 => String::from("Two positions near limits."),
                        3 => String::from("Three positions near limits."),
                        4 => String::from("Four positions near limits."),
                        5 => String::from("Five positions near limits."),
                        6 => String::from("Six positions near limits."),
                        7 => String::from("Seven positions near limits."),
                        8 => String::from("Eight positions near limits."),
                        9 => String::from("Nine positions near limits."),
                        n => format!("{n} positions near limits."),
                    };
                    let expected = hf.map_or_else(
                        || format!("ETH is down 12%. {count_phrase}"),
                        |bps| {
                            format!(
                                "ETH is down 12%. {count_phrase} Closest: {}.",
                                format_health_factor_bps(bps, locale)
                            )
                        },
                    );
                    assert_eq!(
                        got, expected,
                        "headline mismatch for count={count}, hf={hf:?}, locale={locale:?}"
                    );
                }
            }
        }

        for (raw, expected_suffix) in [
            ("eth-usd", "eth-usd"),
            ("  ETH-USD  ", "eth-usd"),
            ("Aave-V3-Base-8453", "aave-v3-base-8453"),
            ("Pool_#42", "pool_#42"),
        ] {
            let key = IncidentKey {
                driver_kind: IncidentDriverKind::Asset,
                driver_id: String::from(raw),
            };
            assert_eq!(
                key.collapse_id(),
                format!("hpm.incident.asset.{expected_suffix}")
            );
        }
    }
}
