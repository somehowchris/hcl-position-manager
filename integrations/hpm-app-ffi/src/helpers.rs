//! Top-level exported `UniFFI` helper functions wrapping `hpm_app_core` modules with zero logic.

use std::sync::Arc;

use hpm_app_core::{
    AmountFormatSpec, FormattedAmount, HeartbeatSilenceStage, HeartbeatStatus, LinkSharedKey,
    LiveActivityHorizon, Locale, NotificationTier, OvernightHandledEvent, OvernightSummary,
    PrivacyMode, PushTopicKind, SignDisplay, SigningHandoffPayload, TruncateMode,
    WATCH_SNAPSHOT_MAX_BYTES, WatchSnapshotV1, ZeroPiiPushEnvelope, analyze_hcl_offline,
    classify_live_activity_horizon, derive_visual_sas, evaluate_pipeline_heartbeat,
    format_amount_i128, is_valid_evm_address,
    log_exit_gap_position_bps as core_log_exit_gap_position_bps, seal_envelope,
    validate_zero_pii_json, verify_envelope_and_digest,
};

use crate::error::{HpmFfiError, usize_to_u64};
use crate::journal_handle::HpmJournalHandle;

/// Returns the semantic version of the `hpm-app-ffi` bridge crate.
#[uniffi::export]
pub fn ffi_abi_version() -> String {
    String::from(env!("CARGO_PKG_VERSION"))
}

/// Returns the hard `WatchSnapshotV1` serialized byte cap (`16,384` bytes, `NAT-007`).
#[uniffi::export]
pub fn watch_snapshot_max_bytes() -> u32 {
    u32::try_from(WATCH_SNAPSHOT_MAX_BYTES).unwrap_or(16_384)
}

/// Opens or creates a durable `redb` `SigningIntentJournal` handle at `path` (`NAT-004`).
///
/// # Errors
///
/// Returns [`HpmFfiError::JournalStorage`] if opening or initializing `redb` fails.
#[uniffi::export]
pub fn journal_open(path: String) -> Result<Arc<HpmJournalHandle>, HpmFfiError> {
    HpmJournalHandle::open(path)
}

/// Runs standalone synchronous offline HCL analysis (`hpm_app_core::intel::analyze_hcl_offline`).
///
/// # Errors
///
/// Returns [`HpmFfiError::Serialization`] if serializing `HclAnalysis` fails.
#[uniffi::export]
pub fn analyze_hcl_standalone_json(source: String) -> Result<String, HpmFfiError> {
    let analysis = analyze_hcl_offline("strategy.hcl", &source, 1, 0);
    serde_json::to_string(&analysis).map_err(|err| HpmFfiError::from_serde(&err))
}

/// Strictly validates and encodes a `WatchSnapshotV1` JSON object, rejecting payloads over `16,384`
/// bytes without pruning (`NAT-007`).
///
/// # Errors
///
/// Returns [`HpmFfiError::Serialization`] if JSON parsing fails, or
/// [`HpmFfiError::WatchSnapshotTooLarge`] if the encoded bytes exceed `16,384`.
#[uniffi::export]
pub fn encode_watch_snapshot_v1_strict(snapshot_json: String) -> Result<Vec<u8>, HpmFfiError> {
    if let Some((start, end, has_slash)) = scan_compact_watch_snapshot_v1(&snapshot_json) {
        if !has_slash && start == 0 && end == snapshot_json.len() {
            return check_watch_cap(snapshot_json.into_bytes());
        }
        if let Some(slice) = snapshot_json.get(start..end) {
            let bytes = if has_slash {
                strip_escaped_slashes_to_bytes(slice)
            } else {
                slice.as_bytes().to_vec()
            };
            return check_watch_cap(bytes);
        }
    }
    if let Some(bytes) = try_canonicalize_watch_snapshot_v1(&snapshot_json) {
        return check_watch_cap(bytes);
    }
    let snapshot: WatchSnapshotV1 =
        serde_json::from_str(&snapshot_json).map_err(|err| HpmFfiError::from_serde(&err))?;
    check_watch_cap(snapshot.encode_json_strict()?)
}

/// Verifies an authenticated `HPM-LINK/1` envelope (empty AAD) and independently verifies
/// `approval_digest` in constant time, returning serialized `VerifiedHandoffEnvelope` JSON (`NAT-009`).
///
/// Any 1-byte tamper, wrong key length, malformed header, or digest mismatch fails closed with
/// [`HpmFfiError::E8100`].
///
/// # Errors
///
/// Returns [`HpmFfiError::E8100`] on tamper, invalid key length, malformed envelope, or digest
/// mismatch, [`HpmFfiError::E8101`] if expired, or [`HpmFfiError::Serialization`] on JSON error.
#[uniffi::export]
pub fn verify_hpm_link_envelope(
    shared_key: Vec<u8>,
    envelope_bytes: Vec<u8>,
    expected_digest_hex: String,
) -> Result<String, HpmFfiError> {
    verify_hpm_link_envelope_with_aad(shared_key, envelope_bytes, Vec::new(), expected_digest_hex)
}

/// Verifies an authenticated `HPM-LINK/1` envelope with explicit associated data (`expected_aad`)
/// and independently checks `approval_digest`, returning serialized `VerifiedHandoffEnvelope` JSON.
///
/// # Errors
///
/// Returns [`HpmFfiError::E8100`] on any integrity, AAD, key, header, or digest failure,
/// [`HpmFfiError::E8101`] if expired, or [`HpmFfiError::Serialization`] on JSON encoding failure.
#[uniffi::export]
pub fn verify_hpm_link_envelope_with_aad(
    shared_key: Vec<u8>,
    envelope_bytes: Vec<u8>,
    expected_aad: Vec<u8>,
    expected_digest_hex: String,
) -> Result<String, HpmFfiError> {
    let key = LinkSharedKey::from_slice(&shared_key)?;
    let verified =
        verify_envelope_and_digest(&key, &envelope_bytes, &expected_aad, &expected_digest_hex)?;
    serde_json::to_string(&verified).map_err(|err| HpmFfiError::from_serde(&err))
}

/// Seals a serialized `SigningHandoffPayload` JSON into an authenticated `HPM-LINK/1` binary envelope.
///
/// Strictly transport authentication — never touches EVM private keys (`INV-CLI-06`).
///
/// # Errors
///
/// Returns [`HpmFfiError::InvalidArgument`] if `nonce.len() != 24`, [`HpmFfiError::Serialization`]
/// if `payload_json` is invalid, or [`HpmFfiError::E8100`] if `shared_key.len() != 32` or envelope
/// encoding fails.
#[uniffi::export]
pub fn seal_hpm_link_envelope(
    shared_key: Vec<u8>,
    nonce: Vec<u8>,
    seq: u64,
    aad: Vec<u8>,
    payload_json: String,
) -> Result<Vec<u8>, HpmFfiError> {
    let key = LinkSharedKey::from_slice(&shared_key)?;
    let nonce_arr: [u8; 24] =
        nonce
            .as_slice()
            .try_into()
            .map_err(|_| HpmFfiError::InvalidArgument {
                detail: format!("HPM-LINK/1 nonce must be 24 bytes, got {}", nonce.len()),
            })?;
    let payload: SigningHandoffPayload =
        serde_json::from_str(&payload_json).map_err(|err| HpmFfiError::from_serde(&err))?;
    let bytes = seal_envelope(&key, nonce_arr, seq, &aad, &payload)?;
    Ok(bytes)
}

/// Derives the deterministic 6-character lowercase hex `HPM-LINK/1` visual SAS (`NAT-009`).
///
/// # Errors
///
/// Returns [`HpmFfiError::InvalidArgument`] if `initiator_pk` (32 B), `responder_pk` (32 B), or
/// `sas_salt` (16 B) has an invalid byte length.
#[uniffi::export]
pub fn derive_hpm_link_sas(
    initiator_pk: Vec<u8>,
    responder_pk: Vec<u8>,
    sas_salt: Vec<u8>,
) -> Result<String, HpmFfiError> {
    let init_arr: [u8; 32] =
        initiator_pk
            .as_slice()
            .try_into()
            .map_err(|_| HpmFfiError::InvalidArgument {
                detail: format!("initiator_pk must be 32 bytes, got {}", initiator_pk.len()),
            })?;
    let resp_arr: [u8; 32] =
        responder_pk
            .as_slice()
            .try_into()
            .map_err(|_| HpmFfiError::InvalidArgument {
                detail: format!("responder_pk must be 32 bytes, got {}", responder_pk.len()),
            })?;
    let salt_arr: [u8; 16] =
        sas_salt
            .as_slice()
            .try_into()
            .map_err(|_| HpmFfiError::InvalidArgument {
                detail: format!("sas_salt must be 16 bytes, got {}", sas_salt.len()),
            })?;
    Ok(derive_visual_sas(&init_arr, &resp_arr, &salt_arr))
}

/// Validates a raw APNs/FCM push JSON payload strictly against zero-PII rules (`NAT-008`),
/// returning the canonical re-serialized `ZeroPiiPushEnvelope` JSON when clean.
///
/// # Errors
///
/// Returns [`HpmFfiError::ZeroPiiViolation`] if cleartext EVM addresses, currency amounts,
/// oversized bytes, or invalid fields are detected, or [`HpmFfiError::Serialization`] on JSON error.
#[uniffi::export]
pub fn validate_zero_pii_push_json(payload_json: String) -> Result<String, HpmFfiError> {
    let envelope = validate_zero_pii_json(&payload_json)?;
    encode_zero_pii_push_envelope_json(payload_json, &envelope)
}

/// Maps an exit-friction gap in basis points onto the shared 4-decade logarithmic Exit-Gap Ruler
/// (`0..=10_000` bps of track width) using pure integer piecewise-linear `log10` interpolation.
#[uniffi::export]
pub fn log_exit_gap_position_bps(gap_bps: u32) -> u16 {
    core_log_exit_gap_position_bps(gap_bps)
}

/// Classifies a bridge saga or OP Stack withdrawal into `LiveActivityHorizon` JSON (`ActiveIsland`,
/// `ParkBeforeCutoff` at `7h30m` / `27,000 s`, or `MultiDayWidget`).
///
/// # Errors
///
/// Returns [`HpmFfiError::Serialization`] if JSON serialization fails.
#[uniffi::export]
pub fn classify_saga_horizon_json(
    started_at_unix_ms: u64,
    now_unix_ms: u64,
    remaining_eta_secs: u64,
) -> Result<String, HpmFfiError> {
    let horizon =
        classify_live_activity_horizon(started_at_unix_ms, now_unix_ms, remaining_eta_secs);
    encode_live_activity_horizon_json(&horizon)
}

/// Evaluates alert-pipeline silence (`"Not being watched"` once at `600 s`, once more at
/// `86,400 s`), returning serialized `HeartbeatStatus` JSON.
///
/// Pass `prior_warned_stage_json` as `None`, `""`, `"null"`, `"\"ten_minutes\""`, or
/// `"\"twenty_four_hours\""`.
///
/// # Errors
///
/// Returns [`HpmFfiError::Serialization`] if `prior_warned_stage_json` is malformed or encoding fails.
#[uniffi::export]
pub fn evaluate_pipeline_heartbeat_json(
    last_heartbeat_unix_ms: u64,
    now_unix_ms: u64,
    prior_warned_stage_json: Option<String>,
) -> Result<String, HpmFfiError> {
    let prior: Option<HeartbeatSilenceStage> = match prior_warned_stage_json {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "null" {
                None
            } else {
                Some(parse_heartbeat_stage_json(trimmed)?)
            }
        }
    };
    let status = evaluate_pipeline_heartbeat(last_heartbeat_unix_ms, now_unix_ms, prior);
    encode_heartbeat_status_json(&status)
}

/// Batches overnight Guardian-handled events JSON (`Vec<OvernightHandledEvent>`) into ONE calm
/// morning `OvernightSummary` JSON (`"Overnight: N events, all handled."`).
///
/// # Errors
///
/// Returns [`HpmFfiError::Serialization`] if `events_json` fails parsing or serialization fails.
#[uniffi::export]
pub fn overnight_summary_json(
    events_json: String,
    generated_at_unix_ms: u64,
) -> Result<String, HpmFfiError> {
    if let Some(encoded) =
        try_stream_overnight_summary_any_compact(&events_json, generated_at_unix_ms)
    {
        return Ok(encoded);
    }
    if let Some(encoded) =
        try_canonicalize_overnight_summary_json(&events_json, generated_at_unix_ms)
    {
        return Ok(encoded);
    }
    let events: Vec<OvernightHandledEvent> =
        serde_json::from_str(&events_json).map_err(|err| HpmFfiError::from_serde(&err))?;
    let summary = OvernightSummary::from_events(events, generated_at_unix_ms);
    serde_json::to_string(&summary).map_err(|err| HpmFfiError::from_serde(&err))
}

/// Validates whether `address` is a canonical `0x` + 40-hex public EVM address (`ADR-010`).
#[uniffi::export]
pub fn validate_evm_address(address: String) -> bool {
    is_valid_evm_address(&address)
}

/// Formats an arbitrary fixed-point signed decimal integer string using the canonical zero-float
/// Rust formatter, returning serialized `FormattedAmount` JSON (`P1-09`, `P3-05`).
///
/// `locale_json`, `sign_display_json`, and `privacy_mode_json` accept the serialized JSON strings
/// for `Locale` (`"en-US"` / `"de-CH"` / `"pseudo"`), `SignDisplay` (`"standard"` / `"explicit_plus"`),
/// and `PrivacyMode` (`"visible"` / `"redacted"`).
///
/// # Errors
///
/// Returns [`HpmFfiError::InvalidArgument`] if `raw_signed_str` is not a valid `i128`, or
/// [`HpmFfiError::Serialization`] if any enum JSON fails parsing or encoding fails.
#[uniffi::export]
pub fn format_monetary_amount_json(
    raw_signed_str: String,
    raw_decimals: u8,
    display_decimals: u8,
    unit: String,
    locale_json: String,
    sign_display_json: String,
    privacy_mode_json: String,
) -> Result<String, HpmFfiError> {
    let raw: i128 =
        raw_signed_str
            .trim()
            .parse::<i128>()
            .map_err(|err| HpmFfiError::InvalidArgument {
                detail: format!("invalid i128 monetary amount `{raw_signed_str}`: {err}"),
            })?;
    let locale = parse_locale_json(&locale_json)?;
    let sign = parse_sign_display_json(&sign_display_json)?;
    let privacy = parse_privacy_mode_json(&privacy_mode_json)?;
    let formatted = format_amount_i128(
        raw,
        AmountFormatSpec {
            raw_decimals,
            display_decimals,
            locale,
            sign,
            privacy,
            rounding: TruncateMode::TowardZero,
            unit: unit.as_str(),
        },
    );
    encode_formatted_amount_json(&formatted)
}

/// Trims strictly RFC 8259 JSON whitespace (`0x20`, `0x09`, `0x0A`, `0x0D`) so fast-path literal
/// matching preserves 100% identical error behavior with `serde_json::from_str` on non-JSON
/// Unicode whitespace.
fn trim_json_ws(raw: &str) -> &str {
    raw.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
}

fn parse_locale_json(raw: &str) -> Result<Locale, HpmFfiError> {
    match trim_json_ws(raw) {
        "\"en-US\"" => Ok(Locale::EnUs),
        "\"de-CH\"" => Ok(Locale::DeCh),
        "\"pseudo\"" => Ok(Locale::Pseudo),
        _ => serde_json::from_str(raw).map_err(|err| HpmFfiError::from_serde(&err)),
    }
}

fn parse_sign_display_json(raw: &str) -> Result<SignDisplay, HpmFfiError> {
    match trim_json_ws(raw) {
        "\"standard\"" => Ok(SignDisplay::Standard),
        "\"explicit_plus\"" => Ok(SignDisplay::ExplicitPlus),
        _ => serde_json::from_str(raw).map_err(|err| HpmFfiError::from_serde(&err)),
    }
}

fn parse_privacy_mode_json(raw: &str) -> Result<PrivacyMode, HpmFfiError> {
    match trim_json_ws(raw) {
        "\"visible\"" => Ok(PrivacyMode::Visible),
        "\"redacted\"" => Ok(PrivacyMode::Redacted),
        _ => serde_json::from_str(raw).map_err(|err| HpmFfiError::from_serde(&err)),
    }
}

fn parse_heartbeat_stage_json(trimmed: &str) -> Result<HeartbeatSilenceStage, HpmFfiError> {
    match trimmed {
        "\"ten_minutes\"" => Ok(HeartbeatSilenceStage::TenMinutes),
        "\"twenty_four_hours\"" => Ok(HeartbeatSilenceStage::TwentyFourHours),
        _ => serde_json::from_str(trimmed).map_err(|err| HpmFfiError::from_serde(&err)),
    }
}

/// Returns the byte offset of the first JSON string control byte (`< 0x20`), `"` (`0x22`), or
/// `\` (`0x5C`) using safe 8-byte SWAR bit-parallel scanning (zero `unsafe`).
#[inline]
fn find_json_str_special(bytes: &[u8]) -> Option<usize> {
    const LO_01: u64 = u64::from_le_bytes([0x01; 8]);
    const LO_20: u64 = u64::from_le_bytes([0x20; 8]);
    const HI_80: u64 = u64::from_le_bytes([0x80; 8]);
    const QUOTE_MASK: u64 = u64::from_le_bytes([b'"'; 8]);
    const SLASH_MASK: u64 = u64::from_le_bytes([b'\\'; 8]);

    let (chunks, tail) = bytes.as_chunks::<8>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        let lt_20 = word.wrapping_sub(LO_20) & !word & HI_80;
        let q = word ^ QUOTE_MASK;
        let has_quote = q.wrapping_sub(LO_01) & !q & HI_80;
        let s = word ^ SLASH_MASK;
        let has_slash = s.wrapping_sub(LO_01) & !s & HI_80;
        let mask = lt_20 | has_quote | has_slash;
        if mask != 0 {
            let lane = usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0);
            return Some(chunk_idx.saturating_mul(8).saturating_add(lane));
        }
    }
    let base = chunks.len().saturating_mul(8);
    tail.iter()
        .position(|&b| b < 0x20 || b == b'"' || b == b'\\')
        .map(|rel| base.saturating_add(rel))
}

fn needs_json_escape(s: &str) -> bool {
    find_json_str_special(s.as_bytes()).is_some()
}

#[inline]
fn push_u64(out: &mut String, mut value: u64) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    loop {
        let digit = u8::try_from(value % 10).unwrap_or(0);
        value /= 10;
        idx = idx.saturating_sub(1);
        if let Some(slot) = buf.get_mut(idx) {
            *slot = b'0'.saturating_add(digit);
        }
        if value == 0 {
            break;
        }
    }
    if let Some(digits) = buf.get(idx..)
        && let Ok(text) = core::str::from_utf8(digits)
    {
        out.push_str(text);
    }
}

const fn heartbeat_stage_json_token(stage: HeartbeatSilenceStage) -> &'static str {
    match stage {
        HeartbeatSilenceStage::TenMinutes => "ten_minutes",
        HeartbeatSilenceStage::TwentyFourHours => "twenty_four_hours",
    }
}

fn encode_live_activity_horizon_json(horizon: &LiveActivityHorizon) -> Result<String, HpmFfiError> {
    match horizon {
        LiveActivityHorizon::ActiveIsland => Ok(String::from(r#"{"horizon":"active_island"}"#)),
        LiveActivityHorizon::MultiDayWidget { milestone_unix_ms } => {
            let mut out = String::with_capacity(68);
            out.push_str(r#"{"horizon":"multi_day_widget","milestone_unix_ms":"#);
            push_u64(&mut out, *milestone_unix_ms);
            out.push('}');
            Ok(out)
        }
        LiveActivityHorizon::ParkBeforeCutoff {
            park_at_unix_ms,
            park_reason,
        } => {
            if needs_json_escape(park_reason) {
                return serde_json::to_string(horizon).map_err(|err| HpmFfiError::from_serde(&err));
            }
            let cap = 88usize.saturating_add(park_reason.len());
            let mut out = String::with_capacity(cap);
            out.push_str(r#"{"horizon":"park_before_cutoff","park_at_unix_ms":"#);
            push_u64(&mut out, *park_at_unix_ms);
            out.push_str(r#","park_reason":""#);
            out.push_str(park_reason);
            out.push_str(r#""}"#);
            Ok(out)
        }
    }
}

fn encode_heartbeat_status_json(status: &HeartbeatStatus) -> Result<String, HpmFfiError> {
    match status {
        HeartbeatStatus::Healthy { silence_secs } => {
            let mut out = String::with_capacity(56);
            out.push_str(r#"{"status":"healthy","silence_secs":"#);
            push_u64(&mut out, *silence_secs);
            out.push('}');
            Ok(out)
        }
        HeartbeatStatus::EmitAlert {
            label,
            silence_secs,
            stage,
        }
        | HeartbeatStatus::SilentUnwatched {
            label,
            silence_secs,
            stage,
        } => {
            if needs_json_escape(label) {
                return serde_json::to_string(status).map_err(|err| HpmFfiError::from_serde(&err));
            }
            let status_token = match status {
                HeartbeatStatus::EmitAlert { .. } => "emit_alert",
                HeartbeatStatus::SilentUnwatched { .. } => "silent_unwatched",
                HeartbeatStatus::Healthy { .. } => "healthy",
            };
            let stage_token = heartbeat_stage_json_token(*stage);
            let cap = 72usize
                .saturating_add(status_token.len())
                .saturating_add(label.len())
                .saturating_add(stage_token.len());
            let mut out = String::with_capacity(cap);
            out.push_str(r#"{"status":""#);
            out.push_str(status_token);
            out.push_str(r#"","label":""#);
            out.push_str(label);
            out.push_str(r#"","silence_secs":"#);
            push_u64(&mut out, *silence_secs);
            out.push_str(r#","stage":""#);
            out.push_str(stage_token);
            out.push_str(r#""}"#);
            Ok(out)
        }
    }
}

/// Strict zero-copy RFC 8259 cursor over a UTF-8 JSON byte slice for compact canonical
/// `Vec<OvernightHandledEvent>` validation. Any escaped string, non-canonical number, extra
/// whitespace, reordered/unknown/duplicate/missing field, or syntax error returns `None` so
/// callers fall back transparently to `serde_json::from_str`.
/// Borrowed JSON string content (between quotes) validated for direct canonical re-emission.
///
/// - `Verbatim`: contains zero raw control bytes (`< 0x20`) and every escape sequence is already
///   in canonical `serde_json` form (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`), so it can be
///   copied with a single `memcpy`.
/// - `HasEscapedSlash`: same, plus one or more `\/` sequences (emitted by default by Apple
///   `Foundation.JSONEncoder`), which canonicalize to `/` on output.
#[derive(Clone, Copy)]
enum JsonStrSlice<'a> {
    Verbatim(&'a str),
    HasEscapedSlash(&'a str),
}

impl JsonStrSlice<'_> {
    #[inline]
    fn push_inner(self, out: &mut String) {
        match self {
            Self::Verbatim(s) => out.push_str(s),
            Self::HasEscapedSlash(s) => push_unescaped_slashes(out, s),
        }
    }

    #[inline]
    fn push_quoted(self, out: &mut String) {
        out.push('"');
        self.push_inner(out);
        out.push('"');
    }
}

#[inline]
fn find_backslash(bytes: &[u8]) -> Option<usize> {
    const LO_01: u64 = u64::from_le_bytes([0x01; 8]);
    const HI_80: u64 = u64::from_le_bytes([0x80; 8]);
    const SLASH_MASK: u64 = u64::from_le_bytes([b'\\'; 8]);

    let (chunks, tail) = bytes.as_chunks::<8>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let s = u64::from_le_bytes(*chunk) ^ SLASH_MASK;
        let mask = s.wrapping_sub(LO_01) & !s & HI_80;
        if mask != 0 {
            let lane = usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0);
            return Some(chunk_idx.saturating_mul(8).saturating_add(lane));
        }
    }
    let base = chunks.len().saturating_mul(8);
    tail.iter()
        .position(|&b| b == b'\\')
        .map(|rel| base.saturating_add(rel))
}

#[inline]
fn push_unescaped_slashes(out: &mut String, s: &str) {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut pos = 0usize;
    while let Some(tail) = bytes.get(pos..) {
        let Some(rel) = find_backslash(tail) else {
            break;
        };
        let idx = pos.saturating_add(rel);
        if bytes.get(idx.saturating_add(1)) == Some(&b'/') {
            if let Some(chunk) = s.get(start..idx) {
                out.push_str(chunk);
            }
            out.push('/');
            pos = idx.saturating_add(2);
            start = pos;
        } else {
            pos = idx.saturating_add(2);
        }
    }
    if let Some(rest) = s.get(start..) {
        out.push_str(rest);
    }
}

fn strip_escaped_slashes_to_bytes(s: &str) -> Vec<u8> {
    let mut out = String::with_capacity(s.len());
    push_unescaped_slashes(&mut out, s);
    out.into_bytes()
}

fn check_watch_cap(bytes: Vec<u8>) -> Result<Vec<u8>, HpmFfiError> {
    if bytes.len() > WATCH_SNAPSHOT_MAX_BYTES {
        return Err(HpmFfiError::WatchSnapshotTooLarge {
            actual_bytes: usize_to_u64(bytes.len()),
            max_bytes: usize_to_u64(WATCH_SNAPSHOT_MAX_BYTES),
        });
    }
    Ok(bytes)
}

struct JsonByteCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    saw_slash_escape: bool,
}

impl<'a> JsonByteCursor<'a> {
    #[inline]
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            saw_slash_escape: false,
        }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b > b' ' {
                break;
            }
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos.saturating_add(offset)).copied()
    }

    #[inline]
    fn expect_byte(&mut self, expected: u8) -> Option<()> {
        if self.peek() == Some(expected) {
            self.pos = self.pos.saturating_add(1);
            Some(())
        } else {
            None
        }
    }

    #[inline]
    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    #[inline]
    fn consume_bytes(&mut self, expected: &[u8]) -> Option<()> {
        let tail = self.bytes.get(self.pos..)?;
        if tail.starts_with(expected) {
            self.pos = self.pos.saturating_add(expected.len());
            Some(())
        } else {
            None
        }
    }

    /// Consumes a literal key tail (ending with `"`), optional RFC 8259 whitespace, `:`, and
    /// optional whitespace — avoiding SWAR string-key scanning and multi-arm string compares.
    #[inline]
    fn consume_key(&mut self, key_and_quote: &[u8]) -> Option<()> {
        self.consume_bytes(key_and_quote)?;
        if self.peek() == Some(b':') {
            self.pos = self.pos.saturating_add(1);
        } else {
            self.skip_ws();
            self.expect_byte(b':')?;
        }
        self.skip_ws();
        Some(())
    }

    /// Advances over JSON string bytes (plain UTF-8 plus standard non-`\u` escapes), recording
    /// escape flags on `self` and stopping ON the closing `"` byte.
    #[inline]
    fn skip_plain_str_body(&mut self) -> Option<()> {
        loop {
            let tail = self.bytes.get(self.pos..)?;
            let rel = find_json_str_special(tail)?;
            let end = self.pos.saturating_add(rel);
            match self.bytes.get(end).copied()? {
                b'"' => {
                    self.pos = end;
                    return Some(());
                }
                b'\\' => {
                    match self.bytes.get(end.saturating_add(1)).copied()? {
                        b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'/' => self.saw_slash_escape = true,
                        _ => return None,
                    }
                    self.pos = end.saturating_add(2);
                }
                _ => return None,
            }
        }
    }

    /// Scans a canonical non-negative JSON integer (`0` or `[1-9][0-9]*`) `<= max_str` without
    /// leading zeros, fractional/exponent suffixes, or multiply/divide round-tripping.
    #[inline]
    fn scan_uint_str(&mut self, max_str: &str) -> Option<&'a str> {
        let start = self.pos;
        let first = self.peek()?;
        if !first.is_ascii_digit() {
            return None;
        }
        self.pos = self.pos.saturating_add(1);
        if first == b'0' {
            if self
                .peek()
                .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
            {
                return None;
            }
            return Some("0");
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos = self.pos.saturating_add(1);
            } else if matches!(b, b'.' | b'e' | b'E') {
                return None;
            } else {
                break;
            }
        }
        let digits = self.src.get(start..self.pos)?;
        if digits.len() > max_str.len()
            || (digits.len() == max_str.len() && digits.as_bytes() > max_str.as_bytes())
        {
            return None;
        }
        Some(digits)
    }

    #[inline]
    fn scan_u8_str(&mut self) -> Option<&'a str> {
        self.scan_uint_str("255")
    }

    #[inline]
    fn scan_u16_str(&mut self) -> Option<&'a str> {
        self.scan_uint_str("65535")
    }

    #[inline]
    fn scan_u32_str(&mut self) -> Option<&'a str> {
        self.scan_uint_str("4294967295")
    }

    #[inline]
    fn scan_u64_str(&mut self) -> Option<&'a str> {
        self.scan_uint_str("18446744073709551615")
    }

    #[inline]
    fn scan_bool(&mut self) -> Option<bool> {
        match self.peek() {
            Some(b't') => self.consume_bytes(b"true").map(|()| true),
            Some(b'f') => self.consume_bytes(b"false").map(|()| false),
            _ => None,
        }
    }

    #[inline]
    fn scan_opt_uint(&mut self, max_str: &str) -> Option<()> {
        if self.peek() == Some(b'n') {
            self.consume_bytes(b"null")
        } else {
            let _ = self.scan_uint_str(max_str)?;
            Some(())
        }
    }

    #[inline]
    fn scan_opt_plain_str(&mut self) -> Option<()> {
        match self.peek() {
            Some(b'n') => self.consume_bytes(b"null"),
            Some(b'"') => {
                self.pos = self.pos.saturating_add(1);
                self.skip_plain_str_body()?;
                self.expect_byte(b'"')
            }
            _ => None,
        }
    }

    /// Scans a JSON string value supporting plain UTF-8 bytes and all standard non-`\u` escapes
    /// (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`), rejecting raw control bytes (`< 0x20`)
    /// and delegating `\uXXXX` / malformed escapes to `serde_json`.
    #[inline]
    fn scan_json_str_slice(&mut self) -> Option<JsonStrSlice<'a>> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        let prev_slash = self.saw_slash_escape;
        self.saw_slash_escape = false;
        self.skip_plain_str_body()?;
        let slice = self.src.get(start..self.pos)?;
        let has_slash = self.saw_slash_escape;
        self.saw_slash_escape = prev_slash || has_slash;
        self.pos = self.pos.saturating_add(1);
        Some(if has_slash {
            JsonStrSlice::HasEscapedSlash(slice)
        } else {
            JsonStrSlice::Verbatim(slice)
        })
    }

    /// Drives a JSON object `{ "key": value, ... }` loop, consuming the opening `"` of each key
    /// and dispatching by its first byte so callers match exact key tails via `consume_key`.
    #[inline]
    fn scan_object(&mut self, mut on_field: impl FnMut(&mut Self, u8) -> Option<()>) -> Option<()> {
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            return None;
        }
        loop {
            self.expect_byte(b'"')?;
            let first = self.peek()?;
            on_field(self, first)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos = self.pos.saturating_add(1);
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    /// Drives a whitespace-tolerant JSON array `[ item, ... ]` loop, returning the item count.
    #[inline]
    fn scan_ws_array(
        &mut self,
        mut on_item: impl FnMut(&mut Self, usize) -> Option<()>,
    ) -> Option<usize> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Some(0);
        }
        let mut count = 0usize;
        loop {
            on_item(self, count)?;
            count = count.saturating_add(1);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos = self.pos.saturating_add(1);
                    return Some(count);
                }
                _ => return None,
            }
        }
    }

    #[inline]
    fn ks(
        &mut self,
        k: &[u8],
        seen: &mut u16,
        bit: u16,
        d: &mut Option<JsonStrSlice<'a>>,
    ) -> Option<()> {
        self.consume_key(k)?;
        let s = self.scan_json_str_slice()?;
        set_field(seen, bit, d, Some(s))
    }

    #[inline]
    fn kv<T>(
        &mut self,
        k: &[u8],
        seen: &mut u16,
        bit: u16,
        d: &mut T,
        f: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<()> {
        self.consume_key(k)?;
        let val = f(self)?;
        set_field(seen, bit, d, val)
    }

    #[inline]
    fn ko<T>(
        &mut self,
        k: &[u8],
        seen: &mut u16,
        bit: u16,
        d: &mut Option<T>,
        f: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<()> {
        self.consume_key(k)?;
        let val = if self.peek() == Some(b'n') {
            self.consume_bytes(b"null")?;
            None
        } else {
            Some(f(self)?)
        };
        set_field(seen, bit, d, val)
    }
}

#[inline]
fn set_field<T>(seen: &mut u16, bit: u16, dst: &mut T, val: T) -> Option<()> {
    if (*seen & bit) != 0 {
        return None;
    }
    *dst = val;
    *seen |= bit;
    Some(())
}

#[inline]
fn push_opt_raw(out: &mut String, val: Option<&str>) {
    out.push_str(val.unwrap_or("null"));
}

#[inline]
fn canonicalize_watch_alert_into(cur: &mut JsonByteCursor<'_>, out: &mut String) -> Option<()> {
    use JsonByteCursor as C;
    const REQ: u16 = 0b0010_1111; // all fields except optional `avoided_loss_bps` (bit 4)
    let (mut s, mut sev, mut av, mut ack) = (0u16, "", None, false);
    let (mut eid, mut cl, mut tk) = (None, None, None);

    cur.scan_object(|c, first| match first {
        b'e' => c.ks(b"event_id\"", &mut s, 1 << 0, &mut eid),
        b'c' => c.ks(b"chain_label\"", &mut s, 1 << 1, &mut cl),
        b't' => c.ks(b"trigger_kind\"", &mut s, 1 << 2, &mut tk),
        b's' => c.kv(b"severity\"", &mut s, 1 << 3, &mut sev, C::scan_u8_str),
        b'a' => match c.peek_at(1) {
            Some(b'v') => c.ko(
                b"avoided_loss_bps\"",
                &mut s,
                1 << 4,
                &mut av,
                C::scan_u32_str,
            ),
            Some(b'c') => c.kv(b"acknowledged\"", &mut s, 1 << 5, &mut ack, C::scan_bool),
            _ => None,
        },
        _ => None,
    })?;
    if (s & REQ) != REQ {
        return None;
    }
    out.push_str(r#"{"event_id":""#);
    eid?.push_inner(out);
    out.push_str(r#"","chain_label":""#);
    cl?.push_inner(out);
    out.push_str(r#"","trigger_kind":""#);
    tk?.push_inner(out);
    out.push_str(r#"","severity":"#);
    out.push_str(sev);
    out.push_str(r#","avoided_loss_bps":"#);
    push_opt_raw(out, av);
    out.push_str(if ack {
        r#","acknowledged":true}"#
    } else {
        r#","acknowledged":false}"#
    });
    Some(())
}

#[inline]
fn canonicalize_watch_saga_into(cur: &mut JsonByteCursor<'_>, out: &mut String) -> Option<()> {
    use JsonByteCursor as C;
    const REQ: u16 = 0b0011_1111;
    let (mut s, mut pidx, mut eta) = (0u16, "", "");
    let (mut id, mut rt, mut pl, mut cf) = (None, None, None, None);

    cur.scan_object(|c, first| match first {
        b's' => c.ks(b"saga_id_short\"", &mut s, 1 << 0, &mut id),
        b'r' => c.ks(b"route_label\"", &mut s, 1 << 1, &mut rt),
        b'p' => match c.peek_at(6) {
            Some(b'i') => c.kv(b"phase_index\"", &mut s, 1 << 2, &mut pidx, C::scan_u8_str),
            Some(b'l') => c.ks(b"phase_label\"", &mut s, 1 << 3, &mut pl),
            _ => None,
        },
        b'e' => c.kv(b"eta_secs\"", &mut s, 1 << 4, &mut eta, C::scan_u64_str),
        b'c' => c.ks(b"confirmations_text\"", &mut s, 1 << 5, &mut cf),
        _ => None,
    })?;
    if s != REQ {
        return None;
    }
    out.push_str(r#"{"saga_id_short":""#);
    id?.push_inner(out);
    out.push_str(r#"","route_label":""#);
    rt?.push_inner(out);
    out.push_str(r#"","phase_index":"#);
    out.push_str(pidx);
    out.push_str(r#","phase_label":""#);
    pl?.push_inner(out);
    out.push_str(r#"","eta_secs":"#);
    out.push_str(eta);
    out.push_str(r#","confirmations_text":""#);
    cf?.push_inner(out);
    out.push_str(r#""}"#);
    Some(())
}

#[inline]
fn canonicalize_watch_array_into(
    cur: &mut JsonByteCursor<'_>,
    scratch: &mut String,
    cap_hint: usize,
    mut scan_item: impl FnMut(&mut JsonByteCursor<'_>, &mut String) -> Option<()>,
) -> Option<core::ops::Range<usize>> {
    let start = scratch.len();
    let count = cur.scan_ws_array(|c, idx| {
        if idx == 0 {
            if scratch.capacity() == 0 {
                scratch.reserve(cap_hint);
            }
            scratch.push('[');
        } else {
            scratch.push(',');
        }
        scan_item(c, scratch)
    })?;
    if count == 0 {
        return Some(0..0);
    }
    scratch.push(']');
    Some(start..scratch.len())
}

/// Zero-intermediate-struct streaming canonicalizer for pretty-printed, sorted-key, or
/// slash/standard-escaped `WatchSnapshotV1` JSON payloads.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass 15-field JSON object canonicalizer matching WatchSnapshotV1 schema"
)]
fn try_canonicalize_watch_snapshot_v1(snapshot_json: &str) -> Option<Vec<u8>> {
    use JsonByteCursor as C;
    const REQ: u16 = 0b0001_1110_1111_1111;
    let mut cur = JsonByteCursor::new(snapshot_json);
    cur.skip_ws();
    let (mut s, mut ver, mut sev, mut gap) = (0u16, "", "", "");
    let (mut gen_ms, mut stale_ms, mut red) = ("", "", false);
    let (mut ccy, mut net, mut d24, mut sum) = (None, None, None, None);
    let (mut mhf, mut tail, mut nonce) = (None, None, None);
    let (mut al, mut sg) = (0usize..0usize, 0usize..0usize);
    let mut buf = String::new();
    let hint = snapshot_json.len().min(WATCH_SNAPSHOT_MAX_BYTES);

    cur.scan_object(|c, first| match first {
        b's' => match (c.peek_at(1), c.peek_at(10)) {
            (Some(b'c'), _) => c.kv(
                b"schema_version\"",
                &mut s,
                1 << 0,
                &mut ver,
                C::scan_u16_str,
            ),
            (Some(b't'), _) => c.kv(
                b"stale_after_unix_ms\"",
                &mut s,
                1 << 2,
                &mut stale_ms,
                C::scan_u64_str,
            ),
            (Some(b'e'), Some(b'e')) => c.kv(
                b"sentinel_severity\"",
                &mut s,
                1 << 9,
                &mut sev,
                C::scan_u8_str,
            ),
            (Some(b'e'), Some(b'u')) => c.ks(b"sentinel_summary\"", &mut s, 1 << 10, &mut sum),
            _ => None,
        },
        b'g' => c.kv(
            b"generated_at_unix_ms\"",
            &mut s,
            1 << 1,
            &mut gen_ms,
            C::scan_u64_str,
        ),
        b'p' => match c.peek_at(1) {
            Some(b'r') => c.kv(
                b"privacy_redacted\"",
                &mut s,
                1 << 3,
                &mut red,
                C::scan_bool,
            ),
            Some(b'a') => c.ko(
                b"pause_capability_nonce\"",
                &mut s,
                1 << 14,
                &mut nonce,
                C::scan_u64_str,
            ),
            _ => None,
        },
        b'b' => c.ks(b"base_currency\"", &mut s, 1 << 4, &mut ccy),
        b'n' => c.ks(b"net_realizable_display\"", &mut s, 1 << 5, &mut net),
        b'd' => c.ks(b"delta_24h_display\"", &mut s, 1 << 6, &mut d24),
        b'e' => c.kv(b"exit_gap_bps\"", &mut s, 1 << 7, &mut gap, C::scan_u32_str),
        b'm' => c.ko(
            b"min_health_factor_bps\"",
            &mut s,
            1 << 8,
            &mut mhf,
            C::scan_u32_str,
        ),
        b'a' => match (c.peek_at(7), c.peek_at(8)) {
            (Some(b'a'), _) => c.kv(b"active_alerts\"", &mut s, 1 << 11, &mut al, |x| {
                canonicalize_watch_array_into(x, &mut buf, hint, canonicalize_watch_alert_into)
            }),
            (Some(b's'), Some(b'a')) => c.kv(b"active_sagas\"", &mut s, 1 << 12, &mut sg, |x| {
                canonicalize_watch_array_into(x, &mut buf, hint, canonicalize_watch_saga_into)
            }),
            (Some(b's'), Some(b'i')) => c.ko(
                b"active_signing_digest_tail\"",
                &mut s,
                1 << 13,
                &mut tail,
                C::scan_json_str_slice,
            ),
            _ => None,
        },
        _ => None,
    })?;
    cur.skip_ws();
    if !cur.is_eof() || (s & REQ) != REQ {
        return None;
    }

    let al_s = if al.is_empty() { "[]" } else { buf.get(al)? };
    let sg_s = if sg.is_empty() { "[]" } else { buf.get(sg)? };
    let mut out = String::with_capacity(
        snapshot_json
            .len()
            .min(WATCH_SNAPSHOT_MAX_BYTES.saturating_add(64)),
    );
    out.push_str(r#"{"schema_version":"#);
    out.push_str(ver);
    out.push_str(r#","generated_at_unix_ms":"#);
    out.push_str(gen_ms);
    out.push_str(r#","stale_after_unix_ms":"#);
    out.push_str(stale_ms);
    out.push_str(if red {
        r#","privacy_redacted":true,"base_currency":""#
    } else {
        r#","privacy_redacted":false,"base_currency":""#
    });
    ccy?.push_inner(&mut out);
    out.push_str(r#"","net_realizable_display":""#);
    net?.push_inner(&mut out);
    out.push_str(r#"","delta_24h_display":""#);
    d24?.push_inner(&mut out);
    out.push_str(r#"","exit_gap_bps":"#);
    out.push_str(gap);
    out.push_str(r#","min_health_factor_bps":"#);
    push_opt_raw(&mut out, mhf);
    out.push_str(r#","sentinel_severity":"#);
    out.push_str(sev);
    out.push_str(r#","sentinel_summary":""#);
    sum?.push_inner(&mut out);
    out.push_str(r#"","active_alerts":"#);
    out.push_str(al_s);
    out.push_str(r#","active_sagas":"#);
    out.push_str(sg_s);
    out.push_str(r#","active_signing_digest_tail":"#);
    match tail {
        Some(t) => t.push_quoted(&mut out),
        None => out.push_str("null"),
    }
    out.push_str(r#","pause_capability_nonce":"#);
    push_opt_raw(&mut out, nonce);
    out.push('}');
    Some(out.into_bytes())
}

#[inline]
fn scan_compact_watch_alert(cur: &mut JsonByteCursor<'_>) -> Option<()> {
    cur.consume_bytes(br#"{"event_id":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","chain_label":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","trigger_kind":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","severity":"#)?;
    let _ = cur.scan_u8_str()?;
    cur.consume_bytes(br#","avoided_loss_bps":"#)?;
    cur.scan_opt_uint("4294967295")?;
    cur.consume_bytes(br#","acknowledged":"#)?;
    let _ = cur.scan_bool()?;
    cur.expect_byte(b'}')
}

#[inline]
fn scan_compact_watch_saga(cur: &mut JsonByteCursor<'_>) -> Option<()> {
    cur.consume_bytes(br#"{"saga_id_short":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","route_label":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","phase_index":"#)?;
    let _ = cur.scan_u8_str()?;
    cur.consume_bytes(br#","phase_label":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","eta_secs":"#)?;
    let _ = cur.scan_u64_str()?;
    cur.consume_bytes(br#","confirmations_text":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#""}"#)
}

#[inline]
fn scan_compact_array(
    cur: &mut JsonByteCursor<'_>,
    mut item: impl FnMut(&mut JsonByteCursor<'_>) -> Option<()>,
) -> Option<()> {
    if cur.peek() == Some(b']') {
        cur.pos = cur.pos.saturating_add(1);
        return Some(());
    }
    loop {
        item(cur)?;
        match cur.peek() {
            Some(b',') => cur.pos = cur.pos.saturating_add(1),
            Some(b']') => {
                cur.pos = cur.pos.saturating_add(1);
                return Some(());
            }
            _ => return None,
        }
    }
}

/// Zero-allocation validator for compact canonical `WatchSnapshotV1` JSON payloads (plain or
/// standard/slash-escaped). Returns `(start, end, has_slash_escape)`.
fn scan_compact_watch_snapshot_v1(snapshot_json: &str) -> Option<(usize, usize, bool)> {
    let mut cur = JsonByteCursor::new(snapshot_json);
    cur.skip_ws();
    let obj_start = cur.pos;

    cur.consume_bytes(br#"{"schema_version":"#)?;
    let _ = cur.scan_u16_str()?;
    cur.consume_bytes(br#","generated_at_unix_ms":"#)?;
    let _ = cur.scan_u64_str()?;
    cur.consume_bytes(br#","stale_after_unix_ms":"#)?;
    let _ = cur.scan_u64_str()?;
    cur.consume_bytes(br#","privacy_redacted":"#)?;
    let _ = cur.scan_bool()?;
    cur.consume_bytes(br#","base_currency":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","net_realizable_display":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","delta_24h_display":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","exit_gap_bps":"#)?;
    let _ = cur.scan_u32_str()?;
    cur.consume_bytes(br#","min_health_factor_bps":"#)?;
    cur.scan_opt_uint("4294967295")?;
    cur.consume_bytes(br#","sentinel_severity":"#)?;
    let _ = cur.scan_u8_str()?;
    cur.consume_bytes(br#","sentinel_summary":""#)?;
    cur.skip_plain_str_body()?;
    cur.consume_bytes(br#"","active_alerts":["#)?;
    scan_compact_array(&mut cur, scan_compact_watch_alert)?;
    cur.consume_bytes(br#","active_sagas":["#)?;
    scan_compact_array(&mut cur, scan_compact_watch_saga)?;
    cur.consume_bytes(br#","active_signing_digest_tail":"#)?;
    cur.scan_opt_plain_str()?;
    cur.consume_bytes(br#","pause_capability_nonce":"#)?;
    cur.scan_opt_uint("18446744073709551615")?;
    cur.expect_byte(b'}')?;
    let obj_end = cur.pos;

    cur.skip_ws();
    cur.is_eof()
        .then_some((obj_start, obj_end, cur.saw_slash_escape))
}

const fn push_topic_kind_json_token(kind: PushTopicKind) -> &'static str {
    match kind {
        PushTopicKind::SilentSync => "silent_sync",
        PushTopicKind::Saga => "saga",
        PushTopicKind::Signing => "signing",
        PushTopicKind::Sentinel => "sentinel",
    }
}

const fn notification_tier_json_token(tier: NotificationTier) -> &'static str {
    match tier {
        NotificationTier::Silent => "silent",
        NotificationTier::Passive => "passive",
        NotificationTier::Active => "active",
        NotificationTier::TimeSensitive => "time_sensitive",
        NotificationTier::CriticalShield => "critical_shield",
    }
}

const ZERO_PII_PFX_ID: &str = r#"{"notification_id":""#;
const ZERO_PII_PFX_TOPIC: &str = r#"","topic_kind":""#;
const ZERO_PII_PFX_TIER: &str = r#"","tier":""#;
const ZERO_PII_PFX_COLLAPSE: &str = r#"","collapse_id":""#;
const ZERO_PII_PFX_CIPHERTEXT: &str = r#"","ciphertext_b64":""#;
const ZERO_PII_PFX_TITLE: &str = r#"","title_generic":""#;
const ZERO_PII_SFX: &str = r#""}"#;

fn matches_canonical_zero_pii_json(
    raw: &str,
    envelope: &ZeroPiiPushEnvelope,
    topic_str: &str,
    tier_str: &str,
) -> bool {
    let Some(rest) = raw
        .strip_prefix(ZERO_PII_PFX_ID)
        .and_then(|s| s.strip_prefix(envelope.notification_id.as_str()))
        .and_then(|s| s.strip_prefix(ZERO_PII_PFX_TOPIC))
        .and_then(|s| s.strip_prefix(topic_str))
        .and_then(|s| s.strip_prefix(ZERO_PII_PFX_TIER))
        .and_then(|s| s.strip_prefix(tier_str))
        .and_then(|s| s.strip_prefix(ZERO_PII_PFX_COLLAPSE))
        .and_then(|s| s.strip_prefix(envelope.collapse_id.as_str()))
        .and_then(|s| s.strip_prefix(ZERO_PII_PFX_CIPHERTEXT))
        .and_then(|s| s.strip_prefix(envelope.ciphertext_b64.as_str()))
    else {
        return false;
    };
    let tail = match envelope.title_generic.as_deref() {
        Some(title) => {
            let Some(after_title) = rest
                .strip_prefix(ZERO_PII_PFX_TITLE)
                .and_then(|s| s.strip_prefix(title))
            else {
                return false;
            };
            after_title
        }
        None => rest,
    };
    tail == ZERO_PII_SFX
}

fn encode_zero_pii_push_envelope_json(
    payload_json: String,
    envelope: &ZeroPiiPushEnvelope,
) -> Result<String, HpmFfiError> {
    if needs_json_escape(&envelope.notification_id)
        || needs_json_escape(&envelope.collapse_id)
        || needs_json_escape(&envelope.ciphertext_b64)
        || envelope
            .title_generic
            .as_deref()
            .is_some_and(needs_json_escape)
    {
        return serde_json::to_string(envelope).map_err(|err| HpmFfiError::from_serde(&err));
    }

    let topic_str = push_topic_kind_json_token(envelope.topic_kind);
    let tier_str = notification_tier_json_token(envelope.tier);
    let exact_len = ZERO_PII_PFX_ID
        .len()
        .saturating_add(envelope.notification_id.len())
        .saturating_add(ZERO_PII_PFX_TOPIC.len())
        .saturating_add(topic_str.len())
        .saturating_add(ZERO_PII_PFX_TIER.len())
        .saturating_add(tier_str.len())
        .saturating_add(ZERO_PII_PFX_COLLAPSE.len())
        .saturating_add(envelope.collapse_id.len())
        .saturating_add(ZERO_PII_PFX_CIPHERTEXT.len())
        .saturating_add(envelope.ciphertext_b64.len())
        .saturating_add(envelope.title_generic.as_deref().map_or(0, |title| {
            ZERO_PII_PFX_TITLE.len().saturating_add(title.len())
        }))
        .saturating_add(ZERO_PII_SFX.len());

    if payload_json.len() == exact_len
        && matches_canonical_zero_pii_json(&payload_json, envelope, topic_str, tier_str)
    {
        return Ok(payload_json);
    }

    let mut out = String::with_capacity(exact_len);
    out.push_str(ZERO_PII_PFX_ID);
    out.push_str(&envelope.notification_id);
    out.push_str(ZERO_PII_PFX_TOPIC);
    out.push_str(topic_str);
    out.push_str(ZERO_PII_PFX_TIER);
    out.push_str(tier_str);
    out.push_str(ZERO_PII_PFX_COLLAPSE);
    out.push_str(&envelope.collapse_id);
    out.push_str(ZERO_PII_PFX_CIPHERTEXT);
    out.push_str(&envelope.ciphertext_b64);
    if let Some(title) = envelope.title_generic.as_deref() {
        out.push_str(ZERO_PII_PFX_TITLE);
        out.push_str(title);
    }
    out.push_str(ZERO_PII_SFX);
    Ok(out)
}

fn write_overnight_summary_header(out: &mut String, count: u32, generated_at_unix_ms: u64) {
    out.push_str(r#"{"event_count":"#);
    push_u64(out, u64::from(count));
    out.push_str(r#","handled_count":"#);
    push_u64(out, u64::from(count));
    out.push_str(r#","generated_at_unix_ms":"#);
    push_u64(out, generated_at_unix_ms);
    out.push_str(r#","headline":""#);
    match count {
        0 => out.push_str("Overnight: all quiet, zero events."),
        1 => out.push_str("Overnight: 1 event, handled."),
        n => {
            out.push_str("Overnight: ");
            push_u64(out, u64::from(n));
            out.push_str(" events, all handled.");
        }
    }
    out.push_str(r#"","events":"#);
}

/// Zero-allocation validator for compact canonical `Vec<OvernightHandledEvent>` JSON arrays
/// (plain or standard/slash-escaped). Returns `(events_slice, count, has_slash_escape)`.
fn scan_compact_overnight_events(events_json: &str) -> Option<(&str, usize, bool)> {
    const KEY_EVENT_ID: &[u8] = br#"{"event_id":""#;
    const KEY_POLICY_ID: &[u8] = br#"","policy_id":""#;
    const KEY_CHAIN_LABEL: &[u8] = br#"","chain_label":""#;
    const KEY_SUMMARY: &[u8] = br#"","summary":""#;
    const KEY_HANDLED_AT: &[u8] = br#"","handled_at_unix_ms":"#;

    let mut cur = JsonByteCursor::new(events_json);
    cur.skip_ws();
    let array_start = cur.pos;
    cur.expect_byte(b'[')?;
    let after_open = cur.pos;
    cur.skip_ws();
    if cur.peek() == Some(b']') {
        cur.pos = cur.pos.saturating_add(1);
        cur.skip_ws();
        return cur.is_eof().then_some(("[]", 0, false));
    }
    if cur.pos != after_open {
        return None;
    }

    let mut count_usize = 0usize;
    scan_compact_array(&mut cur, |c| {
        c.consume_bytes(KEY_EVENT_ID)?;
        c.skip_plain_str_body()?;
        c.consume_bytes(KEY_POLICY_ID)?;
        c.skip_plain_str_body()?;
        c.consume_bytes(KEY_CHAIN_LABEL)?;
        c.skip_plain_str_body()?;
        c.consume_bytes(KEY_SUMMARY)?;
        c.skip_plain_str_body()?;
        c.consume_bytes(KEY_HANDLED_AT)?;
        let _ = c.scan_u64_str()?;
        c.expect_byte(b'}')?;
        count_usize = count_usize.saturating_add(1);
        Some(())
    })?;
    let array_end = cur.pos;
    cur.skip_ws();
    if !cur.is_eof() {
        return None;
    }
    Some((
        events_json.get(array_start..array_end)?,
        count_usize,
        cur.saw_slash_escape,
    ))
}

/// Single-allocation zero-copy canonicalizer for compact `Vec<OvernightHandledEvent>` payloads
/// (both plain unescaped and standard/slash-escaped compact arrays).
fn try_stream_overnight_summary_any_compact(
    events_json: &str,
    generated_at_unix_ms: u64,
) -> Option<String> {
    let (events_slice, count_usize, has_slash) = scan_compact_overnight_events(events_json)?;
    let count = u32::try_from(count_usize).unwrap_or(u32::MAX);
    // Max header + closing `}` is 164 bytes even at `u32::MAX` events and `u64::MAX` timestamp.
    let cap = 168usize.saturating_add(events_slice.len());
    let mut out = String::with_capacity(cap);
    write_overnight_summary_header(&mut out, count, generated_at_unix_ms);
    if has_slash {
        push_unescaped_slashes(&mut out, events_slice);
    } else {
        out.push_str(events_slice);
    }
    out.push('}');
    Some(out)
}

#[inline]
fn canonicalize_overnight_event_into(cur: &mut JsonByteCursor<'_>, out: &mut String) -> Option<()> {
    const REQ: u16 = 0b0001_1111;
    let (mut s, mut ts) = (0u16, "");
    let (mut eid, mut pid, mut cl, mut sum) = (None, None, None, None);

    cur.scan_object(|c, first| match first {
        b'e' => c.ks(b"event_id\"", &mut s, 1 << 0, &mut eid),
        b'p' => c.ks(b"policy_id\"", &mut s, 1 << 1, &mut pid),
        b'c' => c.ks(b"chain_label\"", &mut s, 1 << 2, &mut cl),
        b's' => c.ks(b"summary\"", &mut s, 1 << 3, &mut sum),
        b'h' => c.kv(
            b"handled_at_unix_ms\"",
            &mut s,
            1 << 4,
            &mut ts,
            JsonByteCursor::scan_u64_str,
        ),
        _ => None,
    })?;
    if s != REQ {
        return None;
    }
    out.push_str(r#"{"event_id":""#);
    eid?.push_inner(out);
    out.push_str(r#"","policy_id":""#);
    pid?.push_inner(out);
    out.push_str(r#"","chain_label":""#);
    cl?.push_inner(out);
    out.push_str(r#"","summary":""#);
    sum?.push_inner(out);
    out.push_str(r#"","handled_at_unix_ms":"#);
    out.push_str(ts);
    out.push('}');
    Some(())
}

/// Streaming single-buffer zero-per-event-allocation canonicalizer for pretty-printed, sorted-key,
/// or slash/standard-escaped `Vec<OvernightHandledEvent>` payloads.
fn try_canonicalize_overnight_summary_json(
    events_json: &str,
    generated_at_unix_ms: u64,
) -> Option<String> {
    const HDR_PAD: &str = "                                                                                                                                                                        ";
    let mut cur = JsonByteCursor::new(events_json);
    cur.skip_ws();
    let mut out = String::new();
    let count_usize = cur.scan_ws_array(|c, idx| {
        if idx == 0 {
            out.reserve(HDR_PAD.len().saturating_add(events_json.len()));
            out.push_str(HDR_PAD);
            out.push('[');
        } else {
            out.push(',');
        }
        canonicalize_overnight_event_into(c, &mut out)
    })?;
    cur.skip_ws();
    if !cur.is_eof() {
        return None;
    }
    if count_usize == 0 {
        let mut empty = String::with_capacity(170);
        write_overnight_summary_header(&mut empty, 0, generated_at_unix_ms);
        empty.push_str("[]}");
        return Some(empty);
    }
    out.push_str("]}");
    let count = u32::try_from(count_usize).unwrap_or(u32::MAX);
    let mut hdr = String::with_capacity(HDR_PAD.len());
    write_overnight_summary_header(&mut hdr, count, generated_at_unix_ms);
    out.replace_range(..HDR_PAD.len(), &hdr);
    Some(out)
}

const fn locale_json_token(locale: Locale) -> &'static str {
    match locale {
        Locale::EnUs => "en-US",
        Locale::DeCh => "de-CH",
        Locale::Pseudo => "pseudo",
    }
}

const fn privacy_json_token(privacy: PrivacyMode) -> &'static str {
    match privacy {
        PrivacyMode::Visible => "visible",
        PrivacyMode::Redacted => "redacted",
    }
}

fn encode_formatted_amount_json(formatted: &FormattedAmount) -> Result<String, HpmFfiError> {
    if needs_json_escape(&formatted.raw_signed)
        || needs_json_escape(&formatted.display)
        || needs_json_escape(&formatted.unit)
    {
        return serde_json::to_string(formatted).map_err(|err| HpmFfiError::from_serde(&err));
    }

    let locale_str = locale_json_token(formatted.locale);
    let privacy_str = privacy_json_token(formatted.privacy);
    // Exact upper bound: 76 static JSON bytes + up to 3 decimal digits + field byte lengths.
    let cap = 79usize
        .saturating_add(formatted.raw_signed.len())
        .saturating_add(formatted.display.len())
        .saturating_add(formatted.unit.len())
        .saturating_add(locale_str.len())
        .saturating_add(privacy_str.len());
    let mut out = String::with_capacity(cap);
    out.push_str(r#"{"raw_signed":""#);
    out.push_str(&formatted.raw_signed);
    out.push_str(r#"","display":""#);
    out.push_str(&formatted.display);
    out.push_str(r#"","unit":""#);
    out.push_str(&formatted.unit);
    out.push_str(r#"","decimals":"#);
    push_u64(&mut out, u64::from(formatted.decimals));
    out.push_str(r#","locale":""#);
    out.push_str(locale_str);
    out.push_str(r#"","privacy":""#);
    out.push_str(privacy_str);
    out.push_str(r#""}"#);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn try_validate_compact_watch_snapshot_v1(snapshot_json: &str) -> Option<(usize, usize)> {
        if snapshot_json.contains('\\') {
            return None;
        }
        let (start, end, _) = scan_compact_watch_snapshot_v1(snapshot_json)?;
        Some((start, end))
    }

    fn try_stream_overnight_summary_json(
        events_json: &str,
        generated_at_unix_ms: u64,
    ) -> Option<String> {
        if events_json.contains('\\') {
            return None;
        }
        try_stream_overnight_summary_any_compact(events_json, generated_at_unix_ms)
    }

    #[test]
    fn enum_fast_path_parsers_match_serde_json_on_canonical_escaped_and_invalid_inputs() {
        let locale_cases: [(&str, Option<Locale>); 8] = [
            (r#""en-US""#, Some(Locale::EnUs)),
            (r#"  "de-CH"  "#, Some(Locale::DeCh)),
            ("\t\"pseudo\"\n", Some(Locale::Pseudo)),
            (r#""en\u002dUS""#, Some(Locale::EnUs)),
            (r#""fr-FR""#, None),
            ("en-US", None),
            ("", None),
            ("null", None),
        ];
        for (raw, expected) in locale_cases {
            let fast = parse_locale_json(raw);
            let reference =
                serde_json::from_str::<Locale>(raw).map_err(|err| HpmFfiError::from_serde(&err));
            assert_eq!(fast.as_ref().ok().copied(), expected);
            assert_eq!(fast, reference, "locale parity mismatch for {raw:?}");
        }

        // Non-JSON Unicode whitespace (NBSP) must reject identically to serde_json.
        if let Some(nbsp) = char::from_u32(0x00A0) {
            let nbsp_locale = format!(r#"{nbsp}"en-US""#);
            let fast = parse_locale_json(&nbsp_locale);
            let reference = serde_json::from_str::<Locale>(&nbsp_locale)
                .map_err(|err| HpmFfiError::from_serde(&err));
            assert!(fast.is_err());
            assert_eq!(fast, reference);
        }

        let sign_cases: [(&str, Option<SignDisplay>); 5] = [
            (r#""standard""#, Some(SignDisplay::Standard)),
            (r#" "explicit_plus" "#, Some(SignDisplay::ExplicitPlus)),
            (r#""explicit\u005fplus""#, Some(SignDisplay::ExplicitPlus)),
            (r#""always""#, None),
            ("123", None),
        ];
        for (raw, expected) in sign_cases {
            let fast = parse_sign_display_json(raw);
            let reference = serde_json::from_str::<SignDisplay>(raw)
                .map_err(|err| HpmFfiError::from_serde(&err));
            assert_eq!(fast.as_ref().ok().copied(), expected);
            assert_eq!(fast, reference, "sign parity mismatch for {raw:?}");
        }

        let privacy_cases: [(&str, Option<PrivacyMode>); 5] = [
            (r#""visible""#, Some(PrivacyMode::Visible)),
            (r#""redacted""#, Some(PrivacyMode::Redacted)),
            (r#""vis\u0069ble""#, Some(PrivacyMode::Visible)),
            (r#""hidden""#, None),
            ("true", None),
        ];
        for (raw, expected) in privacy_cases {
            let fast = parse_privacy_mode_json(raw);
            let reference = serde_json::from_str::<PrivacyMode>(raw)
                .map_err(|err| HpmFfiError::from_serde(&err));
            assert_eq!(fast.as_ref().ok().copied(), expected);
            assert_eq!(fast, reference, "privacy parity mismatch for {raw:?}");
        }

        let stage_cases: [(&str, Option<HeartbeatSilenceStage>); 5] = [
            (r#""ten_minutes""#, Some(HeartbeatSilenceStage::TenMinutes)),
            (
                r#""twenty_four_hours""#,
                Some(HeartbeatSilenceStage::TwentyFourHours),
            ),
            (
                r#""ten\u005fminutes""#,
                Some(HeartbeatSilenceStage::TenMinutes),
            ),
            (r#""one_hour""#, None),
            ("{}", None),
        ];
        for (raw, expected) in stage_cases {
            let fast = parse_heartbeat_stage_json(raw);
            let reference = serde_json::from_str::<HeartbeatSilenceStage>(raw)
                .map_err(|err| HpmFfiError::from_serde(&err));
            assert_eq!(fast.as_ref().ok().copied(), expected);
            assert_eq!(
                fast, reference,
                "heartbeat stage parity mismatch for {raw:?}"
            );
        }
    }

    #[test]
    fn formatted_amount_json_matches_serde_json_byte_for_byte_across_locales_and_escapes() {
        let amounts: [(&str, i128); 4] = [
            ("-1234567890123", -1_234_567_890_123),
            ("0", 0),
            ("42", 42),
            ("987654321000000000000", 987_654_321_000_000_000_000),
        ];
        let units = ["USDC", "ETH", "", r#"W"ETH"#, r"A\B", "line\nunit"];
        let locales = [
            (r#""en-US""#, Locale::EnUs),
            (r#""de-CH""#, Locale::DeCh),
            (r#""pseudo""#, Locale::Pseudo),
        ];
        let signs = [
            (r#""standard""#, SignDisplay::Standard),
            (r#""explicit_plus""#, SignDisplay::ExplicitPlus),
        ];
        let privacies = [
            (r#""visible""#, PrivacyMode::Visible),
            (r#""redacted""#, PrivacyMode::Redacted),
        ];

        for &(raw_str, raw_val) in &amounts {
            for &unit in &units {
                for &(loc_json, loc) in &locales {
                    for &(sign_json, sign) in &signs {
                        for &(priv_json, priv_mode) in &privacies {
                            let fast_json = format_monetary_amount_json(
                                String::from(raw_str),
                                6,
                                2,
                                String::from(unit),
                                String::from(loc_json),
                                String::from(sign_json),
                                String::from(priv_json),
                            );
                            let formatted = format_amount_i128(
                                raw_val,
                                AmountFormatSpec {
                                    raw_decimals: 6,
                                    display_decimals: 2,
                                    locale: loc,
                                    sign,
                                    privacy: priv_mode,
                                    rounding: TruncateMode::TowardZero,
                                    unit,
                                },
                            );
                            let serde_ref = serde_json::to_string(&formatted)
                                .map_err(|err| HpmFfiError::from_serde(&err));
                            assert!(fast_json.is_ok());
                            assert_eq!(
                                fast_json, serde_ref,
                                "FormattedAmount JSON mismatch for raw={raw_str} unit={unit:?} loc={loc_json}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn evaluate_pipeline_heartbeat_json_fast_path_matches_all_stages() {
        let base_ms = 1_700_000_000_000_u64;
        for prior in [
            None,
            Some(String::new()),
            Some(String::from("null")),
            Some(String::from(r#""ten_minutes""#)),
            Some(String::from(r#""twenty_four_hours""#)),
        ] {
            let res =
                evaluate_pipeline_heartbeat_json(base_ms, base_ms.saturating_add(900_000), prior);
            assert!(matches!(res, Ok(ref s) if s.starts_with('{') && s.ends_with('}')));
        }
        let bad = evaluate_pipeline_heartbeat_json(
            base_ms,
            base_ms.saturating_add(900_000),
            Some(String::from(r#""bogus_stage""#)),
        );
        assert!(bad.is_err());
    }

    #[test]
    fn classify_saga_horizon_and_heartbeat_encoders_match_serde_json_byte_for_byte() {
        let saga_inputs: [(u64, u64, u64); 5] = [
            (1_700_000_000_000, 1_700_003_600_000, 600),
            (1_700_000_000_000, 1_700_030_000_000, 120),
            (1_700_000_000_000, 1_700_010_000_000, 20_000),
            (1_700_000_000_000, 1_700_001_000_000, 604_800),
            (0, u64::MAX, 86_401),
        ];
        for (started, now, eta) in saga_inputs {
            let fast = classify_saga_horizon_json(started, now, eta);
            let reference =
                serde_json::to_string(&classify_live_activity_horizon(started, now, eta))
                    .map_err(|err| HpmFfiError::from_serde(&err));
            assert_eq!(fast, reference);
        }
        // Escape fallback parity on custom `park_reason` containing quote/slash/control bytes.
        let escaped_horizon = LiveActivityHorizon::ParkBeforeCutoff {
            park_at_unix_ms: u64::MAX,
            park_reason: String::from("quoted \"reason\" \\ line\nbreak"),
        };
        assert_eq!(
            encode_live_activity_horizon_json(&escaped_horizon),
            serde_json::to_string(&escaped_horizon).map_err(|err| HpmFfiError::from_serde(&err))
        );

        let hb_inputs: [(u64, u64, Option<&str>, Option<HeartbeatSilenceStage>); 6] = [
            (1_700_000_000_000, 1_700_000_120_000, None, None),
            (1_700_000_000_000, 1_700_000_900_000, Some(""), None),
            (1_700_000_000_000, 1_700_000_900_000, Some("null"), None),
            (
                1_700_000_000_000,
                1_700_000_900_000,
                Some(r#""ten_minutes""#),
                Some(HeartbeatSilenceStage::TenMinutes),
            ),
            (
                1_700_000_000_000,
                1_700_090_000_000,
                Some(r#""ten_minutes""#),
                Some(HeartbeatSilenceStage::TenMinutes),
            ),
            (
                1_700_000_000_000,
                1_700_090_000_000,
                Some(r#""twenty_four_hours""#),
                Some(HeartbeatSilenceStage::TwentyFourHours),
            ),
        ];
        for (last, now, prior_raw, prior_typed) in hb_inputs {
            let fast = evaluate_pipeline_heartbeat_json(last, now, prior_raw.map(String::from));
            let reference =
                serde_json::to_string(&evaluate_pipeline_heartbeat(last, now, prior_typed))
                    .map_err(|err| HpmFfiError::from_serde(&err));
            assert_eq!(fast, reference);
        }
        let escaped_status = HeartbeatStatus::EmitAlert {
            label: String::from("Alert \"escaped\" \\ \t tab"),
            silence_secs: u64::MAX,
            stage: HeartbeatSilenceStage::TwentyFourHours,
        };
        assert_eq!(
            encode_heartbeat_status_json(&escaped_status),
            serde_json::to_string(&escaped_status).map_err(|err| HpmFfiError::from_serde(&err))
        );
    }

    #[test]
    fn overnight_summary_fast_path_and_fallbacks_match_serde_json_byte_for_byte() {
        let reference_overnight = |raw: &str, gen_ms: u64| -> Result<String, HpmFfiError> {
            let events: Vec<OvernightHandledEvent> =
                serde_json::from_str(raw).map_err(|err| HpmFfiError::from_serde(&err))?;
            let summary = OvernightSummary::from_events(events, gen_ms);
            serde_json::to_string(&summary).map_err(|err| HpmFfiError::from_serde(&err))
        };

        // 1. Compact canonical fast-path cases (0, 1, 2, 8 events, whitespace around empty array,
        //    0 / u64::MAX timestamps, multi-byte UTF-8 and DEL 0x7F).
        let compact_1 = r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"Handled 100% cleanly — €50","handled_at_unix_ms":0}]"#;
        let del = char::from(0x7F);
        let compact_max = format!(
            r#"[{{"event_id":"evt-0","policy_id":"pol-max","chain_label":"OP Mainnet","summary":"Boundary DEL {del} and UTF-8 🚀 ok","handled_at_unix_ms":18446744073709551615}},{{"event_id":"evt-1","policy_id":"pol-2","chain_label":"Ethereum","summary":"Second event","handled_at_unix_ms":1700000060000}}]"#
        );
        for (raw, gen_ms) in [
            ("[]", 0),
            ("  [ \n\t ] \r\n", 1_700_028_800_000),
            (compact_1, 1_700_028_800_000),
            (compact_max.as_str(), u64::MAX),
        ] {
            assert!(
                try_stream_overnight_summary_json(raw, gen_ms).is_some(),
                "expected compact fast path for {raw:?}"
            );
            assert_eq!(
                overnight_summary_json(String::from(raw), gen_ms),
                reference_overnight(raw, gen_ms),
                "fast-path mismatch for {raw:?}"
            );
        }

        // 2. Valid non-compact / escaped / reordered / extra-field payloads MUST fall back cleanly
        //    to serde_json and return byte-identical JSON.
        let fallback_valid = [
            r#"[ {"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":1} ]"#,
            r#"[{"policy_id":"p1","event_id":"e1","chain_label":"Base","summary":"reordered","handled_at_unix_ms":2}]"#,
            r#"[{"event_id":"e\"1","policy_id":"p\\1","chain_label":"Base","summary":"line\nbreak","handled_at_unix_ms":3}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"extra","handled_at_unix_ms":4,"extra":true}]"#,
        ];
        for raw in fallback_valid {
            assert!(
                try_stream_overnight_summary_json(raw, 1_700_028_800_000).is_none(),
                "expected serde_json fallback for non-canonical valid input {raw:?}"
            );
            assert_eq!(
                overnight_summary_json(String::from(raw), 1_700_028_800_000),
                reference_overnight(raw, 1_700_028_800_000),
                "fallback valid mismatch for {raw:?}"
            );
        }

        // 3. Malformed / invalid inputs MUST bypass fast path and return identical serde_json errors.
        let invalid_cases = [
            "",
            "{}",
            "[] trailing",
            "[{}]",
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":01}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":00}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":18446744073709551616}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":1.0}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":1e2}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":-1}]"#,
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"ok","handled_at_unix_ms":1},]"#,
            "[{\"event_id\":\"e1\",\"policy_id\":\"p1\",\"chain_label\":\"Base\",\"summary\":\"raw\nnewline\",\"handled_at_unix_ms\":1}]",
            "[{\"event_id\":\"e1\",\"policy_id\":\"p1\",\"chain_label\":\"Base\",\"summary\":\"raw\0nul\",\"handled_at_unix_ms\":1}]",
            r#"[{"event_id":"e1","policy_id":"p1","chain_label":"Base","summary":"missing ts"}]"#,
        ];
        for raw in invalid_cases {
            assert!(
                try_stream_overnight_summary_json(raw, 1_700_028_800_000).is_none(),
                "fast path MUST reject invalid input {raw:?}"
            );
            let fast_err = overnight_summary_json(String::from(raw), 1_700_028_800_000);
            let ref_err = reference_overnight(raw, 1_700_028_800_000);
            assert!(fast_err.is_err());
            assert_eq!(fast_err, ref_err, "error parity mismatch for {raw:?}");
        }
    }

    #[test]
    fn swar_json_special_scanner_detects_every_byte_position_and_control_char() {
        for pos in 0usize..19 {
            for special in [0x00u8, 0x09, 0x0A, 0x0D, 0x1F, b'"', b'\\'] {
                let mut buf = vec![b'a'; 20];
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = special;
                }
                assert_eq!(
                    find_json_str_special(&buf),
                    Some(pos),
                    "missed special byte {special:#04x} at offset {pos}"
                );
            }
        }
        // Plain printable ASCII + high UTF-8 bytes must return None.
        let clean = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ !#$%&'()*+,-./:;<=>?@[]^_`{|}~€🚀";
        assert_eq!(find_json_str_special(clean.as_bytes()), None);
    }

    fn reference_watch_snapshot_encode(raw: &str) -> Result<Vec<u8>, HpmFfiError> {
        let snapshot: WatchSnapshotV1 =
            serde_json::from_str(raw).map_err(|err| HpmFfiError::from_serde(&err))?;
        let bytes = snapshot.encode_json_strict()?;
        if bytes.len() > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(HpmFfiError::WatchSnapshotTooLarge {
                actual_bytes: usize_to_u64(bytes.len()),
                max_bytes: usize_to_u64(WATCH_SNAPSHOT_MAX_BYTES),
            });
        }
        Ok(bytes)
    }

    fn sample_watch_snapshot(alert_count: usize, saga_count: usize) -> WatchSnapshotV1 {
        let del = char::from(0x7F);
        let alerts = (0..alert_count)
            .map(|idx| hpm_app_core::WatchAlertSummary {
                event_id: format!("evt-{idx}"),
                chain_label: String::from(if idx % 2 == 0 { "Base" } else { "Ethereum" }),
                trigger_kind: format!("HF drop #{idx} ({del})"),
                severity: u8::try_from(idx % 4).unwrap_or(0),
                avoided_loss_bps: (idx % 2 == 0).then_some(420),
                acknowledged: idx % 2 == 1,
            })
            .collect();
        let sagas = (0..saga_count)
            .map(|idx| hpm_app_core::WatchSagaSummary {
                saga_id_short: format!("ab12c{idx}"),
                route_label: String::from("ETH → Base · USDC"),
                phase_index: u8::try_from(idx % 5).unwrap_or(0),
                phase_label: String::from("Bridge Transit"),
                eta_secs: 180u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
                confirmations_text: String::from("4/6"),
            })
            .collect();
        WatchSnapshotV1 {
            schema_version: if alert_count == 0 { u16::MAX } else { 1 },
            generated_at_unix_ms: 1_700_000_000_000,
            stale_after_unix_ms: if saga_count == 0 {
                u64::MAX
            } else {
                1_700_000_300_000
            },
            privacy_redacted: alert_count == 0,
            base_currency: String::from("USDC"),
            net_realizable_display: String::from("124,810.42"),
            delta_24h_display: String::from("+1,420.10"),
            exit_gap_bps: if alert_count == 0 { u32::MAX } else { 42 },
            min_health_factor_bps: (alert_count > 0).then_some(21_400),
            sentinel_severity: if alert_count == 0 { u8::MAX } else { 2 },
            sentinel_summary: String::from("All positions nominal — €0 risk"),
            active_alerts: alerts,
            active_sagas: sagas,
            active_signing_digest_tail: (saga_count > 0).then(|| String::from("9f0a1b")),
            pause_capability_nonce: (alert_count > 0).then_some(u64::MAX),
        }
    }

    #[test]
    fn watch_snapshot_fast_path_and_fallbacks_match_serde_json_byte_for_byte() {
        // 1. Compact canonical fast-path cases (empty arrays, populated alerts/sagas, max ints,
        //    outer RFC 8259 whitespace, None/Some optionals, UTF-8 + DEL).
        let snap_empty = sample_watch_snapshot(0, 0);
        let snap_full = sample_watch_snapshot(4, 3);
        let empty_json = String::from_utf8(snap_empty.encode_json_strict().unwrap_or_default())
            .unwrap_or_default();
        let full_json = String::from_utf8(snap_full.encode_json_strict().unwrap_or_default())
            .unwrap_or_default();
        let padded_full = format!(" \n\t {full_json}\r\n ");
        for raw in [
            empty_json.as_str(),
            full_json.as_str(),
            padded_full.as_str(),
        ] {
            assert!(
                try_validate_compact_watch_snapshot_v1(raw).is_some(),
                "expected compact fast path for watch snapshot"
            );
            assert_eq!(
                encode_watch_snapshot_v1_strict(String::from(raw)),
                reference_watch_snapshot_encode(raw)
            );
        }

        // 2. Oversized (> 16 KiB) VALID compact canonical payload hits fast path and returns
        //    identical WatchSnapshotTooLarge; > 16 KiB MALFORMED payload falls back to Serialization.
        let mut oversized = sample_watch_snapshot(1, 1);
        oversized.sentinel_summary = "x".repeat(WATCH_SNAPSHOT_MAX_BYTES);
        let oversized_json = serde_json::to_string(&oversized).unwrap_or_default();
        assert!(try_validate_compact_watch_snapshot_v1(&oversized_json).is_some());
        let over_fast = encode_watch_snapshot_v1_strict(oversized_json.clone());
        let over_ref = reference_watch_snapshot_encode(&oversized_json);
        assert!(matches!(
            over_fast,
            Err(HpmFfiError::WatchSnapshotTooLarge { .. })
        ));
        assert_eq!(over_fast, over_ref);

        let oversized_malformed = format!("{oversized_json} trailing");
        assert!(try_validate_compact_watch_snapshot_v1(&oversized_malformed).is_none());
        let bad_over_fast = encode_watch_snapshot_v1_strict(oversized_malformed.clone());
        let bad_over_ref = reference_watch_snapshot_encode(&oversized_malformed);
        assert!(matches!(
            bad_over_fast,
            Err(HpmFfiError::Serialization { .. })
        ));
        assert_eq!(bad_over_fast, bad_over_ref);

        // 3. Valid non-canonical payloads (escaped strings, pretty-printed, reordered keys) MUST
        //    bypass fast path and return byte-identical JSON via serde_json fallback.
        let mut escaped = sample_watch_snapshot(1, 1);
        escaped.sentinel_summary = String::from("quoted \"warn\" \\ line\nbreak");
        let escaped_json = serde_json::to_string(&escaped).unwrap_or_default();
        let pretty_json = serde_json::to_string_pretty(&snap_full).unwrap_or_default();
        for raw in [escaped_json.as_str(), pretty_json.as_str()] {
            assert!(try_validate_compact_watch_snapshot_v1(raw).is_none());
            assert_eq!(
                encode_watch_snapshot_v1_strict(String::from(raw)),
                reference_watch_snapshot_encode(raw)
            );
        }

        // 4. Non-JSON whitespace (NBSP) and integer/syntax errors match serde_json identically.
        let mut invalid_cases = vec![
            String::new(),
            String::from("{}"),
            full_json.replace(r#""schema_version":1"#, r#""schema_version":65536"#),
            full_json.replace(r#""sentinel_severity":2"#, r#""sentinel_severity":256"#),
            full_json.replace(r#""exit_gap_bps":42"#, r#""exit_gap_bps":4294967296"#),
            full_json.replace(r#""exit_gap_bps":42"#, r#""exit_gap_bps":042"#),
            full_json.replace(r#""exit_gap_bps":42"#, r#""exit_gap_bps":42.0"#),
            full_json.replace(r#""privacy_redacted":false"#, r#""privacy_redacted":1"#),
            format!("{full_json} extra"),
        ];
        if let Some(nbsp) = char::from_u32(0x00A0) {
            invalid_cases.push(format!("{nbsp}{full_json}"));
        }
        for raw in &invalid_cases {
            assert!(
                try_validate_compact_watch_snapshot_v1(raw).is_none(),
                "fast path MUST reject invalid watch snapshot {raw:?}"
            );
            let fast = encode_watch_snapshot_v1_strict(raw.clone());
            let reference = reference_watch_snapshot_encode(raw);
            assert!(fast.is_err());
            assert_eq!(fast, reference, "error parity mismatch for {raw:?}");
        }
    }

    #[test]
    fn validate_zero_pii_push_json_fast_path_and_fallbacks_match_serde_json_byte_for_byte() {
        let reference_push = |raw: &str| -> Result<String, HpmFfiError> {
            let envelope = validate_zero_pii_json(raw)?;
            serde_json::to_string(&envelope).map_err(|err| HpmFfiError::from_serde(&err))
        };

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

        // 1. Canonical compact pass-through across all 4 topics x 5 tiers x optional title.
        for topic_kind in topics {
            for tier in tiers {
                for title_generic in [None, Some(String::from("Sentinel shield engaged"))] {
                    let env = ZeroPiiPushEnvelope {
                        notification_id: String::from("01937a9c-0001-7000-8000-000000000001"),
                        topic_kind,
                        tier,
                        collapse_id: String::from("hpm-saga-42"),
                        ciphertext_b64: String::from("SGVsbG8gR2xhY2llcg=="),
                        title_generic,
                    };
                    let canonical = serde_json::to_string(&env).unwrap_or_default();
                    let fast = validate_zero_pii_push_json(canonical.clone());
                    let reference = reference_push(&canonical);
                    assert_eq!(fast, Ok(canonical));
                    assert_eq!(fast, reference);
                }
            }
        }

        // 2. Non-canonical inputs (pretty-printed, reordered keys, explicit `"title_generic":null`,
        //    escaped characters in title_generic) produce byte-identical canonical JSON.
        let non_canonical_cases = [
            r#"{ "tier": "active", "topic_kind": "saga", "notification_id": "n-1", "collapse_id": "c-1", "ciphertext_b64": "SGVsbG8=", "title_generic": null }"#,
            r#"{"notification_id":"n-2","topic_kind":"sentinel","tier":"critical_shield","collapse_id":"c-2","ciphertext_b64":"SGVsbG8=","title_generic":"Alert \"quoted\" \\ line\nbreak"}"#,
            r#"{
                "notification_id": "n-3",
                "topic_kind": "signing",
                "tier": "time_sensitive",
                "collapse_id": "c-3",
                "ciphertext_b64": "SGVsbG8=",
                "title_generic": "Signature requested"
            }"#,
        ];
        for raw in non_canonical_cases {
            let fast = validate_zero_pii_push_json(String::from(raw));
            let reference = reference_push(raw);
            assert!(fast.is_ok(), "expected ok for {raw:?}");
            assert_eq!(fast, reference, "parity mismatch for {raw:?}");
        }

        // 3. Zero-PII violations and malformed JSON fail identically.
        let pii_and_bad = [
            r#"{"notification_id":"n-4","topic_kind":"sentinel","tier":"active","collapse_id":"c-4","ciphertext_b64":"SGVsbG8=","title_generic":"Transferred 500 USDC"}"#,
            r#"{"notification_id":"n-5","topic_kind":"sentinel","tier":"active","collapse_id":"c-5","ciphertext_b64":"not!!!base64"}"#,
            "{bad",
        ];
        for raw in pii_and_bad {
            let fast = validate_zero_pii_push_json(String::from(raw));
            let reference = reference_push(raw);
            assert!(fast.is_err());
            assert_eq!(fast, reference);
        }
    }

    #[test]
    fn streaming_overnight_canonicalizer_matches_serde_json_on_swift_pretty_and_escaped_inputs() {
        let reference_overnight = |raw: &str, gen_ms: u64| -> Result<String, HpmFfiError> {
            let events: Vec<OvernightHandledEvent> =
                serde_json::from_str(raw).map_err(|err| HpmFfiError::from_serde(&err))?;
            let summary = OvernightSummary::from_events(events, gen_ms);
            serde_json::to_string(&summary).map_err(|err| HpmFfiError::from_serde(&err))
        };

        let events = vec![
            OvernightHandledEvent {
                event_id: String::from("evt-001"),
                policy_id: String::from("pol/aave\\v3"),
                chain_label: String::from("Base"),
                summary: String::from("Rebalanced \"ETH/USDC\" 4/6\nnext\tline\\ok"),
                handled_at_unix_ms: 1_700_000_000_000,
            },
            OvernightHandledEvent {
                event_id: String::from("evt-002"),
                policy_id: String::from("pol-2"),
                chain_label: String::from("ETH"),
                summary: String::from("Slash after backslash \\/ literal"),
                handled_at_unix_ms: u64::MAX,
            },
        ];
        let pretty_ov = serde_json::to_string_pretty(&events).unwrap_or_default();
        let swift_slash_ov = r#"[
          {
            "chain_label": "Base",
            "event_id": "evt-001",
            "handled_at_unix_ms": 1700000000000,
            "policy_id": "pol\/aave\\v3",
            "summary": "Rebalanced \"ETH\/USDC\" 4\/6\nnext\tline\\ok"
          },
          {
            "summary": "Slash after backslash \\\/ literal",
            "policy_id": "pol-2",
            "handled_at_unix_ms": 18446744073709551615,
            "event_id": "evt-002",
            "chain_label": "ETH"
          }
        ]"#;
        for raw in [pretty_ov.as_str(), swift_slash_ov] {
            assert!(
                try_canonicalize_overnight_summary_json(raw, 1_700_028_800_000).is_some(),
                "expected streaming canonicalizer hit for {raw:?}"
            );
            assert_eq!(
                overnight_summary_json(String::from(raw), 1_700_028_800_000),
                reference_overnight(raw, 1_700_028_800_000)
            );
        }
        let ov_fallbacks = [
            r#"[{"event_id":"e1","event_id":"e2","policy_id":"p","chain_label":"B","summary":"s","handled_at_unix_ms":1}]"#,
            r#"[{"event_id":"e1","policy_id":"p","chain_label":"B","summary":"s","handled_at_unix_ms":1,"extra":42}]"#,
            r#"[{"event_id":"e1","policy_id":"p","chain_label":"B","summary":"s","handled_at_unix_ms":1,}]"#,
        ];
        for raw in ov_fallbacks {
            assert!(try_canonicalize_overnight_summary_json(raw, 100).is_none());
            assert_eq!(
                overnight_summary_json(String::from(raw), 100),
                reference_overnight(raw, 100)
            );
        }
    }

    #[test]
    fn streaming_watch_snapshot_canonicalizer_matches_serde_json_on_swift_pretty_and_edge_inputs() {
        let snap = sample_watch_snapshot(4, 3);
        let compact_ws = serde_json::to_string(&snap).unwrap_or_default();
        let pretty_ws = serde_json::to_string_pretty(&snap).unwrap_or_default();
        let swift_slash_ws = compact_ws.replace("4/6", r"4\/6");
        let sorted_val: serde_json::Value = serde_json::from_str(&compact_ws).unwrap_or_default();
        let sorted_ws = serde_json::to_string(&sorted_val).unwrap_or_default();
        let omitted_opts_ws = r#"{
            "active_alerts": [
                {"acknowledged": true, "chain_label": "Base", "event_id": "e1", "severity": 1, "trigger_kind": "HF\/dip"}
            ],
            "active_sagas": [],
            "base_currency": "USDC",
            "delta_24h_display": "+0.00",
            "exit_gap_bps": 12,
            "generated_at_unix_ms": 1700000000000,
            "net_realizable_display": "100.00",
            "privacy_redacted": true,
            "schema_version": 1,
            "sentinel_severity": 0,
            "sentinel_summary": "Nominal \\\/ ok",
            "stale_after_unix_ms": 1700000300000
        }"#;
        for raw in [
            pretty_ws.as_str(),
            swift_slash_ws.as_str(),
            sorted_ws.as_str(),
            omitted_opts_ws,
        ] {
            assert!(
                try_canonicalize_watch_snapshot_v1(raw).is_some(),
                "expected watch streaming canonicalizer hit"
            );
            assert_eq!(
                encode_watch_snapshot_v1_strict(String::from(raw)),
                reference_watch_snapshot_encode(raw)
            );
        }

        // Oversized valid pretty-printed payload hits WatchSnapshotTooLarge with exact byte count!
        let mut oversized = sample_watch_snapshot(1, 1);
        oversized.sentinel_summary = "a/b".repeat(WATCH_SNAPSHOT_MAX_BYTES / 2);
        let oversized_swift = serde_json::to_string_pretty(&oversized)
            .unwrap_or_default()
            .replace('/', r"\/");
        assert!(
            try_canonicalize_watch_snapshot_v1(&oversized_swift)
                .is_some_and(|bytes| bytes.len() > WATCH_SNAPSHOT_MAX_BYTES)
        );
        assert_eq!(
            encode_watch_snapshot_v1_strict(oversized_swift.clone()),
            reference_watch_snapshot_encode(&oversized_swift)
        );
    }
}
