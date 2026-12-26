//! Top-level exported `UniFFI` helper functions wrapping `hpm_app_core` modules with zero logic.

use std::fmt::Write as _;
use std::sync::Arc;

use hpm_app_core::{
    AmountFormatSpec, FormattedAmount, HeartbeatSilenceStage, LinkSharedKey, Locale,
    OvernightHandledEvent, OvernightSummary, PrivacyMode, SignDisplay, SigningHandoffPayload,
    TruncateMode, WATCH_SNAPSHOT_MAX_BYTES, WatchSnapshotV1, analyze_hcl_offline,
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
    let snapshot: WatchSnapshotV1 =
        serde_json::from_str(&snapshot_json).map_err(|err| HpmFfiError::from_serde(&err))?;
    let bytes = snapshot.encode_json_strict()?;
    if bytes.len() > WATCH_SNAPSHOT_MAX_BYTES {
        return Err(HpmFfiError::WatchSnapshotTooLarge {
            actual_bytes: usize_to_u64(bytes.len()),
            max_bytes: usize_to_u64(WATCH_SNAPSHOT_MAX_BYTES),
        });
    }
    Ok(bytes)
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
    serde_json::to_string(&envelope).map_err(|err| HpmFfiError::from_serde(&err))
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
    serde_json::to_string(&horizon).map_err(|err| HpmFfiError::from_serde(&err))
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
    serde_json::to_string(&status).map_err(|err| HpmFfiError::from_serde(&err))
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

fn needs_json_escape(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\')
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
    let _ = write!(out, "{}", formatted.decimals);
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
}
