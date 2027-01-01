//! Strict RFC 9457 `application/problem+json` error envelopes with canonical `HPM-*` error codes,
//! zero-custody (`INV-CLI-06`) secret-field rejection, and telemetry secret redaction
//! (`SPEC-09 §4.2`).

use std::borrow::Cow;
use std::fmt;

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hpm_domain::{DiagCode, Diagnostic, SCHEMA_VERSION};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Canonical RFC 9457 media type for all 4xx/5xx API error responses.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Forbidden secret-bearing field names strictly rejected on `POST /v1/execute` (`INV-CLI-06`).
const FORBIDDEN_CUSTODY_FIELDS: [&str; 17] = [
    "private_key",
    "privatekey",
    "priv_key",
    "privkey",
    "secret_key",
    "secretkey",
    "mnemonic",
    "seed_phrase",
    "seedphrase",
    "seed",
    "passphrase",
    "password",
    "keystore",
    "keystore_json",
    "raw_key",
    "wallet_secret",
    "signing_key",
];

/// Structured RFC 9457 `application/problem+json` error envelope (`SPEC-09 §4.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetailsDto {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Problem type URI referencing the canonical `HPM-*` diagnostic code.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Specific human-readable explanation (redacted of any secret-like hex strings).
    pub detail: String,
    /// Request URI path that produced this error.
    pub instance: String,
    /// Canonical `HPM-*` diagnostic/error code (e.g., `"HPM-E5010"`).
    pub code: String,
    /// Underlying `hpm_domain::DiagCode` string (e.g., `"E5010"`).
    pub diag_code: String,
    /// W3C trace ID propagated from `traceparent` or minted per request.
    pub trace_id: String,
    /// Structured compiler, planner, or risk-guard diagnostics associated with this error.
    pub diagnostics: Vec<crate::dto::DiagnosticDto>,
}

/// Typed API error mapped deterministically to RFC 9457 `application/problem+json` responses.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiError {
    /// Malformed request payload, missing field, or invalid parameter.
    #[error("bad request [{diag_code}]: {detail}")]
    BadRequest {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Short title.
        title: &'static str,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Missing or invalid `X-HPM-Session` authentication header (`401 Unauthorized`).
    #[error("unauthorized [{diag_code}]: {detail}")]
    Unauthorized {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Short title.
        title: &'static str,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Forbidden request rejected by origin or authorization policy (`403 Forbidden`).
    #[error("forbidden [{diag_code}]: {detail}")]
    Forbidden {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Short title.
        title: &'static str,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Request body exceeded configured `max_body_bytes` cap (`413 Payload Too Large`).
    #[error("payload too large (max {max_bytes} bytes)")]
    PayloadTooLarge {
        /// Maximum allowed bytes.
        max_bytes: usize,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Request `Content-Type` header is missing or not a supported JSON media type
    /// (`415 Unsupported Media Type`).
    #[error("unsupported media type: {detail}")]
    UnsupportedMediaType {
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Strict `INV-CLI-06` violation: caller submitted forbidden private key, mnemonic, or keystore
    /// material over HTTP! Never logs or echoes raw secret field names or values.
    #[error("zero-custody violation: HPM-CUSTODY-REJECTED")]
    ZeroCustodyViolation {
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Unverified offline-witness or unverified-guard simulation rejected from `POST /v1/execute`
    /// (`422 Unprocessable Entity`, `code: "HPM-SIM-UNVERIFIED"`).
    #[error("simulation unverified: {detail}")]
    SimulationUnverified {
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Requested resource (plan, simulation, saga, protocol) was not found.
    #[error("not found: {detail}")]
    NotFound {
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Domain, compilation, risk-mandate, or simulation validation failure (`422 Unprocessable Entity`).
    #[error("unprocessable [{diag_code}]: {detail}")]
    Unprocessable {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Short title.
        title: &'static str,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
        /// Structured diagnostics.
        diagnostics: Vec<Diagnostic>,
    },
    /// Approval digest, execution ID, or simulation certificate validation failed (`409 Conflict` / `422`).
    #[error("approval gate rejected [{diag_code}]: {detail}")]
    ApprovalRejected {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Short title.
        title: &'static str,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Upstream `erpc` or required durable store unavailable (`503 Service Unavailable`).
    #[error("service unavailable [{diag_code}]: {detail}")]
    ServiceUnavailable {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Short title.
        title: &'static str,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Request exceeded configured unary timeout (`504 Gateway Timeout`).
    #[error("request timed out after {timeout_secs}s")]
    RequestTimeout {
        /// Configured timeout seconds.
        timeout_secs: u64,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
    /// Internal runtime or serialization error (`500 Internal Server Error`).
    #[error("internal error [{diag_code}]: {detail}")]
    Internal {
        /// Canonical `DiagCode`.
        diag_code: DiagCode,
        /// Sanitized detail message.
        detail: String,
        /// Request path.
        instance: String,
        /// Active trace ID.
        trace_id: String,
    },
}

impl ApiError {
    /// Converts this typed error into an HTTP status code and canonical [`ProblemDetailsDto`].
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive RFC 9457 ProblemDetails mapping across all closed ApiError variants"
    )]
    #[must_use]
    pub fn into_status_and_problem(self) -> (StatusCode, ProblemDetailsDto) {
        match self {
            Self::BadRequest {
                diag_code,
                title,
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::BAD_REQUEST,
                build_problem(
                    StatusCode::BAD_REQUEST,
                    diag_code,
                    title,
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::Unauthorized {
                diag_code,
                title,
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::UNAUTHORIZED,
                build_problem(
                    StatusCode::UNAUTHORIZED,
                    diag_code,
                    title,
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::Forbidden {
                diag_code,
                title,
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::FORBIDDEN,
                build_problem(
                    StatusCode::FORBIDDEN,
                    diag_code,
                    title,
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::PayloadTooLarge {
                max_bytes,
                instance,
                trace_id,
            } => {
                let msg =
                    format!("request body exceeded maximum allowed size of {max_bytes} bytes");
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    build_problem(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        DiagCode::E1003,
                        "Payload Too Large",
                        msg.as_str(),
                        instance,
                        trace_id,
                        &[],
                    ),
                )
            }
            Self::UnsupportedMediaType {
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                build_problem(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    DiagCode::E1003,
                    "Unsupported Media Type",
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::ZeroCustodyViolation { instance, trace_id } => {
                let mut problem = build_problem(
                    StatusCode::BAD_REQUEST,
                    DiagCode::E5005,
                    "Zero Key Custody Violation (INV-CLI-06)",
                    "hpm-api strictly enforces zero key custody (HPM-CUSTODY-REJECTED) and NEVER accepts private keys, mnemonics, seeds, or keystore passphrases over HTTP. Sign unsigned EIP-1559 payloads offline, on hardware wallets, or via isolated CLI `hpm execute`.",
                    instance,
                    trace_id,
                    &[],
                );
                problem.code = String::from("HPM-CUSTODY-REJECTED");
                problem.problem_type =
                    String::from("https://hpm.local/problems/HPM-CUSTODY-REJECTED");
                (StatusCode::BAD_REQUEST, problem)
            }
            Self::SimulationUnverified {
                detail,
                instance,
                trace_id,
            } => {
                let mut problem = build_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    DiagCode::E8010,
                    "Unverified Simulation Rejected (FC-01 / FC-10)",
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                );
                problem.code = String::from("HPM-SIM-UNVERIFIED");
                problem.problem_type =
                    String::from("https://hpm.local/problems/HPM-SIM-UNVERIFIED");
                (StatusCode::UNPROCESSABLE_ENTITY, problem)
            }
            Self::NotFound {
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::NOT_FOUND,
                build_problem(
                    StatusCode::NOT_FOUND,
                    DiagCode::E8001,
                    "Resource Not Found",
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::Unprocessable {
                diag_code,
                title,
                detail,
                instance,
                trace_id,
                diagnostics,
            } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                build_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    diag_code,
                    title,
                    detail.as_str(),
                    instance,
                    trace_id,
                    &diagnostics,
                ),
            ),
            Self::ApprovalRejected {
                diag_code,
                title,
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                build_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    diag_code,
                    title,
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::ServiceUnavailable {
                diag_code,
                title,
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::SERVICE_UNAVAILABLE,
                build_problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    diag_code,
                    title,
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
            Self::RequestTimeout {
                timeout_secs,
                instance,
                trace_id,
            } => {
                let msg = format!("request exceeded configured timeout of {timeout_secs}s");
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    build_problem(
                        StatusCode::GATEWAY_TIMEOUT,
                        DiagCode::E6002,
                        "Request Timed Out",
                        msg.as_str(),
                        instance,
                        trace_id,
                        &[],
                    ),
                )
            }
            Self::Internal {
                diag_code,
                detail,
                instance,
                trace_id,
            } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                build_problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    diag_code,
                    "Internal Server Error",
                    detail.as_str(),
                    instance,
                    trace_id,
                    &[],
                ),
            ),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, problem) = self.into_status_and_problem();
        problem_response(status, problem)
    }
}

/// Renders an already built RFC 9457 problem with its `application/problem+json` content type.
pub(crate) fn problem_response(status: StatusCode, problem: ProblemDetailsDto) -> Response {
    let mut resp = (status, Json(problem)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );
    resp
}

/// Builds a canonical RFC 9457 [`ProblemDetailsDto`] with an `HPM-*` code prefix.
#[must_use]
pub fn build_problem(
    status: StatusCode,
    diag_code: DiagCode,
    title: &str,
    detail: &str,
    instance: String,
    trace_id: String,
    diagnostics: &[Diagnostic],
) -> ProblemDetailsDto {
    let raw_code = diag_code.as_str();
    let hpm_code = format!("HPM-{raw_code}");
    let sanitized_title = redact_secrets(title);
    let sanitized_detail = redact_secrets(detail);
    let mut sanitized_instance = instance;
    redact_in_place(&mut sanitized_instance);
    let diag_dtos: Vec<crate::dto::DiagnosticDto> = diagnostics
        .iter()
        .map(|d| sanitize_diagnostic_dto(crate::dto::DiagnosticDto::from_domain(d)))
        .collect();
    ProblemDetailsDto {
        schema_version: String::from(SCHEMA_VERSION),
        problem_type: format!("https://hpm.local/problems/{hpm_code}"),
        title: sanitized_title,
        status: status.as_u16(),
        detail: sanitized_detail,
        instance: sanitized_instance,
        code: hpm_code,
        diag_code: String::from(raw_code),
        trace_id,
        diagnostics: diag_dtos,
    }
}

/// Scrubs every nested string field inside a [`crate::dto::DiagnosticDto`] through
/// [`redact_secrets`] before serialization (`M2`).
#[must_use]
pub fn sanitize_diagnostic_dto(mut dto: crate::dto::DiagnosticDto) -> crate::dto::DiagnosticDto {
    redact_in_place(&mut dto.message);
    if let Some(help) = &mut dto.help {
        redact_in_place(help);
    }
    for label in &mut dto.labels {
        redact_in_place(&mut label.message);
    }
    for rem in &mut dto.remediations {
        redact_in_place(&mut rem.message);
        for edit in &mut rem.edits {
            redact_in_place(&mut edit.replacement);
        }
    }
    dto
}

const _: () = assert!(
    FORBIDDEN_CUSTODY_FIELDS.len() == 17,
    "update is_forbidden_custody_key_bytes lead-byte dispatcher when FORBIDDEN_CUSTODY_FIELDS changes"
);

#[inline]
fn starts_with_ascii_ci(tail: &[u8], needle_lower_ascii: &[u8]) -> bool {
    tail.get(..needle_lower_ascii.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle_lower_ascii))
}

/// Returns `true` iff raw UTF-8 key bytes match any forbidden `INV-CLI-06` custody field name
/// using a single-pass ASCII lead-byte dispatcher (zero heap allocations).
#[must_use]
fn is_forbidden_custody_key_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let limit = bytes.len().saturating_sub(3);
    let Some(scan_slice) = bytes.get(..limit) else {
        return false;
    };
    for (idx, &b) in scan_slice.iter().enumerate() {
        let Some(tail) = bytes.get(idx..) else {
            break;
        };
        // Covers all 17 `FORBIDDEN_CUSTODY_FIELDS` case-insensitively in one pass:
        // `seed` subsumes `seed_phrase` / `seedphrase`; `keystore` subsumes `keystore_json`.
        let matched = match b | 0x20 {
            b's' => {
                starts_with_ascii_ci(tail, b"seed")
                    || starts_with_ascii_ci(tail, b"secret_key")
                    || starts_with_ascii_ci(tail, b"secretkey")
                    || starts_with_ascii_ci(tail, b"signing_key")
            }
            b'p' => {
                starts_with_ascii_ci(tail, b"privkey")
                    || starts_with_ascii_ci(tail, b"priv_key")
                    || starts_with_ascii_ci(tail, b"privatekey")
                    || starts_with_ascii_ci(tail, b"private_key")
                    || starts_with_ascii_ci(tail, b"password")
                    || starts_with_ascii_ci(tail, b"passphrase")
            }
            b'm' => starts_with_ascii_ci(tail, b"mnemonic"),
            b'k' => starts_with_ascii_ci(tail, b"keystore"),
            b'r' => starts_with_ascii_ci(tail, b"raw_key"),
            b'w' => starts_with_ascii_ci(tail, b"wallet_secret"),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

/// Returns `true` iff JSON object key `key` matches any forbidden `INV-CLI-06` custody field name
/// (zero heap allocations).
#[must_use]
fn is_forbidden_custody_key(key: &str) -> bool {
    is_forbidden_custody_key_bytes(key.as_bytes())
}

/// Result of streaming zero-allocation `INV-CLI-06` custody-field scanning over raw JSON bytes.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant INV-CLI-06 streaming JSON custody scan outcome"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyScanOutcome {
    /// Valid JSON payload contained zero forbidden secret-bearing field names.
    Clean,
    /// Valid JSON payload contained at least one forbidden secret-bearing field name (`INV-CLI-06`).
    ForbiddenFieldDetected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CustodyKeyVerdict {
    Safe,
    Forbidden,
}

/// Zero-allocation JSON object key visitor borrowing `&'de str` directly on standard unescaped keys
/// (via `Cow::Borrowed`) and inspecting escaped keys without allocating per-key `String`s.
struct CustodyKeyChecker;

impl<'de> DeserializeSeed<'de> for CustodyKeyChecker {
    type Value = CustodyKeyVerdict;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for CustodyKeyChecker {
    type Value = CustodyKeyVerdict;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key string")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        let key: Cow<'de, str> = Cow::Borrowed(v);
        if is_forbidden_custody_key(key.as_ref()) {
            Ok(CustodyKeyVerdict::Forbidden)
        } else {
            Ok(CustodyKeyVerdict::Safe)
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if is_forbidden_custody_key(v) {
            Ok(CustodyKeyVerdict::Forbidden)
        } else {
            Ok(CustodyKeyVerdict::Safe)
        }
    }
}

/// Streaming zero-allocation `serde::de::Visitor` that scans arbitrarily nested JSON objects and
/// arrays for `FORBIDDEN_CUSTODY_FIELDS` without allocating a `serde_json::Value` DOM, `Map`, or
/// per-key lowercase `String` (`INV-CLI-06`).
struct ZeroCustodyScanner<'a> {
    found: &'a mut bool,
}

impl ZeroCustodyScanner<'_> {
    const fn reborrow(&mut self) -> ZeroCustodyScanner<'_> {
        ZeroCustodyScanner { found: self.found }
    }
}

impl<'de> DeserializeSeed<'de> for ZeroCustodyScanner<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ZeroCustodyScanner<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(mut self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        loop {
            if *self.found {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(());
            }
            if seq.next_element_seed(self.reborrow())?.is_none() {
                return Ok(());
            }
        }
    }

    fn visit_map<A>(mut self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while let Some(verdict) = map.next_key_seed(CustodyKeyChecker)? {
            if verdict == CustodyKeyVerdict::Forbidden {
                *self.found = true;
            }
            if *self.found {
                let _ = map.next_value::<IgnoredAny>()?;
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                return Ok(());
            }
            map.next_value_seed(self.reborrow())?;
            if *self.found {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                return Ok(());
            }
        }
        Ok(())
    }
}

/// Returns `true` iff `headers` carries a JSON `Content-Type` matching Axum's `Json` extractor
/// (`application/json` or `application/*+json`, with optional RFC 9110 media-type parameters such
/// as `; charset=utf-8`).
#[must_use]
pub fn has_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut segments = raw.split(';');
    let Some(essence) = segments.next().map(str::trim) else {
        return false;
    };
    let Some((media_type, subtype)) = essence.split_once('/') else {
        return false;
    };
    if !media_type.eq_ignore_ascii_case("application") {
        return false;
    }
    let is_tchar = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    if subtype.is_empty() || !subtype.bytes().all(is_tchar) {
        return false;
    }
    let subtype_is_json = subtype.eq_ignore_ascii_case("json")
        || subtype.rsplit_once('+').is_some_and(|(prefix, suffix)| {
            !prefix.is_empty() && suffix.eq_ignore_ascii_case("json")
        });
    if !subtype_is_json {
        return false;
    }
    for param in segments {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            return false;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || value.is_empty() || !name.bytes().all(is_tchar) {
            return false;
        }
    }
    true
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_CTRL_MASK: u64 = 0xE0E0_E0E0_E0E0_E0E0;
const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;
const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// Conservative nesting cap safely below `serde_json`'s 128-frame recursion limit; deeper payloads
/// delegate to `serde_json` for bit-identical acceptance or recursion-limit diagnostics.
const MAX_FAST_NESTING_DEPTH: u8 = 120;

/// Stack scratch size for decoding JSON-escaped object keys without heap allocation; escaped keys
/// exceeding this bound fall back to `serde_json`.
const ESCAPED_KEY_STACK_CAPACITY: usize = 256;

#[inline]
const fn swar_has_zero_byte(v: u64) -> u64 {
    v.wrapping_sub(SWAR_LO) & !v & SWAR_HI
}

#[inline]
fn first_swar_lane_offset(mask: u64) -> usize {
    usize::from(u8::try_from(mask.trailing_zeros() >> 3).unwrap_or(0))
}

/// Safe 8-byte SWAR zero-allocation RFC 8259 JSON scanner (`INV-CLI-06`).
///
/// Validates full JSON syntax, UTF-8, escapes, UTF-16 surrogate pairs, finite numbers, nesting
/// depth `<= 120`, and EOF trailing bytes without unescaping non-key string values into heap
/// buffers. Any syntax error, range/depth edge case, or `>256 B` escaped key returns `None` so
/// [`scan_json_bytes_for_forbidden_custody_field`] falls back to [`ZeroCustodyScanner`] for
/// bit-identical `serde_json::Error` diagnostics and edge-case parity.
struct FastCustodyByteScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    found: bool,
}

impl<'a> FastCustodyByteScanner<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            found: false,
        }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    /// Advances `self.pos` past unescaped, non-control bytes using safe 8-byte SWAR
    /// (`slice::as_chunks::<8>` + `u64::from_le_bytes`), stopping at `< 0x20`, `'"'`, `'\\'`, or
    /// EOF. Returns `true` iff any scanned chunk/byte contained a non-ASCII byte (`>= 0x80`).
    fn advance_plain_string_segment(&mut self) -> bool {
        let Some(rest) = self.bytes.get(self.pos..) else {
            return false;
        };
        let (chunks, remainder) = rest.as_chunks::<8>();
        let mut saw_non_ascii = 0u64;
        let mut advanced = 0usize;

        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            saw_non_ascii |= word & SWAR_HI;
            let ctrl = swar_has_zero_byte(word & SWAR_CTRL_MASK);
            let quote = swar_has_zero_byte(word ^ SWAR_QUOTE);
            let slash = swar_has_zero_byte(word ^ SWAR_BACKSLASH);
            let hit = ctrl | quote | slash;
            if hit != 0 {
                advanced = advanced.saturating_add(first_swar_lane_offset(hit));
                self.pos = self.pos.saturating_add(advanced);
                return saw_non_ascii != 0;
            }
            advanced = advanced.saturating_add(8);
        }

        for &b in remainder {
            if b < 0x20 || b == b'"' || b == b'\\' {
                break;
            }
            if b >= 0x80 {
                saw_non_ascii = 1;
            }
            advanced = advanced.saturating_add(1);
        }

        self.pos = self.pos.saturating_add(advanced);
        saw_non_ascii != 0
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(4)?;
        let quad = self.bytes.get(self.pos..end)?;
        let mut val = 0u16;
        for &b in quad {
            let digit = match b {
                b'0'..=b'9' => b.saturating_sub(b'0'),
                b'a'..=b'f' => b.saturating_sub(b'a').saturating_add(10),
                b'A'..=b'F' => b.saturating_sub(b'A').saturating_add(10),
                _ => return None,
            };
            val = (val << 4) | u16::from(digit);
        }
        self.pos = end;
        Some(val)
    }

    fn decode_escape(&mut self) -> Option<char> {
        let esc = *self.bytes.get(self.pos)?;
        self.pos = self.pos.checked_add(1)?;
        match esc {
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            b'/' => Some('/'),
            b'b' => Some(char::from(0x08_u8)),
            b'f' => Some(char::from(0x0C_u8)),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    let next_esc_end = self.pos.checked_add(2)?;
                    if self.bytes.get(self.pos..next_esc_end) != Some(b"\\u") {
                        return None;
                    }
                    self.pos = next_esc_end;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return None;
                    }
                    let combined = 0x10000_u32
                        | (u32::from(code.saturating_sub(0xD800)) << 10)
                        | u32::from(low.saturating_sub(0xDC00));
                    char::from_u32(combined)
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    None
                } else {
                    char::from_u32(u32::from(code))
                }
            }
            _ => None,
        }
    }

    /// Validates a JSON string value in place without copying or unescaping bytes into a buffer.
    fn skip_string(&mut self) -> Option<()> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos = self.pos.checked_add(1)?;
        loop {
            let seg_start = self.pos;
            let saw_non_ascii = self.advance_plain_string_segment();
            if saw_non_ascii {
                let segment = self.bytes.get(seg_start..self.pos)?;
                let _ = std::str::from_utf8(segment).ok()?;
            }
            match self.bytes.get(self.pos)? {
                b'"' => {
                    self.pos = self.pos.checked_add(1)?;
                    return Some(());
                }
                b'\\' => {
                    self.pos = self.pos.checked_add(1)?;
                    let _ = self.decode_escape()?;
                }
                _ => return None,
            }
        }
    }

    /// Scans a JSON object key: borrows unescaped keys directly, decodes escaped keys into a
    /// 256-byte stack buffer, and falls back (`None`) on `>256 B` escaped keys or syntax errors.
    fn scan_object_key(&mut self) -> Option<()> {
        if self.found {
            return self.skip_string();
        }
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos = self.pos.checked_add(1)?;
        let key_start = self.pos;
        let first_non_ascii = self.advance_plain_string_segment();
        let first_segment = self.bytes.get(key_start..self.pos)?;
        if first_non_ascii {
            let _ = std::str::from_utf8(first_segment).ok()?;
        }
        match self.bytes.get(self.pos)? {
            b'"' => {
                if is_forbidden_custody_key_bytes(first_segment) {
                    self.found = true;
                }
                self.pos = self.pos.checked_add(1)?;
                Some(())
            }
            b'\\' => self.scan_escaped_object_key(first_segment),
            _ => None,
        }
    }

    fn scan_escaped_object_key(&mut self, initial_segment: &[u8]) -> Option<()> {
        let mut buf = [0u8; ESCAPED_KEY_STACK_CAPACITY];
        let mut len = initial_segment.len();
        buf.get_mut(..len)?.copy_from_slice(initial_segment);

        loop {
            match self.bytes.get(self.pos)? {
                b'"' => {
                    self.pos = self.pos.checked_add(1)?;
                    if is_forbidden_custody_key_bytes(buf.get(..len)?) {
                        self.found = true;
                    }
                    return Some(());
                }
                b'\\' => {
                    self.pos = self.pos.checked_add(1)?;
                    let decoded = self.decode_escape()?;
                    let mut utf8 = [0u8; 4];
                    let encoded = decoded.encode_utf8(&mut utf8).as_bytes();
                    let next_len = len.checked_add(encoded.len())?;
                    buf.get_mut(len..next_len)?.copy_from_slice(encoded);
                    len = next_len;
                }
                _ => return None,
            }

            let seg_start = self.pos;
            let saw_non_ascii = self.advance_plain_string_segment();
            let seg = self.bytes.get(seg_start..self.pos)?;
            if saw_non_ascii {
                let _ = std::str::from_utf8(seg).ok()?;
            }
            if !seg.is_empty() {
                let next_len = len.checked_add(seg.len())?;
                buf.get_mut(len..next_len)?.copy_from_slice(seg);
                len = next_len;
            }
        }
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos = self.pos.checked_add(1)?;
        }
        let first = *self.bytes.get(self.pos)?;
        let mut int_digits = 0usize;
        if first == b'0' {
            self.pos = self.pos.checked_add(1)?;
            int_digits = 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return None;
            }
        } else if (b'1'..=b'9').contains(&first) {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos = self.pos.checked_add(1)?;
                int_digits = int_digits.saturating_add(1);
            }
        } else {
            return None;
        }
        if int_digits > 19 {
            return None;
        }

        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos = self.pos.checked_add(1)?;
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            let mut frac_digits = 0usize;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos = self.pos.checked_add(1)?;
                frac_digits = frac_digits.saturating_add(1);
            }
            if frac_digits > 20 {
                return None;
            }
        }

        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos = self.pos.checked_add(1)?;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos = self.pos.checked_add(1)?;
            }
            if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            let mut exp_mag: u32 = 0;
            while let Some(&b) = self.bytes.get(self.pos) {
                if !b.is_ascii_digit() {
                    break;
                }
                self.pos = self.pos.checked_add(1)?;
                exp_mag = exp_mag
                    .saturating_mul(10)
                    .saturating_add(u32::from(b.saturating_sub(b'0')));
            }
            if exp_mag > 280 {
                return None;
            }
        }

        Some(())
    }

    fn scan_object_entry_key(&mut self) -> Option<()> {
        self.skip_ws();
        self.scan_object_key()?;
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b':') {
            return None;
        }
        self.pos = self.pos.checked_add(1)?;
        Some(())
    }

    fn scan(&mut self) -> Option<CustodyScanOutcome> {
        let mut containers: u128 = 0;
        let mut depth: u8 = 0;

        'expect_value: loop {
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b'{' => {
                    self.pos = self.pos.checked_add(1)?;
                    self.skip_ws();
                    if self.bytes.get(self.pos) == Some(&b'}') {
                        self.pos = self.pos.checked_add(1)?;
                    } else {
                        if depth >= MAX_FAST_NESTING_DEPTH {
                            return None;
                        }
                        containers |= 1u128 << u32::from(depth);
                        depth = depth.saturating_add(1);
                        self.scan_object_entry_key()?;
                        continue 'expect_value;
                    }
                }
                b'[' => {
                    self.pos = self.pos.checked_add(1)?;
                    self.skip_ws();
                    if self.bytes.get(self.pos) == Some(&b']') {
                        self.pos = self.pos.checked_add(1)?;
                    } else {
                        if depth >= MAX_FAST_NESTING_DEPTH {
                            return None;
                        }
                        containers &= !(1u128 << u32::from(depth));
                        depth = depth.saturating_add(1);
                        continue 'expect_value;
                    }
                }
                b'"' => self.skip_string()?,
                b't' => {
                    let end = self.pos.checked_add(4)?;
                    if self.bytes.get(self.pos..end) != Some(b"true") {
                        return None;
                    }
                    self.pos = end;
                }
                b'f' => {
                    let end = self.pos.checked_add(5)?;
                    if self.bytes.get(self.pos..end) != Some(b"false") {
                        return None;
                    }
                    self.pos = end;
                }
                b'n' => {
                    let end = self.pos.checked_add(4)?;
                    if self.bytes.get(self.pos..end) != Some(b"null") {
                        return None;
                    }
                    self.pos = end;
                }
                b'-' | b'0'..=b'9' => self.skip_number()?,
                _ => return None,
            }

            loop {
                self.skip_ws();
                if depth == 0 {
                    if self.pos != self.bytes.len() {
                        return None;
                    }
                    return Some(if self.found {
                        CustodyScanOutcome::ForbiddenFieldDetected
                    } else {
                        CustodyScanOutcome::Clean
                    });
                }
                let top_bit = 1u128 << u32::from(depth.saturating_sub(1));
                let in_object = (containers & top_bit) != 0;
                match *self.bytes.get(self.pos)? {
                    b',' => {
                        self.pos = self.pos.checked_add(1)?;
                        if in_object {
                            self.scan_object_entry_key()?;
                        }
                        continue 'expect_value;
                    }
                    b'}' if in_object => {
                        self.pos = self.pos.checked_add(1)?;
                        depth = depth.saturating_sub(1);
                    }
                    b']' if !in_object => {
                        self.pos = self.pos.checked_add(1)?;
                        depth = depth.saturating_sub(1);
                    }
                    _ => return None,
                }
            }
        }
    }
}

fn scan_json_bytes_serde_fallback(bytes: &[u8]) -> Result<CustodyScanOutcome, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut found = false;
    ZeroCustodyScanner { found: &mut found }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    if found {
        Ok(CustodyScanOutcome::ForbiddenFieldDetected)
    } else {
        Ok(CustodyScanOutcome::Clean)
    }
}

/// Streams raw JSON `bytes` to detect forbidden secret-material keys without allocating a DOM
/// (`INV-CLI-06`).
///
/// Uses the zero-allocation safe-SWAR RFC 8259 scanner on well-formed payloads and falls back to
/// `serde_json` on syntax, range, depth, or oversized escaped-key edge cases to preserve
/// bit-identical diagnostics.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if `bytes` is not valid JSON (including trailing garbage or
/// recursion depth limit exhaustion), preserving identical malformed-JSON handling to
/// `serde_json::from_slice`.
pub fn scan_json_bytes_for_forbidden_custody_field(
    bytes: &[u8],
) -> Result<CustodyScanOutcome, serde_json::Error> {
    if let Some(outcome) = FastCustodyByteScanner::new(bytes).scan() {
        return Ok(outcome);
    }
    scan_json_bytes_serde_fallback(bytes)
}

/// Recursively inspects a raw JSON value and returns the first forbidden secret-material key name
/// found anywhere in the payload (`INV-CLI-06`).
#[must_use]
pub fn find_forbidden_custody_field(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if is_forbidden_custody_key(k.as_str()) {
                    return Some(String::from(k.as_str()));
                }
                if let Some(nested) = find_forbidden_custody_field(v) {
                    return Some(nested);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(nested) = find_forbidden_custody_field(item) {
                    return Some(nested);
                }
            }
            None
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => None,
    }
}

/// Redacts sensitive credentials and secrets from diagnostic/log strings (`SPEC-09 §4.7`, `M2`).
///
/// Scrubs BOTH whitespace-separated and compact non-whitespace forms of bearer/basic tokens,
/// authorization headers (`Authorization:Bearer...`, `Bearer=...`), `X-HPM-Session:...`,
/// `X-Api-Key:...`, API-key URL query/path segments (`/v2/<key>`), embedded URL credentials
/// (`user:pass@`), JSON-quoted credentials, and secret-labeled key-value pairs.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    match redact_secrets_cow(input) {
        Cow::Borrowed(s) => String::from(s),
        Cow::Owned(s) => s,
    }
}

fn redact_secrets_cow(input: &str) -> Cow<'_, str> {
    match scrub_embedded_urls_cow(input) {
        Cow::Borrowed(s) => scrub_credential_patterns_cow(s),
        Cow::Owned(url_scrubbed) => match scrub_credential_patterns_cow(url_scrubbed.as_str()) {
            Cow::Borrowed(_) => Cow::Owned(url_scrubbed),
            Cow::Owned(final_scrubbed) => Cow::Owned(final_scrubbed),
        },
    }
}

fn redact_in_place(value: &mut String) {
    let replaced = match redact_secrets_cow(value.as_str()) {
        Cow::Borrowed(_) => None,
        Cow::Owned(scrubbed) => Some(scrubbed),
    };
    if let Some(scrubbed) = replaced {
        *value = scrubbed;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UrlQuoteDelimiter {
    Unquoted,
    SingleQuoted,
}

/// Maximum recursion depth for scrubbing embedded URLs inside non-sensitive query values (`#483`).
const MAX_URL_SCRUB_DEPTH: u8 = 4;

const fn is_scheme_continuation_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

const fn is_known_url_scheme(scheme: &str) -> bool {
    match scheme.len() {
        2 => scheme.eq_ignore_ascii_case("ws"),
        3 => {
            scheme.eq_ignore_ascii_case("wss")
                || scheme.eq_ignore_ascii_case("ftp")
                || scheme.eq_ignore_ascii_case("rpc")
        }
        4 => {
            scheme.eq_ignore_ascii_case("http")
                || scheme.eq_ignore_ascii_case("amqp")
                || scheme.eq_ignore_ascii_case("ftps")
                || scheme.eq_ignore_ascii_case("grpc")
        }
        5 => {
            scheme.eq_ignore_ascii_case("https")
                || scheme.eq_ignore_ascii_case("redis")
                || scheme.eq_ignore_ascii_case("amqps")
                || scheme.eq_ignore_ascii_case("grpcs")
                || scheme.eq_ignore_ascii_case("mysql")
        }
        6 => scheme.eq_ignore_ascii_case("rediss") || scheme.eq_ignore_ascii_case("sqlite"),
        7 => scheme.eq_ignore_ascii_case("mongodb"),
        8 => scheme.eq_ignore_ascii_case("postgres"),
        10 => scheme.eq_ignore_ascii_case("postgresql"),
        _ => false,
    }
}

/// Bitflags for single-pass ASCII URL tokenization and zero-alloc WHATWG-equivalent redaction.
const URL_F_USERINFO: u8 = 1 << 0;
const URL_F_PATH: u8 = 1 << 1;
const URL_F_QUERY: u8 = 1 << 2;
const URL_F_FRAG: u8 = 1 << 3;
/// Byte requires special handling or terminates scanning in [`scan_url_token_end`].
const URL_F_END_SPECIAL: u8 = 1 << 4;
/// Byte terminates an unquoted credential value in [`consume_value_end`].
const URL_F_VAL_STOP: u8 = 1 << 5;
/// Byte can immediately precede a `:` or `=` separator for one of the 17 KV/header secret keys
/// (horizontal whitespace, closing quote, or one of the 6 key-final letters `n, y, c, e, d, t`).
const URL_F_CRED_PREV: u8 = 1 << 6;

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time loop index 0..256 is strictly in bounds of 256-entry LUT"
)]
const URL_FAST_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i.to_le_bytes()[0];
        let mut flags = 0u8;
        let is_alnum = b.is_ascii_alphanumeric();
        if is_alnum
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b':'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
        {
            flags |= URL_F_USERINFO;
        }
        if (flags & URL_F_USERINFO) != 0 || b == b'/' || b == b'@' {
            flags |= URL_F_PATH;
        }
        if is_alnum || matches!(b, b'*' | b'-' | b'.' | b'_') {
            flags |= URL_F_QUERY;
        }
        if b >= 0x21 && b < 0x7F && !matches!(b, b'\\' | b'%' | b'[' | b']') {
            flags |= URL_F_FRAG;
        }
        if b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'[' | b']'
                    | b'\''
                    | b'"'
                    | b'<'
                    | b'>'
                    | b'{'
                    | b'}'
                    | b'`'
                    | b'|'
                    | b'\\'
                    | b'^'
                    | b'?'
                    | b'#'
                    | b':'
            )
        {
            flags |= URL_F_END_SPECIAL;
        }
        if b >= 0x80
            || matches!(
                b,
                0x09..=0x0D
                    | b' '
                    | b','
                    | b';'
                    | b'"'
                    | b'\''
                    | b')'
                    | b']'
                    | b'}'
                    | b'&'
                    | b'<'
                    | b'>'
                    | b'`'
            )
        {
            flags |= URL_F_VAL_STOP;
        }
        if matches!(
            b,
            b' ' | b'\t'
                | b'"'
                | b'\''
                | b'n'
                | b'N'
                | b'y'
                | b'Y'
                | b'c'
                | b'C'
                | b'e'
                | b'E'
                | b'd'
                | b'D'
                | b't'
                | b'T'
        ) {
            flags |= URL_F_CRED_PREV;
        }
        t[i] = flags;
        i += 1;
    }
    t
};

#[cfg(test)]
#[inline]
fn is_fast_url_path_byte(b: u8) -> bool {
    (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_PATH) != 0
}

#[cfg(test)]
#[inline]
fn is_fast_form_urlencoded_byte(b: u8) -> bool {
    (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_QUERY) != 0
}

/// Single-pass O(L) scan locating the end of an embedded URL token in `tail` (immediately after
/// `<scheme>://`), stopping at the earliest of:
/// - an unmatched `]` (tracking nested IPv6 `[...]` depth, `#489`),
/// - whitespace, control characters, enclosing `'`, or disallowed URL delimiters,
/// - a `,`- or `;`-prefixed (or offset-0) known-scheme `<scheme>://` boundary BEFORE `?`/`#`
///   (`#477`, `#483`).
///
/// Scanning stop delimiters and list-separated embedded URLs in one bounded pass guarantees
/// linear O(N) total work on both whitespace-separated and `,`/`;`-concatenated URL streams.
fn scan_url_token_end(tail: &str, quote_delim: UrlQuoteDelimiter) -> usize {
    let bytes = tail.as_bytes();
    let mut bracket_depth: usize = 0;
    let mut in_query_or_frag = false;
    let mut offset = 0usize;

    while let Some(&b) = bytes.get(offset) {
        if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_END_SPECIAL) == 0 {
            offset = offset.saturating_add(1);
            continue;
        }
        if b < 0x80 {
            if b == b'[' {
                bracket_depth = bracket_depth.saturating_add(1);
                offset = offset.saturating_add(1);
                continue;
            }
            if b == b']' {
                if bracket_depth > 0 {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    offset = offset.saturating_add(1);
                    continue;
                }
                return offset;
            }
            if b == b'\'' {
                if quote_delim == UrlQuoteDelimiter::SingleQuoted {
                    return offset;
                }
                offset = offset.saturating_add(1);
                continue;
            }
            if matches!(b, b'?' | b'#') {
                in_query_or_frag = true;
                offset = offset.saturating_add(1);
                continue;
            }
            if b == b':' {
                if !in_query_or_frag
                    && bytes.get(offset.saturating_add(1)) == Some(&b'/')
                    && bytes.get(offset.saturating_add(2)) == Some(&b'/')
                {
                    let mut start = offset;
                    while start > 0 {
                        let prev = bytes.get(start.saturating_sub(1)).copied().unwrap_or(0);
                        if is_scheme_continuation_byte(prev) {
                            start = start.saturating_sub(1);
                        } else {
                            break;
                        }
                    }
                    if start < offset
                        && (start == 0
                            || matches!(bytes.get(start.saturating_sub(1)), Some(b',' | b';')))
                        && tail.get(start..offset).is_some_and(is_known_url_scheme)
                    {
                        return start;
                    }
                }
                offset = offset.saturating_add(1);
                continue;
            }
            return offset;
        }
        let Some(ch) = tail.get(offset..).and_then(|s| s.chars().next()) else {
            break;
        };
        if ch.is_whitespace() || ch.is_control() {
            return offset;
        }
        offset = offset.saturating_add(ch.len_utf8());
    }

    tail.len()
}

fn scrub_embedded_urls_cow(input: &str) -> Cow<'_, str> {
    scrub_embedded_urls_depth_cow(input, 0)
}

fn scrub_embedded_urls_depth_cow(input: &str, depth: u8) -> Cow<'_, str> {
    if depth >= MAX_URL_SCRUB_DEPTH {
        return Cow::Borrowed("[REDACTED_URL]");
    }
    let Some(first_rel) = input.find("://") else {
        return Cow::Borrowed(input);
    };

    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut path_scratch = String::new();
    let mut query_scratch = String::new();
    let mut cursor = 0usize;
    let mut copied_until = 0usize;
    let mut next_rel = Some(first_rel);

    while let Some(rel) = next_rel {
        let scheme_end = cursor.saturating_add(rel);
        let mut scheme_start = scheme_end;
        while scheme_start > cursor {
            let prev = bytes
                .get(scheme_start.saturating_sub(1))
                .copied()
                .unwrap_or(0);
            if is_scheme_continuation_byte(prev) {
                scheme_start = scheme_start.saturating_sub(1);
            } else {
                break;
            }
        }
        if scheme_start == scheme_end
            || !bytes.get(scheme_start).is_some_and(u8::is_ascii_alphabetic)
        {
            cursor = scheme_end.saturating_add(3);
            next_rel = input.get(cursor..).and_then(|rest| rest.find("://"));
            continue;
        }

        let quote_delim =
            if scheme_start > 0 && bytes.get(scheme_start.saturating_sub(1)) == Some(&b'\'') {
                UrlQuoteDelimiter::SingleQuoted
            } else {
                UrlQuoteDelimiter::Unquoted
            };
        let after_sep = scheme_end.saturating_add(3);
        let url_end = input.get(after_sep..).map_or(input.len(), |tail| {
            after_sep.saturating_add(scan_url_token_end(tail, quote_delim))
        });

        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
        if let Some(prefix) = input.get(copied_until..scheme_start) {
            buf.push_str(prefix);
        }
        if let Some(raw_url) = input.get(scheme_start..url_end) {
            write_redacted_url_token(
                raw_url,
                quote_delim,
                depth,
                buf,
                &mut path_scratch,
                &mut query_scratch,
            );
        }
        cursor = url_end;
        copied_until = url_end;
        next_rel = input.get(cursor..).and_then(|rest| rest.find("://"));
    }

    out.map_or(Cow::Borrowed(input), |mut buf| {
        if let Some(rest) = input.get(copied_until..) {
            buf.push_str(rest);
        }
        Cow::Owned(buf)
    })
}

fn is_key_boundary_before(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes.get(pos.saturating_sub(1)).copied().unwrap_or(0);
    !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
}

fn consume_value_end(input: &str, start: usize) -> usize {
    let Some(tail) = input.get(start..) else {
        return input.len();
    };
    let bytes = tail.as_bytes();
    if let Some(&quote @ (b'"' | b'\'')) = bytes.first() {
        let mut escaped = false;
        let mut offset = 1usize;
        while let Some(&b) = bytes.get(offset) {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                return start.saturating_add(offset).saturating_add(1);
            }
            offset = offset.saturating_add(1);
        }
        return input.len();
    }

    let mut offset = 0usize;
    while let Some(&b) = bytes.get(offset) {
        if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_VAL_STOP) == 0 {
            offset = offset.saturating_add(1);
            continue;
        }
        if b < 0x80 {
            return start.saturating_add(offset);
        }
        let Some(ch) = tail.get(offset..).and_then(|s| s.chars().next()) else {
            break;
        };
        if ch.is_whitespace() {
            return start.saturating_add(offset);
        }
        offset = offset.saturating_add(ch.len_utf8());
    }
    input.len()
}

fn skip_ascii_hspace(bytes: &[u8], mut pos: usize) -> usize {
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos = pos.saturating_add(1);
    }
    pos
}

fn starts_with_ignore_ascii_case(bytes: &[u8], pos: usize, needle_lower_ascii: &[u8]) -> bool {
    bytes
        .get(pos..pos.saturating_add(needle_lower_ascii.len()))
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle_lower_ascii))
}

fn try_match_scheme_span(
    input: &str,
    bytes: &[u8],
    pos: usize,
    key: &str,
) -> Option<(usize, usize, bool)> {
    if !starts_with_ignore_ascii_case(bytes, pos, key.as_bytes()) {
        return None;
    }
    let after_key = pos.saturating_add(key.len());
    let next_byte = bytes.get(after_key).copied()?;
    let val_start = if matches!(next_byte, b':' | b'=') {
        skip_ascii_hspace(bytes, after_key.saturating_add(1))
    } else if matches!(next_byte, b' ' | b'\t') {
        skip_ascii_hspace(bytes, after_key)
    } else {
        return None;
    };
    let quoted = matches!(bytes.get(val_start), Some(b'"' | b'\''));
    let val_end = consume_value_end(input, val_start);
    (val_end > val_start).then_some((val_start, val_end, quoted))
}

fn try_match_kv_span(
    input: &str,
    bytes: &[u8],
    pos: usize,
    key: &str,
) -> Option<(usize, usize, bool)> {
    if !starts_with_ignore_ascii_case(bytes, pos, key.as_bytes()) {
        return None;
    }
    let mut sep_pos = pos.saturating_add(key.len());
    // Allow JSON-quoted key `"Authorization": "Bearer ..."`
    if matches!(bytes.get(sep_pos), Some(b'"' | b'\'')) {
        sep_pos = sep_pos.saturating_add(1);
    }
    sep_pos = skip_ascii_hspace(bytes, sep_pos);
    let &sep_byte = bytes.get(sep_pos)?;
    if matches!(sep_byte, b':' | b'=') {
        let val_start = skip_ascii_hspace(bytes, sep_pos.saturating_add(1));
        let quoted = matches!(bytes.get(val_start), Some(b'"' | b'\''));
        let mut val_end = consume_value_end(input, val_start);
        // If an unquoted `Authorization:` value begins with `Bearer ` / `Basic ` / `Token `,
        // consume the scheme keyword AND the following credential token together!
        if !quoted
            && key == "authorization"
            && let Some(word) = input.get(val_start..val_end)
            && (word.eq_ignore_ascii_case("bearer")
                || word.eq_ignore_ascii_case("basic")
                || word.eq_ignore_ascii_case("token")
                || word.eq_ignore_ascii_case("apikey"))
        {
            let next_start = skip_ascii_hspace(bytes, val_end);
            if next_start > val_end {
                let next_end = consume_value_end(input, next_start);
                if next_end > next_start {
                    val_end = next_end;
                }
            }
        }
        return (val_end > val_start).then_some((val_start, val_end, quoted));
    }
    if key == "authorization" {
        let scheme_len = if starts_with_ignore_ascii_case(bytes, sep_pos, b"bearer") {
            Some(6usize)
        } else if starts_with_ignore_ascii_case(bytes, sep_pos, b"basic") {
            Some(5usize)
        } else {
            None
        };
        if let Some(scheme_len) = scheme_len {
            let after_scheme = sep_pos.saturating_add(scheme_len);
            let next_start = skip_ascii_hspace(bytes, after_scheme);
            if next_start > after_scheme {
                let quoted = matches!(bytes.get(next_start), Some(b'"' | b'\''));
                let val_end = consume_value_end(input, next_start);
                if val_end > next_start {
                    return Some((next_start, val_end, quoted));
                }
            }
        }
    }
    None
}

const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;
const SWAR_EQ: u64 = 0x3D3D_3D3D_3D3D_3D3D;
const SWAR_LOWER_B: u64 = 0x6262_6262_6262_6262;
const SWAR_CASE_BIT: u64 = 0x2020_2020_2020_2020;

#[inline]
const fn swar_credential_trigger_mask(word: u64) -> u64 {
    swar_has_zero_byte(word ^ SWAR_COLON)
        | swar_has_zero_byte(word ^ SWAR_EQ)
        | swar_has_zero_byte((word | SWAR_CASE_BIT) ^ SWAR_LOWER_B)
}

/// Safe 8-byte SWAR scan locating the next credential trigger byte (`:`, `=`, `b`, or `B`) at or
/// after `start`.
///
/// Every match of all 19 credential patterns MUST contain one of these triggers:
/// - `bearer` and `basic` start with `b`/`B`,
/// - all 17 KV/header keys require `:` or `=` (none of the 17 keys contains `b`/`B`), except
///   `authorization <optional quote> <hspace*> (bearer|basic) <hspace+>` which contains `b`/`B`.
#[cfg(test)]
#[inline]
fn next_credential_trigger(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start..)?;
    let (chunks, rem) = rest.as_chunks::<8>();
    let mut offset = 0usize;
    for chunk in chunks {
        let hit = swar_credential_trigger_mask(u64::from_le_bytes(*chunk));
        if hit != 0 {
            return Some(
                start
                    .saturating_add(offset)
                    .saturating_add(first_swar_lane_offset(hit)),
            );
        }
        offset = offset.saturating_add(8);
    }
    for &b in rem {
        if b == b':' || b == b'=' || (b | 0x20) == b'b' {
            return Some(start.saturating_add(offset));
        }
        offset = offset.saturating_add(1);
    }
    None
}

/// Directly extracts `(val_start, val_end, quoted)` for an already-matched KV/header key whose
/// `:` or `=` separator sits at `sep_pos`, avoiding re-matching the key prefix and separator.
#[inline]
fn extract_kv_value_after_sep(
    input: &str,
    bytes: &[u8],
    sep_pos: usize,
    key: &str,
) -> Option<(usize, usize, bool)> {
    let val_start = skip_ascii_hspace(bytes, sep_pos.saturating_add(1));
    let quoted = matches!(bytes.get(val_start), Some(b'"' | b'\''));
    let mut val_end = consume_value_end(input, val_start);
    if !quoted
        && key == "authorization"
        && let Some(word) = input.get(val_start..val_end)
        && (word.eq_ignore_ascii_case("bearer")
            || word.eq_ignore_ascii_case("basic")
            || word.eq_ignore_ascii_case("token")
            || word.eq_ignore_ascii_case("apikey"))
    {
        let next_start = skip_ascii_hspace(bytes, val_end);
        if next_start > val_end {
            let next_end = consume_value_end(input, next_start);
            if next_end > next_start {
                val_end = next_end;
            }
        }
    }
    (val_end > val_start).then_some((val_start, val_end, quoted))
}

/// Backward suffix-dispatched KV/header key lookup immediately preceding a `:` or `=` separator
/// at `sep_pos`, bounded below by `min_pos` so already-consumed values are never re-matched.
#[inline]
fn match_kv_before_separator(
    input: &str,
    bytes: &[u8],
    sep_pos: usize,
    min_pos: usize,
) -> Option<(usize, usize, bool)> {
    const KEYS_END_N: [&str; 7] = [
        "x-hpm-session",
        "authorization",
        "refresh_token",
        "session_token",
        "access_token",
        "auth_token",
        "token",
    ];
    const KEYS_END_Y: [&str; 6] = [
        "private_key",
        "secret_key",
        "x-api-key",
        "priv_key",
        "api_key",
        "apikey",
    ];
    const KEYS_END_C: [&str; 1] = ["mnemonic"];
    const KEYS_END_E: [&str; 1] = ["passphrase"];
    const KEYS_END_D: [&str; 1] = ["password"];
    const KEYS_END_T: [&str; 1] = ["secret"];

    if sep_pos <= min_pos {
        return None;
    }
    // Single-LUT reject for ~80% of non-secret `:`/`=` occurrences (e.g. `https:`, JSON numbers/keys).
    let imm_prev = bytes.get(sep_pos.saturating_sub(1)).copied().unwrap_or(0);
    if (URL_FAST_LUT
        .get(usize::from(imm_prev))
        .copied()
        .unwrap_or(0)
        & URL_F_CRED_PREV)
        == 0
    {
        return None;
    }

    let mut key_end = sep_pos;
    while key_end > min_pos && matches!(bytes.get(key_end.saturating_sub(1)), Some(b' ' | b'\t')) {
        key_end = key_end.saturating_sub(1);
    }
    if key_end > min_pos && matches!(bytes.get(key_end.saturating_sub(1)), Some(b'"' | b'\'')) {
        key_end = key_end.saturating_sub(1);
    }
    if key_end <= min_pos {
        return None;
    }
    let last_lower = bytes.get(key_end.saturating_sub(1)).copied()? | 0x20;
    let candidates: &[&str] = match last_lower {
        b'n' => &KEYS_END_N,
        b'y' => &KEYS_END_Y,
        b'c' => &KEYS_END_C,
        b'e' => &KEYS_END_E,
        b'd' => &KEYS_END_D,
        b't' => &KEYS_END_T,
        _ => return None,
    };
    for &key in candidates {
        let Some(key_start) = key_end.checked_sub(key.len()) else {
            continue;
        };
        if key_start < min_pos || !is_key_boundary_before(bytes, key_start) {
            continue;
        }
        if starts_with_ignore_ascii_case(bytes, key_start, key.as_bytes()) {
            return extract_kv_value_after_sep(input, bytes, sep_pos, key);
        }
    }
    None
}

/// Checks `bearer` / `basic` scheme tokens (and compact `authorizationbearer` /
/// `authorizationbasic` without intervening delimiter) at a `b`/`B` trigger offset.
#[inline]
fn match_at_b_trigger(
    input: &str,
    bytes: &[u8],
    b_pos: usize,
    min_pos: usize,
) -> Option<(usize, usize, bool)> {
    if is_key_boundary_before(bytes, b_pos) {
        for key in ["bearer", "basic"] {
            if let Some(span) = try_match_scheme_span(input, bytes, b_pos, key) {
                return Some(span);
            }
        }
        return None;
    }
    if let Some(auth_start) = b_pos.checked_sub(13)
        && auth_start >= min_pos
        && is_key_boundary_before(bytes, auth_start)
        && starts_with_ignore_ascii_case(bytes, auth_start, b"authorization")
    {
        return try_match_kv_span(input, bytes, auth_start, "authorization");
    }
    None
}

fn scrub_credential_patterns_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut copied_until = 0usize;
    let mut min_pos = 0usize;

    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut chunk_idx = 0usize;
    while let Some(chunk) = chunks.get(chunk_idx) {
        let base = chunk_idx.saturating_mul(8);
        let mut hit = swar_credential_trigger_mask(u64::from_le_bytes(*chunk));
        let mut jumped = false;
        while hit != 0 {
            let lane = first_swar_lane_offset(hit);
            hit &= hit.wrapping_sub(1);
            let trigger_pos = base.saturating_add(lane);
            if trigger_pos < min_pos {
                continue;
            }
            let Some(&trigger_byte) = bytes.get(trigger_pos) else {
                break;
            };
            let matched = if (trigger_byte | 0x20) == b'b' {
                match_at_b_trigger(input, bytes, trigger_pos, min_pos)
            } else {
                match_kv_before_separator(input, bytes, trigger_pos, min_pos)
            };
            if let Some((val_start, val_end, quoted)) = matched {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(prefix) = input.get(copied_until..val_start) {
                    buf.push_str(prefix);
                }
                if quoted {
                    let q_char = char::from(bytes.get(val_start).copied().unwrap_or(b'"'));
                    buf.push(q_char);
                    buf.push_str("[REDACTED]");
                    buf.push(q_char);
                } else {
                    buf.push_str("[REDACTED]");
                }
                copied_until = val_end;
                min_pos = val_end;
                let next_chunk = val_end >> 3;
                if next_chunk > chunk_idx {
                    chunk_idx = next_chunk;
                    jumped = true;
                    break;
                }
            }
        }
        if !jumped {
            chunk_idx = chunk_idx.saturating_add(1);
        }
    }

    let rem_base = chunks.len().saturating_mul(8);
    let mut rem_idx = min_pos.saturating_sub(rem_base);
    while let Some(&trigger_byte) = rem.get(rem_idx) {
        let trigger_pos = rem_base.saturating_add(rem_idx);
        if trigger_byte == b':' || trigger_byte == b'=' || (trigger_byte | 0x20) == b'b' {
            let matched = if (trigger_byte | 0x20) == b'b' {
                match_at_b_trigger(input, bytes, trigger_pos, min_pos)
            } else {
                match_kv_before_separator(input, bytes, trigger_pos, min_pos)
            };
            if let Some((val_start, val_end, quoted)) = matched {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(prefix) = input.get(copied_until..val_start) {
                    buf.push_str(prefix);
                }
                if quoted {
                    let q_char = char::from(bytes.get(val_start).copied().unwrap_or(b'"'));
                    buf.push(q_char);
                    buf.push_str("[REDACTED]");
                    buf.push(q_char);
                } else {
                    buf.push_str("[REDACTED]");
                }
                copied_until = val_end;
                min_pos = val_end;
                rem_idx = val_end.saturating_sub(rem_base);
                continue;
            }
        }
        rem_idx = rem_idx.saturating_add(1);
    }

    out.map_or(Cow::Borrowed(input), |mut buf| {
        if let Some(rest) = input.get(copied_until..) {
            buf.push_str(rest);
        }
        Cow::Owned(buf)
    })
}

/// Single-pass O(L) trailing prose punctuation trimmer (`,` `;` `"` optional `'` and unmatched
/// `)`) preserving matched `(...)` inside paths, queries, or fragments (`#471`, `#477`).
fn trim_trailing_prose_single_pass(token: &str, quote_delim: UrlQuoteDelimiter) -> &str {
    let mut paren_depth: usize = 0;
    let mut keep_end: usize = 0;

    for (idx, &b) in token.as_bytes().iter().enumerate() {
        let strippable = match b {
            b',' | b';' | b'"' => true,
            b'\'' => quote_delim == UrlQuoteDelimiter::SingleQuoted,
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
                false
            }
            b')' => {
                if paren_depth == 0 {
                    true
                } else {
                    paren_depth = paren_depth.saturating_sub(1);
                    false
                }
            }
            _ => false,
        };
        if !strippable {
            keep_end = idx.saturating_add(1);
        }
    }

    token.get(..keep_end).unwrap_or("")
}

/// Strips trailing prose punctuation ONLY from the end of a scanned URL token so internal `,`, `;`,
/// unquoted `'`, and matched `(...)` inside paths, queries, or fragments stay inside the URL and
/// get scrubbed completely (`#471`, `#477`).
fn trim_trailing_url_prose_punctuation(token: &str, quote_delim: UrlQuoteDelimiter) -> &str {
    let mut trimmed = token;
    while let Some(&last) = trimmed.as_bytes().last() {
        if matches!(last, b',' | b';' | b'"')
            || (quote_delim == UrlQuoteDelimiter::SingleQuoted && last == b'\'')
        {
            trimmed = trimmed.get(..trimmed.len().saturating_sub(1)).unwrap_or("");
            continue;
        }
        if last == b')' {
            return trim_trailing_prose_single_pass(trimmed, quote_delim);
        }
        break;
    }
    trimmed
}

/// Trims trailing prose punctuation (and trailing `]` only when needed for `url::Url::parse`,
/// preserving closing `]` on bracketed IPv6 host authorities) and parses the URL once (`#471`,
/// `#477`).
fn trim_and_parse_url(token: &str, quote_delim: UrlQuoteDelimiter) -> Option<(url::Url, &str)> {
    let trimmed = trim_trailing_url_prose_punctuation(token, quote_delim);
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let suffix = token.get(trimmed.len()..).unwrap_or("");
        return Some((parsed, suffix));
    }
    let trimmed_brackets = trimmed.trim_end_matches(']');
    if trimmed_brackets.len() < trimmed.len()
        && let Ok(parsed) = url::Url::parse(trimmed_brackets)
    {
        let suffix = token.get(trimmed_brackets.len()..).unwrap_or("");
        return Some((parsed, suffix));
    }
    None
}

const fn is_key_prefix_segment(seg: &str) -> bool {
    match seg.len() {
        2 => {
            seg.eq_ignore_ascii_case("v1")
                || seg.eq_ignore_ascii_case("v2")
                || seg.eq_ignore_ascii_case("v3")
        }
        3 => seg.eq_ignore_ascii_case("key") || seg.eq_ignore_ascii_case("rpc"),
        5 => seg.eq_ignore_ascii_case("token"),
        6 => seg.eq_ignore_ascii_case("apikey"),
        7 => seg.eq_ignore_ascii_case("api-key"),
        _ => false,
    }
}

const fn is_safe_route_keyword(seg: &str) -> bool {
    match seg.len() {
        2 => seg.eq_ignore_ascii_case("ws"),
        3 => seg.eq_ignore_ascii_case("eth"),
        4 => {
            seg.eq_ignore_ascii_case("base")
                || seg.eq_ignore_ascii_case("plan")
                || seg.eq_ignore_ascii_case("diff")
        }
        5 => seg.eq_ignore_ascii_case("sagas"),
        6 => {
            seg.eq_ignore_ascii_case("events")
                || seg.eq_ignore_ascii_case("review")
                || seg.eq_ignore_ascii_case("readyz")
        }
        7 => {
            seg.eq_ignore_ascii_case("mainnet")
                || seg.eq_ignore_ascii_case("compile")
                || seg.eq_ignore_ascii_case("execute")
                || seg.eq_ignore_ascii_case("analyze")
                || seg.eq_ignore_ascii_case("healthz")
                || seg.eq_ignore_ascii_case("metrics")
        }
        8 => {
            seg.eq_ignore_ascii_case("optimism")
                || seg.eq_ignore_ascii_case("arbitrum")
                || seg.eq_ignore_ascii_case("simulate")
        }
        9 => seg.eq_ignore_ascii_case("positions") || seg.eq_ignore_ascii_case("protocols"),
        12 => seg.eq_ignore_ascii_case("openapi.json"),
        _ => false,
    }
}

fn is_sensitive_query_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    let limit = bytes.len().saturating_sub(2);
    let Some(scan_slice) = bytes.get(..limit) else {
        return false;
    };
    for (idx, &b) in scan_slice.iter().enumerate() {
        let Some(tail) = bytes.get(idx..) else {
            break;
        };
        let matched = match b | 0x20 {
            b'k' => starts_with_ascii_ci(tail, b"key"),
            b't' => starts_with_ascii_ci(tail, b"token"),
            b's' => starts_with_ascii_ci(tail, b"secret") || starts_with_ascii_ci(tail, b"session"),
            b'p' => starts_with_ascii_ci(tail, b"pass"),
            b'a' => starts_with_ascii_ci(tail, b"auth"),
            b'b' => starts_with_ascii_ci(tail, b"bearer"),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

fn scrub_url_path(parsed: &mut url::Url, depth: u8, path_scratch: &mut String) {
    // Recursively scrub any embedded URL inside the path FIRST (before `/v1/`..`/token/` segment
    // rewriting can replace `https:` with `[REDACTED]` and hide `://` before `user:pass@`), then
    // scrub API-key path segments immediately following `/v1/`, `/v2/`, `/v3/`, `/apikey/`, etc.
    let nested_path = if parsed.path().contains("://") {
        let scrubbed = match scrub_embedded_urls_depth_cow(parsed.path(), depth.saturating_add(1)) {
            Cow::Borrowed(s) => String::from(s),
            Cow::Owned(s) => s,
        };
        Some(scrubbed)
    } else {
        None
    };
    let path_str = nested_path.as_deref().unwrap_or_else(|| parsed.path());

    let mut prev_is_key_prefix = false;
    let mut rebuilt = false;
    let mut seg_start = 0usize;
    for seg in path_str.split('/') {
        let should_redact = prev_is_key_prefix && !seg.is_empty() && !is_safe_route_keyword(seg);
        if should_redact {
            if rebuilt {
                path_scratch.push('/');
            } else {
                path_scratch.clear();
                if let Some(prefix) = path_str.get(..seg_start) {
                    path_scratch.push_str(prefix);
                }
                rebuilt = true;
            }
            path_scratch.push_str("[REDACTED]");
        } else if rebuilt {
            path_scratch.push('/');
            path_scratch.push_str(seg);
        }
        prev_is_key_prefix = is_key_prefix_segment(seg);
        seg_start = seg_start.saturating_add(seg.len()).saturating_add(1);
    }

    if rebuilt {
        parsed.set_path(path_scratch.as_str());
    } else if let Some(nested) = nested_path.as_deref() {
        parsed.set_path(nested);
    }
}

/// Returns `true` iff `host` is a canonical dotted-quad decimal IPv4 address (`0..=255` octets,
/// no leading zeros) serialized verbatim by `url::Url`.
fn is_canonical_ipv4_host(host: &[u8]) -> bool {
    let mut parts = 0u8;
    let mut idx = 0usize;
    let len = host.len();
    while idx < len {
        parts = parts.saturating_add(1);
        if parts > 4 {
            return false;
        }
        let start = idx;
        let mut val: u16 = 0;
        while let Some(&b) = host.get(idx) {
            if b == b'.' {
                break;
            }
            if !b.is_ascii_digit() {
                return false;
            }
            val = val
                .saturating_mul(10)
                .saturating_add(u16::from(b.saturating_sub(b'0')));
            idx = idx.saturating_add(1);
            if idx.saturating_sub(start) > 3 {
                return false;
            }
        }
        let part_len = idx.saturating_sub(start);
        if part_len == 0 || (part_len > 1 && host.get(start) == Some(&b'0')) || val > 255 {
            return false;
        }
        if idx == len {
            return parts == 4;
        }
        // Advance past `.`; trailing `.` is rejected by failing `idx < len` with `parts < 4` or EOF check.
        idx = idx.saturating_add(1);
        if idx == len {
            return false;
        }
    }
    false
}

/// Returns `true` iff `host` is a canonical lowercase ASCII DNS hostname guaranteed to be
/// accepted and serialized byte-for-byte identically by WHATWG `url::Url` (single linear pass:
/// no IDNA/Punycode, no IPv4-number coercion, no uppercase normalization).
fn is_canonical_ascii_dns_host(host: &[u8]) -> bool {
    let len = host.len();
    if len == 0 || len > 253 {
        return false;
    }
    let mut label_start = 0usize;
    let mut label_has_alpha = false;
    let mut idx = 0usize;

    while let Some(&b) = host.get(idx) {
        if b == b'.' {
            let label_len = idx.saturating_sub(label_start);
            if label_len == 0
                || label_len > 63
                || host.get(label_start) == Some(&b'-')
                || host.get(idx.saturating_sub(1)) == Some(&b'-')
            {
                return false;
            }
            if label_len >= 4
                && host.get(label_start.saturating_add(2)) == Some(&b'-')
                && host.get(label_start.saturating_add(3)) == Some(&b'-')
            {
                return false;
            }
            label_start = idx.saturating_add(1);
            label_has_alpha = false;
        } else if b.is_ascii_lowercase() {
            label_has_alpha = true;
        } else if !b.is_ascii_digit() && b != b'-' {
            return false;
        }
        idx = idx.saturating_add(1);
    }

    let last_len = len.saturating_sub(label_start);
    if last_len == 0
        || last_len > 63
        || !label_has_alpha
        || host.get(label_start) == Some(&b'-')
        || host.get(len.saturating_sub(1)) == Some(&b'-')
    {
        return false;
    }
    if last_len >= 4
        && host.get(label_start.saturating_add(2)) == Some(&b'-')
        && host.get(label_start.saturating_add(3)) == Some(&b'-')
    {
        return false;
    }
    if last_len >= 2
        && host.get(label_start) == Some(&b'0')
        && host.get(label_start.saturating_add(1)) == Some(&b'x')
    {
        return false;
    }
    true
}

/// Zero-allocation single-pass LUT fast path for standard `http`/`https`/`ws`/`wss` URL tokens.
///
/// Streams the redacted URL directly into `out` in one linear pass over `trimmed` without
/// invoking `url::Url::parse`, IDNA `domain_to_ascii`, `Url::set_path`, or `query_pairs_mut`.
/// Any edge case where WHATWG normalization or percent-encoding could differ truncates `out` back
/// to `saved_len` and returns `false` so [`write_redacted_url_token`] falls back fail-closed to
/// `url::Url::parse`.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass LUT WHATWG-equivalent ASCII URL redactor with explicit fail-closed checks"
)]
fn try_write_fast_ascii_url_token(trimmed: &str, suffix: &str, out: &mut String) -> bool {
    let bytes = trimmed.as_bytes();
    let (canonical_scheme, default_port, auth_start): (&str, u16, usize) =
        if bytes.starts_with(b"https://") {
            ("https://", 443, 8)
        } else if bytes.starts_with(b"http://") {
            ("http://", 80, 7)
        } else if bytes.starts_with(b"wss://") {
            ("wss://", 443, 6)
        } else if bytes.starts_with(b"ws://") {
            ("ws://", 80, 5)
        } else {
            return false;
        };

    // 1. Single-pass authority scan up to `/`, `?`, `#`, or EOF.
    let len = bytes.len();
    let mut i = auth_start;
    let mut at_pos: Option<usize> = None;
    let mut first_colon: Option<usize> = None;
    let mut multi_colon_before_at = false;
    let mut colon_after_at: Option<usize> = None;
    let mut userinfo_ok = true;

    while let Some(&b) = bytes.get(i) {
        if matches!(b, b'/' | b'?' | b'#') {
            break;
        }
        let flags = URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0);
        if (flags & URL_F_FRAG) == 0 {
            return false;
        }
        if b == b'@' {
            if at_pos.is_some() {
                return false;
            }
            at_pos = Some(i);
            colon_after_at = None;
        } else if at_pos.is_none() {
            if (flags & URL_F_USERINFO) == 0 {
                userinfo_ok = false;
            }
            if b == b':' {
                if first_colon.is_none() {
                    first_colon = Some(i);
                } else {
                    multi_colon_before_at = true;
                }
            }
        } else if b == b':' {
            if colon_after_at.is_some() {
                return false;
            }
            colon_after_at = Some(i);
        }
        i = i.saturating_add(1);
    }

    let auth_end = i;
    if auth_end == auth_start {
        return false;
    }

    let (has_userinfo, host_start, port_colon) = if let Some(at) = at_pos {
        let ui_len = at.saturating_sub(auth_start);
        // In WHATWG URL parsing, both `@` and `:@` have empty username AND `None` password.
        if !userinfo_ok || ui_len == 0 || (ui_len == 1 && bytes.get(auth_start) == Some(&b':')) {
            return false;
        }
        (true, at.saturating_add(1), colon_after_at)
    } else {
        if multi_colon_before_at {
            return false;
        }
        (false, auth_start, first_colon)
    };

    let (host_end, emit_port) = if let Some(cp) = port_colon {
        let p_start = cp.saturating_add(1);
        let p_len = auth_end.saturating_sub(p_start);
        if p_len == 0 || p_len > 5 || (p_len > 1 && bytes.get(p_start) == Some(&b'0')) {
            return false;
        }
        let Some(port_bytes) = bytes.get(p_start..auth_end) else {
            return false;
        };
        let mut port_val: u32 = 0;
        for &b in port_bytes {
            if !b.is_ascii_digit() {
                return false;
            }
            port_val = port_val
                .saturating_mul(10)
                .saturating_add(u32::from(b.saturating_sub(b'0')));
        }
        let Ok(port_u16) = u16::try_from(port_val) else {
            return false;
        };
        let port_slice = (port_u16 != default_port)
            .then(|| trimmed.get(p_start..auth_end))
            .flatten();
        (cp, port_slice)
    } else {
        (auth_end, None)
    };

    let Some(host_bytes) = bytes.get(host_start..host_end) else {
        return false;
    };
    if !is_canonical_ascii_dns_host(host_bytes) && !is_canonical_ipv4_host(host_bytes) {
        return false;
    }
    let Some(host_str) = trimmed.get(host_start..host_end) else {
        return false;
    };

    let saved_len = out.len();
    out.push_str(canonical_scheme);
    if has_userinfo {
        out.push_str("redacted:redacted@");
    }
    out.push_str(host_str);
    if let Some(port_str) = emit_port {
        out.push(':');
        out.push_str(port_str);
    }

    // 2. Single-pass path scan & segment redaction.
    if bytes.get(i) == Some(&b'/') {
        let mut prev_is_key_prefix = false;
        while bytes.get(i) == Some(&b'/') {
            i = i.saturating_add(1);
            let seg_start = i;
            while let Some(&b) = bytes.get(i) {
                if matches!(b, b'/' | b'?' | b'#') {
                    break;
                }
                if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_PATH) == 0 {
                    out.truncate(saved_len);
                    return false;
                }
                if b == b':'
                    && bytes.get(i.saturating_add(1)) == Some(&b'/')
                    && bytes.get(i.saturating_add(2)) == Some(&b'/')
                {
                    out.truncate(saved_len);
                    return false;
                }
                i = i.saturating_add(1);
            }
            let Some(seg) = trimmed.get(seg_start..i) else {
                out.truncate(saved_len);
                return false;
            };
            if seg == "." || seg == ".." {
                out.truncate(saved_len);
                return false;
            }
            out.push('/');
            if prev_is_key_prefix && !seg.is_empty() && !is_safe_route_keyword(seg) {
                out.push_str("[REDACTED]");
            } else {
                out.push_str(seg);
            }
            prev_is_key_prefix = is_key_prefix_segment(seg);
        }
    } else {
        out.push('/');
    }

    // 3. Single-pass query scan & redaction (strictly `form_urlencoded`-verbatim).
    if bytes.get(i) == Some(&b'?') {
        i = i.saturating_add(1);
        if i >= len || bytes.get(i) == Some(&b'#') {
            out.truncate(saved_len);
            return false;
        }
        out.push('?');
        let mut first_pair = true;
        while i < len && bytes.get(i) != Some(&b'#') {
            let k_start = i;
            while let Some(&b) = bytes.get(i) {
                if b == b'=' {
                    break;
                }
                if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_QUERY) == 0 {
                    out.truncate(saved_len);
                    return false;
                }
                i = i.saturating_add(1);
            }
            if bytes.get(i) != Some(&b'=') || i == k_start {
                out.truncate(saved_len);
                return false;
            }
            let Some(k) = trimmed.get(k_start..i) else {
                out.truncate(saved_len);
                return false;
            };
            i = i.saturating_add(1); // past '='
            if !first_pair {
                out.push('&');
            }
            if is_sensitive_query_key(k) {
                while let Some(&b) = bytes.get(i) {
                    if matches!(b, b'&' | b'#') {
                        break;
                    }
                    if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_FRAG) == 0 {
                        out.truncate(saved_len);
                        return false;
                    }
                    if b == b':'
                        && bytes.get(i.saturating_add(1)) == Some(&b'/')
                        && bytes.get(i.saturating_add(2)) == Some(&b'/')
                    {
                        out.truncate(saved_len);
                        return false;
                    }
                    i = i.saturating_add(1);
                }
                out.push_str(k);
                out.push_str("=%5BREDACTED%5D");
            } else {
                while let Some(&b) = bytes.get(i) {
                    if matches!(b, b'&' | b'#') {
                        break;
                    }
                    if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_QUERY) == 0 {
                        out.truncate(saved_len);
                        return false;
                    }
                    i = i.saturating_add(1);
                }
                if let Some(kv) = trimmed.get(k_start..i) {
                    out.push_str(kv);
                }
            }
            first_pair = false;
            if bytes.get(i) == Some(&b'&') {
                i = i.saturating_add(1);
                if i >= len || bytes.get(i) == Some(&b'#') {
                    out.truncate(saved_len);
                    return false;
                }
            }
        }
    }

    // 4. Validate and drop fragment (matches `parsed.set_fragment(None)`).
    if bytes.get(i) == Some(&b'#') {
        i = i.saturating_add(1);
        while let Some(&b) = bytes.get(i) {
            if (URL_FAST_LUT.get(usize::from(b)).copied().unwrap_or(0) & URL_F_FRAG) == 0 {
                out.truncate(saved_len);
                return false;
            }
            i = i.saturating_add(1);
        }
    }

    out.push_str(suffix);
    true
}

fn write_redacted_url_token(
    token: &str,
    quote_delim: UrlQuoteDelimiter,
    depth: u8,
    out: &mut String,
    path_scratch: &mut String,
    query_scratch: &mut String,
) {
    let trimmed = trim_trailing_url_prose_punctuation(token, quote_delim);
    let suffix = token.get(trimmed.len()..).unwrap_or("");
    if try_write_fast_ascii_url_token(trimmed, suffix, out) {
        return;
    }
    let Some((mut parsed, fallback_suffix)) = trim_and_parse_url(token, quote_delim) else {
        out.push_str("[REDACTED_URL]");
        return;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("redacted");
        let _ = parsed.set_password(Some("redacted"));
    }
    scrub_url_path(&mut parsed, depth, path_scratch);
    scrub_url_query_pairs(&mut parsed, depth, query_scratch);
    if parsed.fragment().is_some() {
        parsed.set_fragment(None);
    }
    out.push_str(parsed.as_str());
    out.push_str(fallback_suffix);
}

fn scrub_url_query_pairs(parsed: &mut url::Url, depth: u8, query_scratch: &mut String) {
    let Some(raw_query) = parsed.query() else {
        return;
    };
    query_scratch.clear();
    query_scratch.push_str(raw_query);
    let mut serializer = parsed.query_pairs_mut();
    serializer.clear();
    for (k, v) in url::form_urlencoded::parse(query_scratch.as_bytes()) {
        let sensitive = is_sensitive_query_key(k.as_ref());
        let scrubbed_k = if k.contains("://") {
            scrub_embedded_urls_depth_cow(k.as_ref(), depth.saturating_add(1))
        } else {
            Cow::Borrowed(k.as_ref())
        };
        let val = if sensitive {
            Cow::Borrowed("[REDACTED]")
        } else if v.contains("://") {
            scrub_embedded_urls_depth_cow(v.as_ref(), depth.saturating_add(1))
        } else {
            Cow::Borrowed(v.as_ref())
        };
        serializer.append_pair(scrubbed_k.as_ref(), val.as_ref());
    }
}

/// Describes an RPC failure to a client without the text that the upstream sent, which goes to the
/// log instead.
pub(crate) fn describe_rpc_error(error: &hpm_rpc::RpcError, trace_id: &str) -> String {
    let detail = error.to_string();
    tracing::warn!(trace_id, error = %hpm_rpc::excerpt(&detail), "RPC failure");
    error.public_message()
}

/// As [`describe_rpc_error`], for an indexer failure that may wrap one.
pub(crate) fn describe_indexer_error(error: &hpm_indexer::IndexerError, trace_id: &str) -> String {
    match error {
        hpm_indexer::IndexerError::Rpc(rpc) => {
            format!("eRPC error: {}", describe_rpc_error(rpc, trace_id))
        }
        other => other.to_string(),
    }
}

/// Maps a [`hpm_runtime::RuntimeError`] into a canonical [`ApiError`].
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive mapping of all RuntimeError variants to canonical RFC 9457 HTTP statuses and HPM codes"
)]
#[must_use]
pub fn map_runtime_error(
    err: hpm_runtime::RuntimeError,
    instance: String,
    trace_id: String,
) -> ApiError {
    match err {
        hpm_runtime::RuntimeError::HclCompile { diagnostics } => ApiError::Unprocessable {
            diag_code: diagnostics
                .diagnostics
                .first()
                .map_or(DiagCode::E0001, |d| d.code),
            title: "HCL Compilation Failed",
            detail: format!(
                "HCL compilation failed with {} diagnostic(s)",
                diagnostics.diagnostics.len()
            ),
            instance,
            trace_id,
            diagnostics: diagnostics.diagnostics,
        },
        hpm_runtime::RuntimeError::Flow(e) => ApiError::Unprocessable {
            diag_code: DiagCode::E4005,
            title: "Flow DAG Planning Failed",
            detail: format!("{e}"),
            instance,
            trace_id,
            diagnostics: Vec::new(),
        },
        hpm_runtime::RuntimeError::Routing(e) => ApiError::Unprocessable {
            diag_code: DiagCode::E6010,
            title: "Convex Routing Failed",
            detail: format!("{e}"),
            instance,
            trace_id,
            diagnostics: Vec::new(),
        },
        hpm_runtime::RuntimeError::Lowering(e) => ApiError::Unprocessable {
            diag_code: DiagCode::E5005,
            title: "Concrete Lowering Failed",
            detail: format!("{e}"),
            instance,
            trace_id,
            diagnostics: Vec::new(),
        },
        hpm_runtime::RuntimeError::Sim(e) => ApiError::Unprocessable {
            diag_code: DiagCode::E7001,
            title: "Local REVM Simulation Failed",
            detail: match e {
                hpm_sim::SimError::RpcUnavailable {
                    chain,
                    block_hash,
                    reason,
                } => {
                    tracing::warn!(trace_id, error = %hpm_rpc::excerpt(&reason), "RPC failure");
                    format!("eRPC state fetch failed on {chain} at block {block_hash}")
                }
                other => other.to_string(),
            },
            instance,
            trace_id,
            diagnostics: Vec::new(),
        },
        hpm_runtime::RuntimeError::Accounting(e) => ApiError::Unprocessable {
            diag_code: DiagCode::E6001,
            title: "Accounting Evaluation Failed",
            detail: format!("{e}"),
            instance,
            trace_id,
            diagnostics: Vec::new(),
        },
        hpm_runtime::RuntimeError::ApprovalRejected { detail } => ApiError::ApprovalRejected {
            diag_code: DiagCode::E8010,
            title: "Approval Verification Failed",
            detail: String::from(detail.as_ref()),
            instance,
            trace_id,
        },
        hpm_runtime::RuntimeError::PostAsyncReapprovalRequired { saga_id, detail } => {
            ApiError::ApprovalRejected {
                diag_code: DiagCode::E8010,
                title: "Post-Async Re-Simulation & Re-Approval Required (FC-07)",
                detail: format!("saga {saga_id:#x}: {detail}"),
                instance,
                trace_id,
            }
        }
        hpm_runtime::RuntimeError::MissingComponent(component) => ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "Required Runtime Subsystem Unavailable",
            detail: format!(
                "runtime subsystem `{component}` is not configured on this hpm-api instance"
            ),
            instance,
            trace_id,
        },
        hpm_runtime::RuntimeError::Rpc(e) => ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "Upstream eRPC Error",
            detail: describe_rpc_error(&e, &trace_id),
            instance,
            trace_id,
        },
        hpm_runtime::RuntimeError::Indexer(hpm_indexer::IndexerError::InvalidInput(msg)) => {
            ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Invalid Historical Analytics Request",
                detail: String::from(msg.as_ref()),
                instance,
                trace_id,
            }
        }
        hpm_runtime::RuntimeError::Indexer(e) => ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "RPC Indexer Error",
            detail: describe_indexer_error(&e, &trace_id),
            instance,
            trace_id,
        },
        hpm_runtime::RuntimeError::InvalidRequest(msg) => ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Runtime Request",
            detail: String::from(msg.as_ref()),
            instance,
            trace_id,
        },
        hpm_runtime::RuntimeError::EmptyHistoryCheckpoints => ApiError::Unprocessable {
            diag_code: DiagCode::E6001,
            title: "No Historical Checkpoints Reconstructed",
            detail: String::from(
                "RPC-only archive reconstruction produced zero historical checkpoints for the requested window",
            ),
            instance,
            trace_id,
            diagnostics: Vec::new(),
        },
        other => ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: format!("{other}"),
            instance,
            trace_id,
        },
    }
}

#[cfg(test)]
mod redaction_tests {
    use axum::http::StatusCode;
    use hpm_domain::{
        DiagCode, Diagnostic, DiagnosticLabel, FileId, FixApplicability, Remediation, Severity,
        SourceSpan, TextEdit,
    };

    use super::{build_problem, redact_secrets};

    #[test]
    fn redacts_bearer_basic_authorization_and_url_api_keys() {
        let s1 = redact_secrets("upstream rejected Authorization: Bearer super_secret_jwt_12345");
        assert!(!s1.contains("super_secret_jwt_12345"), "got: {s1}");

        let s2 = redact_secrets("failed with Basic dXNlcjpwYXNz on endpoint");
        assert!(!s2.contains("dXNlcjpwYXNz"), "got: {s2}");

        let s3 = redact_secrets(
            "RPC error at https://user:topsecret@rpc.example.com/v2/my_live_api_key_987654?api_key=leakme&chain=base",
        );
        assert!(!s3.contains("topsecret"), "got: {s3}");
        assert!(!s3.contains("my_live_api_key_987654"), "got: {s3}");
        assert!(!s3.contains("leakme"), "got: {s3}");
        assert!(s3.contains("chain=base"), "got: {s3}");
    }

    #[test]
    fn redacts_compact_non_whitespace_headers_kv_pairs_json_and_embedded_urls() {
        let synthetic_hex = format!("0x{}", "0123456789abcdef".repeat(4));
        let compact = format!(
            concat!(
                "err(Authorization:BearerCompactTok999,",
                "Bearer=bare_secret_777;",
                "X-HPM-Session:sess_root_secret:caller_0123456789abcdef,",
                "token=tok_val_1,api_key=ak_val_2,apikey=ak_val_3,",
                "secret=sec_val_4,passphrase=\"multi word pass 5\",",
                "private_key={synthetic_hex},",
                "url=\"https://alice:hunter2@eth.rpc.local/v2/alchemy_key_xyz987/ws?token=qtok888&chain=mainnet\")"
            ),
            synthetic_hex = synthetic_hex
        );
        let scrubbed = redact_secrets(compact.as_str());
        for leaked in [
            "BearerCompactTok999",
            "bare_secret_777",
            "sess_root_secret",
            "caller_0123456789abcdef",
            "tok_val_1",
            "ak_val_2",
            "ak_val_3",
            "sec_val_4",
            "multi word pass 5",
            synthetic_hex.as_str(),
            "hunter2",
            "alchemy_key_xyz987",
            "qtok888",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "secret `{leaked}` leaked in compact scrubbed output: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("chain=mainnet"), "got: {scrubbed}");

        let json_payload = r#"{"Authorization":"Bearer eyJsecret.jwt.payload","token_id":42,"secret":"top_sec_val"}"#;
        let scrubbed_json = redact_secrets(json_payload);
        assert!(
            !scrubbed_json.contains("eyJsecret.jwt.payload"),
            "got: {scrubbed_json}"
        );
        assert!(
            !scrubbed_json.contains("top_sec_val"),
            "got: {scrubbed_json}"
        );
        assert!(
            scrubbed_json.contains("\"token_id\":42"),
            "got: {scrubbed_json}"
        );
    }

    #[test]
    fn build_problem_sanitizes_all_nested_diagnostic_fields() {
        let span = SourceSpan {
            file_id: FileId(0),
            start: 0,
            end: 5,
        };
        let diag = Diagnostic {
            code: DiagCode::E1003,
            severity: Severity::Error,
            message: String::from("bad header Authorization:BearerLeakMsg123"),
            primary_span: Some(span),
            labels: vec![DiagnosticLabel {
                span,
                message: String::from("token=label_secret_456"),
                is_primary: true,
            }],
            help: Some(String::from(
                "check https://u:pass_help_789@rpc.local/v2/help_api_key_000",
            )),
            remediations: vec![Remediation {
                message: String::from("remove X-HPM-Session:rem_secret_111"),
                edits: vec![TextEdit {
                    span,
                    replacement: String::from("api_key=edit_secret_222"),
                }],
                applicability: FixApplicability::MaybeIncorrect,
            }],
        };

        let problem = build_problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            DiagCode::E1003,
            "Failed with Bearer=title_secret_000",
            "detail private_key=detail_secret_999",
            String::from("/v1/compile?api_key=inst_secret_333"),
            String::from("trace-123"),
            &[diag],
        );
        let serialized = serde_json::to_string(&problem).expect("serialize problem");
        for leaked in [
            "title_secret_000",
            "detail_secret_999",
            "inst_secret_333",
            "BearerLeakMsg123",
            "label_secret_456",
            "pass_help_789",
            "help_api_key_000",
            "rem_secret_111",
            "edit_secret_222",
        ] {
            assert!(
                !serialized.contains(leaked),
                "nested ProblemDetailsDto leaked `{leaked}`: {serialized}"
            );
        }
    }

    #[test]
    fn redact_secrets_scrubs_ipv6_url_path_keys_and_diagnostic_dtos() {
        let ipv6_sample = "upstream failed [https://[2001:db8::1]:8545/v2/ipv6_secret_key_42?api_key=q_ipv6_99] and https://user:pw_ipv6@[::1]:8545/v3/infura_secret_77";
        let scrubbed = redact_secrets(ipv6_sample);
        for leaked in [
            "ipv6_secret_key_42",
            "q_ipv6_99",
            "pw_ipv6",
            "infura_secret_77",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "IPv6 URL secret `{leaked}` leaked: {scrubbed}"
            );
        }
        assert!(
            scrubbed.contains("[2001:db8::1]:8545"),
            "IPv6 host authority should remain intact: {scrubbed}"
        );
        assert!(
            scrubbed.contains("[::1]:8545"),
            "IPv6 loopback authority should remain intact: {scrubbed}"
        );

        let span = SourceSpan {
            file_id: FileId(0),
            start: 0,
            end: 4,
        };
        let mut env = hpm_domain::DiagnosticEnvelope::new();
        env.push(Diagnostic {
            code: DiagCode::E1003,
            severity: Severity::Error,
            message: String::from(
                "rpc https://[2001:db8::1]:8545/v2/diag_dto_secret_1 failed Authorization:BearerDiagSecret2",
            ),
            primary_span: Some(span),
            labels: vec![DiagnosticLabel {
                span,
                message: String::from("X-HPM-Session:diag_label_secret_3"),
                is_primary: true,
            }],
            help: Some(String::from("remove token=diag_help_secret_4")),
            remediations: vec![Remediation {
                message: String::from("replace api_key=diag_rem_secret_5"),
                edits: vec![TextEdit {
                    span,
                    replacement: String::from("secret=diag_edit_secret_6"),
                }],
                applicability: FixApplicability::MaybeIncorrect,
            }],
        });

        // Shared DTO conversion boundary (`DiagnosticEnvelopeDto::from_domain` + `CompileResponse::from_outcome`)
        // MUST redact secrets even when invoked directly without going through `ApiError`.
        let dto_env = crate::dto::DiagnosticEnvelopeDto::from_domain(&env, Some("test"));
        let compile_resp = crate::dto::CompileResponse::from_outcome(
            &hpm_hcl::CompileOutcome {
                program: None,
                diagnostics: env,
            },
            "test",
            Some(String::from(
                "rendered snippet: https://[2001:db8::1]:8545/v2/rendered_secret_7 Bearer rendered_tok_8",
            )),
        );
        let env_json = serde_json::to_string(&dto_env).expect("serialize DiagnosticEnvelopeDto");
        let resp_json = serde_json::to_string(&compile_resp).expect("serialize CompileResponse");
        for leaked in [
            "diag_dto_secret_1",
            "BearerDiagSecret2",
            "diag_label_secret_3",
            "diag_help_secret_4",
            "diag_rem_secret_5",
            "diag_edit_secret_6",
        ] {
            assert!(
                !env_json.contains(leaked),
                "DiagnosticEnvelopeDto leaked `{leaked}`: {env_json}"
            );
            assert!(
                !resp_json.contains(leaked),
                "CompileResponse diagnostics leaked `{leaked}`: {resp_json}"
            );
        }
        for leaked in ["rendered_secret_7", "rendered_tok_8"] {
            assert!(
                !resp_json.contains(leaked),
                "CompileResponse rendered_diagnostics leaked `{leaked}`: {resp_json}"
            );
        }
    }

    #[test]
    fn redact_secrets_scrubs_short_path_keys_and_url_fragments_while_preserving_safe_routes() {
        // `#465` M2: short (<8 char) path keys after key prefixes + URL fragments MUST be scrubbed.
        assert_eq!(
            redact_secrets("https://[2001:db8::1]:8545/v2/secret"),
            "https://[2001:db8::1]:8545/v2/[REDACTED]"
        );
        assert_eq!(
            redact_secrets("https://rpc.example.com/v2/k"),
            "https://rpc.example.com/v2/[REDACTED]"
        );
        assert_eq!(
            redact_secrets("https://rpc.example.com/apikey/ab#token=xyz_frag_secret"),
            "https://rpc.example.com/apikey/[REDACTED]"
        );
        assert_eq!(
            redact_secrets("https://[2001:db8::1]:8545/rpc/abc#access_token=frag999"),
            "https://[2001:db8::1]:8545/rpc/[REDACTED]"
        );

        // Safe API & chain route segments MUST remain intact.
        for safe in [
            "http://127.0.0.1:8787/v1/compile",
            "http://127.0.0.1:8787/v1/analyze",
            "http://127.0.0.1:8787/v1/plan",
            "http://127.0.0.1:8787/v1/simulate",
            "https://rpc.example.com/v1/mainnet",
            "https://rpc.example.com/v1/base",
        ] {
            assert_eq!(
                redact_secrets(safe),
                safe,
                "safe route `{safe}` was unexpectedly redacted"
            );
        }
    }

    #[test]
    fn redact_secrets_handles_rfc3986_delimiters_inside_urls_and_prose_punctuation() {
        // `#471` M2: `;`, `,`, and balanced `(...)` inside URL path/query/fragment MUST NOT truncate
        // the URL token mid-credential.
        let tricky = "err https://rpc.example.com/v2/abc;def,ghi?api_key=x;y,z&chain=base#frag;s1,s2 and https://[2001:db8::1]:8545/v2/k(1)secret";
        let scrubbed = redact_secrets(tricky);
        for leaked in [
            "abc", "def", "ghi", "x;y,z", "frag", "s1", "s2", "k(1)", "secret",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "RFC 3986 URL credential `{leaked}` leaked: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("chain=base"), "got: {scrubbed}");

        // Balanced parens inside outer prose parens trim only the outer unmatched `)`.
        assert_eq!(
            redact_secrets("(https://[2001:db8::1]:8545/v2/k(1))"),
            "(https://[2001:db8::1]:8545/v2/[REDACTED])"
        );

        // Prose-separated URLs preserve outer `,`, `(...)`, and `;` while scrubbing both keys.
        assert_eq!(
            redact_secrets(
                "first https://rpc.example.com/v2/s1, second (https://rpc.example.com/v2/s2); done"
            ),
            "first https://rpc.example.com/v2/[REDACTED], second (https://rpc.example.com/v2/[REDACTED]); done"
        );
    }

    #[test]
    fn redact_secrets_splits_concatenated_urls_preserves_unquoted_apostrophes_and_stack_parens() {
        // `#477` M2: Comma- and semicolon-concatenated URLs without whitespace MUST be independently
        // parsed and redacted so the second URL's userinfo/path secrets are never absorbed.
        let comma_pair = "https://a.example/v1/mainnet,https://user:pw@b.example/v2/secret";
        let scrubbed_comma = redact_secrets(comma_pair);
        assert_eq!(
            scrubbed_comma,
            "https://a.example/v1/mainnet,https://redacted:redacted@b.example/v2/[REDACTED]"
        );

        let semi_pair = "https://a.example/v2/s1;https://user:pw@b.example/v2/s2";
        let scrubbed_semi = redact_secrets(semi_pair);
        assert_eq!(
            scrubbed_semi,
            "https://a.example/v2/[REDACTED];https://redacted:redacted@b.example/v2/[REDACTED]"
        );

        // Unquoted literal apostrophe inside RFC 3986 path stays inside the token and redacts cleanly;
        // single-quoted URL preserves outer `'...'` quotes while redacting the inner key.
        assert_eq!(
            redact_secrets("https://a.example/v2/abc'def"),
            "https://a.example/v2/[REDACTED]"
        );
        assert_eq!(
            redact_secrets("'https://a.example/v2/abc'"),
            "'https://a.example/v2/[REDACTED]'"
        );

        // Exact stack-depth parenthesis trimming: an earlier unmatched `)` does NOT detach a later
        // matched `)`, while outer enclosing `(...)` trims ONLY the outer unmatched `)`.
        assert_eq!(
            redact_secrets("https://a.example/v2/a)b(c)"),
            "https://a.example/v2/[REDACTED]"
        );
        assert_eq!(
            redact_secrets("(https://a.example/v2/a)b(c))"),
            "(https://a.example/v2/[REDACTED])"
        );
    }

    #[test]
    fn redact_secrets_preserves_query_and_fragment_boundaries_and_scrubs_nested_query_urls() {
        // `#483` M2: URL-shaped sensitive query values & fragments MUST NOT split the outer URL.
        for sample in [
            "https://a.example/v1/mainnet?api_key=https://secret-host/secret_key",
            "https://a.example/v1/mainnet?token=tok://secret_value",
            "https://a.example/v1/mainnet#https://secret-host/frag_secret",
            "https://a.example/v1/mainnet#tok://frag_secret",
        ] {
            let scrubbed = redact_secrets(sample);
            for leaked in [
                "secret-host",
                "secret_key",
                "secret_value",
                "frag_secret",
                "tok://",
            ] {
                assert!(
                    !scrubbed.contains(leaked),
                    "query/fragment URL secret `{leaked}` leaked in `{scrubbed}` (from `{sample}`)"
                );
            }
        }

        // Non-sensitive query params carrying embedded or comma-concatenated URLs MUST be
        // recursively scrubbed (both raw and percent-encoded).
        for sample in [
            "https://a.example/v1/mainnet?next=https://user:pw_nested@b.example/v2/secret_nested",
            "https://a.example/v1/mainnet?foo=bar,https://user:pw_nested@b.example/v2/secret_nested",
            "https://a.example/v1/mainnet?next=https%3A%2F%2Fuser%3Apw_nested%40b.example%2Fv2%2Fsecret_nested",
        ] {
            let scrubbed = redact_secrets(sample);
            for leaked in ["pw_nested", "secret_nested"] {
                assert!(
                    !scrubbed.contains(leaked),
                    "nested query URL secret `{leaked}` leaked in `{scrubbed}` (from `{sample}`)"
                );
            }
        }

        // Malformed nested `https://http://...` fails closed to `[REDACTED_URL]`.
        let malformed = redact_secrets("https://http://user:pw_mal@b.example/v2/secret_mal");
        assert!(!malformed.contains("pw_mal"), "got: {malformed}");
        assert!(!malformed.contains("secret_mal"), "got: {malformed}");
    }

    #[test]
    fn redact_secrets_tracks_nested_ipv6_brackets_query_names_and_nested_paths() {
        // `#489` M2: Raw nested IPv6 URL inside query (both bare and enclosed in outer prose `[...]`)
        // MUST NOT terminate at the inner `]`.
        for sample in [
            "https://a.example/v1/mainnet?next=https://[2001:db8::1]:8545/v2/ipv6_nested_secret",
            "[https://a.example/v1/mainnet?next=https://[2001:db8::1]:8545/v2/ipv6_nested_secret]",
        ] {
            let scrubbed = redact_secrets(sample);
            assert!(
                !scrubbed.contains("ipv6_nested_secret"),
                "nested IPv6 URL secret leaked in `{scrubbed}` (from `{sample}`)"
            );
            if sample.starts_with('[') {
                assert!(
                    scrubbed.starts_with('[') && scrubbed.ends_with(']'),
                    "outer prose brackets should be preserved: `{scrubbed}`"
                );
            }
        }

        // Embedded/comma-concatenated URLs inside query parameter NAMES (`k`) MUST be scrubbed.
        for sample in [
            "https://a.example/v1/mainnet?foo,https://user:pw_k@b.example/v2/k_secret=1",
            "https://a.example/v1/mainnet?a=1&https://user:pw_k2@b.example/v2/k_secret2",
        ] {
            let scrubbed = redact_secrets(sample);
            for leaked in ["pw_k", "k_secret", "pw_k2", "k_secret2"] {
                assert!(
                    !scrubbed.contains(leaked),
                    "query-name URL secret `{leaked}` leaked in `{scrubbed}` (from `{sample}`)"
                );
            }
        }

        // Nested URL inside rebuilt path (`/proxy/https://...` AND `/v2/https://...`) MUST scrub
        // userinfo & path key even when immediately preceded by a key-prefix segment (`/v2/`).
        for sample in [
            "https://a.example/proxy/https://user:pw_p@b.example/v2/p_secret",
            "https://a.example/v2/https://user:pw_v2@b.example/v2/v2_secret",
        ] {
            let nested_path = redact_secrets(sample);
            for leaked in ["pw_p", "p_secret", "pw_v2", "v2_secret"] {
                assert!(
                    !nested_path.contains(leaked),
                    "nested path URL secret `{leaked}` leaked in `{nested_path}` (from `{sample}`)"
                );
            }
        }
    }

    /// Reference implementation mirroring the pre-optimization `e892d2de` `redact_secrets`
    /// semantics verbatim for differential byte-for-byte parity verification.
    mod reference_redactor {
        use super::super::{MAX_URL_SCRUB_DEPTH, UrlQuoteDelimiter};

        pub(super) fn redact_secrets(input: &str) -> String {
            let url_scrubbed = scrub_embedded_urls_depth(input, 0);
            scrub_credential_patterns(url_scrubbed.as_str())
        }

        fn is_known_url_scheme(scheme: &str) -> bool {
            matches!(
                scheme.to_ascii_lowercase().as_str(),
                "http"
                    | "https"
                    | "ws"
                    | "wss"
                    | "postgres"
                    | "postgresql"
                    | "redis"
                    | "rediss"
                    | "amqp"
                    | "amqps"
                    | "ftp"
                    | "ftps"
                    | "grpc"
                    | "grpcs"
                    | "mongodb"
                    | "mysql"
                    | "sqlite"
                    | "rpc"
            )
        }

        fn find_next_embedded_url_start(tail: &str) -> Option<usize> {
            let prefix_limit = tail.find(['?', '#']).unwrap_or(tail.len());
            let prefix = tail.get(..prefix_limit)?;
            let bytes = prefix.as_bytes();
            let mut search_pos = 0usize;
            while let Some(slice) = prefix.get(search_pos..) {
                let rel = slice.find("://")?;
                let sep_pos = search_pos.saturating_add(rel);
                let mut start = sep_pos;
                while start > 0 {
                    let prev = bytes.get(start.saturating_sub(1)).copied().unwrap_or(0);
                    if prev.is_ascii_alphanumeric() || matches!(prev, b'+' | b'-' | b'.') {
                        start = start.saturating_sub(1);
                    } else {
                        break;
                    }
                }
                if start < sep_pos
                    && (start == 0
                        || matches!(bytes.get(start.saturating_sub(1)), Some(b',' | b';')))
                    && prefix.get(start..sep_pos).is_some_and(is_known_url_scheme)
                {
                    return Some(start);
                }
                search_pos = sep_pos.saturating_add(3);
            }
            None
        }

        fn scrub_embedded_urls_depth(input: &str, depth: u8) -> String {
            if depth >= MAX_URL_SCRUB_DEPTH {
                return String::from("[REDACTED_URL]");
            }
            let bytes = input.as_bytes();
            let mut out = String::with_capacity(input.len());
            let mut cursor = 0usize;

            while let Some(rest) = input.get(cursor..) {
                let Some(rel) = rest.find("://") else {
                    out.push_str(rest);
                    break;
                };
                let scheme_end = cursor.saturating_add(rel);
                let mut scheme_start = scheme_end;
                while scheme_start > cursor {
                    let prev = bytes
                        .get(scheme_start.saturating_sub(1))
                        .copied()
                        .unwrap_or(0);
                    if prev.is_ascii_alphanumeric() || matches!(prev, b'+' | b'-' | b'.') {
                        scheme_start = scheme_start.saturating_sub(1);
                    } else {
                        break;
                    }
                }
                if scheme_start == scheme_end
                    || !bytes.get(scheme_start).is_some_and(u8::is_ascii_alphabetic)
                {
                    let next_pos = scheme_end.saturating_add(3);
                    if let Some(chunk) = input.get(cursor..next_pos) {
                        out.push_str(chunk);
                    }
                    cursor = next_pos;
                    continue;
                }

                let quote_delim = if scheme_start > 0
                    && bytes.get(scheme_start.saturating_sub(1)) == Some(&b'\'')
                {
                    UrlQuoteDelimiter::SingleQuoted
                } else {
                    UrlQuoteDelimiter::Unquoted
                };
                let after_sep = scheme_end.saturating_add(3);
                let mut url_end = input.len();
                if let Some(tail) = input.get(after_sep..) {
                    if let Some(next_url_rel) = find_next_embedded_url_start(tail) {
                        url_end = url_end.min(after_sep.saturating_add(next_url_rel));
                    }
                    let scan_limit = url_end.saturating_sub(after_sep);
                    if let Some(scan_tail) = tail.get(..scan_limit) {
                        let mut bracket_depth: usize = 0;
                        for (offset, ch) in scan_tail.char_indices() {
                            if ch == '[' {
                                bracket_depth = bracket_depth.saturating_add(1);
                                continue;
                            }
                            if ch == ']' {
                                if bracket_depth > 0 {
                                    bracket_depth = bracket_depth.saturating_sub(1);
                                    continue;
                                }
                                url_end = after_sep.saturating_add(offset);
                                break;
                            }
                            if ch.is_whitespace()
                                || ch.is_control()
                                || (ch == '\'' && quote_delim == UrlQuoteDelimiter::SingleQuoted)
                                || matches!(
                                    ch,
                                    '"' | '<' | '>' | '{' | '}' | '`' | '|' | '\\' | '^'
                                )
                            {
                                url_end = after_sep.saturating_add(offset);
                                break;
                            }
                        }
                    }
                }

                if let Some(prefix) = input.get(cursor..scheme_start) {
                    out.push_str(prefix);
                }
                if let Some(raw_url) = input.get(scheme_start..url_end) {
                    out.push_str(&redact_url_token(raw_url, quote_delim, depth));
                }
                cursor = url_end;
            }

            out
        }

        fn is_key_boundary_before(bytes: &[u8], pos: usize) -> bool {
            if pos == 0 {
                return true;
            }
            let prev = bytes.get(pos.saturating_sub(1)).copied().unwrap_or(0);
            !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
        }

        const fn is_value_stop_char(ch: char) -> bool {
            ch.is_whitespace()
                || matches!(
                    ch,
                    ',' | ';' | '"' | '\'' | ')' | ']' | '}' | '&' | '<' | '>' | '`'
                )
        }

        fn consume_value_end(input: &str, start: usize) -> usize {
            let Some(tail) = input.get(start..) else {
                return input.len();
            };
            let bytes = tail.as_bytes();
            if let Some(&quote @ (b'"' | b'\'')) = bytes.first() {
                let mut escaped = false;
                for (offset, ch) in tail.char_indices().skip(1) {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if ch == '\\' {
                        escaped = true;
                        continue;
                    }
                    if u8::try_from(u32::from(ch)).ok() == Some(quote) {
                        return start.saturating_add(offset).saturating_add(1);
                    }
                }
                return input.len();
            }

            let mut end = input.len();
            for (offset, ch) in tail.char_indices() {
                if is_value_stop_char(ch) {
                    end = start.saturating_add(offset);
                    break;
                }
            }
            end
        }

        fn skip_ascii_hspace(bytes: &[u8], mut pos: usize) -> usize {
            while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
                pos = pos.saturating_add(1);
            }
            pos
        }

        fn try_match_secret_span(
            input: &str,
            lower: &str,
            pos: usize,
        ) -> Option<(usize, usize, bool)> {
            const KV_OR_HEADER_KEYS: [&str; 17] = [
                "x-hpm-session",
                "authorization",
                "access_token",
                "refresh_token",
                "session_token",
                "private_key",
                "secret_key",
                "auth_token",
                "passphrase",
                "x-api-key",
                "priv_key",
                "mnemonic",
                "password",
                "api_key",
                "apikey",
                "secret",
                "token",
            ];
            const SCHEME_KEYS: [&str; 2] = ["bearer", "basic"];

            let bytes = input.as_bytes();
            if !is_key_boundary_before(bytes, pos) {
                return None;
            }
            let tail_lower = lower.get(pos..)?;

            for key in SCHEME_KEYS {
                if tail_lower.starts_with(key) {
                    let after_key = pos.saturating_add(key.len());
                    let next_byte = bytes.get(after_key).copied()?;
                    if matches!(next_byte, b':' | b'=') {
                        let val_start = skip_ascii_hspace(bytes, after_key.saturating_add(1));
                        let quoted = matches!(bytes.get(val_start), Some(b'"' | b'\''));
                        let val_end = consume_value_end(input, val_start);
                        if val_end > val_start {
                            return Some((val_start, val_end, quoted));
                        }
                    } else if matches!(next_byte, b' ' | b'\t') {
                        let val_start = skip_ascii_hspace(bytes, after_key);
                        let quoted = matches!(bytes.get(val_start), Some(b'"' | b'\''));
                        let val_end = consume_value_end(input, val_start);
                        if val_end > val_start {
                            return Some((val_start, val_end, quoted));
                        }
                    }
                }
            }

            for key in KV_OR_HEADER_KEYS {
                if tail_lower.starts_with(key) {
                    let mut sep_pos = pos.saturating_add(key.len());
                    if matches!(bytes.get(sep_pos), Some(b'"' | b'\'')) {
                        sep_pos = sep_pos.saturating_add(1);
                    }
                    sep_pos = skip_ascii_hspace(bytes, sep_pos);
                    let Some(&sep_byte) = bytes.get(sep_pos) else {
                        continue;
                    };
                    if matches!(sep_byte, b':' | b'=') {
                        let val_start = skip_ascii_hspace(bytes, sep_pos.saturating_add(1));
                        let quoted = matches!(bytes.get(val_start), Some(b'"' | b'\''));
                        let mut val_end = consume_value_end(input, val_start);
                        if !quoted
                            && key == "authorization"
                            && let Some(word) = lower.get(val_start..val_end)
                            && matches!(word, "bearer" | "basic" | "token" | "apikey")
                        {
                            let next_start = skip_ascii_hspace(bytes, val_end);
                            if next_start > val_end {
                                let next_end = consume_value_end(input, next_start);
                                if next_end > next_start {
                                    val_end = next_end;
                                }
                            }
                        }
                        if val_end > val_start {
                            return Some((val_start, val_end, quoted));
                        }
                    } else if key == "authorization"
                        && let Some(after_auth) = lower.get(sep_pos..)
                        && (after_auth.starts_with("bearer") || after_auth.starts_with("basic"))
                    {
                        let scheme_len = if after_auth.starts_with("bearer") {
                            6usize
                        } else {
                            5usize
                        };
                        let after_scheme = sep_pos.saturating_add(scheme_len);
                        let next_start = skip_ascii_hspace(bytes, after_scheme);
                        if next_start > after_scheme {
                            let quoted = matches!(bytes.get(next_start), Some(b'"' | b'\''));
                            let val_end = consume_value_end(input, next_start);
                            if val_end > next_start {
                                return Some((next_start, val_end, quoted));
                            }
                        }
                    }
                }
            }

            None
        }

        fn scrub_credential_patterns(input: &str) -> String {
            let lower = input.to_ascii_lowercase();
            let mut out = String::with_capacity(input.len());
            let mut cursor = 0usize;

            while let Some(rest) = input.get(cursor..) {
                if rest.is_empty() {
                    break;
                }
                if let Some((val_start, val_end, quoted)) =
                    try_match_secret_span(input, lower.as_str(), cursor)
                {
                    if let Some(prefix) = input.get(cursor..val_start) {
                        out.push_str(prefix);
                    }
                    if quoted {
                        let q = input.as_bytes().get(val_start).copied().unwrap_or(b'"');
                        let q_char = char::from(q);
                        out.push(q_char);
                        out.push_str("[REDACTED]");
                        out.push(q_char);
                    } else {
                        out.push_str("[REDACTED]");
                    }
                    cursor = val_end;
                    continue;
                }

                let Some(ch) = rest.chars().next() else {
                    break;
                };
                out.push(ch);
                cursor = cursor.saturating_add(ch.len_utf8());
            }

            out
        }

        fn trailing_close_paren_is_unmatched(s: &str) -> bool {
            let Some(prefix) = s.strip_suffix(')') else {
                return false;
            };
            let mut depth: usize = 0;
            for ch in prefix.chars() {
                if ch == '(' {
                    depth = depth.saturating_add(1);
                } else if ch == ')' {
                    depth = depth.saturating_sub(1);
                }
            }
            depth == 0
        }

        fn trim_trailing_url_prose_punctuation(
            token: &str,
            quote_delim: UrlQuoteDelimiter,
        ) -> (&str, &str) {
            let mut trimmed = token;
            loop {
                if let Some(stripped) = trimmed.strip_suffix([',', ';', '"']) {
                    trimmed = stripped;
                    continue;
                }
                if quote_delim == UrlQuoteDelimiter::SingleQuoted
                    && let Some(stripped) = trimmed.strip_suffix('\'')
                {
                    trimmed = stripped;
                    continue;
                }
                if trailing_close_paren_is_unmatched(trimmed)
                    && let Some(stripped) = trimmed.strip_suffix(')')
                {
                    trimmed = stripped;
                    continue;
                }
                break;
            }
            if url::Url::parse(trimmed).is_err() {
                trimmed = trimmed.trim_end_matches(']');
            }
            let suffix = token.get(trimmed.len()..).unwrap_or("");
            (trimmed, suffix)
        }

        fn redact_url_token(token: &str, quote_delim: UrlQuoteDelimiter, depth: u8) -> String {
            let (trimmed, suffix) = trim_trailing_url_prose_punctuation(token, quote_delim);
            let Ok(mut parsed) = url::Url::parse(trimmed) else {
                return String::from("[REDACTED_URL]");
            };
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("redacted");
                let _ = parsed.set_password(Some("redacted"));
            }
            let (path_str, mut changed_path) = if parsed.path().contains("://") {
                (
                    scrub_embedded_urls_depth(parsed.path(), depth.saturating_add(1)),
                    true,
                )
            } else {
                (String::from(parsed.path()), false)
            };
            let segs: Vec<&str> = path_str.split('/').collect();
            let mut rebuilt = String::with_capacity(path_str.len());
            for (i, seg) in segs.iter().enumerate() {
                if i > 0 {
                    rebuilt.push('/');
                }
                let prev_is_key_prefix = i > 0
                    && segs.get(i.saturating_sub(1)).is_some_and(|prev| {
                        matches!(
                            prev.to_ascii_lowercase().as_str(),
                            "v1" | "v2" | "v3" | "apikey" | "api-key" | "key" | "rpc" | "token"
                        )
                    });
                let seg_lower = seg.to_ascii_lowercase();
                let is_safe_route_keyword = matches!(
                    seg_lower.as_str(),
                    "mainnet"
                        | "base"
                        | "optimism"
                        | "arbitrum"
                        | "eth"
                        | "compile"
                        | "plan"
                        | "simulate"
                        | "execute"
                        | "analyze"
                        | "positions"
                        | "protocols"
                        | "sagas"
                        | "events"
                        | "ws"
                        | "diff"
                        | "review"
                        | "openapi.json"
                        | "healthz"
                        | "readyz"
                        | "metrics"
                );
                if prev_is_key_prefix && !seg.is_empty() && !is_safe_route_keyword {
                    rebuilt.push_str("[REDACTED]");
                    changed_path = true;
                } else {
                    rebuilt.push_str(seg);
                }
            }
            if changed_path {
                parsed.set_path(rebuilt.as_str());
            }
            scrub_url_query_pairs(&mut parsed, depth);
            if parsed.fragment().is_some() {
                parsed.set_fragment(None);
            }
            format!("{parsed}{suffix}")
        }

        fn scrub_url_query_pairs(parsed: &mut url::Url, depth: u8) {
            if parsed.query().is_none() {
                return;
            }
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| {
                    let kl = k.to_ascii_lowercase();
                    let sensitive = kl.contains("key")
                        || kl.contains("token")
                        || kl.contains("secret")
                        || kl.contains("pass")
                        || kl.contains("auth")
                        || kl.contains("session")
                        || kl.contains("bearer");
                    let scrubbed_k = if k.contains("://") {
                        scrub_embedded_urls_depth(k.as_ref(), depth.saturating_add(1))
                    } else {
                        String::from(k.as_ref())
                    };
                    let val = if sensitive {
                        String::from("[REDACTED]")
                    } else if v.contains("://") {
                        scrub_embedded_urls_depth(v.as_ref(), depth.saturating_add(1))
                    } else {
                        String::from(v.as_ref())
                    };
                    (scrubbed_k, val)
                })
                .collect();
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
        }
    }

    #[test]
    fn ascii_byte_classification_helpers_match_char_predicates_exhaustively() {
        for b in 0u8..=127u8 {
            let ch = char::from(b);
            assert_eq!(
                b <= 0x20 || b == 0x7F,
                ch.is_whitespace() || ch.is_control(),
                "URL ASCII whitespace/control mismatch on byte {b:#04x}"
            );
            assert_eq!(
                matches!(b, 0x09..=0x0D | b' '),
                ch.is_whitespace(),
                "value ASCII whitespace mismatch on byte {b:#04x}"
            );
            // Exhaustively verify `is_fast_url_path_byte` and `is_fast_form_urlencoded_byte`
            // against live `url::Url::parse` and `url::form_urlencoded::Serializer`!
            if super::is_fast_url_path_byte(b) && b != b'/' {
                let sample = format!("https://a.example/x{ch}y");
                let mut parsed = url::Url::parse(&sample).expect("fast path byte must parse");
                assert_eq!(
                    parsed.as_str(),
                    sample.as_str(),
                    "fast path byte {b:#04x} ({ch:?}) was altered by url::Url"
                );
                let replaced = format!("/v2/[REDACTED]/x{ch}y");
                parsed.set_path(replaced.as_str());
                assert_eq!(
                    parsed.path(),
                    replaced.as_str(),
                    "fast path byte {b:#04x} ({ch:?}) was altered by Url::set_path"
                );
            }
            if super::is_fast_form_urlencoded_byte(b) {
                let sample = format!("https://a.example/?k{ch}=v{ch}");
                let mut parsed = url::Url::parse(&sample).expect("fast query byte must parse");
                let pairs: Vec<(String, String)> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                parsed.query_pairs_mut().clear().extend_pairs(pairs);
                assert_eq!(
                    parsed.as_str(),
                    sample.as_str(),
                    "fast query byte {b:#04x} ({ch:?}) was altered by form_urlencoded"
                );
            }
        }
        // Exhaustively verify SWAR credential trigger scanner matches scalar scan on every byte.
        for b in 0u8..=255u8 {
            let expected = b == b':' || b == b'=' || b == b'b' || b == b'B';
            for pad in 0usize..=10 {
                let mut buf = vec![b'z'; pad];
                buf.push(b);
                buf.extend_from_slice(b"zzzz");
                let expected_idx = expected.then_some(pad);
                assert_eq!(
                    super::next_credential_trigger(&buf, 0),
                    expected_idx,
                    "SWAR credential trigger mismatch on byte {b:#04x} at pad {pad}"
                );
            }
        }
    }

    #[test]
    fn fast_ascii_url_and_swar_credential_edge_cases_match_reference_byte_for_byte() {
        const EDGE_CASES: &[&str] = &[
            // Standard fast-path URLs (ports, default ports, IPv4, localhost, userinfo, queries, fragments)
            "http://127.0.0.1:8787/v1/compile",
            "http://127.0.0.1:80/v2/secret_default_port",
            "https://rpc.example.com:443/v2/secret_default_https?api_key=leak1&chain=base#frag",
            "ws://localhost:8545/v2/ws_key",
            "wss://ws.example.com:443/v3/wss_key?token=abc=def&mode=fast#top",
            "https://user:pass@rpc.example.com/v2/k1?api_key=q1&chain=base#f",
            "https://a:b:c@rpc.example.com/v2/k1b",
            "https://:a:b@rpc.example.com/v2/k1c",
            "https://user@rpc.example.com/v2/k2",
            "https://user:@rpc.example.com/v2/k2b",
            "https://:pass@rpc.example.com/v2/k3",
            "https://:@rpc.example.com/v2/k4",
            "https://::@rpc.example.com/v2/k5",
            "https://0x1.example.com/v2/k6",
            "https://rpc.example.com//v2/double_slash_secret",
            "https://rpc.example.com/v2/k7?foo=a=b&api_key=c=d",
            "https://:80/v2/empty_host_with_port",
            "https://rpc.example.com",
            "https://rpc.example.com?api_key=q1&chain=base",
            "https://rpc.example.com#frag_only",
            "https://rpc.example.com:0/v2/zero_port_key",
            // Tricky WHATWG URL edge cases that MUST fall back cleanly and match reference
            "https://@rpc.example.com/v2/empty_userinfo_key",
            "https://a@b@rpc.example.com/v2/double_at_key",
            "https://RPC.EXAMPLE.COM/v2/uppercase_host_key",
            "HTTPS://rpc.example.com/v2/uppercase_scheme_key",
            "https://rpc.example.com:/v2/empty_port_key",
            "https://rpc.example.com:0443/v2/leading_zero_port_key",
            "https://rpc.example.com:08545/v2/leading_zero_custom_port_key",
            "https://rpc.example.com:99999/v2/overflow_port_key",
            "https://127.0.0.01/v2/octal_ipv4_key",
            "https://127.1/v2/short_ipv4_key",
            "https://0x7f.0.0.1/v2/hex_ipv4_key",
            "https://2130706433/v2/decimal_ipv4_key",
            "https://foo.123/v2/numeric_tld_key",
            "https://foo.0x1/v2/hex_tld_key",
            "https://xn--bcher-kva.example/v2/punycode_key",
            "https://xn--invalid---/v2/bad_punycode_key",
            "https://rpc.example.com./v2/trailing_dot_host_key",
            "https://.rpc.example.com/v2/leading_dot_host_key",
            "https://rpc..example.com/v2/double_dot_host_key",
            "https://-rpc.example.com/v2/leading_hyphen_key",
            "https://rpc.example.com/v2/secret/..",
            "https://rpc.example.com/v2/..",
            "https://rpc.example.com/v2/./secret",
            "https://rpc.example.com/v2/%2e%2e/secret",
            "https://rpc.example.com/v2/secret?flag&chain=base",
            "https://rpc.example.com/v2/secret?a=1&&b=2",
            "https://rpc.example.com/v2/secret?chain=a+b&k=v~1",
            "https://rpc.example.com/v2/secret?",
            "https://rpc.example.com\\v2\\backslash_key",
            // Tricky SWAR credential trigger edge cases (`:`, `=`, `b`/`B`, compact authorization)
            "AuthorizationBearer compact_no_space_secret",
            "AuthorizationBasic compact_basic_secret",
            "my_AuthorizationBearer keep_boundary_ok",
            "Authorization\"Bearer quoted_auth_secret",
            "Authorization\"  Bearer quoted_spaced_secret",
            "Authorization\" : \"Bearer json_spaced_secret\"",
            "Authorization: \nBearer newline_after_colon_secret",
            "Authorization: \"\" Bearer empty_quoted_then_bearer",
            "Authorization \"Bearer\": \"not_scheme_key\"",
            "token=a\" : x token=\"v1\"secret=v2",
            "token\"\" : not_a_match token' : single_quoted_key_secret",
            "secret=val1=val2 bearer=foo:bar basic:baz=qux",
            "x-hpm-session:s1 access_token=s2 refresh_token=s3 session_token=s4 auth_token=s5",
            "private_key:p1 secret_key:p2 x-api-key:p3 priv_key:p4 api_key:p5 apikey:p6",
            "mnemonic:m1 passphrase:e1 password:d1 secret:t1 token:n1",
        ];

        for &case in EDGE_CASES {
            assert_eq!(
                redact_secrets(case),
                reference_redactor::redact_secrets(case),
                "fast URL / SWAR credential edge-case parity mismatch on `{case}`"
            );
        }
    }

    #[test]
    fn fast_ascii_url_fastpath_hit_and_fallback_contract() {
        // Verify standard ASCII URLs take the zero-alloc fast path while WHATWG edge cases
        // cleanly fall back (`false`) leaving `out` unchanged.
        for fast_url in [
            "http://127.0.0.1:8787/v1/compile",
            "https://rpc.example.com/v2/secret_key_0",
            "https://user:pw@rpc.example.com:8545/v2/k1?api_key=q1&chain=base#frag",
            "wss://localhost:8545/v3/tok_99?chain=mainnet",
        ] {
            let mut probe = String::from("prefix:");
            assert!(
                super::try_write_fast_ascii_url_token(fast_url, "", &mut probe),
                "expected fast ASCII URL path for `{fast_url}`"
            );
            assert_eq!(
                probe,
                format!("prefix:{}", super::scrub_embedded_urls_cow(fast_url))
            );
            assert_eq!(
                redact_secrets(fast_url),
                reference_redactor::redact_secrets(fast_url)
            );
        }
        for fallback_url in [
            "https://:@rpc.example.com/v2/k4",
            "https://@rpc.example.com/v2/k",
            "https://RPC.EXAMPLE.COM/v2/k",
            "https://rpc.example.com:0443/v2/k",
            "https://127.0.0.01/v2/k",
            "https://foo.0x1/v2/k",
            "https://xn--bcher-kva.example/v2/k",
            "https://rpc.example.com/v2/secret/..",
            "https://rpc.example.com/v2/k?flag&chain=base",
            "https://[2001:db8::1]:8545/v2/k",
        ] {
            let mut probe = String::from("keep:");
            assert!(
                !super::try_write_fast_ascii_url_token(fallback_url, "", &mut probe),
                "expected fallback for `{fallback_url}`"
            );
            assert_eq!(
                probe, "keep:",
                "failed fast-path probe must truncate `out` cleanly for `{fallback_url}`"
            );
        }
    }

    #[test]
    fn differential_parity_matches_reference_across_urls_credentials_utf8_and_edge_cases() {
        const CORPUS: &[&str] = &[
            // Clean strings & degenerate `://` sequences
            "",
            "a",
            "workspace \"prod\" position \"eth_usdc\" failed invariant check: target health factor 1.85 below floor 2.00 on chain base block 29481022.",
            "://bare_separator",
            "123://numeric_scheme_ignored",
            "foo_bar://underscore_scheme_ignored",
            "123://prefix https://u:pw@rpc.example/v2/secret_after_invalid",
            "trailing http://",
            "https://http://user:pw@b.example/v2/nested_malformed",
            "https://[unclosed_ipv6/v2/secret",
            // Known & mixed-case URL schemes + concatenated lists
            "HTTP://USER:PASS@RPC.EXAMPLE.COM/V2/MyKey_01",
            "wss://u:p@ws.example/v3/ws_key,POSTGRESQL://admin:s3cr3t@db.local:5432/prod;redis://:pw@cache.local:6379/0",
            "amqp://u:p@mq.local,amqps://u:p@mq.local;ftp://u:p@f.local,ftps://u:p@f.local",
            "grpc://u:p@g.local,grpcs://u:p@g.local;mongodb://u:p@m.local,mysql://u:p@m.local",
            "sqlite://u:p@s.local,rpc://u:p@r.local;rediss://u:p@r.local,ws://u:p@w.local",
            "https://a.example/v1/mainnet,custom://u:p@c.example/v2/not_split",
            // Path key prefixes, chained prefixes, and safe routes (mixed case)
            "https://rpc.example/v1/v2/chained_secret/ws",
            "https://rpc.example/V1/MAINNET https://rpc.example/API-KEY/Secret123 https://rpc.example/Token/Tok999",
            "https://rpc.example/v2/ https://rpc.example/v1/OPENAPI.JSON https://rpc.example/v1/HeAlThZ",
            "https://rpc.example/key/k1 https://rpc.example/rpc/r1 https://rpc.example/apikey/a1",
            // Nested parens, quotes, brackets, prose punctuation
            "(https://[2001:db8::1]:8545/v2/k(1))",
            "(https://a.example/v2/a)b(c))",
            "((https://a.example/v2/k(1)(2)),);",
            "https://a.example/v2/k(1,);\"",
            "https://a.example/v2/k(1,",
            "'https://a.example/v2/k(1)'",
            "'https://a.example/v2/k(1),);'",
            "https://a.example/v2/abc'def'",
            "[https://[2001:db8::1]:8545/v2/sec]",
            "[https://a.example/v1/mainnet?next=https://[2001:db8::1]:8545/v2/sec]",
            "https://a.example/v2/sec]]",
            "https://[2001:db8::1]]",
            // Query pairs & fragments & depth-limit recursion
            "https://a.example/v1/mainnet?",
            "https://a.example/v1/mainnet?flag&chain=base&API_KEY=k1&MyToken=t2&sEcReT=s3&PassWord=p4&xAuth=a5&SessionId=s6&BearerVal=b7",
            "https://a.example/v1/mainnet?api_key://u:p@b.example/v2/k=val&foo,https://u:p@b.example/v2/k2=1",
            "https://a.example/v1/mainnet?next=https%3A%2F%2Fu%3Apw%40b.example%2Fv2%2Fsec#frag_secret",
            "https://a.example/v1/mainnet?a=https://b.example/v1/mainnet?b=https://c.example/v1/mainnet?c=https://d.example/v1/mainnet?d=https://e.example/v2/deep_secret",
            "https://a.example/v2/https://u:pw@b.example/v2/inner_secret",
            // All 19 credential patterns, mixed-case, compact, JSON, boundary & quoted escapes
            "BEARER eyJhbGciOiJIUzI1NiJ9.payload.sig; basic dXNlcjpwYXNz",
            "Bearer:compact_tok1,Bearer=compact_tok2,Basic:compact_b1,Basic=compact_b2",
            "Bearer",
            "Authorization: Bearer",
            "Authorization: Bearer jwt_tok_1; AUTHORIZATION: BASIC dXNlcjpwYXNz; Authorization: Token t_99; Authorization: ApiKey ak_77",
            "Authorization Bearer space_jwt_1; Authorization Basic space_basic_2",
            "Authorization:BearerCompact1,Authorization=BearerCompact2",
            r#"{"Authorization": "Bearer eyJ.jwt.sig", "X-Api-Key": "ak_json_1", "X-HPM-Session": "sess_1"}"#,
            "access_token=at1 refresh_token=rt2 session_token=st3 auth_token=aut4",
            "PRIVATE_KEY=0xdeadbeef PRIV_KEY=0xcafe SECRET_KEY=sk_1 secret=s_2 passphrase='p word'",
            "mnemonic=\"abandon abandon abandon\" password=\"p\\\"q\\\\r\" apikey=ak1 api_key=ak2 token=t3",
            "token=\"v1\"token=\"v2\" secret='a'secret='b'",
            "token=\"unterminated secret value",
            "my_token=keep_1 x-token=keep_2 1token=keep_3 (token=redact_1)",
            "secret_key=sk_redact secret=s_redact",
            "token=v1\x0Bafter_vtab token=v2\tafter_tab",
            // Non-ASCII UTF-8 boundaries around URLs, parens, quotes, and credentials
            "café https://u:pw@rpc.example/v2/clé_secrète\u{00A0}suite",
            "日本語https://rpc.example/v2/秘密))、トークン",
            "étoken=utf8_secret_1 €Bearer utf8_jwt_2 🚀X-Api-Key:utf8_key_3",
            "token=\"\\é\"secret=after_utf8_escape",
            "password=秘密\u{2003}trailing_ok",
            "https://rpc.example/v2/🚀(α))€",
        ];

        for &case in CORPUS {
            assert_eq!(
                redact_secrets(case),
                reference_redactor::redact_secrets(case),
                "byte-for-byte parity mismatch on input `{case}`"
            );
        }
    }

    #[test]
    fn differential_parity_matches_reference_on_all_safe_routes_and_clean_dto_in_place() {
        for safe in [
            "mainnet",
            "base",
            "optimism",
            "arbitrum",
            "eth",
            "compile",
            "plan",
            "simulate",
            "execute",
            "analyze",
            "positions",
            "protocols",
            "sagas",
            "events",
            "ws",
            "diff",
            "review",
            "openapi.json",
            "healthz",
            "readyz",
            "metrics",
        ] {
            for candidate in [
                format!("https://rpc.example/v1/{safe}"),
                format!("https://rpc.example/v2/{}", safe.to_ascii_uppercase()),
            ] {
                assert_eq!(
                    redact_secrets(candidate.as_str()),
                    reference_redactor::redact_secrets(candidate.as_str()),
                    "safe-route parity mismatch on `{candidate}`"
                );
            }
        }
    }

    #[test]
    fn adversarial_stress_1000_urls_and_2000_parens_match_reference_byte_for_byte() {
        let mut space_urls = String::with_capacity(48_000);
        let mut comma_urls = String::with_capacity(48_000);
        let mut semi_urls = String::with_capacity(48_000);
        for i in 0..1_000usize {
            if i > 0 {
                space_urls.push(' ');
                comma_urls.push(',');
                semi_urls.push(';');
            }
            let entry = format!("https://rpc{i}.example.com/v2/secret_key_{i}");
            space_urls.push_str(entry.as_str());
            comma_urls.push_str(entry.as_str());
            semi_urls.push_str(entry.as_str());
        }

        let parens_plain = format!("https://rpc.example.com/v2/secret_val{}", ")".repeat(2_000));
        let parens_nested = format!("(https://rpc.example.com/v2/a)b(c){}", ")".repeat(2_000));
        let cases: [(&str, &str, &[&str]); 5] = [
            (
                "1000 space-separated URLs",
                space_urls.as_str(),
                &["secret_key_"],
            ),
            (
                "1000 comma-separated URLs",
                comma_urls.as_str(),
                &["secret_key_"],
            ),
            (
                "1000 semicolon-separated URLs",
                semi_urls.as_str(),
                &["secret_key_"],
            ),
            (
                "2000 trailing parens",
                parens_plain.as_str(),
                &["secret_val"],
            ),
            (
                "2000 trailing parens with inner balanced group",
                parens_nested.as_str(),
                &["secret_val", "a)b(c)"],
            ),
        ];

        std::thread::scope(|scope| {
            let handles: Vec<_> = cases
                .iter()
                .map(|&(label, input, forbidden)| {
                    scope.spawn(move || {
                        let actual = redact_secrets(input);
                        let expected = reference_redactor::redact_secrets(input);
                        assert_eq!(actual, expected, "parity mismatch on {label}");
                        for needle in forbidden {
                            assert!(
                                !actual.contains(needle),
                                "secret `{needle}` leaked in {label}"
                            );
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().expect("stress parity worker panicked");
            }
        });
    }

    struct FuzzRng(u64);

    impl FuzzRng {
        const fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            let idx = usize::try_from(self.next_u64() % u64::try_from(items.len()).unwrap_or(1))
                .unwrap_or(0);
            items
                .get(idx)
                .or_else(|| items.first())
                .expect("non-empty fuzz vocabulary")
        }

        fn mutate_ascii_case(&mut self, s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if ch.is_ascii_alphabetic() && (self.next_u64() & 1) == 1 {
                    if ch.is_ascii_lowercase() {
                        out.push(ch.to_ascii_uppercase());
                    } else {
                        out.push(ch.to_ascii_lowercase());
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        }

        fn pick_cased(&mut self, items: &[&str]) -> String {
            let raw = *self.pick(items);
            self.mutate_ascii_case(raw)
        }
    }

    const FUZZ_KEYS: &[&str] = &[
        "Authorization",
        "Bearer",
        "Basic",
        "X-Api-Key",
        "X-HPM-Session",
        "access_token",
        "refresh_token",
        "session_token",
        "auth_token",
        "private_key",
        "priv_key",
        "secret_key",
        "secret",
        "passphrase",
        "password",
        "mnemonic",
        "api_key",
        "apikey",
        "token",
        "my_token",
        "x-token",
        "1secret",
        "chain",
    ];
    const FUZZ_SEPS: &[&str] = &[
        ":", "=", ": ", " = ", "\": \"", "\":\"", "': '", " ", "\t", " Bearer ", " Basic ",
        " Token ", " ApiKey ", ":Bearer ", ":Basic ", "=Bearer ", "\" : \"", "Bearer ", "Basic ",
    ];
    const FUZZ_VALS: &[&str] = &[
        "sec_val_99",
        "\"quoted secret \\\"inner\\\" \\\\tail\"",
        "'single quoted \\'inner\\' tail'",
        "\"unterminated_quote_secret",
        "'unterminated_single_secret",
        "\"\\é\"secret=adjacent_after_utf8",
        "Bearer",
        "Basic",
        "Token",
        "ApiKey",
        "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "秘密トークン",
        "clé_secrète",
        "",
        ",",
        ";",
        ")",
    ];
    const FUZZ_SCHEMES: &[&str] = &[
        "http",
        "https",
        "ws",
        "wss",
        "postgres",
        "postgresql",
        "redis",
        "rediss",
        "amqp",
        "amqps",
        "ftp",
        "ftps",
        "grpc",
        "grpcs",
        "mongodb",
        "mysql",
        "sqlite",
        "rpc",
        "custom",
        "123bad",
    ];
    const FUZZ_DELIMS: &[&str] = &[
        " ",
        "\t",
        "\n",
        "\x0B",
        "\x0C",
        ",",
        ";",
        "(",
        ")",
        "((",
        "))",
        "[",
        "]",
        "\"",
        "'",
        "{",
        "}",
        "&",
        "?",
        "#",
        "é",
        "€",
        "🚀",
        "日本語",
        "\u{00A0}",
        "\u{2003}",
        "",
    ];
    const FUZZ_URL_TAILS: &[&str] = &[
        "user:pw_url@rpc.example/v2/key_url_1?api_key=qsec1&chain=base#frag_sec",
        "[2001:db8::1]:8545/v2/k(1)sec))",
        "a.example/v1/mainnet?next=https://u:p_nest@b.example/v2/nest_sec",
        "a.example/v2/https://u:p_path@b.example/v3/path_sec",
        "a.example/v1/mainnet?foo,https://u:p_k@b.example/v2/k_sec=1",
        "a.example/v2/a)b(c)))",
        "a.example/v2/abc'def'",
        "a.example/v2/k(1,);\"",
        "a.example/v1/mainnet?token=https://secret-host/s_val&x=1",
        "a.example/v1/v2/chained_key/ws",
        "http://u:p_mal@b.example/v2/mal_sec",
        "[2001:db8::1]]",
        "rpc.example/v2/🚀(α))€",
        "rpc.example/v1/compile",
        "rpc.example/v2/key;semi,comma?MyPass=p1&xAuth=a2&SessionId=s3&BearerTok=b4",
        "",
    ];
    const FUZZ_PUNCT: &[u8] = b"(),;'\"[]?#:/.a";
    const FUZZ_EDGE_CHARS: &[char] = &['(', ')', ',', ';', '\'', '"', ']', 'a', 'é'];

    fn generate_adversarial_sample(rng: &mut FuzzRng, pk_lo: &str, pk_hi: &str) -> String {
        let parts = usize::try_from(1 + (rng.next_u64() % 7)).unwrap_or(1);
        let mut s = String::with_capacity(256);
        for _ in 0..parts {
            s.push_str(rng.pick(FUZZ_DELIMS));
            match rng.next_u64() % 6 {
                0 => {
                    let key = rng.pick_cased(FUZZ_KEYS);
                    let sep = rng.pick_cased(FUZZ_SEPS);
                    let val = if rng.next_u64().is_multiple_of(7) {
                        if (rng.next_u64() & 1) == 0 {
                            pk_lo
                        } else {
                            pk_hi
                        }
                    } else {
                        rng.pick(FUZZ_VALS)
                    };
                    s.push_str(&key);
                    s.push_str(&sep);
                    s.push_str(val);
                }
                1 => {
                    let scheme = rng.pick_cased(FUZZ_SCHEMES);
                    s.push_str(&scheme);
                    s.push_str("://");
                    s.push_str(rng.pick(FUZZ_URL_TAILS));
                }
                2 => {
                    let k1 = rng.pick_cased(FUZZ_KEYS);
                    let k2 = rng.pick_cased(FUZZ_KEYS);
                    let v1 = *rng.pick(FUZZ_VALS);
                    s.push_str(r#"{"nested":{""#);
                    s.push_str(&k1);
                    s.push_str(r#"":"#);
                    if v1.starts_with('"') {
                        s.push_str(v1);
                    } else {
                        s.push('"');
                        s.push_str(v1);
                        s.push('"');
                    }
                    s.push_str(r#",""#);
                    s.push_str(&k2);
                    s.push_str(r#"":""#);
                    s.push_str(pk_lo);
                    s.push_str(r#""}}"#);
                }
                3 => {
                    let k1 = rng.pick_cased(FUZZ_KEYS);
                    let k2 = rng.pick_cased(FUZZ_KEYS);
                    s.push_str(&k1);
                    s.push_str("=\"v1\"");
                    s.push_str(&k2);
                    s.push_str("='v2'");
                }
                4 => {
                    s.push_str("https://a.example/v2/");
                    let len = usize::try_from(1 + (rng.next_u64() % 18)).unwrap_or(1);
                    for _ in 0..len {
                        s.push(char::from(*rng.pick(FUZZ_PUNCT)));
                    }
                }
                _ => {
                    s.push_str("?api_key=qk1&");
                    let qk = rng.pick_cased(FUZZ_KEYS);
                    s.push_str(&qk);
                    s.push('=');
                    s.push_str(pk_lo);
                    s.push_str("&next=https://u:p@h.example/v2/qnest");
                }
            }
            s.push_str(rng.pick(FUZZ_DELIMS));
        }
        s
    }

    #[test]
    fn differential_fuzz_5000_adversarial_and_64kib_inputs_match_reference_byte_for_byte() {
        use std::fmt::Write as _;

        let pk_lo = format!("0x{}", "a1b2c3d4e5f60718".repeat(4));
        let pk_hi = format!("0X{}", "A1B2C3D4E5F60718".repeat(4));
        let mut rng = FuzzRng(0x5eed_cafe_9400_0001);

        // 1. 4,000 randomized adversarial combinations of URLs, credentials, nested JSON,
        //    query strings, 0x 64-hex private keys, mixed case, escapes, parens, and UTF-8.
        for case_idx in 0..4_000usize {
            let s = generate_adversarial_sample(&mut rng, &pk_lo, &pk_hi);
            assert_eq!(
                redact_secrets(s.as_str()),
                reference_redactor::redact_secrets(s.as_str()),
                "adversarial fuzz parity mismatch at case #{case_idx} on input `{s:?}`"
            );
        }

        // 2. 1,000 targeted parenthesis/punctuation exhaustion inputs around URLs.
        for case_idx in 0..1_000usize {
            let quoted = (case_idx & 1) == 1;
            let mut s = String::with_capacity(64);
            if quoted {
                s.push('\'');
            }
            s.push_str("https://rpc.example/v2/");
            let n = usize::try_from(1 + (rng.next_u64() % 14)).unwrap_or(1);
            for _ in 0..n {
                s.push(*rng.pick(FUZZ_EDGE_CHARS));
            }
            if quoted {
                s.push('\'');
            }
            assert_eq!(
                redact_secrets(s.as_str()),
                reference_redactor::redact_secrets(s.as_str()),
                "URL punctuation parity mismatch at case #{case_idx} on input `{s:?}`"
            );
        }

        // 3. Huge 64 KiB+ adversarial payload combining every secret shape + UTF-8 + 0x 64-hex keys.
        let mut huge = String::with_capacity(72 * 1024);
        let mut block_idx = 0usize;
        while huge.len() < 66 * 1024 {
            let _ = writeln!(
                huge,
                concat!(
                    "{{\"idx\":{i},\"Authorization\":\"Bearer jwt_huge_{i}\",",
                    "\"X-Api-Key\":\"xak_huge_{i}\",\"private_key\":\"{pk}\"}} ",
                    "https://user{i}:pw_huge_{i}@rpc{i}.example.com/v2/key_huge_{i}?token=qtok_huge_{i}&chain=base ",
                    "(https://[2001:db8::1]:8545/v2/k({i})sec_{i}), ",
                    "café X-HPM-Session:sess_huge_{i} 🚀 password=\"p\\\"q\\\\{i}\""
                ),
                i = block_idx,
                pk = pk_lo,
            );
            block_idx = block_idx.saturating_add(1);
        }
        assert!(huge.len() >= 64 * 1024);
        let actual_huge = redact_secrets(huge.as_str());
        assert_eq!(
            actual_huge,
            reference_redactor::redact_secrets(huge.as_str()),
            "64 KiB+ adversarial payload diverged from reference redactor"
        );
        for leaked in [
            "jwt_huge_",
            "xak_huge_",
            pk_lo.as_str(),
            "pw_huge_",
            "key_huge_",
            "qtok_huge_",
            "sess_huge_",
        ] {
            assert!(
                !actual_huge.contains(leaked),
                "64 KiB+ payload leaked `{leaked}`"
            );
        }
    }
}

#[cfg(test)]
mod zero_custody_scanner_tests {
    use super::{
        CustodyScanOutcome, FORBIDDEN_CUSTODY_FIELDS, find_forbidden_custody_field,
        scan_json_bytes_for_forbidden_custody_field,
    };

    #[test]
    fn streaming_scanner_accepts_clean_payloads_including_large_escaped_hcl_bodies() {
        let large_hcl = format!(
            "workspace \"bench\" {{\n  schema_version = \"1.0.0\"\n}}\n{}",
            "position \"p\" {\n  chain = \"base\"\n  comment = \"private_key mentioned in string value is allowed\"\n}\n"
                .repeat(200)
        );
        let payload = serde_json::json!({
            "path": "strategies/large.hcl",
            "source": large_hcl,
            "mode": "check",
            "input_bindings": {
                "amount": "1000000",
                "recipient": "0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38"
            },
            "nested": [
                null,
                true,
                false,
                42,
                -7,
                1.25,
                {"ok": ["a", "b", {"deep": "safe"}]}
            ]
        });
        let raw = payload.to_string();
        assert_eq!(
            scan_json_bytes_for_forbidden_custody_field(raw.as_bytes()).ok(),
            Some(CustodyScanOutcome::Clean),
            "clean payload with large escaped HCL body must pass"
        );
        assert!(
            find_forbidden_custody_field(&payload).is_none(),
            "Value scanner parity must agree on clean payload"
        );
    }

    #[test]
    fn streaming_scanner_rejects_all_forbidden_fields_case_insensitively_and_as_substrings() {
        for forbidden in FORBIDDEN_CUSTODY_FIELDS {
            let upper = forbidden.to_ascii_uppercase();
            let wrapped = format!("user_{upper}_backup");
            for key in [forbidden, upper.as_str(), wrapped.as_str()] {
                let raw = format!(r#"{{"source":"ok","{key}":"0xabc"}}"#);
                assert_eq!(
                    scan_json_bytes_for_forbidden_custody_field(raw.as_bytes()).ok(),
                    Some(CustodyScanOutcome::ForbiddenFieldDetected),
                    "scanner must reject forbidden key `{key}`"
                );
            }
        }
    }

    fn json_unicode_escape(ch: u8) -> String {
        format!("{}u{:04x}", '\\', u32::from(ch))
    }

    #[test]
    fn streaming_scanner_rejects_escaped_keys_deeply_nested_objects_and_arrays() {
        let escaped_underscore_key = format!(
            r#"{{"source":"ok","private{}key":"0xdead"}}"#,
            json_unicode_escape(b'_')
        );
        let escaped_upper_mnemonic = format!(
            r#"{{"{}NEMONIC":"abandon abandon"}}"#,
            json_unicode_escape(b'M')
        );
        let cases = [
            // Unicode-escaped underscore in `private_key`
            escaped_underscore_key.as_str(),
            // Unicode-escaped uppercase letter in `MNEMONIC`
            escaped_upper_mnemonic.as_str(),
            // Escaped quote inside key containing `seed`
            r#"{"my\"seed\"field":"abc"}"#,
            // Deeply nested inside arrays of objects
            r#"{"outer":[{"a":1},[null,{"level2":[{"level3":{"Wallet_Secret":"s"}}]}]]}"#,
            // Forbidden key followed by huge trailing payload (skipped via IgnoredAny)
            r#"{"keystore_json":"{}","trailing":{"big":[1,2,3,"escaped\n\"text\""]}}"#,
            // Duplicate outer key shadowing earlier object containing forbidden key
            r#"{"shadow":{"private_key":"0x1234"},"shadow":1}"#,
        ];

        for raw in cases {
            assert_eq!(
                scan_json_bytes_for_forbidden_custody_field(raw.as_bytes()).ok(),
                Some(CustodyScanOutcome::ForbiddenFieldDetected),
                "scanner must detect forbidden field in `{raw}`"
            );
        }
    }

    #[test]
    fn has_json_content_type_matches_axum_json_media_type_rules() {
        use axum::http::{HeaderMap, HeaderValue, header};

        use super::has_json_content_type;

        assert!(
            !has_json_content_type(&HeaderMap::new()),
            "missing Content-Type must be rejected"
        );
        for valid in [
            "application/json",
            "APPLICATION/JSON",
            "application/json; charset=utf-8",
            r#"application/json; charset="utf-8""#,
            "application/problem+json",
            "application/vnd.api+json; charset=utf-8",
        ] {
            let mut headers = HeaderMap::new();
            let _ = headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(valid).unwrap());
            assert!(
                has_json_content_type(&headers),
                "expected `{valid}` to be accepted as JSON media type"
            );
        }
        for invalid in [
            "text/plain",
            "text/plain; charset=utf-8",
            "text/json",
            "application/octet-stream",
            "application/+json",
            "application/json extra",
            "application/json; malformed_param",
        ] {
            let mut headers = HeaderMap::new();
            let _ = headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(invalid).unwrap(),
            );
            assert!(
                !has_json_content_type(&headers),
                "expected `{invalid}` to be rejected as non-JSON media type"
            );
        }
    }

    #[test]
    fn streaming_scanner_preserves_malformed_json_errors() {
        let malformed_cases = [
            "",
            "{",
            r#"{"source": "unterminated"#,
            r#"{"source": "ok"} trailing"#,
            r#"{"private_key": "0x123""#,
            r#"{"private_key": "0x123"} garbage"#,
            r#"{123: "bad_key"}"#,
        ];

        for raw in malformed_cases {
            assert!(
                scan_json_bytes_for_forbidden_custody_field(raw.as_bytes()).is_err(),
                "malformed JSON `{raw}` must return serde_json::Error"
            );
        }

        // Deeply nested JSON exceeding serde_json recursion limit returns Err instead of overflowing.
        let mut deeply_nested = String::with_capacity(600);
        for _ in 0..200 {
            deeply_nested.push_str(r#"{"a":"#);
        }
        deeply_nested.push('1');
        for _ in 0..200 {
            deeply_nested.push('}');
        }
        assert!(
            scan_json_bytes_for_forbidden_custody_field(deeply_nested.as_bytes()).is_err(),
            "excessive nesting depth must fail closed with serde_json::Error"
        );
    }

    fn assert_fast_matches_serde_parity(label: &str, bytes: &[u8], expect_fast_hit: Option<bool>) {
        let fast_raw = super::FastCustodyByteScanner::new(bytes).scan();
        if let Some(should_hit) = expect_fast_hit {
            assert_eq!(
                fast_raw.is_some(),
                should_hit,
                "case `{label}` fast-path hit expectation mismatch (got {fast_raw:?})"
            );
        }
        let actual = scan_json_bytes_for_forbidden_custody_field(bytes);
        let reference = super::scan_json_bytes_serde_fallback(bytes);
        match (actual, reference) {
            (Ok(a), Ok(r)) => assert_eq!(
                a, r,
                "case `{label}` Ok outcome mismatch between fast scanner and ZeroCustodyScanner"
            ),
            (Err(a), Err(r)) => {
                assert_eq!(
                    (a.line(), a.column(), a.classify(), a.to_string()),
                    (r.line(), r.column(), r.classify(), r.to_string()),
                    "case `{label}` serde_json::Error diagnostic mismatch"
                );
            }
            (a, r) => {
                assert_eq!(
                    a.ok(),
                    r.ok(),
                    "case `{label}` Ok/Err parity mismatch between fast scanner and ZeroCustodyScanner"
                );
            }
        }
    }

    fn nested_json_objects(depth: usize, leaf_key: &str) -> Vec<u8> {
        let mut s = String::with_capacity(depth.saturating_mul(8).saturating_add(32));
        for _ in 0..depth.saturating_sub(1) {
            s.push_str(r#"{"a":"#);
        }
        s.push('{');
        s.push('"');
        s.push_str(leaf_key);
        s.push_str(r#"":1"#);
        for _ in 0..depth {
            s.push('}');
        }
        s.into_bytes()
    }

    #[test]
    fn fast_swar_scanner_matches_serde_bit_exact_on_all_forbidden_and_escaped_keys() {
        // 1. All 17 forbidden keys: exact, uppercase, mixed case, wrapped, and non-matching prefixes.
        for forbidden in FORBIDDEN_CUSTODY_FIELDS {
            let mixed: String = forbidden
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
            let wrapped = format!("prefix_{mixed}_suffix");
            for key in [forbidden, mixed.as_str(), wrapped.as_str()] {
                let raw = format!(r#"{{"safe":"value","{key}":"0x1234","tail":[1,2,true]}}"#);
                assert_fast_matches_serde_parity(key, raw.as_bytes(), Some(true));
            }
        }
        for safe_key in [
            "",
            "a",
            "ab",
            "abc",
            "priv",
            "privilege",
            "key",
            "pass",
            "secret",
            "see",
            "raw",
            "wallet",
            "signing",
            "key_store",
        ] {
            let raw = format!(r#"{{"{safe_key}":"private_key_in_value_is_safe"}}"#);
            assert_fast_matches_serde_parity(safe_key, raw.as_bytes(), Some(true));
        }

        // 2. Unicode-escaped keys, surrogate-pair prefixes, and >256B escaped key fallback.
        let esc_p = json_unicode_escape(b'p');
        let esc_underscore = json_unicode_escape(b'_');
        let esc_upper_s = json_unicode_escape(b'S');
        let esc_upper_e = json_unicode_escape(b'E');
        let esc_upper_d = json_unicode_escape(b'D');
        let smile_surrogate = format!("{}uD83D{}uDE00", '\\', '\\');

        let escaped_cases = [
            (
                "unicode_escaped_private_key",
                format!(r#"{{"{esc_p}rivate{esc_underscore}key":"x"}}"#),
                Some(true),
            ),
            (
                "unicode_escaped_seed_uppercase",
                format!(r#"{{"{esc_upper_s}{esc_upper_e}{esc_upper_e}{esc_upper_d}":"x"}}"#),
                Some(true),
            ),
            (
                "surrogate_pair_prefix_forbidden_key",
                format!(r#"{{"{smile_surrogate}private_key":"x"}}"#),
                Some(true),
            ),
            (
                "surrogate_pair_prefix_safe_key_and_value",
                format!(r#"{{"{smile_surrogate}safe_key":"val {smile_surrogate} ok"}}"#),
                Some(true),
            ),
            (
                "escaped_key_over_256_bytes_forbidden_fallback",
                format!(r#"{{"{}{}private_key":"x"}}"#, "a".repeat(260), r"\\"),
                Some(false),
            ),
            (
                "escaped_key_over_256_bytes_clean_fallback",
                format!(r#"{{"{}{}safe_tail":"x"}}"#, "b".repeat(260), r#"\""#),
                Some(false),
            ),
            (
                "all_json_escapes_in_value_and_key",
                r#"{"k\"\\\/\b\f\n\r\t":"v\"\\\/\b\f\n\r\t"}"#.to_owned(),
                Some(true),
            ),
        ];
        for (label, json, expect_fast) in escaped_cases {
            assert_fast_matches_serde_parity(label, json.as_bytes(), expect_fast);
        }
    }

    #[test]
    fn fast_swar_scanner_matches_serde_bit_exact_on_syntax_numbers_utf8_and_depth() {
        let high_surrogate = format!("{}uD800", '\\');
        let low_surrogate = format!("{}uDC00", '\\');
        let ascii_a_escape = json_unicode_escape(b'A');

        // 1. Forbidden-key-before-syntax-error MUST match ZeroCustodyScanner (Err, not Ok!).
        let forbidden_then_bad: Vec<(&str, Vec<u8>)> = vec![
            (
                "forbidden_then_bad_token",
                br#"{"private_key": "x", bad}"#.to_vec(),
            ),
            (
                "forbidden_then_trailing_comma",
                br#"{"private_key": "x",}"#.to_vec(),
            ),
            (
                "forbidden_then_trailing_bytes",
                br#"{"private_key": "x"} trailing"#.to_vec(),
            ),
            (
                "forbidden_then_huge_exp",
                br#"{"private_key": 1e999}"#.to_vec(),
            ),
            (
                "forbidden_then_lone_surrogate",
                format!(r#"{{"private_key": "{high_surrogate}"}}"#).into_bytes(),
            ),
            (
                "forbidden_then_raw_ctrl",
                vec![
                    b'{', b'"', b's', b'e', b'e', b'd', b'"', b':', b'"', 0x01, b'"', b'}',
                ],
            ),
            // 2. Lone surrogates & invalid escapes.
            (
                "lone_high_surrogate_val",
                format!(r#"{{"a":"{high_surrogate}"}}"#).into_bytes(),
            ),
            (
                "lone_high_then_non_low",
                format!(r#"{{"a":"{high_surrogate}{ascii_a_escape}"}}"#).into_bytes(),
            ),
            (
                "lone_low_surrogate_val",
                format!(r#"{{"a":"{low_surrogate}"}}"#).into_bytes(),
            ),
            (
                "lone_high_surrogate_key",
                format!(r#"{{"{high_surrogate}":1}}"#).into_bytes(),
            ),
            ("invalid_single_quote_escape", br#"{"a":"\'x"}"#.to_vec()),
            ("truncated_unicode_escape", br#"{"a":"\u123"}"#.to_vec()),
            // 3. Raw control chars (< 0x20) at multiple SWAR chunk alignments.
            (
                "raw_nul_in_val",
                vec![b'{', b'"', b'a', b'"', b':', b'"', 0x00, b'"', b'}'],
            ),
            (
                "raw_tab_at_swar_offset_5",
                vec![
                    b'{', b'"', b'a', b'"', b':', b'"', b'1', b'2', b'3', b'4', b'5', 0x09, b'6',
                    b'7', b'8', b'"', b'}',
                ],
            ),
            (
                "raw_us_0x1f_in_key",
                vec![b'{', b'"', b'k', 0x1f, b'"', b':', b'1', b'}'],
            ),
            // 4. Invalid numbers (`01`, `1.`, `1e`, `1e999`, `+1`, `.5`, etc.).
            ("num_leading_zero", br#"{"n":01}"#.to_vec()),
            ("num_neg_leading_zero", br#"{"n":-01}"#.to_vec()),
            ("num_trailing_dot", br#"{"n":1.}"#.to_vec()),
            ("num_dot_then_exp", br#"{"n":1.e2}"#.to_vec()),
            ("num_bare_exp", br#"{"n":1e}"#.to_vec()),
            ("num_exp_plus_only", br#"{"n":1e+}"#.to_vec()),
            ("num_exp_overflow_1e999", br#"{"n":1e999}"#.to_vec()),
            ("num_exp_overflow_neg", br#"{"n":-1e309}"#.to_vec()),
            ("num_leading_plus", br#"{"n":+1}"#.to_vec()),
            ("num_leading_dot", br#"{"n":.5}"#.to_vec()),
            ("num_bare_minus", br#"{"n":-}"#.to_vec()),
            // 5. Trailing bytes & invalid UTF-8 & BOM.
            ("trailing_bytes_after_obj", br#"{"a":1} extra"#.to_vec()),
            ("trailing_comma_array", br"[1,2,]".to_vec()),
            (
                "invalid_utf8_in_val",
                vec![
                    b'{', b'"', b'a', b'"', b':', b'"', b'h', b'i', 0xC3, 0x28, b'o', b'k', b'"',
                    b'}',
                ],
            ),
            (
                "invalid_utf8_in_key",
                vec![b'{', b'"', b'k', 0x80, b'y', b'"', b':', b'1', b'}'],
            ),
            (
                "utf8_bom_prefix",
                vec![0xEF, 0xBB, 0xBF, b'{', b'"', b'a', b'"', b':', b'1', b'}'],
            ),
            ("empty_input", b"".to_vec()),
            ("literal_true_suffix", br#"{"a":truee}"#.to_vec()),
            ("missing_colon", br#"{"a" 1}"#.to_vec()),
        ];
        for (label, bytes) in &forbidden_then_bad {
            assert_fast_matches_serde_parity(label, bytes, Some(false));
        }
    }

    #[test]
    fn fast_swar_scanner_matches_serde_bit_exact_on_valid_numbers_utf8_and_depth_boundaries() {
        for (label, bytes, expect_fast) in [
            (
                "valid_numbers_fast",
                br#"{"z":0,"nz":-0,"f":0.25,"n":-42,"e":1e18,"en":1.5E-6}"#.as_slice(),
                Some(true),
            ),
            (
                "valid_u64_max_fallback",
                br#"{"u":18446744073709551615,"tiny":1e-999}"#.as_slice(),
                Some(false),
            ),
            (
                "valid_multibyte_utf8_across_swar_chunks",
                "{\"clé_é\":\"héllo 日本語 🚀 1234567890\"}".as_bytes(),
                Some(true),
            ),
        ] {
            assert_fast_matches_serde_parity(label, bytes, expect_fast);
        }

        // Depth 120 (fast path), 125 & 128 (fallback valid/edge), 135 (fallback Err).
        assert_fast_matches_serde_parity(
            "depth_120_clean",
            &nested_json_objects(120, "ok"),
            Some(true),
        );
        assert_fast_matches_serde_parity(
            "depth_120_forbidden",
            &nested_json_objects(120, "private_key"),
            Some(true),
        );
        for depth in [125usize, 128, 135] {
            let clean = nested_json_objects(depth, "ok");
            let bad = nested_json_objects(depth, "seed");
            assert_fast_matches_serde_parity(&format!("depth_{depth}_clean"), &clean, Some(false));
            assert_fast_matches_serde_parity(
                &format!("depth_{depth}_forbidden"),
                &bad,
                Some(false),
            );
        }
    }
}
