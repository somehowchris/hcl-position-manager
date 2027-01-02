//! W3C `traceparent` extraction & propagation, JSON `tracing-subscriber` setup, and optional
//! non-blocking OTLP/HTTP JSON span emission (`OTEL_EXPORTER_OTLP_ENDPOINT`, `SPEC-09 §4.7`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::extract::{MatchedPath, State};
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hpm_domain::DiagCode;
use serde::{Serialize, Serializer};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

use crate::error::{
    ApiError, CustodyScanOutcome, has_json_content_type,
    scan_json_bytes_for_forbidden_custody_field,
};
use crate::metrics::ApiMetrics;
use crate::state::ApiState;

/// Canonical W3C Trace Context header name.
pub const TRACEPARENT_HEADER: HeaderName = HeaderName::from_static("traceparent");

/// Canonical request correlation header name.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Canonical trace ID header name echoed alongside `traceparent`.
pub const TRACE_ID_HEADER: HeaderName = HeaderName::from_static("x-trace-id");

/// Canonical session authentication header (`SPEC-09`, `Major 1`).
pub const SESSION_HEADER: HeaderName = HeaderName::from_static("x-hpm-session");

/// Header in which a caller says how long it waits (`Prefer: wait=N`).
const PREFER_HEADER: HeaderName = HeaderName::from_static("prefer");

/// Session key shared by all callers under `SessionAuthMode::ExplicitLoopbackOptOut`.
const LOOPBACK_OPT_OUT_KEY: &str = "loopback-opt-out";

/// Validated session scope attached to authenticated requests (stores a domain-separated BLAKE3
/// digest of the session token — NEVER the raw secret token!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedSession {
    /// Non-reversible BLAKE3 hex key identifying the authenticated session slot.
    pub session_key: String,
}

impl AuthenticatedSession {
    /// Derives a non-reversible BLAKE3 session key from a validated `X-HPM-Session` token.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        const PREFIX: &[u8] = b"hpm.api.session.slot.v1:";
        const STACK_CAP: usize = 160;
        let token_bytes = token.as_bytes();
        let digest = if let Some(total_len) = PREFIX.len().checked_add(token_bytes.len())
            && total_len <= STACK_CAP
        {
            let mut input = [0u8; STACK_CAP];
            if let Some(dst) = input.get_mut(..PREFIX.len()) {
                dst.copy_from_slice(PREFIX);
            }
            if let Some(dst) = input.get_mut(PREFIX.len()..total_len) {
                dst.copy_from_slice(token_bytes);
            }
            blake3::hash(input.get(..total_len).unwrap_or(PREFIX))
        } else {
            let mut hasher = blake3::Hasher::new();
            let _ = hasher.update(PREFIX);
            let _ = hasher.update(token_bytes);
            hasher.finalize()
        };
        let mut hex_buf = [0u8; 64];
        let session_key = if hex::encode_to_slice(digest.as_bytes(), &mut hex_buf).is_ok()
            && let Ok(s) = std::str::from_utf8(&hex_buf)
        {
            String::from(s)
        } else {
            hex::encode(digest.as_bytes())
        };
        Self { session_key }
    }

    /// Returns the fixed session key used when `SessionAuthMode::ExplicitLoopbackOptOut` is active.
    #[must_use]
    pub fn loopback_opt_out() -> Self {
        Self {
            session_key: String::from(LOOPBACK_OPT_OUT_KEY),
        }
    }

    /// Whether the session belongs to callers holding one token, not to everyone without one.
    pub(crate) fn identifies_caller(&self) -> bool {
        self.session_key != LOOPBACK_OPT_OUT_KEY
    }
}

static TRACE_COUNTER: AtomicU64 = AtomicU64::new(1);
static DEFAULT_TRACE_FLAGS: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("01"));
static ZERO_TRACE_FLAGS: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("00"));

/// Fallback 32-char zero trace ID used only if a handler runs without `trace_and_metrics_middleware`.
const FALLBACK_TRACE_ID: &str = "00000000000000000000000000000000";

/// Request extension marker proving zero-custody streaming scan passed (`INV-CLI-06`).
///
/// Inserted by [`zero_custody_post_guard_middleware`] after
/// [`crate::error::scan_json_bytes_for_forbidden_custody_field`] verified the request body
/// contains zero forbidden secret-bearing field names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroCustodyVerified;

/// Parsed or freshly generated W3C Trace Context attached to every request via [`axum::Extension`].
///
/// Backed by `Arc<str>` so Axum `Extension<TraceContext>` extraction and middleware sharing incur
/// only O(1) atomic refcount bumps with zero heap `String` copies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceContext {
    /// 32 lowercase hex characters (128-bit W3C trace ID).
    pub trace_id: Arc<str>,
    /// 16 lowercase hex characters (64-bit W3C span ID for this HTTP handler span).
    pub span_id: Arc<str>,
    /// Optional 16 lowercase hex parent span ID from inbound `traceparent`.
    pub parent_span_id: Option<Arc<str>>,
    /// 2 hex chars trace flags (`"01"` sampled by default).
    pub trace_flags: Arc<str>,
}

fn encode_hex_arc<const OUT_LEN: usize>(bytes: &[u8]) -> Arc<str> {
    let mut buf = [b'0'; OUT_LEN];
    if hex::encode_to_slice(bytes, &mut buf).is_ok()
        && let Ok(s) = std::str::from_utf8(&buf)
    {
        return Arc::from(s);
    }
    Arc::from(hex::encode(bytes))
}

fn ascii_lowercase_fixed_arc<const N: usize>(raw: &str) -> Arc<str> {
    if raw.len() == N {
        let mut buf = [0u8; N];
        for (dst, src) in buf.iter_mut().zip(raw.as_bytes().iter()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(s) = std::str::from_utf8(&buf) {
            return Arc::from(s);
        }
    }
    Arc::from(raw.to_ascii_lowercase())
}

fn generate_hash_bytes() -> [u8; 32] {
    let seq = TRACE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = now_unix_nanos();
    let mut input = [0u8; 24];
    if let Some(slice) = input.get_mut(0..16) {
        slice.copy_from_slice(&nanos.to_le_bytes());
    }
    if let Some(slice) = input.get_mut(16..24) {
        slice.copy_from_slice(&seq.to_le_bytes());
    }
    *blake3::hash(&input).as_bytes()
}

fn generate_fresh_span_id() -> Arc<str> {
    let bytes = generate_hash_bytes();
    let span_bytes = bytes.get(16..24).unwrap_or(&[2u8; 8]);
    encode_hex_arc::<16>(span_bytes)
}

impl TraceContext {
    /// Formats this context as a valid W3C `traceparent` header value
    /// (`00-<trace_id>-<span_id>-<flags>`).
    #[must_use]
    pub fn to_traceparent(&self) -> String {
        format!("00-{}-{}-{}", self.trace_id, self.span_id, self.trace_flags)
    }

    /// Formats `traceparent`, `x-trace-id`, and `x-request-id` response headers sharing a single
    /// 55-byte `Bytes` buffer via `HeaderValue::from_maybe_shared`.
    #[must_use]
    fn to_response_headers(
        &self,
    ) -> (
        Option<HeaderValue>,
        Option<HeaderValue>,
        Option<HeaderValue>,
    ) {
        let tid = self.trace_id.as_bytes();
        let sid = self.span_id.as_bytes();
        let flg = self.trace_flags.as_bytes();
        if tid.len() == 32 && sid.len() == 16 && flg.len() == 2 {
            let mut buf = [b'-'; 55];
            if let Some(s) = buf.get_mut(0..2) {
                s.copy_from_slice(b"00");
            }
            if let Some(s) = buf.get_mut(3..35) {
                s.copy_from_slice(tid);
            }
            if let Some(s) = buf.get_mut(36..52) {
                s.copy_from_slice(sid);
            }
            if let Some(s) = buf.get_mut(53..55) {
                s.copy_from_slice(flg);
            }
            let shared = bytes::Bytes::copy_from_slice(&buf);
            let tid_bytes = shared.slice(3..35);
            let req_id_bytes = shared.slice(3..35);
            return (
                HeaderValue::from_maybe_shared(shared).ok(),
                HeaderValue::from_maybe_shared(tid_bytes).ok(),
                HeaderValue::from_maybe_shared(req_id_bytes).ok(),
            );
        }
        (
            HeaderValue::from_str(&self.to_traceparent()).ok(),
            HeaderValue::from_str(self.trace_id.as_ref()).ok(),
            HeaderValue::from_str(self.trace_id.as_ref()).ok(),
        )
    }

    /// Formats this context directly into a [`HeaderValue`] using a stack buffer (zero heap
    /// `String` allocation on standard W3C lengths).
    #[cfg(test)]
    #[must_use]
    fn to_traceparent_header(&self) -> Option<HeaderValue> {
        self.to_response_headers().0
    }

    /// Parses an inbound W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) or generates a
    /// fresh valid W3C [`TraceContext`] when absent or malformed.
    #[must_use]
    pub fn from_headers_or_new(headers: &HeaderMap) -> Self {
        if let Some(raw) = headers
            .get(&TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok())
            && let Some(parsed) = parse_w3c_traceparent(raw)
        {
            return parsed;
        }
        Self::generate_fresh()
    }

    /// Generates a fresh W3C [`TraceContext`] using BLAKE3 over wall-clock nanos + monotonic counter
    /// (zero `rand` dependency, zero panics).
    #[must_use]
    pub fn generate_fresh() -> Self {
        let bytes = generate_hash_bytes();
        let trace_bytes = bytes.get(0..16).unwrap_or(&[1u8; 16]);
        let span_bytes = bytes.get(16..24).unwrap_or(&[2u8; 8]);
        Self {
            trace_id: encode_hex_arc::<32>(trace_bytes),
            span_id: encode_hex_arc::<16>(span_bytes),
            parent_span_id: None,
            trace_flags: Arc::clone(&DEFAULT_TRACE_FLAGS),
        }
    }
}

/// Parses a W3C `traceparent` header string strictly validating hex lengths and non-zero IDs.
#[must_use]
pub fn parse_w3c_traceparent(raw: &str) -> Option<TraceContext> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "00" || trace_id.len() != 32 || parent_span_id.len() != 16 || flags.len() != 2 {
        return None;
    }
    if !is_hex(trace_id) || !is_hex(parent_span_id) || !is_hex(flags) {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || parent_span_id.bytes().all(|b| b == b'0') {
        return None;
    }
    let trace_flags = match flags {
        "01" => Arc::clone(&DEFAULT_TRACE_FLAGS),
        "00" => Arc::clone(&ZERO_TRACE_FLAGS),
        other => ascii_lowercase_fixed_arc::<2>(other),
    };
    Some(TraceContext {
        trace_id: ascii_lowercase_fixed_arc::<32>(trace_id),
        span_id: generate_fresh_span_id(),
        parent_span_id: Some(ascii_lowercase_fixed_arc::<16>(parent_span_id)),
        trace_flags,
    })
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Completed HTTP span queued for optional non-blocking OTLP/HTTP JSON export.
#[derive(Clone, Debug)]
pub struct CompletedHttpSpan {
    /// W3C trace ID (32 hex chars).
    pub trace_id: String,
    /// W3C span ID (16 hex chars).
    pub span_id: String,
    /// Optional W3C parent span ID (16 hex chars).
    pub parent_span_id: Option<String>,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Request path.
    pub path: String,
    /// HTTP response status code.
    pub status_code: u16,
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u128,
    /// End timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u128,
}

/// Optional non-blocking OTLP/HTTP JSON span emitter (`OTEL_EXPORTER_OTLP_ENDPOINT`).
#[derive(Debug)]
pub struct OtlpSpanExporter {
    tx: Option<mpsc::Sender<CompletedHttpSpan>>,
}

const OTLP_QUEUE_CAPACITY: usize = 256;
const OTLP_MAX_BATCH_BYTES: usize = 128 * 1024;
const OTLP_FALLBACK_BATCH: usize = 16;

impl OtlpSpanExporter {
    /// Creates a disabled no-op exporter (zero background tasks).
    #[must_use]
    pub const fn disabled() -> Self {
        Self { tx: None }
    }

    /// Starts an optional background OTLP/HTTP JSON exporter when `endpoint` is `Some`.
    ///
    /// Gracefully returns a no-op exporter if no Tokio runtime handle is active or `endpoint` is
    /// `None` / empty.
    ///
    /// The first POST carries at most 16 queued spans. Once acknowledged, the worker can send
    /// up to 256 spans per POST. Multi-span bodies are capped at 128 KiB of JSON. Larger
    /// individual spans are sent alone, and an HTTP 413 for one leaves the batch limit intact.
    /// Other failures reset the limit to 16, doubling with each success. A failed POST can lose
    /// the whole batch. Only explicit HTTP 413 rejections of batches larger than 16 trigger a
    /// split and a permanent 16-span ceiling for this exporter.
    ///
    /// Dropping the sender lets the worker drain the queue while the runtime is alive.
    /// Cancelling an in-flight POST counts as one failed attempt. Acceptance is unknown,
    /// and spans still waiting to be sent do not count as attempts.
    #[must_use]
    pub fn start_optional(endpoint: Option<&str>, metrics: Arc<ApiMetrics>) -> Self {
        let Some(raw_endpoint) = endpoint.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::disabled();
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return Self::disabled();
        };
        let traces_url = if raw_endpoint.ends_with("/v1/traces") {
            String::from(raw_endpoint)
        } else {
            format!("{}/v1/traces", raw_endpoint.trim_end_matches('/'))
        };
        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
        else {
            return Self::disabled();
        };

        let (tx, rx) = mpsc::channel(OTLP_QUEUE_CAPACITY);
        handle.spawn(export_otlp_queue(rx, client, traces_url, metrics));
        Self { tx: Some(tx) }
    }

    /// Enqueues a completed HTTP span without blocking the request handler.
    pub fn record_span(&self, span: CompletedHttpSpan) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(span);
        }
    }

    /// Returns `true` when OTLP export is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }
}

// Settle each attempt once, even if Tokio drops the worker during send().await.
struct OtlpExportAttempt<'a> {
    metrics: &'a ApiMetrics,
    acknowledged_spans: Option<u64>,
}

impl Drop for OtlpExportAttempt<'_> {
    fn drop(&mut self) {
        match self.acknowledged_spans {
            Some(count) => self.metrics.record_otlp_exported(count),
            None => self.metrics.record_otlp_failure(),
        }
    }
}

async fn export_otlp_queue(
    mut rx: mpsc::Receiver<CompletedHttpSpan>,
    client: reqwest::Client,
    traces_url: String,
    metrics: Arc<ApiMetrics>,
) {
    let mut batch = Vec::new();
    let mut ceiling = OTLP_QUEUE_CAPACITY;
    // Establish reachability with real queued spans at the old batch size. No extra probe.
    let mut limit = OTLP_FALLBACK_BATCH;
    let mut first_post = true;
    // recv_many waits for the first span only, including when draining a closed queue.
    while rx.recv_many(&mut batch, limit).await != 0 {
        let mut size = batch.len();
        let mut pending = batch.drain(..size);
        while size > 0 {
            let (chunk, _) = pending.as_slice().split_at(size);
            let body = encode_otlp_json_bytes(chunk);
            if body.is_none() && size > 1 {
                // Fit a shorter prefix before sending or counting an export attempt.
                size /= 2;
                continue;
            }
            let oversized = body
                .as_ref()
                .is_some_and(|b| b.len() > OTLP_MAX_BATCH_BYTES);
            let mut attempt = OtlpExportAttempt {
                metrics: &metrics,
                acknowledged_spans: None,
            };
            let status = match body {
                Some(body) => client
                    .post(&traces_url)
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                    .await
                    .ok()
                    .map(|resp| resp.status()),
                None => None,
            };
            let size_rejected = status == Some(reqwest::StatusCode::PAYLOAD_TOO_LARGE);
            if status.is_some_and(|s| s.is_success()) {
                attempt.acknowledged_spans = Some(u64::try_from(size).unwrap_or(1));
                limit = if first_post {
                    ceiling
                } else {
                    limit.saturating_mul(2).min(ceiling)
                };
            } else {
                // Rejection of a standalone span above the byte cap says nothing about
                // ordinary batches. Transport failures still reduce the next request.
                if !(oversized && size_rejected) {
                    limit = OTLP_FALLBACK_BATCH;
                    // Only an explicit rejection permits splitting and resending. Never
                    // replay an ambiguous failure or recursively retry small requests.
                    if size_rejected && size > limit {
                        ceiling = limit;
                        size = limit;
                        continue;
                    }
                }
            }
            first_post = false;
            // Keep spans through a possible 413 split, then drop their strings before
            // waiting for the next reply. The vector keeps its backing allocation.
            pending.by_ref().take(size).for_each(drop);
            size = limit.min(pending.len());
        }
    }
}

/// Encodes completed HTTP spans into the standard OpenTelemetry OTLP/HTTP JSON
/// `ExportTraceServiceRequest` schema (`resourceSpans`).
#[must_use]
pub fn encode_otlp_json_batch(spans: &[CompletedHttpSpan]) -> serde_json::Value {
    let encoded_spans: Vec<serde_json::Value> = spans
        .iter()
        .map(|s| {
            let mut obj = serde_json::json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": format!("{} {}", s.method, s.path),
                "kind": 2,
                "startTimeUnixNano": format!("{}", s.start_time_unix_nano),
                "endTimeUnixNano": format!("{}", s.end_time_unix_nano),
                "attributes": [
                    { "key": "http.request.method", "value": { "stringValue": s.method } },
                    { "key": "url.path", "value": { "stringValue": s.path } },
                    { "key": "http.response.status_code", "value": { "intValue": s.status_code } }
                ],
                "status": {
                    "code": if s.status_code >= 500 { 2 } else { 1 }
                }
            });
            if let Some(parent) = &s.parent_span_id
                && let Some(map) = obj.as_object_mut()
            {
                map.insert(
                    String::from("parentSpanId"),
                    serde_json::Value::String(String::from(parent.as_str())),
                );
            }
            obj
        })
        .collect();

    serde_json::json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "hpm-api" } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                ]
            },
            "scopeSpans": [{
                "scope": { "name": "hpm-api.http" },
                "spans": encoded_spans
            }]
        }]
    })
}

/// Stack-buffered base-10 `u128` serializer (`u128::MAX` is 39 decimal digits).
struct U128DecimalStr(u128);

impl Serialize for U128DecimalStr {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut buf = [0u8; 39];
        let mut n = self.0;
        let mut pos = buf.len();
        loop {
            pos = pos.saturating_sub(1);
            let rem = u8::try_from(n % 10).unwrap_or(0);
            if let Some(slot) = buf.get_mut(pos) {
                *slot = b'0'.saturating_add(rem);
            }
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let slice = buf.get(pos..).unwrap_or(b"0");
        match std::str::from_utf8(slice) {
            Ok(s) => serializer.serialize_str(s),
            Err(_) => serializer.serialize_str("0"),
        }
    }
}

/// Stack-buffered `"{method} {path}"` serializer with streaming fallback when longer than 128 bytes.
struct MethodPathName<'a> {
    method: &'a str,
    path: &'a str,
}

impl Serialize for MethodPathName<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let m = self.method.as_bytes();
        let p = self.path.as_bytes();
        if let Some(total) = m.len().checked_add(1).and_then(|n| n.checked_add(p.len()))
            && total <= 128
        {
            let mut buf = [b' '; 128];
            let mid = m.len().saturating_add(1);
            if let Some(m_dst) = buf.get_mut(..m.len()) {
                m_dst.copy_from_slice(m);
            }
            if let Some(p_dst) = buf.get_mut(mid..total) {
                p_dst.copy_from_slice(p);
            }
            if let Some(slice) = buf.get(..total)
                && let Ok(s) = std::str::from_utf8(slice)
            {
                return serializer.serialize_str(s);
            }
        }
        serializer.collect_str(&format_args!("{} {}", self.method, self.path))
    }
}

#[derive(Serialize)]
struct OtlpExportTraceRequest<'a> {
    #[serde(rename = "resourceSpans")]
    resource_spans: [OtlpResourceSpans<'a>; 1],
}

#[derive(Serialize)]
struct OtlpResourceSpans<'a> {
    resource: OtlpResource,
    #[serde(rename = "scopeSpans")]
    scope_spans: [OtlpScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct OtlpResource {
    attributes: [OtlpStringAttr<'static>; 2],
}

#[derive(Serialize)]
struct OtlpScopeSpans<'a> {
    scope: OtlpScope,
    spans: OtlpSpanSeq<'a>,
}

#[derive(Serialize)]
struct OtlpScope {
    name: &'static str,
}

#[derive(Serialize)]
struct OtlpStringAttr<'a> {
    key: &'static str,
    value: OtlpStringValue<'a>,
}

#[derive(Serialize)]
struct OtlpStringValue<'a> {
    #[serde(rename = "stringValue")]
    string_value: &'a str,
}

#[derive(Serialize)]
struct OtlpIntAttr {
    key: &'static str,
    value: OtlpIntValue,
}

#[derive(Serialize)]
struct OtlpIntValue {
    #[serde(rename = "intValue")]
    int_value: u16,
}

#[derive(Serialize)]
struct OtlpSpanStatus {
    code: u8,
}

// Field order strictly matches `serde_json::Map` (`BTreeMap`) alphabetical serialization order
// so `encode_otlp_json_bytes` is 100% byte-for-byte identical to `encode_otlp_json_batch`.
#[derive(Serialize)]
struct OtlpSpan<'a> {
    attributes: (OtlpStringAttr<'a>, OtlpStringAttr<'a>, OtlpIntAttr),
    #[serde(rename = "endTimeUnixNano")]
    end_time_unix_nano: U128DecimalStr,
    kind: u8,
    name: MethodPathName<'a>,
    #[serde(rename = "parentSpanId", skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<&'a str>,
    #[serde(rename = "spanId")]
    span_id: &'a str,
    #[serde(rename = "startTimeUnixNano")]
    start_time_unix_nano: U128DecimalStr,
    status: OtlpSpanStatus,
    #[serde(rename = "traceId")]
    trace_id: &'a str,
}

impl<'a> OtlpSpan<'a> {
    fn from_completed(span: &'a CompletedHttpSpan) -> Self {
        Self {
            attributes: (
                OtlpStringAttr {
                    key: "http.request.method",
                    value: OtlpStringValue {
                        string_value: span.method.as_str(),
                    },
                },
                OtlpStringAttr {
                    key: "url.path",
                    value: OtlpStringValue {
                        string_value: span.path.as_str(),
                    },
                },
                OtlpIntAttr {
                    key: "http.response.status_code",
                    value: OtlpIntValue {
                        int_value: span.status_code,
                    },
                },
            ),
            end_time_unix_nano: U128DecimalStr(span.end_time_unix_nano),
            kind: 2,
            name: MethodPathName {
                method: span.method.as_str(),
                path: span.path.as_str(),
            },
            parent_span_id: span.parent_span_id.as_deref(),
            span_id: span.span_id.as_str(),
            start_time_unix_nano: U128DecimalStr(span.start_time_unix_nano),
            status: OtlpSpanStatus {
                code: if span.status_code >= 500 { 2 } else { 1 },
            },
            trace_id: span.trace_id.as_str(),
        }
    }
}

struct OtlpSpanSeq<'a>(&'a [CompletedHttpSpan]);

impl Serialize for OtlpSpanSeq<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_seq(self.0.iter().map(OtlpSpan::from_completed))
    }
}

/// Limit the serialized batch including its envelope and escaping. Once a span is alone
/// there is nothing left to split, so preserve the original single-span encoding.
fn encode_otlp_json_bytes(spans: &[CompletedHttpSpan]) -> Option<Vec<u8>> {
    use bytes::BufMut;

    let payload = OtlpExportTraceRequest {
        resource_spans: [OtlpResourceSpans {
            resource: OtlpResource {
                attributes: [
                    OtlpStringAttr {
                        key: "service.name",
                        value: OtlpStringValue {
                            string_value: "hpm-api",
                        },
                    },
                    OtlpStringAttr {
                        key: "service.version",
                        value: OtlpStringValue {
                            string_value: env!("CARGO_PKG_VERSION"),
                        },
                    },
                ],
            },
            scope_spans: [OtlpScopeSpans {
                scope: OtlpScope {
                    name: "hpm-api.http",
                },
                spans: OtlpSpanSeq(spans),
            }],
        }],
    };
    let capacity = 256_usize.saturating_add(spans.len().saturating_mul(440));
    let mut out = Vec::with_capacity(capacity.min(OTLP_MAX_BATCH_BYTES));
    if spans.len() == 1 {
        serde_json::to_writer(&mut out, &payload).ok()?;
    } else {
        serde_json::to_writer((&mut out).limit(OTLP_MAX_BATCH_BYTES).writer(), &payload).ok()?;
    }
    Some(out)
}

/// Initializes structured JSON `tracing-subscriber` logging to `stderr` (idempotent; safe if a
/// subscriber is already installed).
pub fn init_tracing() {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("hpm_api=info,tower_http=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .json()
        .with_writer(std::io::stderr)
        .with_target(true)
        .with_current_span(true)
        .try_init();
}

/// RAII guard ensuring `hpm_http_in_flight_requests` is always decremented even if a request
/// future is cancelled or disconnected mid-flight.
struct InFlightRequestGuard {
    state: ApiState,
}

impl Drop for InFlightRequestGuard {
    fn drop(&mut self) {
        self.state.metrics().dec_in_flight();
    }
}

/// Zero-allocation route template holder for known `hpm-api` routes (with `Arc<str>` fallback).
enum RouteLabel {
    Static(&'static str),
    Dynamic(Arc<str>),
}

impl RouteLabel {
    fn from_matched_path(matched: Option<&MatchedPath>) -> Self {
        let raw = matched.map_or("<unmatched>", MatchedPath::as_str);
        match raw {
            "/openapi.json" => Self::Static("/openapi.json"),
            "/v1/openapi.json" => Self::Static("/v1/openapi.json"),
            "/healthz" => Self::Static("/healthz"),
            "/readyz" => Self::Static("/readyz"),
            "/metrics" => Self::Static("/metrics"),
            "/v1/compile" => Self::Static("/v1/compile"),
            "/v1/plan" => Self::Static("/v1/plan"),
            "/v1/simulate" => Self::Static("/v1/simulate"),
            "/v1/review/latest" => Self::Static("/v1/review/latest"),
            "/v1/diff" => Self::Static("/v1/diff"),
            "/v1/execute" => Self::Static("/v1/execute"),
            "/v1/positions" => Self::Static("/v1/positions"),
            "/v1/protocols" => Self::Static("/v1/protocols"),
            "/v1/sagas" => Self::Static("/v1/sagas"),
            "/v1/sagas/{saga_id}" => Self::Static("/v1/sagas/{saga_id}"),
            "/v1/analyze" => Self::Static("/v1/analyze"),
            "/v1/events" => Self::Static("/v1/events"),
            "/v1/ws" => Self::Static("/v1/ws"),
            "<unmatched>" => Self::Static("<unmatched>"),
            other => Self::Dynamic(Arc::from(other)),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Dynamic(a) => a.as_ref(),
        }
    }
}

/// Zero-allocation HTTP method label for standard verbs (with `Arc<str>` fallback for extensions).
enum MethodLabel {
    Static(&'static str),
    Dynamic(Arc<str>),
}

impl MethodLabel {
    fn from_method(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Static("GET"),
            Method::POST => Self::Static("POST"),
            Method::OPTIONS => Self::Static("OPTIONS"),
            Method::HEAD => Self::Static("HEAD"),
            Method::PUT => Self::Static("PUT"),
            Method::DELETE => Self::Static("DELETE"),
            Method::PATCH => Self::Static("PATCH"),
            _ => Self::Dynamic(Arc::from(method.as_str())),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Dynamic(a) => a.as_ref(),
        }
    }
}

/// Lazily materializes `(instance, trace_id)` `String`s ONLY inside cold error branches.
fn extensions_error_context(extensions: &Extensions) -> (String, String) {
    let instance = String::from(
        extensions
            .get::<MatchedPath>()
            .map_or("<unmatched>", MatchedPath::as_str),
    );
    let trace_id = extensions.get::<TraceContext>().map_or_else(
        || String::from(FALLBACK_TRACE_ID),
        |c| String::from(c.trace_id.as_ref()),
    );
    (instance, trace_id)
}

/// Axum middleware that extracts/propagates W3C `traceparent`, records atomic Prometheus HTTP
/// request metrics, logs structured JSON spans, and emits optional OTLP/HTTP JSON spans.
pub async fn trace_and_metrics_middleware(
    State(state): State<ApiState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let otlp_enabled = state.otlp().is_enabled();
    let trace_ctx = TraceContext::from_headers_or_new(req.headers());
    let method = MethodLabel::from_method(req.method());
    // Strictly log and emit Axum's matched route template (NEVER raw URI paths or query strings!).
    let route = RouteLabel::from_matched_path(req.extensions().get::<MatchedPath>());
    let start_instant = Instant::now();
    let start_nanos = if otlp_enabled { now_unix_nanos() } else { 0 };

    let (resp_traceparent, resp_trace_id, resp_request_id) = trace_ctx.to_response_headers();
    let trace_id = Arc::clone(&trace_ctx.trace_id);
    let span_id = otlp_enabled.then(|| Arc::clone(&trace_ctx.span_id));
    let parent_span_id = if otlp_enabled {
        trace_ctx.parent_span_id.as_ref().map(Arc::clone)
    } else {
        None
    };

    req.extensions_mut().insert(trace_ctx);
    state.metrics().on_request_start();
    let _in_flight_guard = InFlightRequestGuard {
        state: state.share(),
    };

    let mut response = next.run(req).await;
    let status = response.status().as_u16();
    let elapsed_ms = u64::try_from(start_instant.elapsed().as_millis()).unwrap_or(u64::MAX);

    state.metrics().record_request_completed(status);
    // Tracing levels are static per callsite. Keep the fields identical at both levels.
    macro_rules! log_completion {
        ($level:expr) => {
            tracing::event!(
                $level,
                http.method = %method.as_str(),
                http.path = %route.as_str(),
                http.status = status,
                duration_ms = elapsed_ms,
                trace_id = %trace_id.as_ref(),
                "http_request_completed"
            )
        };
    }
    if status == 200 && method.as_str() == "GET" && matches!(route.as_str(), "/healthz" | "/readyz")
    {
        log_completion!(tracing::Level::DEBUG);
    } else {
        log_completion!(tracing::Level::INFO);
    }

    if let Some(span_id) = span_id {
        let end_nanos = now_unix_nanos();
        state.otlp().record_span(CompletedHttpSpan {
            trace_id: String::from(trace_id.as_ref()),
            span_id: String::from(span_id.as_ref()),
            parent_span_id: parent_span_id.as_deref().map(String::from),
            method: String::from(method.as_str()),
            path: String::from(route.as_str()),
            status_code: status,
            start_time_unix_nano: start_nanos,
            end_time_unix_nano: end_nanos,
        });
    }

    let resp_headers = response.headers_mut();
    if let Some(val) = resp_traceparent {
        resp_headers.insert(TRACEPARENT_HEADER, val);
    }
    if let Some(val) = resp_trace_id {
        resp_headers.insert(TRACE_ID_HEADER, val);
    }
    if let Some(val) = resp_request_id {
        resp_headers.insert(REQUEST_ID_HEADER, val);
    }
    response
}

/// Seconds the caller waits for a response, from `Prefer: wait=N` (RFC 7240 section 4.3).
fn preferred_wait_secs(headers: &HeaderMap) -> Option<u64> {
    headers
        .get_all(PREFER_HEADER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|preference| preference.split(';').next()?.split_once('='))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("wait"))
        .and_then(|(_, secs)| secs.trim().trim_matches('"').parse().ok())
}

/// Axum middleware enforcing the configured unary HTTP request timeout and returning an RFC 9457
/// `504 Gateway Timeout` envelope (zero `dyn` / zero `BoxError`).
///
/// A caller that gives up earlier says so with `Prefer: wait=N` and then gets a `503` envelope
/// after N seconds instead of having to abort. The header cannot extend the configured timeout.
pub async fn unary_timeout_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let timeout_secs = state.config().request_timeout_secs;
    let caller_wait =
        preferred_wait_secs(req.headers()).filter(|&secs| secs > 0 && secs < timeout_secs);
    let timeout_dur = caller_wait.map_or_else(
        || state.config().request_timeout(),
        std::time::Duration::from_secs,
    );
    let route = RouteLabel::from_matched_path(req.extensions().get::<MatchedPath>());
    let trace_id_arc = req
        .extensions()
        .get::<TraceContext>()
        .map(|c| Arc::clone(&c.trace_id));

    tokio::time::timeout(timeout_dur, next.run(req))
        .await
        .unwrap_or_else(|_| {
            let trace_id = trace_id_arc
                .as_deref()
                .map_or_else(|| String::from(FALLBACK_TRACE_ID), String::from);
            let instance = String::from(route.as_str());
            match caller_wait {
                Some(secs) => ApiError::ServiceUnavailable {
                    diag_code: DiagCode::E6002,
                    title: "No Result In Time",
                    detail: format!(
                        "no result within the {secs}s that the caller waits, for example because the RPC node did not answer. Repeat the request. An analysis continues in the meantime, unless too many were already running"
                    ),
                    instance,
                    trace_id,
                },
                None => ApiError::RequestTimeout {
                    timeout_secs,
                    instance,
                    trace_id,
                },
            }
            .into_response()
        })
}

/// Axum middleware enforcing `X-HPM-Session` authorization on all mutating `/v1/*` routes and
/// `GET /v1/review/latest` (`SPEC-09`, `Major 1`).
///
/// Attaches [`AuthenticatedSession`] (a non-reversible BLAKE3 slot key) into request extensions so
/// review state is strictly isolated per session.
pub async fn session_auth_middleware(
    State(state): State<ApiState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(raw_header) = req.headers().get(&SESSION_HEADER) {
        let Ok(token) = raw_header.to_str() else {
            let (instance, trace_id) = extensions_error_context(req.extensions());
            return ApiError::Unauthorized {
                diag_code: DiagCode::E5005,
                title: "Invalid X-HPM-Session Header",
                detail: String::from("X-HPM-Session header must contain valid ASCII characters"),
                instance,
                trace_id,
            }
            .into_response();
        };
        let trimmed = token.trim();
        if state.config().is_valid_session_token(trimmed) {
            let session = AuthenticatedSession::from_token(trimmed);
            req.extensions_mut().insert(session);
            return next.run(req).await;
        }
        let (instance, trace_id) = extensions_error_context(req.extensions());
        return ApiError::Unauthorized {
            diag_code: DiagCode::E5005,
            title: "Unauthorized Session",
            detail: String::from("supplied X-HPM-Session token is invalid"),
            instance,
            trace_id,
        }
        .into_response();
    }

    if state.config().allows_unauthenticated_loopback() {
        req.extensions_mut()
            .insert(AuthenticatedSession::loopback_opt_out());
        return next.run(req).await;
    }

    let (instance, trace_id) = extensions_error_context(req.extensions());
    ApiError::Unauthorized {
        diag_code: DiagCode::E5005,
        title: "Missing X-HPM-Session Authentication",
        detail: String::from(
            "this endpoint requires a valid `X-HPM-Session` header matching the server session token (`HPM_SESSION_TOKEN`)",
        ),
        instance,
        trace_id,
    }
    .into_response()
}

/// Axum middleware enforcing `INV-CLI-06` recursive zero-custody rejection across ALL JSON `POST`
/// endpoints (not just `POST /v1/execute`!) plus RFC 9457 `413 Payload Too Large` enforcement.
///
/// Uses the zero-allocation streaming [`scan_json_bytes_for_forbidden_custody_field`] visitor
/// (zero `serde_json::Value` DOM allocation) and strictly logs ONLY fixed code
/// `HPM-CUSTODY-REJECTED` — NEVER raw rejected key names or secret values!
pub async fn zero_custody_post_guard_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if *req.method() != Method::POST {
        return next.run(req).await;
    }

    let max_bytes = state.config().max_body_bytes;
    let (mut parts, body) = req.into_parts();
    let Ok(bytes) = to_bytes(body, max_bytes).await else {
        let (instance, trace_id) = extensions_error_context(&parts.extensions);
        return ApiError::PayloadTooLarge {
            max_bytes,
            instance,
            trace_id,
        }
        .into_response();
    };

    match scan_json_bytes_for_forbidden_custody_field(&bytes) {
        Ok(CustodyScanOutcome::Clean) => {
            let _ = parts.extensions.insert(ZeroCustodyVerified);
            let rebuilt = Request::from_parts(parts, Body::from(bytes));
            next.run(rebuilt).await
        }
        Ok(CustodyScanOutcome::ForbiddenFieldDetected) => {
            let (instance, trace_id) = extensions_error_context(&parts.extensions);
            state.metrics().record_zero_custody_rejection();
            tracing::warn!(
                error_code = "HPM-CUSTODY-REJECTED",
                route = %instance,
                trace_id = %trace_id,
                "zero_custody_payload_rejected"
            );
            ApiError::ZeroCustodyViolation { instance, trace_id }.into_response()
        }
        Err(scan_err) => {
            let (instance, trace_id) = extensions_error_context(&parts.extensions);
            if !has_json_content_type(&parts.headers) {
                return ApiError::UnsupportedMediaType {
                    detail: String::from("expected request with `Content-Type: application/json`"),
                    instance,
                    trace_id,
                }
                .into_response();
            }
            tracing::warn!(
                route = %instance,
                trace_id = %trace_id,
                "zero_custody_scanner_rejected_unparseable_json"
            );
            ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Malformed JSON Request Body",
                detail: format!(
                    "request body could not be verified by zero-custody JSON scanner: {scan_err}"
                ),
                instance,
                trace_id,
            }
            .into_response()
        }
    }
}

/// Returns current Unix timestamp in seconds (monotonic fallback `0` if system clock precedes epoch).
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Returns current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Returns current Unix timestamp in nanoseconds.
#[must_use]
pub fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[cfg(test)]
mod otlp_tests;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{
        CompletedHttpSpan, HeaderMap, HeaderValue, PREFER_HEADER, TraceContext,
        encode_otlp_json_batch, encode_otlp_json_bytes, parse_w3c_traceparent, preferred_wait_secs,
    };

    #[test]
    fn the_callers_wait_is_read_from_any_prefer_header() {
        for (values, expected) in [
            (&["wait=9"][..], Some(9)),
            (&["respond-async, Wait = \"9\"; strict"], Some(9)),
            (&["respond-async", "wait=9"], Some(9)),
            (&["wait=soon"], None),
            (&["wait"], None),
            (&["waiting=9"], None),
            (&[], None),
        ] {
            let mut headers = HeaderMap::new();
            for value in values {
                let _ = headers.append(PREFER_HEADER, HeaderValue::from_static(value));
            }
            assert_eq!(preferred_wait_secs(&headers), expected, "{values:?}");
        }
    }

    #[test]
    fn trace_context_stack_header_matches_to_traceparent() {
        let fresh = TraceContext::generate_fresh();
        assert_eq!(
            fresh.trace_id.len(),
            32,
            "W3C trace_id must be 32 hex chars"
        );
        assert_eq!(fresh.span_id.len(), 16, "W3C span_id must be 16 hex chars");
        assert_eq!(fresh.trace_flags.as_ref(), "01");
        let hdr = fresh.to_traceparent_header();
        assert_eq!(
            hdr.as_ref().and_then(|v| v.to_str().ok()),
            Some(fresh.to_traceparent().as_str()),
            "stack-formatted traceparent header must match to_traceparent()"
        );
    }

    #[test]
    fn parse_w3c_traceparent_normalizes_hex_and_shares_arc_flags() {
        let raw = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01";
        let Some(parsed) = parse_w3c_traceparent(raw) else {
            assert!(
                parse_w3c_traceparent(raw).is_some(),
                "valid uppercase W3C traceparent must parse"
            );
            return;
        };
        assert_eq!(parsed.trace_id.as_ref(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parsed.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(parsed.trace_flags.as_ref(), "01");
        assert_eq!(parsed.span_id.len(), 16);
        let cloned = parsed.clone();
        assert!(
            Arc::ptr_eq(&parsed.trace_id, &cloned.trace_id),
            "TraceContext::clone must share trace_id via Arc without copying"
        );
        assert!(
            parse_w3c_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
                .is_none(),
            "all-zero trace_id must be rejected"
        );
    }

    fn assert_otlp_bytes_parity(label: &str, spans: &[CompletedHttpSpan]) {
        let dom_bytes = serde_json::to_vec(&encode_otlp_json_batch(spans))
            .expect("DOM OTLP batch serialization must succeed");
        let fast_bytes = encode_otlp_json_bytes(spans);
        assert_eq!(
            fast_bytes,
            Some(dom_bytes),
            "zero-DOM OTLP JSON must match encode_otlp_json_batch byte-for-byte for case '{label}'"
        );
    }

    #[test]
    fn otlp_json_bytes_matches_dom_encoder_byte_for_byte_across_edge_cases() {
        // 1. Empty batch
        assert_otlp_bytes_parity("empty", &[]);

        // 2. Single span without parentSpanId, boundary timestamps (0, 1)
        assert_otlp_bytes_parity(
            "single_no_parent_zero_ts",
            &[CompletedHttpSpan {
                trace_id: String::from("4bf92f3577b34da6a3ce929d0e0e4736"),
                span_id: String::from("00f067aa0ba902b7"),
                parent_span_id: None,
                method: String::from("GET"),
                path: String::from("/healthz"),
                status_code: 200,
                start_time_unix_nano: 0,
                end_time_unix_nano: 1,
            }],
        );

        // 3. Single span with parentSpanId and u128::MAX timestamps + 500 error status
        assert_otlp_bytes_parity(
            "single_with_parent_u128_max",
            &[CompletedHttpSpan {
                trace_id: String::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                span_id: String::from("1111111111111111"),
                parent_span_id: Some(String::from("2222222222222222")),
                method: String::from("POST"),
                path: String::from("/v1/execute"),
                status_code: 500,
                start_time_unix_nano: u128::MAX - 1,
                end_time_unix_nano: u128::MAX,
            }],
        );

        // 4. 16-span mixed batch (status boundaries, methods, optional parentSpanId)
        let status_cases: [u16; 16] = [
            0,
            100,
            199,
            200,
            201,
            204,
            302,
            400,
            401,
            404,
            429,
            499,
            500,
            502,
            503,
            u16::MAX,
        ];
        let methods = [
            "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "PROPFIND",
        ];
        let batch_16: Vec<CompletedHttpSpan> = status_cases
            .iter()
            .enumerate()
            .map(|(i, &code)| CompletedHttpSpan {
                trace_id: format!(
                    "{:032x}",
                    0x1000_u128.saturating_add(u128::try_from(i).unwrap_or(0))
                ),
                span_id: format!(
                    "{:016x}",
                    0x2000_u64.saturating_add(u64::try_from(i).unwrap_or(0))
                ),
                parent_span_id: if i.is_multiple_of(2) {
                    Some(format!(
                        "{:016x}",
                        0x3000_u64.saturating_add(u64::try_from(i).unwrap_or(0))
                    ))
                } else {
                    None
                },
                method: String::from(*methods.get(i % methods.len()).unwrap_or(&"GET")),
                path: format!("/v1/sagas/saga_{i}"),
                status_code: code,
                start_time_unix_nano: 1_795_000_000_000_000_000_u128
                    .saturating_add(u128::try_from(i).unwrap_or(0).saturating_mul(1_000_000)),
                end_time_unix_nano: 1_795_000_000_000_250_000_u128
                    .saturating_add(u128::try_from(i).unwrap_or(0).saturating_mul(1_000_000)),
            })
            .collect();
        assert_otlp_bytes_parity("batch_16_mixed", &batch_16);
    }

    #[test]
    fn otlp_json_bytes_matches_dom_encoder_on_long_paths_and_json_escaping() {
        // 5. Method + path stack buffer exact boundaries (127, 128, 129, 260 bytes)
        for path_len in [122_usize, 123, 124, 256] {
            let long_path = format!("/{}", "a".repeat(path_len.saturating_sub(1)));
            assert_otlp_bytes_parity(
                &format!("path_len_{path_len}"),
                &[CompletedHttpSpan {
                    trace_id: String::from("0123456789abcdef0123456789abcdef"),
                    span_id: String::from("fedcba9876543210"),
                    parent_span_id: Some(String::from("0011223344556677")),
                    method: String::from("POST"), // 4 + 1 + path_len = 127, 128, 129, 261
                    path: long_path,
                    status_code: 200,
                    start_time_unix_nano: 999_999_999,
                    end_time_unix_nano: 1_000_000_000,
                }],
            );
        }

        // 6. Special JSON-escaped characters and multi-byte UTF-8 (both <= 128 B and > 128 B)
        let special_short = CompletedHttpSpan {
            trace_id: String::from("trace\"\\id\n\r\t\u{0007}"),
            span_id: String::from("span\"\\id\n"),
            parent_span_id: Some(String::from("parent\"\\id\t")),
            method: String::from("X\"\\M"),
            path: String::from("/v1/\"quoted\"/\\slash\\/\nnewline/\t/é/−12.5%"),
            status_code: 499,
            start_time_unix_nano: 10,
            end_time_unix_nano: 10,
        };
        let special_long = CompletedHttpSpan {
            trace_id: String::from("ffffffffffffffffffffffffffffffff"),
            span_id: String::from("eeeeeeeeeeeeeeee"),
            parent_span_id: None,
            method: String::from("CUSTOM\"METHOD\\"),
            path: format!(
                "/v1/long/\"escaped\"/\\path\\/\nline2/\u{0008}/é/−/{}",
                "x\"\\".repeat(50)
            ),
            status_code: 503,
            start_time_unix_nano: 123_456_789_012_345_678_901_234_567_890_u128,
            end_time_unix_nano: 123_456_789_012_345_678_901_234_567_999_u128,
        };
        assert_otlp_bytes_parity(
            "special_json_escaping_short_and_long",
            &[special_short, special_long],
        );
    }
}
