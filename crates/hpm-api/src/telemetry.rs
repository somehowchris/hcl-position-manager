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
            session_key: String::from("loopback-opt-out"),
        }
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

        let (tx, mut rx) = mpsc::channel::<CompletedHttpSpan>(256);
        handle.spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut batch = Vec::with_capacity(16);
                batch.push(first);
                while batch.len() < 16 {
                    match rx.try_recv() {
                        Ok(next) => batch.push(next),
                        Err(_) => break,
                    }
                }
                let payload = encode_otlp_json_batch(&batch);
                let count = u64::try_from(batch.len()).unwrap_or(1);
                match client
                    .post(&traces_url)
                    .header("content-type", "application/json")
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        metrics.record_otlp_exported(count);
                    }
                    Ok(_) | Err(_) => {
                        metrics.record_otlp_failure();
                    }
                }
            }
        });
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
    tracing::info!(
        http.method = %method.as_str(),
        http.path = %route.as_str(),
        http.status = status,
        duration_ms = elapsed_ms,
        trace_id = %trace_id.as_ref(),
        "http_request_completed"
    );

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

/// Axum middleware enforcing the configured unary HTTP request timeout and returning an RFC 9457
/// `504 Gateway Timeout` envelope (zero `dyn` / zero `BoxError`).
pub async fn unary_timeout_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let timeout_secs = state.config().request_timeout_secs;
    let timeout_dur = state.config().request_timeout();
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
            ApiError::RequestTimeout {
                timeout_secs,
                instance: String::from(route.as_str()),
                trace_id,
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
mod tests {
    use std::sync::Arc;

    use super::{TraceContext, parse_w3c_traceparent};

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
}
