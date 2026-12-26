//! Server configuration, CORS allowlist, body limits, timeouts, and OTLP telemetry settings
//! (`SPEC-09 §4.1`, `§4.7`).

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Canonical environment variable configuring the `X-HPM-Session` bearer secret (`SPEC-09`).
pub const HPM_SESSION_TOKEN_ENV: &str = "HPM_SESSION_TOKEN";

static SESSION_ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default local bind address (`127.0.0.1:8787`, `SPEC-09 §4.1`).
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

/// Default maximum HTTP JSON request body size (`2 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Default unary HTTP request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default SSE replay ring-buffer capacity (`SPEC-09 §4.5`).
pub const DEFAULT_SSE_BUFFER_CAPACITY: usize = 1_024;

/// Default SSE heartbeat interval in seconds (`SPEC-09 §4.5`).
pub const DEFAULT_SSE_HEARTBEAT_SECS: u64 = 15;

/// Default maximum WebSocket message payload size (`1 MiB`, `SPEC-09 §4.5`).
pub const DEFAULT_WS_MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Default maximum number of cached plans/simulations retained in memory.
pub const DEFAULT_ARTIFACT_CACHE_CAPACITY: usize = 256;

/// Policy controlling whether `POST /v1/analyze` may accept per-request `rpc_url` overrides
/// (strictly fail-closed to loopback/configured endpoints unless explicitly allowed).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary RPC override policy avoiding boolean fields"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RpcOverridePolicy {
    /// Only use the server's pre-configured `ErpcClient` (recommended in multi-tenant deployments).
    #[default]
    ServerConfiguredOnly,
    /// Allow loopback (`127.0.0.1` / `localhost` / `::1`) per-request RPC URLs for local dev/testing.
    AllowLoopbackOverride,
}

/// Policy controlling `X-HPM-Session` authorization on mutating `/v1/*` routes and
/// `GET /v1/review/latest` (`SPEC-09`, `Major 1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary session-authentication policy avoiding bool config flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionAuthMode {
    /// Strictly require a valid `X-HPM-Session` header on every mutating route and
    /// `GET /v1/review/latest` (mandatory secure default).
    #[default]
    Required,
    /// Explicitly allow unauthenticated local loopback requests ONLY when `bind_addr` is loopback
    /// (`127.0.0.1` / `::1`) and explicitly opted in by the operator/harness. Never the default.
    ExplicitLoopbackOptOut,
}

/// Immutable runtime configuration for `hpm-api`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiConfig {
    /// TCP socket address to bind (defaults to `127.0.0.1:8787`).
    pub bind_addr: SocketAddr,
    /// Strict CORS origin allowlist (NEVER wildcard `*` with credentials).
    pub allowed_origins: Vec<String>,
    /// Maximum unary HTTP body size in bytes (defaults to `2 MiB`).
    pub max_body_bytes: usize,
    /// Unary HTTP request timeout in seconds (SSE and WebSocket streams are exempt).
    pub request_timeout_secs: u64,
    /// Bounded SSE replay ring-buffer capacity (defaults to `1024`).
    pub sse_buffer_capacity: usize,
    /// SSE keepalive heartbeat interval in seconds (defaults to `15s`).
    pub sse_heartbeat_secs: u64,
    /// Maximum WebSocket inbound message size in bytes (defaults to `1 MiB`).
    pub ws_max_message_bytes: usize,
    /// Maximum cached plans/simulations retained in memory.
    pub artifact_cache_capacity: usize,
    /// Optional OTLP/HTTP endpoint from `OTEL_EXPORTER_OTLP_ENDPOINT` (e.g. `http://127.0.0.1:4318`).
    pub otlp_endpoint: Option<String>,
    /// Per-request RPC override policy for `POST /v1/analyze` and `POST /v1/simulate`.
    pub rpc_override_policy: RpcOverridePolicy,
    /// Authoritative `X-HPM-Session` token (defaults to `HPM_SESSION_TOKEN` env var or a freshly
    /// generated 32-byte cryptographic hex secret at startup).
    pub session_token: String,
    /// Optional additional valid `X-HPM-Session` tokens for isolated multi-session review slots.
    pub additional_session_tokens: Vec<String>,
    /// Session authorization enforcement policy (`Required` by default!).
    pub session_auth_mode: SessionAuthMode,
}

impl Default for ApiConfig {
    fn default() -> Self {
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let session_token = std::env::var(HPM_SESSION_TOKEN_ENV)
            .ok()
            .map(|v| String::from(v.trim()))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(generate_session_token);
        Self {
            bind_addr: DEFAULT_BIND_ADDR,
            allowed_origins: default_allowed_origins(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            sse_buffer_capacity: DEFAULT_SSE_BUFFER_CAPACITY,
            sse_heartbeat_secs: DEFAULT_SSE_HEARTBEAT_SECS,
            ws_max_message_bytes: DEFAULT_WS_MAX_MESSAGE_BYTES,
            artifact_cache_capacity: DEFAULT_ARTIFACT_CACHE_CAPACITY,
            otlp_endpoint,
            rpc_override_policy: RpcOverridePolicy::ServerConfiguredOnly,
            session_token,
            additional_session_tokens: Vec::new(),
            session_auth_mode: SessionAuthMode::Required,
        }
    }
}

impl ApiConfig {
    /// Returns the unary HTTP request timeout as a [`Duration`].
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// Returns the SSE heartbeat interval as a [`Duration`].
    #[must_use]
    pub const fn sse_heartbeat(&self) -> Duration {
        Duration::from_secs(self.sse_heartbeat_secs)
    }

    /// Validates `candidate` against the configured session token(s) in constant time.
    ///
    /// Supports both the exact configured `session_token` (or any entry in
    /// `additional_session_tokens`) AND per-caller scoped tokens of the form
    /// `<session_token>:<caller_sid>`, where `caller_sid` matches `[a-fA-F0-9_-]{16,64}`
    /// (`New Major 1` / `M1`). The full authenticated token is hashed into the session slot key so
    /// distinct callers receive cryptographically isolated state buckets.
    #[must_use]
    pub fn is_valid_session_token(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let Some((prefix, caller_sid)) = candidate.split_once(':') else {
            return self.matches_configured_root_token(candidate);
        };
        let exact_match = if self.has_colon_in_configured_root_token() {
            self.matches_configured_root_token(candidate)
        } else {
            false
        };
        let prefix_ok = self.matches_configured_root_token(prefix);
        let sid_ok = is_valid_caller_sid(caller_sid);
        exact_match || (prefix_ok && sid_ok)
    }

    #[inline]
    fn has_colon_in_configured_root_token(&self) -> bool {
        self.session_token.as_bytes().contains(&b':')
            || self
                .additional_session_tokens
                .iter()
                .any(|extra| extra.as_bytes().contains(&b':'))
    }

    fn matches_configured_root_token(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let mut matched = constant_time_str_eq(self.session_token.as_str(), token);
        for extra in &self.additional_session_tokens {
            if !extra.is_empty() {
                matched |= constant_time_str_eq(extra.as_str(), token);
            }
        }
        matched
    }

    /// Returns `true` iff unauthenticated local loopback access was explicitly opted in AND the
    /// configured `bind_addr` is strictly a loopback IP (`127.0.0.1` / `::1`).
    #[must_use]
    pub const fn allows_unauthenticated_loopback(&self) -> bool {
        matches!(
            self.session_auth_mode,
            SessionAuthMode::ExplicitLoopbackOptOut
        ) && self.bind_addr.ip().is_loopback()
    }
}

/// Generates a cryptographically random 32-byte (64-hex-char) `X-HPM-Session` token from OS
/// entropy (`/dev/urandom`), falling back to a domain-separated BLAKE3 entropy mix if unavailable.
#[must_use]
pub fn generate_session_token() -> String {
    let mut raw = [0u8; 32];
    let os_ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .is_ok();
    if os_ok {
        return hex::encode(raw);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let seq = SESSION_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut hasher = blake3::Hasher::new();
    let _ = hasher.update(b"hpm.api.session.entropy.v1:");
    let _ = hasher.update(&nanos.to_le_bytes());
    let _ = hasher.update(&seq.to_le_bytes());
    let _ = hasher.update(&pid.to_le_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Validates a per-caller session bucket suffix (`[a-fA-F0-9_-]{16,64}`).
#[must_use]
pub fn is_valid_caller_sid(sid: &str) -> bool {
    (16..=64).contains(&sid.len())
        && sid
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'_' || b == b'-')
}

#[inline]
fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    let mut byte_diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        byte_diff |= x ^ y;
    }
    let common = ab.len().min(bb.len());
    for &x in ab.get(common..).unwrap_or(&[]) {
        byte_diff |= x;
    }
    for &y in bb.get(common..).unwrap_or(&[]) {
        byte_diff |= y;
    }
    diff |= usize::from(byte_diff);
    std::hint::black_box(diff) == 0
}

/// Default localhost CORS allowlist for Glacier Ledger UI (`3000`) and local API (`8787`).
#[must_use]
pub fn default_allowed_origins() -> Vec<String> {
    vec![
        String::from("http://127.0.0.1:3000"),
        String::from("http://localhost:3000"),
        String::from("http://127.0.0.1:8787"),
        String::from("http://localhost:8787"),
    ]
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::middleware;
    use axum::routing::get;
    use hpm_protocols::ProtocolModuleRegistry;
    use hpm_registry::ContractRegistry;
    use hpm_runtime::{HpmRuntime, RuntimeConfig};
    use http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use super::{ApiConfig, constant_time_str_eq};
    use crate::state::{ApiState, default_base_usdc};
    use crate::telemetry::{
        AuthenticatedSession, REQUEST_ID_HEADER, TRACE_ID_HEADER, TRACEPARENT_HEADER,
        trace_and_metrics_middleware,
    };

    fn reference_is_valid_session_token(cfg: &ApiConfig, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let matches_root = |tok: &str| {
            !tok.is_empty()
                && (cfg.session_token == tok
                    || cfg
                        .additional_session_tokens
                        .iter()
                        .any(|extra| !extra.is_empty() && extra == tok))
        };
        let exact = matches_root(candidate);
        let scoped = candidate
            .split_once(':')
            .is_some_and(|(p, sid)| matches_root(p) && super::is_valid_caller_sid(sid));
        exact || scoped
    }

    #[test]
    fn constant_time_str_eq_matches_standard_equality_across_lengths_and_positions() {
        let pairs = [
            ("", "", true),
            ("", "a", false),
            ("a", "", false),
            ("abcdef", "abcdef", true),
            ("abcdef", "abcdeg", false),
            ("abcdef", "bbcdef", false),
            ("abcdef", "abcde", false),
            ("abcde", "abcdef", false),
            ("000000", "0000000", false),
            ("a\0b", "a\0b", true),
            ("a\0b", "a\0c", false),
        ];
        for (a, b, expected) in pairs {
            assert_eq!(
                constant_time_str_eq(a, b),
                expected,
                "constant_time_str_eq({a:?}, {b:?}) mismatch"
            );
        }
    }

    #[test]
    fn session_token_validation_preserves_exact_scoped_colon_and_long_token_edge_cases() {
        let root_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let extra_64 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let sid_16 = "0123456789abcdef";
        let sid_64 = "0123456789abcdef_0123456789ABCDEF-0123456789abcdef_0123456789abc";
        let long_root = "a".repeat(200);

        let mut cfg = ApiConfig {
            session_token: String::from(root_64),
            additional_session_tokens: vec![String::from(extra_64), long_root.clone()],
            ..ApiConfig::default()
        };

        let standard_candidates = [
            String::new(),
            String::from(root_64),
            String::from(extra_64),
            format!("{root_64}:{sid_16}"),
            format!("{root_64}:{sid_64}"),
            format!("{extra_64}:{sid_16}"),
            format!("{long_root}:{sid_16}"),
            format!("{root_64}:short_15_chars!"),
            format!("{root_64}:0123456789abcde"),
            format!("{root_64}:{sid_64}0"),
            format!("{root_64}:0123456789abcdef:extra"),
            format!("wrong:{sid_16}"),
            format!("{root_64}:"),
            format!(":{sid_16}"),
        ];
        for cand in &standard_candidates {
            assert_eq!(
                cfg.is_valid_session_token(cand),
                reference_is_valid_session_token(&cfg, cand),
                "standard token validation mismatch for `{cand}`"
            );
        }
        assert!(cfg.is_valid_session_token(root_64));
        assert!(cfg.is_valid_session_token(&format!("{root_64}:{sid_16}")));
        assert!(cfg.is_valid_session_token(&format!("{long_root}:{sid_16}")));
        assert!(!cfg.is_valid_session_token(&format!("{root_64}:0123456789abcde")));

        // Colon-in-root-token edge cases (both primary and additional).
        cfg.additional_session_tokens
            .push(String::from("tenant:colon_root"));
        let colon_cases = [
            String::from("tenant:colon_root"),
            format!("tenant:colon_root:{sid_16}"),
            format!("{root_64}:{sid_16}"),
            String::from("tenant:wrong"),
        ];
        for cand in &colon_cases {
            assert_eq!(
                cfg.is_valid_session_token(cand),
                reference_is_valid_session_token(&cfg, cand),
                "colon-in-additional-root mismatch for `{cand}`"
            );
        }
        assert!(cfg.is_valid_session_token("tenant:colon_root"));
        assert!(!cfg.is_valid_session_token(&format!("tenant:colon_root:{sid_16}")));

        let primary_colon_cfg = ApiConfig {
            session_token: String::from("primary:with:colon"),
            additional_session_tokens: vec![String::from(root_64)],
            ..ApiConfig::default()
        };
        for cand in [
            String::from("primary:with:colon"),
            format!("primary:with:colon:{sid_16}"),
            String::from(root_64),
            format!("{root_64}:{sid_16}"),
        ] {
            assert_eq!(
                primary_colon_cfg.is_valid_session_token(&cand),
                reference_is_valid_session_token(&primary_colon_cfg, &cand),
                "colon-in-primary-root mismatch for `{cand}`"
            );
        }
        assert!(primary_colon_cfg.is_valid_session_token("primary:with:colon"));
        assert!(primary_colon_cfg.is_valid_session_token(&format!("{root_64}:{sid_16}")));
    }

    #[test]
    fn authenticated_session_blake3_key_matches_streaming_hasher_across_stack_boundary() {
        let tokens = [
            String::new(),
            String::from("short-token"),
            "a".repeat(64),
            format!("{}:{}", "b".repeat(64), "c".repeat(64)),
            "d".repeat(135),
            "e".repeat(136), // Exact 160-byte stack buffer boundary (24 + 136 == 160)
            "f".repeat(137), // First byte taking streaming Hasher fallback
            "g".repeat(300),
        ];
        for token in &tokens {
            let mut hasher = blake3::Hasher::new();
            let _ = hasher.update(b"hpm.api.session.slot.v1:");
            let _ = hasher.update(token.as_bytes());
            let expected = hex::encode(hasher.finalize().as_bytes());

            let actual = AuthenticatedSession::from_token(token).session_key;
            assert_eq!(
                actual,
                expected,
                "BLAKE3 session_key parity mismatch for token len={}",
                token.len()
            );
        }
    }

    #[tokio::test]
    async fn trace_and_metrics_middleware_shared_bytes_response_headers_match_w3c_spec() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let contracts =
            Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).expect("contracts"));
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root).expect("protocols");
        let runtime = HpmRuntime::new(
            RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config"),
            contracts,
        );
        let state = ApiState::new(ApiConfig::default(), runtime, protocols);

        let app = Router::new()
            .route("/healthz", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(
                state.share(),
                trace_and_metrics_middleware,
            ))
            .with_state(state);

        // 1. Fresh trace context generation: traceparent == 00-<x-trace-id>-<16hex>-01.
        let req_fresh = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .expect("fresh request");
        let resp_fresh = app
            .clone()
            .oneshot(req_fresh)
            .await
            .expect("fresh response");
        assert_eq!(resp_fresh.status(), StatusCode::OK);
        let tp = resp_fresh
            .headers()
            .get(&TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("traceparent header");
        let tid = resp_fresh
            .headers()
            .get(&TRACE_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("x-trace-id header");
        let rid = resp_fresh
            .headers()
            .get(&REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("x-request-id header");
        assert_eq!(tid.len(), 32);
        assert_eq!(tid, rid);
        assert_eq!(tp.len(), 55);
        assert!(tp.starts_with(&format!("00-{tid}-")));
        assert!(tp.ends_with("-01"));

        // 2. Inbound W3C traceparent propagation with uppercase hex & `"00"` trace flags.
        let inbound = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-00";
        let req_prop = Request::builder()
            .uri("/healthz")
            .header(TRACEPARENT_HEADER, inbound)
            .body(Body::empty())
            .expect("propagated request");
        let resp_prop = app.oneshot(req_prop).await.expect("propagated response");
        assert_eq!(resp_prop.status(), StatusCode::OK);
        let tp2 = resp_prop
            .headers()
            .get(&TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("propagated traceparent");
        let tid2 = resp_prop
            .headers()
            .get(&TRACE_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("propagated x-trace-id");
        let rid2 = resp_prop
            .headers()
            .get(&REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .expect("propagated x-request-id");
        assert_eq!(tid2, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(rid2, tid2);
        assert!(tp2.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(tp2.ends_with("-00"));
        assert_ne!(
            tp2.get(36..52),
            Some("00f067aa0ba902b7"),
            "middleware must mint a fresh child span_id while preserving trace_id and flags"
        );
    }
}
