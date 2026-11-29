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
        let exact_match = self.matches_configured_root_token(candidate);
        let scoped_match = if let Some((prefix, caller_sid)) = candidate.split_once(':') {
            let prefix_ok = self.matches_configured_root_token(prefix);
            let sid_ok = is_valid_caller_sid(caller_sid);
            prefix_ok && sid_ok
        } else {
            false
        };
        exact_match || scoped_match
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

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut acc = ab.len() ^ bb.len();
    let max_len = ab.len().max(bb.len());
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        acc |= usize::from(x ^ y);
    }
    acc == 0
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
