//! Strict RPC-only endpoint guard preventing unauthorized non-eRPC or third-party data API
//! endpoints, plus credential-redacting `Debug` formatting (`SPEC-08 §1`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alloy_transport_http::reqwest;
use hpm_domain::Chain;
use tokio::runtime::{Handle, Id as RuntimeId, RuntimeFlavor};
use url::Url;

use crate::retry::DEFAULT_READ_RETRY_WINDOW;
use crate::types::RpcError;

/// Default TCP/TLS connect timeout applied to hardened `erpc` HTTP clients.
pub const DEFAULT_ERPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-request HTTP timeout applied to hardened `erpc` HTTP clients.
pub const DEFAULT_ERPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum duration an idle HTTP keep-alive connection remains pooled (`45s`), strictly below
/// standard `60s` reverse-proxy / ALB / nginx / eRPC idle timeouts to avoid stale half-closed
/// socket races.
pub const DEFAULT_ERPC_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// TCP keep-alive probe interval (`30s`) applied to pooled `erpc` HTTP sockets.
pub const DEFAULT_ERPC_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Maximum number of `(tokio_runtime_id, connect_timeout, request_timeout, skip_cache_read)`
/// `reqwest::Client` pools retained process-wide (bounded LRU eviction prevents unbounded memory
/// growth under arbitrary caller timeouts or short-lived Tokio runtimes).
const MAX_CACHED_HTTP_CLIENTS: usize = 16;

/// eRPC HTTP directive header instructing the gateway to bypass its read cache and query live
/// upstreams directly (`X-ERPC-Skip-Cache-Read: true`).
pub const ERPC_SKIP_CACHE_READ_HEADER: &str = "x-erpc-skip-cache-read";

/// The only value sent in [`ERPC_SKIP_CACHE_READ_HEADER`].
pub const ERPC_SKIP_CACHE_READ: &str = "true";

/// eRPC HTTP directive header limiting which upstreams may answer a request.
pub const ERPC_USE_UPSTREAM_HEADER: &str = "x-erpc-use-upstream";

/// The only value sent in [`ERPC_USE_UPSTREAM_HEADER`]: every upstream except those with "recent"
/// in their id. The shipped gateway configs name the nodes that keep only the newest blocks so.
pub const ERPC_SKIP_RECENT_NODES: &str = "!*recent*";

/// Controls which directive header a hardened eRPC HTTP client attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CacheReadMode {
    /// Normal eRPC caching behavior (default for pinned EIP-1898 reads).
    AllowCache,
    /// Attach `X-ERPC-Skip-Cache-Read: true` on every request for live canonicality / uncached reads.
    SkipCacheRead,
    /// Allow cache reads and attach `X-ERPC-Use-Upstream: !*recent*` for logs of old blocks.
    SkipRecentNodes,
}

impl CacheReadMode {
    const fn directive(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::AllowCache => None,
            Self::SkipCacheRead => Some((ERPC_SKIP_CACHE_READ_HEADER, ERPC_SKIP_CACHE_READ)),
            Self::SkipRecentNodes => Some((ERPC_USE_UPSTREAM_HEADER, ERPC_SKIP_RECENT_NODES)),
        }
    }
}

type CacheKey = (RuntimeId, Duration, Duration, CacheReadMode);

struct CachedHttpClient {
    last_used: AtomicU64,
    client: reqwest::Client,
}

/// Bounded, lock-free LRU cache of hardened `reqwest::Client` pools keyed by
/// `(tokio::runtime::Id, connect_timeout, request_timeout)`.
///
/// Keying by `tokio::runtime::Id` ensures Hyper's keep-alive connection-driver tasks are NEVER
/// shared across distinct Tokio runtimes (preventing cross-runtime reactor deadlocks and zombie
/// sockets when an ephemeral runtime stops).
struct ClientCache {
    max_entries: usize,
    seq: AtomicU64,
    entries: scc::HashMap<CacheKey, CachedHttpClient>,
}

static STRICT_ERPC_HTTP_CLIENT_CACHE: LazyLock<ClientCache> =
    LazyLock::new(|| ClientCache::new(MAX_CACHED_HTTP_CLIENTS));

/// Shares an `O(1)` `Arc`-backed handle to a cached `reqwest::Client` (reusing its initialized
/// TLS root store and HTTP/1.1 keep-alive connection pool with zero heap allocation).
#[inline]
fn share_client_handle(client: &reqwest::Client) -> reqwest::Client {
    client.clone()
}

impl ClientCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seq: AtomicU64::new(1),
            entries: scc::HashMap::new(),
        }
    }

    fn evict_lru(&self, keep_key: CacheKey) -> bool {
        let mut oldest: Option<(u64, CacheKey)> = None;
        self.entries.iter_sync(|&k, entry| {
            if k != keep_key {
                let seq = entry.last_used.load(Ordering::Relaxed);
                if oldest.is_none_or(|(best_seq, _)| seq < best_seq) {
                    oldest = Some((seq, k));
                }
            }
            true
        });
        if let Some((_, victim)) = oldest {
            let _ = self.entries.remove_sync(&victim);
            true
        } else {
            false
        }
    }

    fn get_or_build(
        &self,
        runtime_id: RuntimeId,
        connect_timeout: Duration,
        request_timeout: Duration,
        cache_mode: CacheReadMode,
    ) -> Result<reqwest::Client, RpcError> {
        let key = (runtime_id, connect_timeout, request_timeout, cache_mode);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        if let Some(handle) = self.entries.read_sync(&key, |_, entry| {
            entry.last_used.store(seq, Ordering::Relaxed);
            share_client_handle(&entry.client)
        }) {
            return Ok(handle);
        }

        // Construct outside any map bucket lock so TLS root-store init never blocks readers.
        let built =
            construct_strict_erpc_http_client(connect_timeout, request_timeout, cache_mode)?;
        let handle = share_client_handle(&built);
        match self.entries.insert_sync(
            key,
            CachedHttpClient {
                last_used: AtomicU64::new(seq),
                client: built,
            },
        ) {
            Ok(()) => {
                while self.entries.len() > self.max_entries && self.evict_lru(key) {}
                Ok(handle)
            }
            Err(_) => Ok(self
                .entries
                .read_sync(&key, |_, entry| {
                    entry.last_used.store(seq, Ordering::Relaxed);
                    share_client_handle(&entry.client)
                })
                .unwrap_or(handle)),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn construct_strict_erpc_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
    cache_mode: CacheReadMode,
) -> Result<reqwest::Client, RpcError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .tcp_nodelay(true)
        .tcp_keepalive(Some(DEFAULT_ERPC_TCP_KEEPALIVE))
        .pool_max_idle_per_host(64)
        .pool_idle_timeout(DEFAULT_ERPC_POOL_IDLE_TIMEOUT)
        .connect_timeout(connect_timeout)
        .timeout(request_timeout);
    if let Some((name, value)) = cache_mode.directive() {
        let mut headers = reqwest::header::HeaderMap::new();
        let _ = headers.insert(
            reqwest::header::HeaderName::from_static(name),
            reqwest::header::HeaderValue::from_static(value),
        );
        builder = builder.default_headers(headers);
    }
    builder
        .build()
        .map_err(|e| RpcError::TransportBuild(e.to_string()))
}

fn build_strict_erpc_http_client_inner(
    connect_timeout: Duration,
    request_timeout: Duration,
    cache_mode: CacheReadMode,
) -> Result<reqwest::Client, RpcError> {
    if connect_timeout.is_zero() || request_timeout.is_zero() {
        return Err(RpcError::TransportBuild(
            "eRPC connect and request timeouts must be non-zero".to_owned(),
        ));
    }
    if let Ok(handle) = Handle::try_current()
        && handle.runtime_flavor() == RuntimeFlavor::MultiThread
    {
        return STRICT_ERPC_HTTP_CLIENT_CACHE.get_or_build(
            handle.id(),
            connect_timeout,
            request_timeout,
            cache_mode,
        );
    }
    construct_strict_erpc_http_client(connect_timeout, request_timeout, cache_mode)
}

/// Builds (or returns a runtime-scoped cached handle to) a hardened `reqwest::Client` for `erpc`
/// transports (`Policy::none()`, `.no_proxy()`, bounded connect and request timeouts).
///
/// Disables HTTP redirects and implicit system environment proxies so an allowed gateway can never
/// redirect traffic to an unapproved/banned origin or leak RPC calls via ambient proxy variables.
/// Inside a multi-threaded Tokio runtime, caching the client per
/// `(tokio::runtime::Id, connect_timeout, request_timeout)` avoids reloading the system TLS CA
/// store and preserves warm HTTP keep-alive connection pools across repeated
/// [`crate::ErpcClient::new`] calls without ever sharing Hyper connections across distinct or
/// single-threaded runtimes.
///
/// # Errors
///
/// Returns [`RpcError::TransportBuild`] if TLS or HTTP client initialization fails.
pub fn build_strict_erpc_http_client() -> Result<reqwest::Client, RpcError> {
    build_strict_erpc_http_client_with_timeouts(
        DEFAULT_ERPC_CONNECT_TIMEOUT,
        DEFAULT_ERPC_REQUEST_TIMEOUT,
    )
}

/// Builds (or returns a runtime-scoped cached handle to) a hardened `reqwest::Client` for `erpc`
/// transports with explicit connect and request timeouts (`Policy::none()`, `.no_proxy()`).
///
/// When called on a multi-threaded Tokio runtime, returns a handle from a bounded 16-entry
/// lock-free LRU cache keyed by
/// `(tokio::runtime::Id, connect_timeout, request_timeout, skip_cache_read)` so arbitrary caller
/// timeouts or short-lived runtimes can never leak unbounded memory. When called on a
/// `current_thread` runtime (where synchronous callers such as `ErpcForkDb` may block the sole
/// reactor thread while another OS thread performs HTTP I/O) or outside Tokio, constructs a fresh
/// isolated client so Hyper keep-alive connections are never shared across runtimes.
///
/// # Errors
///
/// Returns [`RpcError::TransportBuild`] if either timeout is zero or client initialization fails.
pub fn build_strict_erpc_http_client_with_timeouts(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, RpcError> {
    build_strict_erpc_http_client_inner(connect_timeout, request_timeout, CacheReadMode::AllowCache)
}

/// Builds (or returns a runtime-scoped cached handle to) a hardened `reqwest::Client` identical to
/// [`build_strict_erpc_http_client_with_timeouts`] that attaches `X-ERPC-Skip-Cache-Read: true`
/// on every request so live-canonicality and uncached evidence paths always bypass eRPC cache hits.
///
/// # Errors
///
/// Returns [`RpcError::TransportBuild`] if either timeout is zero or client initialization fails.
pub(crate) fn build_strict_erpc_http_client_skip_cache_read(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, RpcError> {
    build_strict_erpc_http_client_inner(
        connect_timeout,
        request_timeout,
        CacheReadMode::SkipCacheRead,
    )
}

/// Builds (or returns a runtime-scoped cached handle to) a hardened `reqwest::Client` identical to
/// [`build_strict_erpc_http_client_with_timeouts`] that attaches `X-ERPC-Use-Upstream: !*recent*`
/// on every request, so that the gateway leaves out nodes that keep only the newest blocks.
///
/// # Errors
///
/// Returns [`RpcError::TransportBuild`] if either timeout is zero or client initialization fails.
pub(crate) fn build_strict_erpc_http_client_skip_recent_nodes(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, RpcError> {
    build_strict_erpc_http_client_inner(
        connect_timeout,
        request_timeout,
        CacheReadMode::SkipRecentNodes,
    )
}

/// Default local `erpc` base URL (`http://127.0.0.1:4000`).
pub const DEFAULT_ERPC_BASE_URL: &str = "http://127.0.0.1:4000";

/// Permanently banned non-RPC data/simulation vendor substrings rejected fail-closed.
const BANNED_HOST_PATTERNS: [&str; 15] = [
    "defillama",
    "llama.fi",
    "thegraph",
    "goldsky",
    "dune.com",
    "etherscan",
    "basescan",
    "arbiscan",
    "tenderly",
    "coingecko",
    "moralis",
    "sourcify",
    "blowfish",
    "blocknative",
    "propellerheads",
];

/// Host allowlist policy governing permitted `erpc` endpoints.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed RPC endpoint security policy ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErpcEndpointPolicy {
    /// Default strict mode: allows ONLY loopback (`127.0.0.1`, `::1`, `localhost`) and
    /// cluster-internal Kubernetes `erpc` service hostnames (`erpc`, `*.svc.cluster.local`).
    LoopbackOrClusterInternal,
    /// Explicitly allowlisted hostnames (still rejects all banned non-RPC API domains!).
    AllowlistedHosts(BTreeSet<String>),
}

/// Path-shape validation rule for `erpc` endpoints.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed RPC endpoint path validation mode"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathValidationMode {
    /// Production default: requires canonical eRPC path ending with `/evm/{chain_id}`.
    RequireErpcChainPath,
    /// Local loopback testing / Anvil fork mode: permits root `/` on loopback hosts ONLY.
    AllowLocalForkPath,
}

/// Redacts credentials and query tokens from a URL before logging or `Debug` formatting.
#[must_use]
pub fn redact_url_for_debug(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("<no-host>");
    let port_part = url.port().map_or_else(String::new, |p| format!(":{p}"));
    let path = url.path();
    let query_marker = if url.query().is_some() {
        "?<redacted>"
    } else {
        ""
    };
    format!("{scheme}://{host}{port_part}{path}{query_marker}")
}

/// Validates that `url` targets an authorized `erpc` endpoint for `chain` and rejects any banned
/// third-party data/simulation API or non-HTTP scheme.
///
/// # Errors
///
/// Returns [`RpcError::DisallowedEndpoint`] if any guard check fails.
pub fn validate_erpc_url(
    url: &Url,
    chain: Chain,
    policy: &ErpcEndpointPolicy,
    path_mode: PathValidationMode,
) -> Result<(), RpcError> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(RpcError::DisallowedEndpoint {
            endpoint: redact_url_for_debug(url),
            reason: format!("unsupported scheme '{scheme}'; only http/https permitted"),
        });
    }

    let Some(host_raw) = url.host_str() else {
        return Err(RpcError::DisallowedEndpoint {
            endpoint: redact_url_for_debug(url),
            reason: "URL missing host".to_owned(),
        });
    };
    let host_lower = host_raw.to_ascii_lowercase();

    for banned in BANNED_HOST_PATTERNS {
        if host_lower.contains(banned) {
            return Err(RpcError::DisallowedEndpoint {
                endpoint: redact_url_for_debug(url),
                reason: format!("host matches banned non-RPC data/simulation vendor '{banned}'"),
            });
        }
    }

    let is_loopback = matches!(
        host_lower.as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    let is_cluster_erpc = is_cluster_erpc_host(&host_lower);

    match policy {
        ErpcEndpointPolicy::LoopbackOrClusterInternal => {
            if !is_loopback && !is_cluster_erpc {
                return Err(RpcError::DisallowedEndpoint {
                    endpoint: redact_url_for_debug(url),
                    reason: format!("host '{host_lower}' is not loopback or cluster-internal eRPC"),
                });
            }
        }
        ErpcEndpointPolicy::AllowlistedHosts(allowed) => {
            if !is_loopback && !allowed.contains(&host_lower) {
                return Err(RpcError::DisallowedEndpoint {
                    endpoint: redact_url_for_debug(url),
                    reason: format!("host '{host_lower}' is not in configured eRPC allowlist"),
                });
            }
        }
    }

    let expected_suffix = format!("/evm/{}", chain.chain_id().0);
    let path = url.path().trim_end_matches('/');
    match path_mode {
        PathValidationMode::RequireErpcChainPath => {
            if !path.ends_with(&expected_suffix) {
                return Err(RpcError::DisallowedEndpoint {
                    endpoint: redact_url_for_debug(url),
                    reason: format!(
                        "eRPC path '{path}' must end with '{expected_suffix}' for chain {chain}"
                    ),
                });
            }
        }
        PathValidationMode::AllowLocalForkPath => {
            if !is_loopback && !path.ends_with(&expected_suffix) {
                return Err(RpcError::DisallowedEndpoint {
                    endpoint: redact_url_for_debug(url),
                    reason: "non-eRPC root path is only permitted on loopback hosts".to_owned(),
                });
            }
        }
    }

    Ok(())
}

/// Strictly accepts ONLY internal Kubernetes / Docker-Compose eRPC service hostnames:
/// `erpc`, `erpc.<namespace>.svc`, or `<name>.svc.cluster.local` (NEVER public domains like
/// `erpc.attacker.com`).
fn is_cluster_erpc_host(host_lower: &str) -> bool {
    if host_lower == "erpc" {
        return true;
    }
    if let Some(prefix) = host_lower.strip_suffix(".svc.cluster.local") {
        return !prefix.is_empty() && !prefix.starts_with('.') && !prefix.ends_with('.');
    }
    if let Some(rest) = host_lower.strip_prefix("erpc.")
        && let Some(ns) = rest.strip_suffix(".svc")
    {
        return !ns.is_empty() && !ns.contains('.');
    }
    false
}

/// Validated multi-chain `erpc` client configuration with redacted `Debug` formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct ErpcConfig {
    endpoints: BTreeMap<Chain, Url>,
    policy: ErpcEndpointPolicy,
    path_mode: PathValidationMode,
    connect_timeout: Duration,
    request_timeout: Duration,
    read_retry_window: Duration,
}

fn redact_unparsed_url_for_error(raw: &str) -> String {
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let (base, has_query) = match without_fragment.split_once('?') {
        Some((before, _)) => (before, true),
        None => (without_fragment, false),
    };
    let redacted_authority = if let Some((scheme, rest)) = base.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(authority_end);
        let safe_authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        format!("{scheme}://{safe_authority}{path}")
    } else {
        base.rsplit_once('@')
            .map_or_else(|| base.to_owned(), |(_, tail)| tail.to_owned())
    };
    if has_query {
        format!("{redacted_authority}?<redacted>")
    } else {
        redacted_authority
    }
}

impl ErpcConfig {
    /// Builds an [`ErpcConfig`] deriving canonical `{base_url}/main/evm/{chain_id}` endpoints for
    /// each requested `chain` under strict [`ErpcEndpointPolicy::LoopbackOrClusterInternal`].
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::DisallowedEndpoint`] if `base_url` fails URL parsing or policy guards.
    pub fn from_base_url(base_url: &str, chains: &[Chain]) -> Result<Self, RpcError> {
        Self::from_base_url_with_policy(
            base_url,
            chains,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
        )
    }

    /// Builds an [`ErpcConfig`] from `base_url` with an explicit [`ErpcEndpointPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::DisallowedEndpoint`] on URL parse or endpoint guard violation.
    pub fn from_base_url_with_policy(
        base_url: &str,
        chains: &[Chain],
        policy: ErpcEndpointPolicy,
    ) -> Result<Self, RpcError> {
        let trimmed = base_url.trim_end_matches('/');
        let mut endpoints = BTreeMap::new();
        for &chain in chains {
            let full = format!("{trimmed}/main/evm/{}", chain.chain_id().0);
            let url = Url::parse(&full).map_err(|e| RpcError::DisallowedEndpoint {
                endpoint: redact_unparsed_url_for_error(&full),
                reason: e.to_string(),
            })?;
            validate_erpc_url(
                &url,
                chain,
                &policy,
                PathValidationMode::RequireErpcChainPath,
            )?;
            endpoints.insert(chain, url);
        }
        Ok(Self {
            endpoints,
            policy,
            path_mode: PathValidationMode::RequireErpcChainPath,
            connect_timeout: DEFAULT_ERPC_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_ERPC_REQUEST_TIMEOUT,
            read_retry_window: DEFAULT_READ_RETRY_WINDOW,
        })
    }

    /// Builds an [`ErpcConfig`] from explicit per-chain URLs validated against `policy` and
    /// `path_mode`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::DisallowedEndpoint`] if any endpoint fails validation.
    pub fn from_endpoints(
        endpoints: BTreeMap<Chain, Url>,
        policy: ErpcEndpointPolicy,
        path_mode: PathValidationMode,
    ) -> Result<Self, RpcError> {
        for (&chain, url) in &endpoints {
            validate_erpc_url(url, chain, &policy, path_mode)?;
        }
        Ok(Self {
            endpoints,
            policy,
            path_mode,
            connect_timeout: DEFAULT_ERPC_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_ERPC_REQUEST_TIMEOUT,
            read_retry_window: DEFAULT_READ_RETRY_WINDOW,
        })
    }

    /// Overrides the HTTP connect and per-request timeouts used by [`crate::ErpcClient::new`].
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    /// Overrides how long the `_retrying` reads of [`crate::ErpcClient`] repeat a request that gets
    /// no answer. Zero means that no request is repeated.
    #[must_use]
    pub const fn with_read_retry_window(mut self, window: Duration) -> Self {
        self.read_retry_window = window;
        self
    }

    /// Returns how long an unanswered read is repeated.
    #[must_use]
    pub const fn read_retry_window(&self) -> Duration {
        self.read_retry_window
    }

    /// Borrows the validated chain -> endpoint map.
    #[must_use]
    pub const fn endpoints(&self) -> &BTreeMap<Chain, Url> {
        &self.endpoints
    }

    /// Returns the configured endpoint policy.
    #[must_use]
    pub const fn policy(&self) -> &ErpcEndpointPolicy {
        &self.policy
    }

    /// Returns the configured path validation mode.
    #[must_use]
    pub const fn path_mode(&self) -> PathValidationMode {
        self.path_mode
    }

    /// Returns the configured HTTP connect timeout.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns the configured per-request HTTP timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }
}

impl fmt::Debug for ErpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: BTreeMap<Chain, String> = self
            .endpoints
            .iter()
            .map(|(&c, u)| (c, redact_url_for_debug(u)))
            .collect();
        f.debug_struct("ErpcConfig")
            .field("endpoints", &redacted)
            .field("policy", &self.policy)
            .field("path_mode", &self.path_mode)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("read_retry_window", &self.read_retry_window)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::Chain;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;

    use super::{
        CacheReadMode, ClientCache, ErpcConfig, ErpcEndpointPolicy, MAX_CACHED_HTTP_CLIENTS,
        PathValidationMode, build_strict_erpc_http_client,
        build_strict_erpc_http_client_with_timeouts,
    };
    use crate::client::ErpcClient;
    use crate::types::{RpcError, SnapshotHeader};

    async fn spawn_keepalive_ping_server() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if let Some(slice) = tmp.get(..n) {
                                        buf.extend_from_slice(slice);
                                    }
                                }
                            }
                        };
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                        if stream.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        buf.drain(..header_end + 4);
                    }
                });
            }
        });

        (format!("http://{addr}/ping"), accepts, server)
    }

    #[test]
    fn strict_http_client_rejects_zero_timeouts() {
        for (conn, req) in [
            (Duration::ZERO, Duration::from_secs(5)),
            (Duration::from_secs(5), Duration::ZERO),
            (Duration::ZERO, Duration::ZERO),
        ] {
            let err = build_strict_erpc_http_client_with_timeouts(conn, req).unwrap_err();
            assert!(matches!(err, RpcError::TransportBuild(_)));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn strict_http_client_reuses_keepalive_pool_within_multithread_runtime() {
        // Run inside a spawned task on the single worker thread (instead of the separate `block_on`
        // OS thread) so `yield_now()` deterministically schedules Hyper's spawned Connection and
        // pool-return tasks on the same OS thread even under heavy CPU contention.
        tokio::spawn(async {
            let (url, accepts, server) = spawn_keepalive_ping_server().await;

            // 1. Default-timeout cached client reuses a single TCP connection across 20 calls.
            for _ in 0..20 {
                let client = build_strict_erpc_http_client().unwrap();
                let resp = client.get(&url).send().await.unwrap();
                assert_eq!(resp.status().as_u16(), 200);
                assert_eq!(resp.text().await.unwrap(), "ok");
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                1,
                "default cached reqwest::Client must share one keep-alive TCP socket"
            );

            // 2. Custom-timeout cached client also reuses a single TCP connection across calls.
            accepts.store(0, Ordering::SeqCst);
            let custom_conn = Duration::from_secs(7);
            let custom_req = Duration::from_secs(17);
            for _ in 0..10 {
                let client =
                    build_strict_erpc_http_client_with_timeouts(custom_conn, custom_req).unwrap();
                let resp = client.get(&url).send().await.unwrap();
                assert_eq!(resp.status().as_u16(), 200);
                assert_eq!(resp.text().await.unwrap(), "ok");
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                1,
                "custom-timeout cached reqwest::Client must share one keep-alive TCP socket"
            );

            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_http_client_preserves_no_redirect_ssrf_guard_when_cached() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redirected_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&redirected_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_conn = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
                    let resp = if req.starts_with("GET /redirected ") {
                        hits_conn.fetch_add(1, Ordering::SeqCst);
                        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleak"
                            .to_owned()
                    } else {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = format!("http://{addr}/start");
        for _ in 0..3 {
            let client = build_strict_erpc_http_client().unwrap();
            let resp = client.get(&url).send().await.unwrap();
            assert_eq!(
                resp.status().as_u16(),
                302,
                "cached strict HTTP client must never follow HTTP redirects"
            );
        }
        assert_eq!(redirected_hits.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_http_client_enforces_distinct_custom_request_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept TCP connections and deliberately never reply so request timeout fires.
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _keep_open = stream;
                    std::future::pending::<()>().await;
                });
            }
        });

        let url = format!("http://{addr}/stall");
        let short_req = Duration::from_millis(120);
        for _ in 0..2 {
            let client =
                build_strict_erpc_http_client_with_timeouts(Duration::from_secs(2), short_req)
                    .unwrap();
            let started = Instant::now();
            let err = client.get(&url).send().await.unwrap_err();
            assert!(err.is_timeout(), "expected timeout error, got: {err}");
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "custom 120ms request timeout must not alias default 30s client"
            );
        }

        server.abort();
    }

    #[test]
    fn strict_http_client_bounded_lru_cache_is_isolated_and_concurrent_safe() {
        // Test an isolated ClientCache instance so parallel `cargo test` runs never interfere with
        // the process-wide cache or cause spurious evictions in keep-alive pool reuse tests.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let rt_id = rt.handle().id();
        let isolated_cache = Arc::new(ClientCache::new(MAX_CACHED_HTTP_CLIENTS));

        let mut handles = Vec::new();
        for tid in 0u64..8 {
            let cache = Arc::clone(&isolated_cache);
            handles.push(std::thread::spawn(move || {
                for step in 0u64..8 {
                    let conn = Duration::from_millis(1_100 + tid * 50 + step * 7);
                    let req = Duration::from_millis(5_100 + tid * 50 + step * 11);
                    let mode = if step % 2 == 1 {
                        CacheReadMode::SkipCacheRead
                    } else {
                        CacheReadMode::AllowCache
                    };
                    let client = cache.get_or_build(rt_id, conn, req, mode).unwrap();
                    std::hint::black_box(client);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let cached_len = isolated_cache.len();
        assert!(
            cached_len <= MAX_CACHED_HTTP_CLIENTS,
            "isolated client cache exceeded bound: {cached_len} > {MAX_CACHED_HTTP_CLIENTS}"
        );
        assert!(cached_len > 0);
    }

    async fn spawn_keepalive_rpc_and_ping_server() -> (String, Url) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(2048);
                    let mut tmp = [0u8; 2048];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if let Some(slice) = tmp.get(..n) {
                                        buf.extend_from_slice(slice);
                                    }
                                }
                            }
                        };
                        let hdr =
                            String::from_utf8_lossy(buf.get(..header_end).unwrap_or_default());
                        let mut cl: usize = 0;
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let total = header_end + 4 + cl;
                        while buf.len() < total {
                            match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if let Some(slice) = tmp.get(..n) {
                                        buf.extend_from_slice(slice);
                                    }
                                }
                            }
                        }
                        let body = buf.get(header_end + 4..total).unwrap_or_default();
                        let resp_body = if body.is_empty() {
                            "ok".to_owned()
                        } else {
                            let id = serde_json::from_slice::<serde_json::Value>(body)
                                .ok()
                                .and_then(|v| v.get("id").cloned())
                                .unwrap_or_else(|| serde_json::json!(1));
                            format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":\"0x2a\"}}")
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        if stream.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        buf.drain(..total);
                    }
                });
            }
        });
        (
            format!("http://{addr}/ping"),
            Url::parse(&format!("http://{addr}/main/evm/8453")).unwrap(),
        )
    }

    #[test]
    fn strict_http_client_isolates_blocked_current_thread_runtime() {
        // Reproduce the exact `fork_proofs` current_thread deadlock topology:
        // Runtime A (current_thread) parks an idle keep-alive socket, creates a second client,
        // and blocks synchronously while OS thread Runtime B (current_thread) sends on client B.
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (ping_url, _) = srv_rt.block_on(spawn_keepalive_rpc_and_ping_server());

        let rt_a = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt_a.block_on(async move {
            let client_a = build_strict_erpc_http_client().unwrap();
            let resp_a = client_a.get(&ping_url).send().await.unwrap();
            assert_eq!(resp_a.status().as_u16(), 200);
            assert_eq!(resp_a.text().await.unwrap(), "ok");

            let client_b = build_strict_erpc_http_client().unwrap();
            let url_b = ping_url.clone();
            let started = Instant::now();
            // Deliberately block current_thread Runtime A synchronously (mirroring `lower_and_simulate`).
            std::thread::spawn(move || {
                let rt_b = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt_b.block_on(async move {
                    let resp_b = client_b.get(&url_b).send().await.unwrap();
                    assert_eq!(resp_b.status().as_u16(), 200);
                    assert_eq!(resp_b.text().await.unwrap(), "ok");
                });
            })
            .join()
            .unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "current_thread cross-runtime HTTP request must never deadlock on blocked Runtime A"
            );
        });
        drop(rt_a);
        drop(srv_rt);
    }

    #[test]
    fn strict_http_client_and_erpc_isolate_dropped_and_foreign_runtimes() {
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (ping_url, rpc_url) = srv_rt.block_on(spawn_keepalive_rpc_and_ping_server());

        // 1. Dropped MultiThread Runtime A must never leave a dead pool entry for Runtime B.
        let mt_a = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let ping_url_mt = ping_url.clone();
        mt_a.block_on(async move {
            let c = build_strict_erpc_http_client().unwrap();
            let r = c.get(&ping_url_mt).send().await.unwrap();
            assert_eq!(r.text().await.unwrap(), "ok");
        });
        drop(mt_a);

        // 2. Shared Arc<ErpcClient> built on MultiThread Runtime B, used on an ephemeral
        //    current_thread OS thread (like ErpcDbBridge), then reused on Runtime B after drop.
        let mt_b = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        mt_b.block_on(async move {
            let c = build_strict_erpc_http_client().unwrap();
            let r = c.get(&ping_url).send().await.unwrap();
            assert_eq!(r.text().await.unwrap(), "ok");

            let mut endpoints = BTreeMap::new();
            endpoints.insert(Chain::Base, rpc_url);
            let cfg = ErpcConfig::from_endpoints(
                endpoints,
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .unwrap();
            let erpc = Arc::new(ErpcClient::new(cfg).unwrap());
            let hdr = SnapshotHeader {
                chain: Chain::Base,
                block_number: 1,
                block_hash: B256::repeat_byte(0x11),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_700_000_000,
                base_fee_per_gas: 1,
                excess_blob_gas: Some(0),
                prevrandao: None,
            };
            let bal1 = erpc
                .get_balance_pinned(&hdr, Address::repeat_byte(0x22))
                .await
                .unwrap();
            assert_eq!(bal1, U256::from(0x2au64));

            let erpc_foreign = Arc::clone(&erpc);
            std::thread::spawn(move || {
                let foreign_rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                foreign_rt.block_on(async move {
                    let bal_foreign = erpc_foreign
                        .get_balance_pinned(&hdr, Address::repeat_byte(0x22))
                        .await
                        .unwrap();
                    assert_eq!(bal_foreign, U256::from(0x2au64));
                });
            })
            .join()
            .unwrap();

            let bal2 = erpc
                .get_balance_pinned(&hdr, Address::repeat_byte(0x22))
                .await
                .unwrap();
            assert_eq!(bal2, U256::from(0x2au64));
        });
        drop(mt_b);
        drop(srv_rt);
    }
}
