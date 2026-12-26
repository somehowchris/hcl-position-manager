//! Strict RPC-only endpoint guard preventing unauthorized non-eRPC or third-party data API
//! endpoints, plus credential-redacting `Debug` formatting (`SPEC-08 §1`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use alloy_transport_http::reqwest;
use hpm_domain::Chain;
use url::Url;

use crate::types::RpcError;

/// Default TCP/TLS connect timeout applied to hardened `erpc` HTTP clients.
pub const DEFAULT_ERPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-request HTTP timeout applied to hardened `erpc` HTTP clients.
pub const DEFAULT_ERPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds a hardened `reqwest::Client` for `erpc` transports (`Policy::none()`, `.no_proxy()`,
/// bounded connect and request timeouts).
///
/// Disables HTTP redirects and implicit system environment proxies so an allowed gateway can never
/// redirect traffic to an unapproved/banned origin or leak RPC calls via ambient proxy variables.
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

/// eRPC HTTP directive header instructing the gateway to bypass its read cache and query live
/// upstreams directly (`X-ERPC-Skip-Cache-Read: true`).
pub(crate) const ERPC_SKIP_CACHE_READ_HEADER: &str = "x-erpc-skip-cache-read";

fn strict_erpc_http_client_builder(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::ClientBuilder, RpcError> {
    if connect_timeout.is_zero() || request_timeout.is_zero() {
        return Err(RpcError::TransportBuild(
            "eRPC connect and request timeouts must be non-zero".to_owned(),
        ));
    }
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(64)
        .pool_idle_timeout(Duration::from_secs(90))
        .connect_timeout(connect_timeout)
        .timeout(request_timeout))
}

/// Builds a hardened `reqwest::Client` for `erpc` transports with explicit connect and request
/// timeouts (`Policy::none()`, `.no_proxy()`).
///
/// # Errors
///
/// Returns [`RpcError::TransportBuild`] if either timeout is zero or client initialization fails.
pub fn build_strict_erpc_http_client_with_timeouts(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, RpcError> {
    strict_erpc_http_client_builder(connect_timeout, request_timeout)?
        .build()
        .map_err(|e| RpcError::TransportBuild(e.to_string()))
}

/// Builds a hardened `reqwest::Client` identical to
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
    let mut headers = reqwest::header::HeaderMap::new();
    let _ = headers.insert(
        reqwest::header::HeaderName::from_static(ERPC_SKIP_CACHE_READ_HEADER),
        reqwest::header::HeaderValue::from_static("true"),
    );
    strict_erpc_http_client_builder(connect_timeout, request_timeout)?
        .default_headers(headers)
        .build()
        .map_err(|e| RpcError::TransportBuild(e.to_string()))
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
            .finish()
    }
}
