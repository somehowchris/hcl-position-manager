//! Strictly RPC-only `ErpcClient` factory and embedded loopback eRPC-path JSON-RPC relay
//! (`INV-CLI-04`, `SPEC-08 §1`).
//!
//! - Enforces the exact banned third-party data/simulation vendor deny-list fail-closed BEFORE any
//!   socket or HTTP request is made.
//! - Connects directly to local `erpc` gateways (`http://127.0.0.1:4000/main/evm/{chain_id}`) or
//!   loopback Anvil/mock RPC endpoints without extra hops.
//! - When an explicit public JSON-RPC endpoint (e.g., `https://ethereum-rpc.publicnode.com` or
//!   `https://base-rpc.publicnode.com`) is supplied via `--rpc-url`, wraps it behind a hardened
//!   in-process loopback eRPC relay (`http://127.0.0.1:<ephemeral>/main/evm/{chain_id}`) with
//!   `reqwest::redirect::Policy::none()` and `.no_proxy()`, so `hpm-rpc::ErpcClient` validates it
//!   under strict `LoopbackOrClusterInternal` + `RequireErpcChainPath`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use hpm_domain::Chain;
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

use crate::error::CliError;

/// Permanently banned non-RPC third-party data/indexer/simulation vendor host patterns
/// (`INV-CLI-04`, aligned 1:1 with `hpm_rpc::guard`).
pub const BANNED_NON_RPC_HOSTS: [&str; 15] = [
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

/// Maximum JSON-RPC request body size accepted by the embedded loopback relay (`4 MiB`).
const MAX_RELAY_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Managed strictly RPC-only [`ErpcClient`] paired with an optional embedded loopback relay task
/// that shuts down cleanly on drop.
pub struct ManagedErpcClient {
    client: Arc<ErpcClient>,
    chain: Chain,
    resolved_endpoint: String,
    path_mode: PathValidationMode,
    redacted_endpoint: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl core::fmt::Debug for ManagedErpcClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ManagedErpcClient")
            .field("chain", &self.chain)
            .field("endpoint", &self.redacted_endpoint)
            .field("path_mode", &self.path_mode)
            .field("relayed", &self.shutdown_tx.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for ManagedErpcClient {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl ManagedErpcClient {
    /// Returns a zero-cost `Arc` handle to the underlying [`ErpcClient`].
    #[must_use]
    pub fn client(&self) -> Arc<ErpcClient> {
        Arc::clone(&self.client)
    }

    /// Constructs a fresh owned [`ErpcClient`] pointing at the same validated endpoint (for
    /// components like `Broadcaster::new` that require ownership without cloning).
    ///
    /// # Errors
    ///
    /// Returns [`CliError::RpcOrIndex`] if endpoint parsing or HTTP client construction fails.
    pub fn new_owned_client(&self) -> Result<ErpcClient, CliError> {
        let parsed = Url::parse(self.resolved_endpoint.as_str()).map_err(|_| {
            CliError::rpc_or_index("failed re-parsing validated RPC endpoint (URL redacted)")
        })?;
        let mut endpoints = BTreeMap::new();
        endpoints.insert(self.chain, parsed);
        let cfg = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            self.path_mode,
        )?;
        Ok(ErpcClient::new(cfg)?)
    }

    /// Borrows the credential-redacted endpoint string for display/telemetry.
    #[must_use]
    pub const fn redacted_endpoint(&self) -> &str {
        self.redacted_endpoint.as_str()
    }
}

/// Multi-chain managed RPC client for `hpm serve` (`--rpc-mainnet` / `--rpc-base` / `erpc`).
pub struct ManagedMultiChainErpc {
    client: Arc<ErpcClient>,
    shutdown_txs: Vec<oneshot::Sender<()>>,
}

impl core::fmt::Debug for ManagedMultiChainErpc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ManagedMultiChainErpc")
            .field("relays", &self.shutdown_txs.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ManagedMultiChainErpc {
    fn drop(&mut self) {
        for tx in self.shutdown_txs.drain(..) {
            let _ = tx.send(());
        }
    }
}

impl ManagedMultiChainErpc {
    /// Returns a zero-cost `Arc` handle to the multi-chain [`ErpcClient`].
    #[must_use]
    pub fn client(&self) -> Arc<ErpcClient> {
        Arc::clone(&self.client)
    }
}

/// Validates that `raw_url` is an `http`/`https` RPC endpoint and NEVER targets any banned
/// third-party indexer, analytics, or simulation API (`INV-CLI-04`).
///
/// # Errors
///
/// Returns [`CliError::RpcOrIndex`] if the URL is malformed, uses a disallowed scheme, or matches
/// any banned non-RPC vendor.
pub fn validate_rpc_url_not_banned(raw_url: &str) -> Result<Url, CliError> {
    let parsed = Url::parse(raw_url).map_err(|_| {
        CliError::rpc_or_index(
            "invalid RPC URL syntax (URL redacted; expected http:// or https:// endpoint)",
        )
    })?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(CliError::rpc_or_index(
            "unsupported RPC URL scheme (URL redacted; only http/https permitted)",
        ));
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err(CliError::rpc_or_index("RPC URL missing host component"));
    };
    let host_lower = host_raw.to_ascii_lowercase();
    for banned in BANNED_NON_RPC_HOSTS {
        if host_lower.contains(banned) {
            return Err(CliError::rpc_or_index(format!(
                "INV-CLI-04: endpoint '{}' rejected — host matches banned non-RPC vendor '{banned}'",
                redact_rpc_origin(&parsed)
            )));
        }
    }
    Ok(parsed)
}

/// Connects a strictly RPC-only [`ManagedErpcClient`] for `chain`.
///
/// - If `explicit_rpc_url` is `Some(url)`:
///   - Loopback URLs connect directly (`AllowLocalForkPath` or `RequireErpcChainPath`).
///   - Public `https://` JSON-RPC URLs (validated against the banned-vendor deny-list) are bound
///     through an in-process loopback eRPC-path relay (`127.0.0.1:<ephemeral>/main/evm/{chain_id}`)
///     with `Policy::none()` + `.no_proxy()`.
/// - If `explicit_rpc_url` is `None`: uses `erpc_base_url` via `ErpcConfig::from_base_url`.
///
/// # Errors
///
/// Returns [`CliError::RpcOrIndex`] on banned vendor, invalid URL, or socket/transport error.
pub async fn connect_chain_rpc(
    chain: Chain,
    explicit_rpc_url: Option<&str>,
    erpc_base_url: &str,
) -> Result<ManagedErpcClient, CliError> {
    let Some(raw) = explicit_rpc_url else {
        let parsed_erpc = validate_rpc_url_not_banned(erpc_base_url)?;
        let cfg = ErpcConfig::from_base_url(erpc_base_url, &[chain])?;
        let resolved_endpoint = cfg
            .endpoints()
            .get(&chain)
            .map_or_else(|| String::from(erpc_base_url), |u| String::from(u.as_str()));
        let redacted = cfg
            .endpoints()
            .get(&chain)
            .map_or_else(|| redact_rpc_origin(&parsed_erpc), redact_rpc_origin);
        let client = Arc::new(ErpcClient::new(cfg)?);
        return Ok(ManagedErpcClient {
            client,
            chain,
            resolved_endpoint,
            path_mode: PathValidationMode::RequireErpcChainPath,
            redacted_endpoint: redacted,
            shutdown_tx: None,
        });
    };

    let parsed = validate_rpc_url_not_banned(raw)?;
    let redacted = redact_rpc_origin(&parsed);
    let host_lower = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback = matches!(
        host_lower.as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    let expected_suffix = format!("/evm/{}", chain.chain_id().0);
    let trimmed_path = parsed.path().trim_end_matches('/');

    if is_loopback {
        let path_mode = if trimmed_path.ends_with(&expected_suffix) {
            PathValidationMode::RequireErpcChainPath
        } else {
            PathValidationMode::AllowLocalForkPath
        };
        let resolved_endpoint = String::from(parsed.as_str());
        let mut endpoints = BTreeMap::new();
        endpoints.insert(chain, parsed);
        let cfg = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            path_mode,
        )?;
        let client = Arc::new(ErpcClient::new(cfg)?);
        return Ok(ManagedErpcClient {
            client,
            chain,
            resolved_endpoint,
            path_mode,
            redacted_endpoint: redacted,
            shutdown_tx: None,
        });
    }

    connect_parsed_via_relay(chain, parsed, redacted).await
}

/// Unconditionally routes a validated RPC endpoint through the in-process loopback eRPC relay.
///
/// Used both by external HTTPS endpoints and by integration tests verifying that the managed
/// loopback relay stays alive across lazy REVM fork reads.
///
/// # Errors
///
/// Returns [`CliError::RpcOrIndex`] if `raw_url` fails validation or binding the loopback relay fails.
pub async fn connect_chain_rpc_relayed(
    chain: Chain,
    raw_url: &str,
) -> Result<ManagedErpcClient, CliError> {
    let parsed = validate_rpc_url_not_banned(raw_url)?;
    let redacted = redact_rpc_origin(&parsed);
    connect_parsed_via_relay(chain, parsed, redacted).await
}

async fn connect_parsed_via_relay(
    chain: Chain,
    parsed: Url,
    redacted: String,
) -> Result<ManagedErpcClient, CliError> {
    let (local_base, shutdown_tx) = spawn_loopback_rpc_relay(parsed).await?;
    let cfg = ErpcConfig::from_base_url(&local_base, &[chain])?;
    let resolved_endpoint = cfg
        .endpoints()
        .get(&chain)
        .map_or_else(|| local_base, |u| String::from(u.as_str()));
    let client = Arc::new(ErpcClient::new(cfg)?);
    Ok(ManagedErpcClient {
        client,
        chain,
        resolved_endpoint,
        path_mode: PathValidationMode::RequireErpcChainPath,
        redacted_endpoint: redacted,
        shutdown_tx: Some(shutdown_tx),
    })
}

/// Formats a canonical eRPC project/chain endpoint URL matching `infra/erpc/erpc.yaml`
/// (`<base>/main/evm/<chain_id>`), avoiding duplicate `/main` segments if already present.
#[must_use]
pub(crate) fn format_erpc_chain_endpoint(base_url: &str, chain: Chain) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/main") {
        format!("{trimmed}/evm/{}", chain.chain_id().0)
    } else {
        format!("{trimmed}/main/evm/{}", chain.chain_id().0)
    }
}

/// Connects a multi-chain strictly RPC-only [`ManagedMultiChainErpc`] covering Ethereum Mainnet
/// and Base for `hpm serve`.
///
/// # Errors
///
/// Returns [`CliError::RpcOrIndex`] if any endpoint is malformed, targets a banned non-RPC vendor,
/// or fails socket/client setup.
pub async fn connect_multi_chain_rpc(
    rpc_mainnet: Option<&str>,
    rpc_base: Option<&str>,
    erpc_base_url: &str,
) -> Result<ManagedMultiChainErpc, CliError> {
    let _ = validate_rpc_url_not_banned(erpc_base_url)?;
    let mut endpoints = BTreeMap::new();
    let mut shutdown_txs = Vec::new();
    let mut path_mode = PathValidationMode::RequireErpcChainPath;

    let specs = [
        (Chain::EthereumMainnet, rpc_mainnet),
        (Chain::Base, rpc_base),
    ];
    for (chain, override_opt) in specs {
        if let Some(raw) = override_opt {
            let parsed = validate_rpc_url_not_banned(raw)?;
            let host_lower = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            let is_loopback = matches!(
                host_lower.as_str(),
                "127.0.0.1" | "localhost" | "[::1]" | "::1"
            );
            if is_loopback {
                let suffix = format!("/evm/{}", chain.chain_id().0);
                if !parsed.path().trim_end_matches('/').ends_with(&suffix) {
                    path_mode = PathValidationMode::AllowLocalForkPath;
                }
                endpoints.insert(chain, parsed);
            } else {
                let (local_base, tx) = spawn_loopback_rpc_relay(parsed).await?;
                shutdown_txs.push(tx);
                let url =
                    Url::parse(&format_erpc_chain_endpoint(&local_base, chain)).map_err(|_| {
                        CliError::rpc_or_index("invalid relayed RPC URL (URL redacted)")
                    })?;
                endpoints.insert(chain, url);
            }
        } else {
            let url = Url::parse(&format_erpc_chain_endpoint(erpc_base_url, chain))
                .map_err(|_| CliError::rpc_or_index("invalid erpc URL syntax (URL redacted)"))?;
            endpoints.insert(chain, url);
        }
    }

    let cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        path_mode,
    )?;
    let client = Arc::new(ErpcClient::new(cfg)?);
    Ok(ManagedMultiChainErpc {
        client,
        shutdown_txs,
    })
}

async fn spawn_loopback_rpc_relay(
    upstream: Url,
) -> Result<(String, oneshot::Sender<()>), CliError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CliError::rpc_or_index(format!("failed binding loopback RPC relay: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| CliError::rpc_or_index(format!("failed reading relay local addr: {e}")))?
        .port();

    let http = Arc::new(
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                CliError::rpc_or_index(format!("failed building hardened RPC client: {e}"))
            })?,
    );

    let upstream_arc = Arc::new(upstream);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _peer)) = accept_res else {
                        break;
                    };
                    let http_conn = Arc::clone(&http);
                    let upstream_conn = Arc::clone(&upstream_arc);
                    tokio::spawn(async move {
                        let _ = handle_relay_connection(stream, http_conn, upstream_conn).await;
                    });
                }
            }
        }
    });

    Ok((format!("http://127.0.0.1:{port}"), shutdown_tx))
}

async fn handle_relay_connection(
    mut stream: tokio::net::TcpStream,
    http: Arc<reqwest::Client>,
    upstream: Arc<Url>,
) -> Result<(), std::io::Error> {
    let body = match read_http_request_body(&mut stream).await {
        Ok(Some(bytes)) => bytes::Bytes::from(bytes),
        Ok(None) | Err(_) => return Ok(()),
    };

    let is_broadcast = body_looks_like_send_raw_tx(body.as_ref());
    let max_attempts: u32 = if is_broadcast { 1 } else { 6 };
    let mut attempt: u32 = 0;

    let (status_code, resp_bytes) = loop {
        attempt = attempt.saturating_add(1);
        let send_res = http
            .post(upstream.as_str())
            .header("content-type", "application/json")
            .body(bytes::Bytes::clone(&body))
            .send()
            .await;

        match send_res {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let bytes = resp.bytes().await.unwrap_or_default();
                let retryable_status = code == 429 || code == 502 || code == 503 || code == 504;
                let retryable_body = !is_broadcast && body_looks_like_rate_limit(bytes.as_ref());
                if (retryable_status || retryable_body) && attempt < max_attempts {
                    let backoff_ms = 400u64.saturating_mul(u64::from(attempt));
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    continue;
                }
                break (code, bytes);
            }
            Err(err) => {
                if attempt < max_attempts {
                    let backoff_ms = 400u64.saturating_mul(u64::from(attempt));
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    continue;
                }
                let sanitized = format!("{}", err.without_url());
                let err_json = build_relay_error_json(upstream.as_ref(), &sanitized);
                break (502u16, bytes::Bytes::from(err_json));
            }
        }
    };

    let reason = match status_code {
        200 => "OK",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(resp_bytes.as_ref()).await?;
    stream.flush().await?;
    Ok(())
}

fn body_looks_like_send_raw_tx(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    text.contains("eth_sendRawTransaction") || text.contains("eth_sendTransaction")
}

fn body_looks_like_rate_limit(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    lower.contains("rate limit")
        || lower.contains("too many requests")
        || lower.contains("request limit reached")
        || lower.contains("-32005")
}

async fn read_http_request_body(
    stream: &mut tokio::net::TcpStream,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Ok(None);
        }
    };

    let header_bytes = buf.get(..header_end).unwrap_or(&[]);
    let header_str = String::from_utf8_lossy(header_bytes);
    let content_length = parse_content_length(&header_str);
    if content_length > MAX_RELAY_BODY_BYTES {
        return Ok(None);
    }

    let body_start = header_end.saturating_add(4);
    let target_len = body_start.saturating_add(content_length);
    while buf.len() < target_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
    }

    let body_slice = buf
        .get(body_start..target_len.min(buf.len()))
        .unwrap_or(&[]);
    Ok(Some(Vec::from(body_slice)))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(headers: &str) -> usize {
    for line in headers.lines() {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = val.trim().parse::<usize>()
        {
            return parsed;
        }
    }
    0
}

fn redact_rpc_origin(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("<redacted-host>");
    let has_path_or_query = (url.path() != "/" && !url.path().is_empty()) || url.query().is_some();
    let suffix = if has_path_or_query { "/<redacted>" } else { "" };
    url.port().map_or_else(
        || format!("{scheme}://{host}{suffix}"),
        |port| format!("{scheme}://{host}:{port}{suffix}"),
    )
}

fn build_relay_error_json(upstream: &Url, detail: &str) -> String {
    let redacted_upstream = redact_rpc_origin(upstream);
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32000,
            "message": format!("upstream RPC transport error ({redacted_upstream}): {detail}")
        }
    });
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        String::from(
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"upstream RPC transport error\"}}",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{build_relay_error_json, validate_rpc_url_not_banned};

    #[test]
    fn relay_error_json_redacts_api_key_and_escapes_control_chars() -> Result<(), String> {
        let upstream =
            url::Url::parse("https://rpc.example.com/v2/SUPER_SECRET_KEY_999?token=ALSO_SECRET")
                .map_err(|e| format!("parse url: {e}"))?;
        let raw = build_relay_error_json(&upstream, "connection \"reset\"\nby peer");
        if raw.contains("SUPER_SECRET_KEY_999") || raw.contains("ALSO_SECRET") {
            return Err(format!("secret leaked into relay error JSON: {raw}"));
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid JSON: {e}\n{raw}"))?;
        if parsed.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
            return Err(format!("unexpected jsonrpc field: {parsed}"));
        }
        if parsed
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(serde_json::Value::as_i64)
            != Some(-32000)
        {
            return Err(format!("unexpected error code: {parsed}"));
        }
        Ok(())
    }

    #[test]
    fn malformed_rpc_url_never_echoes_raw_url_or_credentials() -> Result<(), String> {
        let malformed = "http://user:TOP_SECRET_CRED@bad host:99999/v2/API_KEY_SECRET?k=VAL";
        let err = match validate_rpc_url_not_banned(malformed) {
            Err(e) => format!("{e}"),
            Ok(_) => return Err(String::from("malformed URL unexpectedly parsed")),
        };
        if err.contains("TOP_SECRET_CRED")
            || err.contains("API_KEY_SECRET")
            || err.contains("bad host")
        {
            return Err(format!(
                "malformed RPC URL error leaked raw input/credentials: {err}"
            ));
        }
        Ok(())
    }

    #[test]
    fn format_erpc_chain_endpoint_always_includes_main_segment_once() -> Result<(), String> {
        let base = super::format_erpc_chain_endpoint("http://127.0.0.1:4000", super::Chain::Base);
        if base != "http://127.0.0.1:4000/main/evm/8453" {
            return Err(format!("unexpected Base eRPC URL: {base}"));
        }
        let with_main = super::format_erpc_chain_endpoint(
            "http://127.0.0.1:4000/main/",
            super::Chain::EthereumMainnet,
        );
        if with_main != "http://127.0.0.1:4000/main/evm/1" {
            return Err(format!(
                "unexpected Mainnet eRPC URL with /main: {with_main}"
            ));
        }
        Ok(())
    }
}
