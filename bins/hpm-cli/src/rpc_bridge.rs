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
/// Maximum HTTP request header block size accepted by the embedded loopback relay (`64 KiB`).
const MAX_RELAY_HEADER_BYTES: usize = 64 * 1024;
/// Idle keep-alive timeout before closing an inactive loopback relay connection.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper bound on retained per-connection read/write buffer capacity after large RPC bursts.
const MAX_PERSISTENT_BUF_CAPACITY: usize = 64 * 1024;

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
            .tcp_nodelay(true)
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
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
    stream: tokio::net::TcpStream,
    http: Arc<reqwest::Client>,
    upstream: Arc<Url>,
) -> Result<(), std::io::Error> {
    handle_relay_connection_with_timeout(stream, http, upstream, RELAY_IDLE_TIMEOUT).await
}

async fn handle_relay_connection_with_timeout(
    mut stream: tokio::net::TcpStream,
    http: Arc<reqwest::Client>,
    upstream: Arc<Url>,
    idle_timeout: Duration,
) -> Result<(), std::io::Error> {
    // Enable TCP_NODELAY together with single combined header+body writes and persistent HTTP/1.1
    // keep-alive so Linux TCP Nagle + Delayed-ACK 40ms stalls never occur on loopback connections.
    let _ = stream.set_nodelay(true);

    let mut read_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut write_buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        let (body, keep_alive) =
            match read_http_request(&mut stream, &mut read_buf, idle_timeout).await? {
                RelayReadOutcome::Request { body, keep_alive } => (body, keep_alive),
                RelayReadOutcome::Reject {
                    status_code,
                    reason,
                    detail,
                } => {
                    let err_json = build_relay_client_error_json(detail);
                    write_combined_http_response(
                        &mut stream,
                        &mut write_buf,
                        status_code,
                        reason,
                        "close",
                        err_json.as_bytes(),
                    )
                    .await?;
                    break;
                }
                RelayReadOutcome::Closed => break,
            };

        let is_broadcast = body_looks_like_send_raw_tx(body.as_ref());
        let max_attempts: u32 = if is_broadcast { 1 } else { 6 };
        let mut attempt: u32 = 0;

        let (status_code, resp_bytes) = loop {
            attempt = attempt.saturating_add(1);
            match forward_once(&http, upstream.as_ref(), bytes::Bytes::clone(&body)).await {
                Ok((code, bytes)) => {
                    let retryable_status = code == 429 || code == 502 || code == 503 || code == 504;
                    let retryable_body =
                        !is_broadcast && body_looks_like_rate_limit(bytes.as_ref());
                    if (retryable_status || retryable_body) && attempt < max_attempts {
                        let backoff_ms = 400u64.saturating_mul(u64::from(attempt));
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    break (code, bytes);
                }
                Err(failure) => {
                    if failure.repeatable && attempt < max_attempts {
                        let backoff_ms = 400u64.saturating_mul(u64::from(attempt));
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    let err_json = if is_broadcast && failure.reached_upstream {
                        build_unknown_broadcast_json(
                            upstream.as_ref(),
                            &failure.detail,
                            body.as_ref(),
                        )
                    } else {
                        build_relay_error_json(upstream.as_ref(), &failure.detail)
                    };
                    break (502u16, bytes::Bytes::from(err_json));
                }
            }
        };

        let reason = match status_code {
            200 => "OK",
            400 => "Bad Request",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Error",
        };
        let conn_header = if keep_alive { "keep-alive" } else { "close" };
        write_combined_http_response(
            &mut stream,
            &mut write_buf,
            status_code,
            reason,
            conn_header,
            resp_bytes.as_ref(),
        )
        .await?;
        if write_buf.capacity() > MAX_PERSISTENT_BUF_CAPACITY {
            write_buf = Vec::with_capacity(4096);
        }
        if !keep_alive {
            break;
        }
    }

    Ok(())
}

/// One attempt that ended without a complete reply from the upstream.
struct ForwardFailure {
    /// Description free of the upstream URL.
    detail: String,
    /// Whether a read may be sent again.
    repeatable: bool,
    /// Whether the upstream may have received, and acted on, the request.
    reached_upstream: bool,
}

/// Sends `body` upstream once and returns the status and the complete reply.
async fn forward_once(
    http: &reqwest::Client,
    upstream: &Url,
    body: bytes::Bytes,
) -> Result<(u16, bytes::Bytes), ForwardFailure> {
    let resp = http
        .post(upstream.as_str())
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|err| ForwardFailure {
            repeatable: true,
            reached_upstream: !err.is_connect(),
            detail: format!("{}", err.without_url()),
        })?;
    let status = resp.status();
    let bytes = resp.bytes().await.map_err(|err| ForwardFailure {
        // A reply that outlasts the 30 s limit would do so again, after the caller has given up.
        repeatable: !err.is_timeout(),
        reached_upstream: true,
        detail: format!("{}", err.without_url()),
    })?;
    // Without a Content-Length, a dropped connection looks like the regular end of the reply.
    if status.is_success() && is_cut_off_json(&bytes) {
        return Err(ForwardFailure {
            repeatable: true,
            reached_upstream: true,
            detail: String::from("the reply ended before its JSON was complete"),
        });
    }
    Ok((status.as_u16(), bytes))
}

/// Whether `body` stops, possibly before its first byte, inside a JSON document. Other malformed
/// content, such as an HTML page, is not cut off and repeating the request would not mend it.
fn is_cut_off_json(body: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err_and(|err| err.is_eof())
}

async fn write_combined_http_response(
    stream: &mut tokio::net::TcpStream,
    write_buf: &mut Vec<u8>,
    status_code: u16,
    reason: &str,
    conn_header: &str,
    body: &[u8],
) -> Result<(), std::io::Error> {
    use std::io::Write as _;

    write_buf.clear();
    let _ = write!(
        write_buf,
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_header}\r\n\r\n",
        body.len()
    );
    write_buf.extend_from_slice(body);
    stream.write_all(write_buf).await?;
    stream.flush().await
}

fn body_looks_like_send_raw_tx(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    // Every `eth_send*` method submits something. Only `eth_*` reads may be repeated.
    text.contains("eth_send")
}

fn body_looks_like_rate_limit(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    lower.contains("rate limit")
        || lower.contains("too many requests")
        || lower.contains("request limit reached")
        || lower.contains("-32005")
}

enum RelayReadOutcome {
    Request {
        body: bytes::Bytes,
        keep_alive: bool,
    },
    Reject {
        status_code: u16,
        reason: &'static str,
        detail: &'static str,
    },
    Closed,
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
    read_buf: &mut Vec<u8>,
    idle_timeout: Duration,
) -> Result<RelayReadOutcome, std::io::Error> {
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(read_buf) {
            break pos;
        }
        if read_buf.len() > MAX_RELAY_HEADER_BYTES {
            return Ok(RelayReadOutcome::Reject {
                status_code: 431,
                reason: "Request Header Fields Too Large",
                detail: "request headers exceed 64 KiB limit",
            });
        }
        let Ok(read_res) = tokio::time::timeout(idle_timeout, stream.read(&mut tmp)).await else {
            return Ok(RelayReadOutcome::Closed);
        };
        let n = read_res?;
        if n == 0 {
            return Ok(RelayReadOutcome::Closed);
        }
        if let Some(chunk) = tmp.get(..n) {
            read_buf.extend_from_slice(chunk);
        }
    };

    let parsed_headers = {
        let header_bytes = read_buf.get(..header_end).unwrap_or(&[]);
        let header_str = String::from_utf8_lossy(header_bytes);
        parse_relay_request_headers(&header_str)
    };
    let (content_length, keep_alive) = match parsed_headers {
        Ok(vals) => vals,
        Err((status_code, reason, detail)) => {
            return Ok(RelayReadOutcome::Reject {
                status_code,
                reason,
                detail,
            });
        }
    };

    let body_start = header_end.saturating_add(4);
    let target_len = body_start.saturating_add(content_length);
    while read_buf.len() < target_len {
        let Ok(read_res) = tokio::time::timeout(idle_timeout, stream.read(&mut tmp)).await else {
            return Ok(RelayReadOutcome::Closed);
        };
        let n = read_res?;
        if n == 0 {
            // Premature EOF mid-body: never forward truncated JSON-RPC payload upstream.
            return Ok(RelayReadOutcome::Closed);
        }
        if let Some(chunk) = tmp.get(..n) {
            read_buf.extend_from_slice(chunk);
        }
    }

    let body = bytes::Bytes::copy_from_slice(read_buf.get(body_start..target_len).unwrap_or(&[]));
    if read_buf.len() == target_len {
        read_buf.clear();
        if read_buf.capacity() > MAX_PERSISTENT_BUF_CAPACITY {
            *read_buf = Vec::with_capacity(4096);
        }
    } else {
        let _ = read_buf.drain(..target_len);
    }

    Ok(RelayReadOutcome::Request { body, keep_alive })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_relay_request_headers(
    headers: &str,
) -> Result<(usize, bool), (u16, &'static str, &'static str)> {
    let mut lines = headers.lines();
    let request_line = lines.next().unwrap_or("");
    let is_http_1_0 = request_line.trim_end().ends_with("HTTP/1.0");
    let mut content_length: Option<usize> = None;
    let mut saw_close = false;
    let mut saw_keep_alive = false;

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| (400u16, "Bad Request", "invalid Content-Length header"))?;
            if parsed > MAX_RELAY_BODY_BYTES {
                return Err((
                    413u16,
                    "Payload Too Large",
                    "request body exceeds 4 MiB limit",
                ));
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err((400u16, "Bad Request", "conflicting Content-Length headers"));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !val.eq_ignore_ascii_case("identity") {
                return Err((
                    400u16,
                    "Bad Request",
                    "Transfer-Encoding is not supported by loopback RPC relay",
                ));
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for token in val.split(',') {
                let tok = token.trim();
                if tok.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }

    let keep_alive = if saw_close {
        false
    } else if is_http_1_0 {
        saw_keep_alive
    } else {
        true
    };
    Ok((content_length.unwrap_or(0), keep_alive))
}

fn build_relay_client_error_json(detail: &str) -> String {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32600,
            "message": detail
        }
    });
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        String::from(
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"invalid loopback relay request\"}}",
        )
    })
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

/// Error for a broadcast whose reply was lost, repeated for every id in `request` so that no
/// transaction of a batch is reported as anything but unknown.
fn build_unknown_broadcast_json(upstream: &Url, detail: &str, request: &[u8]) -> String {
    let message = format!(
        "broadcast outcome unknown: upstream RPC transport error ({}): {detail}; the node may have accepted the transaction, \
         so check its receipt before sending again",
        redact_rpc_origin(upstream)
    );
    let error_for = |call: &serde_json::Value| {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": call.get("id"),
            "error": { "code": -32000, "message": message }
        })
    };
    let reply = match serde_json::from_slice(request) {
        Ok(serde_json::Value::Array(calls)) => calls.iter().map(error_for).collect(),
        Ok(call) => error_for(&call),
        Err(_) => error_for(&serde_json::Value::Null),
    };
    reply.to_string()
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

    async fn spawn_simple_upstream(
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<(url::Url, tokio::sync::oneshot::Sender<()>), String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind upstream: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("upstream local_addr: {e}"))?
            .port();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let _ = stream.set_nodelay(true);
                        let hits_conn = std::sync::Arc::clone(&hits);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(4096);
                            let mut tmp = [0u8; 4096];
                            loop {
                                let header_end = loop {
                                    if let Some(pos) = super::find_header_end(&buf) {
                                        break pos;
                                    }
                                    match stream.read(&mut tmp).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => {
                                            if let Some(s) = tmp.get(..n) {
                                                buf.extend_from_slice(s);
                                            }
                                        }
                                    }
                                };
                                let hdr_str = String::from_utf8_lossy(buf.get(..header_end).unwrap_or(&[]));
                                let (cl, keep) = super::parse_relay_request_headers(&hdr_str)
                                    .unwrap_or((0, false));
                                let total = header_end.saturating_add(4).saturating_add(cl);
                                while buf.len() < total {
                                    match stream.read(&mut tmp).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => {
                                            if let Some(s) = tmp.get(..n) {
                                                buf.extend_from_slice(s);
                                            }
                                        }
                                    }
                                }
                                if buf.len() == total {
                                    buf.clear();
                                } else {
                                    let _ = buf.drain(..total);
                                }
                                let seq = hits_conn.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                let resp_body = format!(
                                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x{:x}\"}}",
                                    seq.saturating_add(1)
                                );
                                let conn = if keep { "keep-alive" } else { "close" };
                                let wire = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{resp_body}",
                                    resp_body.len()
                                );
                                if stream.write_all(wire.as_bytes()).await.is_err() {
                                    return;
                                }
                                if !keep {
                                    return;
                                }
                            }
                        });
                    }
                }
            }
        });

        let url = url::Url::parse(&format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("parse upstream url: {e}"))?;
        Ok((url, tx))
    }

    async fn spawn_instrumented_relay(
        upstream: url::Url,
        idle_timeout: std::time::Duration,
        relay_accepts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<(u16, tokio::sync::oneshot::Sender<()>), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind instrumented relay: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("relay local_addr: {e}"))?
            .port();
        let http = std::sync::Arc::new(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .tcp_nodelay(true)
                .build()
                .map_err(|e| format!("build client: {e}"))?,
        );
        let upstream_arc = std::sync::Arc::new(upstream);
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let _ = relay_accepts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let http_c = std::sync::Arc::clone(&http);
                        let up_c = std::sync::Arc::clone(&upstream_arc);
                        tokio::spawn(async move {
                            let _ = super::handle_relay_connection_with_timeout(
                                stream,
                                http_c,
                                up_c,
                                idle_timeout,
                            )
                            .await;
                        });
                    }
                }
            }
        });
        Ok((port, tx))
    }

    #[tokio::test]
    async fn loopback_relay_reuses_keep_alive_connection_without_nagle_stall() -> Result<(), String>
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let (upstream_url, stop_up) = spawn_simple_upstream(Arc::clone(&upstream_hits)).await?;
        let relay_accepts = Arc::new(AtomicUsize::new(0));
        let (relay_port, stop_relay) = spawn_instrumented_relay(
            upstream_url,
            Duration::from_secs(10),
            Arc::clone(&relay_accepts),
        )
        .await?;

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .tcp_nodelay(true)
            .build()
            .map_err(|e| format!("build test client: {e}"))?;
        let relay_url = format!("http://127.0.0.1:{relay_port}/main/evm/1");
        let payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}";

        let mut max_rpc = Duration::ZERO;
        for _ in 0..25usize {
            let t0 = Instant::now();
            let resp = client
                .post(&relay_url)
                .header("content-type", "application/json")
                .body(payload)
                .send()
                .await
                .map_err(|e| format!("send keep-alive rpc: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("unexpected relay status: {}", resp.status()));
            }
            let _body = resp
                .bytes()
                .await
                .map_err(|e| format!("read keep-alive body: {e}"))?;
            let elapsed = t0.elapsed();
            if elapsed > max_rpc {
                max_rpc = elapsed;
            }
        }

        let _ = stop_relay.send(());
        let _ = stop_up.send(());

        let accepts = relay_accepts.load(Ordering::Relaxed);
        if accepts != 1 {
            return Err(format!(
                "expected HTTP/1.1 keep-alive to reuse 1 TCP socket across 25 RPCs, got {accepts} accepts"
            ));
        }
        if upstream_hits.load(Ordering::Relaxed) != 25 {
            return Err(format!(
                "expected 25 upstream hits, got {}",
                upstream_hits.load(Ordering::Relaxed)
            ));
        }
        if max_rpc >= Duration::from_millis(35) {
            return Err(format!(
                "detected potential 40ms Nagle/Delayed-ACK stall on loopback relay: max_rpc={max_rpc:?}"
            ));
        }
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies Connection: close, 413 body limit, premature mid-body EOF rejection, and clean idle timeout"
    )]
    async fn loopback_relay_honors_connection_close_eof_body_limit_and_idle_timeout()
    -> Result<(), String> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let (upstream_url, stop_up) = spawn_simple_upstream(Arc::clone(&upstream_hits)).await?;
        let relay_accepts = Arc::new(AtomicUsize::new(0));
        let (relay_port, stop_relay) = spawn_instrumented_relay(
            upstream_url,
            Duration::from_millis(80),
            Arc::clone(&relay_accepts),
        )
        .await?;
        let addr = format!("127.0.0.1:{relay_port}");

        // 1. Explicit `Connection: close` closes the socket cleanly right after 1 response.
        {
            let mut sock = tokio::net::TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("connect close test: {e}"))?;
            let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
            let req = format!(
                "POST /main/evm/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write close req: {e}"))?;
            let mut resp_bytes = Vec::new();
            let _ = sock
                .read_to_end(&mut resp_bytes)
                .await
                .map_err(|e| format!("read close resp: {e}"))?;
            let resp_text = String::from_utf8_lossy(&resp_bytes);
            if !resp_text.contains("HTTP/1.1 200 OK") || !resp_text.contains("Connection: close") {
                return Err(format!(
                    "expected 200 OK with Connection: close, got: {resp_text}"
                ));
            }
        }

        // 2. Oversized Content-Length (> 4 MiB) is rejected with 413 without hitting upstream.
        let hits_before_reject = upstream_hits.load(Ordering::Relaxed);
        {
            let mut sock = tokio::net::TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("connect oversized test: {e}"))?;
            let huge_len = super::MAX_RELAY_BODY_BYTES.saturating_add(1);
            let req = format!(
                "POST /main/evm/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {huge_len}\r\n\r\n"
            );
            sock.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write oversized req: {e}"))?;
            let mut resp_bytes = Vec::new();
            let _ = sock
                .read_to_end(&mut resp_bytes)
                .await
                .map_err(|e| format!("read oversized resp: {e}"))?;
            let resp_text = String::from_utf8_lossy(&resp_bytes);
            if !resp_text.contains("HTTP/1.1 413 Payload Too Large") {
                return Err(format!("expected 413 Payload Too Large, got: {resp_text}"));
            }
        }
        if upstream_hits.load(Ordering::Relaxed) != hits_before_reject {
            return Err(String::from(
                "oversized request must never be forwarded upstream",
            ));
        }

        // 3. Premature EOF mid-body closes without forwarding truncated JSON upstream.
        {
            let mut sock = tokio::net::TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("connect truncated test: {e}"))?;
            let req = "POST /main/evm/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{\"partial\":";
            sock.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write truncated req: {e}"))?;
            sock.shutdown()
                .await
                .map_err(|e| format!("shutdown truncated sock: {e}"))?;
            let mut drain = Vec::new();
            let _ = sock.read_to_end(&mut drain).await;
        }
        if upstream_hits.load(Ordering::Relaxed) != hits_before_reject {
            return Err(String::from(
                "premature EOF mid-body must never forward truncated payload upstream",
            ));
        }

        // 4. Clean idle timeout closes an open keep-alive socket without hanging.
        {
            let mut sock = tokio::net::TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("connect idle test: {e}"))?;
            let mut buf = [0u8; 16];
            let read_res = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
                .await
                .map_err(|_| String::from("idle keep-alive connection did not close on timeout"))?
                .map_err(|e| format!("idle read error: {e}"))?;
            if read_res != 0 {
                return Err(format!(
                    "expected clean EOF (0 bytes) on idle timeout, got {read_res}"
                ));
            }
        }

        let _ = stop_relay.send(());
        let _ = stop_up.send(());
        Ok(())
    }

    /// What the scripted upstream does with one request.
    #[derive(Clone, Copy, Debug)]
    enum Reply {
        /// Closes the socket without a byte.
        DropBeforeHeaders,
        /// Closes the socket inside the header block.
        DropInHeaders,
        /// Announces the whole body and closes the socket after half of it.
        DropInBody,
        /// Sends half the body without announcing a length, so the cut looks like the end.
        DropInUnsizedBody,
        /// A complete reply with this body.
        Complete(&'static str),
    }

    const BLOCK_NUMBER: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
    const ANSWER: &str = r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#;
    const RAW_TX: &str =
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_sendRawTransaction","params":["0x02"]}"#;

    /// Serves `script` one reply per connection, repeating the last, and counts the requests.
    async fn spawn_scripted_upstream(
        script: Vec<Reply>,
    ) -> Result<(url::Url, std::sync::Arc<std::sync::atomic::AtomicUsize>), String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind upstream: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("upstream local_addr: {e}"))?
            .port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let complete = loop {
                    if let Some(end) = super::find_header_end(&buf) {
                        let head = String::from_utf8_lossy(buf.get(..end).unwrap_or(&[]));
                        let len = super::parse_relay_request_headers(&head).map_or(0, |h| h.0);
                        if buf.len() >= end.saturating_add(4).saturating_add(len) {
                            break true;
                        }
                    }
                    match stream.read_buf(&mut buf).await {
                        Ok(0) | Err(_) => break false,
                        Ok(_) => {}
                    }
                };
                if !complete {
                    continue;
                }
                let nth = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let reply = script.get(nth).or_else(|| script.last()).copied();
                let half = ANSWER.get(..ANSWER.len() / 2).unwrap_or("");
                let wire = match reply {
                    None | Some(Reply::DropBeforeHeaders) => String::new(),
                    Some(Reply::DropInHeaders) => String::from("HTTP/1.1 200 OK\r\nContent-Le"),
                    Some(Reply::DropInBody) => {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{half}",
                            ANSWER.len()
                        )
                    }
                    Some(Reply::DropInUnsizedBody) => {
                        format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{half}")
                    }
                    Some(Reply::Complete(body)) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                };
                let _ = stream.write_all(wire.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let url = url::Url::parse(&format!("http://127.0.0.1:{port}/v2/SECRET_KEY"))
            .map_err(|e| format!("parse upstream url: {e}"))?;
        Ok((url, hits))
    }

    /// Relays `request` to an upstream following `script`: status, body, upstream requests.
    async fn relay_once(
        script: Vec<Reply>,
        request: &'static str,
    ) -> Result<(u16, String, usize), String> {
        let (upstream, hits) = spawn_scripted_upstream(script).await?;
        let (port, stop) = spawn_instrumented_relay(
            upstream,
            std::time::Duration::from_secs(60),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
        .await?;
        let resp = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|e| format!("build client: {e}"))?
            .post(format!("http://127.0.0.1:{port}/main/evm/1"))
            .body(request)
            .send()
            .await
            .map_err(|e| format!("send: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp.text().await.map_err(|e| format!("read: {e}"))?;
        let _ = stop.send(());
        if body.contains("SECRET_KEY") {
            return Err(format!("upstream key leaked: {body}"));
        }
        Ok((status, body, hits.load(std::sync::atomic::Ordering::SeqCst)))
    }

    const DROPS: [Reply; 4] = [
        Reply::DropBeforeHeaders,
        Reply::DropInHeaders,
        Reply::DropInBody,
        Reply::DropInUnsizedBody,
    ];

    #[tokio::test]
    async fn relay_repeats_a_read_whose_reply_was_cut_off() -> Result<(), String> {
        for drop in DROPS {
            let got = relay_once(vec![drop, Reply::Complete(ANSWER)], BLOCK_NUMBER).await?;
            if got != (200, String::from(ANSWER), 2) {
                return Err(format!("{drop:?}: {got:?}"));
            }
        }
        // An empty reply and one cut inside a batch count as cut off too.
        let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}]"#;
        let whole = r#"[{"jsonrpc":"2.0","id":1,"result":"0x1"}]"#;
        for cut in ["", "[", r#"[{"jsonrpc":"2.0","id":1,"result":"0x1"}"#] {
            let got = relay_once(vec![Reply::Complete(cut), Reply::Complete(whole)], batch).await?;
            if got != (200, String::from(whole), 2) {
                return Err(format!("{cut:?}: {got:?}"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn relay_recovers_on_any_attempt_and_reports_exhaustion() -> Result<(), String> {
        // Attempts wait 400 ms longer each time, so the cases run side by side.
        let mut cases = tokio::task::JoinSet::new();
        for drops in 1..=6usize {
            let mut script = vec![Reply::DropInBody; drops];
            script.push(Reply::Complete(ANSWER));
            cases.spawn(async move { (drops, relay_once(script, BLOCK_NUMBER).await) });
        }
        while let Some(joined) = cases.join_next().await {
            let (drops, got) = joined.map_err(|e| format!("join: {e}"))?;
            let (status, body, requests) = got?;
            let ok = if drops < 6 {
                status == 200 && body == ANSWER && requests == drops.saturating_add(1)
            } else {
                status == 502 && body.contains("upstream RPC transport error") && requests == 6
            };
            if !ok {
                return Err(format!("{drops} drops: {status} {body} after {requests}"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_exhausted_relay_read_is_a_connection_failure_to_the_rpc_client()
    -> Result<(), String> {
        let (upstream, hits) = spawn_scripted_upstream(vec![Reply::DropInBody]).await?;
        let managed = super::connect_chain_rpc_relayed(super::Chain::Base, upstream.as_str())
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let client = managed.client();
        let read = hpm_rpc::retry_dropped_read(|| {
            client.fetch_snapshot_header(super::Chain::Base, alloy_eips::BlockNumberOrTag::Latest)
        })
        .await;
        let requests = hits.load(std::sync::atomic::Ordering::SeqCst);
        match read {
            // Six requests: the client does not repeat what the relay already repeated.
            Err(err) if hpm_rpc::is_connection_failure(&err) && requests == 6 => Ok(()),
            other => Err(format!("{other:?} after {requests} requests")),
        }
    }

    #[tokio::test]
    async fn relay_passes_malformed_but_complete_replies_through() -> Result<(), String> {
        for body in ["<html>not JSON-RPC</html>", r#"{"jsonrpc":"2.0",}"#] {
            let got = relay_once(vec![Reply::Complete(body)], BLOCK_NUMBER).await?;
            if got != (200, String::from(body), 1) {
                return Err(format!("{body}: {got:?}"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn relay_sends_a_broadcast_once_and_reports_a_lost_reply_as_unknown() -> Result<(), String>
    {
        let batch = r#"[{"jsonrpc":"2.0","id":3,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":4,"method":"eth_sendRawTransaction","params":["0x02"]}]"#;
        let send_tx = r#"{"jsonrpc":"2.0","id":7,"method":"eth_sendTransaction","params":[{}]}"#;
        for (request, ids) in [
            (RAW_TX, vec![7_u64]),
            (send_tx, vec![7]),
            (batch, vec![3, 4]),
        ] {
            for drop in DROPS {
                let script = vec![drop, Reply::Complete(ANSWER)];
                let (status, body, requests) = relay_once(script, request).await?;
                let parsed: serde_json::Value =
                    serde_json::from_str(&body).map_err(|e| format!("{drop:?}: {e}: {body}"))?;
                let items = parsed.as_array().cloned().unwrap_or_else(|| vec![parsed]);
                let answered: Vec<u64> = items
                    .iter()
                    .filter(|item| {
                        item.pointer("/error/message")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|m| m.starts_with("broadcast outcome unknown"))
                    })
                    .filter_map(|item| item.get("id").and_then(serde_json::Value::as_u64))
                    .collect();
                if status != 502 || requests != 1 || answered != ids {
                    return Err(format!("{drop:?} {request}: {status} {body} x{requests}"));
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn relay_reports_an_unsent_broadcast_as_a_plain_transport_error() -> Result<(), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("addr: {e}"))?
            .port();
        drop(listener);
        let upstream = url::Url::parse(&format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("url: {e}"))?;
        let failure = super::forward_once(
            &reqwest::Client::new(),
            &upstream,
            bytes::Bytes::from_static(RAW_TX.as_bytes()),
        )
        .await;
        match failure {
            Err(f) if !f.reached_upstream => Ok(()),
            Err(f) => Err(format!("a refused connection cannot deliver: {}", f.detail)),
            Ok(reply) => Err(format!("unexpected reply {reply:?}")),
        }
    }
}
