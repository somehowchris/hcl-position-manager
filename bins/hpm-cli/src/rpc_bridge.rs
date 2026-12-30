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
use std::sync::atomic::{AtomicU32, Ordering};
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
/// Default linear retry backoff base per upstream attempt (`400ms * attempt`, 5 retries = 6s total).
const DEFAULT_RELAY_RETRY_BASE: Duration = Duration::from_millis(400);
/// Most repeats after cut-off replies that the reads of one relay can have in hand.
const MAX_CUT_OFF_REPEATS: u32 = 10;
/// Upper bound on retained per-connection read/write buffer capacity after large RPC bursts.
const MAX_PERSISTENT_BUF_CAPACITY: usize = 64 * 1024;

#[inline]
const fn relay_retry_backoff(base: Duration, attempt: u32) -> Duration {
    base.saturating_mul(attempt)
}

/// Wait after the `attempt`th reply was cut off. A lost connection is not a busy node, so the first
/// repeat follows at once, and each further one waits 25 ms longer.
fn cut_off_backoff(base: Duration, attempt: u32) -> Duration {
    relay_retry_backoff(
        base.checked_div(16).unwrap_or_default(),
        attempt.saturating_sub(1),
    )
}

/// How often the relay sends a read before it passes on the failure.
const MAX_READ_ATTEMPTS: u32 = 6;

/// Repeats that the reads of one relay may still make after cut-off replies.
///
/// `hpm-rpc` turns one lost reply into hundreds of small reads, or into a missing value, so a
/// repeat is worth it. On a node that stays bad every read would repeat in vain. All reads
/// therefore draw on one allowance that only successful replies refill: without them, a relay makes
/// at most [`MAX_CUT_OFF_REPEATS`] more requests than if it never repeated a cut-off one.
struct CutOffRepeats(AtomicU32);

impl CutOffRepeats {
    /// One repeat, so that the first reply may get lost but a node that is bad from the start
    /// fails about as soon as without repeats.
    const fn new() -> Self {
        Self(AtomicU32::new(1))
    }

    /// Takes one repeat, if any is left.
    fn take(&self) -> bool {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }

    /// Two repeats per successful reply keep up with a node that loses every other reply.
    fn refill(&self) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                (left < MAX_CUT_OFF_REPEATS)
                    .then(|| left.saturating_add(2).min(MAX_CUT_OFF_REPEATS))
            });
    }
}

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
    let repeats = Arc::new(CutOffRepeats::new());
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
                    let repeats_conn = Arc::clone(&repeats);
                    tokio::spawn(async move {
                        let _ =
                            handle_relay_connection(stream, http_conn, upstream_conn, repeats_conn)
                                .await;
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
    repeats: Arc<CutOffRepeats>,
) -> Result<(), std::io::Error> {
    handle_relay_connection_with_timeout(stream, http, upstream, repeats, RELAY_IDLE_TIMEOUT).await
}

async fn handle_relay_connection_with_timeout(
    stream: tokio::net::TcpStream,
    http: Arc<reqwest::Client>,
    upstream: Arc<Url>,
    repeats: Arc<CutOffRepeats>,
    idle_timeout: Duration,
) -> Result<(), std::io::Error> {
    handle_relay_connection_with_config(
        stream,
        http,
        upstream,
        repeats,
        idle_timeout,
        DEFAULT_RELAY_RETRY_BASE,
    )
    .await
}

async fn handle_relay_connection_with_config(
    mut stream: tokio::net::TcpStream,
    http: Arc<reqwest::Client>,
    upstream: Arc<Url>,
    repeats: Arc<CutOffRepeats>,
    idle_timeout: Duration,
    retry_backoff_base: Duration,
) -> Result<(), std::io::Error> {
    // Keep TCP_NODELAY and combine small responses into one write to avoid delayed ACK stalls
    // on persistent loopback connections.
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

        let mut attempt: u32 = 0;
        // Whether an earlier attempt of this request ended in a cut-off reply.
        let mut was_cut_off = false;

        let (status_code, resp_bytes) = loop {
            attempt = attempt.saturating_add(1);
            let send_res = http
                .post(upstream.as_str())
                .header("content-type", "application/json")
                .body(bytes::Bytes::clone(&body))
                .send()
                .await;

            let (reply, wait) = match send_res {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    let (bytes, outcome) = read_reply(resp).await;
                    let wait = match outcome {
                        ReplyOutcome::Success => {
                            repeats.refill();
                            None
                        }
                        ReplyOutcome::Final => None,
                        ReplyOutcome::Throttled => {
                            Some(relay_retry_backoff(retry_backoff_base, attempt))
                        }
                        ReplyOutcome::CutOff => {
                            was_cut_off = true;
                            Some(cut_off_backoff(retry_backoff_base, attempt))
                        }
                    };
                    ((code, bytes), wait)
                }
                Err(err) => {
                    let sanitized = format!("{}", err.without_url());
                    let err_json = build_relay_error_json(upstream.as_ref(), &sanitized);
                    let wait = relay_retry_backoff(retry_backoff_base, attempt);
                    ((502u16, bytes::Bytes::from(err_json)), Some(wait))
                }
            };
            let Some(wait) = wait.filter(|_| {
                attempt < MAX_READ_ATTEMPTS
                    && is_read_only(body.as_ref())
                    && (!was_cut_off || repeats.take())
            }) else {
                break reply;
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        };

        let conn_header = if keep_alive { "keep-alive" } else { "close" };
        write_combined_http_response(
            &mut stream,
            &mut write_buf,
            status_code,
            reason_phrase(status_code),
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

const fn reason_phrase(status_code: u16) -> &'static str {
    match status_code {
        200 => "OK",
        400 => "Bad Request",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Whether repeating the request in `body` does no harm: each of its methods is on the read-only
/// list of `hpm-rpc`. JSON can escape the letters of a name, and no read of ours has an escape, so
/// a request with a backslash is sent once, like one that cannot be read.
fn is_read_only(body: &[u8]) -> bool {
    use hpm_rpc::is_idempotent_read_method;

    #[derive(serde::Deserialize)]
    struct Call<'a> {
        method: &'a str,
    }
    if body.contains(&b'\\') {
        return false;
    }
    if body.trim_ascii_start().first() == Some(&b'[') {
        serde_json::from_slice::<Vec<Call<'_>>>(body).is_ok_and(|calls| {
            calls
                .iter()
                .all(|call| is_idempotent_read_method(call.method))
        })
    } else {
        serde_json::from_slice::<Call<'_>>(body)
            .is_ok_and(|call| is_idempotent_read_method(call.method))
    }
}

/// What a reply means for the next attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplyOutcome {
    /// 2xx, complete and not throttled.
    Success,
    /// The upstream was busy and may answer later.
    Throttled,
    /// The connection was lost before the end of a 2xx reply.
    CutOff,
    /// Passed on as it is. This includes a reply that ran into the time limit, which it would do
    /// again after the caller has given up.
    Final,
}

/// Reads the body of `resp`. If the connection fails before an announced end, the caller gets an
/// empty body; what has arrived only tells whether the upstream was busy.
async fn read_reply(mut resp: reqwest::Response) -> (bytes::Bytes, ReplyOutcome) {
    let status = resp.status();
    let busy = matches!(status.as_u16(), 429 | 502 | 503 | 504);
    // Only the end of the connection ends such a body, so losing it looks like a regular end.
    let unsized_body = resp.version() <= reqwest::Version::HTTP_11
        && !matches!(status.as_u16(), 204 | 205)
        && !resp.headers().contains_key("content-length")
        && !resp.headers().contains_key("transfer-encoding");
    // The relay asks for no compression, so it cannot tell where such a body should end.
    let encoded = resp.headers().contains_key("content-encoding");
    let (body, failure) = read_body(&mut resp).await;
    let outcome = match &failure {
        _ if busy => ReplyOutcome::Throttled,
        Some(err) if encoded || err.is_timeout() => ReplyOutcome::Final,
        _ if body_looks_like_rate_limit(&body) => ReplyOutcome::Throttled,
        _ if !status.is_success() => ReplyOutcome::Final,
        Some(_) => ReplyOutcome::CutOff,
        None if unsized_body && !encoded && is_cut_off_json(&body) => ReplyOutcome::CutOff,
        None => ReplyOutcome::Success,
    };
    if failure.is_some() {
        return (bytes::Bytes::new(), outcome);
    }
    (body, outcome)
}

/// The body of `resp` as far as it arrived, and the error that ended it early.
async fn read_body(resp: &mut reqwest::Response) -> (bytes::Bytes, Option<reqwest::Error>) {
    let mut chunks = Vec::new();
    let failure = loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => chunks.push(chunk),
            Ok(None) => break None,
            Err(err) => break Some(err),
        }
    };
    let body = match chunks.as_slice() {
        [_, _, ..] => bytes::Bytes::from(chunks.concat()),
        _ => chunks.pop().unwrap_or_default(),
    };
    (body, failure)
}

fn is_cut_off_json(body: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err_and(|err| err.is_eof())
}

async fn write_combined_http_response(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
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
    // Forward large bodies directly. A combined buffer above the retention limit would
    // duplicate the entire upstream response just to be discarded after this write.
    if write_buf.len().saturating_add(body.len()) > MAX_PERSISTENT_BUF_CAPACITY {
        stream.write_all(write_buf).await?;
        stream.write_all(body).await?;
    } else {
        write_buf.extend_from_slice(body);
        stream.write_all(write_buf).await?;
    }
    stream.flush().await
}

/// Whether a reply has a `result`. Its content is skipped, never searched or copied.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ReplyResult {
    #[default]
    Absent,
    Null,
    Value,
}

impl<'de> serde::Deserialize<'de> for ReplyResult {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<serde::de::IgnoredAny>::deserialize(deserializer)
            .map(|value| value.map_or(Self::Null, |_| Self::Value))
    }
}

#[derive(serde::Deserialize)]
struct Reply {
    #[serde(default)]
    result: ReplyResult,
    error: Option<serde_json::Value>,
    /// Not part of JSON-RPC: a gateway's own reply, whatever else it contains.
    message: Option<serde::de::IgnoredAny>,
}

/// Provably sound, zero-allocation branchless pre-scan returning `false` only when `body` contains
/// none of:
/// - a JSON backslash escape (`\`, checked via `c | 0x20 == b'\\' | 0x20`),
/// - a `-` (required by `-32005`),
/// - ASCII-case-insensitive `q` (required by `"too many requests"` and `"request limit reached"`),
/// - ASCII-case-insensitive `"rr"` (required by JSON key `"error"`), or
/// - ASCII-case-insensitive `"li"` (required by `"rate limit"`, `"rate-limit"`, `"ratelimit"`).
///
/// Under those conditions:
/// - If `body` is a valid JSON-RPC object/array reply, no element can carry an `"error"` key.
/// - If `body` is not a valid JSON-RPC reply, the search of the whole text cannot match any throttle
///   phrase or `-32005`.
///
/// Any candidate hit falls through to the exact `body_looks_like_rate_limit_parsed`.
fn body_might_contain_rate_limit(body: &[u8]) -> bool {
    let Some((&last_byte, init)) = body.split_last() else {
        return false;
    };
    let Some((_, shifted)) = body.split_first() else {
        return last_byte == b'\\';
    };
    let mut acc = u8::from(last_byte == b'\\');
    for (&c, &n) in init.iter().zip(shifted.iter()) {
        let cl = c | 0x20;
        let nl = n | 0x20;
        let hit = u8::from(cl == (b'\\' | 0x20))
            | u8::from(cl == b'-')
            | u8::from(cl == b'q')
            | (u8::from(cl == b'r') & u8::from(nl == b'r'))
            | (u8::from(cl == b'l') & u8::from(nl == b'i'));
        acc |= hit;
    }
    acc != 0
}

/// Whether the upstream throttled the request, so that sending it again later can succeed.
///
/// In well-formed replies only the errors are searched: text inside a result says nothing about
/// the upstream. Anything else, such as a gateway's own page or a damaged batch, is searched as a
/// whole.
fn body_looks_like_rate_limit(body: &[u8]) -> bool {
    if !body_might_contain_rate_limit(body) {
        return false;
    }
    body_looks_like_rate_limit_parsed(body)
}

#[cold]
#[inline(never)]
fn body_looks_like_rate_limit_parsed(body: &[u8]) -> bool {
    let replies = if body.trim_ascii_start().first() == Some(&b'[') {
        serde_json::from_slice::<Vec<Reply>>(body)
    } else {
        serde_json::from_slice::<Reply>(body).map(|reply| vec![reply])
    };
    replies
        .ok()
        .and_then(|replies| {
            replies.iter().try_fold(false, |throttled, reply| {
                if reply.message.is_some() {
                    return None;
                }
                let this = match (reply.result, reply.error.as_ref()) {
                    (ReplyResult::Null | ReplyResult::Value, None) => false,
                    (ReplyResult::Absent | ReplyResult::Null, Some(error)) => {
                        is_throttle_error(error)?
                    }
                    _ => return None,
                };
                Some(throttled || this)
            })
        })
        .unwrap_or_else(|| {
            let throttled = |text: &str| {
                let text = text.to_ascii_lowercase();
                names_throttling(&text)
                    || ["rate-limit", "ratelimit", "-32005"]
                        .iter()
                        .any(|marker| text.contains(marker))
            };
            // Parsing and printing again resolves escapes such as `\u0020`.
            throttled(&String::from_utf8_lossy(body))
                || serde_json::from_slice::<serde_json::Value>(body)
                    .is_ok_and(|value| throttled(&value.to_string()))
        })
}

fn names_throttling(lower: &str) -> bool {
    ["rate limit", "too many requests", "request limit reached"]
        .iter()
        .any(|phrase| lower.contains(phrase))
}

/// Whether a JSON-RPC error means throttling. `None` if it has no code or message.
///
/// Providers send `-32005` ("limit exceeded" in EIP-1474) both when throttling and when a query
/// spans too many blocks or results. The second kind fails the same way every time and needs a
/// smaller query, which `hpm-rpc` makes once it sees the error. So a `-32005` counts as throttling
/// unless its message clearly says that the query is too large: giving up on a request that could
/// still succeed ends the command, while an extra retry only costs time.
fn is_throttle_error(error: &serde_json::Value) -> Option<bool> {
    const QUERY_TOO_LARGE: [&str; 17] = [
        "query too large",
        "block range",
        "range too",
        "range is too",
        "max range",
        "exceeds the range",
        "range limit exceeded",
        "blocks distance",
        "requested blocks",
        "eth_getlogs is limited",
        "limit the query to",
        "returned more than",
        "too many results",
        "max results",
        "response size",
        "response too large",
        "payload too large",
    ];
    // These can pass on the next try, even if the message also describes the query.
    const TEMPORARY: [&str; 6] = [
        "timeout",
        "timed out",
        "deadline",
        "temporar",
        "unavailable",
        "later",
    ];

    let code = error.get("code")?.as_i64()?;
    let message = error.get("message")?.as_str()?.to_ascii_lowercase();
    let whole = error.to_string().to_ascii_lowercase();
    let message_has = |phrases: &[&str]| phrases.iter().any(|phrase| message.contains(phrase));
    if names_throttling(&whole) || message_has(&["rate-limit", "ratelimit"]) {
        return Some(true);
    }
    let too_large = code == -32005 && message_has(&QUERY_TOO_LARGE) && !message_has(&TEMPORARY);
    Some(whole.contains("-32005") && !too_large)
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
    let mut header_scan_start = 0usize;
    let header_end = loop {
        if let Some(rel) = read_buf.get(header_scan_start..).and_then(find_header_end) {
            break header_scan_start.saturating_add(rel);
        }
        if read_buf.len() > MAX_RELAY_HEADER_BYTES {
            return Ok(RelayReadOutcome::Reject {
                status_code: 431,
                reason: "Request Header Fields Too Large",
                detail: "request headers exceed 64 KiB limit",
            });
        }
        header_scan_start = read_buf.len().saturating_sub(3);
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

#[cfg(test)]
mod tests {
    use super::{
        build_relay_error_json, validate_rpc_url_not_banned, write_combined_http_response,
    };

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

    fn reply_with_error(code: i64, message: &str) -> String {
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": message }
        })
        .to_string()
    }

    #[test]
    fn throttling_is_told_from_queries_that_are_too_large() -> Result<(), String> {
        // (code, message, throttled). Wording from provider docs unless marked.
        for (code, message, throttled) in [
            // Infura / MetaMask.
            (-32005, "query returned more than 10000 results", false),
            // Can pass on the next try.
            (-32005, "query timeout exceeded", true),
            (
                -32005,
                "query timeout exceeded for block range 0x1-0x2",
                true,
            ),
            (-32005, "block range query timed out", true),
            (-32005, "block range query deadline exceeded", true),
            (
                -32005,
                "block range temporarily unavailable; retry later",
                true,
            ),
            (-32005, "temporary block range failure", true),
            (-32005, "block range not served now, try again later", true),
            (-32005, "query too large", false),
            (
                -32005,
                "block range too large; try again with a smaller range",
                false,
            ),
            (-32005, "project ID request rate exceeded", true),
            (
                -32005,
                "daily request count exceeded, request rate limited",
                true,
            ),
            // rpc.mevblocker.io.
            (
                -32005,
                "query returned more than 10000 results. Try with this block range [0x184036C, 0x184037B].",
                false,
            ),
            // Chainstack.
            (
                -32005,
                "You've exceeded the RPS limit available on the current plan",
                true,
            ),
            // QuickNode.
            (-32007, "50/second request limit reached", true),
            (-32029, "Rate limit exceeded", true),
            // Recorded in bench/results/baseline-76320b7-real-fork.json.
            (-32005, "rate-limit exceeded", true),
            // Phrases that eRPC recognises as a query too large.
            (-32005, "block range exceeds the allowed maximum", false),
            (
                -32005,
                "number of requested blocks is over the limit",
                false,
            ),
            (-32005, "block range limit exceeded, max 500", false),
            // hpm-rpc's own fixtures.
            (-32005, "Log response size exceeded", false),
            (-32005, "payload too large", false),
            // EIP-1474's bare text names no reason, so it keeps the retry.
            (-32005, "Limit exceeded", true),
            (-32005, "", true),
            // Other codes were never retried without throttle wording.
            (-32602, "block range too large", false),
            (3, "execution reverted", false),
        ] {
            let single = reply_with_error(code, message);
            let batch = format!(r#"[{{"jsonrpc":"2.0","id":2,"result":"0x1"}}, {single}]"#);
            for body in [single, batch] {
                if super::body_looks_like_rate_limit(body.as_bytes()) != throttled {
                    return Err(format!("expected throttled={throttled}: {body}"));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn results_are_never_searched_for_throttle_text() -> Result<(), String> {
        for (body, throttled) in [
            (
                r#"{"jsonrpc":"2.0","id":1,"result":"rate limit -32005"}"#,
                false,
            ),
            (
                r#"[{"id":1,"result":{"error":"too many requests"}}]"#,
                false,
            ),
            (r#"{"id":1,"result":"rate limit","error":null}"#, false),
            (r#"{"id":1,"result":null}"#, false),
            // Not JSON-RPC: a gateway's own answer.
            ("<html>429 Too Many Requests</html>", true),
            (r#"{"message":"rate limit exceeded"}"#, true),
            (r#"{"message":"ratelimit exceeded"}"#, true),
            (r#"{"error":"Too Many Requests"}"#, true),
            (r#"[{"message":"Too many requests"}]"#, true),
            // The data describes the query; the message says why it was refused.
            (
                r#"{"id":1,"error":{"code":-32005,"message":"project ID request rate exceeded","data":{"request":"eth_getLogs block range 1 to 9"}}}"#,
                true,
            ),
            // A malformed member must not hide a throttled one behind a query that is too large.
            (
                r#"[null,{"id":1,"error":{"code":-32005,"message":"query returned more than 10000 results"}},{"id":2,"error":{"code":-32005,"message":"Limit exceeded"}}]"#,
                true,
            ),
            // Bodies that only resemble JSON-RPC are searched as a whole, as before.
            (
                r#"{"code":-32005,"message":"Too Many Requests","error":"quota exceeded"}"#,
                true,
            ),
            (
                r#"[{"id":1,"result":[],"error":{"code":-32005,"message":"query returned more than 10000 results"}}]"#,
                true,
            ),
            (r#"{"id":1,"error":{"message":"see -32005"}}"#, true),
            // A gateway's own reply around a null result.
            (r#"{"result":null,"message":"Too Many Requests"}"#, true),
            // Parsing keeps only the last of two equal keys.
            (
                r#"{"message":"Too Many Requests","message":"backend error"}"#,
                true,
            ),
            // Escapes are resolved even if another member is malformed.
            (
                r#"[{},{"id":1,"error":{"code":-32603,"message":"Too many\u0020requests"}}]"#,
                true,
            ),
            (
                r#"{"id":1,"error":{"message":"Too many\u0020requests"}}"#,
                true,
            ),
            // A null result is a normal reply, and some nodes send one next to an error.
            (
                r#"[{"id":1,"result":null},{"id":2,"error":{"code":-32005,"message":"query returned more than 10000 results"}}]"#,
                false,
            ),
            (
                r#"{"id":1,"result":null,"error":{"code":-32005,"message":"query returned more than 10000 results"}}"#,
                false,
            ),
            // A field name in the data is not a reason.
            (
                r#"{"id":1,"error":{"code":-32602,"message":"invalid params","data":{"rateLimit":100}}}"#,
                false,
            ),
            (
                r#"{"id":1,"error":{"code":-32005,"message":"query returned more than 10000 results","data":{"rateLimit":100}}}"#,
                false,
            ),
            ("", false),
            // Cut off or invalid JSON without throttle text is not throttling.
            (r#"{"jsonrpc":"2.0","id":1,"resu"#, false),
            (r#"{"jsonrpc":"2.0",}"#, false),
        ] {
            if super::body_looks_like_rate_limit(body.as_bytes()) != throttled {
                return Err(format!("expected throttled={throttled}: {body}"));
            }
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
        spawn_instrumented_relay_with_retry_base(
            upstream,
            idle_timeout,
            super::DEFAULT_RELAY_RETRY_BASE,
            relay_accepts,
        )
        .await
    }

    async fn spawn_instrumented_relay_with_retry_base(
        upstream: url::Url,
        idle_timeout: std::time::Duration,
        retry_backoff_base: std::time::Duration,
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
        let repeats = std::sync::Arc::new(super::CutOffRepeats::new());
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
                        let repeats_c = std::sync::Arc::clone(&repeats);
                        tokio::spawn(async move {
                            let _ = super::handle_relay_connection_with_config(
                                stream,
                                http_c,
                                up_c,
                                repeats_c,
                                idle_timeout,
                                retry_backoff_base,
                            )
                            .await;
                        });
                    }
                }
            }
        });
        Ok((port, tx))
    }

    /// Relays `request` to an upstream that writes `wire` for every request and then closes the
    /// connection. Returns the relayed body and the number of upstream requests.
    async fn relay_to_fixed_upstream(
        request: &'static str,
        wire: String,
    ) -> Result<(String, usize), String> {
        let (mut replies, hits) = relay_to_scripted_upstream(vec![request], vec![wire]).await?;
        Ok((replies.pop().unwrap_or_default(), hits))
    }

    /// As [`relay_to_fixed_upstream`], but relays `requests` one after another, and the upstream
    /// writes one of `wires` per request it gets, repeating the last.
    async fn relay_to_scripted_upstream(
        requests: Vec<&'static str>,
        wires: Vec<String>,
    ) -> Result<(Vec<String>, usize), String> {
        let (upstream, hits) = spawn_scripted_upstream(wires).await?;
        let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let idle = std::time::Duration::from_secs(60);
        let (port, stop) = spawn_instrumented_relay_with_retry_base(
            upstream,
            idle,
            std::time::Duration::ZERO,
            accepts,
        )
        .await?;
        let client = reqwest::Client::new();
        let mut replies = Vec::new();
        for request in requests {
            replies.push(post(&client, &format!("http://127.0.0.1:{port}"), request).await?);
        }
        let _ = stop.send(());
        Ok((replies, hits.load(std::sync::atomic::Ordering::SeqCst)))
    }

    async fn post(
        client: &reqwest::Client,
        relay: &str,
        request: &'static str,
    ) -> Result<String, String> {
        client
            .post(format!("{relay}/main/evm/1"))
            .body(request)
            .send()
            .await
            .map_err(|e| format!("send: {e}"))?
            .text()
            .await
            .map_err(|e| format!("read: {e}"))
    }

    /// Writes one of `wires` per request, repeating the last, and counts the requests.
    async fn spawn_scripted_upstream(
        wires: Vec<String>,
    ) -> Result<(url::Url, std::sync::Arc<std::sync::atomic::AtomicUsize>), String> {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind upstream: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("addr: {e}"))?;
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let got = super::read_http_request(
                    &mut stream,
                    &mut buf,
                    std::time::Duration::from_secs(5),
                )
                .await;
                if matches!(got, Ok(super::RelayReadOutcome::Request { .. })) {
                    let nth = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let wire = wires.get(nth).or_else(|| wires.last());
                    let _ = stream
                        .write_all(wire.map_or(&[][..], |w| w.as_bytes()))
                        .await;
                    let _ = stream.shutdown().await;
                }
            }
        });
        let upstream = url::Url::parse(&format!("http://{addr}")).map_err(|e| format!("{e}"))?;
        Ok((upstream, hits))
    }

    const READ: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#;
    const ANSWER: &str = r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#;

    /// Requests that must never be repeated.
    const NOT_READS: [&str; 10] = [
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x02"]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_sendTransaction","params":[{}]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_sendBundle","params":[{}]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_newFilter","params":[{}]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"custom_unknown","params":["eth_call"]}"#,
        // An escape could hide the name of a method that sends.
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":["\n"]}"#,
        r#"[{"id":1,"method":"eth_chainId"},{"id":2,"method":"eth_sendRawTransaction","params":["0x02"]}]"#,
        r#"[{"id":1,"method":"eth_chainId"},{"id":2,"method":"custom_unknown"}]"#,
        r#"{"jsonrpc":"2.0","id":1,"params":[]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":["#,
    ];

    fn complete(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// Announces [`ANSWER`], but the connection ends after half of it.
    fn cut_off() -> String {
        complete(ANSWER).replace(r#""result":"0x10"}"#, "")
    }

    #[tokio::test]
    async fn a_read_is_repeated_when_its_reply_is_cut_off() -> Result<(), String> {
        let unsized_reply = |body: &str| format!("HTTP/1.1 200 OK\r\n\r\n{body}");
        for cut in [
            cut_off(),
            unsized_reply(""),
            unsized_reply(r#"[{"jsonrpc":"2.0","id":1,"result":"0x10"}"#),
            String::from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"jso\r\n"),
        ] {
            let wires = vec![cut.clone(), complete(ANSWER)];
            let got = relay_to_scripted_upstream(vec![READ], wires).await?;
            if got != (vec![String::from(ANSWER)], 2) {
                return Err(format!("{cut:?}: {got:?}"));
            }
        }
        // Complete replies are passed on, whatever they contain.
        for body in [ANSWER, "<html>no JSON</html>", r#"{"jsonrpc":"2.0",}"#] {
            for wire in [complete(body), unsized_reply(body)] {
                let got = relay_to_fixed_upstream(READ, wire.clone()).await?;
                if got != (String::from(body), 1) {
                    return Err(format!("{wire:?}: {got:?}"));
                }
            }
        }
        // So are complete replies without a body, and compressed ones, which nobody asked for.
        let gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n";
        for wire in [
            complete(""),
            String::from("HTTP/1.1 204 No Content\r\n\r\n"),
            format!("{gzip}\r\n"),
            format!("{gzip}Content-Length: 9\r\n\r\n"),
        ] {
            let got = relay_to_fixed_upstream(READ, wire.clone()).await?;
            if got != (String::new(), 1) {
                return Err(format!("{wire:?}: {got:?}"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn only_reads_are_repeated_whatever_went_wrong() -> Result<(), String> {
        let busy = reply_with_error(-32005, "rate limit");
        for request in NOT_READS {
            for lost in [
                String::new(),
                String::from("HTTP/1.1 200 OK\r\nConte"),
                cut_off(),
                String::from("HTTP/1.1 200 OK\r\n\r\n{"),
                complete(&busy),
                String::from("HTTP/1.1 503 Busy\r\nContent-Length: 9\r\n\r\nbusy"),
            ] {
                // The reads before it leave a full allowance.
                let mut requests = vec![READ; 10];
                requests.push(request);
                let mut wires = vec![complete(ANSWER); 10];
                wires.push(lost.clone());
                let (_, hits) = relay_to_scripted_upstream(requests, wires).await?;
                if hits != 11 {
                    return Err(format!("{request} sent {} times after {lost:?}", hits - 10));
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn reads_share_an_allowance_that_only_successful_replies_refill() -> Result<(), String> {
        // Bad from the start, after one reply, and after enough replies for a full allowance.
        for (good, repeats) in [(0, 1), (1, 3), (30, 10)] {
            let mut wires = vec![complete(ANSWER); good];
            wires.push(cut_off());
            let (replies, hits) = relay_to_scripted_upstream(vec![READ; good + 40], wires).await?;
            if hits != good + 40 + repeats {
                return Err(format!("{hits} requests after {good} good replies"));
            }
            // Without a repeat left, the caller gets the empty reply that it always got.
            if replies.iter().skip(good).any(|reply| !reply.is_empty()) {
                return Err(format!("{replies:?}"));
            }
        }
        // An error reply that is cut off, or a request to slow down, refills nothing.
        let busy = reply_with_error(-32005, "rate limit");
        for (useless, attempts) in [
            (cut_off().replace("200 OK", "500 Internal Server Error"), 1),
            (
                complete(ANSWER).replace("200 OK", "500 Internal Server Error"),
                1,
            ),
            (complete(&busy), 6),
        ] {
            let mut wires = vec![useless; 12];
            wires.push(cut_off());
            let (_, hits) = relay_to_scripted_upstream(vec![READ; 32], wires).await?;
            if hits != 12 + (32 - 12 / attempts) + 1 {
                return Err(format!("{hits} requests, {attempts} per useless reply"));
            }
        }
        // Every other reply is lost, and still every read is answered.
        let wires = vec![[cut_off(), complete(ANSWER)]; 50].concat();
        let (replies, hits) = relay_to_scripted_upstream(vec![READ; 50], wires).await?;
        if hits != 100 || replies.iter().any(|reply| reply != ANSWER) {
            return Err(format!("{hits} requests: {replies:?}"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_cut_off_throttle_message_counts_as_throttling() -> Result<(), String> {
        let busy = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"rate limit"#;
        for cut in [
            format!("HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{busy}"),
            format!("HTTP/1.1 200 OK\r\n\r\n{busy}"),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{busy}\r\n",
                busy.len()
            ),
        ] {
            // Five repeats, though the allowance for cut-off replies has only one.
            let mut wires = vec![cut.clone(); 5];
            wires.push(complete(ANSWER));
            let got = relay_to_scripted_upstream(vec![READ], wires).await?;
            if got != (vec![String::from(ANSWER)], 6) {
                return Err(format!("{cut:?}: {got:?}"));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn after_a_cut_off_reply_every_repeat_draws_on_the_allowance() -> Result<(), String> {
        let busy = complete(&reply_with_error(-32005, "rate limit"));
        let unavailable = String::from("HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n");
        for failure in [String::new(), busy, unavailable] {
            // One repeat is left at the start; ten good replies leave enough for all attempts.
            for (good, attempts) in [(0, 2), (10, 6)] {
                let mut wires = vec![complete(ANSWER); good];
                wires.extend([cut_off(), failure.clone()]);
                let (_, hits) = relay_to_scripted_upstream(vec![READ; good + 1], wires).await?;
                if hits != good + attempts {
                    return Err(format!("{hits} requests, {good} good, then {failure:?}"));
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn parallel_connections_share_one_allowance() -> Result<(), String> {
        let mut wires = vec![complete(ANSWER); 10];
        wires.push(cut_off());
        let (upstream, hits) = spawn_scripted_upstream(wires).await?;
        let (relay, _stop) = super::spawn_loopback_rpc_relay(upstream)
            .await
            .map_err(|e| format!("relay: {e}"))?;
        for _ in 0..10 {
            post(&reqwest::Client::new(), &relay, READ).await?;
        }
        let mut reads = tokio::task::JoinSet::new();
        for _ in 0..20 {
            // Its own client, and so its own connection.
            let relay = relay.clone();
            reads.spawn(async move { post(&reqwest::Client::new(), &relay, READ).await });
        }
        while let Some(reply) = reads.join_next().await {
            let reply = reply.map_err(|e| format!("join: {e}"))??;
            if !reply.is_empty() {
                return Err(reply);
            }
        }
        let hits = hits.load(std::sync::atomic::Ordering::SeqCst);
        if hits != 10 + 20 + 10 {
            return Err(format!("{hits} requests"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn one_read_gets_six_attempts() -> Result<(), String> {
        // Its replies are always lost, while those of the reads around it are not.
        let mut wires = vec![complete(ANSWER); 10];
        wires.extend(vec![cut_off(); 6]);
        wires.push(complete(ANSWER));
        let (replies, hits) = relay_to_scripted_upstream(vec![READ; 12], wires).await?;
        let lost: Vec<_> = (0..12)
            .filter(|&nth| replies.get(nth).is_none_or(String::is_empty))
            .collect();
        if hits != 17 || lost != [10] {
            return Err(format!("{hits} requests: {replies:?}"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_reply_that_runs_into_the_time_limit_is_not_cut_off() -> Result<(), String> {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("addr: {e}"))?;
        let (_open, hung) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.write_all(cut_off().as_bytes()).await;
                let _ = hung.await;
            }
        });
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}"))
            .timeout(std::time::Duration::from_millis(500))
            .send()
            .await
            .map_err(|e| format!("send: {e}"))?;
        match super::read_reply(resp).await {
            (body, super::ReplyOutcome::Final) if body.is_empty() => Ok(()),
            got => Err(format!("{got:?}")),
        }
    }

    #[test]
    fn relay_retry_backoff_matches_production_schedule() {
        let schedule: Vec<u128> = (1u32..=5)
            .map(|attempt| {
                super::relay_retry_backoff(super::DEFAULT_RELAY_RETRY_BASE, attempt).as_millis()
            })
            .collect();
        assert_eq!(schedule, vec![400, 800, 1200, 1600, 2000]);
        let after_cut_offs: Vec<u128> = (1u32..=5)
            .map(|attempt| {
                super::cut_off_backoff(super::DEFAULT_RELAY_RETRY_BASE, attempt).as_millis()
            })
            .collect();
        assert_eq!(after_cut_offs, vec![0, 25, 50, 75, 100]);
        assert_eq!(
            super::relay_retry_backoff(std::time::Duration::ZERO, 5),
            std::time::Duration::ZERO
        );
    }

    #[tokio::test]
    async fn relay_repeats_throttled_reads_only() -> Result<(), String> {
        let read = r#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{}]}"#;
        let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{}]}]"#;
        let send = r#"{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x"]}"#;
        // An escape could hide the method's name, so even this read is sent only once.
        let escaped = r#"{"jsonrpc":"2.0","id":"a\tb","method":"eth_getLogs","params":[{}]}"#;
        let mixed = r#"[{"id":1,"method":"eth_chainId"},{"id":2,"method":"eth_sendRawTransaction","params":["0x"]}]"#;
        let too_large = reply_with_error(-32005, "query returned more than 10000 results");
        let throttled = reply_with_error(-32005, "rate-limit exceeded");
        let in_result = String::from(r#"{"jsonrpc":"2.0","id":1,"result":"rate limit -32005"}"#);
        // A repeated request takes six attempts and 6 s, so the cases run side by side.
        let mut cases = tokio::task::JoinSet::new();
        for (request, reply, requests) in [
            (read, too_large.clone(), 1),
            (batch, format!("[{too_large}]"), 1),
            (read, in_result, 1),
            (read, throttled.clone(), 6),
            (batch, format!("[{throttled}]"), 6),
            (send, throttled.clone(), 1),
            (escaped, throttled.clone(), 1),
            (mixed, format!("[{throttled}]"), 1),
        ] {
            cases.spawn(async move {
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let got = relay_to_fixed_upstream(request, wire).await?;
                if got == (String::from(reply.as_str()), requests) {
                    Ok(())
                } else {
                    Err(format!(
                        "{request} answered {reply}: {got:?}, want {requests} requests"
                    ))
                }
            });
        }
        // Connections lost before or inside the headers keep their retry; broadcasts have none.
        for (request, wire, requests) in [
            (read, "", 6),
            (read, "HTTP/1.1 200 OK\r\nConte", 6),
            (send, "", 1),
            (mixed, "HTTP/1.1 200 OK\r\nConte", 1),
        ] {
            cases.spawn(async move {
                let (body, seen) = relay_to_fixed_upstream(request, String::from(wire)).await?;
                if seen == requests && body.contains("upstream RPC transport error") {
                    Ok(())
                } else {
                    Err(format!(
                        "{request} after {wire:?}: {body} x{seen}, want {requests}"
                    ))
                }
            });
        }
        while let Some(joined) = cases.join_next().await {
            joined.map_err(|e| format!("join: {e}"))??;
        }
        Ok(())
    }

    fn large_reply_fixture() -> (Vec<u8>, Vec<u8>) {
        // The body alone fits the retention limit, but the combined response does not.
        let body: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(super::MAX_PERSISTENT_BUF_CAPACITY)
            .collect();
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(&body);
        (body, wire)
    }

    #[tokio::test]
    async fn short_writes_preserve_large_and_small_replies() -> std::io::Result<()> {
        use tokio::io::AsyncReadExt as _;

        // Even the headers need multiple writes.
        let (mut writer, mut reader) = tokio::io::duplex(31);
        let (body, mut expected) = large_reply_fixture();
        expected.extend_from_slice(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let send = async move {
            let mut buf = Vec::with_capacity(4096);
            let initial_capacity = buf.capacity();
            write_combined_http_response(&mut writer, &mut buf, 200, "OK", "keep-alive", &body)
                .await?;
            if buf.capacity() != initial_capacity {
                return Err(std::io::Error::other("large reply grew the write buffer"));
            }
            write_combined_http_response(&mut writer, &mut buf, 400, "Bad Request", "close", b"{}")
                .await
        };
        let mut observed = Vec::new();
        tokio::try_join!(send, reader.read_to_end(&mut observed))?;
        if observed != expected {
            return Err(std::io::Error::other("response bytes or framing changed"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn dropped_reader_propagates_header_and_body_write_errors() -> std::io::Result<()> {
        use tokio::io::AsyncReadExt as _;

        let (body, expected) = large_reply_fixture();
        // Disconnect partway through the header, then partway through the body.
        for len in [31, 128] {
            let (mut writer, mut reader) = tokio::io::duplex(len);
            let mut buf = Vec::new();
            let bytes = &body;
            let send = async move {
                write_combined_http_response(&mut writer, &mut buf, 200, "OK", "keep-alive", bytes)
                    .await
            };
            let receive = async move {
                let mut prefix = vec![0; len];
                reader.read_exact(&mut prefix).await?;
                Ok::<_, std::io::Error>(prefix)
            };
            let (written, read) = tokio::join!(send, receive);
            if !expected.starts_with(&read?) {
                return Err(std::io::Error::other("incorrect bytes before disconnect"));
            }
            if written.err().map(|err| err.kind()) != Some(std::io::ErrorKind::BrokenPipe) {
                return Err(std::io::Error::other("expected a broken pipe"));
            }
        }
        Ok(())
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

    #[test]
    fn swar_rate_limit_prescan_matches_parsed_reference_across_boundaries_and_escapes()
    -> Result<(), String> {
        let u_esc = concat!("\\", "u");
        let escaped_error_key = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"{u_esc}0065rror\":{{\"code\":-32005,\"message\":\"Limit exceeded\"}}}}"
        );
        let escaped_rate_msg = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{{\"code\":-32029,\"message\":\"{u_esc}0052ate limit exceeded\"}}}}"
        );
        let sci_notation_code =
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-3.2005e4,"message":"Limit exceeded"}}"#;
        let sci_notation_non_rpc = r#"{"foo":-3.2005e4}"#;
        let upper_html = "<html><body>429 TOO MANY REQUESTS</body></html>";
        let mixed_case_plain = "Upstream RaTe-LiMiT hit";
        let req_limit_plain = "50/s ReQuEsT LiMiT ReAcHeD";
        let clean_hex_result = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x{}\"}}",
            "deadbeef".repeat(256)
        );
        let result_with_rate_text =
            r#"{"jsonrpc":"2.0","id":1,"result":"rate limit -32005 error"}"#;
        let non_utf8_throttled: Vec<u8> =
            [[0xFFu8, 0xFE, 0xF2, 0x80].as_slice(), b"rate limit"].concat();
        let non_utf8_clean: Vec<u8> = [
            [0xFFu8, 0xFE, 0xF2, 0x80, 0xD2, 0xAD, 0xDC].as_slice(),
            b"clean",
        ]
        .concat();

        let corpus: Vec<&[u8]> = vec![
            b"",
            b"r",
            b"-",
            b"\\",
            b"\"error\"",
            b"-32005",
            escaped_error_key.as_bytes(),
            escaped_rate_msg.as_bytes(),
            sci_notation_code.as_bytes(),
            sci_notation_non_rpc.as_bytes(),
            upper_html.as_bytes(),
            mixed_case_plain.as_bytes(),
            req_limit_plain.as_bytes(),
            clean_hex_result.as_bytes(),
            result_with_rate_text.as_bytes(),
            non_utf8_throttled.as_slice(),
            non_utf8_clean.as_slice(),
        ];

        // Verify exact parity across every single chunk alignment offset 0..=40 (covering 8B & 32B boundaries).
        for sample in &corpus {
            let expected_base = super::body_looks_like_rate_limit_parsed(sample);
            let actual_base = super::body_looks_like_rate_limit(sample);
            if actual_base != expected_base {
                return Err(format!(
                    "rate-limit parity mismatch on unpadded sample: got={actual_base} want={expected_base}"
                ));
            }
            for pad in 0..=40usize {
                let mut padded = vec![b' '; pad];
                padded.extend_from_slice(sample);
                let expected = super::body_looks_like_rate_limit_parsed(&padded);
                let actual = super::body_looks_like_rate_limit(&padded);
                if actual != expected {
                    return Err(format!(
                        "rate-limit parity mismatch at pad={pad}: got={actual} want={expected}"
                    ));
                }
            }
        }

        // Clean hex JSON-RPC success response must stay strictly on the zero-parse SWAR fast path!
        if super::body_might_contain_rate_limit(clean_hex_result.as_bytes()) {
            return Err(String::from(
                "clean hex JSON-RPC result unexpectedly triggered serde_json fallback",
            ));
        }
        Ok(())
    }

    #[test]
    fn only_known_reads_may_be_repeated() {
        // Every method that hpm reads with through the relay. The exception, `eth_createAccessList`,
        // is not on the list of hpm-rpc: simulations use it as a hint and do without.
        for method in [
            "eth_blockNumber",
            "eth_call",
            "eth_chainId",
            "eth_feeHistory",
            "eth_getBalance",
            "eth_getBlockByHash",
            "eth_getBlockByNumber",
            "eth_getCode",
            "eth_getLogs",
            "eth_getStorageAt",
            "eth_getTransactionCount",
            "eth_getTransactionReceipt",
            "eth_maxPriorityFeePerGas",
        ] {
            let call = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
            assert!(super::is_read_only(call.as_bytes()), "{method}");
            let batch = format!(" [{call},{READ}]");
            assert!(super::is_read_only(batch.as_bytes()), "{method} in a batch");
        }
        for request in NOT_READS.map(str::as_bytes).into_iter().chain([
            &b""[..],
            b"[",
            b"\xFF",
            br#"{"id":1}"#,
            br#"{"id":1,"method":7}"#,
            br#"{"id":1,"method":"eth_call","method":"eth_sendRawTransaction"}"#,
        ]) {
            assert!(
                !super::is_read_only(request),
                "{}",
                String::from_utf8_lossy(request)
            );
        }
    }
}
