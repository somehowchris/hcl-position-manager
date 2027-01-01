//! Strictly RPC-only (`ADR-001`) HTTP/1.1 + SSE client for self-hosted
//! `hpm serve` (`crates/hpm-api`) and optional local `eRPC` JSON-RPC nonce checks (`P0-01`, `P0-02`,
//! `P0-06`, `P0-07`, `P0-08`).
//!
//! Architectural guarantees:
//! - Talks **ONLY** to the operator-configured `hpm serve` base URL (and optional `HPM_ERPC_URL`).
//!   Zero third-party indexers, analytics, or external simulation APIs (`ADR-001`).
//! - Zero private keys, zero seeds, zero signing dependencies (`INV-CLI-06`).
//! - Zero `unsafe`, zero `dyn`, zero non-test `unwrap`/`expect`/`panic!`/`as`, zero `indexing_slicing`.
//! - Every blocking socket operation is executed off the UI thread inside `tokio::task::spawn_blocking`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hpm_app_core::engine::{
    HistoryPointInput, HistoryQueryResultPayload, LiveFleetRowInput, LiveSnapshotPayload,
    SimulationResultPayload,
};
use hpm_app_core::signing_journal::{
    AccountNonceObservation, NonceObservation, SafeExecutionLog, VerifiedUnsignedExecution,
    WalletFeedback,
};
use hpm_app_core::{
    BridgeSagaRecord, BridgeSagaState, GuardCheckView, HazardItem, SimulationCertificateMeta,
    StatusTone, Wave1ResimReceipt, abbreviate_hex_id, is_valid_canonical_b256_hex,
    is_valid_evm_address,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Environment variable providing an optional `X-HPM-Session` bearer token for `hpm serve`.
pub const HPM_SESSION_TOKEN_ENV: &str = "HPM_SESSION_TOKEN";

/// Environment variable providing an optional self-hosted `eRPC` base URL for on-chain nonce queries.
pub const HPM_ERPC_URL_ENV: &str = "HPM_ERPC_URL";

/// Initial bounded exponential backoff delay (ms) before reconnecting a dropped SSE stream.
pub const SSE_RECONNECT_INITIAL_BACKOFF_MS: u64 = 250;

/// Maximum bounded exponential backoff delay (ms) between SSE stream reconnect attempts.
pub const SSE_RECONNECT_MAX_BACKOFF_MS: u64 = 10_000;

/// Maximum silent gap permitted between server bytes on an open `GET /v1/events` SSE stream
/// before dropping and reconnecting with `Last-Event-ID` (unbounded total lifetime while active).
pub const SSE_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// Upper bound on any HTTP response body read from local `hpm serve` (`8 MiB`).
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const LONG_READ_TIMEOUT: Duration = Duration::from_secs(90);
#[cfg(test)]
const SSE_READ_TIMEOUT: Duration = Duration::from_millis(1_500);
const SSE_STREAM_POLL_TIMEOUT: Duration = Duration::from_millis(250);
const POOL_IDLE_TTL: Duration = Duration::from_secs(55);
const POOL_MAX_IDLE_PER_HOST: usize = 4;

struct PooledConn {
    reader: BufReader<TcpStream>,
    last_used: Instant,
}

type ConnPoolMap = HashMap<(String, u16), Vec<PooledConn>>;

static HTTP_POOL: LazyLock<Mutex<ConnPoolMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn checkout_pooled_conn(url: &ParsedHttpUrl) -> Option<BufReader<TcpStream>> {
    let key = (url.socket_host().to_owned(), url.port);
    let mut guard = HTTP_POOL.lock();
    let bucket = guard.get_mut(&key)?;
    while let Some(conn) = bucket.pop() {
        if conn.last_used.elapsed() < POOL_IDLE_TTL {
            return Some(conn.reader);
        }
    }
    None
}

fn checkin_pooled_conn(url: &ParsedHttpUrl, reader: BufReader<TcpStream>) {
    let key = (url.socket_host().to_owned(), url.port);
    let mut guard = HTTP_POOL.lock();
    let bucket = guard.entry(key).or_default();
    bucket.retain(|c| c.last_used.elapsed() < POOL_IDLE_TTL);
    if bucket.len() < POOL_MAX_IDLE_PER_HOST {
        bucket.push(PooledConn {
            reader,
            last_used: Instant::now(),
        });
    }
}

/// Lifecycle signals emitted by the persistent streaming `GET /v1/events` SSE subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SseStreamSignal {
    /// Connected (or reconnected) to self-hosted `hpm serve`'s `GET /v1/events`.
    Connected,
    /// A single parsed SSE event frame arrived immediately from the open stream.
    Event(SseParsedEvent),
    /// The SSE stream dropped or failed to connect; client will reconnect after `backoff_ms`.
    Disconnected {
        /// Human-readable transport/protocol reason.
        reason: String,
        /// Bounded exponential backoff delay before the next reconnect attempt.
        backoff_ms: u64,
    },
}

#[derive(Debug, Default)]
struct SseStop {
    requested: AtomicBool,
    // Do not keep a failed socket alive during reconnect backoff.
    stream: Mutex<Weak<TcpStream>>,
}

/// RAII cancellation handle shutting down a persistent SSE stream worker thread on drop.
#[derive(Debug)]
pub struct SseStreamStopHandle {
    stop: Arc<SseStop>,
    worker: Option<std::thread::Thread>,
}

impl Drop for SseStreamStopHandle {
    fn drop(&mut self) {
        self.stop.requested.store(true, Ordering::Release);
        let active = self.stop.stream.lock().upgrade();
        if let Some(stream) = active {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(worker) = &self.worker {
            worker.unpark();
        }
    }
}

/// Typed error emitted by the self-hosted `hpm serve` HTTP/SSE client.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BackendError {
    /// Configured backend URL is empty, unsupported, or contains invalid characters.
    #[error("invalid hpm serve URL `{url}`: {reason}")]
    InvalidUrl {
        /// Supplied base URL.
        url: String,
        /// Validation explanation.
        reason: String,
    },
    /// TCP connection or socket I/O error talking to self-hosted `hpm serve`.
    #[error("unable to reach local hpm serve at {endpoint}: {detail}")]
    Transport {
        /// Target `host:port`.
        endpoint: String,
        /// OS socket error detail.
        detail: String,
    },
    /// Non-2xx HTTP response returned by `hpm serve`.
    #[error("hpm serve returned HTTP {status} on {path}: {detail}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Request path.
        path: String,
        /// Sanitized response detail / RFC 9457 message.
        detail: String,
    },
    /// Malformed HTTP framing or JSON response payload.
    #[error("invalid response from hpm serve on {path}: {detail}")]
    Protocol {
        /// Request path.
        path: String,
        /// Parser failure description.
        detail: String,
    },
}

/// Parsed `http://host[:port][/base_path]` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    /// Target host or loopback IP.
    pub host: String,
    /// Target TCP port.
    pub port: u16,
    /// Optional base path prefix (either empty or starting with `/` without trailing `/`).
    pub base_path: String,
}

impl ParsedHttpUrl {
    /// Parse a self-hosted `http://...` URL strictly, rejecting CR/LF injection and unsupported schemes.
    pub fn parse(raw: &str) -> Result<Self, BackendError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BackendError::InvalidUrl {
                url: raw.to_owned(),
                reason: "URL must not be empty".to_owned(),
            });
        }
        if trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(BackendError::InvalidUrl {
                url: raw.to_owned(),
                reason: "URL contains control characters".to_owned(),
            });
        }
        let Some(rest) = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("HTTP://"))
        else {
            return Err(BackendError::InvalidUrl {
                url: raw.to_owned(),
                reason: "only plain local/self-hosted http:// URLs are supported without TLS proxy"
                    .to_owned(),
            });
        };
        let (authority, path_part) = match rest.split_once('/') {
            Some((auth, p)) => (auth, format!("/{}", p.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        let base_path = if path_part == "/" {
            String::new()
        } else {
            path_part
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(BackendError::InvalidUrl {
                url: raw.to_owned(),
                reason: "missing host or unsupported userinfo in authority".to_owned(),
            });
        }

        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let Some((ipv6_host, suffix)) = after_bracket.split_once(']') else {
                return Err(BackendError::InvalidUrl {
                    url: raw.to_owned(),
                    reason: "unterminated IPv6 host bracket".to_owned(),
                });
            };
            let port = if let Some(port_str) = suffix.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .map_err(|_| BackendError::InvalidUrl {
                        url: raw.to_owned(),
                        reason: format!("invalid port `{port_str}`"),
                    })?
            } else if suffix.is_empty() {
                80
            } else {
                return Err(BackendError::InvalidUrl {
                    url: raw.to_owned(),
                    reason: "unexpected characters after IPv6 host".to_owned(),
                });
            };
            (format!("[{ipv6_host}]"), port)
        } else if let Some((h, port_str)) = authority.rsplit_once(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| BackendError::InvalidUrl {
                    url: raw.to_owned(),
                    reason: format!("invalid port `{port_str}`"),
                })?;
            (h.to_owned(), port)
        } else {
            (authority.to_owned(), 80)
        };

        if host.trim().is_empty() {
            return Err(BackendError::InvalidUrl {
                url: raw.to_owned(),
                reason: "host must not be empty".to_owned(),
            });
        }
        Ok(Self {
            host,
            port,
            base_path,
        })
    }

    fn socket_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    fn host_header(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn endpoint_display(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    fn full_path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{}", self.base_path, suffix)
        }
    }
}

/// Summary returned by `GET /healthz`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendHealthInfo {
    /// Service name (`"hpm-api"`).
    pub service: String,
    /// Schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Server uptime in seconds.
    pub uptime_secs: u64,
    /// Local host observation Unix ms.
    pub observed_unix_ms: u64,
}

/// Keep the portfolio identity local to the desktop transport and store.
#[derive(Clone)]
pub struct FetchedLiveSnapshot {
    /// Top-level portfolio owner, independent of address casing and position IDs.
    pub owner: Option<[u8; 20]>,
    /// Bounds on when the server chose a complete configured list, including an empty one.
    pub saga_read: Option<std::ops::Range<Instant>>,
    /// Unmodified input for `AppCommand::HydrateLiveSnapshot`.
    pub payload: LiveSnapshotPayload,
}

impl std::fmt::Debug for FetchedLiveSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchedLiveSnapshot")
            .field("block_number", &self.payload.block_number)
            .field("row_count", &self.payload.fleet_rows.len())
            .finish_non_exhaustive()
    }
}

/// Arbitrary-wallet history query result plus canonical CSV/JSON exports bound to `completed_address`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedHistoryBundle {
    /// Core `AppCommand::HistoryQueryCompleted` payload.
    pub payload: HistoryQueryResultPayload,
    /// Deterministic RFC 4180 CSV reconciliation export bound strictly to `payload.address`.
    pub reconciliation_csv: String,
    /// Canonical JSON reconciliation export bound strictly to `payload.address`.
    pub reconciliation_json: String,
}

/// Parsed Server-Sent Event received from `GET /v1/events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseParsedEvent {
    /// Optional resumable `id:` cursor (`Last-Event-ID`).
    pub id: Option<String>,
    /// Event type (`"heartbeat"`, `"stream.resync_required"`, `"block.head"`, etc.).
    pub event: String,
    /// Raw JSON or text payload from `data:` line(s).
    pub data: String,
}

/// Result of one bounded SSE poll step on `GET /v1/events`.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsePollResult {
    /// Parsed events delivered during this poll window.
    pub events: Vec<SseParsedEvent>,
    /// Most recent `Last-Event-ID` cursor seen.
    pub last_event_id: Option<String>,
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    /// Successful attempt only, from sending the request to receiving the status line.
    request_to_status: std::ops::Range<Instant>,
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS)
}

fn session_token_from_env() -> Option<String> {
    std::env::var(HPM_SESSION_TOKEN_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b == b'\r' || b == b'\n'))
}

fn connect_stream(url: &ParsedHttpUrl, read_timeout: Duration) -> Result<TcpStream, BackendError> {
    let endpoint = url.endpoint_display();
    let addrs: Vec<_> = (url.socket_host(), url.port)
        .to_socket_addrs()
        .map_err(|err| BackendError::Transport {
            endpoint: endpoint.clone(),
            detail: err.to_string(),
        })?
        .collect();
    let Some(first_addr) = addrs.first().copied() else {
        return Err(BackendError::Transport {
            endpoint,
            detail: "DNS resolution returned zero addresses".to_owned(),
        });
    };

    let mut last_err: Option<std::io::Error> = None;
    let mut connected: Option<TcpStream> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }
    let Some(stream) = connected else {
        let detail = last_err.map_or_else(
            || format!("connection failed to {first_addr}"),
            |e| e.to_string(),
        );
        return Err(BackendError::Transport { endpoint, detail });
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

enum HttpAttemptError {
    RetryableStale(BackendError),
    Fatal(BackendError),
}

impl HttpAttemptError {
    fn into_backend(self) -> BackendError {
        match self {
            Self::RetryableStale(e) | Self::Fatal(e) => e,
        }
    }
}

fn is_stale_socket_io(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    )
}

fn send_http_once(
    reader: &mut BufReader<TcpStream>,
    url: &ParsedHttpUrl,
    req_headers: &[u8],
    accept_gzip: bool,
    body_json: Option<&[u8]>,
    full_path: &str,
    read_timeout: Duration,
) -> Result<(HttpResponse, bool), HttpAttemptError> {
    let endpoint = url.endpoint_display();
    let _ = reader.get_ref().set_read_timeout(Some(read_timeout));
    let _ = reader.get_ref().set_write_timeout(Some(WRITE_TIMEOUT));

    let sent = Instant::now();
    if let Err(err) = reader.get_mut().write_all(req_headers) {
        let be = BackendError::Transport {
            endpoint,
            detail: err.to_string(),
        };
        return Err(if is_stale_socket_io(&err) {
            HttpAttemptError::RetryableStale(be)
        } else {
            HttpAttemptError::Fatal(be)
        });
    }
    if let Some(body) = body_json
        && let Err(err) = reader.get_mut().write_all(body)
    {
        let be = BackendError::Transport {
            endpoint,
            detail: err.to_string(),
        };
        return Err(if is_stale_socket_io(&err) {
            HttpAttemptError::RetryableStale(be)
        } else {
            HttpAttemptError::Fatal(be)
        });
    }
    let _ = reader.get_mut().flush();

    let mut status_line = String::new();
    let n = match reader.read_line(&mut status_line) {
        Ok(n) => n,
        Err(err) => {
            let be = BackendError::Transport {
                endpoint,
                detail: err.to_string(),
            };
            return Err(if is_stale_socket_io(&err) {
                HttpAttemptError::RetryableStale(be)
            } else {
                HttpAttemptError::Fatal(be)
            });
        }
    };
    if n == 0 {
        return Err(HttpAttemptError::RetryableStale(BackendError::Protocol {
            path: full_path.to_owned(),
            detail: "connection closed before HTTP status line".to_owned(),
        }));
    }
    let request_to_status = sent..Instant::now();
    let status = parse_status_code(&status_line).ok_or_else(|| {
        HttpAttemptError::Fatal(BackendError::Protocol {
            path: full_path.to_owned(),
            detail: format!("malformed HTTP status line `{}`", status_line.trim()),
        })
    })?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = false;
    let mut gzip = None;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).map_err(|err| {
            HttpAttemptError::Fatal(BackendError::Transport {
                endpoint: endpoint.clone(),
                detail: err.to_string(),
            })
        })?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let v = val.trim();
            if lower == "content-length" {
                content_length = v.parse::<usize>().ok();
            } else if lower == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if lower == "connection" && v.to_ascii_lowercase().contains("close") {
                server_close = true;
            } else if accept_gzip && lower == "content-encoding" {
                let compressed = v.eq_ignore_ascii_case("gzip");
                if gzip.is_some() || !(compressed || v.eq_ignore_ascii_case("identity")) {
                    return Err(HttpAttemptError::Fatal(BackendError::Protocol {
                        path: full_path.to_owned(),
                        detail: "unsupported or repeated Content-Encoding".to_owned(),
                    }));
                }
                gzip = Some(compressed);
            }
        }
    }
    let gzip = gzip.unwrap_or(false);

    let (body, framed) = if is_chunked {
        let b = read_chunked_body(reader, full_path).map_err(HttpAttemptError::Fatal)?;
        (b, true)
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE_BYTES {
            return Err(HttpAttemptError::Fatal(BackendError::Protocol {
                path: full_path.to_owned(),
                detail: format!("response exceeds {MAX_RESPONSE_BYTES} byte limit"),
            }));
        }
        let mut buf = vec![0_u8; len];
        reader.read_exact(&mut buf).map_err(|err| {
            HttpAttemptError::Fatal(BackendError::Transport {
                endpoint,
                detail: err.to_string(),
            })
        })?;
        (buf, true)
    } else if status == 204 || status == 304 {
        (Vec::new(), true)
    } else {
        let mut buf = Vec::new();
        // Check for trailing bytes even if a complete gzip member exactly fills the limit.
        let limit = MAX_RESPONSE_BYTES + usize::from(gzip);
        let mut limited = reader.take(u64::try_from(limit).unwrap_or(u64::MAX));
        limited.read_to_end(&mut buf).map_err(|err| {
            HttpAttemptError::Fatal(BackendError::Transport {
                endpoint,
                detail: err.to_string(),
            })
        })?;
        (buf, false)
    };

    // Decode only after HTTP framing and before allowing the socket back into the pool.
    let body = if gzip && status != 204 && status != 304 {
        decode_gzip(&body, full_path).map_err(HttpAttemptError::Fatal)?
    } else {
        body
    };
    Ok((
        HttpResponse {
            status,
            body,
            request_to_status,
        },
        framed && !server_close,
    ))
}

/// Keep both the wire and decoded response within the same budget. Reading
/// through EOF also validates the trailers of all concatenated gzip members.
fn decode_gzip(body: &[u8], path: &str) -> Result<Vec<u8>, BackendError> {
    let too_large = || BackendError::Protocol {
        path: path.to_owned(),
        detail: format!("response exceeds {MAX_RESPONSE_BYTES} byte limit"),
    };
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(too_large());
    }
    let mut decoded = Vec::new();
    flate2::bufread::MultiGzDecoder::new(body)
        .take(u64::try_from(MAX_RESPONSE_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut decoded)
        .map_err(|err| BackendError::Protocol {
            path: path.to_owned(),
            detail: format!("invalid gzip response: {err}"),
        })?;
    if decoded.len() > MAX_RESPONSE_BYTES {
        return Err(too_large());
    }
    Ok(decoded)
}

fn http_request(
    url: &ParsedHttpUrl,
    method: &str,
    path_suffix: &str,
    body_json: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> Result<HttpResponse, BackendError> {
    http_request_with_timeout(
        url,
        method,
        path_suffix,
        body_json,
        extra_headers,
        READ_TIMEOUT,
    )
}

fn http_request_with_timeout(
    url: &ParsedHttpUrl,
    method: &str,
    path_suffix: &str,
    body_json: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
) -> Result<HttpResponse, BackendError> {
    http_request_interruptible(
        url,
        method,
        path_suffix,
        body_json,
        extra_headers,
        read_timeout,
        None,
    )
}

// Each History worker owns its own registration. Clear it before returning any
// connection to the pool so a late abort cannot disrupt a subsequent request.
#[derive(Default)]
enum HistorySocket {
    #[default]
    Idle,
    Reading(TcpStream),
    Cancelled,
}

#[derive(Default)]
struct CancelHistory(Arc<Mutex<HistorySocket>>);

impl Drop for CancelHistory {
    fn drop(&mut self) {
        let old = std::mem::replace(&mut *self.0.lock(), HistorySocket::Cancelled);
        if let HistorySocket::Reading(socket) = old {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn http_request_interruptible(
    url: &ParsedHttpUrl,
    method: &str,
    path_suffix: &str,
    body_json: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
    history: Option<&Mutex<HistorySocket>>,
) -> Result<HttpResponse, BackendError> {
    let full_path = url.full_path(path_suffix);

    let mut req = String::with_capacity(256);
    let _ = write!(req, "{method} {full_path} HTTP/1.1\r\n");
    let _ = write!(req, "Host: {}\r\n", url.host_header());
    req.push_str("User-Agent: hpm-desktop/0.1.0\r\n");
    req.push_str("Accept: application/json\r\n");
    req.push_str("Connection: keep-alive\r\n");
    // Self-hosted proxies can compress large position trees. Plain servers
    // still return the same JSON. Keep all other endpoints unchanged.
    let accept_gzip = method == "GET" && path_suffix == "/v1/positions";
    if accept_gzip {
        req.push_str("Accept-Encoding: gzip\r\n");
    }
    if let Some(tok) = session_token_from_env() {
        let _ = write!(req, "X-HPM-Session: {tok}\r\n");
    }
    for (k, v) in extra_headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if let Some(body) = body_json {
        req.push_str("Content-Type: application/json\r\n");
        let _ = write!(req, "Content-Length: {}\r\n", body.len());
    }
    req.push_str("\r\n");

    let cancelled = || BackendError::Transport {
        endpoint: url.endpoint_display(),
        detail: "history request cancelled".to_owned(),
    };
    let send = |reader: &mut BufReader<TcpStream>| {
        if let Some(slot) = history {
            let mut socket = slot.lock();
            if matches!(*socket, HistorySocket::Cancelled) {
                return Err(HttpAttemptError::Fatal(cancelled()));
            }
            // Cloning only duplicates the OS handle. If unavailable, keep the
            // existing read timeout and still discard the cancelled result.
            if let Ok(handle) = reader.get_ref().try_clone() {
                *socket = HistorySocket::Reading(handle);
            }
        }
        let response = send_http_once(
            reader,
            url,
            req.as_bytes(),
            accept_gzip,
            body_json,
            &full_path,
            read_timeout,
        );
        if let Some(slot) = history {
            let mut socket = slot.lock();
            if matches!(*socket, HistorySocket::Cancelled) {
                // A local shutdown is neither a complete response nor a stale
                // keep-alive socket to retry.
                return Err(HttpAttemptError::Fatal(cancelled()));
            }
            *socket = HistorySocket::Idle;
        }
        response
    };

    // 1. Try reusing a warm keep-alive socket from the per-host pool (transparently retrying once
    //    on a fresh connection if the idle socket was closed by the peer before status line).
    if let Some(mut pooled_reader) = checkout_pooled_conn(url) {
        match send(&mut pooled_reader) {
            Ok((resp, can_reuse)) => {
                if can_reuse {
                    checkin_pooled_conn(url, pooled_reader);
                }
                return Ok(resp);
            }
            Err(HttpAttemptError::RetryableStale(_)) => {
                // Idle connection closed by peer; fall through to open a fresh connection once.
            }
            Err(HttpAttemptError::Fatal(err)) => return Err(err),
        }
    }

    // 2. Open a fresh TCP connection and return it to the pool when response framing allows reuse.
    if history.is_some_and(|slot| matches!(*slot.lock(), HistorySocket::Cancelled)) {
        return Err(cancelled());
    }
    let stream = connect_stream(url, read_timeout)?;
    let mut reader = BufReader::new(stream);
    match send(&mut reader) {
        Ok((resp, can_reuse)) => {
            if can_reuse {
                checkin_pooled_conn(url, reader);
            }
            Ok(resp)
        }
        Err(err) => Err(err.into_backend()),
    }
}

fn parse_status_code(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn read_chunked_body<R: BufRead>(reader: &mut R, path: &str) -> Result<Vec<u8>, BackendError> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|err| BackendError::Protocol {
                path: path.to_owned(),
                detail: format!("chunk header read failed: {err}"),
            })?;
        if n == 0 {
            break;
        }
        let hex_part = line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| BackendError::Protocol {
                path: path.to_owned(),
                detail: format!("invalid chunk size `{hex_part}`"),
            })?;
        if chunk_len == 0 {
            // Drain trailing headers & final CRLF cleanly so keep-alive framing stays aligned.
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if line == "\r\n" || line == "\n" => break,
                    Ok(_) => {}
                }
            }
            break;
        }
        let start = out.len();
        let end = start.saturating_add(chunk_len);
        if end > MAX_RESPONSE_BYTES {
            return Err(BackendError::Protocol {
                path: path.to_owned(),
                detail: format!("chunked response exceeds {MAX_RESPONSE_BYTES} byte limit"),
            });
        }
        out.resize(end, 0);
        let (_, chunk) = out.split_at_mut(start);
        reader
            .read_exact(chunk)
            .map_err(|err| BackendError::Protocol {
                path: path.to_owned(),
                detail: format!("chunk body read failed: {err}"),
            })?;
        line.clear();
        let _ = reader.read_line(&mut line);
    }
    Ok(out)
}

fn extract_error_detail(body: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(detail) = val.get("detail").and_then(serde_json::Value::as_str) {
            return detail.to_owned();
        }
        if let Some(title) = val.get("title").and_then(serde_json::Value::as_str) {
            return title.to_owned();
        }
        if let Some(err) = val.get("error").and_then(serde_json::Value::as_str) {
            return err.to_owned();
        }
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "empty error body".to_owned()
    } else {
        trimmed.chars().take(240).collect()
    }
}

fn ensure_success(resp: &HttpResponse, path: &str) -> Result<(), BackendError> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    let detail = if resp.status == 401 || resp.status == 403 {
        format!(
            "{} (set HPM_SESSION_TOKEN to match hpm serve X-HPM-Session)",
            extract_error_detail(&resp.body)
        )
    } else {
        extract_error_detail(&resp.body)
    };
    Err(BackendError::HttpStatus {
        status: resp.status,
        path: path.to_owned(),
        detail,
    })
}

// ============================================================================
// Wire DTO Mirrors (matching crates/hpm-api/src/dto.rs 1:1)
// ============================================================================

#[derive(Deserialize)]
struct HealthzWire {
    #[serde(default)]
    service: String,
    #[serde(default)]
    schema_version: String,
    #[serde(default)]
    uptime_secs: u64,
}

#[derive(Deserialize)]
struct BlockRefWire {
    #[serde(default)]
    chain: String,
    #[serde(default)]
    chain_id: u64,
    #[serde(default)]
    number: u64,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    timestamp: u64,
}

#[derive(Deserialize, Default)]
#[expect(
    clippy::struct_field_names,
    reason = "matches canonical hpm-api OpenAPI JSON field names verbatim"
)]
struct FrictionWire {
    #[serde(default)]
    slippage_base: String,
    #[serde(default)]
    protocol_exit_fees_base: String,
    #[serde(default)]
    gas_cost_base: String,
    #[serde(default)]
    unexplained_leak_base: String,
}

#[derive(Deserialize, Default)]
struct DualValuationWire {
    #[serde(default)]
    onchain_mark_base: Option<String>,
    #[serde(default)]
    swap_realizable_base: Option<String>,
    #[serde(default)]
    joint_realizable_base: Option<String>,
    #[serde(default)]
    inefficiency_gap_bps: Option<u32>,
    #[serde(default)]
    friction_breakdown: FrictionWire,
    #[serde(default)]
    status: String,
}

#[derive(Deserialize)]
struct PositionNodeWire {
    position_id: String,
    label: String,
    chain: String,
    protocol: String,
    #[serde(default)]
    is_look_through_only: bool,
    #[serde(default)]
    dual_valuation: DualValuationWire,
    #[serde(default)]
    health_factor_bps: Option<u32>,
    #[serde(default)]
    risk_flags: Vec<String>,
    #[serde(default)]
    children: Vec<Self>,
}

#[derive(Deserialize)]
struct PortfolioSnapshotWire {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    block_refs: Vec<BlockRefWire>,
    #[serde(default)]
    observed_unix_ms: u64,
    #[serde(default)]
    positions: Vec<PositionNodeWire>,
}

impl PortfolioSnapshotWire {
    fn owner_address(&self) -> Option<[u8; 20]> {
        parse_address(self.owner.as_deref()?)
    }
}

fn parse_address(value: &str) -> Option<[u8; 20]> {
    let value = value.trim();
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    hex::FromHex::from_hex(digits).ok()
}

#[derive(Deserialize)]
struct SagaRecordWire<'a> {
    saga_id: String,
    #[serde(borrow)]
    sender: Option<&'a str>,
    #[serde(borrow)]
    recipient: Option<&'a str>,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    src_chain: String,
    #[serde(default)]
    dst_chain: String,
    #[serde(default)]
    amount_in_raw: String,
    #[serde(default)]
    verified_delivered_amount_raw: Option<String>,
    #[serde(default)]
    source_tx_hash: Option<String>,
    #[serde(default)]
    dst_block_number: Option<u64>,
    #[serde(default)]
    dst_block_hash: Option<String>,
}

#[derive(Deserialize)]
struct SagaListWire<'a> {
    store_configured: bool,
    #[serde(borrow)]
    sagas: Vec<SagaRecordWire<'a>>,
}

/// Only a complete response from a configured store can assert that no sagas remain.
/// Serde also accepts positional arrays for structs, so require the API's named fields.
fn parse_saga_list(
    status: u16,
    body: &[u8],
    owner: Option<[u8; 20]>,
) -> Option<Vec<BridgeSagaRecord>> {
    if status != 200 || !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let mut list = serde_json::from_slice::<SagaListWire<'_>>(body).ok()?;
    if !list.store_configured {
        return None;
    }
    if list.sagas.is_empty() {
        return Some(Vec::new());
    }
    // The service lists the entire store. Its default zero-address portfolio
    // is unscoped. For a named wallet require evidence of participation.
    let owner = owner?;
    if owner != [0; 20] {
        list.sagas.retain(|saga| {
            saga.sender.and_then(parse_address) == Some(owner)
                || saga.recipient.and_then(parse_address) == Some(owner)
        });
        // Filtering a different wallet's list does not prove settlement.
        if list.sagas.is_empty() {
            return None;
        }
    }
    Some(list.sagas.into_iter().map(convert_saga_wire).collect())
}

#[derive(Serialize)]
struct SimulateReqWire<'a> {
    source: &'a str,
    path: &'a str,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SimCertWire {
    execution_id: String,
    approval_digest: String,
    block_ref: SimCertBlockRefWire,
    mandate_hash: String,
    expires_at_unix_secs: u64,
    simulation_outcome_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SimCertBlockRefWire {
    chain: String,
    chain_id: u64,
    number: u64,
    hash: String,
    #[serde(default)]
    parent_hash: String,
    #[serde(default)]
    state_root: String,
    #[serde(default)]
    timestamp: u64,
}

#[derive(Deserialize)]
struct AnomalyAlertWire {
    #[serde(default)]
    alert_id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    blocks_approval: bool,
}

#[derive(Deserialize)]
struct SimReportWire {
    #[serde(default)]
    risk_alerts: Vec<AnomalyAlertWire>,
}

#[derive(Deserialize)]
struct GuardReceiptWire {
    #[serde(default)]
    guard_address: String,
    #[serde(default)]
    min_output_check_count: u32,
    #[serde(default)]
    health_check_count: u32,
    #[serde(default)]
    codehash_pin_count: u32,
    #[serde(default)]
    status: String,
}

#[derive(Deserialize)]
struct SimulateRespWire {
    plan_id: String,
    execution_id: String,
    approval_digest: String,
    #[serde(default)]
    approval_digest_suffix: String,
    #[serde(default)]
    confirmation_tier: String,
    #[serde(default)]
    guard_verified_onchain: bool,
    #[serde(default)]
    signable: bool,
    report: SimReportWire,
    #[serde(default)]
    certificate: Option<SimCertWire>,
    #[serde(default)]
    dual_valuation: DualValuationWire,
    #[serde(default)]
    guard_pin_receipts: Vec<GuardReceiptWire>,
}

#[derive(Serialize)]
struct ExecuteReqWire<'a> {
    execution_id: &'a str,
    approval_digest: &'a str,
    certificate: &'a SimCertWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest_confirmation_suffix: Option<&'a str>,
}

#[derive(Clone, Serialize, Deserialize)]
struct UnsignedTxWire {
    chain_id: u64,
    from: String,
    to: String,
    nonce: u64,
    value_wei: String,
    max_fee_per_gas_wei: String,
    #[serde(default)]
    max_priority_fee_per_gas_wei: String,
    gas_limit: u64,
    data_hex: String,
    calldata_blake3: String,
    #[serde(default)]
    calldata_keccak: Option<String>,
    #[serde(default)]
    safe_tx_hash: Option<String>,
    #[serde(default)]
    method_label: Option<String>,
    #[serde(default)]
    operation_label: Option<String>,
}

#[derive(Deserialize)]
struct ExecuteRespWire {
    #[serde(default)]
    unsigned_transactions: Vec<UnsignedTxWire>,
}

#[derive(Serialize)]
struct AnalyzeReqWire<'a> {
    address: &'a str,
    chain: &'a str,
    from_unix_secs: u64,
    to_unix_secs: u64,
    interval: &'a str,
}

#[derive(Deserialize, Default)]
struct AnalyzeSummaryWire {
    #[serde(default)]
    cumulative_twr_bps: Option<i64>,
    #[serde(default)]
    cumulative_mwr_bps: Option<i64>,
}

#[derive(Deserialize)]
struct AnalyzeCheckpointWire {
    timestamp_unix_secs: u64,
    #[serde(default)]
    chain: String,
    #[serde(default)]
    block_number: u64,
    #[serde(default)]
    onchain_mark_base_raw: Option<String>,
    #[serde(default)]
    swap_realizable_base_raw: Option<String>,
    #[serde(default)]
    inefficiency_gap_bps: Option<u32>,
}

#[derive(Deserialize, Default)]
struct AnalyzeExportWire {
    #[serde(default)]
    summary: AnalyzeSummaryWire,
    #[serde(default)]
    series: Vec<AnalyzeCheckpointWire>,
}

#[derive(Deserialize)]
struct AnalyzeRespWire {
    address: String,
    #[serde(default)]
    chain: String,
    #[serde(default)]
    export: AnalyzeExportWire,
    #[serde(default)]
    reconciliation_csv: String,
    #[serde(default)]
    reconciliation_json: String,
}

#[derive(Serialize)]
struct PausePolicyReqWire<'a> {
    policy_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    position_id: Option<&'a str>,
    pause_ttl_secs: u64,
}

#[derive(Deserialize)]
struct PausePolicyRespWire {
    paused_until_unix_ms: u64,
}

#[derive(Serialize)]
#[expect(
    clippy::struct_field_names,
    reason = "matches canonical hpm-api JSON request schema verbatim"
)]
struct SentinelExitReqWire<'a> {
    event_id: &'a str,
    policy_id: &'a str,
    chain_id: u64,
}

#[derive(Serialize)]
struct Wave1ResimReqWire<'a> {
    dst_chain_id: u64,
    dst_block_hash: &'a str,
    actual_delivered_amount_raw: &'a str,
}

// ============================================================================
// Public Self-Hosted Backend Operations
// ============================================================================

/// Probe `GET /healthz` on the configured self-hosted `hpm serve` instance.
pub fn probe_health(api_base_url: &str) -> Result<BackendHealthInfo, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let resp = http_request(&url, "GET", "/healthz", None, &[])?;
    ensure_success(&resp, "/healthz")?;
    let parsed: HealthzWire =
        serde_json::from_slice(&resp.body).map_err(|err| BackendError::Protocol {
            path: "/healthz".to_owned(),
            detail: err.to_string(),
        })?;
    Ok(BackendHealthInfo {
        service: if parsed.service.is_empty() {
            "hpm-api".to_owned()
        } else {
            parsed.service
        },
        schema_version: parsed.schema_version,
        uptime_secs: parsed.uptime_secs,
        observed_unix_ms: current_unix_ms(),
    })
}

/// Fetch live portfolio positions (`GET /v1/positions`) and tracked sagas (`GET /v1/sagas`)
/// concurrently over pooled HTTP/1.1 keep-alive connections from self-hosted `hpm serve`.
pub fn fetch_live_snapshot(api_base_url: &str) -> Result<FetchedLiveSnapshot, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let (pos_res, sagas_res) = std::thread::scope(|scope| {
        let sagas_handle = scope.spawn(|| {
            http_request_with_timeout(&url, "GET", "/v1/sagas", None, &[], READ_TIMEOUT).ok()
        });
        let pos_res =
            http_request_with_timeout(&url, "GET", "/v1/positions", None, &[], READ_TIMEOUT);
        (pos_res, sagas_handle.join().ok().flatten())
    });

    assemble_live_snapshot(&pos_res?, sagas_res)
}

fn assemble_live_snapshot(
    pos_resp: &HttpResponse,
    sagas_res: Option<HttpResponse>,
) -> Result<FetchedLiveSnapshot, BackendError> {
    ensure_success(pos_resp, "/v1/positions")?;
    let snap: PortfolioSnapshotWire =
        serde_json::from_slice(&pos_resp.body).map_err(|err| BackendError::Protocol {
            path: "/v1/positions".to_owned(),
            detail: err.to_string(),
        })?;

    let owner = snap.owner_address();
    let mut fleet_rows = Vec::new();
    flatten_positions(snap.positions, &mut fleet_rows);

    // hpm-api's list_sagas buffers the complete JSON before returning the status.
    // A slow download cannot make that observation newer. Only a fully received,
    // validated list can advance the store's ordering check.
    let (sagas, saga_read) = sagas_res
        .and_then(|sr| {
            parse_saga_list(sr.status, &sr.body, owner).map(|sagas| (sagas, sr.request_to_status))
        })
        .unzip();

    let (chain_id, chain_label, block_number, block_hash, observed_ms) =
        if let Some(bref) = snap.block_refs.first() {
            let obs = if snap.observed_unix_ms > 0 {
                snap.observed_unix_ms
            } else {
                bref.timestamp.saturating_mul(1_000).max(current_unix_ms())
            };
            (
                bref.chain_id,
                humanize_chain_short(&bref.chain, bref.chain_id),
                bref.number,
                bref.hash.clone(),
                obs,
            )
        } else {
            (
                8453,
                "Base".to_owned(),
                0,
                "0x0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
                if snap.observed_unix_ms > 0 {
                    snap.observed_unix_ms
                } else {
                    current_unix_ms()
                },
            )
        };

    let payload = LiveSnapshotPayload {
        server_now_unix_ms: observed_ms,
        chain_id,
        chain_label,
        block_number,
        block_hash,
        fleet_rows,
        sagas: sagas.unwrap_or_default(),
    };
    Ok(FetchedLiveSnapshot {
        owner,
        saga_read,
        payload,
    })
}

/// Run `POST /v1/simulate` (and when signable, `POST /v1/execute` for the verified unsigned
/// transaction artifact) strictly against self-hosted `hpm serve`.
pub fn simulate_strategy(
    api_base_url: &str,
    request_seq: u64,
    file_path: &str,
    source_blake3_hex: &str,
    hcl_source: &str,
) -> Result<SimulationResultPayload, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let body = serde_json::to_vec(&SimulateReqWire {
        source: hcl_source,
        path: file_path,
    })
    .map_err(|err| BackendError::Protocol {
        path: "/v1/simulate".to_owned(),
        detail: err.to_string(),
    })?;
    let resp = http_request_with_timeout(
        &url,
        "POST",
        "/v1/simulate",
        Some(&body),
        &[],
        LONG_READ_TIMEOUT,
    )?;
    ensure_success(&resp, "/v1/simulate")?;
    let sim: SimulateRespWire =
        serde_json::from_slice(&resp.body).map_err(|err| BackendError::Protocol {
            path: "/v1/simulate".to_owned(),
            detail: err.to_string(),
        })?;
    Ok(convert_simulate_response(
        &url,
        request_seq,
        Some(source_blake3_hex),
        sim,
    ))
}

/// Run an incident-bound Sentinel emergency exit simulation against self-hosted `hpm serve`.
pub fn simulate_sentinel_exit(
    api_base_url: &str,
    request_seq: u64,
    event_id: &str,
    policy_id: &str,
    chain_id: u64,
) -> Result<SimulationResultPayload, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let body = serde_json::to_vec(&SentinelExitReqWire {
        event_id,
        policy_id,
        chain_id,
    })
    .map_err(|err| BackendError::Protocol {
        path: "/v1/sentinel/exit/simulate".to_owned(),
        detail: err.to_string(),
    })?;
    let resp = http_request_with_timeout(
        &url,
        "POST",
        "/v1/sentinel/exit/simulate",
        Some(&body),
        &[],
        LONG_READ_TIMEOUT,
    )?;
    ensure_success(&resp, "/v1/sentinel/exit/simulate")?;
    let sim: SimulateRespWire =
        serde_json::from_slice(&resp.body).map_err(|err| BackendError::Protocol {
            path: "/v1/sentinel/exit/simulate".to_owned(),
            detail: err.to_string(),
        })?;
    Ok(convert_simulate_response(&url, request_seq, None, sim))
}

fn convert_simulate_response(
    url: &ParsedHttpUrl,
    request_seq: u64,
    source_blake3_hex: Option<&str>,
    sim: SimulateRespWire,
) -> SimulationResultPayload {
    let hazards: Vec<HazardItem> = sim
        .report
        .risk_alerts
        .into_iter()
        .map(|a| HazardItem {
            diag_code: if a.alert_id.is_empty() {
                "E5000".to_owned()
            } else {
                a.alert_id
            },
            title: humanize_snake(&a.kind),
            detail: a.summary,
            blocks_approval: a.blocks_approval,
        })
        .collect();

    let guard_checks: Vec<GuardCheckView> = sim
        .guard_pin_receipts
        .into_iter()
        .map(|g| {
            let tone = if g.status == "enforced_verified" {
                StatusTone::Lagoon
            } else if g.status == "failed_revert" {
                StatusTone::Garnet
            } else {
                StatusTone::Neutral
            };
            GuardCheckView {
                guard_address: g.guard_address,
                label: "HpmPostConditionGuardV2".to_owned(),
                status: g.status,
                codehash_pin_count: g.codehash_pin_count,
                min_output_check_count: g.min_output_check_count,
                health_check_count: g.health_check_count,
                tone,
            }
        })
        .collect();

    let mut unsigned_execution: Option<VerifiedUnsignedExecution> = None;
    if sim.signable
        && let Some(cert_wire) = sim.certificate.as_ref()
    {
        let suffix_opt = if sim.confirmation_tier == "tier_2_caution_digest"
            && !sim.approval_digest_suffix.is_empty()
        {
            Some(sim.approval_digest_suffix.as_str())
        } else {
            None
        };
        if let Ok(exec_body) = serde_json::to_vec(&ExecuteReqWire {
            execution_id: &sim.execution_id,
            approval_digest: &sim.approval_digest,
            certificate: cert_wire,
            digest_confirmation_suffix: suffix_opt,
        }) && let Ok(exec_resp) = http_request_with_timeout(
            url,
            "POST",
            "/v1/execute",
            Some(&exec_body),
            &[],
            LONG_READ_TIMEOUT,
        ) && (200..300).contains(&exec_resp.status)
            && let Ok(parsed_exec) = serde_json::from_slice::<ExecuteRespWire>(&exec_resp.body)
            && let Some(tx) = parsed_exec.unsigned_transactions.first()
        {
            let payload_json = serde_json::to_string_pretty(tx).unwrap_or_default();
            let digest_hex = tx
                .calldata_keccak
                .as_deref()
                .filter(|h| is_valid_canonical_b256_hex(h))
                .or_else(|| {
                    is_valid_canonical_b256_hex(&tx.calldata_blake3)
                        .then_some(tx.calldata_blake3.as_str())
                });
            if let Some(calldata_hash) = digest_hex
                && is_valid_evm_address(&tx.from)
                && is_valid_evm_address(&tx.to)
            {
                let candidate = VerifiedUnsignedExecution {
                    execution_id: sim.execution_id.clone(),
                    approval_digest: sim.approval_digest.clone(),
                    plan_id: sim.plan_id.clone(),
                    chain_id: tx.chain_id,
                    holder: tx.from.clone(),
                    submitter: tx.from.clone(),
                    to: tx.to.clone(),
                    nonce: tx.nonce,
                    value_wei: tx.value_wei.clone(),
                    value_display: format_wei_to_eth_display(&tx.value_wei),
                    gas_ceiling: tx.gas_limit,
                    max_fee_ceiling_wei: tx.max_fee_per_gas_wei.clone(),
                    calldata_keccak: calldata_hash.to_owned(),
                    method_label: tx
                        .method_label
                        .clone()
                        .unwrap_or_else(|| "executeBatch".to_owned()),
                    operation_label: tx
                        .operation_label
                        .clone()
                        .unwrap_or_else(|| "Call".to_owned()),
                    safe_tx_hash: tx.safe_tx_hash.clone(),
                    eip712_domain_hash: None,
                    eip712_message_hash: None,
                    passkey_rp_id: None,
                    unsigned_payload_json: payload_json,
                };
                if candidate.is_complete_and_valid() {
                    unsigned_execution = Some(candidate);
                }
            }
        }
    }

    let now_ms = current_unix_ms();
    let certificate = sim.certificate.map(|c| {
        let observed_ms = if c.block_ref.timestamp > 0 {
            c.block_ref.timestamp.saturating_mul(1_000)
        } else {
            now_ms
        };
        SimulationCertificateMeta {
            execution_id: c.execution_id,
            approval_digest: c.approval_digest,
            expires_at_unix_ms: c.expires_at_unix_secs.saturating_mul(1_000),
            chain_id: c.block_ref.chain_id,
            block_number: c.block_ref.number,
            block_hash: c.block_ref.hash,
            block_observed_at_unix_ms: observed_ms,
            guard_verified: sim.guard_verified_onchain && sim.signable,
            source_blake3_hex: source_blake3_hex.map(ToOwned::to_owned),
            unsigned_execution,
        }
    });

    let dv = sim.dual_valuation;
    SimulationResultPayload {
        request_seq,
        certificate,
        guard_checks,
        hazards,
        firn_mark_raw: parse_i128_opt(dv.onchain_mark_base.as_deref()),
        ice_realizable_raw: parse_i128_opt(dv.swap_realizable_base.as_deref()),
        joint_realizable_raw: dv
            .joint_realizable_base
            .as_deref()
            .and_then(|s| s.trim().parse::<i128>().ok()),
        gap_bps: dv.inefficiency_gap_bps.unwrap_or(0),
        gas_cost_raw: parse_i128_str(&dv.friction_breakdown.gas_cost_base),
        protocol_exit_fees_raw: parse_i128_str(&dv.friction_breakdown.protocol_exit_fees_base),
        slippage_raw: parse_i128_str(&dv.friction_breakdown.slippage_base),
        unexplained_leak_raw: parse_i128_str(&dv.friction_breakdown.unexplained_leak_base),
    }
}

/// Fetch arbitrary-wallet RPC-only historical analytics via `POST /v1/analyze` (`ADR-010`, `P0-02`).
pub async fn query_history(
    base: String,
    request_seq: u64,
    address: String,
    window_days: u16,
    now_unix_ms: u64,
) -> Result<FetchedHistoryBundle, String> {
    // Aborting an Iced task drops its future. A running spawn_blocking job
    // otherwise outlives the future, including the full HTTP read timeout.
    let stop = CancelHistory::default();
    let socket = Arc::clone(&stop.0);
    tokio::task::spawn_blocking(move || {
        fetch_history_analytics(
            &base,
            request_seq,
            &address,
            window_days,
            now_unix_ms,
            &socket,
        )
    })
    .await
    .map_err(|err| format!("history query failed: {err}"))?
    .map_err(|err| err.to_string())
}

fn fetch_history_analytics(
    api_base_url: &str,
    request_seq: u64,
    address: &str,
    window_days: u16,
    now_unix_ms: u64,
    socket: &Mutex<HistorySocket>,
) -> Result<FetchedHistoryBundle, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let to_unix_secs = (now_unix_ms / 1_000).max(86_400);
    let span_secs = u64::from(window_days.max(1)).saturating_mul(86_400);
    let from_unix_secs = to_unix_secs.saturating_sub(span_secs);

    let req_body = serde_json::to_vec(&AnalyzeReqWire {
        address,
        chain: "base",
        from_unix_secs,
        to_unix_secs,
        interval: "daily",
    })
    .map_err(|err| BackendError::Protocol {
        path: "/v1/analyze".to_owned(),
        detail: err.to_string(),
    })?;
    let resp = http_request_interruptible(
        &url,
        "POST",
        "/v1/analyze",
        Some(&req_body),
        &[],
        LONG_READ_TIMEOUT,
        Some(socket),
    )?;
    ensure_success(&resp, "/v1/analyze")?;
    let parsed: AnalyzeRespWire =
        serde_json::from_slice(&resp.body).map_err(|err| BackendError::Protocol {
            path: "/v1/analyze".to_owned(),
            detail: err.to_string(),
        })?;

    let mut points = Vec::with_capacity(parsed.export.series.len());
    let mut latest_pin = format!("{}#0", parsed.chain);
    for row in &parsed.export.series {
        if row.block_number > 0 {
            let chain_slug = if row.chain.is_empty() {
                parsed.chain.as_str()
            } else {
                row.chain.as_str()
            };
            latest_pin = format!("{chain_slug}#{}", row.block_number);
        }
        points.push(HistoryPointInput {
            timestamp_unix_ms: row.timestamp_unix_secs.saturating_mul(1_000),
            date_label: format_utc_date_from_unix_secs(row.timestamp_unix_secs),
            mark_raw: row
                .onchain_mark_base_raw
                .as_deref()
                .and_then(|s| s.trim().parse::<i128>().ok()),
            realizable_raw: row
                .swap_realizable_base_raw
                .as_deref()
                .and_then(|s| s.trim().parse::<i128>().ok()),
            exit_gap_bps: row.inefficiency_gap_bps,
        });
    }

    Ok(FetchedHistoryBundle {
        payload: HistoryQueryResultPayload {
            request_seq,
            address: parsed.address,
            window_days,
            twr_bps: parsed.export.summary.cumulative_twr_bps.unwrap_or(0),
            mwr_bps: parsed.export.summary.cumulative_mwr_bps.unwrap_or(0),
            snapshot_pin_label: latest_pin,
            points,
        },
        reconciliation_csv: parsed.reconciliation_csv,
        reconciliation_json: parsed.reconciliation_json,
    })
}

/// Request a confirmed disarm-only remote pause on self-hosted `hpm serve` / Guardian (`P0-07`).
pub fn pause_policy_remote(
    api_base_url: &str,
    policy_id: &str,
    position_id: Option<&str>,
    pause_ttl_secs: u64,
) -> Result<u64, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let body = serde_json::to_vec(&PausePolicyReqWire {
        policy_id,
        position_id,
        pause_ttl_secs,
    })
    .map_err(|err| BackendError::Protocol {
        path: "/v1/sentinel/policies/pause".to_owned(),
        detail: err.to_string(),
    })?;
    let resp = http_request(
        &url,
        "POST",
        "/v1/sentinel/policies/pause",
        Some(&body),
        &[],
    )?;
    ensure_success(&resp, "/v1/sentinel/policies/pause")?;
    let parsed: PausePolicyRespWire =
        serde_json::from_slice(&resp.body).map_err(|err| BackendError::Protocol {
            path: "/v1/sentinel/policies/pause".to_owned(),
            detail: err.to_string(),
        })?;
    Ok(parsed.paused_until_unix_ms)
}

/// Request fresh destination-chain Wave-1 re-simulation bound to `actual_delivered_amount_raw` (`P0-08`).
pub fn request_wave1_resimulation(
    api_base_url: &str,
    saga_id: &str,
    dst_chain_id: u64,
    dst_block_hash: &str,
    actual_delivered_amount_raw: &str,
) -> Result<Wave1ResimReceipt, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let path = format!("/v1/sagas/{saga_id}/wave1/resimulate");
    let body = serde_json::to_vec(&Wave1ResimReqWire {
        dst_chain_id,
        dst_block_hash,
        actual_delivered_amount_raw,
    })
    .map_err(|err| BackendError::Protocol {
        path: path.clone(),
        detail: err.to_string(),
    })?;
    let resp = http_request_with_timeout(&url, "POST", &path, Some(&body), &[], LONG_READ_TIMEOUT)?;
    ensure_success(&resp, &path)?;
    serde_json::from_slice::<Wave1ResimReceipt>(&resp.body).map_err(|err| BackendError::Protocol {
        path,
        detail: err.to_string(),
    })
}

/// Reconcile an active unsigned signing intent's nonce strictly via self-hosted RPC (`P0-06`).
///
/// Safety law:
/// - **NEVER** fabricates `WalletFeedback::Abandoned` or fake transaction hashes!
/// - Returns fail-closed [`NonceObservation`] (`WalletFeedback::None`, or
///   `SafeExecutionLog::Unverified` when node cannot answer definitively) so retry remains
///   blocked until authentic on-chain or wallet evidence arrives.
#[must_use]
pub fn reconcile_nonce_on_chain(
    api_base_url: &str,
    intent_id: &str,
    chain_id: u64,
    submitter: &str,
    leased_nonce: u64,
    safe_tx_hash: Option<&str>,
    now_unix_ms: u64,
) -> NonceObservation {
    // 1. Try self-hosted `hpm serve` reconciliation endpoint if exposed.
    if let Ok(url) = ParsedHttpUrl::parse(api_base_url) {
        let path = format!("/v1/intents/{intent_id}/reconcile");
        if let Ok(resp) = http_request(&url, "GET", &path, None, &[])
            && (200..300).contains(&resp.status)
            && let Ok(mut obs) = serde_json::from_slice::<NonceObservation>(&resp.body)
        {
            // Never allow an untrusted response to fabricate Abandoned when no wallet callback occurred.
            if matches!(obs.wallet_feedback, WalletFeedback::Abandoned) {
                obs.wallet_feedback = WalletFeedback::None;
            }
            return obs;
        }
    }

    // 2. Try direct local `HPM_ERPC_URL` JSON-RPC `eth_getTransactionCount(submitter, "pending")` for EOA.
    if safe_tx_hash.is_none()
        && let Ok(erpc_base) = std::env::var(HPM_ERPC_URL_ENV)
        && !erpc_base.trim().is_empty()
    {
        let rpc_endpoint = format!(
            "{}/main/evm/{chain_id}",
            erpc_base.trim().trim_end_matches('/')
        );
        if let Ok(pending_nonce) = query_erpc_pending_nonce(&rpc_endpoint, submitter) {
            return NonceObservation {
                now_unix_ms,
                account: AccountNonceObservation::Eoa {
                    pending_nonce,
                    tx_at_leased_nonce: None,
                },
                wallet_feedback: WalletFeedback::None,
            };
        }
    }

    // 3. Fail closed: node did not definitively confirm tx status — keep retry strictly blocked!
    if safe_tx_hash.is_some() {
        NonceObservation {
            now_unix_ms,
            account: AccountNonceObservation::Safe {
                safe_nonce: leased_nonce,
                execution_log: SafeExecutionLog::Unverified,
            },
            wallet_feedback: WalletFeedback::None,
        }
    } else {
        NonceObservation {
            now_unix_ms,
            account: AccountNonceObservation::Eoa {
                pending_nonce: leased_nonce,
                tx_at_leased_nonce: None,
            },
            wallet_feedback: WalletFeedback::None,
        }
    }
}

fn query_erpc_pending_nonce(rpc_url: &str, submitter: &str) -> Result<u64, BackendError> {
    let url = ParsedHttpUrl::parse(rpc_url)?;
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getTransactionCount",
        "params": [submitter, "pending"]
    });
    let body = serde_json::to_vec(&payload).map_err(|err| BackendError::Protocol {
        path: "/".to_owned(),
        detail: err.to_string(),
    })?;
    let resp = http_request(&url, "POST", "", Some(&body), &[])?;
    ensure_success(&resp, &url.base_path)?;
    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|err| BackendError::Protocol {
            path: url.base_path.clone(),
            detail: err.to_string(),
        })?;
    let hex_str = json
        .get("result")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| BackendError::Protocol {
            path: url.base_path.clone(),
            detail: "missing JSON-RPC result".to_owned(),
        })?;
    let stripped = hex_str
        .trim()
        .strip_prefix("0x")
        .or_else(|| hex_str.trim().strip_prefix("0X"))
        .unwrap_or_else(|| hex_str.trim());
    u64::from_str_radix(stripped, 16).map_err(|err| BackendError::Protocol {
        path: url.base_path,
        detail: format!("invalid nonce hex `{hex_str}`: {err}"),
    })
}

/// Spawn a persistent background SSE stream connected to `GET /v1/events` with bounded
/// exponential-backoff reconnection and automatic `Last-Event-ID` cursor persistence.
///
/// Dropping the returned [`SseStreamStopHandle`] cleanly stops the background reader thread.
#[must_use]
pub fn spawn_sse_stream_channel(
    api_base_url: String,
    cursor: Arc<Mutex<Option<String>>>,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
) -> (
    tokio::sync::mpsc::UnboundedReceiver<SseStreamSignal>,
    SseStreamStopHandle,
) {
    spawn_sse_stream_channel_with_idle_timeout(
        api_base_url,
        cursor,
        initial_backoff_ms,
        max_backoff_ms,
        SSE_STREAM_IDLE_TIMEOUT,
    )
}

fn spawn_sse_stream_channel_with_idle_timeout(
    api_base_url: String,
    cursor: Arc<Mutex<Option<String>>>,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    idle_timeout: Duration,
) -> (
    tokio::sync::mpsc::UnboundedReceiver<SseStreamSignal>,
    SseStreamStopHandle,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let stop = Arc::new(SseStop::default());
    let stop_worker = Arc::clone(&stop);
    let init_ms = initial_backoff_ms.max(10);
    let max_ms = max_backoff_ms.max(init_ms);

    let tx_worker = tx.clone();
    let spawn_res = std::thread::Builder::new()
        .name("hpm-sse-stream".to_owned())
        .spawn(move || {
            run_persistent_sse_loop(
                &api_base_url,
                &cursor,
                init_ms,
                max_ms,
                idle_timeout,
                &tx_worker,
                &stop_worker,
            );
        });
    let worker = match spawn_res {
        Ok(handle) => Some(handle.thread().clone()),
        Err(err) => {
            let _ = tx.send(SseStreamSignal::Disconnected {
                reason: format!("failed to spawn SSE worker thread: {err}"),
                backoff_ms: max_ms,
            });
            None
        }
    };

    (rx, SseStreamStopHandle { stop, worker })
}

fn sleep_interruptible(total_ms: u64, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + Duration::from_millis(total_ms);
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if stop.load(Ordering::Acquire) {
            return true;
        }
        // An unpark between the stop check and park leaves a token for this worker.
        // Recheck the original deadline on spurious wakes.
        std::thread::park_timeout(remaining);
    }
    stop.load(Ordering::Acquire)
}

fn run_persistent_sse_loop(
    api_base_url: &str,
    cursor: &Arc<Mutex<Option<String>>>,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    idle_timeout: Duration,
    tx: &tokio::sync::mpsc::UnboundedSender<SseStreamSignal>,
    stop: &SseStop,
) {
    let Ok(url) = ParsedHttpUrl::parse(api_base_url) else {
        let _ = tx.send(SseStreamSignal::Disconnected {
            reason: format!("invalid SSE backend URL `{api_base_url}`"),
            backoff_ms: max_backoff_ms,
        });
        return;
    };

    let mut backoff_ms = initial_backoff_ms;
    while !stop.requested.load(Ordering::Acquire) && !tx.is_closed() {
        let last_id = cursor.lock().clone();
        match stream_sse_once(&url, last_id.as_deref(), cursor, idle_timeout, tx, stop) {
            SseSessionEnd::Stopped => break,
            SseSessionEnd::Dropped {
                reason,
                delivered_any,
            } => {
                if delivered_any {
                    backoff_ms = initial_backoff_ms;
                }
                if stop.requested.load(Ordering::Acquire) || tx.is_closed() {
                    break;
                }
                if tx
                    .send(SseStreamSignal::Disconnected { reason, backoff_ms })
                    .is_err()
                {
                    break;
                }
                if sleep_interruptible(backoff_ms, &stop.requested) {
                    break;
                }
                backoff_ms = backoff_ms.saturating_mul(2).min(max_backoff_ms);
            }
        }
    }
}

enum SseSessionEnd {
    Stopped,
    Dropped { reason: String, delivered_any: bool },
}

// A chunk terminator or partial line can consume bytes and then block inside
// the same decoder call. Measure silence from the last actual socket read.
struct SseSocket<'a> {
    socket: &'a TcpStream,
    last_activity: Instant,
}

impl Read for SseSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.socket.read(buf)?;
        if n != 0 {
            self.last_activity = Instant::now();
        }
        Ok(n)
    }
}

fn stream_sse_once(
    url: &ParsedHttpUrl,
    last_event_id: Option<&str>,
    cursor: &Arc<Mutex<Option<String>>>,
    idle_timeout: Duration,
    tx: &tokio::sync::mpsc::UnboundedSender<SseStreamSignal>,
    stop: &SseStop,
) -> SseSessionEnd {
    let full_path = url.full_path("/v1/events");
    let poll_timeout = SSE_STREAM_POLL_TIMEOUT.min(idle_timeout.max(Duration::from_millis(10)));
    let active = match connect_stream(url, poll_timeout) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            return SseSessionEnd::Dropped {
                reason: err.to_string(),
                delivered_any: false,
            };
        }
    };

    // Publish before checking cancellation so a concurrent stop either
    // interrupts this socket or prevents its first write.
    *stop.stream.lock() = Arc::downgrade(&active);
    if stop.requested.load(Ordering::Acquire) || tx.is_closed() {
        return SseSessionEnd::Stopped;
    }
    let mut stream = active.as_ref();
    let mut req = String::with_capacity(256);
    let _ = write!(req, "GET {full_path} HTTP/1.1\r\n");
    let _ = write!(req, "Host: {}\r\n", url.host_header());
    req.push_str("User-Agent: hpm-desktop/0.1.0\r\n");
    req.push_str("Accept: text/event-stream\r\n");
    req.push_str("Cache-Control: no-cache\r\n");
    req.push_str("Connection: keep-alive\r\n");
    if let Some(tok) = session_token_from_env() {
        let _ = write!(req, "X-HPM-Session: {tok}\r\n");
    }
    if let Some(id) = last_event_id
        && !id.trim().is_empty()
        && !id.bytes().any(|b| b == b'\r' || b == b'\n')
    {
        let _ = write!(req, "Last-Event-ID: {}\r\n", id.trim());
    }
    req.push_str("\r\n");

    if let Err(err) = stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
    {
        return SseSessionEnd::Dropped {
            reason: err.to_string(),
            delivered_any: false,
        };
    }

    let mut reader = BufReader::new(SseSocket {
        socket: stream,
        last_activity: Instant::now(),
    });
    let mut status_line = String::new();
    let header_deadline = Instant::now() + READ_TIMEOUT;
    loop {
        if stop.requested.load(Ordering::Acquire) || tx.is_closed() {
            return SseSessionEnd::Stopped;
        }
        match reader.read_line(&mut status_line) {
            Ok(0) => {
                return SseSessionEnd::Dropped {
                    reason: "SSE stream closed before HTTP status line".to_owned(),
                    delivered_any: false,
                };
            }
            Ok(_) if status_line.ends_with('\n') => break,
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= header_deadline {
                    return SseSessionEnd::Dropped {
                        reason: "timed out awaiting SSE HTTP status line".to_owned(),
                        delivered_any: false,
                    };
                }
            }
            Err(err) => {
                return SseSessionEnd::Dropped {
                    reason: err.to_string(),
                    delivered_any: false,
                };
            }
        }
    }

    let Some(status) = parse_status_code(&status_line) else {
        return SseSessionEnd::Dropped {
            reason: format!("malformed SSE status `{}`", status_line.trim()),
            delivered_any: false,
        };
    };
    if !(200..300).contains(&status) {
        return SseSessionEnd::Dropped {
            reason: format!("SSE HTTP {status} on {full_path}"),
            delivered_any: false,
        };
    }

    let mut is_chunked = false;
    let mut hdr_line = String::new();
    loop {
        if stop.requested.load(Ordering::Acquire) || tx.is_closed() {
            return SseSessionEnd::Stopped;
        }
        match reader.read_line(&mut hdr_line) {
            Ok(0) => {
                return SseSessionEnd::Dropped {
                    reason: "SSE stream closed during response headers".to_owned(),
                    delivered_any: false,
                };
            }
            Ok(_) if hdr_line.ends_with('\n') => {
                if hdr_line == "\r\n" || hdr_line == "\n" {
                    break;
                }
                if let Some((k, v)) = hdr_line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
                hdr_line.clear();
            }
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= header_deadline {
                    return SseSessionEnd::Dropped {
                        reason: "timed out awaiting SSE response headers".to_owned(),
                        delivered_any: false,
                    };
                }
            }
            Err(err) => {
                return SseSessionEnd::Dropped {
                    reason: err.to_string(),
                    delivered_any: false,
                };
            }
        }
    }

    // Preserve short header polls for the header deadline. During the
    // body a quiet connection sleeps until data, cancellation or timeout.
    let _ = stream.set_read_timeout(Some(idle_timeout));
    if stop.requested.load(Ordering::Acquire) || tx.send(SseStreamSignal::Connected).is_err() {
        return SseSessionEnd::Stopped;
    }

    let mut delivered_any = false;
    let mut cur_id: Option<String> = None;
    let mut cur_event = String::new();
    let mut cur_data = String::new();
    let mut line_decoder = SseStreamLineDecoder::new(is_chunked);

    loop {
        if stop.requested.load(Ordering::Acquire) || tx.is_closed() {
            return SseSessionEnd::Stopped;
        }
        let line = line_decoder.next_line(&mut reader);
        // Local shutdown can return EOF. Never flush a pending event or
        // advance the reconnect cursor in response to cancellation.
        if stop.requested.load(Ordering::Acquire) || tx.is_closed() {
            return SseSessionEnd::Stopped;
        }
        match line {
            SseLineRead::Timeout | SseLineRead::Progress => {
                if reader.get_ref().last_activity.elapsed() >= idle_timeout {
                    return SseSessionEnd::Dropped {
                        reason: format!(
                            "SSE stream idle timeout after {}ms without server activity",
                            idle_timeout.as_millis()
                        ),
                        delivered_any,
                    };
                }
            }
            SseLineRead::Line(raw_line) => {
                let trimmed = raw_line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    if let Some(ev) = take_sse_frame(&mut cur_id, &mut cur_event, &mut cur_data) {
                        if let Some(ref id) = ev.id {
                            *cursor.lock() = Some(id.clone());
                        }
                        delivered_any = true;
                        if tx.send(SseStreamSignal::Event(ev)).is_err() {
                            return SseSessionEnd::Stopped;
                        }
                    }
                    continue;
                }
                if trimmed.starts_with(':') {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("id:") {
                    cur_id = Some(rest.trim().to_owned());
                } else if let Some(rest) = trimmed.strip_prefix("event:") {
                    rest.trim().clone_into(&mut cur_event);
                } else if let Some(rest) = trimmed.strip_prefix("data:") {
                    if !cur_data.is_empty() {
                        cur_data.push('\n');
                    }
                    cur_data.push_str(rest.trim_start());
                }
            }
            SseLineRead::Eof(reason) => {
                if let Some(ev) = take_sse_frame(&mut cur_id, &mut cur_event, &mut cur_data) {
                    if let Some(ref id) = ev.id {
                        *cursor.lock() = Some(id.clone());
                    }
                    delivered_any = true;
                    let _ = tx.send(SseStreamSignal::Event(ev));
                }
                return SseSessionEnd::Dropped {
                    reason,
                    delivered_any,
                };
            }
        }
    }
}

enum SseLineRead {
    Line(String),
    Progress,
    Timeout,
    Eof(String),
}

struct SseStreamLineDecoder {
    is_chunked: bool,
    partial_line: String,
    chunk_rem: usize,
    awaiting_chunk_crlf: bool,
    chunk_hdr_buf: String,
    decoded_bytes: Vec<u8>,
    // Length of the prefix already checked for LF, retained across partial reads and timeouts.
    scanned_len: usize,
}

impl SseStreamLineDecoder {
    const fn new(is_chunked: bool) -> Self {
        Self {
            is_chunked,
            partial_line: String::new(),
            chunk_rem: 0,
            awaiting_chunk_crlf: false,
            chunk_hdr_buf: String::new(),
            decoded_bytes: Vec::new(),
            scanned_len: 0,
        }
    }

    fn next_line<R: BufRead>(&mut self, reader: &mut R) -> SseLineRead {
        if !self.is_chunked {
            return match reader.read_line(&mut self.partial_line) {
                Ok(0) => {
                    if self.partial_line.is_empty() {
                        SseLineRead::Eof("SSE stream closed by server".to_owned())
                    } else {
                        SseLineRead::Line(std::mem::take(&mut self.partial_line))
                    }
                }
                Ok(_) if self.partial_line.ends_with('\n') => {
                    SseLineRead::Line(std::mem::take(&mut self.partial_line))
                }
                Ok(_) => SseLineRead::Progress,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    SseLineRead::Timeout
                }
                Err(err) => SseLineRead::Eof(err.to_string()),
            };
        }

        // Chunked HTTP/1.1 streaming SSE decoder
        let mut made_progress = false;
        loop {
            if let Some(suffix) = self.decoded_bytes.get(self.scanned_len..)
                && let Some(offset) = suffix.iter().position(|&b| b == b'\n')
            {
                let tail = self.decoded_bytes.split_off(self.scanned_len + offset + 1);
                self.scanned_len = 0;
                let line_bytes = std::mem::replace(&mut self.decoded_bytes, tail);
                return SseLineRead::Line(String::from_utf8_lossy(&line_bytes).into_owned());
            }
            self.scanned_len = self.decoded_bytes.len();

            if self.awaiting_chunk_crlf {
                match reader.read_line(&mut self.chunk_hdr_buf) {
                    Ok(0) => return SseLineRead::Eof("chunked SSE stream ended".to_owned()),
                    Ok(_) if self.chunk_hdr_buf.ends_with('\n') => {
                        self.chunk_hdr_buf.clear();
                        self.awaiting_chunk_crlf = false;
                        made_progress = true;
                    }
                    Ok(_) => return SseLineRead::Progress,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return if made_progress {
                            SseLineRead::Progress
                        } else {
                            SseLineRead::Timeout
                        };
                    }
                    Err(err) => return SseLineRead::Eof(err.to_string()),
                }
            }

            if self.chunk_rem == 0 {
                match reader.read_line(&mut self.chunk_hdr_buf) {
                    Ok(0) => return SseLineRead::Eof("chunked SSE stream closed".to_owned()),
                    Ok(_) if self.chunk_hdr_buf.ends_with('\n') => {
                        let hex_part = self
                            .chunk_hdr_buf
                            .trim()
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_owned();
                        let parsed = usize::from_str_radix(&hex_part, 16);
                        self.chunk_hdr_buf.clear();
                        made_progress = true;
                        match parsed {
                            Ok(0) => {
                                return SseLineRead::Eof(
                                    "chunked SSE stream terminated cleanly".to_owned(),
                                );
                            }
                            Ok(n) => self.chunk_rem = n,
                            Err(_) => {
                                return SseLineRead::Eof(format!(
                                    "malformed SSE chunk size `{hex_part}`"
                                ));
                            }
                        }
                    }
                    Ok(_) => return SseLineRead::Progress,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return if made_progress {
                            SseLineRead::Progress
                        } else {
                            SseLineRead::Timeout
                        };
                    }
                    Err(err) => return SseLineRead::Eof(err.to_string()),
                }
            }

            let want = self.chunk_rem.min(4096);
            let mut buf = [0_u8; 4096];
            let Some(slice) = buf.get_mut(..want) else {
                return SseLineRead::Eof("chunk buffer slice error".to_owned());
            };
            match reader.read(slice) {
                Ok(0) => return SseLineRead::Eof("chunked SSE stream truncated".to_owned()),
                Ok(n) => {
                    made_progress = true;
                    if let Some(read_bytes) = slice.get(..n) {
                        self.decoded_bytes.extend_from_slice(read_bytes);
                    }
                    self.chunk_rem = self.chunk_rem.saturating_sub(n);
                    if self.chunk_rem == 0 {
                        self.awaiting_chunk_crlf = true;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return if made_progress {
                        SseLineRead::Progress
                    } else {
                        SseLineRead::Timeout
                    };
                }
                Err(err) => return SseLineRead::Eof(err.to_string()),
            }
        }
    }
}

fn take_sse_frame(
    cur_id: &mut Option<String>,
    cur_event: &mut String,
    cur_data: &mut String,
) -> Option<SseParsedEvent> {
    if cur_event.is_empty() && cur_data.is_empty() {
        return None;
    }
    let ev_name = if cur_event.is_empty() {
        "message".to_owned()
    } else {
        std::mem::take(cur_event)
    };
    Some(SseParsedEvent {
        id: cur_id.take(),
        event: ev_name,
        data: std::mem::take(cur_data),
    })
}

/// Poll one bounded batch of Server-Sent Events from `GET /v1/events` with optional `Last-Event-ID`.
#[cfg(test)]
pub fn poll_sse_events(
    api_base_url: &str,
    last_event_id: Option<&str>,
) -> Result<SsePollResult, BackendError> {
    let url = ParsedHttpUrl::parse(api_base_url)?;
    let full_path = url.full_path("/v1/events");
    let mut stream = connect_stream(&url, SSE_READ_TIMEOUT)?;
    let endpoint = url.endpoint_display();

    let mut req = String::new();
    let _ = write!(req, "GET {full_path} HTTP/1.1\r\n");
    let _ = write!(req, "Host: {}\r\n", url.host_header());
    req.push_str("User-Agent: hpm-desktop/0.1.0\r\n");
    req.push_str("Accept: text/event-stream\r\n");
    req.push_str("Cache-Control: no-cache\r\n");
    req.push_str("Connection: close\r\n");
    if let Some(tok) = session_token_from_env() {
        let _ = write!(req, "X-HPM-Session: {tok}\r\n");
    }
    if let Some(id) = last_event_id
        && !id.trim().is_empty()
        && !id.bytes().any(|b| b == b'\r' || b == b'\n')
    {
        let _ = write!(req, "Last-Event-ID: {}\r\n", id.trim());
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|err| BackendError::Transport {
            endpoint: endpoint.clone(),
            detail: err.to_string(),
        })?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|err| BackendError::Transport {
            endpoint: endpoint.clone(),
            detail: err.to_string(),
        })?;
    if n == 0 {
        return Err(BackendError::Protocol {
            path: full_path,
            detail: "SSE stream closed before status line".to_owned(),
        });
    }
    let status = parse_status_code(&status_line).ok_or_else(|| BackendError::Protocol {
        path: full_path.clone(),
        detail: format!("malformed SSE status `{}`", status_line.trim()),
    })?;
    if !(200..300).contains(&status) {
        return Err(BackendError::HttpStatus {
            status,
            path: full_path,
            detail: "SSE subscription rejected by hpm serve".to_owned(),
        });
    }

    // Consume response headers.
    loop {
        let mut hdr = String::new();
        match reader.read_line(&mut hdr) {
            Ok(0) | Err(_) => break,
            Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
            Ok(_) => {}
        }
    }

    let mut events = Vec::new();
    let mut latest_id = last_event_id.map(ToOwned::to_owned);
    let mut cur_id: Option<String> = None;
    let mut cur_event = String::new();
    let mut cur_data = String::new();

    for _ in 0..256_usize {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => {
                flush_sse_frame(
                    &mut cur_id,
                    &mut cur_event,
                    &mut cur_data,
                    &mut events,
                    &mut latest_id,
                );
                break;
            }
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    flush_sse_frame(
                        &mut cur_id,
                        &mut cur_event,
                        &mut cur_data,
                        &mut events,
                        &mut latest_id,
                    );
                    if events.len() >= 16 {
                        break;
                    }
                    continue;
                }
                if trimmed.starts_with(':') {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("id:") {
                    cur_id = Some(rest.trim().to_owned());
                } else if let Some(rest) = trimmed.strip_prefix("event:") {
                    rest.trim().clone_into(&mut cur_event);
                } else if let Some(rest) = trimmed.strip_prefix("data:") {
                    if !cur_data.is_empty() {
                        cur_data.push('\n');
                    }
                    cur_data.push_str(rest.trim_start());
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                flush_sse_frame(
                    &mut cur_id,
                    &mut cur_event,
                    &mut cur_data,
                    &mut events,
                    &mut latest_id,
                );
                break;
            }
            Err(_) => break,
        }
    }

    Ok(SsePollResult {
        events,
        last_event_id: latest_id,
    })
}

#[cfg(test)]
fn flush_sse_frame(
    cur_id: &mut Option<String>,
    cur_event: &mut String,
    cur_data: &mut String,
    events: &mut Vec<SseParsedEvent>,
    latest_id: &mut Option<String>,
) {
    if cur_event.is_empty() && cur_data.is_empty() {
        return;
    }
    let ev_name = if cur_event.is_empty() {
        "message".to_owned()
    } else {
        std::mem::take(cur_event)
    };
    let id = cur_id.take();
    if let Some(ref s) = id {
        *latest_id = Some(s.clone());
    }
    events.push(SseParsedEvent {
        id,
        event: ev_name,
        data: std::mem::take(cur_data),
    });
}

// ============================================================================
// Pure Mapping & Integer Formatting Helpers (Zero Floats!)
// ============================================================================

fn flatten_positions(nodes: Vec<PositionNodeWire>, out: &mut Vec<LiveFleetRowInput>) {
    // Reserve only rows emitted at this level. Look-through nodes may have visible children.
    let visible = nodes
        .iter()
        .filter(|node| !node.is_look_through_only)
        .count();
    out.reserve(visible);
    for node in nodes {
        if !node.is_look_through_only {
            let firn = parse_i128_opt(node.dual_valuation.onchain_mark_base.as_deref());
            let ice = parse_i128_opt(node.dual_valuation.swap_realizable_base.as_deref());
            let gap_bps = node.dual_valuation.inefficiency_gap_bps.unwrap_or(0);
            let is_crit = node.dual_valuation.status == "critical_anomaly_or_trap"
                || gap_bps >= 250
                || node.health_factor_bps.is_some_and(|hf| hf < 11_500);
            let attention_reason = node.risk_flags.into_iter().next();
            let needs_attention = is_crit || attention_reason.is_some() || gap_bps >= 100;
            let tone = if is_crit {
                StatusTone::Garnet
            } else if needs_attention {
                StatusTone::Saffron
            } else {
                StatusTone::Lagoon
            };
            out.push(LiveFleetRowInput {
                id: node.position_id,
                label: node.label,
                protocol: node.protocol,
                chain: node.chain,
                firn_mark_raw: firn,
                ice_realizable_raw: ice,
                delta_24h_raw: 0,
                exit_gap_bps: gap_bps,
                health_factor_bps: node.health_factor_bps,
                needs_attention,
                attention_reason,
                tone,
            });
        }
        if !node.children.is_empty() {
            flatten_positions(node.children, out);
        }
    }
}

fn convert_saga_wire(w: SagaRecordWire<'_>) -> BridgeSagaRecord {
    let state = match w.state.as_str() {
        "created" | "wave0_pending" => BridgeSagaState::Wave0Pending,
        "dest_observed_unfinalized" => BridgeSagaState::DestObservedUnfinalized,
        "credit_reserved" | "settled_reserved" => BridgeSagaState::SettledReserved,
        "wave1_resim_required" => BridgeSagaState::Wave1ResimRequired,
        "post_async_approved" | "wave1_approved" => BridgeSagaState::Wave1Approved,
        "settled" | "completed" => BridgeSagaState::Completed,
        "custody_hold" | "recoverable_custody_hold" => BridgeSagaState::RecoverableCustodyHold,
        _ => BridgeSagaState::SourceConfirmed,
    };
    let src_id = chain_slug_to_id(&w.src_chain);
    let dst_id = chain_slug_to_id(&w.dst_chain);
    let expected = w.amount_in_raw.trim().parse::<u128>().unwrap_or(0);
    let delivered = w
        .verified_delivered_amount_raw
        .as_deref()
        .and_then(|s| s.trim().parse::<u128>().ok());
    let now_ms = current_unix_ms();
    let trimmed_saga = w.saga_id.trim_start_matches("0x");
    let short_tail_slice = trimmed_saga
        .char_indices()
        .rev()
        .nth(5)
        .map_or(trimmed_saga, |(idx, _)| {
            trimmed_saga.get(idx..).unwrap_or(trimmed_saga)
        });
    let saga_id_short = if short_tail_slice.is_empty() {
        abbreviate_hex_id(&w.saga_id)
    } else {
        short_tail_slice.to_owned()
    };
    BridgeSagaRecord {
        saga_id: w.saga_id,
        saga_id_short,
        bridge_protocol: w.protocol,
        src_chain_id: src_id,
        src_chain_label: humanize_chain_short(&w.src_chain, src_id),
        dst_chain_id: dst_id,
        dst_chain_label: humanize_chain_short(&w.dst_chain, dst_id),
        asset_symbol: "USDC".to_owned(),
        asset_decimals: 6,
        expected_amount_raw: expected,
        actual_delivered_amount_raw: delivered,
        state,
        src_tx_hash: w.source_tx_hash.unwrap_or_default(),
        src_confirmed_block: None,
        dst_block_number: w.dst_block_number,
        dst_block_hash: w.dst_block_hash,
        current_confirmations: 0,
        target_confirmations: 6,
        reorg_rollback_count: 0,
        wave1_resim: None,
        wave1_approved_digest: None,
        wave1_tx_hash: None,
        eta_p50_secs: 0,
        eta_p95_secs: 0,
        started_at_unix_ms: now_ms,
        updated_at_unix_ms: now_ms,
        status_note: state.label().to_owned(),
        op_stack_phase: None,
        op_stack_proven_at_unix_ms: None,
        op_stack_initiate_tx_hash: None,
        op_stack_prove_tx_hash: None,
        op_stack_finalize_tx_hash: None,
    }
}

fn chain_slug_to_id(slug: &str) -> u64 {
    let trimmed = slug.trim();
    if trimmed.eq_ignore_ascii_case("optimism") || trimmed.eq_ignore_ascii_case("op") {
        10
    } else if trimmed.eq_ignore_ascii_case("base") {
        8453
    } else if trimmed.eq_ignore_ascii_case("arbitrum") || trimmed.eq_ignore_ascii_case("arb") {
        42161
    } else {
        1
    }
}

fn humanize_chain_short(slug: &str, chain_id: u64) -> String {
    let trimmed = slug.trim();
    if trimmed.eq_ignore_ascii_case("mainnet")
        || trimmed.eq_ignore_ascii_case("ethereum")
        || trimmed.eq_ignore_ascii_case("eth")
    {
        "ETH".to_owned()
    } else if trimmed.eq_ignore_ascii_case("base") {
        "Base".to_owned()
    } else if trimmed.eq_ignore_ascii_case("optimism") || trimmed.eq_ignore_ascii_case("op") {
        "OP".to_owned()
    } else if trimmed.eq_ignore_ascii_case("arbitrum") || trimmed.eq_ignore_ascii_case("arb") {
        "ARB".to_owned()
    } else {
        match chain_id {
            1 => "ETH".to_owned(),
            10 => "OP".to_owned(),
            8453 => "Base".to_owned(),
            42161 => "ARB".to_owned(),
            other => format!("Chain {other}"),
        }
    }
}

#[cfg(test)]
mod saga_wire_parity_tests {
    use super::{
        SagaRecordWire, abbreviate_hex_id, chain_slug_to_id, convert_saga_wire,
        humanize_chain_short,
    };

    fn make_wire(saga_id: &str, src_chain: &str, dst_chain: &str) -> SagaRecordWire<'static> {
        SagaRecordWire {
            saga_id: saga_id.to_owned(),
            sender: None,
            recipient: None,
            protocol: "across".to_owned(),
            state: "settled".to_owned(),
            src_chain: src_chain.to_owned(),
            dst_chain: dst_chain.to_owned(),
            amount_in_raw: "1000000".to_owned(),
            verified_delivered_amount_raw: Some("999500".to_owned()),
            source_tx_hash: None,
            dst_block_number: Some(42),
            dst_block_hash: None,
        }
    }

    #[test]
    fn saga_short_tail_and_chain_helpers_match_reference() {
        for raw_id in [
            "",
            "0x",
            "0x0x",
            "0xabc",
            "0x123456",
            "0xdeadbeef123456",
            "0xαβγδεζηθ",
            "saga-unicode-日本",
        ] {
            let ref_tail: String = raw_id
                .trim_start_matches("0x")
                .chars()
                .rev()
                .take(6)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let expected_short = if ref_tail.is_empty() {
                abbreviate_hex_id(raw_id)
            } else {
                ref_tail
            };
            let rec = convert_saga_wire(make_wire(raw_id, " Base ", "ARB"));
            assert_eq!(rec.saga_id, raw_id);
            assert_eq!(rec.saga_id_short, expected_short);
            assert_eq!(rec.src_chain_id, 8453);
            assert_eq!(rec.src_chain_label, "Base");
            assert_eq!(rec.dst_chain_id, 42161);
            assert_eq!(rec.dst_chain_label, "ARB");
        }

        for (slug, cid, exp_id, exp_label) in [
            (" OPTIMISM ", 1, 10, "OP"),
            ("op", 1, 10, "OP"),
            ("Base", 1, 8453, "Base"),
            ("Arbitrum", 1, 42161, "ARB"),
            ("  arb  ", 1, 42161, "ARB"),
            ("Mainnet", 999, 1, "ETH"),
            ("ETHEREUM", 999, 1, "ETH"),
            ("eth", 999, 1, "ETH"),
            ("unknown", 1, 1, "ETH"),
            ("unknown", 10, 1, "OP"),
            ("unknown", 8453, 1, "Base"),
            ("unknown", 42161, 1, "ARB"),
            ("unknown", 777, 1, "Chain 777"),
        ] {
            assert_eq!(chain_slug_to_id(slug), exp_id);
            assert_eq!(humanize_chain_short(slug, cid), exp_label);
        }
    }
}

fn humanize_snake(raw: &str) -> String {
    let mut out = String::new();
    for (idx, word) in raw.split(['_', '-']).filter(|w| !w.is_empty()).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            if idx == 0 {
                out.extend(first.to_uppercase());
            } else {
                out.push(first);
            }
            out.push_str(chars.as_str());
        }
    }
    if out.is_empty() {
        "Simulation Alert".to_owned()
    } else {
        out
    }
}

fn parse_i128_opt(raw: Option<&str>) -> i128 {
    raw.map_or(0, parse_i128_str)
}

fn parse_i128_str(raw: &str) -> i128 {
    raw.trim().parse::<i128>().unwrap_or(0)
}

/// Pure integer formatting of wei decimal string into `"0.0000 ETH"` (zero floats!).
fn format_wei_to_eth_display(wei_str: &str) -> String {
    let wei = wei_str.trim().parse::<u128>().unwrap_or(0);
    let whole = wei / 1_000_000_000_000_000_000_u128;
    let frac4 = (wei % 1_000_000_000_000_000_000_u128) / 100_000_000_000_000_u128;
    format!("{whole}.{frac4:04} ETH")
}

/// Pure integer UTC `YYYY-MM-DD` date formatter from Unix seconds (Howard Hinnant's civil algorithm).
#[must_use]
pub fn format_utc_date_from_unix_secs(unix_secs: u64) -> String {
    let z = i64::try_from(unix_secs / 86_400)
        .unwrap_or(0)
        .saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use hpm_app_core::fixtures::{
        DEMO_CLEAN_APPROVAL_DIGEST, DEMO_CLEAN_EXECUTION_ID, DEMO_HOLDER_ADDRESS,
        DEMO_SUBMITTER_ADDRESS,
    };

    use super::*;

    #[test]
    fn transfer_observation_ends_at_its_own_status_even_when_the_body_arrives_late() {
        let start = Instant::now();
        let status = start + Duration::from_millis(1);
        let later = status + Duration::from_secs(1);
        let positions = HttpResponse {
            status: 200,
            body: br#"{"positions":[]}"#.to_vec(),
            request_to_status: start..later,
        };
        let transfers = |status_code| HttpResponse {
            status: status_code,
            body: br#"{"store_configured":true,"sagas":[]}"#.to_vec(),
            request_to_status: start..status,
        };
        let snapshot = assemble_live_snapshot(&positions, Some(transfers(200))).expect("snapshot");
        assert_eq!(snapshot.saga_read, Some(start..status));
        assert_eq!(snapshot.payload.sagas, []);
        let failed = assemble_live_snapshot(&positions, Some(transfers(503))).expect("positions");
        assert!(failed.saga_read.is_none());
    }

    #[test]
    fn paired_fetch_does_not_use_another_wallet_sagas_as_active_or_confirmed_empty() {
        let old = "11".repeat(20);
        let current = "22".repeat(20);
        let positions = format!(r#"{{"owner":"0x{current}","positions":[]}}"#);
        let sagas = format!(
            r#"{{"store_configured":true,"sagas":[{{"saga_id":"retired","sender":"0x{old}","recipient":"0x{old}","amount_in_raw":"123000000"}}]}}"#
        );
        let response = |body: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let (base_url, server) = spawn_one_shot_http_server(vec![
            ("GET /v1/positions", response(&positions)),
            ("GET /v1/sagas", response(&sagas)),
        ]);
        let snapshot = fetch_live_snapshot(&base_url).expect("positions");
        server.join().expect("two requests");
        assert_eq!(snapshot.owner, Some([0x22; 20]));
        assert_eq!(snapshot.payload.sagas, []);
        assert!(snapshot.saga_read.is_none());
    }

    #[test]
    fn scoped_sagas_require_a_full_sender_or_recipient_match() {
        let owner = "aB".repeat(20);
        let other = "cd".repeat(20);
        let mixed = format!(
            r#"{{"store_configured":true,"sagas":[
                {{"saga_id":"other","sender":"0x{other}","recipient":"0x{other}"}},
                {{"saga_id":"out","sender":"0X{owner}","recipient":"0x{other}"}},
                {{"saga_id":"in","sender":"0x{other}","recipient":"0x{owner}"}},
                {{"saga_id":"short","sender":"0xab"}}
            ]}}"#
        );
        let records = parse_saga_list(200, mixed.as_bytes(), Some([0xab; 20])).expect("owned");
        assert_eq!(
            records
                .iter()
                .map(|s| s.saga_id.as_str())
                .collect::<Vec<_>>(),
            ["out", "in"]
        );
        assert_eq!(parse_saga_list(200, mixed.as_bytes(), None), None);
        assert_eq!(parse_saga_list(200, mixed.as_bytes(), Some([1; 20])), None);
    }

    #[test]
    fn only_complete_configured_saga_lists_can_confirm_an_empty_store() {
        let empty = br#" {"schema_version":"1.0.0","store_configured":true,"sagas":[]}"#;
        assert_eq!(parse_saga_list(200, empty, None), Some(Vec::new()));
        for status in [204, 206, 500] {
            assert_eq!(parse_saga_list(status, empty, None), None);
        }
        for body in [
            r#"{"store_configured":false,"sagas":[]}"#,
            r#"{"store_configured":false,"sagas":[{"saga_id":"stale"}]}"#,
            r#"{"sagas":[]}"#,
            r#"{"store_configured":true}"#,
            r#"{"store_configured":true,"sagas":null}"#,
            r#"{"store_configured":true,"sagas":[{}]}"#,
            r#"{"store_configured":true,"sagas":[]"#,
            "[true,[]]",
        ] {
            assert_eq!(parse_saga_list(200, body.as_bytes(), None), None, "{body}");
        }
        let active = br#"{"store_configured":true,"sagas":[{"saga_id":"live"}]}"#;
        let records = parse_saga_list(200, active, Some([0; 20])).expect("configured store");
        assert_eq!(records.first().expect("one saga").saga_id, "live");
    }

    #[test]
    fn portfolio_identity_uses_only_the_full_top_level_address() {
        let parse = |json: &str| {
            serde_json::from_str::<PortfolioSnapshotWire>(json)
                .expect("portfolio")
                .owner_address()
        };
        for encoded in ["ab", "aB", "AB"] {
            let json = format!(r#"{{"owner":"0x{}"}}"#, encoded.repeat(20));
            assert_eq!(parse(&json), Some([0xab; 20]));
        }
        for json in [
            "{}",
            r#"{"owner":null}"#,
            r#"{"owner":"••••"}"#,
            r#"{"owner":"0x1234"}"#,
            r#"{"owner":"0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}"#,
        ] {
            assert_eq!(parse(json), None);
        }
    }

    fn read_full_http_request(sock: &mut std::net::TcpStream) -> String {
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let mut received = Vec::new();
        let mut chunk = [0_u8; 1024];
        let mut header_end: Option<usize> = None;
        let mut expected_total: Option<usize> = None;
        while let Ok(n) = sock.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..n) {
                received.extend_from_slice(slice);
            }
            if header_end.is_none()
                && let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let body_start = pos.saturating_add(4);
                header_end = Some(body_start);
                let headers = received
                    .get(..pos)
                    .map_or_default(|b| String::from_utf8_lossy(b));
                let content_len = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected_total = Some(body_start.saturating_add(content_len));
            }
            if let Some(total) = expected_total
                && received.len() >= total
            {
                break;
            }
        }
        String::from_utf8_lossy(&received).into_owned()
    }

    #[test]
    fn cancelling_history_interrupts_only_the_active_read_on_a_reused_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("address"));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("runtime");
        let query = |seq| {
            runtime.spawn(query_history(
                base.clone(),
                seq,
                DEMO_HOLDER_ADDRESS.to_owned(),
                30,
                1_795_876_200_000,
            ))
        };
        let first = query(1);
        let (mut socket, _) = listener.accept().expect("first request");
        drop(listener);
        assert!(read_full_http_request(&mut socket).starts_with("POST /v1/analyze "));
        let body = format!(r#"{{"address":"{DEMO_HOLDER_ADDRESS}"}}"#);
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("send first report");
        let report = runtime
            .block_on(first)
            .expect("join first")
            .expect("first report");
        assert_eq!(report.payload.request_seq, 1);

        // The successful future has been dropped. Its socket must still be usable.
        let second = query(2);
        assert!(read_full_http_request(&mut socket).starts_with("POST /v1/analyze "));
        second.abort();
        assert!(
            runtime
                .block_on(second)
                .is_err_and(|err| err.is_cancelled())
        );
        // read_full_http_request set a bounded read timeout. The worker must
        // close without waiting for any response from this server.
        let closed = socket.read(&mut [0; 1]);
        drop(socket);
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );
    }

    fn spawn_one_shot_http_server(
        responses: Vec<(&'static str, String)>,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback");
        let port = listener.local_addr().expect("local_addr").port();
        let remaining = Arc::new(Mutex::new(responses));
        let handle = thread::spawn(move || {
            let total = remaining.lock().len();
            let mut workers = Vec::with_capacity(total);
            for _ in 0..total {
                if let Ok((mut sock, _)) = listener.accept() {
                    let rem = Arc::clone(&remaining);
                    workers.push(thread::spawn(move || {
                        let req_raw = read_full_http_request(&mut sock);
                        let req_line = req_raw.lines().next().unwrap_or("");
                        let raw_http = {
                            let mut guard = rem.lock();
                            let pos = guard
                                .iter()
                                .position(|(prefix, _)| req_line.starts_with(prefix))
                                .unwrap_or(0);
                            if pos < guard.len() {
                                guard.remove(pos).1
                            } else {
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()
                            }
                        };
                        let _ = sock.write_all(raw_http.as_bytes());
                        let _ = sock.flush();
                        let _ = sock.shutdown(std::net::Shutdown::Write);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut drain = [0_u8; 64];
                        while let Ok(n) = sock.read(&mut drain) {
                            if n == 0 {
                                break;
                            }
                        }
                    }));
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    fn gzipped(payload: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(payload).expect("compress");
        encoder.finish().expect("gzip trailer")
    }

    #[test]
    fn compressed_positions_require_valid_trailers_and_both_size_limits() {
        let path = "/v1/positions";
        let mut compressed = gzipped(&vec![b' '; MAX_RESPONSE_BYTES]);
        assert_eq!(
            decode_gzip(&compressed, path).expect("at limit").len(),
            MAX_RESPONSE_BYTES
        );
        compressed.extend(gzipped(b" "));
        for body in [compressed, vec![0; MAX_RESPONSE_BYTES + 1]] {
            assert!(matches!(
                decode_gzip(&body, path),
                Err(BackendError::Protocol { detail, .. }) if detail.contains("byte limit")
            ));
        }

        let mut body = gzipped(b"{}");
        let _ = body.pop();
        assert!(decode_gzip(&body, path).is_err());
        body.push(1);
        assert!(decode_gzip(&body, path).is_err());
        let mut trailing = gzipped(b"{}");
        trailing.extend(b"unexpected");
        assert!(decode_gzip(&trailing, path).is_err());
    }

    #[test]
    fn positions_negotiate_gzip_per_request_on_a_pooled_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("loopback");
        let url = ParsedHttpUrl::parse(&format!("http://{address}/prefix")).expect("url");
        let worker = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("request");
            let coding = "Content-Encoding: GZip\r\n";
            let body = gzipped(b"first");
            let mut second = gzipped(b"sec");
            second.extend(gzipped(b"ond"));
            let plain = "Content-Encoding: identity\r\n";
            let unsupported = "Content-Encoding: br\r\n";
            let positions = "/v1/positions";
            for (path, headers, data, chunked) in [
                (positions, coding, body.as_slice(), false),
                ("/healthz", "", b"healthy".as_slice(), false),
                (positions, plain, b"plain".as_slice(), false),
                (positions, coding, second.as_slice(), true),
                (positions, unsupported, b"".as_slice(), false),
            ] {
                let request = read_full_http_request(&mut socket);
                assert!(request.starts_with(&format!("GET /prefix{path} ")));
                assert_eq!(
                    request.contains("Accept-Encoding: gzip\r\n"),
                    path == positions
                );
                let framing = if chunked {
                    format!("Transfer-Encoding: chunked\r\n\r\n{:x}\r\n", data.len())
                } else {
                    format!("Content-Length: {}\r\n\r\n", data.len())
                };
                let mut response = format!("HTTP/1.1 200 OK\r\n{headers}{framing}").into_bytes();
                response.extend(data);
                if chunked {
                    response.extend(b"\r\n0\r\n\r\n");
                }
                socket.write_all(&response).expect("response");
            }
            let closed = socket.read(&mut [0; 1]);
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|err| err.kind() == std::io::ErrorKind::ConnectionReset)
            );
        });
        let get = |path| http_request(&url, "GET", path, None, &[]);
        assert_eq!(get("/v1/positions").expect("gzip").body, b"first");
        assert_eq!(get("/healthz").expect("unrelated").body, b"healthy");
        assert_eq!(get("/v1/positions").expect("plain").body, b"plain");
        assert_eq!(get("/v1/positions").expect("chunked gzip").body, b"second");
        assert!(matches!(
            get("/v1/positions"),
            Err(BackendError::Protocol { .. })
        ));
        worker.join().expect("pooled responses");
    }

    #[test]
    fn multiple_content_encodings_do_not_fall_back_to_plain_json() {
        for headers in [
            "Content-Encoding: gzip, identity",
            "Content-Encoding: identity\r\nContent-Encoding: identity",
        ] {
            let response = format!(
                "HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            let (base, worker) = spawn_one_shot_http_server(vec![("GET /v1/positions", response)]);
            let url = ParsedHttpUrl::parse(&base).expect("url");
            assert!(matches!(
                http_request(&url, "GET", "/v1/positions", None, &[]),
                Err(BackendError::Protocol { .. })
            ));
            worker.join().expect("server");
        }
    }

    #[test]
    fn chunked_body_reads_fragments_and_leaves_the_next_response_intact() {
        let next = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let wire = b"3;ext=yes\r\nab"
            .as_slice()
            .chain(b"c\r\n4\r\nd\r\n\xff\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n".as_slice())
            .chain(next.as_slice());
        let mut reader = BufReader::with_capacity(2, wire);
        let body = read_chunked_body(&mut reader, "/positions").expect("fragmented chunks");
        assert_eq!(body, b"abcd\r\n\xff");
        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining).expect("next response");
        assert_eq!(remaining, next);
    }

    #[test]
    fn chunked_body_rejects_truncation_and_oversized_totals() {
        let mut truncated = b"1\r\na\r\n3\r\nbc".as_slice();
        assert!(matches!(
            read_chunked_body(&mut truncated, "/positions"),
            Err(BackendError::Protocol { path, detail })
                if path == "/positions" && detail == "chunk body read failed: failed to fill whole buffer"
        ));

        for len in [MAX_RESPONSE_BYTES, usize::MAX] {
            let wire = format!("1\r\na\r\n{len:x}\r\nunread");
            let mut reader = wire.as_bytes();
            assert!(matches!(
                read_chunked_body(&mut reader, "/positions"),
                Err(BackendError::Protocol { path, detail })
                    if path == "/positions"
                        && detail == format!("chunked response exceeds {MAX_RESPONSE_BYTES} byte limit")
            ));
            assert_eq!(reader, b"unread");
        }
    }

    #[test]
    fn parses_http_urls_and_rejects_injection_or_unsupported_schemes() {
        let u = ParsedHttpUrl::parse("http://127.0.0.1:8787/api/").expect("valid loopback");
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 8787);
        assert_eq!(u.base_path, "/api");

        assert!(ParsedHttpUrl::parse("https://example.com").is_err());
        assert!(ParsedHttpUrl::parse("http://127.0.0.1:8787\r\nX-Bad: 1").is_err());
        assert!(ParsedHttpUrl::parse("").is_err());
    }

    #[test]
    fn utc_date_and_wei_formatting_are_exact_integer_math() {
        assert_eq!(format_utc_date_from_unix_secs(0), "1970-01-01");
        assert_eq!(format_utc_date_from_unix_secs(1_795_876_200), "2026-11-28");
        assert_eq!(format_wei_to_eth_display("0"), "0.0000 ETH");
        assert_eq!(
            format_wei_to_eth_display("1250000000000000000"),
            "1.2500 ETH"
        );
    }

    #[test]
    fn flatten_positions_moves_strings_and_visits_look_through_children_in_order() {
        let snap: PortfolioSnapshotWire = serde_json::from_str(
            r#"{"positions":[
                {"position_id":"parent","label":"Deposit","protocol":"aave","chain":"base",
                 "risk_flags":["first","second"],"children":[
                    {"position_id":"hidden","label":"Wrapper","protocol":"lp","chain":"base",
                     "is_look_through_only":true,"risk_flags":["hidden"],"children":[
                        {"position_id":"nested","label":"Loan","protocol":"lending","chain":"eth",
                         "health_factor_bps":11499,"dual_valuation":{"onchain_mark_base":" 123 ",
                         "swap_realizable_base":"-42","inefficiency_gap_bps":25}}
                    ]},
                    {"position_id":"sibling","label":"LP","protocol":"dex","chain":"base"}
                ]},
                {"position_id":"last","label":"Cash","protocol":"wallet","chain":"base"}
            ]}"#,
        )
        .expect("nested snapshot");
        let root = snap.positions.first().expect("parent");
        let buffers = [
            root.position_id.as_ptr(),
            root.label.as_ptr(),
            root.protocol.as_ptr(),
            root.chain.as_ptr(),
            root.risk_flags.first().expect("first flag").as_ptr(),
        ];

        let mut rows = Vec::new();
        flatten_positions(snap.positions, &mut rows);
        let [parent, nested, sibling, last]: &[_; 4] =
            rows.as_slice().try_into().expect("four rows");
        assert_eq!(
            [&parent.id, &nested.id, &sibling.id, &last.id],
            ["parent", "nested", "sibling", "last"]
        );
        assert_eq!(
            buffers,
            [
                parent.id.as_ptr(),
                parent.label.as_ptr(),
                parent.protocol.as_ptr(),
                parent.chain.as_ptr(),
                parent.attention_reason.as_ref().expect("reason").as_ptr(),
            ]
        );
        assert_eq!(parent.attention_reason.as_deref(), Some("first"));
        assert!(parent.needs_attention);
        assert_eq!(parent.tone, StatusTone::Saffron);
        assert_eq!(nested.firn_mark_raw, 123);
        assert_eq!(nested.ice_realizable_raw, -42);
        assert_eq!(nested.exit_gap_bps, 25);
        assert_eq!(nested.health_factor_bps, Some(11_499));
        assert!(nested.needs_attention);
        assert_eq!(nested.attention_reason, None);
        assert_eq!(nested.tone, StatusTone::Garnet);
        assert!(!sibling.needs_attention);
        assert_eq!(sibling.tone, StatusTone::Lagoon);
    }

    #[test]
    fn end_to_end_http_positions_simulate_execute_analyze_and_sse_against_local_mock() {
        let health_body =
            r#"{"status":"alive","service":"hpm-api","schema_version":"1.0.0","uptime_secs":42}"#;
        let health_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            health_body.len(),
            health_body
        );

        let pos_body = r#"{"schema_version":"1.0.0","owner":"0x1111000000000000000000000000000000001111","base_currency":"8453:USDC","block_refs":[{"chain":"base","chain_id":8453,"number":54218499,"hash":"0x8f4c0000000000000000000000000000000000000000000000000000000057e3","timestamp":1795876200}],"observed_unix_ms":1795876200000,"positions":[{"position_id":"pos_live_1","label":"Live Aerodrome LP","chain":"base","protocol":"aerodrome","is_look_through_only":false,"dual_valuation":{"onchain_mark_base":"100000000000","swap_realizable_base":"99600000000","inefficiency_gap_bps":40,"status":"nominal"},"risk_flags":[],"children":[]}]}"#;
        // Exercise Transfer-Encoding: chunked decoding!
        let pos_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            pos_body.len(),
            pos_body
        );
        let sagas_body = r#"{"schema_version":"1.0.0","store_configured":true,"sagas":[]}"#;
        let sagas_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            sagas_body.len(),
            sagas_body
        );

        let sim_body = format!(
            r#"{{"schema_version":"1.0.0","plan_id":"0x9999000000000000000000000000000000000000000000000000000000009999","execution_id":"{DEMO_CLEAN_EXECUTION_ID}","approval_digest":"{DEMO_CLEAN_APPROVAL_DIGEST}","approval_digest_suffix":"bc8299","confirmation_tier":"tier_1_clean","simulation_mode":"live_fork","guard_verified_onchain":true,"can_approve":true,"signable":true,"report":{{"risk_alerts":[]}},"certificate":{{"execution_id":"{DEMO_CLEAN_EXECUTION_ID}","approval_digest":"{DEMO_CLEAN_APPROVAL_DIGEST}","block_ref":{{"chain":"base","chain_id":8453,"number":54218499,"hash":"0x8f4c0000000000000000000000000000000000000000000000000000000057e3","timestamp":1795876200}},"mandate_hash":"0x1111000000000000000000000000000000000000000000000000000000001111","expires_at_unix_secs":1795876320,"simulation_outcome_digest":"0x2222000000000000000000000000000000000000000000000000000000002222"}},"dual_valuation":{{"onchain_mark_base":"42805000000","swap_realizable_base":"42630500000","inefficiency_gap_bps":41,"friction_breakdown":{{"gas_cost_base":"14500000","protocol_exit_fees_base":"45000000","slippage_base":"115000000","unexplained_leak_base":"0"}}}},"guard_pin_receipts":[{{"guard_address":"0x3333000000000000000000000000000000003333","min_output_check_count":2,"health_check_count":1,"codehash_pin_count":4,"status":"enforced_verified"}}],"unsigned_tx_count":1}}"#
        );
        let sim_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            sim_body.len(),
            sim_body
        );
        let exec_body = format!(
            r#"{{"schema_version":"1.0.0","unsigned_transactions":[{{"chain_id":8453,"from":"{DEMO_SUBMITTER_ADDRESS}","to":"0x3333000000000000000000000000000000003333","nonce":77,"value_wei":"0","max_fee_per_gas_wei":"4000000000","gas_limit":350000,"data_hex":"0x1234","calldata_blake3":"0x4444444444444444444444444444444444444444444444444444444444444444"}}]}}"#
        );
        let exec_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            exec_body.len(),
            exec_body
        );

        let analyze_body = format!(
            r#"{{"schema_version":"1.0.0","address":"{DEMO_HOLDER_ADDRESS}","chain":"base","export":{{"summary":{{"cumulative_twr_bps":842,"cumulative_mwr_bps":790}},"series":[{{"timestamp_unix_secs":1795876200,"chain":"base","block_number":54218499,"onchain_mark_base_raw":"100000000000","swap_realizable_base_raw":"99600000000","inefficiency_gap_bps":40}}]}},"reconciliation_csv":"date,mark\n2026-11-28,100000\n","reconciliation_json":"{{\"ok\":true}}"}}"#
        );
        let analyze_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            analyze_body.len(),
            analyze_body
        );

        let sse_http = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nid: evt-42\nevent: heartbeat\ndata: {\"unix_ms\":1795876201000}\n\nid: evt-43\nevent: stream.resync_required\ndata: {\"reason\":\"lagged\"}\n\n".to_owned();

        let (base_url, handle) = spawn_one_shot_http_server(vec![
            ("GET /healthz", health_http),
            ("GET /v1/positions", pos_http),
            ("GET /v1/sagas", sagas_http),
            ("POST /v1/simulate", sim_http),
            ("POST /v1/execute", exec_http),
            ("POST /v1/analyze", analyze_http),
            ("GET /v1/events", sse_http),
        ]);

        let health = probe_health(&base_url).expect("healthz");
        assert_eq!(health.service, "hpm-api");
        assert_eq!(health.uptime_secs, 42);

        let snap = fetch_live_snapshot(&base_url).expect("positions");
        assert!(snap.saga_read.is_some());
        assert_eq!(snap.payload.sagas, []);
        assert_eq!(
            snap.owner.map(hex::encode),
            Some("1111000000000000000000000000000000001111".to_owned())
        );
        let snap = snap.payload;
        assert_eq!(snap.block_number, 54_218_499);
        assert_eq!(snap.fleet_rows.len(), 1);
        let row = snap.fleet_rows.first().expect("live position");
        assert_eq!(row.id, "pos_live_1");
        assert_eq!(row.label, "Live Aerodrome LP");
        assert_eq!(row.protocol, "aerodrome");
        assert_eq!(row.chain, "base");
        assert_eq!(row.firn_mark_raw, 100_000_000_000);
        assert_eq!(row.ice_realizable_raw, 99_600_000_000);

        let sim = simulate_strategy(&base_url, 9, "test.hcl", "abcd", "workspace \"w\" {}")
            .expect("simulate");
        assert_eq!(sim.request_seq, 9);
        let cert = sim.certificate.expect("cert minted");
        assert!(cert.guard_verified);
        let unsigned = cert.unsigned_execution.expect("unsigned tx attached");
        assert_eq!(unsigned.nonce, 77);
        assert!(unsigned.is_complete_and_valid());

        let hist = fetch_history_analytics(
            &base_url,
            10,
            DEMO_HOLDER_ADDRESS,
            90,
            1_795_876_200_000,
            &Mutex::default(),
        )
        .expect("analyze");
        assert_eq!(hist.payload.address, DEMO_HOLDER_ADDRESS);
        assert_eq!(hist.payload.twr_bps, 842);
        assert_eq!(hist.payload.points.len(), 1);
        assert!(hist.reconciliation_csv.contains("2026-11-28"));

        let sse = poll_sse_events(&base_url, Some("evt-41")).expect("sse");
        assert_eq!(sse.events.len(), 2);
        assert_eq!(sse.last_event_id.as_deref(), Some("evt-43"));
        assert_eq!(
            sse.events.get(1).map(|e| e.event.as_str()),
            Some("stream.resync_required")
        );

        let _ = handle.join();
    }

    #[test]
    fn reconcile_nonce_fails_closed_without_fabricating_abandoned_when_unreachable() {
        let obs = reconcile_nonce_on_chain(
            "http://127.0.0.1:1",
            "intent_0001_bc8299",
            8453,
            DEMO_SUBMITTER_ADDRESS,
            77,
            None,
            1_795_876_210_000,
        );
        assert_eq!(obs.wallet_feedback, WalletFeedback::None);
    }

    #[test]
    fn keep_alive_pool_reuses_connections_across_concurrent_snapshot_fetches() {
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive mock");
        let port = listener.local_addr().expect("addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = Arc::clone(&done);
        let _ = listener.set_nonblocking(true);

        let pos_body = r#"{"schema_version":"1.0.0","owner":"0x1111000000000000000000000000000000001111","base_currency":"8453:USDC","block_refs":[{"chain":"base","chain_id":8453,"number":54218499,"hash":"0x8f4c0000000000000000000000000000000000000000000000000000000057e3","timestamp":1795876200}],"observed_unix_ms":1795876200000,"positions":[]}"#;
        let sagas_body = r#"{"schema_version":"1.0.0","store_configured":true,"sagas":[]}"#;

        let srv = thread::spawn(move || {
            let mut workers = Vec::new();
            while !done_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        accepted_srv.fetch_add(1, Ordering::SeqCst);
                        let done_w = Arc::clone(&done_srv);
                        workers.push(thread::spawn(move || {
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                            let mut buf = Vec::new();
                            let mut chunk = [0_u8; 2048];
                            while !done_w.load(Ordering::Acquire) {
                                let hdr_end = loop {
                                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                        break Some(p + 4);
                                    }
                                    match sock.read(&mut chunk) {
                                        Ok(0) => break None,
                                        Ok(n) => {
                                            if let Some(sl) = chunk.get(..n) {
                                                buf.extend_from_slice(sl);
                                            }
                                        }
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                std::io::ErrorKind::WouldBlock
                                                    | std::io::ErrorKind::TimedOut
                                            ) =>
                                        {
                                            if done_w.load(Ordering::Acquire) {
                                                break None;
                                            }
                                        }
                                        Err(_) => break None,
                                    }
                                };
                                let Some(end) = hdr_end else { break };
                                let req = buf
                                    .get(..end)
                                    .map_or_default(|b| String::from_utf8_lossy(b).into_owned());
                                buf.drain(..end);
                                let first = req.lines().next().unwrap_or("");
                                let body = if first.contains("/v1/sagas") {
                                    sagas_body
                                } else {
                                    pos_body
                                };
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                if sock.write_all(resp.as_bytes()).is_err() {
                                    break;
                                }
                                let _ = sock.flush();
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let base_url = format!("http://127.0.0.1:{port}");
        for _ in 0..3 {
            let snap = fetch_live_snapshot(&base_url)
                .expect("snapshot fetch")
                .payload;
            assert_eq!(snap.block_number, 54_218_499);
            assert_eq!(snap.fleet_rows, []);
        }
        // 3 fetches = 6 HTTP requests, yet at most 2 TCP connections should be opened thanks to pooling!
        assert!(
            accepted.load(Ordering::SeqCst) <= 2,
            "expected <= 2 pooled TCP connections across 6 requests, saw {}",
            accepted.load(Ordering::SeqCst)
        );
        done.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn sse_backoff_checks_cancellation_before_parking() {
        let stop = Arc::new(SseStop::default());
        drop(SseStreamStopHandle {
            stop: Arc::clone(&stop),
            worker: None,
        });
        let start = Instant::now();
        assert!(sleep_interruptible(
            SSE_RECONNECT_MAX_BACKOFF_MS,
            &stop.requested
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn sse_backoff_ignores_an_unrelated_unpark() {
        let start = Instant::now();
        thread::current().unpark();
        assert!(!sleep_interruptible(30, &AtomicBool::new(false)));
        assert!(start.elapsed() >= Duration::from_millis(30));
    }

    #[test]
    fn dropping_sse_handle_interrupts_offline_backoff() {
        let (url, server) = spawn_one_shot_http_server(vec![(
            "GET /v1/events",
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_owned(),
        )]);
        let (mut rx, stop) = spawn_sse_stream_channel(
            url,
            Arc::new(Mutex::new(None)),
            SSE_RECONNECT_MAX_BACKOFF_MS,
            SSE_RECONNECT_MAX_BACKOFF_MS,
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio rt");
        rt.block_on(async {
            let signal = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("waiting for failed connection");
            assert!(matches!(
                signal,
                Some(SseStreamSignal::Disconnected {
                    reason,
                    backoff_ms: SSE_RECONNECT_MAX_BACKOFF_MS,
                }) if reason.contains("503")
            ));
            // Give the worker time to park after publishing the disconnect.
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(stop);
            let next = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("worker must exit before the 10s backoff expires");
            assert_eq!(next, None);
        });
        server.join().expect("server thread");
    }

    #[test]
    fn stopping_an_open_sse_stream_does_not_flush_an_unterminated_event() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let _ = read_full_http_request(&mut sock);
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n\
                  id: 1\nevent: heartbeat\ndata: {}\n\n\
                  id: 2\nevent: portfolio.updated\ndata: {}\n",
            )
            .expect("events");
            let mut buf = [0_u8; 1];
            let _ = sock.read(&mut buf);
        });

        let cursor = Arc::new(Mutex::new(None));
        let (mut rx, stop) = spawn_sse_stream_channel(url, Arc::clone(&cursor), 250, 10_000);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio rt");
        rt.block_on(async {
            assert_eq!(rx.recv().await, Some(SseStreamSignal::Connected));
            assert!(matches!(
                rx.recv().await,
                Some(SseStreamSignal::Event(SseParsedEvent { id: Some(id), .. })) if id == "1"
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(stop);
            let next = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("worker must stop before the idle timeout");
            assert_eq!(next, None);
        });
        assert_eq!(cursor.lock().as_deref(), Some("1"));
        server.join().expect("server");
    }

    #[test]
    fn persistent_sse_stream_delivers_portfolio_updated_and_resumes_with_last_event_id() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind sse mock");
        let port = listener.local_addr().expect("addr").port();
        let saw_last_event_id = Arc::new(Mutex::new(None::<String>));
        let saw_cl = Arc::clone(&saw_last_event_id);

        let srv = thread::spawn(move || {
            // Connection 1: emit chunked portfolio.updated id:701 then abruptly drop!
            if let Ok((mut sock, _)) = listener.accept() {
                let _ = read_full_http_request(&mut sock);
                let frame = "id: 701\nevent: portfolio.updated\ndata: {\"chain_id\":8453}\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n",
                    frame.len(),
                    frame
                );
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
                // Abrupt disconnect without sending terminating 0 chunk
                drop(sock);
            }
            // Connection 2: verify Last-Event-ID: 701 header and deliver resumed event id:702
            if let Ok((mut sock, _)) = listener.accept() {
                let req = read_full_http_request(&mut sock);
                let header_val = req.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("last-event-id") {
                        Some(v.trim().to_owned())
                    } else {
                        None
                    }
                });
                *saw_cl.lock() = header_val;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nid: 702\nevent: portfolio.updated\ndata: {\"resumed\":true}\n\n";
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
                thread::sleep(Duration::from_millis(200));
            }
        });

        let cursor = Arc::new(Mutex::new(None));
        let (mut rx, stop_handle) = spawn_sse_stream_channel(
            format!("http://127.0.0.1:{port}"),
            Arc::clone(&cursor),
            30,
            120,
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio rt");
        let events = rt.block_on(async {
            let mut got = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while got.len() < 2 {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for resumed SSE events");
                if let Ok(Some(sig)) = tokio::time::timeout(rem, rx.recv()).await
                    && let SseStreamSignal::Event(ev) = sig
                {
                    got.push(ev);
                }
            }
            got
        });

        assert_eq!(events.len(), 2);
        assert_eq!(
            events.first().map(|e| e.event.as_str()),
            Some("portfolio.updated")
        );
        assert_eq!(events.first().and_then(|e| e.id.as_deref()), Some("701"));
        assert_eq!(events.get(1).and_then(|e| e.id.as_deref()), Some("702"));
        assert_eq!(saw_last_event_id.lock().as_deref(), Some("701"));
        assert_eq!(cursor.lock().as_deref(), Some("702"));
        drop(stop_handle);
        let _ = srv.join();
    }

    #[test]
    fn persistent_sse_enforces_per_read_idle_timeout_and_preserves_active_stream_lifetime() {
        assert_eq!(SSE_STREAM_IDLE_TIMEOUT, Duration::from_secs(20));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind idle-timeout sse server");
        let port = listener.local_addr().expect("addr").port();
        let saw_last_event_id = Arc::new(Mutex::new(None::<String>));
        let saw_cl = Arc::clone(&saw_last_event_id);

        let srv = thread::spawn(move || {
            // Connection 1: stays alive beyond 2x idle_timeout via keep-alive comments, then
            // goes completely silent while keeping TCP open (simulating a blackholed socket).
            if let Ok((mut sock, _)) = listener.accept() {
                let _ = read_full_http_request(&mut sock);
                let _ = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nid: 801\nevent: portfolio.updated\ndata: {\"phase\":1}\n\n",
                );
                let _ = sock.flush();
                // Send 4 heartbeats spaced 60ms apart (240ms > 150ms idle timeout) so an active
                // stream must stay connected across its unbounded lifetime.
                for _ in 0..4 {
                    thread::sleep(Duration::from_millis(60));
                    let _ = sock.write_all(b": keepalive\n\n");
                    let _ = sock.flush();
                }
                let _ =
                    sock.write_all(b"id: 802\nevent: portfolio.updated\ndata: {\"phase\":2}\n\n");
                let _ = sock.flush();
                // Now blackhole the socket well past the 150ms idle watchdog without closing it.
                thread::sleep(Duration::from_millis(700));
            }
            // Connection 2: client must have dropped connection 1 on idle timeout and reconnected
            // carrying Last-Event-ID: 802.
            if let Ok((mut sock, _)) = listener.accept() {
                let req = read_full_http_request(&mut sock);
                let header_val = req.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("last-event-id") {
                        Some(v.trim().to_owned())
                    } else {
                        None
                    }
                });
                *saw_cl.lock() = header_val;
                let _ = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nid: 803\nevent: portfolio.updated\ndata: {\"phase\":3}\n\n",
                );
                let _ = sock.flush();
                thread::sleep(Duration::from_millis(200));
            }
        });

        let cursor = Arc::new(Mutex::new(None));
        let (mut rx, stop_handle) = spawn_sse_stream_channel_with_idle_timeout(
            format!("http://127.0.0.1:{port}"),
            Arc::clone(&cursor),
            20,
            80,
            Duration::from_millis(150),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio rt");
        let (signals, idle_drop_reason) = rt.block_on(async {
            let mut got_ids = Vec::new();
            let mut drop_reason = None;
            let mut connected_before_802 = 0_usize;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while got_ids.len() < 3 {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(
                    !rem.is_zero(),
                    "timed out waiting for idle-timeout SSE recovery"
                );
                if let Ok(Some(sig)) = tokio::time::timeout(rem, rx.recv()).await {
                    match sig {
                        SseStreamSignal::Connected if got_ids.len() < 2 => {
                            connected_before_802 += 1;
                        }
                        SseStreamSignal::Event(ev) => {
                            got_ids.push(ev.id.unwrap_or_default());
                        }
                        SseStreamSignal::Disconnected { reason, .. } => {
                            drop_reason = Some(reason);
                        }
                        SseStreamSignal::Connected => {}
                    }
                }
            }
            assert_eq!(
                connected_before_802, 1,
                "active keep-alive stream must stay on the initial connection past idle_timeout"
            );
            (got_ids, drop_reason)
        });

        assert_eq!(signals, vec!["801", "802", "803"]);
        assert!(
            idle_drop_reason
                .as_deref()
                .is_some_and(|r| r.contains("idle timeout")),
            "blackholed stream must disconnect with idle timeout reason, got {idle_drop_reason:?}"
        );
        assert_eq!(saw_last_event_id.lock().as_deref(), Some("802"));
        assert_eq!(cursor.lock().as_deref(), Some("803"));
        drop(stop_handle);
        let _ = srv.join();
    }

    #[test]
    fn chunked_sse_resumes_split_utf8_and_crlf_after_timeouts() {
        struct Timeout(std::io::ErrorKind);
        impl Read for Timeout {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
        }

        for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
            let mut decoder = SseStreamLineDecoder::new(true);
            // Pause inside é in the first chunk. The SSE line's LF starts the next chunk.
            let mut first = BufReader::new(b"9\r\ndata: \xc3".as_slice().chain(Timeout(kind)));
            assert!(matches!(
                decoder.next_line(&mut first),
                SseLineRead::Progress
            ));
            for _ in 0..2 {
                assert!(matches!(
                    decoder.next_line(&mut first),
                    SseLineRead::Timeout
                ));
                assert_eq!(decoder.scanned_len, b"data: \xc3".len());
            }

            let mut rest = b"\xa9\r\r\n3\r\n\n\r\n\r\n0\r\n\r\n".as_slice();
            for expected in ["data: é\r\n", "\r\n"] {
                assert!(
                    matches!(decoder.next_line(&mut rest), SseLineRead::Line(s) if s == expected)
                );
            }
            assert!(matches!(decoder.next_line(&mut rest), SseLineRead::Eof(_)));
        }
    }

    #[test]
    fn chunked_sse_preserves_all_buffered_frames_after_a_split_line() {
        let tail =
            "alive\n\nid: 1\nevent: heartbeat\ndata: {}\n\nid: 2\nevent: heartbeat\ndata: {}\n\n";
        let wire = format!("6\r\n: keep\r\n{:x}\r\n{tail}\r\n0\r\n\r\n", tail.len());
        let mut reader = wire.as_bytes();
        let mut decoder = SseStreamLineDecoder::new(true);
        for expected in format!(": keep{tail}").split_inclusive('\n') {
            assert!(
                matches!(decoder.next_line(&mut reader), SseLineRead::Line(s) if s == expected)
            );
        }
        assert!(
            matches!(decoder.next_line(&mut reader), SseLineRead::Eof(reason)
            if reason == "chunked SSE stream terminated cleanly")
        );
    }

    #[test]
    fn chunked_sse_does_not_emit_partial_lines_on_disconnect() {
        for (wire, reason) in [
            ("a\r\ndata: ", "chunked SSE stream truncated"),
            ("6\r\ndata: \r\n", "chunked SSE stream closed"),
        ] {
            let mut decoder = SseStreamLineDecoder::new(true);
            assert!(
                matches!(decoder.next_line(&mut wire.as_bytes()), SseLineRead::Eof(s) if s == reason)
            );
        }
    }
}
