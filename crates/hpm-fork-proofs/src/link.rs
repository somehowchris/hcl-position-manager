//! The harness's one transport to the node it started (ADR-003 C3 and C8, design §11.1).
//!
//! Every request the harness, its clock and the clients it hands out send to the node goes
//! through a [`NodeLink`], over a fresh loopback connection that carries exactly one request
//! (`Connection: close`). The link connects first and only then checks that the child it started
//! still holds its listening socket: on Linux, that the child's descriptor of that socket (found
//! once, when the child reported listening, from `/proc/<pid>/net/tcp` and `/proc/<pid>/fd`)
//! still names the same socket inode, and everywhere that the child is not yet reaped. A bound
//! port cannot be bound again while that socket is open, so a connection that completed before
//! the check went to the child's own listener; an established connection then belongs to the
//! child's socket and cannot be taken over by any other listener. (Checking only that the child
//! is unreaped is not enough: an exiting process closes its sockets before it can be reaped, and
//! another process can bind the port in between.) Nothing is retried and no connection is reused,
//! so no request ever reaches a process that took the port after the child's listener closed: it
//! is refused before its first byte is written. A transport failure on a write
//! (`eth_sendRawTransaction` or a clock RPC) retires the link, because the write may have reached
//! the node and its outcome is unknown.
//!
//! The method on the wire is always [`NodeMethod::name`]: a closed enum holding exactly the reads
//! the harness and the clients it hands out make (every method the workspace's RPC clients send,
//! and `web3_clientVersion` for the local-fork mode check of ADR-003 C6),
//! `eth_sendRawTransaction`, and the two clock RPCs (`evm_increaseTime`, `evm_mine`; ADR-003 C8),
//! which only [`crate::ChainClock`] sends (ADR-003 C4). [`NodeLink::request`] takes a
//! [`NodeMethod`], never a string, so no other method can be sent:
//!
//! ```no_run
//! # use hpm_fork_proofs::{NodeLink, NodeMethod};
//! fn compiles(link: &NodeLink) {
//!     let _mine = link.request::<_, serde_json::Value>(NodeMethod::Mine, ());
//! }
//! ```
//!
//! ```compile_fail
//! # use hpm_fork_proofs::{NodeLink, NodeMethod};
//! fn does_not_compile(link: &NodeLink) {
//!     let _read = link.request::<_, serde_json::Value>("eth_chainId", ());
//! }
//! ```
//!
//! No value of [`NodeLink`] ever leaves this crate: proofs reach the node only through the
//! harness, its [`crate::ChainClock`] and the loopback gateway the harness hands out
//! ([`crate::EphemeralAnvilHarness::rpc_url`]), which serves only the reads and the signed sends.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{B256, Bytes};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::node::NodeChild;

/// The largest answer the link reads from the node.
const MAX_RESPONSE_BYTES: u64 = 256 * 1024 * 1024;

/// Every JSON-RPC method the harness, its clock or a client it hands out may send to its node
/// (ADR-003 C8): reads, signed sends, and the two clock RPCs, which only
/// [`crate::ChainClock`] sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the closed ADR-003 C8 method set; a new method is a deliberate change here"
)]
pub enum NodeMethod {
    /// `web3_clientVersion` (the local-fork mode check of ADR-003 C6).
    ClientVersion,
    /// `eth_chainId`.
    ChainId,
    /// `eth_blockNumber`.
    BlockNumber,
    /// `eth_getBlockByNumber`.
    GetBlockByNumber,
    /// `eth_getBlockByHash`.
    GetBlockByHash,
    /// `eth_getBalance`.
    GetBalance,
    /// `eth_getCode`.
    GetCode,
    /// `eth_getStorageAt`.
    GetStorageAt,
    /// `eth_getTransactionCount`.
    GetTransactionCount,
    /// `eth_getTransactionByHash`.
    GetTransactionByHash,
    /// `eth_getTransactionReceipt`.
    GetTransactionReceipt,
    /// `eth_maxPriorityFeePerGas`.
    MaxPriorityFeePerGas,
    /// `eth_getLogs`.
    GetLogs,
    /// `eth_call`.
    Call,
    /// `debug_traceTransaction` (internal read-only `callTracer` for native payout measurement;
    /// never exposed to handed-out clients).
    DebugTraceTransaction,
    /// `eth_sendRawTransaction`: a transaction signed through `hpm-exec`.
    SendRawTransaction,
    /// `evm_increaseTime`: the first half of a [`crate::ChainClock`] advance.
    IncreaseTime,
    /// `evm_mine`: a [`crate::ChainClock`] block.
    Mine,
}

impl NodeMethod {
    /// Every method, in declaration order.
    pub const ALL: [Self; 18] = [
        Self::ClientVersion,
        Self::ChainId,
        Self::BlockNumber,
        Self::GetBlockByNumber,
        Self::GetBlockByHash,
        Self::GetBalance,
        Self::GetCode,
        Self::GetStorageAt,
        Self::GetTransactionCount,
        Self::GetTransactionByHash,
        Self::GetTransactionReceipt,
        Self::MaxPriorityFeePerGas,
        Self::GetLogs,
        Self::Call,
        Self::DebugTraceTransaction,
        Self::SendRawTransaction,
        Self::IncreaseTime,
        Self::Mine,
    ];

    /// The JSON-RPC method name, the only method string the link ever sends.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClientVersion => "web3_clientVersion",
            Self::ChainId => "eth_chainId",
            Self::BlockNumber => "eth_blockNumber",
            Self::GetBlockByNumber => "eth_getBlockByNumber",
            Self::GetBlockByHash => "eth_getBlockByHash",
            Self::GetBalance => "eth_getBalance",
            Self::GetCode => "eth_getCode",
            Self::GetStorageAt => "eth_getStorageAt",
            Self::GetTransactionCount => "eth_getTransactionCount",
            Self::GetTransactionByHash => "eth_getTransactionByHash",
            Self::GetTransactionReceipt => "eth_getTransactionReceipt",
            Self::MaxPriorityFeePerGas => "eth_maxPriorityFeePerGas",
            Self::GetLogs => "eth_getLogs",
            Self::Call => "eth_call",
            Self::DebugTraceTransaction => "debug_traceTransaction",
            Self::SendRawTransaction => "eth_sendRawTransaction",
            Self::IncreaseTime => crate::clock::INCREASE_TIME,
            Self::Mine => crate::clock::MINE,
        }
    }

    /// Whether the method changes the chain.
    #[must_use]
    pub const fn writes(self) -> bool {
        matches!(
            self,
            Self::SendRawTransaction | Self::IncreaseTime | Self::Mine
        )
    }

    /// The method a client the harness handed out may call, by name: every read and
    /// `eth_sendRawTransaction`, never a clock RPC (only [`crate::ChainClock`] moves the clock),
    /// never `debug_traceTransaction` (internal to the harness), and nothing outside
    /// [`Self::ALL`].
    pub(crate) fn handed_out(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|method| method.name() == name)
            .filter(|method| {
                !matches!(
                    method,
                    Self::IncreaseTime | Self::Mine | Self::DebugTraceTransaction
                )
            })
    }
}

impl fmt::Display for NodeMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why the harness no longer talks to its node at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Retirement {
    /// A clock advance stopped before it showed its gate after the move (the node is frozen).
    #[error(
        "an advance of {secs} s across gate `{gate}` stopped before it showed its gate after the move"
    )]
    AbandonedAdvance {
        /// The gate of the abandoned advance.
        gate: &'static str,
        /// Its seconds.
        secs: u64,
    },
    /// Standalone mining stopped before the requested head was confirmed.
    #[error("mining {blocks} blocks stopped before the resulting head was confirmed")]
    AbandonedMine {
        /// Number of blocks requested.
        blocks: u64,
    },
    /// A submitted transaction never showed a receipt, so it may still land in any later block
    /// (the node is frozen).
    #[error("transaction {tx_hash} was submitted but never settled")]
    Unsettled {
        /// The transaction.
        tx_hash: B256,
    },
    /// The transport failed while a write was on its way, so it may or may not have reached the
    /// node.
    #[error("the transport failed while {method} was on its way to the node")]
    WriteTransport {
        /// The write.
        method: NodeMethod,
    },
    /// The harness finished, or was dropped.
    #[error("the harness finished")]
    Finished,
}

/// Why a request through the [`NodeLink`] failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LinkError {
    /// The link is retired; nothing was sent.
    #[error("{method} refused: the harness no longer talks to its node ({reason})")]
    Retired {
        /// The refused method.
        method: NodeMethod,
        /// Why the link is retired.
        reason: Retirement,
    },
    /// The node the harness started has exited, or no longer holds its listening socket, so its
    /// port may belong to another process; nothing was sent.
    #[error("{method} refused: anvil pid {pid} {state}; its port may answer for another process")]
    NodeExited {
        /// The refused method.
        method: NodeMethod,
        /// The node's pid.
        pid: u32,
        /// What became of it (an exit status, or a listener that is gone).
        state: String,
    },
    /// The node has not reported its listener yet; nothing was sent.
    #[error("{method} refused: anvil pid {pid} has not reported listening yet")]
    NotListening {
        /// The refused method.
        method: NodeMethod,
        /// The node's pid.
        pid: u32,
    },
    /// The connection failed, or broke before a whole answer was read.
    #[error("{method}: the loopback transport to the node failed: {detail}")]
    Transport {
        /// The method.
        method: NodeMethod,
        /// The I/O failure.
        detail: String,
    },
    /// The node answered with a JSON-RPC error.
    #[error("{method}: the node answered error {code}: {message}")]
    Rpc {
        /// The method.
        method: NodeMethod,
        /// The JSON-RPC error code.
        code: i64,
        /// The error message.
        message: String,
        /// Revert data, when the error carries any.
        data: Option<Bytes>,
    },
    /// The node's answer is not a JSON-RPC answer of the expected shape.
    #[error("{method}: malformed answer from the node: {detail}")]
    Malformed {
        /// The method.
        method: NodeMethod,
        /// What is wrong with it.
        detail: String,
    },
}

/// The harness's transport to the node it started (see the module docs).
pub struct NodeLink {
    port: u16,
    child: Arc<NodeChild>,
    listener: OnceLock<Listener>,
    retired: watch::Sender<Option<Retirement>>,
    #[cfg(test)]
    pause_after_send: parking_lot::Mutex<Option<(NodeMethod, tokio::sync::oneshot::Sender<()>)>>,
}

/// How the link knows the child still holds its listening socket.
///
/// Pre-stores the `/proc/<pid>/fd/<fd>` path and `socket:[<inode>]` target once at listener
/// witness time so per-RPC ownership verification performs zero heap formatting allocations.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Listener {
    /// Pre-formatted `/proc/<pid>/fd/<fd>` path.
    fd_path: PathBuf,
    /// Pre-formatted `socket:[<inode>]` symlink target.
    expected_link: OsString,
}

impl Listener {
    fn new(pid: u32, fd: u64, inode: u64) -> Self {
        Self {
            fd_path: PathBuf::from(format!("/proc/{pid}/fd/{fd}")),
            expected_link: OsString::from(format!("socket:[{inode}]")),
        }
    }
}

/// Whether the host exposes the listener table and descriptor inspection required by the link.
pub(crate) fn listener_inspection_available(proc: &Path) -> bool {
    cfg!(target_os = "linux")
        && proc.join("self/net/tcp").is_file()
        && proc.join("self/fd").is_dir()
}

impl fmt::Debug for NodeLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeLink")
            .field("port", &self.port)
            .field("child", &self.child)
            .field("listener", &self.listener.get())
            .field("retired", &*self.retired.borrow())
            .finish_non_exhaustive()
    }
}

impl NodeLink {
    /// The link to `child`, which reported listening on `127.0.0.1:port`.
    pub(crate) fn new(child: Arc<NodeChild>, port: u16) -> Self {
        Self {
            port,
            child,
            listener: OnceLock::new(),
            retired: watch::Sender::new(None),
            #[cfg(test)]
            pause_after_send: parking_lot::Mutex::new(None),
        }
    }

    /// Records the child's listening socket on `127.0.0.1:<port>`, once the child reported
    /// listening there. Until then every request is refused.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::NotListening`] if the listener cannot be verified among the child's
    /// descriptors.
    pub(crate) fn witness_listener(&self) -> Result<(), LinkError> {
        let listener = listening_socket(self.child.pid(), self.port)
            .ok()
            .flatten()
            .ok_or(LinkError::NotListening {
                method: NodeMethod::BlockNumber,
                pid: self.child.pid(),
            })?;
        let _first = self.listener.set(listener);
        Ok(())
    }

    /// The node's loopback port.
    #[cfg(test)]
    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// For one request of this method, signal after writing it to the node and stall its reply.
    #[cfg(test)]
    pub(crate) fn pause_after_send(
        &self,
        method: NodeMethod,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let (sent, receiver) = tokio::sync::oneshot::channel();
        *self.pause_after_send.lock() = Some((method, sent));
        receiver
    }

    #[cfg(test)]
    fn sent_notification(&self, method: NodeMethod) -> Option<tokio::sync::oneshot::Sender<()>> {
        let mut pause = self.pause_after_send.lock();
        if pause.as_ref().is_some_and(|(wanted, _)| *wanted == method) {
            pause.take().map(|(_, sent)| sent)
        } else {
            None
        }
    }

    /// Retires the link for `reason` (the first reason stays): every later request is refused
    /// before it is sent, and requests in flight end with [`LinkError::Retired`].
    pub(crate) fn retire(&self, reason: Retirement) {
        self.retired.send_if_modified(|retired| {
            if retired.is_some() {
                return false;
            }
            *retired = Some(reason);
            true
        });
    }

    /// Why the link is retired, if it is.
    pub(crate) fn retirement(&self) -> Option<Retirement> {
        *self.retired.borrow()
    }

    /// Sends `method` with `params` to the node and decodes the result.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::Retired`] once the link is retired, [`LinkError::NodeExited`] once the
    /// node the harness started has exited, [`LinkError::Transport`] when the loopback connection
    /// fails (which retires the link for a write), [`LinkError::Rpc`] when the node answers with
    /// a JSON-RPC error, and [`LinkError::Malformed`] when its answer does not decode.
    pub async fn request<P, R>(&self, method: NodeMethod, params: P) -> Result<R, LinkError>
    where
        P: Serialize + Send,
        R: DeserializeOwned,
    {
        let params = serde_json::to_value(params).map_err(|e| LinkError::Malformed {
            method,
            detail: format!("cannot encode the parameters: {e}"),
        })?;
        let body = self.send(method, &Value::from(1_u8), params).await?;
        decode(method, &body)
    }

    /// Sends `method` with `id` and `params` for a client the harness handed out, and returns the
    /// node's answer as it came (a JSON-RPC result or error with that `id`).
    pub(crate) async fn forward(
        &self,
        method: NodeMethod,
        id: &Value,
        params: Value,
    ) -> Result<Vec<u8>, LinkError> {
        self.send(method, id, params).await
    }

    /// One request on its own connection; see the module docs.
    async fn send(
        &self,
        method: NodeMethod,
        id: &Value,
        params: Value,
    ) -> Result<Vec<u8>, LinkError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method.name(),
            "params": params,
        }))
        .map_err(|e| malformed(method, &e))?;
        let mut retired = self.retired.subscribe();
        let already = *retired.borrow_and_update();
        if let Some(reason) = already {
            return Err(LinkError::Retired { method, reason });
        }
        let answer = tokio::select! {
            biased;
            reason = retired.wait_for(Option::is_some) => {
                let reason = reason.ok().and_then(|reason| *reason).unwrap_or(Retirement::Finished);
                Err(LinkError::Retired { method, reason })
            }
            answer = self.exchange(method, &body) => answer,
        };
        if method.writes() && matches!(answer, Err(LinkError::Transport { .. })) {
            self.retire(Retirement::WriteTransport { method });
        }
        answer
    }

    /// Connects, checks that the child still runs, writes `body`, and reads the whole answer.
    async fn exchange(&self, method: NodeMethod, body: &[u8]) -> Result<Vec<u8>, LinkError> {
        let transport = |e: io::Error| LinkError::Transport {
            method,
            detail: e.to_string(),
        };
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .await
            .map_err(transport)?;
        let _ = stream.set_nodelay(true);
        // Check that the child still holds the witnessed listener after the connect.
        self.require_child(method)?;
        let request = format_http_post_request(self.port, body);
        stream.write_all(&request).await.map_err(transport)?;
        stream.flush().await.map_err(transport)?;
        #[cfg(test)]
        if let Some(sent) = self.sent_notification(method) {
            let _ = sent.send(());
            std::future::pending::<()>().await;
        }
        let mut response = Vec::new();
        (&mut stream)
            .take(MAX_RESPONSE_BYTES)
            .read_to_end(&mut response)
            .await
            .map_err(transport)?;
        http_body(&response).map_err(|detail| LinkError::Transport { method, detail })
    }

    /// Refuses unless the child still holds its listening socket and is not reaped.
    fn require_child(&self, method: NodeMethod) -> Result<(), LinkError> {
        let pid = self.child.pid();
        let gone = |state: String| LinkError::NodeExited { method, pid, state };
        let listener = self
            .listener
            .get()
            .ok_or(LinkError::NotListening { method, pid })?;
        if !holds_listener(listener) {
            return Err(gone(String::from("no longer holds its listening socket")));
        }
        match self.child.exit_status() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(gone(format!("exited with {status}"))),
            Err(e) => Err(gone(format!("cannot be polled: {e}"))),
        }
    }
}

/// The child's listening TCP socket on `127.0.0.1:<port>`: its inode from
/// `/proc/<pid>/net/tcp` (state `0A`, LISTEN), and the child's descriptor that names it.
fn listening_socket(pid: u32, port: u16) -> io::Result<Option<Listener>> {
    let table = std::fs::read_to_string(format!("/proc/{pid}/net/tcp"))?;
    let port_hex = format!("{port:04X}");
    let inode = table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (ip, local_port) = fields.get(1)?.split_once(':')?;
        let loopback = ip == "0100007F" || ip == "7F000001";
        let listening = fields.get(3).is_some_and(|state| *state == "0A");
        (loopback && listening && local_port == port_hex)
            .then(|| fields.get(9)?.parse::<u64>().ok())
            .flatten()
    });
    let Some(inode) = inode else {
        return Ok(None);
    };
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        let Some(fd) = entry.file_name().to_str().and_then(|fd| fd.parse().ok()) else {
            continue;
        };
        let candidate = Listener::new(pid, fd, inode);
        if holds_listener(&candidate) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Whether the child's witnessed descriptor still names its socket inode. An exiting process
/// loses its descriptors before its sockets close, so this is false before another process can
/// bind the socket's port.
fn holds_listener(listener: &Listener) -> bool {
    std::fs::read_link(&listener.fd_path)
        .is_ok_and(|link| link.as_os_str() == listener.expected_link.as_os_str())
}

/// Coalesces an HTTP/1.1 `POST /` header and JSON-RPC request body into one contiguous buffer so
/// `NodeLink::exchange` submits the full request in a single loopback write.
fn format_http_post_request(port: u16, body: &[u8]) -> Vec<u8> {
    const HEADER_RESERVE: usize = 128;
    let mut request = Vec::with_capacity(HEADER_RESERVE.saturating_add(body.len()));
    let _ = write!(
        request,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    request.extend_from_slice(body);
    request
}

/// Decodes the node's JSON-RPC answer `body` to `method`.
pub(crate) fn decode<R: DeserializeOwned>(method: NodeMethod, body: &[u8]) -> Result<R, LinkError> {
    let reply: Reply = serde_json::from_slice(body).map_err(|e| malformed(method, &e))?;
    if let Some(error) = reply.error {
        return Err(error.into_link_error(method));
    }
    serde_json::from_value(reply.result).map_err(|e| malformed(method, &e))
}

/// Whether the node's answer `body` is a JSON-RPC error.
pub(crate) fn is_error_reply(body: &[u8]) -> bool {
    serde_json::from_slice::<Reply>(body).is_ok_and(|reply| reply.error.is_some())
}

fn malformed(method: NodeMethod, e: &impl fmt::Display) -> LinkError {
    LinkError::Malformed {
        method,
        detail: e.to_string(),
    }
}

/// A JSON-RPC answer.
#[derive(serde::Deserialize)]
struct Reply {
    #[serde(default)]
    result: Value,
    error: Option<ErrorObject>,
}

/// A JSON-RPC error object.
#[derive(serde::Deserialize)]
struct ErrorObject {
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

impl ErrorObject {
    fn into_link_error(self, method: NodeMethod) -> LinkError {
        let data = self
            .data
            .as_ref()
            .and_then(Value::as_str)
            .and_then(|hex| hex.parse::<Bytes>().ok());
        LinkError::Rpc {
            method,
            code: self.code,
            message: self.message,
            data,
        }
    }
}

/// The body of an HTTP/1.1 `200` answer read to its end (the connection was `close`), decoded
/// from `Content-Length` or chunked framing.
fn http_body(response: &[u8]) -> Result<Vec<u8>, String> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| format!("no complete HTTP head in {} bytes", response.len()))?;
    let head = String::from_utf8_lossy(response.get(..split).unwrap_or_default());
    let rest = response.get(split.saturating_add(4)..).unwrap_or_default();
    let (status, headers) = head.split_once("\r\n").unwrap_or((&head, ""));
    let code = status.split_whitespace().nth(1);
    if !status.starts_with("HTTP/1.") || code != Some("200") {
        return Err(format!("the node answered `{status}`"));
    }
    let header = |name: &str| {
        headers.split("\r\n").find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    if header("transfer-encoding").is_some_and(|coding| {
        coding
            .split(',')
            .any(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"))
    }) {
        return dechunk(rest);
    }
    match header("content-length") {
        Some(length) => {
            let length: usize = length
                .parse()
                .map_err(|e| format!("bad Content-Length `{length}`: {e}"))?;
            rest.get(..length)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| format!("the answer ended after {} of {length} bytes", rest.len()))
        }
        None => Ok(rest.to_vec()),
    }
}

/// Decodes a chunked HTTP/1.1 body.
fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let line_end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("a chunk size line has no end")?;
        let line = String::from_utf8_lossy(rest.get(..line_end).unwrap_or_default());
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|e| format!("bad chunk size `{size_text}`: {e}"))?;
        rest = rest.get(line_end.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            return Ok(body);
        }
        let chunk = rest
            .get(..size)
            .ok_or_else(|| format!("a chunk of {size} bytes was cut short"))?;
        body.extend_from_slice(chunk);
        rest = rest
            .get(size.saturating_add(2)..)
            .ok_or("a chunk has no line end")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{INCREASE_TIME, MINE};

    #[test]
    fn link_requires_listener_inspection() {
        assert!(!listener_inspection_available(
            tempfile::tempdir().unwrap().path()
        ));
    }

    #[test]
    fn link_methods_are_the_closed_c8_set() {
        let names: Vec<&str> = NodeMethod::ALL.into_iter().map(NodeMethod::name).collect();
        assert_eq!(
            names,
            [
                "web3_clientVersion",
                "eth_chainId",
                "eth_blockNumber",
                "eth_getBlockByNumber",
                "eth_getBlockByHash",
                "eth_getBalance",
                "eth_getCode",
                "eth_getStorageAt",
                "eth_getTransactionCount",
                "eth_getTransactionByHash",
                "eth_getTransactionReceipt",
                "eth_maxPriorityFeePerGas",
                "eth_getLogs",
                "eth_call",
                "debug_traceTransaction",
                "eth_sendRawTransaction",
                INCREASE_TIME,
                MINE,
            ],
            "ADR-003 C8 defines the full method set"
        );
        let writes: Vec<NodeMethod> = NodeMethod::ALL
            .into_iter()
            .filter(|method| method.writes())
            .collect();
        assert_eq!(
            writes,
            [
                NodeMethod::SendRawTransaction,
                NodeMethod::IncreaseTime,
                NodeMethod::Mine
            ]
        );
    }

    #[test]
    fn link_hands_out_reads_and_signed_sends_only() {
        for method in NodeMethod::ALL {
            let handed_out = NodeMethod::handed_out(method.name());
            if matches!(
                method,
                NodeMethod::IncreaseTime | NodeMethod::Mine | NodeMethod::DebugTraceTransaction
            ) {
                assert_eq!(
                    handed_out, None,
                    "{method} is internal to the clock/harness"
                );
            } else {
                assert_eq!(handed_out, Some(method), "{method}");
            }
        }
        for name in [
            "eth_sendTransaction",
            "eth_sign",
            "debug_traceCall",
            "personal_sign",
            "eth_signTransaction",
            "ETH_CHAINID",
            "",
        ] {
            assert_eq!(NodeMethod::handed_out(name), None, "{name} is not served");
        }
    }

    #[test]
    fn link_reads_content_length_and_chunked_answers() {
        let plain = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello";
        assert_eq!(http_body(plain).unwrap(), b"hello");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;x=y\r\nlo\r\n0\r\n\r\n";
        assert_eq!(http_body(chunked).unwrap(), b"hello");
        let unframed = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nhello";
        assert_eq!(http_body(unframed).unwrap(), b"hello");
        for broken in [
            &b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n",
            b"",
        ] {
            assert!(
                http_body(broken).is_err(),
                "{}",
                String::from_utf8_lossy(broken)
            );
        }
    }

    #[test]
    fn link_coalesced_http_post_matches_head_plus_body_byte_for_byte() {
        for (port, body) in [
            (8545_u16, &b""[..]),
            (
                18_545_u16,
                &b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}"[..],
            ),
            (65_535_u16, &vec![b'x'; 4_096][..]),
        ] {
            let expected_head = format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut expected = expected_head.into_bytes();
            expected.extend_from_slice(body);
            assert_eq!(format_http_post_request(port, body), expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn link_listener_verifies_prestored_proc_fd_and_rejects_closed_or_mismatched() {
        let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let pid = std::process::id();

        let listener = listening_socket(pid, port)
            .unwrap()
            .expect("bound loopback listener must be witnessed in /proc");
        assert!(
            listener.fd_path.starts_with(format!("/proc/{pid}/fd")),
            "unexpected fd_path: {}",
            listener.fd_path.display()
        );
        assert!(
            listener
                .expected_link
                .to_string_lossy()
                .starts_with("socket:["),
            "unexpected expected_link: {:?}",
            listener.expected_link
        );
        assert!(
            holds_listener(&listener),
            "live socket must pass pre-stored Listener verification"
        );

        let mismatched = Listener {
            fd_path: listener.fd_path.clone(),
            expected_link: OsString::from("socket:[0]"),
        };
        assert!(
            !holds_listener(&mismatched),
            "mismatched socket inode must be rejected"
        );

        drop(socket);
        assert!(
            !holds_listener(&listener),
            "closed listening socket must be rejected"
        );
    }
}
