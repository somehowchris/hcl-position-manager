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

#[cfg(test)]
use std::borrow::Cow;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{B256, Bytes};
use serde::Serialize;
use serde::de::{
    Deserialize, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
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
    #[cfg(not(test))]
    child: Arc<NodeChild>,
    #[cfg(test)]
    child: Option<Arc<NodeChild>>,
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
            #[cfg(not(test))]
            child,
            #[cfg(test)]
            child: Some(child),
            listener: OnceLock::new(),
            retired: watch::Sender::new(None),
            #[cfg(test)]
            pause_after_send: parking_lot::Mutex::new(None),
        }
    }

    /// Loopback test link bound to a socket owned by the current test process (verifying the
    /// real `/proc/self/fd` listener check without launching an external `anvil` child).
    #[cfg(all(test, target_os = "linux"))]
    fn for_self_loopback_test(port: u16, listener: Listener) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(listener);
        Self {
            port,
            child: None,
            listener: cell,
            retired: watch::Sender::new(None),
            pause_after_send: parking_lot::Mutex::new(None),
        }
    }

    fn child_pid(&self) -> u32 {
        #[cfg(not(test))]
        {
            self.child.pid()
        }
        #[cfg(test)]
        {
            self.child
                .as_ref()
                .map_or_else(std::process::id, |child| child.pid())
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
        let pid = self.child_pid();
        let listener =
            listening_socket(pid, self.port)
                .ok()
                .flatten()
                .ok_or(LinkError::NotListening {
                    method: NodeMethod::BlockNumber,
                    pid,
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
    pub fn request<P, R>(
        &self,
        method: NodeMethod,
        params: P,
    ) -> impl Future<Output = Result<R, LinkError>> + Send + '_
    where
        P: Serialize + Send,
        R: DeserializeOwned,
    {
        let encoded = encode_http_rpc_request(self.port, method, &1_u8, &params).map_err(|e| {
            LinkError::Malformed {
                method,
                detail: format!("cannot encode the parameters: {e}"),
            }
        });
        drop(params);
        async move {
            let body = self.send_wire(method, encoded?).await?;
            decode(method, body.as_slice())
        }
    }

    /// Sends `method` with `id` and `params` for a client the harness handed out, and returns the
    /// node's answer as it came (a JSON-RPC result or error with that `id`).
    pub(crate) async fn forward(
        &self,
        method: NodeMethod,
        id: &Value,
        params: Value,
    ) -> Result<Vec<u8>, LinkError> {
        let encoded = encode_http_rpc_request(self.port, method, id, &params)
            .map_err(|e| malformed(method, &e))?;
        drop(params);
        let body = self.send_wire(method, encoded).await?;
        Ok(body.into_vec())
    }

    /// One pre-framed HTTP/1.1 request on its own connection; see the module docs.
    async fn send_wire(
        &self,
        method: NodeMethod,
        encoded: WireRequest,
    ) -> Result<ValidatedHttpBody, LinkError> {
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
            answer = self.exchange(method, encoded.as_bytes()) => answer,
        };
        if method.writes() && matches!(answer, Err(LinkError::Transport { .. })) {
            self.retire(Retirement::WriteTransport { method });
        }
        answer
    }

    /// Connects, checks that the child still runs, writes `request`, reads the whole raw HTTP
    /// answer, and validates its HTTP/1.1 framing before returning so any framing failure on a
    /// write falls inside [`Self::send_wire`]'s retirement boundary.
    async fn exchange(
        &self,
        method: NodeMethod,
        request: &[u8],
    ) -> Result<ValidatedHttpBody, LinkError> {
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
        stream.write_all(request).await.map_err(transport)?;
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
        validate_http_response(response).map_err(|detail| LinkError::Transport { method, detail })
    }

    /// Refuses unless the child still holds its listening socket and is not reaped.
    fn require_child(&self, method: NodeMethod) -> Result<(), LinkError> {
        let pid = self.child_pid();
        let gone = |state: String| LinkError::NodeExited { method, pid, state };
        let listener = self
            .listener
            .get()
            .ok_or(LinkError::NotListening { method, pid })?;
        if !holds_listener(listener) {
            return Err(gone(String::from("no longer holds its listening socket")));
        }
        #[cfg(not(test))]
        let exit = self.child.exit_status();
        #[cfg(test)]
        let exit = self
            .child
            .as_ref()
            .map_or_else(|| Ok(None), |child| child.exit_status());
        match exit {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(gone(format!("exited with {status}"))),
            Err(e) => Err(gone(format!("cannot be polled: {e}"))),
        }
    }
}

/// Fixed stack read buffer size for streaming `/proc/<pid>/net/tcp` (`PAGE_SIZE` on Linux,
/// avoiding over-reading past the `0A` LISTEN prefix into `ehash`).
const PROC_TCP_READ_BUF_LEN: usize = 4096;

/// Classification of one data line from Linux `/proc/<pid>/net/tcp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcTcpLine {
    /// Non-matching LISTEN (`0A`) line or blank/malformed line; keep scanning.
    Continue,
    /// First non-LISTEN (`state != 0A`) line. Linux `net/ipv4/tcp_ipv4.c` (`tcp_seq_next`)
    /// exhausts `TCP_SEQ_STATE_LISTENING` (`0A`) before entering `TCP_SEQ_STATE_ESTABLISHED`, so
    /// no subsequent line can be a listening socket.
    EndOfListenSection,
    /// Matching `127.0.0.1:<port>` listening socket and its parsed inode.
    Match(u64),
}

const fn hex_nibble_upper(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0'.saturating_add(nibble)
    } else {
        b'A'.saturating_add(nibble.saturating_sub(10))
    }
}

const fn format_port_hex_upper(port: u16) -> [u8; 4] {
    let [hi, lo] = port.to_be_bytes();
    [
        hex_nibble_upper(hi >> 4),
        hex_nibble_upper(hi & 0x0F),
        hex_nibble_upper(lo >> 4),
        hex_nibble_upper(lo & 0x0F),
    ]
}

fn write_decimal_u32(dst: &mut [u8], mut pos: usize, mut n: u32) -> usize {
    let mut digits = [0u8; 10];
    let mut len = 0usize;
    loop {
        let rem = u8::try_from(n % 10).unwrap_or(0);
        if let Some(slot) = digits.get_mut(len) {
            *slot = b'0'.saturating_add(rem);
        }
        len = len.saturating_add(1);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    while len > 0 {
        len = len.saturating_sub(1);
        if let (Some(out), Some(&d)) = (dst.get_mut(pos), digits.get(len)) {
            *out = d;
            pos = pos.saturating_add(1);
        }
    }
    pos
}

fn format_proc_subpath(dst: &mut [u8; 32], pid: u32, suffix: &[u8]) -> usize {
    let pos = copy_bytes(dst, 0, b"/proc/");
    let pos = write_decimal_u32(dst, pos, pid);
    copy_bytes(dst, pos, suffix)
}

fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(b.saturating_sub(b'0'));
        val = val.checked_mul(10)?.checked_add(digit)?;
    }
    Some(val)
}

fn parse_socket_inode(target: &Path) -> Option<u64> {
    let s = target.to_str()?;
    let inner = s.strip_prefix("socket:[")?.strip_suffix(']')?;
    parse_ascii_u64(inner.as_bytes())
}

fn next_ws_token<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            *bytes = rest;
        } else {
            break;
        }
    }
    if bytes.is_empty() {
        return None;
    }
    let len = bytes
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(bytes.len());
    let token = bytes.get(..len)?;
    *bytes = bytes.get(len..).unwrap_or_default();
    Some(token)
}

fn classify_proc_tcp_line(mut line: &[u8], port_hex: [u8; 4]) -> ProcTcpLine {
    let Some(_slot) = next_ws_token(&mut line) else {
        return ProcTcpLine::Continue;
    };
    let Some(local_addr) = next_ws_token(&mut line) else {
        return ProcTcpLine::Continue;
    };
    let Some(_rem_addr) = next_ws_token(&mut line) else {
        return ProcTcpLine::Continue;
    };
    let Some(state) = next_ws_token(&mut line) else {
        return ProcTcpLine::Continue;
    };
    if state != b"0A" {
        return ProcTcpLine::EndOfListenSection;
    }
    let Some(colon) = local_addr.iter().position(|&b| b == b':') else {
        return ProcTcpLine::Continue;
    };
    let ip = local_addr.get(..colon).unwrap_or_default();
    let local_port = local_addr
        .get(colon.saturating_add(1)..)
        .unwrap_or_default();
    let loopback = ip == b"0100007F" || ip == b"7F000001";
    if !loopback || local_port != port_hex.as_slice() {
        return ProcTcpLine::Continue;
    }
    // Columns 4..=8: tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, timeout.
    for _ in 0..5 {
        if next_ws_token(&mut line).is_none() {
            return ProcTcpLine::Continue;
        }
    }
    let Some(inode_tok) = next_ws_token(&mut line) else {
        return ProcTcpLine::Continue;
    };
    parse_ascii_u64(inode_tok).map_or(ProcTcpLine::Continue, ProcTcpLine::Match)
}

/// Streams `/proc/<pid>/net/tcp` in `PAGE_SIZE` stack chunks with zero heap allocations, stopping
/// as soon as `127.0.0.1:<port>` (`0A`) is matched or the LISTEN prefix ends.
fn find_listening_inode_in_reader<R: io::Read>(
    mut reader: R,
    port: u16,
) -> io::Result<Option<u64>> {
    let port_hex = format_port_hex_upper(port);
    let mut buf = [0u8; PROC_TCP_READ_BUF_LEN];
    let mut valid = 0usize;
    let mut skipped_header = false;
    let mut skipping_overlong = false;

    loop {
        let Some(free_space) = buf.get_mut(valid..) else {
            return Ok(None);
        };
        let n = match reader.read(free_space) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let total = valid.saturating_add(n);
        let mut cursor = 0usize;

        while let Some(chunk) = buf.get(cursor..total) {
            let Some(nl_rel) = chunk.iter().position(|&b| b == b'\n') else {
                break;
            };
            let line = chunk.get(..nl_rel).unwrap_or_default();
            cursor = cursor.saturating_add(nl_rel).saturating_add(1);

            if skipping_overlong {
                skipping_overlong = false;
                continue;
            }
            if !skipped_header {
                skipped_header = true;
                continue;
            }
            match classify_proc_tcp_line(line, port_hex) {
                ProcTcpLine::Match(inode) => return Ok(Some(inode)),
                ProcTcpLine::EndOfListenSection => return Ok(None),
                ProcTcpLine::Continue => {}
            }
        }

        if n == 0 {
            if !skipping_overlong && skipped_header && cursor < total {
                let tail = buf.get(cursor..total).unwrap_or_default();
                if let ProcTcpLine::Match(inode) = classify_proc_tcp_line(tail, port_hex) {
                    return Ok(Some(inode));
                }
            }
            return Ok(None);
        }

        let remaining = total.saturating_sub(cursor);
        if remaining == PROC_TCP_READ_BUF_LEN {
            if !skipped_header {
                skipped_header = true;
            }
            skipping_overlong = true;
            valid = 0;
        } else {
            if cursor > 0 && remaining > 0 {
                buf.copy_within(cursor..total, 0);
            }
            valid = remaining;
        }
    }
}

/// Collects `(fd, socket_inode)` pairs currently held by `pid` from `/proc/<pid>/fd`, reusing one
/// path buffer so processes with zero open sockets skip `/proc/<pid>/net/tcp` entirely.
fn collect_socket_fds(pid: u32) -> io::Result<Vec<(u64, u64)>> {
    let mut dir_buf = [0u8; 32];
    let dir_len = format_proc_subpath(&mut dir_buf, pid, b"/fd");
    let dir_str =
        std::str::from_utf8(dir_buf.get(..dir_len).unwrap_or_default()).unwrap_or_default();
    let mut fd_path = PathBuf::with_capacity(dir_len.saturating_add(16));
    fd_path.push(dir_str);

    let mut sockets = Vec::new();
    for entry in std::fs::read_dir(&fd_path)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(fd) = file_name
            .to_str()
            .and_then(|name| parse_ascii_u64(name.as_bytes()))
        else {
            continue;
        };
        fd_path.push(&file_name);
        let link = std::fs::read_link(&fd_path);
        fd_path.pop();
        if let Ok(target) = link
            && let Some(inode) = parse_socket_inode(&target)
        {
            sockets.push((fd, inode));
        }
    }
    Ok(sockets)
}

/// Scans `/proc/<pid>/fd` for `expected_link = socket:[<inode>]`, reusing one path buffer and
/// pre-formatted symlink target so non-matching descriptors allocate zero [`Listener`]s.
fn find_fd_holding_inode(pid: u32, inode: u64) -> io::Result<Option<Listener>> {
    let mut dir_buf = [0u8; 32];
    let dir_len = format_proc_subpath(&mut dir_buf, pid, b"/fd");
    let dir_str =
        std::str::from_utf8(dir_buf.get(..dir_len).unwrap_or_default()).unwrap_or_default();
    let mut fd_path = PathBuf::with_capacity(dir_len.saturating_add(16));
    fd_path.push(dir_str);
    let expected_link = OsString::from(format!("socket:[{inode}]"));

    for entry in std::fs::read_dir(&fd_path)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if file_name
            .to_str()
            .is_none_or(|name| parse_ascii_u64(name.as_bytes()).is_none())
        {
            continue;
        }
        fd_path.push(&file_name);
        let matched = std::fs::read_link(&fd_path)
            .is_ok_and(|link| link.as_os_str() == expected_link.as_os_str());
        if matched {
            return Ok(Some(Listener {
                fd_path,
                expected_link,
            }));
        }
        fd_path.pop();
    }
    Ok(None)
}

/// The child's listening TCP socket on `127.0.0.1:<port>`: its inode from
/// `/proc/<pid>/net/tcp` (state `0A`, LISTEN), and the child's descriptor that names it.
fn listening_socket(pid: u32, port: u16) -> io::Result<Option<Listener>> {
    let socket_fds = collect_socket_fds(pid)?;
    if socket_fds.is_empty() {
        return Ok(None);
    }
    let mut tcp_buf = [0u8; 32];
    let tcp_len = format_proc_subpath(&mut tcp_buf, pid, b"/net/tcp");
    let tcp_path =
        std::str::from_utf8(tcp_buf.get(..tcp_len).unwrap_or_default()).unwrap_or_default();
    let file = std::fs::File::open(tcp_path)?;
    let Some(inode) = find_listening_inode_in_reader(file, port)? else {
        return Ok(None);
    };
    if let Some(&(fd, _)) = socket_fds
        .iter()
        .find(|&&(_, sock_inode)| sock_inode == inode)
    {
        let candidate = Listener::new(pid, fd, inode);
        if holds_listener(&candidate) {
            return Ok(Some(candidate));
        }
    }
    find_fd_holding_inode(pid, inode)
}

/// Whether the child's witnessed descriptor still names its socket inode. An exiting process
/// loses its descriptors before its sockets close, so this is false before another process can
/// bind the socket's port.
fn holds_listener(listener: &Listener) -> bool {
    std::fs::read_link(&listener.fd_path)
        .is_ok_and(|link| link.as_os_str() == listener.expected_link.as_os_str())
}

/// Maximum byte length of the HTTP/1.1 `POST /` header formatted by
/// [`format_http_post_header_into`] (`131` bytes for `u16::MAX` port and `usize::MAX` length).
const HTTP_POST_HEADER_RESERVE: usize = 144;

/// Writes an unsigned decimal integer into `dst` starting at `pos` and returns the new offset.
fn write_decimal_usize(dst: &mut [u8], mut pos: usize, mut n: usize) -> usize {
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    loop {
        let rem = u8::try_from(n % 10).unwrap_or(0);
        if let Some(slot) = digits.get_mut(len) {
            *slot = b'0'.saturating_add(rem);
        }
        len = len.saturating_add(1);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    while len > 0 {
        len = len.saturating_sub(1);
        if let (Some(out), Some(&d)) = (dst.get_mut(pos), digits.get(len)) {
            *out = d;
            pos = pos.saturating_add(1);
        }
    }
    pos
}

fn copy_bytes(dst: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let end = pos.saturating_add(src.len());
    dst.get_mut(pos..end).map_or(pos, |target| {
        target.copy_from_slice(src);
        end
    })
}

/// Formats the HTTP/1.1 `POST /` header into a fixed stack buffer with zero heap allocations.
fn format_http_post_header_into(
    dst: &mut [u8; HTTP_POST_HEADER_RESERVE],
    port: u16,
    body_len: usize,
) -> usize {
    let mut pos = copy_bytes(dst, 0, b"POST / HTTP/1.1\r\nHost: 127.0.0.1:");
    pos = write_decimal_usize(dst, pos, usize::from(port));
    pos = copy_bytes(
        dst,
        pos,
        b"\r\nContent-Type: application/json\r\nContent-Length: ",
    );
    pos = write_decimal_usize(dst, pos, body_len);
    copy_bytes(dst, pos, b"\r\nConnection: close\r\n\r\n")
}

/// Borrowed JSON-RPC 2.0 request envelope serialized directly without intermediate `Value` DOMs.
#[derive(Serialize)]
struct RpcRequest<'a, I, P> {
    jsonrpc: &'static str,
    id: &'a I,
    method: &'static str,
    params: &'a P,
}

/// Single-allocation HTTP/1.1 + JSON-RPC request buffer (`start <= HTTP_POST_HEADER_RESERVE`).
struct WireRequest {
    buf: Vec<u8>,
    start: u8,
}

impl WireRequest {
    fn as_bytes(&self) -> &[u8] {
        self.buf.get(usize::from(self.start)..).unwrap_or_default()
    }
}

/// Serializes a JSON-RPC 2.0 request and prepends its HTTP/1.1 `POST /` header in a single
/// contiguous buffer with zero intermediate `serde_json::Value` DOMs and zero body copies.
fn encode_http_rpc_request<I: Serialize, P: Serialize>(
    port: u16,
    method: NodeMethod,
    id: &I,
    params: &P,
) -> Result<WireRequest, serde_json::Error> {
    let mut buf = Vec::with_capacity(HTTP_POST_HEADER_RESERVE.saturating_add(256));
    buf.resize(HTTP_POST_HEADER_RESERVE, 0);
    let payload = RpcRequest {
        jsonrpc: "2.0",
        id,
        method: method.name(),
        params,
    };
    serde_json::to_writer(&mut buf, &payload)?;
    let body_len = buf.len().saturating_sub(HTTP_POST_HEADER_RESERVE);
    let mut head = [0u8; HTTP_POST_HEADER_RESERVE];
    let head_len = format_http_post_header_into(&mut head, port, body_len);
    let start = HTTP_POST_HEADER_RESERVE.saturating_sub(head_len);
    if let (Some(dst), Some(src)) = (
        buf.get_mut(start..HTTP_POST_HEADER_RESERVE),
        head.get(..head_len),
    ) {
        dst.copy_from_slice(src);
    }
    Ok(WireRequest {
        buf,
        start: u8::try_from(start).unwrap_or(0),
    })
}

/// An HTTP/1.1 `200` answer whose framing has been validated inside [`NodeLink::exchange`].
///
/// For `Content-Length`/unframed responses, the body stays zero-copy inside the receive buffer
/// (`as_slice` borrows directly for [`NodeLink::request`], and `into_vec` shifts in-place for
/// [`NodeLink::forward`] without a second allocation). Chunked responses are decoded and validated
/// once inside [`NodeLink::exchange`].
enum ValidatedHttpBody {
    Slice {
        raw: Vec<u8>,
        start: usize,
        end: usize,
    },
    Decoded(Vec<u8>),
}

impl ValidatedHttpBody {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Slice { raw, start, end } => raw.get(*start..*end).unwrap_or_default(),
            Self::Decoded(body) => body.as_slice(),
        }
    }

    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Slice {
                mut raw,
                start,
                end,
            } => {
                let len = end.saturating_sub(start);
                if start > 0 && len > 0 {
                    raw.copy_within(start..end, 0);
                }
                raw.truncate(len);
                raw
            }
            Self::Decoded(body) => body,
        }
    }
}

/// Validates HTTP/1.1 `200` framing (head terminator, status, `Content-Length`, or full chunked
/// transfer decoding) while retaining the single receive buffer for zero-copy decoding.
fn validate_http_response(response: Vec<u8>) -> Result<ValidatedHttpBody, String> {
    match locate_http_body(&response)? {
        HttpBodySpan::Slice { start, end } => Ok(ValidatedHttpBody::Slice {
            raw: response,
            start,
            end,
        }),
        HttpBodySpan::Chunked { start } => {
            dechunk(response.get(start..).unwrap_or_default()).map(ValidatedHttpBody::Decoded)
        }
    }
}

/// Coalesces an HTTP/1.1 `POST /` header and JSON-RPC request body into one contiguous buffer so
/// `NodeLink::exchange` submits the full request in a single loopback write.
#[cfg(test)]
fn format_http_post_request(port: u16, body: &[u8]) -> Vec<u8> {
    let mut head = [0u8; HTTP_POST_HEADER_RESERVE];
    let head_len = format_http_post_header_into(&mut head, port, body.len());
    let mut request = Vec::with_capacity(head_len.saturating_add(body.len()));
    request.extend_from_slice(head.get(..head_len).unwrap_or_default());
    request.extend_from_slice(body);
    request
}

/// Decodes the node's JSON-RPC answer `body` to `method` in a single zero-DOM pass, falling back
/// to the DOM path only on duplicate keys, non-object envelopes, or error/result precedence edges.
pub(crate) fn decode<R: DeserializeOwned>(method: NodeMethod, body: &[u8]) -> Result<R, LinkError> {
    if let Ok(reply) = serde_json::from_slice::<DirectReply<R>>(body)
        && !reply.saw_duplicate
    {
        if let Some(error) = reply.error {
            return Err(error.into_link_error(method));
        }
        return reply.result.map_or_else(
            || serde_json::from_value(Value::Null).map_err(|e| malformed(method, &e)),
            Ok,
        );
    }
    decode_via_dom(method, body)
}

/// Cold-path DOM fallback preserving 100% exact `serde_json` error messages and edge-case
/// precedence (e.g. `"result": null` preceding `"error"`, duplicate keys, or malformed inputs).
fn decode_via_dom<R: DeserializeOwned>(method: NodeMethod, body: &[u8]) -> Result<R, LinkError> {
    let reply: Reply = serde_json::from_slice(body).map_err(|e| malformed(method, &e))?;
    if let Some(error) = reply.error {
        return Err(error.into_link_error(method));
    }
    serde_json::from_value(reply.result).map_err(|e| malformed(method, &e))
}

/// Whether the node's answer `body` is a JSON-RPC error, validated without materializing `result`
/// or `error.message`/`error.data` onto the heap.
pub(crate) fn is_error_reply(body: &[u8]) -> bool {
    serde_json::from_slice::<ErrorOnlyReply>(body).is_ok_and(|reply| reply.error.is_some())
}

fn malformed(method: NodeMethod, e: &impl fmt::Display) -> LinkError {
    LinkError::Malformed {
        method,
        detail: e.to_string(),
    }
}

/// Zero-allocation field discriminator for [`DirectReply`].
enum ReplyField {
    Result,
    Error,
    Ignore,
}

impl<'de> Deserialize<'de> for ReplyField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ReplyFieldVisitor;

        impl Visitor<'_> for ReplyFieldVisitor {
            type Value = ReplyField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-RPC reply field name")
            }

            #[inline]
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "result" => ReplyField::Result,
                    "error" => ReplyField::Error,
                    _ => ReplyField::Ignore,
                })
            }

            #[inline]
            fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E> {
                Ok(match value {
                    b"result" => ReplyField::Result,
                    b"error" => ReplyField::Error,
                    _ => ReplyField::Ignore,
                })
            }
        }

        deserializer.deserialize_identifier(ReplyFieldVisitor)
    }
}

/// Single-pass zero-DOM JSON-RPC reply envelope deserializing `result` directly into `R`.
struct DirectReply<R> {
    result: Option<R>,
    error: Option<Box<DirectErrorObject>>,
    saw_duplicate: bool,
}

impl<'de, R: Deserialize<'de>> Deserialize<'de> for DirectReply<R> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DirectReplyVisitor<R>(std::marker::PhantomData<R>);

        impl<'de, R: Deserialize<'de>> Visitor<'de> for DirectReplyVisitor<R> {
            type Value = DirectReply<R>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-RPC reply object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut result: Option<R> = None;
                let mut error: Option<Box<DirectErrorObject>> = None;
                let mut saw_result = false;
                let mut saw_error = false;
                let mut saw_duplicate = false;
                while let Some(key) = map.next_key::<ReplyField>()? {
                    match key {
                        ReplyField::Result => {
                            if saw_result {
                                saw_duplicate = true;
                                let _ = map.next_value::<IgnoredAny>()?;
                            } else {
                                saw_result = true;
                                if error.is_some() {
                                    let _ = map.next_value::<IgnoredAny>()?;
                                } else {
                                    result = Some(map.next_value::<R>()?);
                                }
                            }
                        }
                        ReplyField::Error => {
                            if saw_error {
                                saw_duplicate = true;
                                let _ = map.next_value::<IgnoredAny>()?;
                            } else {
                                saw_error = true;
                                error = map.next_value::<Option<Box<DirectErrorObject>>>()?;
                            }
                        }
                        ReplyField::Ignore => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(DirectReply {
                    result,
                    error,
                    saw_duplicate,
                })
            }
        }

        deserializer.deserialize_map(DirectReplyVisitor(std::marker::PhantomData))
    }
}

/// Zero-DOM JSON-RPC error object parsing optional hex revert `data` directly without `Value`.
#[derive(serde::Deserialize)]
struct DirectErrorObject {
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: OptionalHexBytes,
}

impl DirectErrorObject {
    fn into_link_error(self, method: NodeMethod) -> LinkError {
        LinkError::Rpc {
            method,
            code: self.code,
            message: self.message,
            data: self.data.0,
        }
    }
}

/// Parses an optional JSON string as hex [`Bytes`], skipping any non-string JSON value cleanly.
#[derive(Default)]
struct OptionalHexBytes(Option<Bytes>);

impl<'de> Deserialize<'de> for OptionalHexBytes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptionalHexBytesVisitor;

        impl<'de> Visitor<'de> for OptionalHexBytesVisitor {
            type Value = Option<Bytes>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(value.parse::<Bytes>().ok())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer
            .deserialize_any(OptionalHexBytesVisitor)
            .map(Self)
    }
}

/// Zero-allocation JSON string type validator used by [`ErrorOnlyReply`].
#[derive(Default)]
struct ExpectJsonString;

impl<'de> Deserialize<'de> for ExpectJsonString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ExpectJsonStringVisitor;

        impl Visitor<'_> for ExpectJsonStringVisitor {
            type Value = ExpectJsonString;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string")
            }

            fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(ExpectJsonString)
            }
        }

        deserializer.deserialize_str(ExpectJsonStringVisitor)
    }
}

/// Zero-DOM reply probe matching [`Reply`]'s exact JSON schema without heap allocations.
#[derive(serde::Deserialize)]
struct ErrorOnlyReply {
    #[serde(default, rename = "result")]
    _result: IgnoredAny,
    #[serde(default)]
    error: Option<ErrorProbe>,
}

/// Zero-allocation error-object schema probe matching [`ErrorObject`].
#[derive(serde::Deserialize)]
struct ErrorProbe {
    #[serde(rename = "code")]
    _code: i64,
    #[serde(default, rename = "message")]
    _message: ExpectJsonString,
    #[serde(default, rename = "data")]
    _data: IgnoredAny,
}

/// A JSON-RPC answer (cold-path fallback DOM).
#[derive(serde::Deserialize)]
struct Reply {
    #[serde(default)]
    result: Value,
    error: Option<ErrorObject>,
}

/// A JSON-RPC error object (cold-path fallback DOM).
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

/// Finds the offset of the first `\r\n` sequence in `bytes`.
fn find_crlf(bytes: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = bytes.get(offset..)?.iter().position(|&b| b == b'\r') {
        let pos = offset.saturating_add(rel);
        if bytes.get(pos.saturating_add(1)) == Some(&b'\n') {
            return Some(pos);
        }
        offset = pos.saturating_add(1);
    }
    None
}

/// Finds the offset of the first `\r\n\r\n` header terminator in `bytes`.
fn find_crlf_crlf(bytes: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = bytes.get(offset..)?.iter().position(|&b| b == b'\r') {
        let pos = offset.saturating_add(rel);
        if bytes.get(pos..pos.saturating_add(4)) == Some(b"\r\n\r\n") {
            return Some(pos);
        }
        offset = pos.saturating_add(1);
    }
    None
}

/// Trims ASCII horizontal/vertical whitespace (exact match for `str::trim` on ASCII bytes).
const fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Parses an HTTP/1.1 `200` head in a single zero-alloc pass and locates the body span.
enum HttpBodySpan {
    /// Body bytes live directly in `response[start..end]`.
    Slice { start: usize, end: usize },
    /// Body bytes starting at `start` require chunked transfer decoding.
    Chunked { start: usize },
}

fn locate_http_body(response: &[u8]) -> Result<HttpBodySpan, String> {
    let split = find_crlf_crlf(response)
        .ok_or_else(|| format!("no complete HTTP head in {} bytes", response.len()))?;
    let head = response.get(..split).unwrap_or_default();
    let body_start = split.saturating_add(4);
    let rest = response.get(body_start..).unwrap_or_default();

    let (status, mut headers) = find_crlf(head).map_or_else(
        || (head, &b""[..]),
        |end| {
            (
                head.get(..end).unwrap_or_default(),
                head.get(end.saturating_add(2)..).unwrap_or_default(),
            )
        },
    );

    let status_ok = status.starts_with(b"HTTP/1.")
        && status
            .split(u8::is_ascii_whitespace)
            .filter(|part| !part.is_empty())
            .nth(1)
            == Some(&b"200"[..]);
    if !status_ok {
        return Err(format!(
            "the node answered `{}`",
            String::from_utf8_lossy(status)
        ));
    }

    let mut transfer_encoding: Option<&[u8]> = None;
    let mut content_length: Option<&[u8]> = None;
    while !headers.is_empty() {
        let (line, next) = find_crlf(headers).map_or_else(
            || (headers, &b""[..]),
            |end| {
                (
                    headers.get(..end).unwrap_or_default(),
                    headers.get(end.saturating_add(2)..).unwrap_or_default(),
                )
            },
        );
        headers = next;
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let key = trim_ascii_ws(line.get(..colon).unwrap_or_default());
            let value = trim_ascii_ws(line.get(colon.saturating_add(1)..).unwrap_or_default());
            if transfer_encoding.is_none() && key.eq_ignore_ascii_case(b"transfer-encoding") {
                transfer_encoding = Some(value);
            } else if content_length.is_none() && key.eq_ignore_ascii_case(b"content-length") {
                content_length = Some(value);
            }
            if transfer_encoding.is_some() && content_length.is_some() {
                break;
            }
        }
    }

    if transfer_encoding.is_some_and(|coding| {
        coding
            .split(|&b| b == b',')
            .any(|enc| trim_ascii_ws(enc).eq_ignore_ascii_case(b"chunked"))
    }) {
        return Ok(HttpBodySpan::Chunked { start: body_start });
    }

    match content_length {
        Some(length_bytes) => {
            let length = parse_decimal_header_usize(length_bytes)?;
            if rest.len() < length {
                return Err(format!(
                    "the answer ended after {} of {length} bytes",
                    rest.len()
                ));
            }
            Ok(HttpBodySpan::Slice {
                start: body_start,
                end: body_start.saturating_add(length),
            })
        }
        None => Ok(HttpBodySpan::Slice {
            start: body_start,
            end: response.len(),
        }),
    }
}

fn parse_decimal_header_usize(bytes: &[u8]) -> Result<usize, String> {
    if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) {
        let mut val = 0usize;
        let mut overflow = false;
        for &b in bytes {
            let digit = usize::from(b.saturating_sub(b'0'));
            if let Some(next) = val
                .checked_mul(10)
                .and_then(|shifted| shifted.checked_add(digit))
            {
                val = next;
            } else {
                overflow = true;
                break;
            }
        }
        if !overflow {
            return Ok(val);
        }
    }
    let text = String::from_utf8_lossy(bytes);
    text.trim()
        .parse::<usize>()
        .map_err(|e| format!("bad Content-Length `{text}`: {e}"))
}

/// Borrows the body of an HTTP/1.1 `200` answer zero-copy for `Content-Length`/unframed
/// responses, or allocates once to decode `Transfer-Encoding: chunked`.
#[cfg(test)]
fn http_body_slice(response: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    match locate_http_body(response)? {
        HttpBodySpan::Slice { start, end } => {
            Ok(Cow::Borrowed(response.get(start..end).unwrap_or_default()))
        }
        HttpBodySpan::Chunked { start } => {
            dechunk(response.get(start..).unwrap_or_default()).map(Cow::Owned)
        }
    }
}

/// Extracts an owned body `Vec<u8>` in-place without a second allocation for
/// `Content-Length`/unframed responses.
#[cfg(test)]
fn http_body_owned(response: Vec<u8>) -> Result<Vec<u8>, String> {
    validate_http_response(response).map(ValidatedHttpBody::into_vec)
}

/// The body of an HTTP/1.1 `200` answer read to its end (the connection was `close`), decoded
/// from `Content-Length` or chunked framing.
#[cfg(test)]
fn http_body(response: &[u8]) -> Result<Vec<u8>, String> {
    http_body_slice(response).map(Cow::into_owned)
}

fn parse_chunk_size_hex(line: &[u8]) -> Result<usize, String> {
    let raw = line
        .iter()
        .position(|&b| b == b';')
        .map_or(line, |semi| line.get(..semi).unwrap_or_default());
    let trimmed = trim_ascii_ws(raw);
    if !trimmed.is_empty() {
        let mut val = 0usize;
        let mut ok = true;
        for &b in trimmed {
            let nibble = match b {
                b'0'..=b'9' => usize::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => usize::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => usize::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => {
                    ok = false;
                    break;
                }
            };
            if let Some(next) = val
                .checked_mul(16)
                .and_then(|shifted| shifted.checked_add(nibble))
            {
                val = next;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return Ok(val);
        }
    }
    let lossy = String::from_utf8_lossy(line);
    let size_text = lossy.split(';').next().unwrap_or_default().trim();
    usize::from_str_radix(size_text, 16).map_err(|e| format!("bad chunk size `{size_text}`: {e}"))
}

/// Decodes a chunked HTTP/1.1 body with a single bounded pre-reservation and zero UTF-8
/// allocations on valid chunk headers.
fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut reserved = false;
    loop {
        let line_end = find_crlf(rest).ok_or("a chunk size line has no end")?;
        let size = parse_chunk_size_hex(rest.get(..line_end).unwrap_or_default())?;
        rest = rest.get(line_end.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            return Ok(body);
        }
        let chunk = rest
            .get(..size)
            .ok_or_else(|| format!("a chunk of {size} bytes was cut short"))?;
        if !reserved {
            // `rest.len()` is a strict upper bound on the remaining decoded body bytes because
            // chunk framing adds overhead; reserving once eliminates geometric reallocations.
            body.reserve_exact(rest.len());
            reserved = true;
        }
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

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct TestTraceFrame {
        #[serde(rename = "type")]
        kind: String,
        to: Option<alloy_primitives::Address>,
        #[serde(default)]
        calls: Vec<Self>,
    }

    #[test]
    fn direct_decode_matches_dom_fallback_across_success_errors_and_edge_cases() {
        let cases: &[&[u8]] = &[
            br#"{"jsonrpc":"2.0","id":1,"result":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            br#"{"result":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","error":null,"id":"abc","jsonrpc":"2.0"}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"execution reverted","data":"0x08c379a0"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"bad","data":"not-hex"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"obj","data":{"nested":[1,2]}}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"arr","data":[1,"x"]}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"num","data":42}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"bool","data":true}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"null","data":null}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000}}"#,
            // Result before error (including non-matching null result): error must still win!
            br#"{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":-32000,"message":"out of gas"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"result":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","error":{"code":-32001,"message":"err wins"}}"#,
            // Error before arbitrary result.
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"err first"},"result":{"ignored":[1,2,3]}}"#,
            // Error before invalid JSON must still fail as malformed.
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"err"},"result":}"#,
            // Missing result (defaults to null), duplicate keys, arrays, malformed JSON.
            br#"{"jsonrpc":"2.0","id":1}"#,
            br#"{"jsonrpc":"2.0","id":1,"result":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","result":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":null,"error":{"code":-32000,"message":"dup"}}"#,
            br#"["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",null]"#,
            br#"{"jsonrpc":"2.0","id":1,"result":"#,
            b"",
        ];

        for &raw in cases {
            assert_eq!(
                decode::<B256>(NodeMethod::Call, raw),
                decode_via_dom::<B256>(NodeMethod::Call, raw),
                "B256 decode mismatch for {}",
                String::from_utf8_lossy(raw)
            );
            assert_eq!(
                decode::<Option<B256>>(NodeMethod::GetTransactionByHash, raw),
                decode_via_dom::<Option<B256>>(NodeMethod::GetTransactionByHash, raw),
                "Option<B256> decode mismatch for {}",
                String::from_utf8_lossy(raw)
            );
            let dom_is_err =
                serde_json::from_slice::<Reply>(raw).is_ok_and(|reply| reply.error.is_some());
            assert_eq!(
                is_error_reply(raw),
                dom_is_err,
                "is_error_reply mismatch for {}",
                String::from_utf8_lossy(raw)
            );
        }

        // Invalid error-field types must also match Reply's is_error_reply semantics.
        for raw in [
            &br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":123}}"#[..],
            br#"{"jsonrpc":"2.0","id":1,"error":{"message":"missing code"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":"not-int","message":"bad"}}"#,
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"escaped\n\"ok\""}}"#,
        ] {
            let dom_is_err =
                serde_json::from_slice::<Reply>(raw).is_ok_and(|reply| reply.error.is_some());
            assert_eq!(
                is_error_reply(raw),
                dom_is_err,
                "error-probe mismatch for {}",
                String::from_utf8_lossy(raw)
            );
        }

        // Nested trace with large ignored fields decodes identically to DOM fallback.
        let trace = br#"{"jsonrpc":"2.0","id":1,"result":{"type":"CALL","from":"0x1111111111111111111111111111111111111111","to":"0x2222222222222222222222222222222222222222","input":"0xdeadbeef","output":"0xcafebabe","calls":[{"type":"STATICCALL","to":"0x3333333333333333333333333333333333333333","input":"0x01","calls":[]}]}}"#;
        assert_eq!(
            decode::<TestTraceFrame>(NodeMethod::DebugTraceTransaction, trace),
            decode_via_dom::<TestTraceFrame>(NodeMethod::DebugTraceTransaction, trace)
        );
    }

    #[test]
    fn single_buffer_rpc_request_matches_format_http_post_request_byte_for_byte() {
        for (port, method, id, params) in [
            (
                8545_u16,
                NodeMethod::BlockNumber,
                Value::from(1_u8),
                serde_json::json!([]),
            ),
            (
                18_545_u16,
                NodeMethod::Call,
                Value::from("req-42"),
                serde_json::json!([{"to": "0x2222222222222222222222222222222222222222", "data": "0x1234"}, "latest"]),
            ),
            (
                65_535_u16,
                NodeMethod::Mine,
                Value::Null,
                serde_json::json!(null),
            ),
        ] {
            let encoded = encode_http_rpc_request(port, method, &id, &params).unwrap();
            let actual = encoded.as_bytes();
            let expected_body = serde_json::to_vec(&RpcRequest {
                jsonrpc: "2.0",
                id: &id,
                method: method.name(),
                params: &params,
            })
            .unwrap();
            let expected = format_http_post_request(port, &expected_body);
            assert_eq!(actual, expected.as_slice(), "wire mismatch for {method}");
        }
    }

    #[test]
    fn http_body_slice_and_owned_match_across_framing_and_trailing_bytes() {
        let with_trailing = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        assert_eq!(http_body_slice(with_trailing).unwrap().as_ref(), b"hello");
        assert_eq!(http_body_owned(with_trailing.to_vec()).unwrap(), b"hello");

        let empty_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(http_body_slice(empty_cl).unwrap().as_ref(), b"");
        assert_eq!(http_body_owned(empty_cl.to_vec()).unwrap(), b"");

        let chunked_empty = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(http_body_slice(chunked_empty).unwrap().as_ref(), b"");
        assert_eq!(http_body_owned(chunked_empty.to_vec()).unwrap(), b"");

        let chunked_multi = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;foo=bar\r\nrust\r\n1\r\n!\r\n0\r\n\r\n";
        assert_eq!(http_body_slice(chunked_multi).unwrap().as_ref(), b"rust!");
        assert_eq!(http_body_owned(chunked_multi.to_vec()).unwrap(), b"rust!");

        // First Content-Length / Transfer-Encoding wins just like header.find_map.
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(http_body_slice(dup_cl).unwrap().as_ref(), b"he");

        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffffffff\r\n",
        ] {
            assert!(http_body_slice(bad).is_err(), "expected error for {bad:?}");
            assert!(
                http_body_owned(bad.to_vec()).is_err(),
                "expected owned error for {bad:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    async fn spawn_raw_http_mock(
        responses: Vec<&'static [u8]>,
    ) -> (
        NodeLink,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = tcp.local_addr().unwrap().port();
        let listener = listening_socket(std::process::id(), port)
            .unwrap()
            .expect("self loopback listener must be witnessed in /proc");
        let link = NodeLink::for_self_loopback_test(port, listener);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            let mut idx = 0usize;
            while let Ok((mut stream, _)) = tcp.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                if let Some(&reply) = responses.get(idx) {
                    let _ = stream.write_all(reply).await;
                    let _ = stream.flush().await;
                }
                let _ = stream.shutdown().await;
                idx = idx.saturating_add(1);
            }
        });
        (link, hits, handle)
    }

    #[cfg(target_os = "linux")]
    async fn assert_write_framing_retires_link(
        link: &NodeLink,
        hits: &std::sync::atomic::AtomicUsize,
        method: NodeMethod,
        label: &str,
        err: LinkError,
    ) {
        use std::sync::atomic::Ordering;
        assert!(
            matches!(err, LinkError::Transport { method: m, .. } if m == method),
            "{method} ({label}) must fail with Transport, got {err:?}"
        );
        let expected_reason = Retirement::WriteTransport { method };
        assert_eq!(
            link.retirement(),
            Some(expected_reason),
            "{method} ({label}) must retire link fail-closed"
        );
        let after_req = link
            .request::<_, Value>(NodeMethod::BlockNumber, ())
            .await
            .unwrap_err();
        assert_eq!(
            after_req,
            LinkError::Retired {
                method: NodeMethod::BlockNumber,
                reason: expected_reason,
            },
            "request after retired {method} ({label}) must fail with Retired"
        );
        let after_fwd = link
            .forward(
                NodeMethod::BlockNumber,
                &Value::from(2_u8),
                serde_json::json!([]),
            )
            .await
            .unwrap_err();
        assert_eq!(
            after_fwd,
            LinkError::Retired {
                method: NodeMethod::BlockNumber,
                reason: expected_reason,
            },
            "forward after retired {method} ({label}) must fail with Retired"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "retired link ({label}) must not open a second connection to the node"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn write_http_framing_failures_retire_link_and_block_subsequent_requests_on_both_paths() {
        use std::sync::atomic::Ordering;

        let ok_reply = b"HTTP/1.1 200 OK\r\nContent-Length: 39\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"}";
        let broken_responses: &[(&str, &[u8])] = &[
            (
                "truncated Content-Length",
                b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"jsonrpc\":\"2.0\"",
            ),
            (
                "invalid chunk size",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            ),
            (
                "truncated chunk body",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nhi",
            ),
            (
                "incomplete HTTP head",
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
            ),
            (
                "non-200 HTTP status",
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            ),
        ];

        for &(label, broken) in broken_responses {
            // 1. `NodeLink::forward` path (used by `writes::send_recorded` for `eth_sendRawTransaction`).
            let (link, hits, server) = spawn_raw_http_mock(vec![broken, ok_reply]).await;
            let err = link
                .forward(
                    NodeMethod::SendRawTransaction,
                    &Value::from(1_u8),
                    serde_json::json!(["0xdeadbeef"]),
                )
                .await
                .unwrap_err();
            assert_write_framing_retires_link(
                &link,
                &hits,
                NodeMethod::SendRawTransaction,
                label,
                err,
            )
            .await;
            server.abort();

            // 2. `NodeLink::request` path (used by `ChainClock` for `evm_mine` / `evm_increaseTime`).
            let (link, hits, server) = spawn_raw_http_mock(vec![broken, ok_reply]).await;
            let err = link
                .request::<_, Value>(NodeMethod::Mine, ())
                .await
                .unwrap_err();
            assert_write_framing_retires_link(&link, &hits, NodeMethod::Mine, label, err).await;
            server.abort();
        }

        // 3. Read-only HTTP framing failure returns Transport WITHOUT retiring the link.
        let truncated_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"jsonrpc\":\"2.0\"";
        let (link, hits, server) = spawn_raw_http_mock(vec![truncated_cl, ok_reply]).await;
        let read_err = link
            .request::<_, Value>(NodeMethod::BlockNumber, ())
            .await
            .unwrap_err();
        assert!(matches!(
            read_err,
            LinkError::Transport {
                method: NodeMethod::BlockNumber,
                ..
            }
        ));
        assert_eq!(
            link.retirement(),
            None,
            "read framing failure must not retire link"
        );
        let recovered: String = link
            .request(NodeMethod::BlockNumber, ())
            .await
            .expect("subsequent read must succeed on unretired link");
        assert_eq!(recovered, "0x1");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[cfg(target_os = "linux")]
    fn reference_find_listening_inode(table: &str, port: u16) -> Option<u64> {
        let port_hex = format!("{port:04X}");
        table.lines().skip(1).find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (ip, local_port) = fields.get(1)?.split_once(':')?;
            let loopback = ip == "0100007F" || ip == "7F000001";
            let listening = fields.get(3).is_some_and(|state| *state == "0A");
            (loopback && listening && local_port == port_hex)
                .then(|| fields.get(9)?.parse::<u64>().ok())
                .flatten()
        })
    }

    #[cfg(target_os = "linux")]
    struct ChunkedCountingReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_chunk: usize,
        bytes_read: usize,
    }

    #[cfg(target_os = "linux")]
    impl io::Read for ChunkedCountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let rem = self.data.get(self.pos..).unwrap_or_default();
            let n = rem.len().min(buf.len()).min(self.max_chunk);
            if let (Some(dst), Some(src)) = (buf.get_mut(..n), rem.get(..n)) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(n);
            self.bytes_read = self.bytes_read.saturating_add(n);
            Ok(n)
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn streaming_proc_tcp_parser_matches_reference_on_live_table() {
        let sock_a = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sock_b = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port_a = sock_a.local_addr().unwrap().port();
        let port_b = sock_b.local_addr().unwrap().port();
        let unbound_port = {
            let tmp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            tmp.local_addr().unwrap().port()
        };

        let live_table = std::fs::read_to_string("/proc/self/net/tcp").unwrap();
        for port in [port_a, port_b, unbound_port, 0_u16, 80_u16, 65_535_u16] {
            let expected = reference_find_listening_inode(&live_table, port);
            for chunk_size in [1_usize, 7, 64, 512, 4096, 65_536] {
                let reader = ChunkedCountingReader {
                    data: live_table.as_bytes(),
                    pos: 0,
                    max_chunk: chunk_size,
                    bytes_read: 0,
                };
                let actual = find_listening_inode_in_reader(reader, port).unwrap();
                assert_eq!(
                    actual, expected,
                    "live /proc/self/net/tcp mismatch for port {port} at chunk_size={chunk_size}"
                );
            }
        }
        assert!(
            listening_socket(std::process::id(), unbound_port)
                .unwrap()
                .is_none(),
            "unbound loopback port must return Ok(None)"
        );
        assert!(
            find_fd_holding_inode(std::process::id(), u64::MAX)
                .unwrap()
                .is_none(),
            "non-existent socket inode must return Ok(None)"
        );
        drop((sock_a, sock_b));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn streaming_proc_tcp_parser_stops_early_and_handles_edge_cases() {
        use std::fmt::Write as _;

        let mut synthetic = String::from(concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "\n",
            "   0: 00000000:2161 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000  1000        0 11111 1 0\n",
            "   1: 7F000001:2161 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000  1000        0 22222 1 0\n",
            "   2: MALFORMED 00000000:0000 0A 0 0 0 0 0 33333\n",
            "   3: 0100007F:2162 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000  1000        0 notanumber 1 0\n",
            "   4: 0100007F:2162 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000  1000        0 44444 1 0\n",
        ));
        for i in 0_u32..200 {
            let _ = writeln!(
                synthetic,
                "  {i}: 0100007F:9999 0100007F:8888 06 00000000:00000000 03:00000001 00000000     0        0 0 3 0000000000000000"
            );
        }

        for port in [0x2161_u16, 0x2162_u16, 0x9999_u16, 0x1234_u16] {
            let expected = reference_find_listening_inode(&synthetic, port);
            for chunk_size in [1_usize, 13, 128, 4096] {
                let mut reader = ChunkedCountingReader {
                    data: synthetic.as_bytes(),
                    pos: 0,
                    max_chunk: chunk_size,
                    bytes_read: 0,
                };
                let actual = find_listening_inode_in_reader(&mut reader, port).unwrap();
                assert_eq!(
                    actual, expected,
                    "synthetic /proc/net/tcp mismatch for port {port:#06x} at chunk_size={chunk_size}"
                );
                if chunk_size <= 4096 {
                    assert!(
                        reader.bytes_read <= 4096,
                        "streaming parser must stop at end of 0A section without reading trailing ehash (read {} of {} bytes)",
                        reader.bytes_read,
                        synthetic.len()
                    );
                }
            }
        }

        let mut with_overlong = String::from("header\n");
        with_overlong.push_str(&"x".repeat(5000));
        with_overlong.push('\n');
        with_overlong.push_str(
            "   0: 0100007F:BEEF 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000  1000        0 77777 1 0",
        );
        assert_eq!(
            find_listening_inode_in_reader(with_overlong.as_bytes(), 0xBEEF).unwrap(),
            Some(77_777),
            "must recover after overlong line and match trailing line without newline"
        );

        let mut zero_listen = String::from("header\n");
        for i in 0_u32..200 {
            let _ = writeln!(
                zero_listen,
                "  {i}: 0100007F:BEEF 0100007F:CAFE 01 00000000:00000000 00:00000000 00000000  1000        0 88888 1 0"
            );
        }
        let mut reader = ChunkedCountingReader {
            data: zero_listen.as_bytes(),
            pos: 0,
            max_chunk: 4096,
            bytes_read: 0,
        };
        assert_eq!(
            find_listening_inode_in_reader(&mut reader, 0xBEEF).unwrap(),
            None,
            "zero-LISTEN table must return None"
        );
        assert!(
            reader.bytes_read <= 4096,
            "zero-LISTEN table must stop after first 4 KiB page (read {} bytes)",
            reader.bytes_read
        );
    }
}
