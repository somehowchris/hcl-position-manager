//! Ordered, speculative archive reads. Buffer one incomplete member and retain
//! compact outcomes until the complete JSON-RPC envelope has been checked.

use core::ops::ControlFlow;

use alloy_eips::BlockNumberOrTag;
use alloy_json_rpc::{BorrowedResponse, BorrowedResponsePacket, Request, ResponsePayload};
use alloy_rpc_types_eth::Block;
use alloy_transport_http::reqwest;
use hpm_domain::Chain;

use super::{
    BatchChunkError, ErpcClient, MAX_TRANSIENT_READ_RETRIES, classify_batch_send_error,
    is_batch_payload_limit, snapshot_header,
};
use crate::guard::build_strict_erpc_http_client_with_timeouts;
use crate::types::{
    RpcError, RpcFailureLayer, SnapshotHeader, TransientRetryKind,
    classify_transient_transport_detail, format_error_chain,
};

const METHOD: &str = "eth_getBlockByNumber";
const PROBES_PER_POST: usize = 16;
const HASHES_PER_POST: usize = 32_768;
const INITIAL_WINDOW: usize = 64 * 1024;

// Large hash lists would otherwise be buffered by Alloy's untagged
// BlockTransactions and then collected into a second, unused vector.
#[derive(serde::Deserialize)]
struct HashBlock {
    #[serde(deserialize_with = "count_hashes")]
    transactions: usize,
    #[serde(flatten)]
    block: Block,
}

fn count_hashes<'de, D: serde::Deserializer<'de>>(de: D) -> Result<usize, D::Error> {
    struct Count;
    impl<'de> serde::de::Visitor<'de> for Count {
        type Value = usize;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an array of transaction hashes")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
            let mut count = 0;
            while seq.next_element::<alloy_primitives::B256>()?.is_some() {
                count += 1;
            }
            Ok(count)
        }
    }
    de.deserialize_seq(Count)
}

type ProbeRequest = Request<(BlockNumberOrTag, bool)>;
type Outcome = Result<(SnapshotHeader, usize), ProbeFailure>;

enum ProbeFailure {
    Hard(RpcError),
    Throttle(TransientRetryKind),
    Retry,
    Unsupported,
}

/// Reuse one guarded HTTP client across the schedule's interpolation rounds.
#[derive(Debug)]
pub struct HeaderProbes<'a> {
    client: &'a ErpcClient,
    chain: Chain,
    http: reqwest::Client,
}

impl ErpcClient {
    /// Prepare ordered archive probes with the same eRPC endpoint policy and timeouts
    /// as ordinary snapshot reads.
    ///
    /// # Errors
    ///
    /// Returns an error if the guarded HTTP client cannot be constructed.
    pub fn header_probes(&self, chain: Chain) -> Result<HeaderProbes<'_>, RpcError> {
        Ok(HeaderProbes {
            client: self,
            chain,
            http: build_strict_erpc_http_client_with_timeouts(
                self.config.connect_timeout(),
                self.config.request_timeout(),
            )?,
        })
    }
}

impl HeaderProbes<'_> {
    /// Visit probes in request order, at most 16 per POST. Recover an unresolved
    /// member only after checking earlier headers. A wholly rejected array returns
    /// `Break` after recovery. `Continue` suggests the next width based on the
    /// largest transaction list seen in a successful array member.
    ///
    /// # Errors
    ///
    /// Returns the first lookup or visitor error. Stage writes until the entire
    /// operation succeeds.
    pub async fn visit<E: From<RpcError>>(
        &self,
        heights: &[u64],
        mut visit: impl FnMut(SnapshotHeader) -> Result<(), E>,
    ) -> Result<ControlFlow<(), usize>, E> {
        let chain = self.chain;
        let mut largest = 0;
        for chunk in heights.chunks(PROBES_PER_POST) {
            let replies = if chunk.len() > 1 && self.client.is_json_rpc_batch_supported(chain) {
                self.fetch(chunk).await?
            } else {
                Vec::new()
            };
            let mut replies = replies.into_iter();
            let mut accepted = false;
            let mut rejected = false;
            for &height in chunk {
                let block = BlockNumberOrTag::Number(height);
                let probe = replies.next().flatten().unwrap_or(Err(ProbeFailure::Retry));
                accepted |= probe.is_ok();
                rejected |= matches!(probe, Err(ProbeFailure::Unsupported));
                let header = match probe {
                    Ok((header, hashes)) => {
                        largest = largest.max(hashes);
                        header
                    }
                    Err(ProbeFailure::Hard(err)) => return Err(err.into()),
                    Err(ProbeFailure::Throttle(kind)) => {
                        tokio::time::sleep(self.client.transient_retry_delay(kind, 0)).await;
                        self.client.fetch_snapshot_header(chain, block).await?
                    }
                    Err(ProbeFailure::Retry | ProbeFailure::Unsupported) => {
                        self.client.fetch_snapshot_header(chain, block).await?
                    }
                };
                if header.block_number != height {
                    return Err(RpcError::BlockContextMismatch {
                        chain,
                        block: height,
                        detail: "batch block header number",
                    }
                    .into());
                }
                visit(header)?;
            }
            if !accepted && chunk.len() > 1 {
                if rejected {
                    self.client.disable_json_rpc_batch(chain);
                }
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(
            (HASHES_PER_POST / largest.max(1)).clamp(4, PROBES_PER_POST),
        ))
    }

    fn failed(&self, detail: impl Into<String>) -> RpcError {
        RpcError::RpcCallFailed {
            chain: self.chain,
            method: METHOD,
            detail: detail.into(),
        }
    }

    async fn fetch(&self, heights: &[u64]) -> Result<Vec<Option<Outcome>>, RpcError> {
        let rpc = self.client.client_for(self.chain)?;
        let url = self
            .client
            .config
            .endpoints()
            .get(&self.chain)
            .ok_or(RpcError::UnconfiguredChain(self.chain))?;
        for attempt in 0..=MAX_TRANSIENT_READ_RETRIES {
            let requests: Vec<_> = heights
                .iter()
                .map(|&height| rpc.make_request(METHOD, (BlockNumberOrTag::Number(height), false)))
                .collect();
            let permit = self
                .client
                .rpc_semaphore
                .acquire()
                .await
                .map_err(|e| self.failed(e.to_string()))?;
            let result = self.post(url.as_str(), &requests).await;
            drop(permit);
            let detail = match result {
                Ok(slots) => return Ok(slots),
                Err(detail) => detail,
            };
            if let Some(kind) =
                classify_transient_transport_detail(RpcFailureLayer::Transport, &detail)
            {
                if attempt < MAX_TRANSIENT_READ_RETRIES {
                    let delay = self.client.transient_retry_delay(kind, attempt);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                // An array cannot wait in the queue of refused calls, but single reads can.
                if matches!(kind, TransientRetryKind::ImmediateFirstEof)
                    || super::is_refusal(&detail)
                {
                    return Ok(Vec::new());
                }
            }
            return match classify_batch_send_error(self.chain, METHOD, detail) {
                BatchChunkError::BatchUnsupported | BatchChunkError::PayloadTooLarge => {
                    Ok(Vec::new())
                }
                BatchChunkError::Rpc(err) => Err(err),
            };
        }
        Err(self.failed("transient RPC batch retry loop exhausted"))
    }

    async fn post(
        &self,
        url: &str,
        requests: &[ProbeRequest],
    ) -> Result<Vec<Option<Outcome>>, String> {
        let mut response = self
            .http
            .post(url)
            .json(requests)
            .send()
            .await
            .map_err(|e| format_error_chain(&e.without_url()))?;
        let status = response.status();
        // An unparseable envelope used to fail Alloy's batch send. Discard the
        // entire packet before the same ordered single-read fallback. Keep HTTP
        // diagnostics for gateways that return a plain-text rejection.
        let rejected = |body: &[u8]| {
            if status.is_success() {
                Ok(Vec::new())
            } else {
                let detail = body.get(..INITIAL_WINDOW).unwrap_or(body);
                Err(format!(
                    "HTTP error {status}: {}",
                    String::from_utf8_lossy(detail)
                ))
            }
        };
        let mut replies = Replies {
            requests,
            reader: self,
            slots: requests.iter().map(|_| None).collect(),
            started: false,
            has_error: false,
        };
        // Never reserve the declared length of a large array. Drain only at
        // the window boundary. If the first member itself doesn't fit, double
        // the window so repeated parsing of an incomplete member stays linear.
        let mut window = INITIAL_WINDOW;
        let capacity = response
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(window)
            .min(window);
        let mut bytes = Vec::with_capacity(capacity);
        while let Some(chunk) = response.chunk().await.map_err(|e| {
            if status.is_success() {
                format_error_chain(&e.without_url())
            } else {
                // A disconnected rejection still carries its HTTP status.
                format!(
                    "HTTP error {status}: failed to read response body: {}",
                    e.without_url()
                )
            }
        })? {
            let mut rest = chunk.as_ref();
            while !rest.is_empty() {
                if bytes.len() == window {
                    let Some(used) = replies.drain(&bytes) else {
                        return rejected(&bytes);
                    };
                    if used == 0 {
                        window = window.saturating_mul(2);
                    } else {
                        bytes.drain(..used);
                    }
                }
                let (part, next) = rest.split_at(rest.len().min(window - bytes.len()));
                bytes.extend_from_slice(part);
                rest = next;
            }
        }
        // As in Alloy's HTTP transport, decoded RPC failures take precedence
        // over a non-success status, including mixed arrays.
        if replies.finish(&bytes).is_none() || (!status.is_success() && !replies.has_error) {
            return rejected(&bytes);
        }
        Ok(replies.slots)
    }

    fn decode(&self, block: BlockNumberOrTag, reply: BorrowedResponse<'_>) -> Outcome {
        let payload = match reply.payload {
            ResponsePayload::Success(raw) => {
                // Keep Alloy's full decoder for small blocks, full transactions,
                // unexpected shapes and all failure diagnostics.
                if raw.get().len() >= INITIAL_WINDOW
                    && let Ok(hash_block) = serde_json::from_str::<HashBlock>(raw.get())
                {
                    return Ok((
                        snapshot_header(self.chain, &hash_block.block.header),
                        hash_block.transactions,
                    ));
                }
                return match serde_json::from_str::<Option<Block>>(raw.get()) {
                    Ok(Some(blk)) => Ok((
                        snapshot_header(self.chain, &blk.header),
                        blk.transactions.len(),
                    )),
                    Ok(None) => Err(ProbeFailure::Hard(RpcError::BlockNotFound {
                        chain: self.chain,
                        selector: format!("{block:?}"),
                    })),
                    Err(e) => Err(ProbeFailure::Hard(self.failed(e.to_string()))),
                };
            }
            ResponsePayload::Failure(payload) => payload,
        };
        let detail = format!("server returned an error response: {payload}");
        if let Some(kind) = super::member_retry_kind(&detail) {
            return Err(ProbeFailure::Throttle(kind));
        }
        let message = payload.message.to_ascii_lowercase();
        if !message.contains("revert") {
            if is_batch_payload_limit(&message) {
                return Err(ProbeFailure::Retry);
            }
            if matches!(payload.code, -32602..=-32600)
                || (message.contains("batch")
                    && (message.contains("not supported") || message.contains("unsupported")))
            {
                return Err(ProbeFailure::Unsupported);
            }
        }
        Err(ProbeFailure::Hard(self.failed(detail)))
    }
}

struct Replies<'a> {
    reader: &'a HeaderProbes<'a>,
    requests: &'a [ProbeRequest],
    slots: Vec<Option<Outcome>>,
    started: bool,
    has_error: bool,
}

impl Replies<'_> {
    fn record(&mut self, reply: BorrowedResponse<'_>) {
        self.has_error |= reply.is_error();
        // Match Alloy's batch waiters: only the first response to a requested
        // ID completes that slot. Missing IDs remain eligible for single reads.
        let Some((index, request)) = self
            .requests
            .iter()
            .enumerate()
            .find(|(_, req)| req.meta.id == reply.id)
        else {
            return;
        };
        let Some(slot @ None) = self.slots.get_mut(index) else {
            return;
        };
        let outcome = self.reader.decode(request.params.0, reply);
        let hard = matches!(outcome, Err(ProbeFailure::Hard(_)));
        *slot = Some(outcome);
        // Never accumulate multiple large diagnostics in reverse arrival order.
        if hard {
            self.slots.truncate(index + 1);
        }
    }

    // Consume each delimiter together with its member. Leave the incomplete
    // suffix intact, including the delimiter. None indicates malformed JSON.
    fn drain(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut rest = bytes;
        loop {
            let delimiter = if self.started { b',' } else { b'[' };
            let Some(item) = whitespace(rest).strip_prefix(&[delimiter]) else {
                break;
            };
            let mut stream =
                serde_json::Deserializer::from_slice(item).into_iter::<BorrowedResponse<'_>>();
            match stream.next() {
                Some(Ok(reply)) => self.record(reply),
                None => break,
                Some(Err(err)) if err.is_eof() => break,
                Some(Err(_)) => return None,
            }
            self.started = true;
            rest = item.get(stream.byte_offset()..).unwrap_or_default();
        }
        Some(bytes.len() - rest.len())
    }

    fn finish(&mut self, bytes: &[u8]) -> Option<()> {
        if self.started {
            let used = self.drain(bytes)?;
            let rest = whitespace(bytes.get(used..)?).strip_prefix(b"]")?;
            return whitespace(rest).is_empty().then_some(());
        }
        match serde_json::from_slice::<BorrowedResponsePacket<'_>>(bytes).ok()? {
            BorrowedResponsePacket::Single(reply) => self.record(reply),
            BorrowedResponsePacket::Batch(replies) => {
                for reply in replies {
                    self.record(reply);
                }
            }
        }
        Some(())
    }
}

const fn whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((b' ' | b'\t' | b'\n' | b'\r', tail)) = bytes.split_first() {
        bytes = tail;
    }
    bytes
}
