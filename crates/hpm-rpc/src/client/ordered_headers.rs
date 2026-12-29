//! A contiguous read can stop at a broken link before a later RPC failure.

use core::ops::{ControlFlow, RangeInclusive};
use std::collections::VecDeque;

use alloy_eips::BlockNumberOrTag;
use alloy_json_rpc::{BorrowedResponsePacket, Id, Request, ResponsePayload};
use alloy_rpc_types_eth::Block;
use alloy_transport_http::reqwest;
use futures_util::stream::{self, FuturesOrdered, StreamExt};
use hpm_domain::Chain;
use tokio::sync::{OnceCell, Semaphore};

use super::{ErpcClient, snapshot_header};
use crate::guard::build_strict_erpc_http_client_with_timeouts;
use crate::types::{
    RpcError, RpcFailureLayer, SnapshotHeader, TransientRetryKind,
    classify_transient_transport_detail, format_error_chain,
};

// Open with one 16-height probe, then at most five gateway-sized arrays.
const SINGLE_WINDOW: usize = 16;
const MIN_BATCH_SPAN: u64 = 64;
const BATCH_SIZE: usize = 50;
const BATCH_WINDOW: usize = 5;
// Even with full transactions disabled, a block includes its transaction hashes.
// Estimate the next POST from the last wave, targeting about 1 MiB of hex digits.
const HASHES_PER_POST: usize = 16_384;
// An abrupt change can invalidate the estimate. Bound actual JSON bytes too,
// including replies without a Content-Length. A local overflow is terminal.
const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const METHOD: &str = "eth_getBlockByNumber";

enum Slot {
    Header(SnapshotHeader, usize),
    Failed(RpcError),
    Recover(Recovery),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    TooLarge,
    RetryBatch(TransientRetryKind),
    Single,
    Retry(TransientRetryKind),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Initial,
    Recovery,
}

struct Reader<'a> {
    client: &'a ErpcClient,
    chain: Chain,
    http: OnceCell<reqwest::Client>,
}

impl ErpcClient {
    /// Visits each requested height in ascending order, stopping at the first error or
    /// `Break`. Concurrent requests may complete out of order. A later failure cannot
    /// override an earlier break. The caller must still check parent links and canonicality.
    ///
    /// # Errors
    ///
    /// As for [`Self::fetch_snapshot_header`], plus [`RpcError::BlockContextMismatch`]
    /// when a returned header does not have the requested height. An array body
    /// above 8 MiB fails closed without replay, as does an ambiguous response ID.
    pub async fn visit_snapshot_headers<B>(
        &self,
        chain: Chain,
        range: RangeInclusive<u64>,
        visit: impl FnMut(SnapshotHeader) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, RpcError> {
        Reader {
            client: self,
            chain,
            http: OnceCell::new(),
        }
        .visit(range, visit)
        .await
    }
}

impl Reader<'_> {
    async fn visit<B>(
        &self,
        mut range: RangeInclusive<u64>,
        mut visit: impl FnMut(SnapshotHeader) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, RpcError> {
        let mut batch = range.end().saturating_sub(*range.start()) >= MIN_BATCH_SPAN - 1;
        let mut width = SINGLE_WINDOW;
        let mut size = BATCH_SIZE;
        let mut max_size = BATCH_SIZE;
        while !range.is_empty() {
            batch &= self.client.is_json_rpc_batch_supported(self.chain);
            let heights: Vec<_> = range
                .by_ref()
                .take(if batch { width } else { SINGLE_WINDOW })
                .collect();
            let count = heights.len();
            let mut pending = if batch && count > 1 {
                self.ordered_header_slots(&heights, size, Attempt::Initial)
                    .await
            } else {
                self.single_header_slots(heights).await
            };

            let mut hashes = 0_usize;
            while let Some((height, slot)) = pending.pop_front() {
                let (header, transactions) = match slot {
                    Slot::Header(header, transactions) => (header, transactions),
                    Slot::Failed(error) => return Err(error),
                    Slot::Recover(mode) => {
                        let limit = match mode {
                            // One failed POST at a time, and only one more attempt.
                            Recovery::RetryBatch(_) => size,
                            Recovery::TooLarge => {
                                max_size = SINGLE_WINDOW;
                                max_size * BATCH_WINDOW
                            }
                            Recovery::Single | Recovery::Retry(_) => {
                                // Test one throttled member before opening a window of singles.
                                let probe = batch && matches!(mode, Recovery::Retry(_));
                                batch = false;
                                if probe { 1 } else { SINGLE_WINDOW }
                            }
                        };
                        self.recover_headers(&mut pending, height, mode, limit, size.min(max_size))
                            .await;
                        continue;
                    }
                };
                if header.block_number != height {
                    return Err(RpcError::BlockContextMismatch {
                        chain: self.chain,
                        block: height,
                        detail: "batch block header number",
                    });
                }
                if let ControlFlow::Break(reason) = visit(header) {
                    return Ok(ControlFlow::Break(reason));
                }
                hashes = hashes.saturating_add(transactions);
            }
            size = (HASHES_PER_POST * count / hashes.max(1)).clamp(SINGLE_WINDOW, max_size);
            width = size * BATCH_WINDOW;
        }
        Ok(ControlFlow::Continue(()))
    }

    // Recover just the next contiguous rejected run. Crossing a valid header here
    // could send retries past the very parent mismatch that stops the visitor.
    async fn recover_headers(
        &self,
        pending: &mut VecDeque<(u64, Slot)>,
        height: u64,
        mode: Recovery,
        limit: usize,
        size: usize,
    ) {
        let mut retry = vec![height];
        while retry.len() < limit
            && let Some((n, _)) =
                pending.pop_front_if(|(_, next)| matches!(next, Slot::Recover(m) if *m == mode))
        {
            retry.push(n);
        }
        if let Recovery::RetryBatch(kind) | Recovery::Retry(kind) = mode {
            let delay = self.client.transient_retry_delay(kind, 0);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let recovered = if matches!(mode, Recovery::Single | Recovery::Retry(_)) {
            self.single_header_slots(retry).await
        } else {
            self.ordered_header_slots(&retry, size, Attempt::Recovery)
                .await
        };
        for item in recovered.into_iter().rev() {
            pending.push_front(item);
        }
    }

    async fn single_header_slots(&self, heights: Vec<u64>) -> VecDeque<(u64, Slot)> {
        stream::iter(heights)
            .map(|n| async move {
                let result = self
                    .client
                    .fetch_snapshot_header(self.chain, BlockNumberOrTag::Number(n))
                    .await;
                (
                    n,
                    result.map_or_else(Slot::Failed, |header| Slot::Header(header, 0)),
                )
            })
            .buffered(SINGLE_WINDOW)
            .collect()
            .await
    }

    async fn ordered_header_slots(
        &self,
        heights: &[u64],
        size: usize,
        attempt: Attempt,
    ) -> VecDeque<(u64, Slot)> {
        // Keep HTTP round trips concurrent but drain and decode only one body at a
        // time. A sparse sample cannot predict a sudden burst of transaction hashes.
        let budget = Semaphore::new(1);
        let mut sends = FuturesOrdered::new();
        for chunk in heights.chunks(size) {
            sends.push_back(self.header_chunk(chunk, &budget, attempt));
        }
        let mut slots = VecDeque::with_capacity(heights.len());
        while let Some(chunk) = sends.next().await {
            slots.extend(chunk);
            if matches!(slots.back(), Some((_, Slot::Failed(_)))) {
                break;
            }
        }
        slots
    }

    fn failed(&self, detail: impl Into<String>) -> RpcError {
        RpcError::RpcCallFailed {
            chain: self.chain,
            method: METHOD,
            detail: detail.into(),
        }
    }

    async fn header_chunk(
        &self,
        heights: &[u64],
        budget: &Semaphore,
        attempt: Attempt,
    ) -> Vec<(u64, Slot)> {
        let Some(&first) = heights.first() else {
            return Vec::new();
        };
        match self.read_chunk(heights, budget, attempt).await {
            Ok(slots) => heights.iter().copied().zip(slots).collect(),
            Err(error) => vec![(first, Slot::Failed(error))],
        }
    }

    // Alloy's HTTP transport buffers the whole body before resolving its waiters.
    // Use the same guarded HTTP client and Alloy packet types here so both declared
    // and streamed response sizes can be checked before decoding the array.
    async fn read_chunk(
        &self,
        heights: &[u64],
        budget: &Semaphore,
        attempt: Attempt,
    ) -> Result<Vec<Slot>, RpcError> {
        let config = &self.client.config;
        let url = config
            .endpoints()
            .get(&self.chain)
            .ok_or(RpcError::UnconfiguredChain(self.chain))?;
        let http = self
            .http
            .get_or_try_init(|| async {
                build_strict_erpc_http_client_with_timeouts(
                    config.connect_timeout(),
                    config.request_timeout(),
                )
            })
            .await?;
        let requests: Vec<_> = (0_u64..)
            .zip(heights)
            .map(|(id, &height)| {
                Request::new(
                    METHOD,
                    Id::Number(id),
                    (BlockNumberOrTag::Number(height), false),
                )
            })
            .collect();
        let _permit = self
            .client
            .rpc_semaphore
            .acquire()
            .await
            .map_err(|e| self.failed(e.to_string()))?;
        let mut response = match http.post(url.clone()).json(&requests).send().await {
            Ok(reply) => reply,
            Err(error) => {
                return self.transport_error(
                    heights,
                    attempt,
                    format_error_chain(&error.without_url()),
                );
            }
        };
        let _body = budget
            .acquire()
            .await
            .map_err(|e| self.failed(e.to_string()))?;
        let status = response.status();
        let length = response
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        if length > MAX_BATCH_BYTES {
            return Err(self.failed("header array exceeds 8 MiB response limit"));
        }
        let mut bytes = Vec::with_capacity(length);
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(error) => {
                    return self.transport_error(
                        heights,
                        attempt,
                        format_error_chain(&error.without_url()),
                    );
                }
            };
            let needed = bytes.len().saturating_add(chunk.len());
            if needed > MAX_BATCH_BYTES {
                return Err(self.failed("header array exceeds 8 MiB response limit"));
            }
            // For unknown lengths, round up within the power-of-two cap instead
            // of letting Vec double an arbitrary initial chunk past the cap.
            if needed > bytes.capacity() {
                bytes.reserve_exact(needed.next_power_of_two() - bytes.len());
            }
            bytes.extend_from_slice(&chunk);
        }
        self.decode_chunk(heights, attempt, status, &bytes)
    }

    fn decode_chunk(
        &self,
        heights: &[u64],
        attempt: Attempt,
        status: reqwest::StatusCode,
        bytes: &[u8],
    ) -> Result<Vec<Slot>, RpcError> {
        let replies = match serde_json::from_slice::<BorrowedResponsePacket<'_>>(bytes) {
            Ok(BorrowedResponsePacket::Batch(replies))
                if status.is_success()
                    || replies.iter().any(alloy_json_rpc::Response::is_error) =>
            {
                replies
            }
            // A plain HTTP rejection has no member results to preserve. Never replay
            // a truncated or malformed JSON envelope as though it were a blank 413.
            Err(_)
                if !status.is_success()
                    && !matches!(bytes.trim_ascii_start().first(), Some(b'[' | b'{')) =>
            {
                if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
                    return Ok(heights
                        .iter()
                        .map(|_| size_rejection(heights.len(), attempt))
                        .collect());
                }
                return self.transport_error(heights, attempt, format!("HTTP error {status}"));
            }
            _ => return Err(self.failed("invalid header batch response")),
        };
        // Leave holes in their actual positions: a prior broken parent still wins.
        let mut ordered: Vec<_> = heights.iter().map(|_| None).collect();
        for reply in replies {
            let index = match reply.id {
                Id::Number(n) => usize::try_from(n).ok(),
                _ => None,
            };
            let slot = index
                .and_then(|n| ordered.get_mut(n))
                .ok_or_else(|| self.failed("unexpected header response ID"))?;
            *slot = Some(if slot.is_some() {
                Err(self.failed("duplicate header response ID"))
            } else {
                Ok(reply.payload)
            });
        }
        let mut slots = Vec::with_capacity(heights.len());
        for (&height, payload) in heights.iter().zip(ordered) {
            let slot = match payload {
                None => Slot::Failed(self.failed("missing response for header request")),
                Some(Err(error)) => Slot::Failed(error),
                Some(Ok(ResponsePayload::Success(raw))) => {
                    match serde_json::from_str::<Option<Block>>(raw.get()) {
                        Ok(Some(block)) => Slot::Header(
                            snapshot_header(self.chain, &block.header),
                            block.transactions.len(),
                        ),
                        Ok(None) => Slot::Failed(RpcError::BlockNotFound {
                            chain: self.chain,
                            selector: format!("{:?}", BlockNumberOrTag::Number(height)),
                        }),
                        Err(e) => Slot::Failed(self.failed(e.to_string())),
                    }
                }
                Some(Ok(ResponsePayload::Failure(payload))) => {
                    let detail = payload.to_string();
                    let transient =
                        classify_transient_transport_detail(RpcFailureLayer::Protocol, &detail);
                    let failure = self.failed(detail);
                    let message = payload.message.to_ascii_lowercase();
                    match transient {
                        Some(kind) => Slot::Recover(Recovery::Retry(kind)),
                        None if failure.is_payload_limit()
                            && !message.contains("revert")
                            && super::is_batch_payload_limit(&message) =>
                        {
                            size_rejection(heights.len(), attempt)
                        }
                        None if matches!(payload.code, -32602..=-32600)
                            && message.contains("batch")
                            && (message.contains("unsupported")
                                || message.contains("not supported")) =>
                        {
                            Slot::Recover(Recovery::Single)
                        }
                        None => Slot::Failed(failure),
                    }
                }
            };
            let failed = matches!(slot, Slot::Failed(_));
            slots.push(slot);
            if failed {
                break;
            }
        }
        Ok(slots)
    }

    fn transport_error(
        &self,
        heights: &[u64],
        attempt: Attempt,
        detail: String,
    ) -> Result<Vec<Slot>, RpcError> {
        if attempt == Attempt::Initial
            && let Some(kind) =
                classify_transient_transport_detail(RpcFailureLayer::Transport, &detail)
        {
            return Ok(heights
                .iter()
                .map(|_| Slot::Recover(Recovery::RetryBatch(kind)))
                .collect());
        }
        Err(self.failed(detail))
    }
}

fn size_rejection(len: usize, attempt: Attempt) -> Slot {
    if attempt == Attempt::Initial && len > SINGLE_WINDOW {
        Slot::Recover(Recovery::TooLarge)
    } else {
        Slot::Recover(Recovery::Single)
    }
}
