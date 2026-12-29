//! A contiguous read can stop at a broken link before a later RPC failure.

use core::ops::{ControlFlow, RangeInclusive};
use std::collections::VecDeque;

use alloy_eips::BlockNumberOrTag;
use futures_util::stream::{self, FuturesOrdered, StreamExt};
use hpm_domain::Chain;
use tokio::sync::Semaphore;

use super::{ErpcClient, HeaderSendError, snapshot_header};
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

impl ErpcClient {
    /// Visits each requested height in ascending order, stopping at the first error or
    /// `Break`. Concurrent requests may complete out of order. A later failure cannot
    /// override an earlier break. The caller must still check parent links and canonicality.
    ///
    /// # Errors
    ///
    /// As for [`Self::fetch_snapshot_header`], plus [`RpcError::BlockContextMismatch`]
    /// when a returned header does not have the requested height.
    pub async fn visit_snapshot_headers<B>(
        &self,
        chain: Chain,
        mut range: RangeInclusive<u64>,
        mut visit: impl FnMut(SnapshotHeader) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, RpcError> {
        let mut batch = range.end().saturating_sub(*range.start()) >= MIN_BATCH_SPAN - 1;
        let mut width = SINGLE_WINDOW;
        let mut size = BATCH_SIZE;
        let mut max_size = BATCH_SIZE;
        while !range.is_empty() {
            batch &= self.is_json_rpc_batch_supported(chain);
            let heights: Vec<_> = range
                .by_ref()
                .take(if batch { width } else { SINGLE_WINDOW })
                .collect();
            let count = heights.len();
            let mut pending = if batch && count > 1 {
                self.ordered_header_slots(chain, &heights, size, Attempt::Initial)
                    .await
            } else {
                self.single_header_slots(chain, heights).await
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
                        self.recover_headers(
                            chain,
                            &mut pending,
                            height,
                            mode,
                            limit,
                            size.min(max_size),
                        )
                        .await;
                        continue;
                    }
                };
                if header.block_number != height {
                    return Err(RpcError::BlockContextMismatch {
                        chain,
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
        chain: Chain,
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
            let delay = self.transient_retry_delay(kind, 0);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let recovered = if matches!(mode, Recovery::Single | Recovery::Retry(_)) {
            self.single_header_slots(chain, retry).await
        } else {
            self.ordered_header_slots(chain, &retry, size, Attempt::Recovery)
                .await
        };
        for item in recovered.into_iter().rev() {
            pending.push_front(item);
        }
    }

    async fn single_header_slots(&self, chain: Chain, heights: Vec<u64>) -> VecDeque<(u64, Slot)> {
        stream::iter(heights)
            .map(|n| async move {
                let result = self
                    .fetch_snapshot_header(chain, BlockNumberOrTag::Number(n))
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
        chain: Chain,
        heights: &[u64],
        size: usize,
        attempt: Attempt,
    ) -> VecDeque<(u64, Slot)> {
        let budget = Semaphore::new(BATCH_WINDOW);
        let mut sends = FuturesOrdered::new();
        for chunk in heights.chunks(size) {
            sends.push_back(self.header_chunk(chain, chunk, &budget, attempt));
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

    // Decode before buffering out-of-order completions. Only compact snapshots
    // survive a delayed earlier POST, never full transaction hash arrays.
    async fn header_chunk(
        &self,
        chain: Chain,
        heights: &[u64],
        budget: &Semaphore,
        attempt: Attempt,
    ) -> Vec<(u64, Slot)> {
        let waiters = match self.dispatch_header_batch(chain, heights, budget).await {
            Ok(waiters) => waiters,
            Err(failure) => {
                let Some(&first) = heights.first() else {
                    return Vec::new();
                };
                let error = match failure {
                    HeaderSendError::Rpc(error) => error,
                    HeaderSendError::Send(layer, detail) => {
                        if attempt == Attempt::Initial
                            && layer == RpcFailureLayer::Transport
                            && let Some(kind) = classify_transient_transport_detail(layer, &detail)
                        {
                            return heights
                                .iter()
                                .map(|&n| (n, Slot::Recover(Recovery::RetryBatch(kind))))
                                .collect();
                        }
                        if layer == RpcFailureLayer::Transport
                            && detail.starts_with("HTTP error 413")
                        {
                            return heights
                                .iter()
                                .map(|&n| (n, size_rejection(heights.len(), attempt)))
                                .collect();
                        }
                        RpcError::RpcCallFailed {
                            chain,
                            method: METHOD,
                            detail,
                        }
                    }
                };
                return vec![(first, Slot::Failed(error))];
            }
        };
        let mut slots = Vec::with_capacity(heights.len());
        for (height, waiter) in waiters {
            let slot = match waiter.await {
                Ok(Some(block)) => Slot::Header(
                    snapshot_header(chain, &block.header),
                    block.transactions.len(),
                ),
                Ok(None) => Slot::Failed(RpcError::BlockNotFound {
                    chain,
                    selector: format!("{:?}", BlockNumberOrTag::Number(height)),
                }),
                Err(error) => {
                    let detail = format_error_chain(&error);
                    let transient =
                        classify_transient_transport_detail(RpcFailureLayer::Protocol, &detail);
                    let failure = RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail,
                    };
                    // Missing response IDs and decode failures have no error payload.
                    // Never infer a retry from text in a malformed result.
                    match (error.as_error_resp(), transient) {
                        (None, _) => Slot::Failed(failure),
                        (Some(_), Some(kind)) => Slot::Recover(Recovery::Retry(kind)),
                        (Some(payload), None) => {
                            let message = payload.message.to_ascii_lowercase();
                            // -32005 alone is ambiguous. Require an explicit size signal.
                            if failure.is_payload_limit()
                                && !message.contains("revert")
                                && super::is_batch_payload_limit(&message)
                            {
                                size_rejection(heights.len(), attempt)
                            } else if matches!(payload.code, -32602..=-32600)
                                && message.contains("batch")
                                && (message.contains("unsupported")
                                    || message.contains("not supported"))
                            {
                                Slot::Recover(Recovery::Single)
                            } else {
                                Slot::Failed(failure)
                            }
                        }
                    }
                }
            };
            let failed = matches!(slot, Slot::Failed(_));
            slots.push((height, slot));
            if failed {
                break;
            }
        }
        slots
    }
}

fn size_rejection(len: usize, attempt: Attempt) -> Slot {
    if attempt == Attempt::Initial && len > SINGLE_WINDOW {
        Slot::Recover(Recovery::TooLarge)
    } else {
        Slot::Recover(Recovery::Single)
    }
}
