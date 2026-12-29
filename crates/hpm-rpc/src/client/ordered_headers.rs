//! A contiguous read can stop at a broken link before a later RPC failure.

use core::ops::{ControlFlow, RangeInclusive};

use alloy_eips::BlockNumberOrTag;
use futures_util::stream::{self, StreamExt};
use hpm_domain::Chain;
use tokio::sync::Semaphore;

use super::{BatchChunkError, ErpcClient, snapshot_header};
use crate::types::{
    RpcError, RpcFailureLayer, SnapshotHeader, TransientRetryKind,
    classify_transient_transport_detail, format_error_chain,
};

const SINGLE_WINDOW: usize = 16;
// Keep short syncs on singles. Probe with one window before widening to at most five
// outstanding responses, each sized to the gateway's upstream batchMaxSize.
const MIN_BATCH_SPAN: u64 = 64;
const BATCH_SIZE: usize = 50;
const BATCH_WINDOW: usize = 5;

enum Slot {
    Header(SnapshotHeader),
    Failed(RpcError),
    TooLarge,
    Single,
    Retry(TransientRetryKind),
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
        while !range.is_empty() {
            batch &= self.is_json_rpc_batch_supported(chain);
            let heights: Vec<_> = range
                .by_ref()
                .take(if batch { width } else { SINGLE_WINDOW })
                .collect();
            let mut slots = if batch && heights.len() > 1 {
                self.ordered_header_slots(chain, &heights, size).await
            } else {
                heights.iter().map(|_| Slot::Single).collect()
            };
            // Shrink once, and only for rejected heights. Never retry a null, a malformed
            // header, or a successful member from a partially rejected response.
            if size > SINGLE_WINDOW
                && heights.len() > SINGLE_WINDOW
                && slots.iter().any(|s| matches!(s, Slot::TooLarge))
            {
                size = SINGLE_WINDOW;
                let rejected: Vec<_> = heights
                    .iter()
                    .zip(&slots)
                    .filter_map(|(&h, s)| matches!(s, Slot::TooLarge).then_some(h))
                    .collect();
                let retried = self.ordered_header_slots(chain, &rejected, size).await;
                for (slot, new) in slots
                    .iter_mut()
                    .filter(|s| matches!(s, Slot::TooLarge))
                    .zip(retried)
                {
                    *slot = new;
                }
            }
            // Degrade only this range after rejection or throttling.
            batch &= slots.iter().all(|s| matches!(s, Slot::Header(_)));
            width = size * BATCH_WINDOW;
            let mut reads = stream::iter(heights.into_iter().zip(slots))
                .map(|(height, slot)| self.resolve_header_slot(chain, height, slot))
                .buffered(SINGLE_WINDOW);
            while let Some(read) = reads.next().await {
                if let ControlFlow::Break(reason) = visit(read?) {
                    return Ok(ControlFlow::Break(reason));
                }
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    async fn resolve_header_slot(
        &self,
        chain: Chain,
        height: u64,
        slot: Slot,
    ) -> Result<SnapshotHeader, RpcError> {
        let header = match slot {
            Slot::Header(header) => header,
            Slot::Failed(error) => return Err(error),
            Slot::Single | Slot::TooLarge | Slot::Retry(_) => {
                if let Slot::Retry(kind) = slot {
                    tokio::time::sleep(self.transient_retry_delay(kind, 0)).await;
                }
                self.fetch_snapshot_header(chain, BlockNumberOrTag::Number(height))
                    .await?
            }
        };
        if header.block_number != height {
            return Err(RpcError::BlockContextMismatch {
                chain,
                block: height,
                detail: "batch block header number",
            });
        }
        Ok(header)
    }

    async fn ordered_header_slots(&self, chain: Chain, heights: &[u64], size: usize) -> Vec<Slot> {
        let budget = Semaphore::new(BATCH_WINDOW);
        let sends: Vec<_> = heights
            .chunks(size)
            .map(|chunk| self.dispatch_header_batch(chain, chunk, &budget))
            .collect();
        let mut sends = stream::iter(sends).buffered(BATCH_WINDOW);
        let mut slots = Vec::with_capacity(heights.len());
        while let Some(sent) = sends.next().await {
            let waiters = match sent {
                Ok(waiters) => waiters,
                Err(BatchChunkError::BatchUnsupported) => {
                    slots.resize_with(heights.len().min(slots.len() + size), || Slot::Single);
                    continue;
                }
                Err(BatchChunkError::PayloadTooLarge) => {
                    slots.resize_with(heights.len().min(slots.len() + size), || Slot::TooLarge);
                    continue;
                }
                Err(BatchChunkError::Rpc(err)) => {
                    slots.push(Slot::Failed(err));
                    break;
                }
            };
            for (height, waiter) in waiters {
                let slot = match waiter.await {
                    Ok(Some(block)) => Slot::Header(snapshot_header(chain, &block.header)),
                    Ok(None) => Slot::Failed(RpcError::BlockNotFound {
                        chain,
                        selector: format!("{:?}", BlockNumberOrTag::Number(height)),
                    }),
                    Err(error) => {
                        let detail = format_error_chain(&error);
                        let retry = classify_transient_transport_detail(
                            RpcFailureLayer::from_alloy_error(&error),
                            &detail,
                        );
                        let failure = RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getBlockByNumber",
                            detail,
                        };
                        match retry {
                            Some(kind) => Slot::Retry(kind),
                            None if failure.is_payload_limit() => Slot::TooLarge,
                            None if error.as_error_resp().is_some_and(|e| {
                                matches!(e.code, -32602..=-32600)
                                    && e.message.to_ascii_lowercase().contains("batch")
                            }) =>
                            {
                                Slot::Single
                            }
                            None => Slot::Failed(failure),
                        }
                    }
                };
                let failed = matches!(slot, Slot::Failed(_));
                slots.push(slot);
                if failed {
                    return slots;
                }
            }
        }
        slots
    }
}
