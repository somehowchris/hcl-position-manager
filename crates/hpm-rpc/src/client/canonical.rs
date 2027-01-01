//! Live canonicality barrier. Keep complete envelopes until IDs and errors have been checked.
//! Alloy batch waiters discard unmatched IDs (including a proxy's single id:null error).

use alloy_eips::BlockNumberOrTag;
use alloy_json_rpc::{BorrowedResponsePacket, Id, Request, ResponsePayload};
use alloy_rpc_types_eth::Block;
use alloy_transport_http::reqwest;
use futures_util::stream::{self, FuturesOrdered, StreamExt};
use hpm_domain::Chain;
use url::Url;

use super::{ErpcClient, PermitTier, snapshot_header};
use crate::guard::build_strict_erpc_http_client_skip_cache_read;
use crate::types::{
    RpcError, RpcFailureLayer, SnapshotHeader, TransientRetryKind,
    classify_transient_transport_detail, format_error_chain, is_terminal_read_failure,
};

const METHOD: &str = "eth_getBlockByNumber";
// The first POST carries no more work than the old single-call window. An outage or an
// unsupported endpoint therefore never speculatively receives the entire schedule.
const SINGLE_WINDOW: usize = 16;
// Match the gateway's batchMaxSize. Bound simultaneous response bodies independently of
// schedule length: even with full transaction hash arrays, at most four 2 MiB buffers.
const BATCH_SIZE: usize = 50;
const BATCH_WINDOW: usize = 4;
const BODY_LIMIT: usize = 2 * 1024 * 1024;

struct LiveBatch<'a> {
    client: &'a ErpcClient,
    chain: Chain,
    url: &'a Url,
    http: reqwest::Client,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Single {
    Initial,
    RejectedBatch,
    ArrayLimit,
    OversizedBody,
    Retry(TransientRetryKind),
}

type Recovery = (SnapshotHeader, Single);

impl ErpcClient {
    /// Checks every input against live canonical state, including repeated heights. Uses
    /// uncached batches for long, single-chain schedules and bounded individual reads otherwise.
    ///
    /// # Errors
    ///
    /// As for [`Self::verify_header_canonical`]. Incomplete or ambiguous batches fail closed.
    pub async fn verify_headers_canonical(
        &self,
        headers: &[SnapshotHeader],
    ) -> Result<(), RpcError> {
        let Some(first) = headers.first() else {
            return Ok(());
        };
        if headers.len() == 1 {
            return self.verify_header_canonical(first).await;
        }
        let chain = first.chain;
        if headers.len() <= SINGLE_WINDOW
            || !self.is_json_rpc_batch_supported(chain)
            || headers.iter().any(|h| h.chain != chain)
        {
            return self
                .verify_live_singles(headers.iter().copied().map(|h| (h, Single::Initial)), 0)
                .await;
        }

        let batch = LiveBatch::new(self, chain)?;
        let mut remaining = headers;
        let mut width = SINGLE_WINDOW;
        let mut batch_size = BATCH_SIZE;
        let mut previous_recovery = false;
        let mut replay_available = true;
        while !remaining.is_empty() {
            let (wave, rest) = remaining.split_at(width.min(remaining.len()));
            let mut replies = FuturesOrdered::new();
            for chunk in wave.chunks(batch_size) {
                let batch = &batch;
                replies.push_back(async move { (chunk, batch.check(chunk).await) });
            }
            // Inspect the entire wave before recovery. A later successful retry cannot
            // overwrite a reorg, null or hard error already observed in a sibling.
            let mut pending = Vec::new();
            let mut dropped = None;
            let mut lost_array = false;
            while let Some((chunk, reply)) = replies.next().await {
                let (failed, bytes) = reply?;
                // Keep the probe size if its average header would push a full array
                // over the body limit. The hard cap still applies to every response.
                if chunk.len() == SINGLE_WINDOW && bytes > BODY_LIMIT * SINGLE_WINDOW / BATCH_SIZE {
                    batch_size = SINGLE_WINDOW;
                }
                lost_array |= failed.len() == chunk.len();
                if failed.len() == chunk.len()
                    && failed.iter().all(|(_, mode)| {
                        matches!(mode, Single::Retry(TransientRetryKind::ImmediateFirstEof))
                    })
                {
                    dropped = Some(chunk);
                }
                pending.extend(failed);
            }

            // Replay one disconnected array per barrier only if all its siblings passed.
            // Reuse the exact input slice, including repeated heights, in original order.
            let attempts = if let Some(chunk) = dropped
                && replay_available
                && chunk.len() < wave.len()
                && chunk.len() == pending.len()
                && self.is_json_rpc_batch_supported(chain)
            {
                replay_available = false;
                (pending, _) = batch.check_array(chunk).await?;
                2
            } else {
                1
            };
            let has_mode = |mode| pending.iter().any(|(_, item)| *item == mode);
            let mut rejected = has_mode(Single::RejectedBatch) || has_mode(Single::ArrayLimit);
            // A successful opening probe established that arrays of 16 work.
            // Reuse that width only on an explicit whole-array size rejection.
            // Keep mixed errors and partial replies on the ordinary recovery path.
            let resize = attempts == 1
                && batch_size > SINGLE_WINDOW
                && pending.len() > SINGLE_WINDOW
                && pending.iter().all(|(_, mode)| *mode == Single::ArrayLimit)
                && self.is_json_rpc_batch_supported(chain);
            // After local overflow, keep subsequent arrays at the probe size.
            // An overflow at that size still switches this schedule to singles.
            if has_mode(Single::OversizedBody) {
                batch_size = SINGLE_WINDOW;
            }
            let recovering = !pending.is_empty();
            let mut pending = pending.into_iter();
            // A healthy sibling does not prove that singles work. Probe the first
            // unresolved slot before opening a full recovery window.
            if recovering && (lost_array || pending.len() >= SINGLE_WINDOW) {
                self.verify_live_singles(pending.next(), attempts).await?;
            }
            if resize {
                batch_size = SINGLE_WINDOW;
                rejected = !batch.retry_at_probe_width(pending.as_slice()).await?;
            } else {
                self.verify_live_singles(pending, attempts).await?;
            }
            // One clean array is required before widening again. Two consecutive failures
            // are enough to stop probing this schedule, without poisoning future calls.
            if rejected
                || (recovering && previous_recovery)
                || !self.is_json_rpc_batch_supported(chain)
            {
                return self
                    .verify_live_singles(rest.iter().copied().map(|h| (h, Single::Initial)), 0)
                    .await;
            }
            remaining = rest;
            previous_recovery = recovering;
            width = if recovering {
                SINGLE_WINDOW
            } else {
                batch_size * BATCH_WINDOW
            };
        }
        Ok(())
    }

    async fn verify_live_singles(
        &self,
        pending: impl IntoIterator<Item = Recovery>,
        attempts: u32,
    ) -> Result<(), RpcError> {
        let mut singles = stream::iter(pending)
            .map(|(header, retry)| async move {
                if matches!(retry, Single::Initial) {
                    return self.verify_header_canonical(&header).await;
                }
                if let Single::Retry(kind) = retry {
                    let delay = self.transient_retry_delay(kind, attempts.saturating_sub(1));
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                let block = BlockNumberOrTag::Number(header.block_number);
                let live: Option<Block> = self
                    .request_with_permit(
                        header.chain,
                        METHOD,
                        (block, false),
                        PermitTier::LiveBatchRecovery(attempts),
                    )
                    .await?;
                self.check_live_block(&header, live).await
            })
            // Keep error precedence and avoid admitting more work past a stalled window.
            .buffered(SINGLE_WINDOW);
        while let Some(result) = singles.next().await {
            result?;
        }
        Ok(())
    }

    async fn check_live_block(
        &self,
        header: &SnapshotHeader,
        live: Option<Block>,
    ) -> Result<(), RpcError> {
        let block = live.ok_or_else(|| RpcError::BlockNotFound {
            chain: header.chain,
            selector: format!("{:?}", BlockNumberOrTag::Number(header.block_number)),
        })?;
        self.check_header_matches_live(header, &snapshot_header(header.chain, &block.header))
            .await
    }
}

impl<'a> LiveBatch<'a> {
    fn new(client: &'a ErpcClient, chain: Chain) -> Result<Self, RpcError> {
        Ok(Self {
            client,
            chain,
            url: client
                .config
                .endpoints()
                .get(&chain)
                .ok_or(RpcError::UnconfiguredChain(chain))?,
            http: build_strict_erpc_http_client_skip_cache_read(
                client.config.connect_timeout(),
                client.config.request_timeout(),
            )?,
        })
    }

    fn failed(&self, detail: impl Into<String>) -> RpcError {
        RpcError::RpcCallFailed {
            chain: self.chain,
            method: METHOD,
            detail: detail.into(),
        }
    }

    async fn check(&self, headers: &[SnapshotHeader]) -> Result<(Vec<Recovery>, usize), RpcError> {
        if let [header] = headers {
            self.client.verify_header_canonical(header).await?;
            return Ok((Vec::new(), 0));
        }
        for _ in headers {
            self.client.telemetry.inc_canonical_checks();
        }
        self.check_array(headers).await
    }

    // The original wide POST and the first single recovery probe have
    // already been accounted for. The remaining slots each spent one
    // attempt. Stop trying arrays on the first unsuccessful narrow POST.
    async fn retry_at_probe_width(&self, rejected: &[Recovery]) -> Result<bool, RpcError> {
        let mut remaining = rejected;
        while remaining.len() > 1 && self.client.is_json_rpc_batch_supported(self.chain) {
            let (chunk, rest) = remaining.split_at(SINGLE_WINDOW.min(remaining.len()));
            let headers = chunk.iter().map(|(h, _)| *h).collect::<Vec<_>>();
            let (failed, _) = self.check_array(&headers).await?;
            remaining = rest;
            if !failed.is_empty() {
                // A throttled narrow POST should not immediately open a
                // full window of singles. Keep the array concurrency bound
                // for the rest of this rejected wave, with no shared state.
                let window = if failed
                    .iter()
                    .any(|(_, mode)| matches!(mode, Single::Retry(TransientRetryKind::BackedOff)))
                {
                    BATCH_WINDOW
                } else {
                    remaining.len().max(1)
                };
                let mut retry = failed.into_iter();
                self.client.verify_live_singles(retry.next(), 2).await?;
                self.client.verify_live_singles(retry, 2).await?;
                for group in remaining.chunks(window) {
                    self.client
                        .verify_live_singles(group.iter().copied(), 1)
                        .await?;
                }
                return Ok(false);
            }
        }
        self.client
            .verify_live_singles(remaining.iter().copied(), 1)
            .await?;
        Ok(true)
    }

    async fn check_array(
        &self,
        headers: &[SnapshotHeader],
    ) -> Result<(Vec<Recovery>, usize), RpcError> {
        let requests: Vec<_> = (0_u64..)
            .zip(headers)
            .map(|(id, h)| {
                Request::new(
                    METHOD,
                    Id::Number(id),
                    (BlockNumberOrTag::Number(h.block_number), false),
                )
            })
            .collect();
        let permit = self
            .client
            .rpc_semaphore
            .acquire()
            .await
            .map_err(|e| self.failed(e.to_string()))?;
        let response = self.post(&requests).await;
        drop(permit);
        let (status, body) = match response {
            Ok((status, Some(body))) => (status, body),
            Ok((status, None)) if status.is_success() => {
                tracing::debug!(%self.chain, BODY_LIMIT, "live header batch exceeds local body limit");
                let mode = if headers.len() > SINGLE_WINDOW {
                    Single::OversizedBody
                } else {
                    Single::RejectedBatch
                };
                return Ok((singles(headers, mode), 0));
            }
            Ok((status, None)) => (status, Vec::new()),
            Err(err) => {
                let detail = format_error_chain(&err.without_url());
                let mode = self.recover(RpcFailureLayer::Transport, detail)?;
                return Ok((singles(headers, mode), 0));
            }
        };
        Ok((self.inspect(headers, status, &body).await?, body.len()))
    }

    async fn inspect(
        &self,
        headers: &[SnapshotHeader],
        status: reqwest::StatusCode,
        body: &[u8],
    ) -> Result<Vec<Recovery>, RpcError> {
        // Decode JSON-RPC bodies even on HTTP failure. A retryable status cannot erase
        // a mismatched header, null, or hard RPC error returned by the node.
        let status_recovery =
            || self.recover(RpcFailureLayer::Transport, format!("HTTP error {status}"));
        let packet = match serde_json::from_slice::<BorrowedResponsePacket<'_>>(body) {
            Ok(packet) => packet,
            Err(_) if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE => {
                return Ok(singles(headers, Single::ArrayLimit));
            }
            Err(_) if !status.is_success() => return Ok(singles(headers, status_recovery()?)),
            Err(err) => return Err(self.failed(err.to_string())),
        };
        let mut replies = match packet {
            BorrowedResponsePacket::Single(reply) => {
                if let ResponsePayload::Failure(error) = reply.payload {
                    let detail = self.checked_protocol_detail(&error)?;
                    if super::is_batch_payload_limit(&error.message) {
                        return Ok(singles(headers, Single::ArrayLimit));
                    }
                    if matches!(error.code, -32600 | -32601) {
                        self.client.disable_json_rpc_batch(self.chain);
                        return Ok(singles(headers, Single::RejectedBatch));
                    }
                    let mode = self.recover(RpcFailureLayer::Protocol, detail)?;
                    return Ok(singles(headers, mode));
                }
                return Err(self.failed("expected an array of live headers"));
            }
            BorrowedResponsePacket::Batch(replies) => replies,
        };
        replies.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        if replies.len() != headers.len()
            || replies
                .iter()
                .zip(0_u64..)
                .any(|(reply, id)| reply.id != Id::Number(id))
        {
            return Err(self.failed("missing, duplicate or unexpected live header response ID"));
        }
        let mut pending = Vec::new();
        for (header, reply) in headers.iter().zip(replies) {
            match reply.payload {
                ResponsePayload::Success(raw) => {
                    let block =
                        serde_json::from_str(raw.get()).map_err(|e| self.failed(e.to_string()))?;
                    self.client.check_live_block(header, block).await?;
                }
                ResponsePayload::Failure(error) => {
                    let detail = self.checked_protocol_detail(&error)?;
                    let mode = self.recover(RpcFailureLayer::Protocol, detail)?;
                    pending.push((*header, mode));
                }
            }
        }
        if !status.is_success() {
            // A complete mixed envelope identifies exactly which slots failed. Retry the
            // entire POST as singles only if the HTTP failure has no per-item explanation.
            let mode = status_recovery()?;
            if pending.is_empty() {
                return Ok(singles(headers, mode));
            }
        }
        Ok(pending)
    }

    fn checked_protocol_detail(
        &self,
        error: &alloy_json_rpc::BorrowedErrorPayload<'_>,
    ) -> Result<String, RpcError> {
        let detail = error.to_string();
        if is_terminal_read_failure(&detail.to_ascii_lowercase()) {
            return Err(self.failed(detail));
        }
        Ok(detail)
    }

    fn recover(&self, layer: RpcFailureLayer, detail: String) -> Result<Single, RpcError> {
        if let Some(kind) = classify_transient_transport_detail(layer, &detail) {
            return Ok(Single::Retry(kind));
        }
        let err = self.failed(detail);
        if err.is_payload_limit() {
            return Ok(Single::RejectedBatch);
        }
        Err(err)
    }

    async fn post(
        &self,
        requests: &[Request<(BlockNumberOrTag, bool)>],
    ) -> Result<(reqwest::StatusCode, Option<Vec<u8>>), reqwest::Error> {
        let mut response = self
            .http
            .post(self.url.as_str())
            .json(requests)
            .send()
            .await?;
        let size = response
            .content_length()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(BODY_LIMIT);
        if size > BODY_LIMIT {
            return Ok((response.status(), None));
        }
        let mut body = Vec::with_capacity(size);
        while let Some(chunk) = response.chunk().await? {
            if body.len().saturating_add(chunk.len()) > BODY_LIMIT {
                return Ok((response.status(), None));
            }
            body.extend_from_slice(&chunk);
        }
        Ok((response.status(), Some(body)))
    }
}

fn singles(headers: &[SnapshotHeader], mode: Single) -> Vec<Recovery> {
    headers.iter().map(|h| (*h, mode)).collect()
}
