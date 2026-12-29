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
    classify_transient_transport_detail, format_error_chain,
};

const METHOD: &str = "eth_getBlockByNumber";
// The first POST carries no more work than the old single-call window. An outage or an
// unsupported endpoint therefore never speculatively receives the entire schedule.
const SINGLE_WINDOW: usize = 16;
// Match the gateway's batchMaxSize. Bound simultaneous response bodies independently of
// schedule length: even with full transaction hash arrays, at most five 2 MiB buffers.
const BATCH_SIZE: usize = 50;
const BATCH_WINDOW: usize = 5;
const BODY_LIMIT: usize = 2 * 1024 * 1024;

struct LiveBatch<'a> {
    client: &'a ErpcClient,
    chain: Chain,
    url: &'a Url,
    http: reqwest::Client,
}

#[derive(Clone, Copy)]
enum Single {
    Initial,
    RejectedBatch,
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
                .verify_live_singles(headers.iter().copied().map(|h| (h, Single::Initial)))
                .await;
        }

        let batch = LiveBatch {
            client: self,
            chain,
            url: self
                .config
                .endpoints()
                .get(&chain)
                .ok_or(RpcError::UnconfiguredChain(chain))?,
            http: build_strict_erpc_http_client_skip_cache_read(
                self.config.connect_timeout(),
                self.config.request_timeout(),
            )?,
        };
        let mut remaining = headers;
        let mut width = SINGLE_WINDOW;
        while !remaining.is_empty() {
            let (wave, rest) = remaining.split_at(width.min(remaining.len()));
            let mut replies = FuturesOrdered::new();
            for chunk in wave.chunks(BATCH_SIZE) {
                replies.push_back(batch.check(chunk));
            }
            // Inspect every batch before attempting *any* recovery. A successful single read
            // must never overwrite a reorg, null or hard error observed in a mixed response.
            let mut pending = Vec::new();
            while let Some(reply) = replies.next().await {
                pending.extend(reply?);
            }
            let rejected = pending
                .iter()
                .any(|(_, mode)| matches!(mode, Single::RejectedBatch));
            self.verify_live_singles(pending).await?;
            if rejected || !self.is_json_rpc_batch_supported(chain) {
                return self
                    .verify_live_singles(rest.iter().copied().map(|h| (h, Single::Initial)))
                    .await;
            }
            remaining = rest;
            width = BATCH_SIZE * BATCH_WINDOW;
        }
        Ok(())
    }

    async fn verify_live_singles(
        &self,
        pending: impl IntoIterator<Item = Recovery>,
    ) -> Result<(), RpcError> {
        let mut singles = stream::iter(pending)
            .map(|(header, retry)| async move {
                let attempt = match retry {
                    Single::Initial => return self.verify_header_canonical(&header).await,
                    Single::RejectedBatch => 0,
                    // A transient failure has already consumed attempt zero. Never replay
                    // the whole batch or give each item a fresh retry budget.
                    Single::Retry(kind) => {
                        let delay = self.transient_retry_delay(kind, 0);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        1
                    }
                };
                let chain = header.chain;
                let client = self.uncached_client_for(chain)?;
                let block = BlockNumberOrTag::Number(header.block_number);
                let live: Option<Block> = self
                    .request_with_client_and_permit(
                        &client,
                        chain,
                        METHOD,
                        (block, false),
                        PermitTier::Standard,
                        attempt,
                    )
                    .await?;
                self.check_live_block(&header, live).await
            })
            .buffer_unordered(SINGLE_WINDOW);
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

impl LiveBatch<'_> {
    fn failed(&self, detail: impl Into<String>) -> RpcError {
        RpcError::RpcCallFailed {
            chain: self.chain,
            method: METHOD,
            detail: detail.into(),
        }
    }

    async fn check(&self, headers: &[SnapshotHeader]) -> Result<Vec<Recovery>, RpcError> {
        if let [header] = headers {
            self.client.verify_header_canonical(header).await?;
            return Ok(Vec::new());
        }
        let requests: Vec<_> = (0_u64..)
            .zip(headers)
            .map(|(id, h)| {
                self.client.telemetry.inc_canonical_checks();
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
                return Ok(singles(headers, Single::RejectedBatch));
            }
            Ok((status, None)) => (status, Vec::new()),
            Err(err) => {
                let detail = format_error_chain(&err.without_url());
                return Ok(singles(
                    headers,
                    self.recover(RpcFailureLayer::Transport, detail)?,
                ));
            }
        };
        self.inspect(headers, status, &body).await
    }

    async fn inspect(
        &self,
        headers: &[SnapshotHeader],
        status: reqwest::StatusCode,
        body: &[u8],
    ) -> Result<Vec<Recovery>, RpcError> {
        let packet = serde_json::from_slice::<BorrowedResponsePacket<'_>>(body);
        // Some providers return a JSON-RPC error even on HTTP failure. Keep its semantics.
        if !status.is_success() && !packet.as_ref().is_ok_and(BorrowedResponsePacket::is_error) {
            if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
                return Ok(singles(headers, Single::RejectedBatch));
            }
            let mode = self.recover(RpcFailureLayer::Transport, format!("HTTP error {status}"))?;
            return Ok(singles(headers, mode));
        }
        let packet = packet.map_err(|e| self.failed(e.to_string()))?;
        let mut replies = match packet {
            BorrowedResponsePacket::Single(reply) => {
                if let ResponsePayload::Failure(error) = reply.payload {
                    if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE
                        || super::is_batch_payload_limit(&error.message)
                    {
                        return Ok(singles(headers, Single::RejectedBatch));
                    }
                    if matches!(error.code, -32600 | -32601) {
                        self.client.disable_json_rpc_batch(self.chain);
                        return Ok(singles(headers, Single::RejectedBatch));
                    }
                    let mode = self.recover(RpcFailureLayer::Protocol, error.to_string())?;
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
                    let mode = self.recover(RpcFailureLayer::Protocol, error.to_string())?;
                    pending.push((*header, mode));
                }
            }
        }
        Ok(pending)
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
            .post(self.url.clone())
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
