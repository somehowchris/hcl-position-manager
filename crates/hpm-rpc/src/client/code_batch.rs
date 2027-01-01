//! Match an entire pinned code reply before publishing bytes or starting recovery.

use std::collections::BTreeMap;

use alloy_json_rpc::{ErrorPayload, Id, ResponsePacket, ResponsePayload};
use alloy_primitives::Bytes as AlloyBytes;
use bytes::Bytes;

use super::{BatchChunkError, CodeBatchPass, is_batch_payload_limit};
use crate::types::{
    RpcError, RpcFailureLayer, SnapshotHeader, classify_transient_transport_detail,
};

pub(super) struct CodeBatchReplies {
    pub(super) codes: Vec<Option<Bytes>>,
    pub(super) outcome: Option<BatchChunkError>,
    pub(super) retry_width: Option<usize>,
    pub(super) throttled_retry: bool,
}

impl CodeBatchReplies {
    pub(super) fn decode(
        header: &SnapshotHeader,
        slots: &BTreeMap<Id, usize>,
        packet: &ResponsePacket,
        pass: CodeBatchPass,
    ) -> Result<Self, BatchChunkError> {
        let mut ordered = vec![None; slots.len()];
        let mut unassigned = None;
        let mut malformed = None;
        let mut matched_all = true;
        for reply in packet.responses() {
            match slots.get(&reply.id).and_then(|&i| ordered.get_mut(i)) {
                Some(slot) if slot.is_none() => {
                    *slot = Some(&reply.payload);
                    continue;
                }
                Some(_) => malformed = Some("duplicate eth_getCode response ID"),
                None if reply.is_success() => {
                    malformed = Some("unexpected eth_getCode response ID");
                }
                None => {}
            }
            matched_all = false;
            // A gateway can reject the whole request with id:null, or attach
            // an error to an unknown or repeated ID. Never lose its reorg.
            if let ResponsePayload::Failure(error) = &reply.payload {
                record_error(header, error, pass, &mut unassigned)?;
            }
        }

        let mut outcome = None;
        let mut throttled = 0;
        let mut codes = Vec::with_capacity(ordered.len());
        for &payload in &ordered {
            // Keep reading errors after the first hard failure. Only a reorg
            // can outrank it. Missing replies use bounded individual reads.
            let code = match payload {
                Some(ResponsePayload::Failure(error)) => {
                    if record_error(header, error, pass, &mut outcome)? {
                        throttled += 1;
                    }
                    None
                }
                Some(ResponsePayload::Success(raw))
                    if !matches!(outcome, Some(BatchChunkError::Rpc(_))) =>
                {
                    match serde_json::from_str::<AlloyBytes>(raw.get()) {
                        Ok(bytes) => Some(bytes.0),
                        Err(err) => {
                            outcome = Some(BatchChunkError::Rpc(failure(header, err.to_string())));
                            None
                        }
                    }
                }
                _ => None,
            };
            codes.push(code);
        }

        // A numbered failure has a known position in request order. Prefer
        // it to an unassigned failure, and publish no bytes from an ambiguous packet.
        if let Some(detail) = malformed
            && !matches!(unassigned, Some(BatchChunkError::Rpc(_)))
        {
            unassigned = Some(BatchChunkError::Rpc(failure(header, detail.to_owned())));
        }
        if let Some(rejection @ BatchChunkError::Rpc(_)) = unassigned {
            return Err(match outcome {
                Some(err @ BatchChunkError::Rpc(_)) => err,
                _ => rejection,
            });
        }
        let retry_width = if matches!(pass, CodeBatchPass::Initial)
            && matched_all
            && matches!(outcome, Some(BatchChunkError::PayloadTooLarge))
        {
            partial_retry_width(&ordered)
        } else {
            None
        };
        Ok(Self {
            throttled_retry: matches!(pass, CodeBatchPass::PartialRetry)
                && matched_all
                && throttled > 0
                && throttled == ordered.len(),
            retry_width,
            codes,
            outcome: outcome.or(unassigned),
        })
    }
}

// Only use a completely matched packet with explicit per-ID response size
// errors. Missing IDs and mixed failures retain the individual retry path.
fn partial_retry_width(ordered: &[Option<&ResponsePayload>]) -> Option<usize> {
    let mut rejected = 0_usize;
    let mut prefix = 0_usize;
    for payload in ordered {
        match payload {
            Some(ResponsePayload::Success(_)) if rejected == 0 => prefix += 1,
            Some(ResponsePayload::Success(_)) => {}
            Some(ResponsePayload::Failure(error))
                if error.code == -32003
                    && error.message == "response too large"
                    && error.data.is_none() =>
            {
                rejected += 1;
            }
            _ => return None,
        }
    }
    // A dropped connection replays a whole array. Limit that exposure
    // to 16 IDs, even if the first accepted run was much larger.
    let width = prefix.min(16);
    (width >= 3 && rejected >= 2 && rejected.div_ceil(width) <= 16).then_some(width)
}

fn failure(header: &SnapshotHeader, detail: String) -> RpcError {
    RpcError::RpcCallFailed {
        chain: header.chain,
        method: "eth_getCode",
        detail,
    }
    .map_pinned_canonicality(header.chain, header.block_hash)
}

// Return true only for a protocol rate limit eligible for backoff.
fn record_error(
    header: &SnapshotHeader,
    payload: &ErrorPayload,
    pass: CodeBatchPass,
    outcome: &mut Option<BatchChunkError>,
) -> Result<bool, BatchChunkError> {
    // Keep Alloy's single-request error display for retries that previously
    // went through the individual read path.
    let detail = match pass {
        CodeBatchPass::Initial => payload.to_string(),
        CodeBatchPass::PartialRetry => {
            alloy_json_rpc::RpcError::<core::convert::Infallible>::ErrorResp(payload.clone())
                .to_string()
        }
    };
    let error = failure(header, detail);
    let RpcError::RpcCallFailed { ref detail, .. } = error else {
        return Err(BatchChunkError::Rpc(error));
    };
    if matches!(outcome, Some(BatchChunkError::Rpc(_))) {
        return Ok(false);
    }
    if is_terminal_code_failure(Some(payload), detail) {
        *outcome = Some(BatchChunkError::Rpc(error));
    } else if is_batch_payload_limit(&payload.message) {
        outcome.get_or_insert(BatchChunkError::PayloadTooLarge);
    } else if rejects_batches(&payload.message)
        || (payload.code == -32601 && payload.message.eq_ignore_ascii_case("method not found"))
    {
        outcome.get_or_insert(BatchChunkError::BatchUnsupported);
    } else if !error.can_retry_pinned_read() {
        if classify_transient_transport_detail(RpcFailureLayer::Protocol, detail).is_some() {
            return Ok(true);
        }
        *outcome = Some(BatchChunkError::Rpc(error));
    }
    Ok(false)
}

// Match rejection of the array itself. "Unsupported block parameter in
// batch" and invalid-parameter codes are not evidence of that.
pub(super) fn rejects_batches(message: &str) -> bool {
    let lower = message.trim().trim_end_matches('.').to_ascii_lowercase();
    // Match complete diagnostics here. A prefix such as "unsupported
    // batch" can instead describe an invalid parameter or method.
    if matches!(
        lower.strip_prefix("json-rpc ").unwrap_or(&lower),
        "unsupported batch"
            | "unsupported batches"
            | "unsupported batching"
            | "unsupported batch request"
            | "unsupported batch requests"
            | "unsupported batch request format"
            | "batch requests are disabled"
            | "batch requests not allowed"
            | "batching is disabled"
            | "batching not supported"
            | "batch is not supported"
            | "batches are not supported"
    ) {
        return true;
    }
    [
        "does not support batch",
        "batch unsupported",
        "batch not supported",
        "batching is not supported",
        "batching disabled",
        "batch requests disabled",
        "batch requests not supported",
        "batch requests are not supported",
        "batch requests are not allowed",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(super) fn is_terminal_code_failure(payload: Option<&ErrorPayload>, detail: &str) -> bool {
    if payload.is_some_and(|error| matches!(error.code, 3 | 401 | 403)) {
        return true;
    }
    let lower = detail.to_ascii_lowercase();
    [
        "revert",
        "http error 401",
        "http error 403",
        "unauthorized",
        "forbidden",
        "access denied",
        "permission denied",
        "missing trie node",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}
