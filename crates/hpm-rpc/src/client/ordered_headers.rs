//! A contiguous read can stop at a broken link before a later RPC failure.

use core::ops::{ControlFlow, RangeInclusive};
use std::collections::VecDeque;

use alloy_eips::{BlockNumberOrTag, eip4895::Withdrawals};
use alloy_json_rpc::{BorrowedResponse, BorrowedResponsePacket, Id, Request, ResponsePayload};
use alloy_primitives::B256;
use alloy_rpc_types_eth::{Block, Header};
use alloy_transport_http::reqwest;
use futures_util::stream::{self, FuturesOrdered, StreamExt};
use hpm_domain::Chain;
use tokio::sync::{OnceCell, Semaphore, SemaphorePermit};
use tokio::time::{Instant, timeout};

use super::{ErpcClient, PermitTier, snapshot_header};
use crate::guard::build_strict_erpc_http_client_with_timeouts;
use crate::types::{
    RpcError, RpcFailureLayer, SnapshotHeader, TransientRetryKind,
    classify_transient_transport_detail, format_error_chain,
};

// Open with one 16-height probe, then at most five gateway-sized arrays.
const SINGLE_WINDOW: usize = 16;
const REDUCED_PROBE: usize = SINGLE_WINDOW / 2;
const MIN_PROBE: usize = REDUCED_PROBE / 2;
// Beyond one window, the probe and follow-up fit in the same number of
// rounds as the singles, even if the gateway serves all 16 in parallel.
const MIN_BATCH_SPAN: u64 = 17;
const BATCH_SIZE: usize = 50;
const BATCH_WINDOW: usize = 5;
// Even with full transactions disabled, a block includes its transaction hashes.
// Estimate the next POST from the last wave, targeting about 1 MiB of hex digits.
const HASHES_PER_POST: usize = 16_384;
// Small members can drain concurrently. Only one of the five responses may
// grow beyond the initial window, bounding the wave's buffers to 8.5 MiB.
const INITIAL_BUFFER_BYTES: usize = 128 * 1024;
const MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const OVERSIZED: &str = "header member exceeds 8 MiB response limit";
const METHOD: &str = "eth_getBlockByNumber";

// Mirror Alloy's Block fields, validating each transaction hash without storing
// the untagged transaction list. Keep the original decoder for full transactions
// and all errors, including their exact diagnostics.
#[derive(serde::Deserialize)]
struct HashBlock {
    #[serde(flatten)]
    header: Header,
    #[serde(default, rename = "uncles")]
    _uncles: Vec<B256>,
    #[serde(deserialize_with = "count_hashes")]
    transactions: usize,
    #[serde(default, rename = "withdrawals")]
    _withdrawals: Option<Withdrawals>,
}

fn count_hashes<'de, D: serde::Deserializer<'de>>(de: D) -> Result<usize, D::Error> {
    use serde::de::{DeserializeSeed, Visitor, value::SeqAccessDeserializer};

    struct Hash;

    impl<'de> DeserializeSeed<'de> for Hash {
        type Value = ();

        fn deserialize<T: serde::Deserializer<'de>>(self, de: T) -> Result<(), T::Error> {
            de.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Hash {
        type Value = ();

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a transaction hash")
        }

        fn visit_str<E: serde::de::Error>(self, hash: &str) -> Result<(), E> {
            hash.parse::<B256>().map(drop).map_err(E::custom)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
            // Only fast-path exact arrays. Leave all unusual lengths and
            // conversion errors to the full untagged decoder.
            let _bytes: [u8; 32] =
                serde::Deserialize::deserialize(SeqAccessDeserializer::new(seq))?;
            Ok(())
        }
    }

    struct Hashes;

    impl<'de> Visitor<'de> for Hashes {
        type Value = usize;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("an array of transaction hashes")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
            let mut count = 0;
            while seq.next_element_seed(Hash)?.is_some() {
                count += 1;
            }
            Ok(count)
        }
    }

    de.deserialize_seq(Hashes)
}

enum Slot {
    Header(SnapshotHeader, usize),
    Failed(RpcError),
    Recover(Recovery),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    SmallerProbe,
    TooLarge,
    RetryBatch(TransientRetryKind),
    Single,
    Disconnected(u32),
    Retry(TransientRetryKind),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Initial,
    // Only this first size probe may shrink a second time after a 413.
    HalfProbe,
    Recovery,
}

struct Reader<'a> {
    client: &'a ErpcClient,
    chain: Chain,
    http: OnceCell<reqwest::Client>,
    short_probe: Option<u64>,
}

impl ErpcClient {
    /// Visits each requested height in ascending order, stopping at the first error or
    /// `Break`. Concurrent requests may complete out of order. A later failure cannot
    /// override an earlier break. The caller must still check parent links and canonicality.
    ///
    /// # Errors
    ///
    /// As for [`Self::fetch_snapshot_header`], plus [`RpcError::BlockContextMismatch`]
    /// when a returned header does not have the requested height. An array member
    /// too large for the 8 MiB buffer fails closed without replay.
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
            short_probe: (range.end().saturating_sub(*range.start()) < 63)
                .then_some(*range.start()),
        }
        .visit(range, visit)
        .await
    }
}

impl Reader<'_> {
    fn is_short_probe(&self, heights: &[u64]) -> bool {
        matches!(heights.len(), SINGLE_WINDOW | MIN_PROBE..=REDUCED_PROBE)
            && heights.first().copied() == self.short_probe
    }

    async fn visit<B>(
        &self,
        mut range: RangeInclusive<u64>,
        mut visit: impl FnMut(SnapshotHeader) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, RpcError> {
        let mut batch = range.end().saturating_sub(*range.start()) >= MIN_BATCH_SPAN - 1;
        let mut width = SINGLE_WINDOW;
        let mut size = BATCH_SIZE;
        let mut max_size = BATCH_SIZE;
        let mut attempt = Attempt::Initial;
        'waves: while !range.is_empty() {
            batch &= self.client.is_json_rpc_batch_supported(self.chain);
            let heights: Vec<_> = range
                .by_ref()
                .take(if batch { width } else { SINGLE_WINDOW })
                .collect();
            let count = heights.len();
            let budget = Semaphore::new(1);
            let mut sends = FuturesOrdered::new();
            let mut pending = if batch && count > 1 {
                for chunk in heights.chunks(size) {
                    sends.push_back(self.header_chunk(chunk, &budget, attempt));
                }
                VecDeque::with_capacity(size.min(count))
            } else {
                self.single_header_slots(heights, PermitTier::Standard)
                    .await
            };

            let mut hashes = 0_usize;
            loop {
                let Some((height, slot)) = pending.pop_front() else {
                    // Each POST is fully validated. A broken link in this array
                    // can cancel later POSTs without waiting for their deadlines.
                    let Some(chunk) = sends.next().await else {
                        break;
                    };
                    pending.extend(chunk);
                    continue;
                };
                let (header, transactions) = match slot {
                    Slot::Header(header, transactions) => (header, transactions),
                    Slot::Failed(error) => return Err(error),
                    Slot::Recover(mode) => {
                        // Keep the original contiguous retry groups and release
                        // every in-flight permit before issuing recovery calls.
                        Self::finish_wave(&mut pending, &mut sends).await;
                        let limit = match mode {
                            // One failed POST at a time, and only one more attempt.
                            Recovery::RetryBatch(_) => size,
                            Recovery::SmallerProbe => {
                                // No member of a refused POST has been visited.
                                // Try eight, then one smaller array before singles.
                                (width, attempt) = if attempt == Attempt::Initial {
                                    (REDUCED_PROBE, Attempt::HalfProbe)
                                } else {
                                    (reduced_probe_width(height, *range.end()), Attempt::Recovery)
                                };
                                max_size = width;
                                range = height..=*range.end();
                                continue 'waves;
                            }
                            Recovery::TooLarge => {
                                max_size = SINGLE_WINDOW;
                                max_size * BATCH_WINDOW
                            }
                            Recovery::Single | Recovery::Disconnected(_) | Recovery::Retry(_) => {
                                // Test one throttled member before opening a window of singles.
                                let probe = batch
                                    && (matches!(
                                        mode,
                                        Recovery::Retry(_) | Recovery::Disconnected(_)
                                    ) || self.short_probe == Some(height));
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
            size = (HASHES_PER_POST * count / hashes.max(1))
                .clamp(SINGLE_WINDOW, BATCH_SIZE)
                .min(max_size);
            attempt = Attempt::Initial;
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
        let recovered = if matches!(
            mode,
            Recovery::Single | Recovery::Disconnected(_) | Recovery::Retry(_)
        ) {
            let tier = if let Recovery::Disconnected(retries) = mode
                && limit == 1
            {
                PermitTier::DisconnectedHeaderProbe(retries)
            } else {
                PermitTier::Standard
            };
            self.single_header_slots(retry, tier).await
        } else {
            let budget = Semaphore::new(1);
            let mut sends = FuturesOrdered::new();
            for chunk in retry.chunks(size) {
                sends.push_back(self.header_chunk(chunk, &budget, Attempt::Recovery));
            }
            let mut slots = VecDeque::with_capacity(retry.len());
            Self::finish_wave(&mut slots, &mut sends).await;
            slots
        };
        for item in recovered.into_iter().rev() {
            pending.push_front(item);
        }
    }

    async fn single_header_slots(
        &self,
        heights: Vec<u64>,
        tier: PermitTier,
    ) -> VecDeque<(u64, Slot)> {
        stream::iter(heights)
            .map(|n| async move {
                let result = self
                    .client
                    .fetch_snapshot_header_with_tier(self.chain, BlockNumberOrTag::Number(n), tier)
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

    async fn finish_wave(
        slots: &mut VecDeque<(u64, Slot)>,
        sends: &mut FuturesOrdered<impl Future<Output = Vec<(u64, Slot)>>>,
    ) {
        while !matches!(slots.back(), Some((_, Slot::Failed(_))))
            && let Some(chunk) = sends.next().await
        {
            slots.extend(chunk);
        }
        sends.clear();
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
        let post = http.post(url.as_str()).json(&requests);
        let started = Instant::now();
        let response = match post.send().await {
            Ok(reply) => reply,
            Err(error) => {
                let detail = format_error_chain(&error.without_url());
                // Test just the first height if a proxy silently rejects
                // a retry. Never recover a partial body here.
                if attempt != Attempt::Initial
                    && self.is_short_probe(heights)
                    && matches!(
                        classify_transient_transport_detail(RpcFailureLayer::Transport, &detail),
                        Some(TransientRetryKind::ImmediateFirstEof)
                    )
                {
                    // A replay of the opening array or the first half-size
                    // attempt spent two POSTs. All other probes spent three.
                    let retries =
                        u32::from(attempt == Attempt::HalfProbe || heights.len() == SINGLE_WINDOW);
                    return Ok(heights
                        .iter()
                        .map(|_| Slot::Recover(Recovery::Disconnected(retries)))
                        .collect());
                }
                return self.transport_error(heights, attempt, detail);
            }
        };
        self.collect_response(heights, attempt, response, budget, started)
            .await
    }

    async fn collect_response(
        &self,
        heights: &[u64],
        attempt: Attempt,
        mut response: reqwest::Response,
        budget: &Semaphore,
        started: Instant,
    ) -> Result<Vec<Slot>, RpcError> {
        let status = response.status();
        // Only successful arrays may span multiple buffers. A status failure,
        // singleton or non-progressing body must never amplify into more reads.
        let limit = if status.is_success() {
            heights.len() * MAX_BUFFER_BYTES
        } else {
            MAX_BUFFER_BYTES
        };
        let length = response
            .content_length()
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        if length > limit {
            return Err(self.failed(OVERSIZED));
        }
        let mut window = INITIAL_BUFFER_BYTES;
        let mut expansion = None;
        let mut bytes = Vec::with_capacity(length.min(window));
        let mut received = 0_usize;
        let mut ordered: Vec<_> = heights.iter().map(|_| None).collect();
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) if length > MAX_BUFFER_BYTES || received > MAX_BUFFER_BYTES => {
                    return Err(self.failed("incomplete header array beyond 8 MiB response limit"));
                }
                Err(error) if received > bytes.len() => {
                    // A prefix has already been decoded. Never replay its calls.
                    return Err(self.failed(format_error_chain(&error.without_url())));
                }
                Err(error) => {
                    return self.transport_error(
                        heights,
                        attempt,
                        format_error_chain(&error.without_url()),
                    );
                }
            };
            received = received.saturating_add(chunk.len());
            if received > limit {
                return Err(self.failed(OVERSIZED));
            }
            let mut rest = chunk.as_ref();
            while !rest.is_empty() {
                if bytes.len() == window {
                    let used = if status.is_success() && heights.len() > 1 {
                        self.drain_members(heights, attempt, &bytes, &mut ordered)?
                    } else {
                        0
                    };
                    if used != 0 {
                        bytes.drain(..used);
                        continue;
                    }
                    if window == MAX_BUFFER_BYTES {
                        return Err(self.failed(OVERSIZED));
                    }
                    if expansion.is_none() {
                        expansion = Some(self.reserve_expansion(budget, started).await?);
                    }
                    window *= 2;
                }
                let take = rest.len().min(window - bytes.len());
                let (part, next) = rest.split_at(take);
                let needed = bytes.len() + take;
                if needed > bytes.capacity() {
                    bytes.reserve_exact(needed.next_power_of_two() - bytes.len());
                }
                bytes.extend_from_slice(part);
                rest = next;
            }
        }
        self.finish_response(heights, attempt, status, &mut bytes, ordered)
    }

    // Reqwest checks its POST deadline while polling the body, but cannot
    // wake us while we're waiting for another response to release its buffer.
    async fn reserve_expansion<'a>(
        &self,
        budget: &'a Semaphore,
        started: Instant,
    ) -> Result<SemaphorePermit<'a>, RpcError> {
        let remaining = self
            .client
            .config
            .request_timeout()
            .saturating_sub(started.elapsed());
        timeout(remaining, budget.acquire())
            .await
            .map_err(|_| self.failed("header response timed out waiting for buffer space"))?
            .map_err(|e| self.failed(e.to_string()))
    }

    fn finish_response(
        &self,
        heights: &[u64],
        attempt: Attempt,
        status: reqwest::StatusCode,
        bytes: &mut [u8],
        mut ordered: Vec<Option<Slot>>,
    ) -> Result<Vec<Slot>, RpcError> {
        if ordered.iter().any(Option::is_some) {
            // At least one member has been drained, so this is the array suffix.
            let used = self.drain_members(heights, attempt, bytes, &mut ordered)?;
            let tail = bytes.get(used..).unwrap_or_default();
            if skip_json_whitespace(tail)
                .strip_prefix(b"]")
                .is_none_or(|end| !skip_json_whitespace(end).is_empty())
            {
                return Err(self.failed("invalid header batch response"));
            }
        } else {
            let can_reject = status.is_success() || status == reqwest::StatusCode::BAD_REQUEST;
            let singles = || {
                heights
                    .iter()
                    .map(|_| Slot::Recover(Recovery::Single))
                    .collect()
            };
            let replies = match serde_json::from_slice::<BorrowedResponsePacket<'_>>(bytes) {
                Ok(BorrowedResponsePacket::Batch(replies))
                    if status.is_success()
                        || replies.iter().any(alloy_json_rpc::Response::is_error) =>
                {
                    // Some proxies put a single rejection of the entire array
                    // in brackets. Never reinterpret a member with a numeric ID.
                    if let [reply] = replies.as_slice()
                        && can_reject
                        && self.is_short_probe(heights)
                        && reply.id == Id::None
                        && self.rejects_header_batch(reply, heights)
                    {
                        return Ok(singles());
                    }
                    replies
                }
                // Some single-request gateways reject the entire array as one object.
                Ok(BorrowedResponsePacket::Single(reply))
                    if can_reject && self.rejects_header_batch(&reply, heights) =>
                {
                    return Ok(singles());
                }
                Err(_)
                    if !status.is_success()
                        && !matches!(bytes.trim_ascii_start().first(), Some(b'[' | b'{')) =>
                {
                    if status == reqwest::StatusCode::BAD_REQUEST
                        && self.is_short_probe(heights)
                        && bytes
                            .trim_ascii()
                            .eq_ignore_ascii_case(b"batch requests are not supported")
                    {
                        return Ok(singles());
                    }
                    if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
                        // A proxy can include a terminal read error in a plain
                        // size refusal. Fold the rejected body in place to keep
                        // the buffer bound and never echo the gateway text.
                        bytes.make_ascii_lowercase();
                        if bytes
                            .utf8_chunks()
                            .any(|chunk| crate::types::is_terminal_read_failure(chunk.valid()))
                        {
                            return Err(
                                self.failed("terminal read failure in header batch response")
                            );
                        }
                        if attempt != Attempt::Recovery && self.is_short_probe(heights) {
                            return Ok(heights
                                .iter()
                                .map(|_| Slot::Recover(Recovery::SmallerProbe))
                                .collect());
                        }
                        return Ok(heights
                            .iter()
                            .map(|_| size_rejection(heights.len(), attempt))
                            .collect());
                    }
                    return self.transport_error(heights, attempt, format!("HTTP error {status}"));
                }
                _ => return Err(self.failed("invalid header batch response")),
            };
            for reply in replies {
                self.record_member(heights, attempt, reply, &mut ordered)?;
            }
        }
        let mut slots = Vec::with_capacity(ordered.len());
        for slot in ordered {
            let Some(slot) = slot else {
                slots.push(Slot::Failed(
                    self.failed("missing response for header request"),
                ));
                break;
            };
            slots.push(slot);
        }
        Ok(slots)
    }

    // Consume a delimiter and a complete object together. Leave the last incomplete
    // object (including its comma) for the next buffer. Serde locates each object's
    // end, including strings and nested transaction arrays. Never visit a height
    // before the complete envelope has been checked for holes and duplicate IDs.
    fn drain_members(
        &self,
        heights: &[u64],
        attempt: Attempt,
        bytes: &[u8],
        ordered: &mut Vec<Option<Slot>>,
    ) -> Result<usize, RpcError> {
        let mut remaining = bytes;
        let mut delimiter = if ordered.iter().any(Option::is_some) {
            b','
        } else {
            b'['
        };
        while let Some(input) = skip_json_whitespace(remaining).strip_prefix(&[delimiter]) {
            let mut members =
                serde_json::Deserializer::from_slice(input).into_iter::<BorrowedResponse<'_>>();
            let reply = match members.next() {
                Some(Ok(reply)) => reply,
                None => break,
                Some(Err(error)) if error.is_eof() => break,
                Some(Err(_)) => return Err(self.failed("invalid header batch response")),
            };
            self.record_member(heights, attempt, reply, ordered)?;
            remaining = input.get(members.byte_offset()..).unwrap_or_default();
            delimiter = b',';
        }
        Ok(bytes.len() - remaining.len())
    }

    fn record_member(
        &self,
        heights: &[u64],
        attempt: Attempt,
        reply: BorrowedResponse<'_>,
        ordered: &mut Vec<Option<Slot>>,
    ) -> Result<(), RpcError> {
        let index = match reply.id {
            Id::Number(n) => usize::try_from(n).ok(),
            _ => None,
        };
        let (index, &height) = index
            .and_then(|n| heights.get(n).map(|h| (n, h)))
            .ok_or_else(|| self.failed("unexpected header response ID"))?;
        let Some(slot) = ordered.get_mut(index) else {
            // Already past a known failure at a lower requested height.
            return Ok(());
        };
        let result = if slot.is_some() {
            Slot::Failed(self.failed("duplicate header response ID"))
        } else {
            self.decode_member(height, heights.len(), attempt, reply.payload)
        };
        let failed = matches!(result, Slot::Failed(_));
        *slot = Some(result);
        if failed {
            // Retain only the first diagnostic in height order, even for a long
            // series of large error responses arriving in reverse order.
            ordered.truncate(index + 1);
        }
        Ok(())
    }

    fn decode_member(
        &self,
        height: u64,
        count: usize,
        attempt: Attempt,
        payload: alloy_json_rpc::BorrowedResponsePayload<'_>,
    ) -> Slot {
        match payload {
            ResponsePayload::Success(raw) => {
                if let Ok(block) = serde_json::from_str::<HashBlock>(raw.get()) {
                    return Slot::Header(
                        snapshot_header(self.chain, &block.header),
                        block.transactions,
                    );
                }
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
            ResponsePayload::Failure(payload) => {
                let detail = payload.to_string();
                // A member's terminal error wins over any batch rejection text.
                if crate::types::is_terminal_read_failure(&detail.to_ascii_lowercase()) {
                    return Slot::Failed(self.failed(detail));
                }
                let transient =
                    classify_transient_transport_detail(RpcFailureLayer::Protocol, &detail);
                let failure = self.failed(detail);
                let message = payload.message.to_ascii_lowercase();
                match transient {
                    Some(kind) => Slot::Recover(Recovery::Retry(kind)),
                    None if failure.is_payload_limit()
                        && super::is_batch_payload_limit(&message) =>
                    {
                        size_rejection(count, attempt)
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
        }
    }

    fn transport_error(
        &self,
        heights: &[u64],
        attempt: Attempt,
        detail: String,
    ) -> Result<Vec<Slot>, RpcError> {
        if attempt != Attempt::Recovery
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

    fn rejects_header_batch(&self, reply: &BorrowedResponse<'_>, heights: &[u64]) -> bool {
        let ResponsePayload::Failure(error) = &reply.payload else {
            return false;
        };
        if error.data.is_some() {
            return false;
        }
        match error.code {
            -32600 => {
                reply.id == Id::None
                    && (super::code_batch::rejects_batches(&error.message)
                        || (self.is_short_probe(heights)
                            && error
                                .message
                                .trim()
                                .trim_end_matches('.')
                                .eq_ignore_ascii_case("invalid request")))
                    && !crate::types::is_terminal_read_failure(&error.message.to_ascii_lowercase())
            }
            // A proxy that parsed the array as an empty method may default its ID to 1.
            -32601 => {
                matches!(reply.id, Id::None | Id::Number(1))
                    && error.message.eq_ignore_ascii_case("method not found")
            }
            _ => false,
        }
    }
}

// Keep the smaller widths used for short tails. A full tail must
// also shrink because eight has already been refused.
fn reduced_probe_width(first: u64, last: u64) -> usize {
    let span = usize::try_from(last.saturating_sub(first)).unwrap_or(usize::MAX);
    (span.saturating_add(1) % REDUCED_PROBE).max(MIN_PROBE)
}

fn size_rejection(len: usize, attempt: Attempt) -> Slot {
    if attempt == Attempt::Initial && len > SINGLE_WINDOW {
        Slot::Recover(Recovery::TooLarge)
    } else {
        Slot::Recover(Recovery::Single)
    }
}

const fn skip_json_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((b' ' | b'\n' | b'\r' | b'\t', rest)) = bytes.split_first() {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use std::{collections::BTreeMap, time::Duration};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    async fn gateway(deadline: Duration) -> (TcpListener, ErpcClient) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/main/evm/8453", listener.local_addr().unwrap());
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url.parse().unwrap())]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap()
        .with_timeouts(deadline, deadline);
        (listener, ErpcClient::new(config).unwrap())
    }

    fn reader(client: &ErpcClient) -> Reader<'_> {
        Reader {
            client,
            chain: Chain::Base,
            http: OnceCell::new(),
            short_probe: None,
        }
    }

    async fn receive(listener: &TcpListener) -> (TcpStream, Vec<u8>) {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut size = 0;
        loop {
            let mut line = String::new();
            assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                size = n.trim().parse().unwrap();
            }
        }
        let mut request = vec![0; size];
        socket.read_exact(&mut request).await.unwrap();
        (socket.into_inner(), request)
    }

    async fn reply(listener: &TcpListener, body: &[u8], length: usize) -> TcpStream {
        let (mut socket, _) = receive(listener).await;
        write_reply(&mut socket, body, length).await;
        socket
    }

    async fn write_reply(socket: &mut TcpStream, body: &[u8], length: usize) {
        let head =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(body).await.unwrap();
    }

    #[tokio::test]
    async fn small_reply_completes_while_large_reply_stalls_and_cancellation_frees_permits() {
        let (listener, client) = gateway(Duration::from_secs(10)).await;
        let reader = reader(&client);
        let available = client.rpc_semaphore.available_permits();
        let budget = Semaphore::new(1);
        let mut slow = Box::pin(reader.read_chunk(&[0], &budget, Attempt::Initial));
        let _open = tokio::select! {
            _ = &mut slow => panic!("incomplete reply finished"),
            socket = async {
                let prefix = vec![b' '; INITIAL_BUFFER_BYTES + 1];
                let socket = reply(&listener, &prefix, MAX_BUFFER_BYTES).await;
                while budget.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
                socket
            } => socket,
        };
        let body =
            serde_json::json!([{"jsonrpc":"2.0","id":0,"result":<Block>::default()}]).to_string();
        let (_, result) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                reply(&listener, body.as_bytes(), body.len()),
                reader.read_chunk(&[0], &budget, Attempt::Initial)
            )
        })
        .await
        .unwrap();
        assert!(matches!(result.unwrap().as_slice(), [Slot::Header(_, _)]));
        assert_eq!(client.rpc_semaphore.available_permits(), available - 1);
        drop(slow);
        assert_eq!(client.rpc_semaphore.available_permits(), available);
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn trickle_and_buffer_wait_share_the_post_deadline() {
        let (listener, client) = gateway(Duration::from_millis(500)).await;
        let reader = reader(&client);
        let available = client.rpc_semaphore.available_permits();
        for blocked in [true, false] {
            let budget = Semaphore::new(usize::from(!blocked));
            let trickle = async {
                let mut socket = reply(
                    &listener,
                    &vec![b' '; INITIAL_BUFFER_BYTES + 1],
                    MAX_BUFFER_BYTES,
                )
                .await;
                loop {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    socket.write_all(b" ").await.unwrap();
                }
            };
            let result = tokio::select! {
                () = trickle => unreachable!(),
                result = timeout(Duration::from_secs(3), reader.read_chunk(&[0], &budget, Attempt::Initial)) => result.unwrap(),
            };
            assert!(matches!(result, Err(RpcError::RpcCallFailed { detail, .. })
                if detail.contains("timed out") && detail.contains("buffer space") == blocked));
            assert_eq!(client.rpc_semaphore.available_permits(), available);
            assert_eq!(budget.available_permits(), usize::from(!blocked));
        }
    }

    #[tokio::test]
    async fn interrupted_array_with_decoded_prefix_is_terminal() {
        let (listener, client) = gateway(Duration::from_secs(5)).await;
        let reader = reader(&client);
        let budget = Semaphore::new(1);
        let first = serde_json::json!({"jsonrpc":"2.0","id":0,"result":<Block>::default()});
        let mut prefix = format!("[{first},").into_bytes();
        prefix.resize(INITIAL_BUFFER_BYTES + 1, b' ');
        let ((), result) = tokio::join!(
            async {
                drop(reply(&listener, &prefix, prefix.len() + 1).await);
            },
            reader.read_chunk(&[0, 1], &budget, Attempt::Initial)
        );
        assert!(matches!(result, Err(RpcError::RpcCallFailed { .. })));
    }

    #[test]
    fn counted_hashes_accept_exact_byte_arrays_and_transient_strings() {
        let stub = serde_json::to_string(&<Block>::default()).unwrap();
        let zeros = "0,".repeat(31);
        let text = "0".repeat(64);
        let block = |bytes: &str| {
            stub.replace(
                r#""transactions":[]"#,
                &format!(r#""transactions":[[{bytes}],"0x{text}"]"#),
            )
        };
        let valid = block(&format!("{zeros}0"));
        assert_eq!(
            serde_json::from_str::<HashBlock>(&valid)
                .unwrap()
                .transactions,
            2
        );
        // A reader cannot lend its strings, so they take the same path as strings with escapes.
        assert_eq!(
            serde_json::from_reader::<_, HashBlock>(valid.as_bytes())
                .unwrap()
                .transactions,
            2
        );
        for tail in ["256", "0,1", "0,1e309"] {
            let invalid = block(&format!("{zeros}{tail}"));
            assert!(serde_json::from_str::<HashBlock>(&invalid).is_err());
            assert!(serde_json::from_str::<Block>(&invalid).is_err());
        }
    }

    #[tokio::test]
    async fn counted_hashes_preserve_alloy_validation_and_diagnostics() {
        let (_, client) = gateway(Duration::from_secs(1)).await;
        let reader = reader(&client);
        let good = serde_json::json!([B256::ZERO, B256::repeat_byte(1)]);
        for (field, value) in [
            ("transactions", good.clone()),
            ("transactions", serde_json::json!([B256::ZERO, "0x1234"])),
            ("transactions", serde_json::json!([vec![0_u8; 32]])),
            ("transactions", serde_json::json!([{"hash": B256::ZERO}])),
            ("transactions", serde_json::Value::Null),
            ("withdrawals", serde_json::json!([{}])),
            ("uncles", serde_json::json!([null])),
            ("parentHash", serde_json::json!("bad hash")),
        ] {
            let mut result = serde_json::to_value(<Block>::default()).unwrap();
            let fields = result.as_object_mut().unwrap();
            fields.insert("transactions".to_owned(), good.clone());
            fields.insert(field.to_owned(), value);
            let body = serde_json::json!({"id":0,"result":result}).to_string();
            let response = serde_json::from_str::<BorrowedResponse<'_>>(&body).unwrap();
            let slot = reader.decode_member(0, 1, Attempt::Initial, response.payload);
            match serde_json::from_str::<Block>(&result.to_string()) {
                Ok(block) => {
                    assert!(matches!(slot, Slot::Header(header, count)
                        if header == snapshot_header(Chain::Base, &block.header)
                        && count == block.transactions.len()));
                }
                Err(error) => {
                    assert!(
                        matches!(slot, Slot::Failed(RpcError::RpcCallFailed { detail, .. })
                        if detail == error.to_string())
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn single_object_batch_rejections_recover_without_masking_hard_errors() {
        let (_, client) = gateway(Duration::from_secs(1)).await;
        let reader = reader(&client);
        let rejected = "Batch requests are not supported";
        for (id, code, message, recover) in [
            (None, -32600, rejected, true),
            (Some(1), -32601, "method not found", true),
            (Some(1), -32601, "method not found: block not found", false),
            (Some(0), -32600, rejected, false),
            (None, -32602, rejected, false),
            (None, -32600, "invalid request", false),
            (None, -32600, "batch not supported: block not found", false),
        ] {
            let reply = serde_json::json!({"id":id,"error":{"code":code,"message":message}});
            let result = reader.finish_response(
                &[1, 2],
                Attempt::Initial,
                reqwest::StatusCode::BAD_REQUEST,
                &mut reply.to_string().into_bytes(),
                vec![None, None],
            );
            if recover {
                assert!(matches!(
                    result.unwrap().as_slice(),
                    [
                        Slot::Recover(Recovery::Single),
                        Slot::Recover(Recovery::Single)
                    ]
                ));
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn disconnected_short_probe_tests_one_height_before_resuming_singles() {
        for replay in [SINGLE_WINDOW, REDUCED_PROBE] {
            check_disconnected_probe(replay).await;
        }
    }

    async fn check_disconnected_probe(replay: usize) {
        let (listener, client) = gateway(Duration::from_secs(10)).await;
        let mut attempted = Vec::new();
        let serve = async {
            loop {
                let (mut socket, request) = receive(&listener).await;
                if replay < SINGLE_WINDOW && attempted.is_empty() {
                    socket
                        .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                }
                drop(socket);
                let value: serde_json::Value = serde_json::from_slice(&request).unwrap();
                attempted.push(value);
            }
        };
        let read = client
            .visit_snapshot_headers(Chain::Base, 100..=130, |_| ControlFlow::<()>::Continue(()));
        let result = tokio::select! {
            () = serve => unreachable!(),
            result = timeout(Duration::from_secs(5), read) => result.unwrap(),
        };
        assert!(result.is_err());
        let (arrays, singles) = attempted.split_at(2);
        assert!(
            arrays
                .iter()
                .map(|a| a.as_array().unwrap().len())
                .eq([SINGLE_WINDOW, replay])
        );
        assert_eq!(singles.len(), 2);
        assert!(
            singles
                .iter()
                .all(|s| s.pointer("/params/0").unwrap() == "0x64")
        );
    }

    #[tokio::test]
    async fn third_disconnected_probe_leaves_only_one_single_attempt() {
        check_last_single("413 Payload Too Large", 4).await;
        check_last_single("503 Service Unavailable", 8).await;
    }

    async fn check_last_single(second_status: &str, third_size: usize) {
        let (listener, client) = gateway(Duration::from_secs(10)).await;
        let mut requests = Vec::new();
        let serve = async {
            loop {
                let (mut socket, request) = receive(&listener).await;
                if requests.len() < 2 {
                    let status = if requests.is_empty() {
                        "413 Payload Too Large"
                    } else {
                        second_status
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    socket.write_all(head.as_bytes()).await.unwrap();
                }
                drop(socket);
                requests.push(serde_json::from_slice::<serde_json::Value>(&request).unwrap());
            }
        };
        let mut visited = Vec::new();
        let read = client.visit_snapshot_headers(Chain::Base, 100..=159, |header| {
            visited.push(header.block_number);
            ControlFlow::<()>::Continue(())
        });
        let result = tokio::select! {
            () = serve => unreachable!(),
            result = timeout(Duration::from_secs(5), read) => result.unwrap(),
        };
        assert!(result.is_err());
        assert_eq!(visited, Vec::<u64>::new());
        let (arrays, singles) = requests.split_at(3);
        assert!(
            arrays
                .iter()
                .map(|a| a.as_array().unwrap().len())
                .eq([16, 8, third_size])
        );
        assert_eq!(singles.len(), 1);
        assert_eq!(
            singles.first().unwrap().pointer("/params/0").unwrap(),
            "0x64"
        );
        assert!(
            arrays
                .iter()
                .all(|a| a.pointer("/0/params/0").unwrap() == "0x64")
        );
    }

    #[tokio::test]
    async fn invalid_request_fallback_is_limited_to_the_short_opening_probe() {
        use reqwest::StatusCode;
        let (_, client) = gateway(Duration::from_secs(1)).await;
        let mut reader = reader(&client);
        reader.short_probe = Some(100);
        let reject = r#"{"id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#;
        let wrapped = format!("[{reject}]");
        let plain = "Batch requests are not supported";
        for start in [100, 116] {
            let heights: Vec<_> = (start..start + 16).collect();
            for (status, body) in [
                (StatusCode::OK, reject),
                (StatusCode::OK, &reject.replace("Request", "Request. ")),
                (StatusCode::OK, wrapped.as_str()),
                (StatusCode::BAD_REQUEST, wrapped.as_str()),
                (StatusCode::BAD_REQUEST, plain),
            ] {
                let result = reader.finish_response(
                    &heights,
                    Attempt::Initial,
                    status,
                    &mut body.as_bytes().to_vec(),
                    heights.iter().map(|_| None).collect(),
                );
                if start == 100 {
                    assert!(
                        result
                            .unwrap()
                            .iter()
                            .all(|slot| matches!(slot, Slot::Recover(Recovery::Single)))
                    );
                } else {
                    assert!(result.is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn plain_size_refusals_never_replay_terminal_header_errors() {
        use reqwest::StatusCode;

        let (_, client) = gateway(Duration::from_secs(1)).await;
        let mut reader = reader(&client);
        reader.short_probe = Some(100);
        for (count, attempt) in [
            (16, Attempt::Initial),
            (8, Attempt::HalfProbe),
            (4, Attempt::Recovery),
        ] {
            let heights: Vec<_> = (100..100 + count).collect();
            let finish = |body: &[u8]| {
                reader.finish_response(
                    &heights,
                    attempt,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &mut body.to_vec(),
                    heights.iter().map(|_| None).collect(),
                )
            };
            for reason in [
                "block not canonical",
                "HEADER NOT FOUND",
                "execution reverted",
                "Reorg",
            ] {
                let body = format!("Payload too large: {reason}");
                assert!(
                    matches!(finish(body.as_bytes()), Err(RpcError::RpcCallFailed { detail, .. })
                    if detail == "terminal read failure in header batch response")
                );
            }
            assert!(finish(b"\xffPayload too large: BLOCK NOT FOUND").is_err());
            let expected = if attempt == Attempt::Recovery {
                Recovery::Single
            } else {
                Recovery::SmallerProbe
            };
            for body in ["", "Payload Too Large"] {
                assert!(
                    finish(body.as_bytes())
                        .unwrap()
                        .iter()
                        .all(|s| matches!(s, Slot::Recover(mode) if *mode == expected))
                );
            }
        }
    }

    #[tokio::test]
    async fn short_probe_rejects_ambiguous_failures_and_preserves_terminal_members() {
        use reqwest::StatusCode;
        let (_, client) = gateway(Duration::from_secs(1)).await;
        let mut reader = reader(&client);
        reader.short_probe = Some(100);
        let heights: Vec<_> = (100..116).collect();
        let finish = |status, body: &str| {
            reader.finish_response(
                &heights,
                Attempt::Initial,
                status,
                &mut body.as_bytes().to_vec(),
                heights.iter().map(|_| None).collect(),
            )
        };
        let error = r#"{"id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#;
        for (status, body) in [
            (StatusCode::FORBIDDEN, format!("[{error}]")),
            (StatusCode::OK, format!("[{error},{error}]")),
            (
                StatusCode::OK,
                format!("[{error}]").replace("Request", "Request: reorg"),
            ),
            (
                StatusCode::BAD_REQUEST,
                "Batch requests are not supported: revert".to_owned(),
            ),
            (
                StatusCode::OK,
                "Batch requests are not supported".to_owned(),
            ),
        ] {
            assert!(finish(status, &body).is_err());
        }
        for reason in [
            "block not found",
            "block not canonical",
            "execution reverted",
        ] {
            let body = serde_json::json!([{"id":0,"error":{
                "code":-32600, "message":format!("batch not supported: {reason}")
            }}]);
            assert!(matches!(
                finish(StatusCode::OK, &body.to_string()).unwrap().as_slice(),
                [Slot::Failed(RpcError::RpcCallFailed {detail, ..})] if detail.contains(reason)
            ));
        }
    }

    #[tokio::test]
    async fn broken_link_cancels_later_stalled_array() {
        let (listener, client) = gateway(Duration::from_secs(30)).await;
        let permits = client.rpc_semaphore.available_permits();
        let response = |start: u64, len: u64| {
            let blocks = (0..len)
                .rev()
                .map(|id| {
                    let mut block = <Block>::default();
                    block.header.number = start + id;
                    serde_json::json!({"id":id,"result":block})
                })
                .collect::<Vec<_>>();
            serde_json::to_vec(&blocks).unwrap()
        };
        let start = |request: &[u8]| {
            let calls: serde_json::Value = serde_json::from_slice(request).unwrap();
            let tag = calls.pointer("/0/params/0").unwrap().as_str().unwrap();
            u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap()
        };
        let serve = async {
            let probe = response(0, 16);
            drop(reply(&listener, &probe, probe.len()).await);
            let first = response(16, 50);
            // Both requests must be read before sending the earlier response.
            let (mut a, req_a) = receive(&listener).await;
            let (mut b, req_b) = receive(&listener).await;
            let (early, late) = if start(&req_a) < start(&req_b) {
                (&mut a, &mut b)
            } else {
                (&mut b, &mut a)
            };
            let prefix = vec![b' '; INITIAL_BUFFER_BYTES + 1];
            write_reply(late, &prefix, MAX_BUFFER_BYTES).await;
            write_reply(early, &first, first.len()).await;
            std::future::pending::<()>().await;
        };
        let mut seen = Vec::new();
        let read = client.visit_snapshot_headers(Chain::Base, 0..=115, |header| {
            seen.push(header.block_number);
            if header.block_number == 16 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        let result = tokio::select! {
            () = serve => unreachable!(),
            result = timeout(Duration::from_secs(3), read) => result.unwrap(),
        };
        assert_eq!(result.unwrap(), ControlFlow::Break(()));
        assert_eq!(seen, (0..=16).collect::<Vec<_>>());
        assert_eq!(client.rpc_semaphore.available_permits(), permits);
    }
}
