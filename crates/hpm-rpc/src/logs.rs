//! Adaptive chunked `eth_getLogs` scanner state machine (`SPEC-08 §4.2`).
//!
//! Starts at `initial_chunk_size` (default `1_000` blocks for public RPCs) and deterministically
//! halves down to `1` block on upstream range/response-size errors without dropping or
//! duplicating a single block.

use alloy_primitives::{Address, B256};
use hpm_domain::Chain;

use crate::types::RpcError;

/// Default `eth_getLogs` chunk size on free public eRPC upstreams (`SPEC-08 §2.2`).
pub const DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS: u64 = 1_000;

/// Default `eth_getLogs` chunk size against self-hosted local Reth nodes.
pub const DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS: u64 = 10_000;

/// Typed `eth_getLogs` scan specification across an inclusive `[from_block, to_block]` range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogScanRequest {
    /// Target network chain.
    pub chain: Chain,
    /// Inclusive starting block number.
    pub from_block: u64,
    /// Inclusive ending block number.
    pub to_block: u64,
    /// Optional emitter contract address filter (empty = all contracts).
    pub addresses: Vec<Address>,
    /// Up to 4 topic filters (`topics[0..4]`).
    pub topics: [Option<Vec<B256>>; 4],
    /// Initial chunk width in blocks (must be `>= 1`).
    pub initial_chunk_size: u64,
}

impl LogScanRequest {
    /// Creates a new [`LogScanRequest`] with [`DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS`] (`1_000`).
    #[must_use]
    pub const fn new(chain: Chain, from_block: u64, to_block: u64) -> Self {
        Self {
            chain,
            from_block,
            to_block,
            addresses: Vec::new(),
            topics: [None, None, None, None],
            initial_chunk_size: DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
        }
    }
}

/// Returns `true` if an upstream JSON-RPC error string indicates transient rate limiting
/// (which should back off and retry rather than halving the `eth_getLogs` block range).
#[must_use]
pub fn is_log_rate_limit_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("rate-limit")
        || lower.contains("rate limit")
        || lower.contains("ratelimit")
        || lower.contains("too many requests")
        || lower.contains("429")
}

/// Returns `true` if an upstream JSON-RPC error string indicates a log range or response-size
/// limit that should trigger deterministic chunk halving.
#[must_use]
pub fn is_log_limit_error(err_msg: &str) -> bool {
    if is_log_rate_limit_error(err_msg) {
        return false;
    }
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("-32005")
        || lower.contains("log response size exceeded")
        || lower.contains("query returned more than")
        || lower.contains("block range")
        || lower.contains("too many results")
        || lower.contains("exceeds max")
        || lower.contains("payload too large")
        || lower.contains("413")
}

/// Pure deterministic AIMD cursor driving adaptive chunked `eth_getLogs` traversal without
/// 50% limit-exceeded ping-pong thrashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptiveRangeCursor {
    next_start: u64,
    to_block: u64,
    chunk_size: u64,
    max_chunk_size: u64,
    soft_cap: Option<u64>,
    clean_streak: u32,
    finished: bool,
}

impl AdaptiveRangeCursor {
    /// Consecutive successful chunks required before additive growth under `soft_cap`.
    const GROW_STREAK_THRESHOLD: u32 = 2;
    /// Consecutive successful chunks at `soft_cap` before probing `+1` above `soft_cap`.
    const PROBE_CAP_STREAK_THRESHOLD: u32 = 8;

    /// Initializes an [`AdaptiveRangeCursor`] over `[from_block, to_block]`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] if `from_block > to_block` or `initial_chunk_size == 0`.
    pub fn new(from_block: u64, to_block: u64, initial_chunk_size: u64) -> Result<Self, RpcError> {
        if from_block > to_block {
            return Err(RpcError::InvalidRange(format!(
                "from_block ({from_block}) > to_block ({to_block})"
            )));
        }
        if initial_chunk_size == 0 {
            return Err(RpcError::InvalidRange(
                "initial_chunk_size must be >= 1".to_owned(),
            ));
        }
        Ok(Self {
            next_start: from_block,
            to_block,
            chunk_size: initial_chunk_size,
            max_chunk_size: initial_chunk_size,
            soft_cap: None,
            clean_streak: 0,
            finished: false,
        })
    }

    /// Returns the next inclusive `(chunk_from, chunk_to)` block window, or `None` when done.
    #[must_use]
    pub fn next_window(&self) -> Option<(u64, u64)> {
        if self.finished || self.next_start > self.to_block {
            return None;
        }
        let span = self.chunk_size.saturating_sub(1);
        let chunk_end = self.next_start.saturating_add(span).min(self.to_block);
        Some((self.next_start, chunk_end))
    }

    /// Current active chunk size in blocks.
    #[must_use]
    pub const fn current_chunk_size(&self) -> u64 {
        self.chunk_size
    }

    /// Inclusive upper bound block number of this scan cursor.
    #[must_use]
    pub const fn to_block(&self) -> u64 {
        self.to_block
    }

    /// Learned soft cap from prior upstream limit errors, if any.
    #[must_use]
    pub const fn learned_soft_cap(&self) -> Option<u64> {
        self.soft_cap
    }

    /// Advances the cursor past a completed `[_, completed_end]` window using genuine AIMD:
    /// additive recovery after consecutive clean chunks respecting any learned `soft_cap`,
    /// avoiding 50% `-32005` ping-pong thrash.
    pub fn on_success(&mut self, completed_end: u64) {
        if completed_end >= self.to_block {
            self.finished = true;
            return;
        }
        self.next_start = completed_end.saturating_add(1);
        self.clean_streak = self.clean_streak.saturating_add(1);

        let ceiling = self
            .soft_cap
            .map_or(self.max_chunk_size, |cap| cap.min(self.max_chunk_size));

        if self.chunk_size < ceiling {
            if self.clean_streak >= Self::GROW_STREAK_THRESHOLD {
                let additive_step = (self.chunk_size / 4).max(1);
                self.chunk_size = self
                    .chunk_size
                    .saturating_add(additive_step)
                    .min(ceiling)
                    .max(1);
                self.clean_streak = 0;
            }
        } else if self.clean_streak >= Self::PROBE_CAP_STREAK_THRESHOLD
            && ceiling < self.max_chunk_size
        {
            let probed = ceiling.saturating_add(1).min(self.max_chunk_size);
            self.soft_cap = Some(probed);
            self.chunk_size = probed;
            self.clean_streak = 0;
        }
    }

    /// Multiplicatively halves the active chunk size and tightens the learned `soft_cap` on an
    /// upstream log-limit error.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ChunkLimitExhausted`] if `chunk_size` is already `1`.
    pub fn on_limit_exceeded(&mut self, detail: String) -> Result<(), RpcError> {
        let effective = self
            .to_block
            .saturating_sub(self.next_start)
            .saturating_add(1)
            .min(self.chunk_size);
        if effective <= 1 {
            return Err(RpcError::ChunkLimitExhausted {
                block: self.next_start,
                detail,
            });
        }
        let observed_upper = effective.saturating_sub(1).max(1);
        self.soft_cap = Some(
            self.soft_cap
                .map_or(observed_upper, |prev| prev.min(observed_upper)),
        );
        self.clean_streak = 0;
        let halved = (self.chunk_size / 2).max(1);
        self.chunk_size = if halved >= effective {
            (effective / 2).max(1)
        } else {
            halved
        };
        Ok(())
    }
}
