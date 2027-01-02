//! Adaptive chunked `eth_getLogs` scanner state machine (`SPEC-08 §4.2`).
//!
//! Starts at `initial_chunk_size` (default `1_000` blocks for public RPCs), dynamically ramps up
//! across sparse ranges up to a safe ceiling (`50_000` blocks unless caller-pinned), isolates
//! local dense sub-windows via recursive halving down to `1` block without permanently freezing
//! the global chunk size, and learns provider hard block-range caps (`-32005`) without thrashing.

use std::collections::VecDeque;

use alloy_primitives::{Address, B256};
use hpm_domain::Chain;

use crate::types::RpcError;

/// Default `eth_getLogs` chunk size on free public eRPC upstreams (`SPEC-08 §2.2`).
pub const DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS: u64 = 1_000;

/// Default `eth_getLogs` chunk size against self-hosted local Reth nodes.
pub const DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS: u64 = 10_000;

/// Default upper ceiling for dynamic AIMD chunk growth when a [`LogScanRequest`] leaves
/// `max_chunk_size` unpinned (`None`).
pub const DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS: u64 = 50_000;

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
    /// Optional explicit upper bound on adaptive chunk growth.
    ///
    /// When `None`, dynamic AIMD may grow past `initial_chunk_size` on sparse ranges up to
    /// `initial_chunk_size.max(DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS)`.
    pub max_chunk_size: Option<u64>,
}

impl LogScanRequest {
    /// Creates a new [`LogScanRequest`] with [`DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS`] (`1_000`) and
    /// unpinned dynamic AIMD growth up to [`DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS`] (`50_000`).
    #[must_use]
    pub const fn new(chain: Chain, from_block: u64, to_block: u64) -> Self {
        Self {
            chain,
            from_block,
            to_block,
            addresses: Vec::new(),
            topics: [None, None, None, None],
            initial_chunk_size: DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
            max_chunk_size: None,
        }
    }

    /// Pins an explicit upper ceiling for adaptive chunk growth on this scan request.
    #[must_use]
    pub const fn with_max_chunk_size(mut self, max_chunk_size: u64) -> Self {
        self.max_chunk_size = Some(max_chunk_size);
        self
    }

    /// Resolves and validates the effective adaptive chunk ceiling for this request.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] if `max_chunk_size` is `Some(0)` or `initial_chunk_size`
    /// is `0`.
    pub fn effective_max_chunk_size(&self) -> Result<u64, RpcError> {
        if self.initial_chunk_size == 0 {
            return Err(RpcError::InvalidRange(
                "initial_chunk_size must be >= 1".to_owned(),
            ));
        }
        match self.max_chunk_size {
            Some(0) => Err(RpcError::InvalidRange(
                "max_chunk_size must be >= 1".to_owned(),
            )),
            Some(cap) => Ok(cap),
            None => Ok(self
                .initial_chunk_size
                .max(DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS)),
        }
    }
}

/// Returns `true` if an upstream JSON-RPC error string indicates transient rate limiting
/// (which should back off and retry rather than halving the `eth_getLogs` block range).
#[must_use]
pub fn is_log_rate_limit_error(err_msg: &str) -> bool {
    // A refused range or a node's result hash can contain the digits "429".
    if let Some(refusal) = classify_range_refusal(err_msg) {
        return refusal == RangeRefusal::Throttled;
    }
    let lower = err_msg.to_ascii_lowercase();
    names_rate_limit(&lower) || names_status_429(&lower)
}

fn names_rate_limit(lower: &str) -> bool {
    lower.contains("rate-limit")
        || lower.contains("rate limit")
        || lower.contains("ratelimit")
        || lower.contains("too many requests")
        || lower.contains("compute units per second")
        // eRPC's label for a voter that answered with HTTP 429.
        || (lower.contains("errconsensus") && lower.contains("errendpointcapacityexceeded"))
}

/// Whether `text` has the number 429 in it, not merely those digits inside of a block number or a
/// hash.
fn names_status_429(text: &str) -> bool {
    let is_digit = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_hexdigit);
    let bytes = text.as_bytes();
    text.match_indices("429").any(|(at, code)| {
        let before = at.checked_sub(1).and_then(|before| bytes.get(before));
        !is_digit(before) && !is_digit(bytes.get(at.saturating_add(code.len())))
    })
}

/// What a node or the gateway said when it refused the width of an `eth_getLogs` range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RangeRefusal {
    /// The reply names the widest range it accepts, in blocks.
    Named(u64),
    /// The width is too large, but the reply does not say what would be accepted.
    Unnamed,
    /// Some of the gateway's nodes refused the width and others were rate limited, so either one
    /// can be why too few agreed.
    Throttled,
}

/// Recognises a refused block range by the wordings seen from the public nodes in the shipped
/// gateway configurations and from eRPC 0.5.0 and 0.7.0.
fn classify_range_refusal(err_msg: &str) -> Option<RangeRefusal> {
    // Nodes with different limits refuse differently, so too few of them agree. The gateway then
    // reports a label per node and leaves out their texts. It labels dRPC's refusal "Unsupported"
    // because the text says that wide ranges "are not supported".
    if err_msg.contains("ErrConsensusDispute") || err_msg.contains("ErrConsensusLowParticipants") {
        let refused = err_msg.contains("ErrEndpointRequestTooLarge")
            || err_msg.contains("ErrEndpointUnsupported");
        return refused.then_some(if names_rate_limit(&err_msg.to_ascii_lowercase()) {
            RangeRefusal::Throttled
        } else {
            RangeRefusal::Unnamed
        });
    }
    if is_erpc_range_cap(err_msg) {
        return Some(
            blocks_between(err_msg, "\"maxAllowedRange\":", "")
                .map_or(RangeRefusal::Unnamed, RangeRefusal::Named),
        );
    }
    // MEV Blocker names the refused width first: "range 19999 exceeds limit of 10000".
    let after_width = err_msg
        .split_once("range ")
        .map(|(_, rest)| rest.trim_start_matches(|c: char| c.is_ascii_digit()));
    after_width
        .filter(|rest| rest.starts_with(" exceeds limit of "))
        .and_then(|rest| blocks_between(rest, " exceeds limit of ", ""))
        // dRPC, Nodies and the official Optimism node.
        .or_else(|| blocks_between(err_msg, "ranges over ", " blocks"))
        .or_else(|| {
            blocks_between(
                err_msg,
                "range too large: maximum allowed is ",
                " blocks",
            )
        })
        .or_else(|| blocks_between(err_msg, "eth_getLogs is limited to a ", " range"))
        .map(RangeRefusal::Named)
}

/// Whether the gateway got too few answers although no node is known to have refused the range.
/// After the first answer, eRPC by default waits for the others only about as long as a call
/// usually takes, so the same request can work next time. Nodes that answer differently
/// (`ErrConsensusDispute`) are not meant. A node without old blocks can be named, because it refuses
/// at once and so cuts off the others. If the text holds several replies, the last one decides.
///
/// The gateway can also pass on that the connection to one node broke (`ErrEndpointTransportFailure`)
/// instead of counting votes. That node said nothing, so this is no refusal either.
pub(crate) fn is_lost_vote(err_msg: &str) -> bool {
    let last_reply = err_msg.rsplit("error code ").next();
    last_reply.is_some_and(|reply| {
        reply.contains("ErrConsensusLowParticipants")
            || (reply.contains("ErrEndpointTransportFailure")
                && !reply.contains("ErrConsensusDispute"))
    }) && classify_range_refusal(err_msg).is_none()
        && !names_rate_limit(&err_msg.to_ascii_lowercase())
}

/// Reads the number right after `before`, such as `10000` or `10,000`, if `after` follows it. With
/// an empty `after`, the number has to end the phrase: "limit of 500 results" is no width, and
/// neither is the 10 in "limit of 10.000".
fn blocks_between(text: &str, before: &str, after: &str) -> Option<u64> {
    let (_, rest) = text.split_once(before)?;
    let number = rest
        .split(|c: char| !c.is_ascii_digit() && c != ',')
        .next()?
        .trim_end_matches(',');
    let tail = rest.strip_prefix(number)?;
    let ends_phrase = if after.is_empty() {
        let is_decimal = tail
            .strip_prefix('.')
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
        tail.is_empty() || (!is_decimal && tail.starts_with([',', '.', ';', '"', '}']))
    } else {
        tail.starts_with(after)
    };
    let blocks = number.replace(',', "").parse().ok()?;
    (ends_phrase && blocks > 0).then_some(blocks)
}

/// Narrowest width that a refusal can name. A scan never gets wider than a named width, so a wrong
/// one would cost far more requests than the search that finds a narrower limit without its name.
const MIN_NAMED_WIDTH: u64 = 10;

/// The width named by a refusal, if it is smaller than the refused one. Only a hint: a node may
/// count its limit differently, so the caller must still cope with a refusal at this width.
fn named_smaller_width(err_msg: &str, refused_span: u64) -> Option<u64> {
    match classify_range_refusal(err_msg) {
        Some(RangeRefusal::Named(blocks)) if (MIN_NAMED_WIDTH..refused_span).contains(&blocks) => {
            Some(blocks)
        }
        _ => None,
    }
}

/// Returns `true` for eRPC's own refusal of a range above its `getLogsMaxAllowedRange` (30,000 blocks
/// unless configured), worded alike in 0.5.0 and 0.7.0. The code alone is not enough: other limits
/// use it too, and a smaller range would not cure all of them.
fn is_erpc_range_cap(err_msg: &str) -> bool {
    err_msg.contains("error code -32012: getLogs request exceeded max allowed range")
}

/// Returns `true` if an upstream JSON-RPC error string indicates a log range or response-size
/// limit that should trigger deterministic chunk halving.
#[must_use]
pub fn is_log_limit_error(err_msg: &str) -> bool {
    if is_log_rate_limit_error(err_msg) {
        return false;
    }
    if classify_range_refusal(err_msg).is_some() {
        return true;
    }
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("-32005")
        || lower.contains("log response size exceeded")
        || lower.contains("query returned more than")
        || lower.contains("block range")
        || lower.contains("max range")
        || lower.contains("maximum range")
        || lower.contains("range too")
        || lower.contains("too many results")
        || lower.contains("exceeds max")
        || lower.contains("payload too large")
        || lower.contains("response too large")
        || lower.contains("413")
}

/// Returns `true` when an upstream log-limit error explicitly names a provider block-range hard
/// cap (as opposed to a density-driven log count or payload-size limit).
#[must_use]
pub(crate) fn is_block_range_hard_cap_error(err_msg: &str) -> bool {
    if classify_range_refusal(err_msg).is_some() {
        return true;
    }
    if !is_log_limit_error(err_msg) {
        return false;
    }
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("block range")
        || lower.contains("max range")
        || lower.contains("maximum range")
        || lower.contains("range limit")
        || lower.contains("range too")
        || lower.contains("too many blocks")
        || lower.contains("block span")
        || lower.contains("exceeds max block")
}

/// Returns `true` when an upstream error indicates a transient timeout or gateway overload
/// that can be retried with backoff (or smaller batch / chunk granularity).
#[must_use]
pub(crate) fn is_log_transient_timeout_error(err_msg: &str) -> bool {
    if is_log_rate_limit_error(err_msg) {
        return false;
    }
    let lower = err_msg.to_ascii_lowercase();
    if lower.contains("not canonical")
        || lower.contains("non-canonical")
        || lower.contains("reorg")
        || lower.contains("401")
        || lower.contains("403")
    {
        return false;
    }
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline exceeded")
        || lower.contains("502 bad gateway")
        || lower.contains("503 service unavailable")
        || lower.contains("504 gateway timeout")
        || lower.contains("gateway timeout")
        || lower.contains("temporarily unavailable")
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
    observed_hard_cap: Option<u64>,
    clean_streak: u32,
    finished: bool,
}

impl AdaptiveRangeCursor {
    /// Consecutive successful chunks required before additive/geometric growth.
    const GROW_STREAK_THRESHOLD: u32 = 2;
    /// Consecutive successful chunks at `soft_cap` before probing above `soft_cap`.
    const PROBE_CAP_STREAK_THRESHOLD: u32 = 8;

    /// Initializes an [`AdaptiveRangeCursor`] over `[from_block, to_block]` with unpinned AIMD
    /// growth up to `initial_chunk_size.max(DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS)`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] if `from_block > to_block` or `initial_chunk_size == 0`.
    pub fn new(from_block: u64, to_block: u64, initial_chunk_size: u64) -> Result<Self, RpcError> {
        let default_max = initial_chunk_size.max(DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS);
        Self::with_max_chunk_size(from_block, to_block, initial_chunk_size, default_max)
    }

    /// Initializes an [`AdaptiveRangeCursor`] over `[from_block, to_block]` with an explicit
    /// `max_chunk_size` upper ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] if `from_block > to_block`, `initial_chunk_size == 0`,
    /// or `max_chunk_size == 0`.
    pub fn with_max_chunk_size(
        from_block: u64,
        to_block: u64,
        initial_chunk_size: u64,
        max_chunk_size: u64,
    ) -> Result<Self, RpcError> {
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
        if max_chunk_size == 0 {
            return Err(RpcError::InvalidRange(
                "max_chunk_size must be >= 1".to_owned(),
            ));
        }
        Ok(Self {
            next_start: from_block,
            to_block,
            chunk_size: initial_chunk_size.min(max_chunk_size),
            max_chunk_size,
            soft_cap: None,
            observed_hard_cap: None,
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

    /// Keep the usual four-window cutoff for a fresh scan and its first refusal.
    /// After repeated halving, ignore a partial fifth window: integer rounding alone
    /// can leave a few blocks past four full windows and trigger a costly probe wave.
    pub(crate) const fn needs_pipeline_at(&self, width: u64) -> bool {
        let remaining = self
            .to_block
            .saturating_sub(self.next_start)
            .saturating_add(1);
        let windows = if self.soft_cap.is_some() {
            remaining / width
        } else {
            remaining.div_ceil(width)
        };
        windows > 4
    }

    /// Current active chunk size in blocks.
    #[must_use]
    pub const fn current_chunk_size(&self) -> u64 {
        self.chunk_size
    }

    /// Upper chunk-size ceiling in blocks.
    #[must_use]
    pub const fn max_chunk_size(&self) -> u64 {
        self.max_chunk_size
    }

    /// Inclusive starting block number of the next pending window.
    #[must_use]
    pub const fn next_start(&self) -> u64 {
        self.next_start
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

    /// Learned hard block-range cap from explicit upstream range-limit errors, if any.
    #[must_use]
    pub const fn observed_hard_cap(&self) -> Option<u64> {
        self.observed_hard_cap
    }

    const fn effective_ceiling(&self) -> u64 {
        let mut ceiling = self.max_chunk_size;
        if let Some(cap) = self.soft_cap
            && cap < ceiling
        {
            ceiling = cap;
        }
        if let Some(cap) = self.observed_hard_cap
            && cap < ceiling
        {
            ceiling = cap;
        }
        if ceiling == 0 { 1 } else { ceiling }
    }

    /// Advances the cursor past a completed `[_, completed_end]` window using genuine AIMD:
    /// geometric ramp-up when no upstream cap has been hit, and conservative additive recovery
    /// respecting any learned `soft_cap` / `observed_hard_cap` to avoid `-32005` ping-pong thrash.
    pub fn on_success(&mut self, completed_end: u64) {
        if completed_end >= self.to_block {
            self.finished = true;
            return;
        }
        self.next_start = completed_end.saturating_add(1);
        self.clean_streak = self.clean_streak.saturating_add(1);

        let ceiling = self.effective_ceiling();

        if self.chunk_size < ceiling {
            if self.clean_streak >= Self::GROW_STREAK_THRESHOLD {
                self.chunk_size = if self.soft_cap.is_none() && self.observed_hard_cap.is_none() {
                    self.chunk_size.saturating_mul(2).min(ceiling).max(1)
                } else {
                    let additive_step = (self.chunk_size / 4).max(1);
                    self.chunk_size
                        .saturating_add(additive_step)
                        .min(ceiling)
                        .max(1)
                };
                self.clean_streak = 0;
            }
        } else if self.clean_streak >= Self::PROBE_CAP_STREAK_THRESHOLD
            && self.observed_hard_cap.is_none()
            && ceiling < self.max_chunk_size
        {
            let probe_step = (ceiling / 4).max(1);
            let probed = ceiling.saturating_add(probe_step).min(self.max_chunk_size);
            self.soft_cap = Some(probed);
            self.chunk_size = probed;
            self.clean_streak = 0;
        }
    }

    /// Moves to the width that the refusal names, or halves the active chunk size. Tightens the
    /// learned `soft_cap` (and `observed_hard_cap` when the upstream error names a block-range
    /// limit).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ChunkLimitExhausted`] if `chunk_size` is already `1`.
    pub fn on_limit_exceeded(&mut self, detail: String) -> Result<(), RpcError> {
        self.reduce_after_limit(detail).map(drop)
    }

    /// Return the original refusal so a switch to pipelining can reuse the failed window.
    pub(crate) fn reduce_after_limit(&mut self, detail: String) -> Result<String, RpcError> {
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
        let named = named_smaller_width(&detail, effective);
        let observed_upper = named.unwrap_or_else(|| effective.saturating_sub(1)).max(1);
        self.soft_cap = Some(
            self.soft_cap
                .map_or(observed_upper, |prev| prev.min(observed_upper)),
        );
        if is_block_range_hard_cap_error(&detail) {
            self.observed_hard_cap = Some(
                self.observed_hard_cap
                    .map_or(observed_upper, |prev| prev.min(observed_upper)),
            );
        }
        self.clean_streak = 0;
        let halved = (self.chunk_size / 2).max(1);
        let narrower = if halved >= effective {
            (effective / 2).max(1)
        } else {
            halved
        };
        self.chunk_size = named.unwrap_or(narrower);
        Ok(detail)
    }
}

/// Role of a dispatched block window in [`LogScanScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowKind {
    /// Regular range window (eligible for JSON-RPC array batching when multiple are queued).
    Normal,
    /// Unbatched multi-step upward chunk-size discovery ladder probe.
    LadderProbe,
    /// Single unbatched cap-refinement probe.
    CapProbe,
    /// Unbatched downward chunk-size discovery probe inside a failed initial window.
    DownwardProbe,
    /// Unbatched lookahead canary checking whether a Window-0 failure is a local dense burst.
    CanaryProbe,
}

/// Disjoint inclusive block range tracked by [`LogScanScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockWindow {
    pub(crate) from: u64,
    pub(crate) to: u64,
    pub(crate) retries: u8,
    /// Replies in which some nodes refused the range and others were throttled, at a width that is
    /// known to work.
    pub(crate) mixed_refusals: u8,
    pub(crate) kind: WindowKind,
}

impl BlockWindow {
    pub(crate) const fn new(from: u64, to: u64, kind: WindowKind) -> Self {
        Self {
            from,
            to,
            retries: 0,
            mixed_refusals: 0,
            kind,
        }
    }

    pub(crate) const fn span(self) -> u64 {
        self.to.saturating_sub(self.from).saturating_add(1)
    }
}

/// Whether JSON-RPC array batching is currently permitted for the active chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BatchSupport {
    Enabled,
    Disabled,
}

/// Whether a completed HTTP work unit encountered any error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnitErrorFlag {
    Clean,
    HadError,
}

/// A unit of HTTP work dispatched by [`LogScanScheduler`]: either 1 single `eth_getLogs` call or
/// a bounded JSON-RPC array batch of disjoint `Normal` windows.
#[derive(Debug)]
pub(crate) struct LogWorkUnit {
    pub(crate) windows: Vec<BlockWindow>,
}

impl LogWorkUnit {
    fn single(window: BlockWindow) -> Self {
        Self {
            windows: vec![window],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanPhase {
    InitialProbe,
    Steady,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapProbeState {
    Idle,
    /// Drain split retries while the first hard-cap midpoint sets the bulk width.
    InitialHardCap,
    /// Later refinements and density probes run alongside normal windows.
    Concurrent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogDensity {
    Sparse,
    Dense,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LimitCapKind {
    HardRangeCap,
    GenericOrDensity,
}

/// Tracks split children of a generic `-32005` failure so we can distinguish a true provider
/// block-range hard cap (sparse total logs across the failed span) from a dense log-count burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingCapEvidence {
    from: u64,
    to: u64,
    span: u64,
    covered_blocks: u64,
    observed_logs: u64,
}

/// Sans-IO dynamic work-queue + AIMD + batching scheduler for wide `eth_getLogs` scans.
///
/// Guarantees strict range conservation: at every instant,
/// `completed ⊔ in_flight ⊔ retry_queue ⊔ probe_queue ⊔ next_unassigned == [from_block, to_block]`.
#[derive(Debug)]
pub(crate) struct LogScanScheduler {
    to_block: u64,
    next_unassigned: Option<u64>,
    retry_queue: VecDeque<BlockWindow>,
    probe_queue: VecDeque<BlockWindow>,
    in_flight_units: usize,

    current_chunk: u64,
    max_chunk_size: u64,
    max_confirmed_span: u64,
    /// The widest span that was read, or exceeded, more than once.
    max_repeated_span: u64,
    max_observed_ok_logs: u64,
    soft_cap: Option<u64>,
    observed_hard_cap: Option<u64>,
    /// The last span above `observed_hard_cap` that was read since a range was last refused.
    unproven_span: Option<u64>,

    clean_streak: u32,
    sparse_streak: u32,
    cap_probe_cooldown: u32,
    dense_cap_probe_failures: u32,

    ladder_wave_inflight: usize,
    cap_probe_state: CapProbeState,
    downward_wave_inflight: usize,
    downward_wave_max_ok: u64,
    downward_wave_min_fail: Option<u64>,
    downward_wave_failed: Vec<BlockWindow>,
    downward_canary_succeeded: bool,

    active_concurrency: usize,
    max_concurrency: usize,
    concurrency_clean_streak: u32,

    active_batch_size: usize,
    max_batch_size: usize,
    batch_clean_streak: u32,
    batch_recovery_streak_target: u32,
    batch_backoff_armed: bool,
    incomplete_batch_retries_left: u8,

    phase: ScanPhase,
    pending_cap_evidence: Vec<PendingCapEvidence>,
}

impl LogScanScheduler {
    /// Maximum retries per individual window on transient 429 / timeout errors before failing closed.
    pub(crate) const MAX_WINDOW_RETRIES: u8 = 5;
    /// Maximum `mixed_refusals` of one window. Each repeat waits in the queue for refused calls,
    /// which allows a single call as many.
    const MAX_MIXED_REFUSALS: u8 = 32;
    const MAX_UPWARD_LADDER_PROBES: usize = 6;
    const MAX_DOWNWARD_DIVISOR_STEPS: u32 = 7;
    const MAX_CAP_EVIDENCE_ENTRIES: usize = 16;
    const SPARSE_RECOVERY_STREAK: u32 = 4;
    const CAP_REFINE_CLEAN_STREAK: u32 = 4;
    const INITIAL_BATCH_RECOVERY_STREAK: u32 = 4;
    const MAX_BATCH_RECOVERY_STREAK: u32 = 32;

    pub(crate) fn new(
        from_block: u64,
        to_block: u64,
        initial_chunk_size: u64,
        max_chunk_size: u64,
        max_concurrency: usize,
        max_batch_size: usize,
    ) -> Self {
        let ceiling = max_chunk_size.max(1);
        let start_chunk = initial_chunk_size.clamp(1, ceiling);
        let w0_end = from_block
            .saturating_add(start_chunk.saturating_sub(1))
            .min(to_block);
        let next_unassigned = w0_end.checked_add(1).filter(|&n| n <= to_block);
        let mut probe_queue = VecDeque::new();
        probe_queue.push_back(BlockWindow::new(from_block, w0_end, WindowKind::Normal));

        let conc = max_concurrency.max(1);
        let batch = max_batch_size.max(1);
        Self {
            to_block,
            next_unassigned,
            retry_queue: VecDeque::new(),
            probe_queue,
            in_flight_units: 0,
            current_chunk: start_chunk,
            max_chunk_size: ceiling,
            max_confirmed_span: 0,
            max_repeated_span: 0,
            max_observed_ok_logs: 0,
            soft_cap: None,
            observed_hard_cap: None,
            unproven_span: None,
            clean_streak: 0,
            sparse_streak: 0,
            cap_probe_cooldown: 8,
            dense_cap_probe_failures: 0,
            ladder_wave_inflight: 0,
            cap_probe_state: CapProbeState::Idle,
            downward_wave_inflight: 0,
            downward_wave_max_ok: 0,
            downward_wave_min_fail: None,
            downward_wave_failed: Vec::new(),
            downward_canary_succeeded: false,
            active_concurrency: conc,
            max_concurrency: conc,
            concurrency_clean_streak: 0,
            active_batch_size: batch,
            max_batch_size: batch,
            batch_clean_streak: 0,
            batch_recovery_streak_target: Self::INITIAL_BATCH_RECOVERY_STREAK,
            batch_backoff_armed: false,
            incomplete_batch_retries_left: 1,
            phase: ScanPhase::InitialProbe,
            pending_cap_evidence: Vec::new(),
        }
    }

    /// Start at the unread suffix. Preserve caller and provider range ceilings, but let
    /// the scheduler recover from a local density limit once the burst is behind it.
    pub(crate) fn from_cursor(
        cursor: AdaptiveRangeCursor,
        initial_limit: Option<String>,
        max_concurrency: usize,
        max_batch_size: usize,
    ) -> Result<Self, RpcError> {
        let ceiling = cursor
            .max_chunk_size()
            .min(cursor.observed_hard_cap().unwrap_or(u64::MAX));
        let mut scheduler = Self::new(
            cursor.next_start(),
            cursor.to_block(),
            cursor.current_chunk_size(),
            ceiling,
            max_concurrency,
            max_batch_size,
        );
        if let Some(detail) = initial_limit
            && let Some(initial) = scheduler.probe_queue.pop_front()
        {
            scheduler.on_window_limit_exceeded(initial, detail)?;
        }
        Ok(scheduler)
    }

    pub(crate) fn is_done(&self) -> bool {
        self.in_flight_units == 0
            && self.probe_queue.is_empty()
            && self.retry_queue.is_empty()
            && self.next_unassigned.is_none()
    }

    pub(crate) const fn effective_ceiling(&self) -> u64 {
        let mut ceiling = self.max_chunk_size;
        if let Some(cap) = self.soft_cap
            && cap < ceiling
        {
            ceiling = cap;
        }
        if let Some(cap) = self.observed_hard_cap
            && cap < ceiling
        {
            ceiling = cap;
        }
        if ceiling == 0 { 1 } else { ceiling }
    }

    fn bulk_chunk_width(&self) -> u64 {
        let ceiling = self.effective_ceiling();
        let confirmed = if self.max_confirmed_span > 0 {
            self.current_chunk.min(self.max_confirmed_span)
        } else {
            self.current_chunk
        };
        confirmed.min(ceiling).max(1)
    }

    fn remaining_unassigned_blocks(&self) -> u64 {
        self.next_unassigned.map_or(0, |start| {
            self.to_block.saturating_sub(start).saturating_add(1)
        })
    }

    fn take_unassigned(&mut self, span: u64, kind: WindowKind) -> Option<BlockWindow> {
        let start = self.next_unassigned?;
        let end = start
            .saturating_add(span.max(1).saturating_sub(1))
            .min(self.to_block);
        self.next_unassigned = end.checked_add(1).filter(|&n| n <= self.to_block);
        Some(BlockWindow::new(start, end, kind))
    }

    fn effective_batch_cap(&self, sample_span: u64, batch_support: BatchSupport) -> usize {
        if matches!(batch_support, BatchSupport::Disabled) {
            return 1;
        }
        let span_cap = if sample_span <= 2_000 {
            self.max_batch_size
        } else if sample_span <= 10_000 {
            self.max_batch_size.min(8)
        } else {
            self.max_batch_size.min(4)
        };
        self.active_batch_size.min(span_cap).max(1)
    }

    /// Pops the next HTTP work unit (single window or bounded JSON-RPC array batch) respecting
    /// active concurrency, probe priority, and tail-latency-aware batch sizing.
    pub(crate) fn next_work_unit(&mut self, batch_support: BatchSupport) -> Option<LogWorkUnit> {
        if self.in_flight_units >= self.active_concurrency {
            return None;
        }

        if let Some(probe) = self.probe_queue.pop_front() {
            self.in_flight_units = self.in_flight_units.saturating_add(1);
            return Some(LogWorkUnit::single(probe));
        }

        if matches!(self.phase, ScanPhase::InitialProbe) {
            return None;
        }

        // Defense-in-depth: if all probes, retries, and in-flight units have drained, any
        // remaining evidence entries cannot receive further updates and must not block progress.
        if self.in_flight_units == 0
            && self.probe_queue.is_empty()
            && self.retry_queue.is_empty()
            && !self.pending_cap_evidence.is_empty()
        {
            self.pending_cap_evidence.clear();
        }

        let can_pull_new = self.ladder_wave_inflight == 0
            && self.cap_probe_state != CapProbeState::InitialHardCap
            && self.pending_cap_evidence.is_empty()
            && self.next_unassigned.is_some();
        if self.retry_queue.is_empty() && !can_pull_new {
            return None;
        }

        let bulk_chunk = self.bulk_chunk_width();
        let sample_span = self.retry_queue.front().map_or(bulk_chunk, |w| w.span());
        let batch_cap = self.effective_batch_cap(sample_span, batch_support);
        let free_slots = self
            .active_concurrency
            .saturating_sub(self.in_flight_units)
            .max(1);

        let rem_blocks = self.remaining_unassigned_blocks();
        let est_new_windows =
            usize::try_from(rem_blocks.div_ceil(bulk_chunk)).unwrap_or(usize::MAX);
        let est_total_windows = self.retry_queue.len().saturating_add(est_new_windows);
        // Distribute queued windows across idle concurrency slots only near the true scan tail
        // (when total remaining windows fit comfortably across slots), while packing full batches
        // during mid-scan retries so we minimize HTTP POSTs without tail serialization drag.
        let target_batch = est_total_windows.div_ceil(free_slots).clamp(1, batch_cap);

        let mut windows = Vec::with_capacity(target_batch);
        while windows.len() < target_batch {
            if let Some(w) = self.retry_queue.pop_front() {
                windows.push(w);
            } else if can_pull_new {
                if let Some(w) = self.take_unassigned(bulk_chunk, WindowKind::Normal) {
                    windows.push(w);
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        if windows.is_empty() {
            return None;
        }
        self.in_flight_units = self.in_flight_units.saturating_add(1);
        Some(LogWorkUnit { windows })
    }

    pub(crate) const fn on_unit_finished(&mut self, unit_had_error: UnitErrorFlag) {
        self.in_flight_units = self.in_flight_units.saturating_sub(1);
        if matches!(unit_had_error, UnitErrorFlag::Clean) {
            self.concurrency_clean_streak = self.concurrency_clean_streak.saturating_add(1);
            if self.active_concurrency < self.max_concurrency && self.concurrency_clean_streak >= 2
            {
                self.active_concurrency = self.active_concurrency.saturating_add(1);
                self.concurrency_clean_streak = 0;
            }
            self.batch_backoff_armed = true;
            self.batch_clean_streak = self.batch_clean_streak.saturating_add(1);
            if self.active_batch_size < self.max_batch_size
                && self.batch_clean_streak >= self.batch_recovery_streak_target
            {
                self.active_batch_size = self.active_batch_size.saturating_add(1);
                self.batch_clean_streak = 0;
            }
        }
    }

    pub(crate) fn on_window_ok(&mut self, window: BlockWindow, log_count: usize) {
        let span = window.span();
        let logs_u64 = u64::try_from(log_count).unwrap_or(u64::MAX);
        self.max_observed_ok_logs = self.max_observed_ok_logs.max(logs_u64);
        // A refused width can work now and then, because eRPC splits the range for a node with a
        // narrow limit. So it takes two such windows without a refusal in between, and the narrower
        // one counts.
        let is_above_hard_cap = self.observed_hard_cap.is_some_and(|hc| hc < span);
        let proven = if is_above_hard_cap && span > self.max_confirmed_span {
            let earlier = self.unproven_span.replace(span);
            earlier.map_or(0, |earlier| earlier.min(span))
        } else {
            span
        };
        self.max_repeated_span = self
            .max_repeated_span
            .max(proven.min(self.max_confirmed_span));
        self.max_confirmed_span = self.max_confirmed_span.max(proven);
        if self.soft_cap.is_some_and(|sc| sc < proven) {
            self.soft_cap = None;
        }
        if self.observed_hard_cap.is_some_and(|hc| hc < proven) {
            self.observed_hard_cap = None;
        }
        self.record_cap_evidence(window.from, window.to, log_count);

        if matches!(self.phase, ScanPhase::InitialProbe) {
            self.handle_initial_probe_ok(window, log_count);
            return;
        }

        let density = classify_response_density(span, log_count);
        let sparse = matches!(density, LogDensity::Sparse);
        match window.kind {
            WindowKind::LadderProbe => {
                self.ladder_wave_inflight = self.ladder_wave_inflight.saturating_sub(1);
                let ceiling = self.effective_ceiling();
                if span > self.current_chunk {
                    self.current_chunk = span.min(ceiling).max(1);
                }
                self.dense_cap_probe_failures = 0;
                self.clean_streak = 0;
                if sparse {
                    self.sparse_streak = self.sparse_streak.saturating_add(1);
                } else {
                    self.sparse_streak = 0;
                }
                if self.ladder_wave_inflight == 0
                    && sparse
                    && self.current_chunk < ceiling
                    && self.observed_hard_cap.is_none()
                    && self.soft_cap.is_none()
                    && self.remaining_unassigned_blocks() >= self.current_chunk.saturating_mul(2)
                {
                    self.schedule_upward_ladder();
                }
            }
            WindowKind::CapProbe => {
                self.cap_probe_state = CapProbeState::Idle;
                let ceiling = self.effective_ceiling();
                if span > self.current_chunk {
                    self.current_chunk = span.min(ceiling).max(1);
                }
                self.dense_cap_probe_failures = 0;
                self.clean_streak = 0;
                if sparse {
                    self.sparse_streak = self.sparse_streak.saturating_add(1);
                    if self.observed_hard_cap.is_none()
                        && self.soft_cap.is_some()
                        && self.pending_cap_evidence.is_empty()
                        && self.ladder_wave_inflight == 0
                    {
                        self.soft_cap = None;
                        self.cap_probe_cooldown = 8;
                        if self.current_chunk < self.max_chunk_size
                            && self.remaining_unassigned_blocks()
                                >= self.current_chunk.saturating_mul(2)
                        {
                            self.schedule_upward_ladder();
                        }
                    }
                } else {
                    self.sparse_streak = 0;
                }
            }
            WindowKind::Normal | WindowKind::DownwardProbe | WindowKind::CanaryProbe => {
                self.handle_steady_normal_ok(density);
            }
        }
    }

    fn handle_initial_probe_ok(&mut self, window: BlockWindow, log_count: usize) {
        let span = window.span();
        let sparse = matches!(
            classify_response_density(span, log_count),
            LogDensity::Sparse
        );
        if self.downward_wave_inflight > 0 {
            self.downward_wave_inflight = self.downward_wave_inflight.saturating_sub(1);
            match window.kind {
                WindowKind::CanaryProbe => {
                    if sparse {
                        self.downward_canary_succeeded = true;
                    }
                }
                _ => {
                    self.downward_wave_max_ok = self.downward_wave_max_ok.max(span);
                }
            }
            if self.downward_wave_inflight == 0 {
                self.finalize_downward_wave();
            }
            return;
        }

        // Window 0 succeeded cleanly on its first attempt.
        self.phase = ScanPhase::Steady;
        let ceiling = self.effective_ceiling();
        if sparse
            && self.current_chunk < ceiling
            && self.remaining_unassigned_blocks() >= self.current_chunk.saturating_mul(2)
        {
            self.schedule_upward_ladder();
        }
    }

    fn handle_steady_normal_ok(&mut self, density: LogDensity) {
        self.clean_streak = self.clean_streak.saturating_add(1);
        if matches!(density, LogDensity::Sparse) {
            self.sparse_streak = self.sparse_streak.saturating_add(1);
        } else {
            self.sparse_streak = 0;
        }

        if self.ladder_wave_inflight > 0 {
            return;
        }

        // If a prior density-induced `soft_cap` throttled us and all pending split-evidence checks
        // have settled without proving a hard block-range cap, release `soft_cap` once we are
        // solidly back in a sparse region and ramp up via an upward ladder.
        if self.observed_hard_cap.is_none()
            && self.soft_cap.is_some()
            && self.pending_cap_evidence.is_empty()
            && self.sparse_streak >= Self::SPARSE_RECOVERY_STREAK
        {
            self.soft_cap = None;
            self.dense_cap_probe_failures = 0;
            self.cap_probe_cooldown = 8;
            self.clean_streak = 0;
            if self.current_chunk < self.max_chunk_size
                && self.remaining_unassigned_blocks() >= self.current_chunk.saturating_mul(2)
            {
                self.schedule_upward_ladder();
                return;
            }
        }

        if self.cap_probe_state != CapProbeState::Idle {
            return;
        }

        let ceiling = self.effective_ceiling();
        // If no cap has ever been observed and we are still below `max_chunk_size` on sparse logs,
        // launch a fast upward ladder wave.
        if self.observed_hard_cap.is_none()
            && self.soft_cap.is_none()
            && self.current_chunk < ceiling
            && self.sparse_streak >= Self::SPARSE_RECOVERY_STREAK
            && self.remaining_unassigned_blocks() >= self.current_chunk.saturating_mul(2)
        {
            self.clean_streak = 0;
            self.schedule_upward_ladder();
            return;
        }

        // Refine beneath a proven hard block-range cap via ONE unbatched binary-search `CapProbe`
        // so bulk windows NEVER overshoot `max_confirmed_span` en masse, stopping once within ~6%
        // of the ceiling or when the scan is already near completion.
        let gap = ceiling.saturating_sub(self.current_chunk);
        let tolerance = (self.current_chunk / 16).max(1);
        if self.observed_hard_cap.is_some()
            && self.pending_cap_evidence.is_empty()
            && gap > tolerance
            && self.clean_streak >= Self::CAP_REFINE_CLEAN_STREAK
            && self.remaining_unassigned_blocks() >= ceiling.saturating_mul(16)
        {
            let probe_span = self.current_chunk.saturating_add(gap / 2).min(ceiling);
            if probe_span > self.current_chunk
                && let Some(probe) = self.take_unassigned(probe_span, WindowKind::CapProbe)
            {
                self.probe_queue.push_back(probe);
                self.cap_probe_state = CapProbeState::Concurrent;
                self.clean_streak = 0;
                return;
            }
        }

        // Rare probe above `soft_cap` while still in a non-sparse region with no hard cap proven
        // yet (exponentially backed off so uniform dense ranges do not thrash).
        if self.observed_hard_cap.is_none()
            && self.pending_cap_evidence.is_empty()
            && let Some(sc) = self.soft_cap
            && self.current_chunk >= sc
            && sc < self.max_chunk_size
            && self.dense_cap_probe_failures < 2
            && self.clean_streak >= self.cap_probe_cooldown
        {
            let probe_span = sc.saturating_add((sc / 4).max(1)).min(self.max_chunk_size);
            if self.remaining_unassigned_blocks() >= probe_span.saturating_mul(8)
                && let Some(probe) = self.take_unassigned(probe_span, WindowKind::CapProbe)
            {
                self.probe_queue.push_back(probe);
                self.cap_probe_state = CapProbeState::Concurrent;
                self.clean_streak = 0;
                self.cap_probe_cooldown = self.cap_probe_cooldown.saturating_mul(4).min(256);
            }
        }
    }

    pub(crate) fn on_window_limit_exceeded(
        &mut self,
        window: BlockWindow,
        detail: String,
    ) -> Result<(), RpcError> {
        let span = window.span();
        if span <= 1 {
            return Err(RpcError::ChunkLimitExhausted {
                block: window.from,
                detail,
            });
        }

        let named = named_smaller_width(&detail, span);
        let upper = named.unwrap_or_else(|| span.saturating_sub(1)).max(1);
        let cap_kind = if is_block_range_hard_cap_error(&detail) {
            self.tighten_hard_cap(upper);
            LimitCapKind::HardRangeCap
        } else {
            LimitCapKind::GenericOrDensity
        };

        // Probes that are already looking for the width of the first window finish their wave.
        if let Some(width) = named
            && self.downward_wave_inflight == 0
        {
            if matches!(self.phase, ScanPhase::InitialProbe) {
                self.try_named_width(window, width);
            } else {
                self.continue_at_named_width(window);
            }
            return Ok(());
        }

        if matches!(self.phase, ScanPhase::InitialProbe) {
            self.handle_initial_probe_limit(window, cap_kind);
            return Ok(());
        }

        match window.kind {
            WindowKind::LadderProbe | WindowKind::CapProbe => {
                if matches!(window.kind, WindowKind::LadderProbe) {
                    self.ladder_wave_inflight = self.ladder_wave_inflight.saturating_sub(1);
                } else {
                    self.cap_probe_state = CapProbeState::Idle;
                    if matches!(cap_kind, LimitCapKind::GenericOrDensity) {
                        self.dense_cap_probe_failures =
                            self.dense_cap_probe_failures.saturating_add(1);
                    }
                }
                // Only promote generic `-32005` failures to `observed_hard_cap` once split-child
                // evidence proves the failed span returned sparse logs (not a local dense pocket).
                if matches!(cap_kind, LimitCapKind::GenericOrDensity) {
                    if span > self.max_confirmed_span {
                        self.tighten_soft_cap(upper);
                        self.track_cap_evidence(window);
                    }
                } else {
                    self.tighten_soft_cap(upper);
                }
                let ceiling = self.effective_ceiling();
                self.current_chunk = self.current_chunk.min(ceiling).max(1);
                // Slice directly using the already-confirmed safe chunk width so a failed 50k
                // probe never causes cascading 25k -> 12.5k -> 6.25k -> 3.125k retries!
                let safe_step = self
                    .max_confirmed_span
                    .max(self.current_chunk)
                    .min(span / 2)
                    .min(ceiling)
                    .max(1);
                self.push_sliced_retry(window.from, window.to, safe_step);
            }
            WindowKind::Normal | WindowKind::DownwardProbe | WindowKind::CanaryProbe => {
                self.sparse_streak = 0;
                self.clean_streak = 0;
                if matches!(cap_kind, LimitCapKind::HardRangeCap) {
                    let ceiling = self.effective_ceiling();
                    self.current_chunk = (span / 2).min(ceiling).max(1);
                } else if self.max_confirmed_span < span {
                    // Only tighten global chunk when `span` exceeds any previously confirmed span;
                    // otherwise this `-32005` is a local dense sub-window isolated to `window`.
                    self.tighten_soft_cap(upper);
                    self.track_cap_evidence(window);
                    self.current_chunk = (span / 2).min(self.effective_ceiling()).max(1);
                }
                let queued = self.retry_queue.len();
                self.push_halved_retry(window);
                if matches!(cap_kind, LimitCapKind::HardRangeCap) {
                    self.retry_first(queued);
                }
            }
        }
        Ok(())
    }

    /// Starts the scan at the width that the refusal named, with a single request. If that is
    /// refused as well, the search for a width goes on in these blocks only. Asking for all blocks
    /// at a width that never worked could cost thousands of requests.
    fn try_named_width(&mut self, window: BlockWindow, width: u64) {
        let rest = window.from.saturating_add(width);
        self.probe_queue.push_back(BlockWindow::new(
            window.from,
            rest.saturating_sub(1),
            WindowKind::DownwardProbe,
        ));
        self.downward_wave_inflight = 1;
        self.downward_wave_max_ok = 0;
        self.downward_wave_min_fail = Some(window.span());
        self.downward_wave_failed = vec![BlockWindow::new(rest, window.to, WindowKind::Normal)];
        self.downward_canary_succeeded = false;
    }

    /// Reads the refused window again at the width that the refusal named, which is the ceiling by
    /// now, instead of searching for it.
    fn continue_at_named_width(&mut self, window: BlockWindow) {
        match window.kind {
            WindowKind::LadderProbe => {
                self.ladder_wave_inflight = self.ladder_wave_inflight.saturating_sub(1);
            }
            WindowKind::CapProbe => self.cap_probe_state = CapProbeState::Idle,
            WindowKind::Normal | WindowKind::DownwardProbe | WindowKind::CanaryProbe => {}
        }
        self.phase = ScanPhase::Steady;
        self.clean_streak = 0;
        self.sparse_streak = 0;
        self.current_chunk = self.effective_ceiling();
        let queued = self.retry_queue.len();
        self.push_sliced_retry(window.from, window.to, self.current_chunk);
        self.retry_first(queued);
    }

    /// Moves the windows behind the first `queued` ones to the front. If a node refuses every range
    /// from now on, one block is reached soon, and not only after all other windows were halved.
    fn retry_first(&mut self, queued: usize) {
        self.retry_queue.rotate_left(queued);
    }

    /// Whether a window of this width or a wider one has been read in this scan.
    pub(crate) const fn has_read_width(&self, span: u64) -> bool {
        self.max_confirmed_span >= span
    }

    /// Whether to ask for the same window again: always after a lost vote, and once if the gateway
    /// reports a refused range at a width that has worked, because it can lose a vote then too.
    pub(crate) fn should_repeat(&self, window: BlockWindow, detail: &str) -> bool {
        is_lost_vote(detail)
            || (window.retries == 0
                && self.has_read_width(window.span())
                && classify_range_refusal(detail) == Some(RangeRefusal::Unnamed))
    }

    /// Queues the same window again without slowing down the scan.
    pub(crate) fn repeat_window(
        &mut self,
        chain: Chain,
        mut window: BlockWindow,
        detail: String,
    ) -> Result<(), RpcError> {
        window.retries = window.retries.saturating_add(1);
        let is_lost = is_lost_vote(&detail);
        if window.retries > Self::MAX_WINDOW_RETRIES {
            return Err(RpcError::RpcCallFailed {
                chain,
                method: "eth_getLogs",
                detail,
            });
        }
        let queued = self.retry_queue.len();
        self.requeue_intact(window);
        if !is_lost {
            self.retry_first(queued);
        }
        Ok(())
    }

    fn handle_initial_probe_limit(&mut self, window: BlockWindow, cap_kind: LimitCapKind) {
        let span = window.span();
        let upper = span.saturating_sub(1).max(1);
        if self.downward_wave_inflight > 0 {
            self.downward_wave_inflight = self.downward_wave_inflight.saturating_sub(1);
            if matches!(window.kind, WindowKind::DownwardProbe) {
                self.downward_wave_min_fail = Some(
                    self.downward_wave_min_fail
                        .map_or(span, |prev| prev.min(span)),
                );
            }
            self.downward_wave_failed.push(window);
            if self.downward_wave_inflight == 0 {
                self.finalize_downward_wave();
            }
            return;
        }

        // Window 0 failed `-32005`: launch a disjoint downward geometric probe wave inside
        // `[window.from, window.to]` (plus one lookahead canary when not an explicit hard range
        // cap) so we locate the exact working granularity AND distinguish local dense starts from
        // global provider caps in 1 single RTT!
        self.tighten_soft_cap(upper);
        let is_generic = matches!(cap_kind, LimitCapKind::GenericOrDensity);
        if is_generic {
            self.track_cap_evidence(window);
        }
        let mut wave_count = self.queue_downward_probes(window);
        if is_generic && let Some(canary) = self.take_unassigned(span, WindowKind::CanaryProbe) {
            self.probe_queue.push_back(canary);
            wave_count = wave_count.saturating_add(1);
        }
        self.downward_wave_inflight = wave_count;
        self.downward_wave_max_ok = 0;
        self.downward_wave_min_fail = Some(span);
        self.downward_wave_failed.clear();
        self.downward_canary_succeeded = false;
    }

    fn queue_downward_probes(&mut self, window: BlockWindow) -> usize {
        let probes = build_downward_probe_partition(
            window.from,
            window.to,
            Self::MAX_DOWNWARD_DIVISOR_STEPS,
        );
        let count = probes.len();
        self.probe_queue.extend(probes);
        count
    }

    fn finalize_downward_wave(&mut self) {
        let mut failed = std::mem::take(&mut self.downward_wave_failed);
        if self.downward_wave_max_ok == 0 {
            // A range cap is the same everywhere, so look for a width that works in the narrowest
            // window only. Splitting all of them would cost thousands of requests if none does.
            let narrowest = failed
                .iter()
                .enumerate()
                .min_by_key(|(_, window)| window.span())
                .map(|(index, _)| index);
            if self.observed_hard_cap.is_some()
                && let Some(index) = narrowest
            {
                let window = failed.swap_remove(index);
                self.downward_wave_failed = failed;
                self.downward_wave_inflight = self.queue_downward_probes(window);
                return;
            }
            let min_fail = self.downward_wave_min_fail.unwrap_or(2);
            self.current_chunk = (min_fail / 2).max(1);
            for fw in failed {
                self.push_halved_retry(fw);
            }
            self.phase = ScanPhase::Steady;
            return;
        }

        let safe_step = self.downward_wave_max_ok.max(1);
        for fw in failed {
            self.push_sliced_retry(fw.from, fw.to, safe_step);
        }

        if self.downward_canary_succeeded && self.observed_hard_cap.is_none() {
            // Canary `[w0.to + 1 ..]` succeeded cleanly with sparse logs: Window 0 was a local
            // dense pocket! Recover global chunk immediately and ramp upward in parallel with
            // draining the local dense retry chunks.
            self.soft_cap = None;
            self.current_chunk = self.max_confirmed_span.min(self.max_chunk_size).max(1);
            self.phase = ScanPhase::Steady;
            if self.current_chunk < self.max_chunk_size
                && self.remaining_unassigned_blocks() >= self.current_chunk.saturating_mul(2)
            {
                self.schedule_upward_ladder();
            }
            return;
        }

        if let Some(min_fail) = self.downward_wave_min_fail {
            self.tighten_soft_cap(min_fail.saturating_sub(1).max(1));
        }
        self.current_chunk = safe_step.min(self.effective_ceiling()).max(1);
        self.phase = ScanPhase::Steady;

        // If the working size and failing size bracket a wide gap (e.g. `1_250` succeeded while
        // `2_500` failed under a `2_000` cap), schedule one unbatched midpoint `CapProbe` (`1_875`)
        // alongside the split retries. For a hard cap, wait for this result before carving
        // the entire unread tail into windows at the smaller, provisional width.
        if let Some(min_fail) = self.downward_wave_min_fail
            && min_fail > safe_step.saturating_add(safe_step / 4)
        {
            let mid = safe_step
                .saturating_add((min_fail.saturating_sub(safe_step)) / 2)
                .min(self.effective_ceiling());
            if mid > safe_step
                && self.remaining_unassigned_blocks() >= mid
                && let Some(probe) = self.take_unassigned(mid, WindowKind::CapProbe)
            {
                self.probe_queue.push_back(probe);
                self.cap_probe_state = if self.observed_hard_cap.is_some() {
                    CapProbeState::InitialHardCap
                } else {
                    CapProbeState::Concurrent
                };
            }
        }
    }

    fn schedule_upward_ladder(&mut self) {
        let ceiling = self.effective_ceiling();
        let mut width = self.current_chunk.saturating_mul(2).min(ceiling);
        if width <= self.current_chunk {
            return;
        }
        for _ in 0..Self::MAX_UPWARD_LADDER_PROBES {
            let Some(probe) = self.take_unassigned(width, WindowKind::LadderProbe) else {
                break;
            };
            self.probe_queue.push_back(probe);
            self.ladder_wave_inflight = self.ladder_wave_inflight.saturating_add(1);
            if width >= ceiling {
                break;
            }
            width = width.saturating_mul(2).min(ceiling);
        }
    }

    pub(crate) fn on_rate_limit(
        &mut self,
        chain: Chain,
        windows: Vec<BlockWindow>,
        detail: String,
    ) -> Result<u64, RpcError> {
        if self.active_batch_size > 1 {
            let effective_batch = if windows.len() >= 2 {
                self.active_batch_size.min(windows.len())
            } else {
                self.active_batch_size
            };
            self.active_batch_size = (effective_batch / 2).max(1);
            if self.batch_backoff_armed {
                self.batch_recovery_streak_target = self
                    .batch_recovery_streak_target
                    .saturating_mul(2)
                    .min(Self::MAX_BATCH_RECOVERY_STREAK);
                self.batch_backoff_armed = false;
            }
        }
        self.batch_clean_streak = 0;
        self.active_concurrency = (self.active_concurrency / 2).max(1);
        self.concurrency_clean_streak = 0;
        let mut max_retries = 0_u8;
        let is_mixed = is_block_range_hard_cap_error(&detail);
        for mut w in windows {
            let is_last = if is_mixed {
                w.mixed_refusals = w.mixed_refusals.saturating_add(1);
                w.mixed_refusals >= Self::MAX_MIXED_REFUSALS
            } else {
                w.retries = w.retries.saturating_add(1);
                w.retries > Self::MAX_WINDOW_RETRIES
            };
            if is_last {
                return Err(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getLogs",
                    detail,
                });
            }
            max_retries = max_retries.max(w.retries);
            self.requeue_intact(w);
        }
        let shift = u32::from(max_retries.saturating_sub(1)).min(4);
        Ok(200_u64.saturating_mul(1_u64 << shift).min(2_000))
    }

    pub(crate) fn on_transient_timeout(
        &mut self,
        chain: Chain,
        windows: Vec<BlockWindow>,
        detail: String,
    ) -> Result<u64, RpcError> {
        let was_batch = windows.len() >= 2;
        if was_batch {
            self.active_batch_size = (windows.len() / 2).max(1);
            self.batch_clean_streak = 0;
        }
        self.active_concurrency = (self.active_concurrency / 2).max(1);
        self.concurrency_clean_streak = 0;

        let mut max_retries = 0_u8;
        for mut w in windows {
            w.retries = w.retries.saturating_add(1);
            if w.retries > Self::MAX_WINDOW_RETRIES {
                return Err(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getLogs",
                    detail,
                });
            }
            max_retries = max_retries.max(w.retries);
            if !was_batch
                && w.retries >= 2
                && w.span() > 1
                && matches!(w.kind, WindowKind::Normal)
                && matches!(self.phase, ScanPhase::Steady)
            {
                self.push_halved_retry(w);
            } else {
                self.requeue_intact(w);
            }
        }
        let backoff_ms = u64::from(max_retries).saturating_mul(150).min(1_500);
        Ok(backoff_ms)
    }

    // The probe queue sends each window alone, preserving its kind and retry count.
    // A second omission in this scan goes through the usual unsupported-array path.
    pub(crate) fn retry_incomplete_batch(&mut self, windows: &[BlockWindow]) -> bool {
        if self.incomplete_batch_retries_left == 0 {
            return false;
        }
        self.incomplete_batch_retries_left -= 1;
        self.probe_queue.extend(windows);
        true
    }

    pub(crate) fn on_batch_unsupported(&mut self, windows: Vec<BlockWindow>) {
        self.active_batch_size = 1;
        self.batch_clean_streak = 0;
        for w in windows {
            self.requeue_intact(w);
        }
    }

    pub(crate) fn on_batch_payload_limit(&mut self, windows: Vec<BlockWindow>) {
        self.active_batch_size = (windows.len() / 2).max(1);
        self.batch_clean_streak = 0;
        for w in windows {
            self.requeue_intact(w);
        }
    }

    fn requeue_intact(&mut self, window: BlockWindow) {
        if matches!(self.phase, ScanPhase::InitialProbe)
            || !matches!(window.kind, WindowKind::Normal)
        {
            self.probe_queue.push_front(window);
        } else {
            self.retry_queue.push_back(window);
        }
    }

    fn push_halved_retry(&mut self, window: BlockWindow) {
        let mid = window
            .from
            .saturating_add(window.to.saturating_sub(window.from) / 2);
        self.retry_queue
            .push_back(BlockWindow::new(window.from, mid, WindowKind::Normal));
        if let Some(right_start) = mid.checked_add(1)
            && right_start <= window.to
        {
            self.retry_queue.push_back(BlockWindow::new(
                right_start,
                window.to,
                WindowKind::Normal,
            ));
        }
    }

    fn push_sliced_retry(&mut self, from: u64, to: u64, step: u64) {
        let width = step.max(1);
        let mut cur = from;
        while cur <= to {
            let end = cur.saturating_add(width.saturating_sub(1)).min(to);
            self.retry_queue
                .push_back(BlockWindow::new(cur, end, WindowKind::Normal));
            let Some(next) = end.checked_add(1) else {
                break;
            };
            cur = next;
        }
    }

    fn tighten_soft_cap(&mut self, upper: u64) {
        let clamped = upper.max(1);
        self.soft_cap = Some(self.soft_cap.map_or(clamped, |prev| prev.min(clamped)));
    }

    fn tighten_hard_cap(&mut self, upper: u64) {
        let clamped = upper.max(1);
        self.observed_hard_cap = Some(
            self.observed_hard_cap
                .map_or(clamped, |prev| prev.min(clamped)),
        );
        self.tighten_soft_cap(clamped);
        self.unproven_span = None;
        if self.max_confirmed_span > clamped {
            self.max_confirmed_span = self.max_repeated_span;
        }
    }

    fn track_cap_evidence(&mut self, window: BlockWindow) {
        let span = window.span();
        if span <= self.max_confirmed_span
            || self.pending_cap_evidence.len() >= Self::MAX_CAP_EVIDENCE_ENTRIES
        {
            return;
        }
        self.pending_cap_evidence.push(PendingCapEvidence {
            from: window.from,
            to: window.to,
            span,
            covered_blocks: 0,
            observed_logs: 0,
        });
    }

    fn record_cap_evidence(&mut self, from: u64, to: u64, log_count: usize) {
        if self.pending_cap_evidence.is_empty() {
            return;
        }
        let span = to.saturating_sub(from).saturating_add(1);
        let logs = u64::try_from(log_count).unwrap_or(u64::MAX);
        let max_confirmed = self.max_confirmed_span;
        let half_max_ok_logs = self.max_observed_ok_logs / 2;
        let mut newly_proven_hard_cap: Option<u64> = None;

        self.pending_cap_evidence.retain_mut(|ev| {
            // If a larger or equal span has already succeeded elsewhere, this failure cannot be a
            // global provider block-range hard cap.
            if ev.span <= max_confirmed {
                return false;
            }
            if from >= ev.from && to <= ev.to {
                ev.covered_blocks = ev.covered_blocks.saturating_add(span);
                ev.observed_logs = ev.observed_logs.saturating_add(logs);
                if ev.covered_blocks >= ev.span {
                    // Only promote to `observed_hard_cap` when the complete disjoint split cover
                    // returned strictly fewer logs than any density limit (<= 16 logs, or <= half
                    // of a previously succeeded single-response log count).
                    if ev.observed_logs <= 16 || ev.observed_logs <= half_max_ok_logs {
                        let cap = ev.span.saturating_sub(1).max(1);
                        newly_proven_hard_cap =
                            Some(newly_proven_hard_cap.map_or(cap, |p| p.min(cap)));
                    }
                    return false;
                }
            }
            true
        });

        if let Some(cap) = newly_proven_hard_cap {
            self.tighten_hard_cap(cap);
            self.current_chunk = self.current_chunk.min(self.effective_ceiling()).max(1);
        }
    }

    #[cfg(test)]
    pub(crate) const fn observed_hard_cap(&self) -> Option<u64> {
        self.observed_hard_cap
    }
}

fn classify_response_density(span: u64, log_count: usize) -> LogDensity {
    let logs = u64::try_from(log_count).unwrap_or(u64::MAX);
    if logs == 0 || logs.saturating_mul(16) < span {
        LogDensity::Sparse
    } else {
        LogDensity::Dense
    }
}

/// Partitions `[from, to]` into disjoint geometrically increasing probes (`span/128`, `span/64`,
/// ..., `span/2`) plus any leftover tail so every single block in `[from, to]` is covered once.
fn build_downward_probe_partition(from: u64, to: u64, max_steps: u32) -> Vec<BlockWindow> {
    let total = to.saturating_sub(from).saturating_add(1);
    let mut widths = Vec::new();
    let mut divisor = 1_u64 << max_steps.min(10);
    let mut used = 0_u64;
    while divisor >= 2 {
        let w = total / divisor;
        if w >= 1 && used.saturating_add(w) <= total {
            widths.push(w);
            used = used.saturating_add(w);
        }
        divisor /= 2;
    }
    let mut out = Vec::with_capacity(widths.len().saturating_add(1));
    let mut cur = from;
    for w in widths {
        let end = cur.saturating_add(w.saturating_sub(1)).min(to);
        out.push(BlockWindow::new(cur, end, WindowKind::DownwardProbe));
        let Some(next) = end.checked_add(1) else {
            return out;
        };
        cur = next;
        if cur > to {
            return out;
        }
    }
    if cur <= to {
        out.push(BlockWindow::new(cur, to, WindowKind::DownwardProbe));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        AdaptiveRangeCursor, BatchSupport, LogScanScheduler, RangeRefusal, UnitErrorFlag,
        build_downward_probe_partition, classify_range_refusal, is_block_range_hard_cap_error,
        is_log_limit_error, is_log_rate_limit_error, is_log_transient_timeout_error, is_lost_vote,
        named_smaller_width,
    };

    #[test]
    fn erpc_range_refusal_is_a_hard_cap_whatever_digits_it_carries() {
        let refusal = |message: &str, details: &str| {
            format!(
                "server returned an error response: error code -32012: {message}, data: \
                 {{\"message\":\"{message}\",\"details\":{{{details}}}}}"
            )
        };
        // 42900 contains "429", which elsewhere means throttling.
        for span in [40_000, 42_900, 50_000] {
            let detail = refusal(
                "getLogs request exceeded max allowed range",
                &format!("\"requestRange\":{span},\"maxAllowedRange\":30000"),
            );
            assert!(is_log_limit_error(&detail), "{detail}");
            assert!(is_block_range_hard_cap_error(&detail), "{detail}");
            assert!(!is_log_rate_limit_error(&detail), "{detail}");
            assert!(!is_log_transient_timeout_error(&detail), "{detail}");
        }
        // A throttled reply that only mentions the refusal still backs off.
        for code in ["429: throttled", "-32005: rate-limit exceeded"] {
            let detail = format!(
                "error code {code}, data: {{\"code\":\"ErrGetLogsExceededMaxAllowedRange\",\
                 \"message\":\"getLogs request exceeded max allowed range\"}}"
            );
            assert!(is_log_rate_limit_error(&detail), "{detail}");
            assert!(!is_log_limit_error(&detail), "{detail}");
        }
        // Digits of a block number are no status, wherever they stand in it.
        for block in ["42900111", "20429111", "20111429"] {
            let detail = format!("block not found for eth_getLogs, blockNumber\":{block}");
            assert!(!is_log_rate_limit_error(&detail), "{detail}");
        }
        // Nor are digits of an answer's hash.
        assert!(!is_log_rate_limit_error(
            "not enough agreement: [node-a = 9dc429ab]"
        ));
        for detail in ["HTTP error 429 with body: slow down", "status=429", "429"] {
            assert!(is_log_rate_limit_error(detail), "{detail}");
        }
        // The code alone says nothing: a smaller range cures none of these.
        for other in [
            "getLogs request exceeded max allowed addresses",
            "getLogs request exceeded max allowed topics",
            "request exceeded max allowed addresses: 5001 filters",
            "credits limited to 6000/sec",
        ] {
            let detail = refusal(other, "");
            assert!(!is_log_limit_error(&detail), "{detail}");
        }
    }

    /// The gateway's reply if too few nodes agreed, with its label per node.
    fn no_agreement(code: &str, labels: &[&str]) -> String {
        let participants: Vec<String> = labels
            .iter()
            .map(|label| {
                if label.starts_with("Err") {
                    format!(
                        "{{\"upstream\":\"node\",\"resultHash\":\"error:generic\",\
                         \"errorSummary\":\"{label}\"}}"
                    )
                } else {
                    format!("{{\"upstream\":\"node\",\"resultHash\":\"{label}\"}}")
                }
            })
            .collect();
        format!(
            "server returned an error response: error code -32603: not enough agreement among \
             responses, data: {{\"code\":\"{code}\",\"message\":\"not enough agreement among \
             responses\",\"details\":{{\"participants\":[{}]}}}}",
            participants.join(",")
        )
    }

    const TOO_LARGE: &str = "ErrUpstreamRequest/ErrEndpointRequestTooLarge";
    const UNSUPPORTED: &str = "ErrUpstreamRequest/ErrEndpointUnsupported";
    const PRUNED: &str = "ErrUpstreamBlockUnavailable";
    // Hash of an empty answer in eRPC 0.5.0. It contains "429".
    const EMPTY_ANSWER: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn range_refusals_of_public_nodes_name_the_accepted_width() {
        // Replies as they were received on 2026-12-29.
        for (detail, width) in [
            (
                "server returned an error response: error code -32602: range 19999 exceeds limit \
                 of 10000",
                10_000,
            ),
            // The refused width may contain "429" or "413".
            (
                "server returned an error response: error code -32602: range 42999 exceeds limit \
                 of 10000, data: null",
                10_000,
            ),
            (
                "server returned an error response: error code 35: ranges over 100 blocks are not \
                 supported on free plan",
                100,
            ),
            (
                "server returned an error response: error code -32001: Block range too large: \
                 maximum allowed is 50 blocks on your current plan. Upgrade your subscription at \
                 https://nodies.app/pricing for larger ranges.",
                50,
            ),
            (
                "server returned an error response: error code -32614: eth_getLogs is limited to a \
                 10,000 range",
                10_000,
            ),
            (
                "server returned an error response: error code -32012: getLogs request exceeded \
                 max allowed range, data: {\"code\":\"ErrGetLogsExceededMaxAllowedRange\",\
                 \"details\":{\"maxAllowedRange\":30000,\"requestRange\":42900}}",
                30_000,
            ),
        ] {
            assert_eq!(
                classify_range_refusal(detail),
                Some(RangeRefusal::Named(width)),
                "{detail}"
            );
            assert!(is_log_limit_error(detail), "{detail}");
            assert!(is_block_range_hard_cap_error(detail), "{detail}");
            assert!(!is_log_rate_limit_error(detail), "{detail}");
            assert_eq!(named_smaller_width(detail, width + 1), Some(width));
            // A node that refuses the width it named leaves no hint.
            assert_eq!(named_smaller_width(detail, width), None);
        }
    }

    #[test]
    fn numbers_of_other_limits_are_not_read_as_a_block_width() {
        for detail in [
            "query returned more than 10000 results",
            "error code -32005: range 5000 exceeds limit of 10000 results",
            "range 5000 exceeds limit of 100/sec",
            "daily request count exceeds limit of 10000",
            "429 Too Many Requests: limited to 100 requests",
            "ranges over 0 blocks are not supported",
            "ranges over 99999999999999999999999 blocks are not supported",
            "Block range too large",
            "eth_getLogs is limited to a 100 requests",
            "range 19999 exceeds limit of 10.000",
            "range 19999 exceeds limit of 1.5 million",
            // Too narrow to be believed.
            "range 19999 exceeds limit of 1",
            "ranges over 9 blocks are not supported",
            "header not found: 0x4290000000000000000000000000000000000000000000000000000000000413",
        ] {
            assert_eq!(named_smaller_width(detail, u64::MAX), None, "{detail}");
        }
    }

    #[test]
    fn nodes_that_refuse_differently_are_a_range_refusal_without_a_width() {
        for code in ["ErrConsensusDispute", "ErrConsensusLowParticipants"] {
            for labels in [
                vec![UNSUPPORTED, TOO_LARGE, EMPTY_ANSWER],
                vec![PRUNED, UNSUPPORTED, EMPTY_ANSWER],
                vec![PRUNED, TOO_LARGE, UNSUPPORTED],
            ] {
                let detail = no_agreement(code, &labels);
                assert!(is_log_limit_error(&detail), "{detail}");
                assert!(is_block_range_hard_cap_error(&detail), "{detail}");
                assert!(!is_log_rate_limit_error(&detail), "{detail}");
                assert_eq!(named_smaller_width(&detail, u64::MAX), None, "{detail}");
            }
            // Asking for fewer blocks helps neither against a node without old blocks nor against
            // nodes that answer differently.
            for labels in [
                vec![PRUNED, "4f53cda1"],
                vec!["4f53cda1", "aa11", "bb22"],
                vec![PRUNED, "ErrUpstreamRequest/ErrEndpointTransportFailure"],
            ] {
                let detail = no_agreement(code, &labels);
                assert!(!is_log_limit_error(&detail), "{detail}");
                assert!(!is_block_range_hard_cap_error(&detail), "{detail}");
            }
        }
    }

    #[test]
    fn a_throttled_node_among_refusing_ones_backs_off_first() {
        for throttled in [
            "ErrUpstreamRequest/ErrEndpointCapacityExceeded",
            "ErrUpstreamRateLimitRuleExceeded: upstream-level rate limit rule exceeded",
        ] {
            let detail = no_agreement("ErrConsensusDispute", &[TOO_LARGE, throttled, "4f53cda1"]);
            assert!(is_log_rate_limit_error(&detail), "{detail}");
            assert!(!is_log_limit_error(&detail), "{detail}");
            // The scan narrows the range if this width has not worked yet.
            assert!(is_block_range_hard_cap_error(&detail), "{detail}");
        }
    }

    #[test]
    fn only_a_missing_answer_counts_as_a_lost_vote() {
        let low = "ErrConsensusLowParticipants";
        // "429" in the hash of a good answer is no throttling.
        for labels in [vec![EMPTY_ANSWER], vec![PRUNED], vec!["4f53cda1", PRUNED]] {
            assert!(is_lost_vote(&no_agreement(low, &labels)), "{labels:?}");
        }
        for (code, labels) in [
            ("ErrConsensusDispute", vec!["4f53cda1", "aa11", "bb22"]),
            (low, vec![TOO_LARGE, "4f53cda1"]),
            (
                low,
                vec!["ErrUpstreamRequest/ErrEndpointCapacityExceeded", "4f53cda1"],
            ),
        ] {
            assert!(!is_lost_vote(&no_agreement(code, &labels)), "{labels:?}");
        }
        let repeated = format!(
            "{}; repeated: error code -32603: all upstream attempts failed",
            no_agreement(low, &[PRUNED])
        );
        assert!(!is_lost_vote(&repeated));
        // One node's own failure, passed on by the gateway.
        let passed_on = |message: &str, cause: &str| {
            format!(
                "server returned an error response: error code -32603: {message}, data: \
                 {{\"code\":\"ErrUpstreamRequest\",\"cause\":{{\"code\":\"{cause}\"}}}}"
            )
        };
        let reset = "Post \"\": read tcp 127.0.0.1:1->127.0.0.1:2: read: connection reset by peer";
        assert!(is_lost_vote(&passed_on(
            reset,
            "ErrEndpointTransportFailure"
        )));
        // These nodes did answer.
        for (message, cause) in [
            ("request limit reached", "ErrEndpointCapacityExceeded"),
            ("not supported", "ErrEndpointUnsupported"),
            ("missing trie node", "ErrEndpointMissingData"),
            ("internal error", "ErrEndpointServerSideException"),
        ] {
            assert!(!is_lost_vote(&passed_on(message, cause)), "{cause}");
        }
        let dispute = no_agreement(
            "ErrConsensusDispute",
            &[
                "aa11",
                "bb22",
                "ErrUpstreamRequest/ErrEndpointTransportFailure",
            ],
        );
        assert!(!is_lost_vote(&dispute));
    }

    #[test]
    fn a_refusal_at_a_width_that_worked_is_repeated_once_before_narrowing() {
        let detail = no_agreement("ErrConsensusLowParticipants", &[TOO_LARGE, "4f53cda1"]);
        let next_window = |scheduler: &mut LogScanScheduler| {
            let unit = scheduler.next_work_unit(BatchSupport::Enabled).unwrap();
            *unit.windows.first().unwrap()
        };
        let mut scheduler = LogScanScheduler::new(1, 1_000, 100, 100, 1, 1);
        let first = next_window(&mut scheduler);
        assert!(!scheduler.should_repeat(first, &detail), "not read yet");
        scheduler.on_window_ok(first, 0);
        scheduler.on_unit_finished(UnitErrorFlag::Clean);

        let window = next_window(&mut scheduler);
        assert!(scheduler.should_repeat(window, &detail));
        scheduler
            .repeat_window(hpm_domain::Chain::Base, window, detail.clone())
            .unwrap();
        scheduler.on_unit_finished(UnitErrorFlag::HadError);
        let again = next_window(&mut scheduler);
        assert_eq!((again.from, again.to), (window.from, window.to));
        assert!(!scheduler.should_repeat(again, &detail));
    }

    #[test]
    fn a_named_width_is_used_at_once_and_halved_if_it_is_refused_too() {
        let refusal = |span: u64| format!("range {} exceeds limit of 10000", span - 1);
        let mut cursor = AdaptiveRangeCursor::new(1, 1_000_000, 40_000).unwrap();
        cursor.on_limit_exceeded(refusal(40_000)).unwrap();
        assert_eq!(cursor.current_chunk_size(), 10_000);
        assert_eq!(cursor.observed_hard_cap(), Some(10_000));
        cursor.on_limit_exceeded(refusal(10_000)).unwrap();
        assert_eq!(cursor.current_chunk_size(), 5_000);
        assert_eq!(cursor.observed_hard_cap(), Some(9_999));

        let mut scheduler = LogScanScheduler::new(1, 1_000_000, 40_000, 50_000, 4, 8);
        let mut covered = Vec::new();
        let mut refused = 0;
        while let Some(unit) = scheduler.next_work_unit(BatchSupport::Enabled) {
            let mut flag = UnitErrorFlag::Clean;
            for window in unit.windows {
                if window.span() > 10_000 {
                    refused += 1;
                    flag = UnitErrorFlag::HadError;
                    scheduler
                        .on_window_limit_exceeded(window, refusal(window.span()))
                        .unwrap();
                } else {
                    covered.push((window.from, window.to));
                    scheduler.on_window_ok(window, 0);
                }
            }
            scheduler.on_unit_finished(flag);
        }
        assert!(scheduler.is_done());
        assert_eq!(refused, 1);
        assert_eq!(covered.len(), 100, "every window has the full width");
        covered.sort_unstable();
        let mut next = 1;
        for (from, to) in covered {
            assert_eq!(from, next);
            next = to + 1;
        }
        assert_eq!(next, 1_000_001);
    }

    #[test]
    fn downward_probe_partition_covers_range_exactly_once() {
        for (from, to) in [(0, 999), (100, 10_099), (50, 51), (1_000, 1_015)] {
            let parts = build_downward_probe_partition(from, to, 7);
            assert_ne!(parts.len(), 0);
            assert_eq!(parts.first().map(|w| w.from), Some(from));
            assert_eq!(parts.last().map(|w| w.to), Some(to));
            for pair in parts.windows(2) {
                let Some(a) = pair.first() else { continue };
                let Some(b) = pair.get(1) else { continue };
                assert!(a.from <= a.to);
                assert_eq!(a.to + 1, b.from, "gap or overlap between probes");
            }
        }
    }

    #[test]
    fn cursor_grows_geometrically_above_initial_when_unpinned() {
        let mut cur = AdaptiveRangeCursor::new(0, 1_000_000, 1_000).unwrap();
        assert_eq!(cur.current_chunk_size(), 1_000);
        assert_eq!(cur.max_chunk_size(), 50_000);
        for expected in [1_000_u64, 2_000, 4_000, 8_000, 16_000, 32_000, 50_000] {
            assert_eq!(cur.current_chunk_size(), expected);
            let (_, e1) = cur.next_window().unwrap();
            cur.on_success(e1);
            let (_, e2) = cur.next_window().unwrap();
            cur.on_success(e2);
        }
        assert_eq!(cur.current_chunk_size(), 50_000);
    }

    #[test]
    fn scheduler_recovers_from_dense_start_and_covers_all_blocks() {
        let mut sched = LogScanScheduler::new(0, 99_999, 1_000, 50_000, 16, 16);
        let mut covered: Vec<(u64, u64)> = Vec::new();
        let mut max_span_seen = 0_u64;

        while !sched.is_done() {
            let mut batch_units = Vec::new();
            while let Some(unit) = sched.next_work_unit(BatchSupport::Enabled) {
                batch_units.push(unit);
            }
            assert!(
                !batch_units.is_empty(),
                "scheduler stalled before completion"
            );
            for unit in batch_units {
                let mut had_err = UnitErrorFlag::Clean;
                for w in unit.windows {
                    if w.from < 1_000 && w.span() > 15 {
                        had_err = UnitErrorFlag::HadError;
                        sched
                            .on_window_limit_exceeded(
                                w,
                                "-32005 Log response size exceeded".to_owned(),
                            )
                            .unwrap();
                    } else {
                        let logs = if w.from < 1_000 {
                            usize::try_from(w.span() * 2).unwrap()
                        } else {
                            0
                        };
                        max_span_seen = max_span_seen.max(w.span());
                        covered.push((w.from, w.to));
                        sched.on_window_ok(w, logs);
                    }
                }
                sched.on_unit_finished(had_err);
            }
        }

        covered.sort_unstable_by_key(|&(from, _)| from);
        assert_eq!(covered.first().map(|&(f, _)| f), Some(0));
        assert_eq!(covered.last().map(|&(_, t)| t), Some(99_999));
        for pair in covered.windows(2) {
            let a = pair.first().unwrap();
            let b = pair.get(1).unwrap();
            assert_eq!(a.1 + 1, b.0, "range gap or overlap");
        }
        assert!(
            max_span_seen >= 32_000,
            "AIMD should recover to large sparse chunks, got max_span={max_span_seen}"
        );
    }

    #[test]
    fn hard_cap_midpoint_can_be_throttled_then_refused_without_losing_the_tail() {
        use super::WindowKind;
        use hpm_domain::Chain;

        // A four-block cap leaves a six-block midpoint between success at 4 and failure at 8.
        let mut sched = LogScanScheduler::new(0, 127, 16, 16, 16, 1);
        let mut attempts = 0;
        let mut covered = Vec::new();
        while !sched.is_done() {
            let mut wave = Vec::new();
            while let Some(unit) = sched.next_work_unit(BatchSupport::Disabled) {
                wave.extend(unit.windows);
            }
            assert!(!wave.is_empty(), "scheduler stalled after a cap probe");
            if wave.iter().any(|w| w.kind == WindowKind::CapProbe) {
                // Only the original split retries may run alongside this probe.
                assert!(wave.iter().all(|w| w.from <= 16));
                if attempts == 0 {
                    assert!(wave.iter().any(|w| w.from < 16));
                }
            }
            for w in wave {
                if w.kind == WindowKind::CapProbe {
                    assert_eq!((w.from, w.to, w.retries), (16, 21, attempts));
                    attempts += 1;
                    if attempts == 1 {
                        sched.on_unit_finished(UnitErrorFlag::HadError);
                        sched
                            .on_rate_limit(Chain::Base, vec![w], "429".to_owned())
                            .unwrap();
                        continue;
                    }
                }
                if w.span() > 4 {
                    sched
                        .on_window_limit_exceeded(w, "block range too large".to_owned())
                        .unwrap();
                    sched.on_unit_finished(UnitErrorFlag::HadError);
                } else {
                    covered.extend(w.from..=w.to);
                    sched.on_window_ok(w, 0);
                    sched.on_unit_finished(UnitErrorFlag::Clean);
                }
            }
        }
        assert_eq!(attempts, 2);
        covered.sort_unstable();
        assert_eq!(covered, (0..=127).collect::<Vec<_>>());
    }

    #[test]
    fn scheduler_converges_cleanly_under_hard_cap_without_thrashing() {
        let mut sched = LogScanScheduler::new(0, 1_299_999, 1_000, 50_000, 16, 16);
        let mut covered: Vec<(u64, u64)> = Vec::new();
        let mut limit_errors = 0_usize;

        while !sched.is_done() {
            let mut batch_units = Vec::new();
            while let Some(unit) = sched.next_work_unit(BatchSupport::Enabled) {
                batch_units.push(unit);
            }
            assert!(!batch_units.is_empty());
            for unit in batch_units {
                let mut had_err = UnitErrorFlag::Clean;
                for w in unit.windows {
                    if w.span() > 2_000 {
                        had_err = UnitErrorFlag::HadError;
                        limit_errors += 1;
                        sched
                            .on_window_limit_exceeded(
                                w,
                                "-32005 Log response size exceeded".to_owned(),
                            )
                            .unwrap();
                    } else {
                        covered.push((w.from, w.to));
                        sched.on_window_ok(w, 1);
                    }
                }
                sched.on_unit_finished(had_err);
            }
        }

        covered.sort_unstable_by_key(|&(from, _)| from);
        assert_eq!(covered.first().map(|&(f, _)| f), Some(0));
        assert_eq!(covered.last().map(|&(_, t)| t), Some(1_299_999));
        for pair in covered.windows(2) {
            let a = pair.first().unwrap();
            let b = pair.get(1).unwrap();
            assert_eq!(a.1 + 1, b.0, "range gap or overlap");
        }
        assert!(
            limit_errors <= 12,
            "expected minimal -32005 probes across 1.3M blocks, got {limit_errors}"
        );
        assert!(
            sched.observed_hard_cap().is_some(),
            "sparse split evidence must prove and lock observed_hard_cap"
        );
    }

    #[test]
    fn upward_probe_dense_pocket_does_not_lock_hard_cap_and_recovers_to_50k() {
        // Reproduces both `[1_000..63_000)` (multiple upward ladder probes hit a dense pocket)
        // and `[1_000..120_000)` (every upward ladder probe including 50k fails in the dense
        // pocket) across 1.3M blocks with a sparse `[0..1_000)` prefix and sparse tail.
        for dense_end_exclusive in [63_000_u64, 120_000_u64] {
            let mut sched = LogScanScheduler::new(0, 1_299_999, 1_000, 50_000, 16, 16);
            let mut covered: Vec<(u64, u64)> = Vec::new();
            let mut post_dense_max_span = 0_u64;
            let mut post_dense_windows = 0_usize;

            while !sched.is_done() {
                let mut batch_units = Vec::new();
                while let Some(unit) = sched.next_work_unit(BatchSupport::Enabled) {
                    batch_units.push(unit);
                }
                assert_ne!(batch_units.len(), 0, "scheduler stalled before completion");
                for unit in batch_units {
                    let mut had_err = UnitErrorFlag::Clean;
                    for w in unit.windows {
                        let dense_overlap = if w.from < dense_end_exclusive && w.to >= 1_000 {
                            let lo = w.from.max(1_000);
                            let hi = w.to.min(dense_end_exclusive - 1);
                            hi.saturating_sub(lo).saturating_add(1)
                        } else {
                            0
                        };
                        // 1 log per dense block, generic response-size cap = 2_000 logs (no
                        // block-range cap!).
                        if dense_overlap > 2_000 {
                            had_err = UnitErrorFlag::HadError;
                            sched
                                .on_window_limit_exceeded(
                                    w,
                                    "-32005 Log response size exceeded".to_owned(),
                                )
                                .unwrap();
                        } else {
                            let logs = usize::try_from(dense_overlap).unwrap();
                            if w.from >= dense_end_exclusive {
                                post_dense_max_span = post_dense_max_span.max(w.span());
                                post_dense_windows = post_dense_windows.saturating_add(1);
                            }
                            covered.push((w.from, w.to));
                            sched.on_window_ok(w, logs);
                        }
                    }
                    sched.on_unit_finished(had_err);
                }
            }

            covered.sort_unstable_by_key(|&(from, _)| from);
            assert_eq!(covered.first().map(|&(f, _)| f), Some(0));
            assert_eq!(covered.last().map(|&(_, t)| t), Some(1_299_999));
            for pair in covered.windows(2) {
                let a = pair.first().unwrap();
                let b = pair.get(1).unwrap();
                assert_eq!(a.1 + 1, b.0, "range gap or overlap");
            }
            assert_eq!(
                sched.observed_hard_cap(),
                None,
                "dense pocket [1_000..{dense_end_exclusive}) must NOT permanently set observed_hard_cap"
            );
            assert_eq!(
                post_dense_max_span, 50_000,
                "sparse tail after dense pocket [1_000..{dense_end_exclusive}) must recover to 50_000"
            );
            let max_expected_windows = if dense_end_exclusive <= 63_000 {
                35
            } else {
                280
            };
            assert!(
                post_dense_windows <= max_expected_windows,
                "sparse tail after [1_000..{dense_end_exclusive}) must recover to 50k chunks (<= {max_expected_windows} windows, not ~600 stuck at ~2k); saw {post_dense_windows} windows"
            );
        }
    }

    /// eRPC splits a range that is too wide for one of its nodes, so that such a request works now
    /// and then although the others refuse it.
    #[test]
    fn one_lucky_wide_window_does_not_undo_a_learned_limit() {
        use super::{BlockWindow, WindowKind};

        let wide = |from: u64| BlockWindow::new(from, from + 199, WindowKind::Normal);
        let refuse = |sched: &mut LogScanScheduler, from| {
            let detail = "block range too large".to_owned();
            sched.on_window_limit_exceeded(wide(from), detail).unwrap();
        };
        let mut sched = LogScanScheduler::new(0, 99_999, 100, 10_000, 4, 1);
        for _ in 0..2 {
            let unit = sched.next_work_unit(BatchSupport::Disabled).unwrap();
            for window in unit.windows {
                sched.on_window_ok(window, 50);
            }
        }
        // Read once before the first refusal.
        sched.on_window_ok(wide(1_000), 0);
        assert_eq!(sched.max_confirmed_span, 200);
        refuse(&mut sched, 2_000);
        assert_eq!(sched.max_confirmed_span, 100);

        // Each read is followed by a refusal.
        for from in [3_000, 5_000] {
            sched.on_window_ok(wide(from), 0);
            assert_eq!(sched.observed_hard_cap(), Some(199));
            refuse(&mut sched, from + 1_000);
            assert_eq!(sched.max_confirmed_span, 100);
        }

        // Two in a row: the limit is gone, and the narrower of them is known to work.
        sched.on_window_ok(BlockWindow::new(7_000, 7_399, WindowKind::Normal), 0);
        sched.on_window_ok(wide(8_000), 0);
        assert_eq!(sched.observed_hard_cap(), None);
        assert_eq!(sched.max_confirmed_span, 200);

        // Nodes can also refuse a width that works. It stays known, and one read is enough.
        sched.on_window_ok(wide(9_000), 0);
        refuse(&mut sched, 10_000);
        assert_eq!(sched.observed_hard_cap(), Some(199));
        assert_eq!(sched.max_confirmed_span, 200);
        sched.on_window_ok(wide(11_000), 0);
        assert_eq!(sched.observed_hard_cap(), None);
    }

    #[test]
    fn scheduler_rate_limit_halves_batch_size_and_recovers_without_exhausting_retries() {
        use hpm_domain::Chain;

        let mut sched = LogScanScheduler::new(0, 9_999, 10, 10, 16, 16);
        let mut covered: Vec<(u64, u64)> = Vec::new();
        let mut saw_oversized_429 = false;
        let mut max_ok_batch_after_429 = 0_usize;
        let mut max_retries_observed = 0_u8;

        while !sched.is_done() {
            let mut batch_units = Vec::new();
            while let Some(unit) = sched.next_work_unit(BatchSupport::Enabled) {
                batch_units.push(unit);
            }
            assert!(!batch_units.is_empty(), "scheduler stalled");
            for unit in batch_units {
                let batch_len = unit.windows.len();
                for w in &unit.windows {
                    max_retries_observed = max_retries_observed.max(w.retries);
                }
                if batch_len > 4 {
                    saw_oversized_429 = true;
                    sched.on_unit_finished(UnitErrorFlag::HadError);
                    sched
                        .on_rate_limit(
                            Chain::Base,
                            unit.windows,
                            "429 Too Many Requests: compute units per second limit exceeded"
                                .to_owned(),
                        )
                        .expect("429 batch halving must never exhaust MAX_WINDOW_RETRIES");
                } else {
                    if saw_oversized_429 {
                        max_ok_batch_after_429 = max_ok_batch_after_429.max(batch_len);
                    }
                    for w in unit.windows {
                        covered.push((w.from, w.to));
                        sched.on_window_ok(w, 1);
                    }
                    sched.on_unit_finished(UnitErrorFlag::Clean);
                }
            }
        }

        covered.sort_unstable_by_key(|&(from, _)| from);
        assert_eq!(covered.first().map(|&(f, _)| f), Some(0));
        assert_eq!(covered.last().map(|&(_, t)| t), Some(9_999));
        for pair in covered.windows(2) {
            let a = pair.first().unwrap();
            let b = pair.get(1).unwrap();
            assert_eq!(a.1 + 1, b.0, "range gap or overlap after 429 recovery");
        }
        assert!(saw_oversized_429, "test must trigger >4 batch 429 path");
        assert!(
            (2..=4).contains(&max_ok_batch_after_429),
            "active_batch_size must gently recover back up into 2..=4 on clean streaks, got {max_ok_batch_after_429}"
        );
        assert!(
            max_retries_observed < LogScanScheduler::MAX_WINDOW_RETRIES,
            "expected low retry count well below MAX_WINDOW_RETRIES, observed {max_retries_observed}"
        );
    }
}
