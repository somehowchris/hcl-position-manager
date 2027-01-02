//! The one admission gate for every chain write on the harness's node (ADR-003 amendment 1,
//! design §11.4).
//!
//! Every supported writer takes its turn here: the transactions the harness submits, every
//! [`crate::ChainClock`] move, and the runtime broadcasts of a scenario driver, which must hold
//! the harness's [`WritePermit`] (the loopback gateway the harness hands out refuses
//! `eth_sendRawTransaction` otherwise). One writer at a time, none while a clock advance is
//! showing its gate after the move, and none at all once an advance was abandoned.
//!
//! A turn is not over when its writer stops waiting: every transaction submitted is recorded
//! before it leaves, and stays unsettled until its receipt is seen. The next writer's admission,
//! [`WritePermit::release`] and [`crate::EphemeralAnvilHarness::finish`] first wait for every
//! unsettled transaction's receipt; one that never shows (within [`SETTLE_TIMEOUT`]) retires the
//! node, because it could still land in any later block, inside a clock advance included.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use serde_json::Value;
use tokio::sync::{Mutex, MutexGuard, Notify};
use tokio::task::JoinHandle;

use crate::clock::ClockRefusal;
use crate::error::ForkProofError;
use crate::link::{LinkError, NodeLink, NodeMethod, Retirement, is_error_reply};
use crate::node::PollBackoff;

/// How long a submitted transaction may take to show its receipt before the node is retired.
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum interval (ms) between receipt polls for an unsettled transaction.
const SETTLE_POLL_CAP_MS: u64 = 25;

/// Maximum interval between receipt polls for an unsettled transaction.
const SETTLE_POLL: Duration = Duration::from_millis(SETTLE_POLL_CAP_MS);

/// Maximum number of unsettled transactions polled concurrently during [`ChainWrites::settle`].
///
/// Bounded to stay well below loopback ephemeral-port and file-descriptor limits while eliminating
/// the N-round-trip serial receipt waterfall when multiple transactions are unsettled.
const SETTLE_CONCURRENCY: usize = 16;

/// Snapshot of pending unsettled transactions preserving first-seen submission order.
enum UnsettledBatch {
    Empty,
    One(B256),
    Many(Vec<B256>),
}

/// Terminal failure for polling a single unsettled transaction.
enum TxSettleFailure {
    Link(LinkError),
    TimedOut,
}

/// Outcome of polling a single unsettled transaction.
enum TxSettleOutcome {
    Settled,
    Failed(TxSettleFailure),
}

/// In-flight transaction settlement future tagged with its submission-order index.
struct ActiveSettle<Fut> {
    idx: usize,
    tx_hash: B256,
    fut: Pin<Box<Fut>>,
}

/// Polls `batch` with up to `limit` concurrent futures while preserving exact submission-order
/// failure precedence. Active futures are pruned in-place with order-preserving `retain_mut`
/// (never `swap_remove`-behind-cursor).
async fn run_bounded_settle<F, Fut, OnSettled>(
    batch: Vec<B256>,
    limit: usize,
    mut make_fut: F,
    on_settled: OnSettled,
) -> Result<(), (B256, TxSettleFailure)>
where
    F: FnMut(B256) -> Fut + Send,
    Fut: Future<Output = TxSettleOutcome> + Send,
    OnSettled: Fn(B256) + Send + Sync,
{
    let limit = limit.max(1);
    let mut pending = batch.into_iter().enumerate();
    let mut active: Vec<ActiveSettle<Fut>> = Vec::with_capacity(limit);
    let mut earliest_err: Option<(usize, B256, TxSettleFailure)> = None;

    std::future::poll_fn(|cx| {
        let mut poll_from: usize = 0;
        loop {
            if earliest_err.is_none() {
                while active.len() < limit {
                    let Some((idx, tx_hash)) = pending.next() else {
                        break;
                    };
                    active.push(ActiveSettle {
                        idx,
                        tx_hash,
                        fut: Box::pin(make_fut(tx_hash)),
                    });
                }
            }

            let mut pos: usize = 0;
            active.retain_mut(|entry| {
                let cur_pos = pos;
                pos = pos.saturating_add(1);
                if let Some((best_idx, _, _)) = &earliest_err
                    && entry.idx > *best_idx
                {
                    return false;
                }
                if cur_pos < poll_from {
                    return true;
                }
                match entry.fut.as_mut().poll(cx) {
                    Poll::Pending => true,
                    Poll::Ready(outcome) => {
                        match outcome {
                            TxSettleOutcome::Settled => {
                                on_settled(entry.tx_hash);
                            }
                            TxSettleOutcome::Failed(failure) => {
                                let replace = earliest_err
                                    .as_ref()
                                    .is_none_or(|(best_idx, _, _)| entry.idx < *best_idx);
                                if replace {
                                    earliest_err = Some((entry.idx, entry.tx_hash, failure));
                                }
                            }
                        }
                        false
                    }
                }
            });

            if let Some((best_idx, _, _)) = &earliest_err {
                let cutoff = *best_idx;
                active.retain(|entry| entry.idx < cutoff);
            }

            if active.is_empty() {
                if let Some((_, tx_hash, failure)) = earliest_err.take() {
                    return Poll::Ready(Err((tx_hash, failure)));
                }
                if pending.len() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            if earliest_err.is_none() && pending.len() > 0 && active.len() < limit {
                poll_from = active.len();
                continue;
            }

            return Poll::Pending;
        }
    })
    .await
}

/// A clock write whose RPCs have started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClockWrite {
    Advance { gate: &'static str, secs: u64 },
    Mine { blocks: u64 },
}

/// Where the clock stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    /// Writes take turns.
    #[default]
    Open,
    /// A clock write is in flight or awaiting its final evidence.
    Writing(ClockWrite),
    /// A clock write stopped before confirmation and the node is frozen.
    Abandoned(ClockWrite),
}

impl Phase {
    /// Refuses a write while an advance is in progress or after one was abandoned.
    const fn require_open(self) -> Result<(), ClockRefusal> {
        match self {
            Self::Open | Self::Writing(ClockWrite::Mine { .. }) => Ok(()),
            Self::Writing(ClockWrite::Advance { gate, secs }) => {
                Err(ClockRefusal::AdvanceInProgress { gate, secs })
            }
            Self::Abandoned(ClockWrite::Advance { gate, secs }) => {
                Err(ClockRefusal::Unconfirmed { gate, secs })
            }
            Self::Abandoned(ClockWrite::Mine { blocks }) => {
                Err(ClockRefusal::MineUnconfirmed { blocks })
            }
        }
    }
}

/// Inline threshold below which [`UnsettledQueue`] scans its small contiguous slice directly
/// with zero hash-table allocation.
const UNSETTLED_INLINE_CAP: usize = 8;

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn hash_b256(hash: B256) -> u64 {
    let (chunks, _) = hash.as_slice().as_chunks::<8>();
    if let [c0, c1, c2, c3] = chunks {
        let w0 = u64::from_le_bytes(*c0);
        let w1 = u64::from_le_bytes(*c1);
        let w2 = u64::from_le_bytes(*c2);
        let w3 = u64::from_le_bytes(*c3);
        mix64(w0 ^ w1.rotate_left(13) ^ w2.rotate_left(29) ^ w3.rotate_left(47))
    } else {
        0
    }
}

#[inline]
fn slot_from_hash(hash: u64, mask: usize) -> usize {
    let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
    usize::try_from(hash & mask_u64).unwrap_or(0)
}

/// First-seen submission-order queue of unique unsettled transaction hashes with `O(1)` lookup,
/// insertion, and removal.
///
/// Small queues (`<= UNSETTLED_INLINE_CAP`) scan `entries` directly with zero index allocation;
/// larger queues maintain a power-of-two flat open-addressed index (`0` = empty, `idx + 1` =
/// index into `entries`) with backward-shift deletion and amortized in-place compaction.
#[derive(Debug, Default)]
struct UnsettledQueue {
    entries: Vec<Option<B256>>,
    head: usize,
    live_len: usize,
    buckets: Vec<usize>,
}

impl UnsettledQueue {
    fn insert_bucket(buckets: &mut [usize], tx_hash: B256, idx_plus_one: usize) {
        let cap = buckets.len();
        if cap == 0 {
            return;
        }
        let mask = cap.saturating_sub(1);
        let mut slot = slot_from_hash(hash_b256(tx_hash), mask);
        for _ in 0..cap {
            if let Some(bucket) = buckets.get_mut(slot)
                && *bucket == 0
            {
                *bucket = idx_plus_one;
                return;
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    fn rebuild_buckets(&mut self) {
        if self.live_len <= UNSETTLED_INLINE_CAP {
            self.buckets.clear();
            return;
        }
        let target_cap = self
            .live_len
            .saturating_mul(2)
            .max(32)
            .checked_next_power_of_two()
            .unwrap_or(32);
        self.buckets.clear();
        self.buckets.resize(target_cap, 0);
        for (offset, entry) in self
            .entries
            .get(self.head..)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            if let Some(tx_hash) = *entry {
                let entry_idx = self.head.saturating_add(offset);
                Self::insert_bucket(&mut self.buckets, tx_hash, entry_idx.saturating_add(1));
            }
        }
    }

    fn advance_head(&mut self) {
        while matches!(self.entries.get(self.head), Some(None)) {
            self.head = self.head.saturating_add(1);
        }
    }

    fn compact(&mut self) {
        let mut write = 0usize;
        for read in self.head..self.entries.len() {
            if let Some(Some(tx_hash)) = self.entries.get(read).copied() {
                if let Some(dst) = self.entries.get_mut(write) {
                    *dst = Some(tx_hash);
                }
                write = write.saturating_add(1);
            }
        }
        self.entries.truncate(write);
        self.head = 0;
        self.rebuild_buckets();
    }

    fn contains(&self, tx_hash: B256) -> bool {
        if self.live_len == 0 {
            return false;
        }
        if self.buckets.is_empty() {
            return self
                .entries
                .get(self.head..)
                .unwrap_or_default()
                .iter()
                .flatten()
                .any(|&h| h == tx_hash);
        }
        let cap = self.buckets.len();
        let mask = cap.saturating_sub(1);
        let mut slot = slot_from_hash(hash_b256(tx_hash), mask);
        for _ in 0..cap {
            let Some(&occ) = self.buckets.get(slot) else {
                return false;
            };
            if occ == 0 {
                return false;
            }
            if self.entries.get(occ.saturating_sub(1)).copied().flatten() == Some(tx_hash) {
                return true;
            }
            slot = slot.wrapping_add(1) & mask;
        }
        false
    }

    /// Inserts `tx_hash` if not already present, preserving first-seen submission order.
    /// Returns `true` if newly inserted or `false` if already tracked.
    fn insert_unique(&mut self, tx_hash: B256) -> bool {
        if self.buckets.is_empty() {
            if self
                .entries
                .get(self.head..)
                .unwrap_or_default()
                .iter()
                .flatten()
                .any(|&h| h == tx_hash)
            {
                return false;
            }
            self.entries.push(Some(tx_hash));
            self.live_len = self.live_len.saturating_add(1);
            if self.live_len > UNSETTLED_INLINE_CAP {
                self.rebuild_buckets();
            }
            return true;
        }

        let cap = self.buckets.len();
        let mask = cap.saturating_sub(1);
        let mut slot = slot_from_hash(hash_b256(tx_hash), mask);
        for _ in 0..cap {
            let Some(&occ) = self.buckets.get(slot) else {
                break;
            };
            if occ == 0 {
                let entry_idx = self.entries.len();
                self.entries.push(Some(tx_hash));
                self.live_len = self.live_len.saturating_add(1);
                if self.live_len.saturating_mul(2) >= self.buckets.len() {
                    self.rebuild_buckets();
                } else if let Some(bucket) = self.buckets.get_mut(slot) {
                    *bucket = entry_idx.saturating_add(1);
                }
                return true;
            }
            if self.entries.get(occ.saturating_sub(1)).copied().flatten() == Some(tx_hash) {
                return false;
            }
            slot = slot.wrapping_add(1) & mask;
        }
        self.rebuild_buckets();
        self.insert_unique(tx_hash)
    }

    /// Removes `tx_hash` if present. Returns `true` if an entry was removed.
    fn remove(&mut self, tx_hash: B256) -> bool {
        if self.live_len == 0 {
            return false;
        }
        let removed_idx = if self.buckets.is_empty() {
            let mut found: Option<usize> = None;
            for (offset, entry) in self
                .entries
                .get(self.head..)
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                if *entry == Some(tx_hash) {
                    found = Some(self.head.saturating_add(offset));
                    break;
                }
            }
            found
        } else {
            Self::remove_from_buckets(&self.entries, &mut self.buckets, tx_hash)
        };
        let Some(entry_idx) = removed_idx else {
            return false;
        };
        if let Some(slot) = self.entries.get_mut(entry_idx) {
            *slot = None;
        }
        self.live_len = self.live_len.saturating_sub(1);
        if self.live_len == 0 {
            self.entries.clear();
            self.head = 0;
            self.buckets.clear();
            return true;
        }
        self.advance_head();
        if self.entries.len() >= 64 && self.live_len.saturating_mul(2) <= self.entries.len() {
            self.compact();
        }
        true
    }

    fn remove_from_buckets(
        entries: &[Option<B256>],
        buckets: &mut [usize],
        tx_hash: B256,
    ) -> Option<usize> {
        let cap = buckets.len();
        if cap == 0 {
            return None;
        }
        let mask = cap.saturating_sub(1);
        let mut slot = slot_from_hash(hash_b256(tx_hash), mask);
        let mut found: Option<(usize, usize)> = None;
        for _ in 0..cap {
            let &occ = buckets.get(slot)?;
            if occ == 0 {
                return None;
            }
            let entry_idx = occ.saturating_sub(1);
            if entries.get(entry_idx).copied().flatten() == Some(tx_hash) {
                found = Some((slot, entry_idx));
                break;
            }
            slot = slot.wrapping_add(1) & mask;
        }
        let (mut hole, removed_entry_idx) = found?;

        // Knuth Algorithm R backward-shift deletion preserves linear-probe chains with zero tombstones.
        let mut cur = hole.wrapping_add(1) & mask;
        for _ in 0..cap {
            let Some(&occ) = buckets.get(cur) else {
                break;
            };
            if occ == 0 {
                break;
            }
            let entry_idx = occ.saturating_sub(1);
            if let Some(key) = entries.get(entry_idx).copied().flatten() {
                let ideal = slot_from_hash(hash_b256(key), mask);
                let dist_hole = hole.wrapping_sub(ideal) & mask;
                let dist_cur = cur.wrapping_sub(ideal) & mask;
                if dist_hole < dist_cur {
                    if let Some(dst) = buckets.get_mut(hole) {
                        *dst = occ;
                    }
                    hole = cur;
                }
            }
            cur = cur.wrapping_add(1) & mask;
        }
        if let Some(dst) = buckets.get_mut(hole) {
            *dst = 0;
        }
        Some(removed_entry_idx)
    }

    fn snapshot(&self) -> UnsettledBatch {
        match self.live_len {
            0 => UnsettledBatch::Empty,
            1 => self
                .entries
                .get(self.head..)
                .unwrap_or_default()
                .iter()
                .flatten()
                .next()
                .copied()
                .map_or(UnsettledBatch::Empty, UnsettledBatch::One),
            n => {
                let mut batch = Vec::with_capacity(n);
                for &tx_hash in self
                    .entries
                    .get(self.head..)
                    .unwrap_or_default()
                    .iter()
                    .flatten()
                {
                    batch.push(tx_hash);
                }
                UnsettledBatch::Many(batch)
            }
        }
    }

    #[cfg(test)]
    fn to_vec(&self) -> Vec<B256> {
        let mut out = Vec::with_capacity(self.live_len);
        for &tx_hash in self
            .entries
            .get(self.head..)
            .unwrap_or_default()
            .iter()
            .flatten()
        {
            out.push(tx_hash);
        }
        out
    }
}

/// The gate's state.
#[derive(Debug)]
struct GateState {
    phase: Phase,
    /// A [`WritePermit`] is held.
    permit: bool,
    /// Transactions submitted whose receipt has not been seen yet.
    unsettled: UnsettledQueue,
    /// How long an unsettled transaction may take to show its receipt ([`SETTLE_TIMEOUT`]).
    settle_timeout: Duration,
}

impl Default for GateState {
    fn default() -> Self {
        Self {
            phase: Phase::Open,
            permit: false,
            unsettled: UnsettledQueue::default(),
            settle_timeout: SETTLE_TIMEOUT,
        }
    }
}

/// Why a write was refused at the gate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WriteRefusal {
    /// A scenario driver holds the write permit for its runtime broadcasts, so a harness write or
    /// a clock move would interleave with them (or, from the permit's own task, wait forever).
    #[error(
        "the write permit is held for runtime broadcasts; release it before the harness writes or the clock moves"
    )]
    PermitHeld,
    /// A client the harness handed out (a runtime's broadcaster) sent a transaction while no
    /// [`WritePermit`] was held.
    #[error(
        "eth_sendRawTransaction from a handed-out client needs the harness's write permit (EphemeralAnvilHarness::write_permit)"
    )]
    NoPermit,
    /// The original submission is still tracked under this hash.
    #[error("transaction {tx_hash} already has an unsettled submission")]
    AlreadyUnsettled {
        /// The transaction.
        tx_hash: B256,
    },
    /// A submitted transaction never showed its receipt; the node is retired.
    #[error(
        "transaction {tx_hash} was submitted but showed no receipt within {SETTLE_TIMEOUT:?}; the node is retired"
    )]
    Unsettled {
        /// The transaction.
        tx_hash: B256,
    },
}

/// The chain writes of one harness (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct ChainWrites {
    turn: Mutex<()>,
    state: parking_lot::Mutex<GateState>,
    settled_notify: Notify,
}

/// Sends the signed transaction `tx_hash` (`eth_sendRawTransaction` with `id` and `params`) on a
/// task of its own. It is recorded as unsettled before the task starts, and the task sends it to
/// the end even if its caller stops waiting, so a dropped caller never leaves a transaction in
/// flight that no writer waits for. A node that refuses it settles it at once.
pub(crate) fn submit(
    link: &Arc<NodeLink>,
    writes: &Arc<ChainWrites>,
    tx_hash: B256,
    id: Value,
    params: Value,
) -> JoinHandle<Result<Vec<u8>, LinkError>> {
    writes.submitted(tx_hash);
    send_recorded(link, writes, tx_hash, id, params)
}

/// [`submit`] for a transaction already recorded as unsettled (by
/// [`ChainWrites::admit_handed_out_send`], in the same step as its admission).
pub(crate) fn send_recorded(
    link: &Arc<NodeLink>,
    writes: &Arc<ChainWrites>,
    tx_hash: B256,
    id: Value,
    params: Value,
) -> JoinHandle<Result<Vec<u8>, LinkError>> {
    let (link, writes) = (Arc::clone(link), Arc::clone(writes));
    tokio::spawn(async move {
        let answer = link
            .forward(NodeMethod::SendRawTransaction, &id, params)
            .await;
        if answer.as_ref().is_ok_and(|body| is_error_reply(body)) {
            writes.settled(tx_hash);
        }
        answer
    })
}

impl ChainWrites {
    /// Shortens how long an unsettled transaction may take to settle.
    #[cfg(test)]
    pub(crate) fn settle_within(&self, timeout: Duration) {
        self.state.lock().settle_timeout = timeout;
    }

    /// Records a transaction as submitted, as a send that never reached the node would leave it.
    #[cfg(test)]
    pub(crate) fn record_submitted(&self, tx_hash: B256) {
        self.submitted(tx_hash);
    }

    fn phase(&self) -> Phase {
        self.state.lock().phase
    }

    /// Refuses every call once a clock write was abandoned.
    pub(crate) fn require_usable(&self) -> Result<(), ClockRefusal> {
        let phase = self.phase();
        if matches!(phase, Phase::Abandoned(_)) {
            phase.require_open()
        } else {
            Ok(())
        }
    }

    /// Refuses a write while an advance is in progress or after one was abandoned.
    fn require_open(&self) -> Result<(), ClockRefusal> {
        self.phase().require_open()
    }

    /// Refuses a harness write or clock move while a permit is held, an advance is in progress,
    /// or one was abandoned.
    fn require_harness_writable(&self) -> Result<(), ForkProofError> {
        self.require_open()?;
        if self.state.lock().permit {
            return Err(WriteRefusal::PermitHeld.into());
        }
        Ok(())
    }

    /// Waits for the harness's turn to write, then settles every transaction still unsettled.
    ///
    /// # Errors
    ///
    /// Returns [`WriteRefusal::PermitHeld`] while a permit is held,
    /// [`ClockRefusal::AdvanceInProgress`] while an advance has not shown its gate after the
    /// move, [`ClockRefusal::Unconfirmed`] once an advance was abandoned, and
    /// [`WriteRefusal::Unsettled`] when an earlier transaction never settles (the link is then
    /// retired; the caller freezes the node).
    pub(crate) async fn lock(&self, link: &NodeLink) -> Result<WriteTurn<'_>, ForkProofError> {
        self.require_harness_writable()?;
        let turn = self.turn.lock().await;
        self.require_harness_writable()?;
        self.settle(link).await?;
        Ok(WriteTurn { _held: turn })
    }

    /// Takes the turn for a scenario driver's runtime broadcasts.
    pub(crate) async fn permit(&self, link: &NodeLink) -> Result<WriteTurn<'_>, ForkProofError> {
        let turn = self.lock(link).await?;
        self.state.lock().permit = true;
        Ok(turn)
    }

    /// The permit was released.
    pub(crate) fn end_permit(&self) {
        self.state.lock().permit = false;
    }

    /// Admits `eth_sendRawTransaction` of `tx_hash` from a client the harness handed out: only
    /// under a held permit and while no advance is in progress or abandoned. The check and the
    /// record of the transaction as unsettled are one step under the state lock, so a permit
    /// released in between can never let the next writer start before this send settles.
    pub(crate) fn admit_handed_out_send(&self, tx_hash: B256) -> Result<(), ForkProofError> {
        let mut state = self.state.lock();
        state.phase.require_open()?;
        if !state.permit {
            return Err(WriteRefusal::NoPermit.into());
        }
        if !state.unsettled.insert_unique(tx_hash) {
            return Err(WriteRefusal::AlreadyUnsettled { tx_hash }.into());
        }
        Ok(())
    }

    /// Records `tx_hash` as submitted (before it is sent).
    fn submitted(&self, tx_hash: B256) {
        let _ = self.state.lock().unsettled.insert_unique(tx_hash);
    }

    /// `tx_hash` settled: its receipt was seen, or the node refused it.
    pub(crate) fn settled(&self, tx_hash: B256) {
        if self.state.lock().unsettled.remove(tx_hash) {
            self.settled_notify.notify_waiters();
        }
    }

    fn is_unsettled(&self, tx_hash: B256) -> bool {
        self.state.lock().unsettled.contains(tx_hash)
    }

    fn snapshot_unsettled(&self) -> UnsettledBatch {
        self.state.lock().unsettled.snapshot()
    }

    /// Resolves as soon as `tx_hash` is no longer in `unsettled`, without disturbing in-flight
    /// polls for unrelated transactions when another hash calls [`Self::settled`].
    async fn wait_until_settled(&self, tx_hash: B256) {
        loop {
            // Register the Notify waiter BEFORE checking `is_unsettled` so a concurrent
            // `settled(tx_hash)` from `send_recorded` cannot race between check and await!
            let notified = self.settled_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_unsettled(tx_hash) {
                return;
            }
            notified.await;
        }
    }

    /// Polls one unsettled transaction until its receipt appears, it is settled concurrently,
    /// the link fails, or `settle_timeout` elapses.
    async fn poll_one_tx(
        &self,
        link: &NodeLink,
        tx_hash: B256,
        settle_timeout: Duration,
    ) -> TxSettleOutcome {
        let started = Instant::now();
        let receipt = tokio::time::timeout(settle_timeout, async {
            let mut backoff = PollBackoff::new(1, SETTLE_POLL_CAP_MS);
            loop {
                if !self.is_unsettled(tx_hash) {
                    return Ok::<(), LinkError>(());
                }
                let receipt: Option<Value> = tokio::select! {
                    biased;
                    () = self.wait_until_settled(tx_hash) => {
                        return Ok::<(), LinkError>(());
                    }
                    res = link.request(NodeMethod::GetTransactionReceipt, (tx_hash,)) => res?,
                };
                if receipt.is_some() || !self.is_unsettled(tx_hash) {
                    return Ok::<(), LinkError>(());
                }
                let remaining = settle_timeout
                    .saturating_sub(started.elapsed())
                    .min(SETTLE_POLL);
                let delay = backoff.next_delay(remaining);
                tokio::select! {
                    biased;
                    () = self.wait_until_settled(tx_hash) => {
                        return Ok::<(), LinkError>(());
                    }
                    () = tokio::time::sleep(delay) => {}
                }
            }
        })
        .await;
        match receipt {
            Ok(Ok(())) => TxSettleOutcome::Settled,
            Ok(Err(err)) => {
                // Re-check once after a link error in case concurrent settlement raced
                // with `eth_getTransactionReceipt`.
                if self.is_unsettled(tx_hash) {
                    TxSettleOutcome::Failed(TxSettleFailure::Link(err))
                } else {
                    TxSettleOutcome::Settled
                }
            }
            Err(_) => {
                // Re-check once after timeout in case concurrent settlement beat retirement.
                if self.is_unsettled(tx_hash) {
                    TxSettleOutcome::Failed(TxSettleFailure::TimedOut)
                } else {
                    TxSettleOutcome::Settled
                }
            }
        }
    }

    fn handle_settle_failure(
        &self,
        tx_hash: B256,
        failure: TxSettleFailure,
        mut retire: impl FnMut(Retirement),
    ) -> Result<(), ForkProofError> {
        // Re-check once right before propagating or retiring in case concurrent settlement
        // (e.g. detached `send_recorded` observing a JSON-RPC refusal) completed while
        // waiting on earlier transactions in the wave.
        if !self.is_unsettled(tx_hash) {
            return Ok(());
        }
        match failure {
            TxSettleFailure::Link(err) => Err(err.into()),
            TxSettleFailure::TimedOut => {
                retire(Retirement::Unsettled { tx_hash });
                Err(WriteRefusal::Unsettled { tx_hash }.into())
            }
        }
    }

    async fn settle_with<PollFn, PollFut, RetireFn>(
        &self,
        mut poll_one: PollFn,
        mut retire: RetireFn,
    ) -> Result<(), ForkProofError>
    where
        PollFn: FnMut(B256) -> PollFut + Send,
        PollFut: Future<Output = TxSettleOutcome> + Send,
        RetireFn: FnMut(Retirement),
    {
        loop {
            match self.snapshot_unsettled() {
                UnsettledBatch::Empty => return Ok(()),
                UnsettledBatch::One(tx_hash) => match poll_one(tx_hash).await {
                    TxSettleOutcome::Settled => self.settled(tx_hash),
                    TxSettleOutcome::Failed(failure) => {
                        self.handle_settle_failure(tx_hash, failure, &mut retire)?;
                    }
                },
                UnsettledBatch::Many(batch) => {
                    if let Err((tx_hash, failure)) =
                        run_bounded_settle(batch, SETTLE_CONCURRENCY, &mut poll_one, |hash| {
                            self.settled(hash);
                        })
                        .await
                    {
                        self.handle_settle_failure(tx_hash, failure, &mut retire)?;
                    }
                }
            }
        }
    }

    /// Waits until every unsettled transaction shows its receipt or is settled concurrently (e.g.
    /// when detached [`send_recorded`] observes a JSON-RPC refusal from the node). One that does
    /// not settle within the settle timeout ([`SETTLE_TIMEOUT`]) retires the link.
    ///
    /// When multiple transactions are unsettled, receipt polling runs with bounded concurrency
    /// ([`SETTLE_CONCURRENCY`]) while preserving exact submission-order error and retirement
    /// precedence.
    pub(crate) async fn settle(&self, link: &NodeLink) -> Result<(), ForkProofError> {
        let settle_timeout = self.state.lock().settle_timeout;
        self.settle_with(
            |hash| self.poll_one_tx(link, hash, settle_timeout),
            |retirement| link.retire(retirement),
        )
        .await
    }

    /// Marks a clock write as started in the current turn.
    pub(crate) fn begin_clock_write(&self, _turn: &WriteTurn<'_>, write: ClockWrite) {
        self.state.lock().phase = Phase::Writing(write);
    }

    /// Confirms an advance's gate evidence or a standalone mine's new head.
    pub(crate) fn confirm(&self) {
        let mut state = self.state.lock();
        if matches!(state.phase, Phase::Writing(_)) {
            state.phase = Phase::Open;
        }
    }

    /// A started clock write stopped before confirmation. Returns the abandoned write.
    pub(crate) fn abandon(&self) -> Option<ClockWrite> {
        let mut state = self.state.lock();
        match state.phase {
            Phase::Writing(write) => {
                state.phase = Phase::Abandoned(write);
                Some(write)
            }
            Phase::Open | Phase::Abandoned(_) => None,
        }
    }

    /// Whether an advance was abandoned.
    #[cfg(test)]
    pub(crate) fn abandoned(&self) -> bool {
        matches!(self.phase(), Phase::Abandoned(_))
    }

    /// Whether an advance started its pair and has not shown its gate after the move yet.
    #[cfg(test)]
    pub(crate) fn advancing(&self) -> bool {
        matches!(self.phase(), Phase::Writing(ClockWrite::Advance { .. }))
    }
}

/// A turn to write; the next writer waits until it is dropped.
#[derive(Debug)]
pub(crate) struct WriteTurn<'a> {
    _held: MutexGuard<'a, ()>,
}

/// The harness's write permit, held by a scenario driver while the runtimes the harness built
/// broadcast ([`crate::EphemeralAnvilHarness::write_permit`]).
///
/// While it is held, the clients the harness handed out may send `eth_sendRawTransaction`, each
/// recorded as unsettled before it reaches the node; harness writes and clock moves are refused
/// ([`WriteRefusal::PermitHeld`]). [`Self::release`] waits for every receipt; dropping the permit
/// instead leaves that wait to the next writer, [`crate::EphemeralAnvilHarness::finish`]
/// included.
#[must_use = "the permit admits runtime broadcasts only while it is held"]
pub struct WritePermit<'h> {
    harness: &'h crate::EphemeralAnvilHarness,
    _turn: WriteTurn<'h>,
}

impl<'h> WritePermit<'h> {
    pub(crate) const fn new(
        harness: &'h crate::EphemeralAnvilHarness,
        turn: WriteTurn<'h>,
    ) -> Self {
        Self {
            harness,
            _turn: turn,
        }
    }

    /// Closes send admission, waits for every admitted transaction's receipt, then releases
    /// the write turn.
    ///
    /// # Errors
    ///
    /// Returns [`WriteRefusal::Unsettled`] when a transaction never shows its receipt (the node
    /// is then frozen and the harness retired), and passes through link failures.
    pub async fn release(self) -> Result<(), ForkProofError> {
        self.harness.chain_writes().end_permit();
        self.harness.settle_writes().await
    }
}

impl std::fmt::Debug for WritePermit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WritePermit").finish_non_exhaustive()
    }
}

impl Drop for WritePermit<'_> {
    fn drop(&mut self) {
        self.harness.chain_writes().end_permit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ChainWrites {
        /// A snapshot of the pending transactions for test assertions.
        pub(crate) fn unsettled(&self) -> Vec<B256> {
            self.state.lock().unsettled.to_vec()
        }
    }

    /// A handed-out send is admitted and recorded as unsettled in one step under the state
    /// lock, so no permit release can fall between the check and the record.
    #[test]
    fn writes_admit_and_record_a_handed_out_send_in_one_step() {
        let writes = ChainWrites::default();
        let refused = |result: Result<(), ForkProofError>, why: &str| {
            assert!(
                matches!(result, Err(ForkProofError::Write(WriteRefusal::NoPermit))),
                "{why}: {result:?}"
            );
        };
        let first = B256::repeat_byte(0x01);
        refused(writes.admit_handed_out_send(first), "no permit");
        assert!(
            writes.unsettled().is_empty(),
            "a refused send is not recorded"
        );

        writes.state.lock().permit = true;
        writes.admit_handed_out_send(first).unwrap();
        assert_eq!(writes.unsettled(), [first], "admitted and recorded at once");
        let duplicate = writes.admit_handed_out_send(first).unwrap_err();
        assert!(matches!(
            duplicate,
            ForkProofError::Write(WriteRefusal::AlreadyUnsettled { tx_hash }) if tx_hash == first
        ));
        assert_eq!(
            writes.unsettled(),
            [first],
            "original submission is still tracked"
        );
        writes.end_permit();
        refused(
            writes.admit_handed_out_send(B256::repeat_byte(0x02)),
            "permit released",
        );
        assert_eq!(
            writes.unsettled(),
            [first],
            "an admitted send stays unsettled until its receipt"
        );

        writes.state.lock().permit = true;
        let advance = ClockWrite::Advance {
            gate: "gate",
            secs: 60,
        };
        for (phase, expected) in [
            (
                Phase::Writing(advance),
                ClockRefusal::AdvanceInProgress {
                    gate: "gate",
                    secs: 60,
                },
            ),
            (
                Phase::Abandoned(advance),
                ClockRefusal::Unconfirmed {
                    gate: "gate",
                    secs: 60,
                },
            ),
        ] {
            writes.state.lock().phase = phase;
            let result = writes.admit_handed_out_send(B256::repeat_byte(0x03));
            assert!(
                matches!(&result, Err(ForkProofError::Clock(refusal)) if *refusal == expected),
                "{phase:?}: {result:?}"
            );
        }
        assert_eq!(writes.unsettled(), [first], "nothing refused was recorded");
    }

    /// Wave-3 P0: when a detached `send_recorded` receives an RPC error from Anvil and calls
    /// `writes.settled(tx_hash)` concurrently while `settle()` is polling for a receipt that will
    /// never arrive, `settle()` MUST exit immediately via Notify/recheck instead of timing out
    /// and retiring/SIGSTOP-freezing the healthy Anvil node!
    #[tokio::test]
    async fn w3_settle_exits_immediately_on_concurrent_error_settlement_without_freezing_node() {
        use std::time::Instant;

        use crate::harness::EphemeralAnvilHarness;
        use crate::node::AnvilLaunchConfig;

        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
            .await
            .expect("spawn local anvil");
        let writes = harness.chain_writes();
        writes.settle_within(Duration::from_secs(5));

        let never_mined = B256::repeat_byte(0xEE);
        writes.record_submitted(never_mined);

        let started = Instant::now();
        let (settle_res, ()) = tokio::join!(harness.settle_writes(), async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            writes.settled(never_mined);
        });
        settle_res.expect("concurrent error-settlement must unblock settle() cleanly");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "settle() must exit promptly after concurrent settled(), took {elapsed:?}"
        );
        assert!(
            writes.unsettled().is_empty(),
            "settled tx cleared from unsettled queue"
        );
        // Node link MUST still be alive and unretired (NOT SIGSTOP-frozen!).
        assert!(
            harness.latest_header().await.is_ok(),
            "healthy Anvil node must remain usable after concurrent error settlement"
        );
    }

    #[test]
    fn settle_poll_backoff_respects_cap_and_remaining_deadline() {
        let mut backoff = PollBackoff::new(1, SETTLE_POLL_CAP_MS);
        let schedule: Vec<Duration> = (0..7).map(|_| backoff.next_delay(SETTLE_POLL)).collect();
        assert_eq!(
            schedule,
            [
                Duration::from_millis(1),
                Duration::from_millis(2),
                Duration::from_millis(4),
                Duration::from_millis(8),
                Duration::from_millis(16),
                SETTLE_POLL,
                SETTLE_POLL,
            ]
        );
        assert_eq!(
            backoff.next_delay(Duration::from_millis(7)),
            Duration::from_millis(7)
        );
    }

    #[test]
    fn snapshot_unsettled_deduplicates_preserving_submission_order() {
        let writes = ChainWrites::default();
        assert!(matches!(writes.snapshot_unsettled(), UnsettledBatch::Empty));

        let h1 = B256::repeat_byte(0x01);
        let h2 = B256::repeat_byte(0x02);
        let h3 = B256::repeat_byte(0x03);
        writes.record_submitted(h1);
        assert!(matches!(
            writes.snapshot_unsettled(),
            UnsettledBatch::One(h) if h == h1
        ));

        writes.record_submitted(h1);
        assert!(matches!(
            writes.snapshot_unsettled(),
            UnsettledBatch::One(h) if h == h1
        ));

        writes.record_submitted(h3);
        writes.record_submitted(h2);
        writes.record_submitted(h3);
        assert!(matches!(
            writes.snapshot_unsettled(),
            UnsettledBatch::Many(batch) if batch == vec![h1, h3, h2]
        ));
    }

    #[tokio::test]
    async fn bounded_settle_enforces_concurrency_cap_and_settles_all_hashes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let batch: Vec<B256> = (1_u8..=24).map(B256::repeat_byte).collect();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let settled = Arc::new(parking_lot::Mutex::new(Vec::new()));

        let active_ref = Arc::clone(&active);
        let peak_ref = Arc::clone(&peak);
        let settled_ref = Arc::clone(&settled);

        let res = run_bounded_settle(
            batch.clone(),
            6,
            move |tx_hash| {
                let active_inner = Arc::clone(&active_ref);
                let peak_inner = Arc::clone(&peak_ref);
                async move {
                    let cur = active_inner.fetch_add(1, Ordering::SeqCst) + 1;
                    peak_inner.fetch_max(cur, Ordering::SeqCst);
                    let first_byte = tx_hash.as_slice().first().copied().unwrap_or(0);
                    let delay_ms = u64::from(25_u8.saturating_sub(first_byte));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    active_inner.fetch_sub(1, Ordering::SeqCst);
                    TxSettleOutcome::Settled
                }
            },
            move |tx_hash| settled_ref.lock().push(tx_hash),
        )
        .await;

        assert!(res.is_ok(), "all hashes must settle");
        assert!(
            peak.load(Ordering::SeqCst) <= 6,
            "peak concurrency {} exceeded cap 6",
            peak.load(Ordering::SeqCst)
        );
        assert!(
            peak.load(Ordering::SeqCst) >= 2,
            "expected concurrent execution, peak={}",
            peak.load(Ordering::SeqCst)
        );
        let mut got = settled.lock().clone();
        got.sort();
        let mut want = batch;
        want.sort();
        assert_eq!(got, want, "every submitted hash must settle exactly once");
    }

    #[tokio::test]
    async fn bounded_settle_preserves_submission_order_error_precedence_and_cancels_later() {
        // Indices: 0..4 succeed at 18ms; 5 fails at 10ms; 6..15 would sleep 500ms; 10 fails at 2ms.
        // Expected: returns error for index 5 (earliest in submission order), indices 0..4 settle,
        // and indices 6..15 are cancelled immediately so wall time stays << 250ms.
        let batch: Vec<B256> = (0_u8..16).map(B256::repeat_byte).collect();
        let settled = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let settled_ref = Arc::clone(&settled);
        let started = Instant::now();

        let res = run_bounded_settle(
            batch.clone(),
            16,
            move |tx_hash| async move {
                let idx = tx_hash.as_slice().first().copied().unwrap_or(0);
                match idx {
                    0..=4 => {
                        tokio::time::sleep(Duration::from_millis(18)).await;
                        TxSettleOutcome::Settled
                    }
                    5 => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        TxSettleOutcome::Failed(TxSettleFailure::TimedOut)
                    }
                    10 => {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        TxSettleOutcome::Failed(TxSettleFailure::Link(LinkError::Transport {
                            method: NodeMethod::GetTransactionReceipt,
                            detail: String::from("later synthetic error"),
                        }))
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        TxSettleOutcome::Settled
                    }
                }
            },
            move |tx_hash| settled_ref.lock().push(tx_hash),
        )
        .await;

        let elapsed = started.elapsed();
        let (err_hash, err_kind) = res.expect_err("expected earliest failure at index 5");
        assert_eq!(
            Some(&err_hash),
            batch.get(5),
            "earliest failing tx in submission order must win over faster later failure"
        );
        assert!(
            matches!(err_kind, TxSettleFailure::TimedOut),
            "must preserve index 5's failure variant"
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "post-error futures must be cancelled promptly, elapsed={elapsed:?}"
        );
        let mut got = settled.lock().clone();
        got.sort();
        assert_eq!(
            got.as_slice(),
            batch.get(0..5).unwrap_or_default(),
            "all earlier transactions must still settle before returning index 5's error"
        );
    }

    #[tokio::test]
    async fn bounded_settle_retires_earliest_unsettled_tx_in_submission_order() {
        use crate::harness::EphemeralAnvilHarness;
        use crate::node::AnvilLaunchConfig;

        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
            .await
            .expect("spawn local anvil");
        let writes = harness.chain_writes();
        writes.settle_within(Duration::from_millis(90));

        let tx0 = B256::repeat_byte(0xA0);
        let tx1 = B256::repeat_byte(0xA1);
        let tx2 = B256::repeat_byte(0xA2);
        writes.record_submitted(tx0);
        writes.record_submitted(tx1);
        writes.record_submitted(tx2);

        let err = harness
            .settle_writes()
            .await
            .expect_err("unmined transactions must time out");
        assert!(
            matches!(
                err,
                ForkProofError::Write(WriteRefusal::Unsettled { tx_hash }) if tx_hash == tx0
            ),
            "earliest unsettled tx in submission order must be reported: {err:?}"
        );
    }

    #[tokio::test]
    async fn bounded_settle_concurrent_error_settlement_across_many_hashes_keeps_node_alive() {
        use crate::harness::EphemeralAnvilHarness;
        use crate::node::AnvilLaunchConfig;

        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
            .await
            .expect("spawn local anvil");
        let writes = harness.chain_writes();
        writes.settle_within(Duration::from_secs(5));

        let hashes: Vec<B256> = (0xC0_u8..0xC8).map(B256::repeat_byte).collect();
        for &h in &hashes {
            writes.record_submitted(h);
        }

        let started = Instant::now();
        let (settle_res, ()) = tokio::join!(harness.settle_writes(), async {
            for &h in hashes.iter().rev() {
                tokio::time::sleep(Duration::from_millis(12)).await;
                writes.settled(h);
            }
        });
        settle_res.expect("all concurrent settlements must complete cleanly");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "expected prompt exit, took {:?}",
            started.elapsed()
        );
        assert!(
            writes.unsettled().is_empty(),
            "all concurrently settled hashes must be cleared"
        );
        assert!(
            harness.latest_header().await.is_ok(),
            "healthy Anvil node must stay alive"
        );
    }

    /// Regression test mirroring the `#375` pruning invariant: when early futures settle
    /// synchronously across refill iterations and a newly refilled mid-wave future fails while
    /// earlier futures remain pending (and require being woken via their registered waker),
    /// order-preserving `retain_mut` pruning must NEVER strand an unpolled surviving future behind
    /// `poll_from`.
    #[tokio::test]
    async fn bounded_settle_order_preserving_pruning_never_strands_unpolled_survivors() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Limit = 4 over 8 entries:
        // - idx 0: settles synchronously on first poll -> triggers refill of idx 4
        // - idx 1: waits for manual notify (waker must be registered before returning Pending)
        // - idx 2: settles synchronously on first poll -> triggers refill of idx 5
        // - idx 3: waits for manual notify
        // - idx 4: fails synchronously on refill poll -> prunes idx 5, keeps idx 1 & idx 3
        // - idx 5..7: must never block completion (idx 5 dropped immediately, 6..7 never spawned)
        let batch: Vec<B256> = (0_u8..8).map(B256::repeat_byte).collect();
        let gate_notify = Arc::new(Notify::new());
        let gate_open = Arc::new(AtomicBool::new(false));
        let poll_counts: Arc<[AtomicUsize; 8]> =
            Arc::new(std::array::from_fn(|_| AtomicUsize::new(0)));
        let settled = Arc::new(parking_lot::Mutex::new(Vec::new()));

        let notify_ref = Arc::clone(&gate_notify);
        let open_ref = Arc::clone(&gate_open);
        let counts_ref = Arc::clone(&poll_counts);
        let settled_ref = Arc::clone(&settled);

        let settle_fut = run_bounded_settle(
            batch.clone(),
            4,
            move |tx_hash| {
                let idx = usize::from(tx_hash.as_slice().first().copied().unwrap_or(0));
                let rel = Arc::clone(&notify_ref);
                let flag = Arc::clone(&open_ref);
                let counts = Arc::clone(&counts_ref);
                async move {
                    if let Some(c) = counts.get(idx) {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                    match idx {
                        0 | 2 => TxSettleOutcome::Settled,
                        1 | 3 => {
                            loop {
                                let notified = rel.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                notified.await;
                            }
                            TxSettleOutcome::Settled
                        }
                        4 => TxSettleOutcome::Failed(TxSettleFailure::TimedOut),
                        _ => {
                            // idx 5..7 must be cancelled/unspawned, never awaited to timeout.
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            TxSettleOutcome::Settled
                        }
                    }
                }
            },
            move |tx_hash| settled_ref.lock().push(tx_hash),
        );

        let waker_task = async {
            // Yield once so Wave 1 + refill poll complete and register wakers for idx 1 & idx 3.
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            gate_open.store(true, Ordering::SeqCst);
            gate_notify.notify_waiters();
        };

        let (res, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(settle_fut, waker_task)
        })
        .await
        .expect("surviving futures must never strand unpolled");

        let (err_hash, err_kind) = res.expect_err("idx 4 must report earliest failure");
        assert_eq!(Some(&err_hash), batch.get(4));
        assert!(matches!(err_kind, TxSettleFailure::TimedOut));

        // idx 0..=4 were all polled at least once; idx 5 was pruned without hanging; idx 6..7 never spawned.
        for idx in 0..=4_usize {
            assert!(
                poll_counts
                    .get(idx)
                    .is_some_and(|c| c.load(Ordering::SeqCst) >= 1),
                "future {idx} must have been polled"
            );
        }
        assert_eq!(
            poll_counts.get(6).map(|c| c.load(Ordering::SeqCst)),
            Some(0),
            "queued future 6 after earliest error must never be spawned"
        );
        assert_eq!(
            poll_counts.get(7).map(|c| c.load(Ordering::SeqCst)),
            Some(0),
            "queued future 7 after earliest error must never be spawned"
        );

        let mut got = settled.lock().clone();
        got.sort();
        assert_eq!(
            got.as_slice(),
            batch.get(0..4).unwrap_or_default(),
            "all earlier transactions 0..4 must settle before returning idx 4's failure"
        );
    }

    /// Regression test for cached link failure race:
    /// When `tx1` fails its receipt request while earlier `tx0` is still pending,
    /// `run_bounded_settle` caches `tx1`'s `Link` failure and cancels tail `tx2`. If detached
    /// `send_recorded` subsequently receives a JSON-RPC refusal and calls `writes.settled(tx1)`
    /// before `tx0` completes, `settle` must recheck `is_unsettled(tx1)`, skip the obsolete
    /// error without retiring the link, and resume the outer loop to settle tail `tx2`.
    #[tokio::test]
    async fn settle_skips_cached_link_failure_when_concurrently_settled_and_finishes_tail() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let writes = Arc::new(ChainWrites::default());
        let tx0 = B256::repeat_byte(0x10);
        let tx1 = B256::repeat_byte(0x11);
        let tx2 = B256::repeat_byte(0x12);
        writes.record_submitted(tx0);
        writes.record_submitted(tx1);
        writes.record_submitted(tx2);

        let tx1_failed = Arc::new(AtomicBool::new(false));
        let tx1_failed_notify = Arc::new(Notify::new());
        let tx0_release = Arc::new(AtomicBool::new(false));
        let tx0_release_notify = Arc::new(Notify::new());
        let tx2_settled_count = Arc::new(AtomicUsize::new(0));
        let retired = Arc::new(AtomicBool::new(false));

        let tx1_failed_poll = Arc::clone(&tx1_failed);
        let tx1_failed_notify_poll = Arc::clone(&tx1_failed_notify);
        let tx0_release_poll = Arc::clone(&tx0_release);
        let tx0_release_notify_poll = Arc::clone(&tx0_release_notify);
        let tx2_settled_poll = Arc::clone(&tx2_settled_count);
        let retired_cb = Arc::clone(&retired);
        let writes_settle = Arc::clone(&writes);

        let settle_fut = async move {
            writes_settle
                .settle_with(
                    move |hash| {
                        let tx1_f = Arc::clone(&tx1_failed_poll);
                        let tx1_n = Arc::clone(&tx1_failed_notify_poll);
                        let tx0_r = Arc::clone(&tx0_release_poll);
                        let tx0_n = Arc::clone(&tx0_release_notify_poll);
                        let tx2_c = Arc::clone(&tx2_settled_poll);
                        async move {
                            if hash == tx0 {
                                loop {
                                    let notified = tx0_n.notified();
                                    tokio::pin!(notified);
                                    notified.as_mut().enable();
                                    if tx0_r.load(Ordering::SeqCst) {
                                        break;
                                    }
                                    notified.await;
                                }
                                TxSettleOutcome::Settled
                            } else if hash == tx1 {
                                tx1_f.store(true, Ordering::SeqCst);
                                tx1_n.notify_waiters();
                                TxSettleOutcome::Failed(TxSettleFailure::Link(
                                    LinkError::Transport {
                                        method: NodeMethod::GetTransactionReceipt,
                                        detail: String::from("transient receipt error on tx1"),
                                    },
                                ))
                            } else {
                                // First wave cancels tx2 once tx1 fails; second wave settles tx2.
                                // Yield once so wave 1 observes tx1's failure before tx2 resolves,
                                // then resolve cleanly once tx2 is polled alone in wave 2.
                                tokio::task::yield_now().await;
                                tx2_c.fetch_add(1, Ordering::SeqCst);
                                TxSettleOutcome::Settled
                            }
                        }
                    },
                    move |_retirement| {
                        retired_cb.store(true, Ordering::SeqCst);
                    },
                )
                .await
        };

        let driver = async {
            // Wait until tx1 has returned its Link error while tx0 is still blocked.
            loop {
                let notified = tx1_failed_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if tx1_failed.load(Ordering::SeqCst) {
                    break;
                }
                notified.await;
            }
            // Yield so `run_bounded_settle` caches tx1's Link failure and prunes tx2.
            tokio::task::yield_now().await;
            // Detached `send_recorded` observes JSON-RPC refusal for tx1 and settles it.
            writes.settled(tx1);
            // Now allow tx0's receipt poll to complete.
            tx0_release.store(true, Ordering::SeqCst);
            tx0_release_notify.notify_waiters();
        };

        let (res, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(settle_fut, driver)
        })
        .await
        .expect("settle must complete promptly");

        res.expect("already-settled tx1's cached link failure must be skipped cleanly");
        assert!(
            writes.unsettled().is_empty(),
            "tx0, tx1, and tail tx2 must all be settled"
        );
        assert_eq!(
            tx2_settled_count.load(Ordering::SeqCst),
            1,
            "tail tx2 must be settled after resuming outer settle loop"
        );
        assert!(
            !retired.load(Ordering::SeqCst),
            "link must never be retired when all txs settle"
        );
    }

    /// Preserves exact submission-order error precedence when an intermediate tx's cached link
    /// failure is superseded by concurrent settlement and a later tail tx still fails.
    #[tokio::test]
    async fn settle_propagates_tail_failure_after_skipping_concurrently_settled_mid_tx() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let writes = Arc::new(ChainWrites::default());
        let tx0 = B256::repeat_byte(0x20);
        let tx1 = B256::repeat_byte(0x21);
        let tx2 = B256::repeat_byte(0x22);
        writes.record_submitted(tx0);
        writes.record_submitted(tx1);
        writes.record_submitted(tx2);

        let tx1_failed = Arc::new(AtomicBool::new(false));
        let tx1_notify = Arc::new(Notify::new());
        let tx0_release = Arc::new(AtomicBool::new(false));
        let tx0_notify = Arc::new(Notify::new());

        let tx1_f = Arc::clone(&tx1_failed);
        let tx1_n = Arc::clone(&tx1_notify);
        let tx0_r = Arc::clone(&tx0_release);
        let tx0_n = Arc::clone(&tx0_notify);
        let writes_settle = Arc::clone(&writes);

        let (res, ()) = tokio::join!(
            writes_settle.settle_with(
                move |hash| {
                    let tx1_f = Arc::clone(&tx1_f);
                    let tx1_n = Arc::clone(&tx1_n);
                    let tx0_r = Arc::clone(&tx0_r);
                    let tx0_n = Arc::clone(&tx0_n);
                    async move {
                        if hash == tx0 {
                            loop {
                                let n = tx0_n.notified();
                                tokio::pin!(n);
                                n.as_mut().enable();
                                if tx0_r.load(Ordering::SeqCst) {
                                    break;
                                }
                                n.await;
                            }
                            TxSettleOutcome::Settled
                        } else if hash == tx1 {
                            tx1_f.store(true, Ordering::SeqCst);
                            tx1_n.notify_waiters();
                            TxSettleOutcome::Failed(TxSettleFailure::Link(LinkError::Transport {
                                method: NodeMethod::GetTransactionReceipt,
                                detail: String::from("obsolete tx1 link error"),
                            }))
                        } else {
                            tokio::task::yield_now().await;
                            TxSettleOutcome::Failed(TxSettleFailure::Link(LinkError::Transport {
                                method: NodeMethod::GetTransactionReceipt,
                                detail: String::from("tail tx2 link error"),
                            }))
                        }
                    }
                },
                |_retirement| {},
            ),
            async {
                loop {
                    let n = tx1_notify.notified();
                    tokio::pin!(n);
                    n.as_mut().enable();
                    if tx1_failed.load(Ordering::SeqCst) {
                        break;
                    }
                    n.await;
                }
                tokio::task::yield_now().await;
                writes.settled(tx1);
                tx0_release.store(true, Ordering::SeqCst);
                tx0_notify.notify_waiters();
            }
        );

        let err = res.expect_err("tail tx2's link failure must propagate once tx1 is skipped");
        assert!(
            err.to_string().contains("tail tx2 link error"),
            "expected tx2 error after skipping settled tx1, got: {err}"
        );
        assert_eq!(
            writes.unsettled(),
            [tx2],
            "tx0 and tx1 settled; tx2 remains"
        );
    }

    /// Verifies that an unsettled tx's cached link failure is still propagated once earlier txs settle.
    #[tokio::test]
    async fn settle_propagates_cached_link_failure_when_tx_remains_unsettled() {
        let tx0 = B256::repeat_byte(0x20);
        let tx1 = B256::repeat_byte(0x21);
        let tx2 = B256::repeat_byte(0x22);
        let writes_b = ChainWrites::default();
        writes_b.record_submitted(tx0);
        writes_b.record_submitted(tx1);
        writes_b.record_submitted(tx2);
        let err_b = writes_b
            .settle_with(
                move |hash| async move {
                    if hash == tx0 {
                        tokio::task::yield_now().await;
                        TxSettleOutcome::Settled
                    } else if hash == tx1 {
                        TxSettleOutcome::Failed(TxSettleFailure::Link(LinkError::Transport {
                            method: NodeMethod::GetTransactionReceipt,
                            detail: String::from("live tx1 link error"),
                        }))
                    } else {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        TxSettleOutcome::Settled
                    }
                },
                |_retirement| {},
            )
            .await
            .expect_err("unsettled tx1's link failure must still propagate");
        assert!(
            err_b.to_string().contains("live tx1 link error"),
            "expected live tx1 link error, got: {err_b}"
        );
        assert_eq!(
            writes_b.unsettled(),
            [tx1, tx2],
            "tx0 settled; tx1 and tx2 remain unsettled"
        );
    }

    #[test]
    fn unsettled_queue_preserves_order_across_large_batches_compaction_and_backward_shift() {
        use alloy_primitives::keccak256;

        let writes = ChainWrites::default();
        writes.state.lock().permit = true;

        let txs: Vec<B256> = (0u64..1024).map(|i| keccak256(i.to_le_bytes())).collect();
        for &tx in &txs {
            assert!(
                writes.admit_handed_out_send(tx).is_ok(),
                "fresh tx {tx} must be admitted"
            );
        }
        // Duplicate admissions and duplicate record_submitted must preserve first-seen order.
        for &tx in txs.iter().take(32) {
            assert!(
                matches!(
                    writes.admit_handed_out_send(tx),
                    Err(ForkProofError::Write(WriteRefusal::AlreadyUnsettled { tx_hash }))
                        if tx_hash == tx
                ),
                "duplicate tx {tx} must return AlreadyUnsettled"
            );
            writes.record_submitted(tx);
        }
        assert_eq!(writes.unsettled(), txs, "exact FIFO order on 1024 entries");

        // Remove out-of-order (middle, stride-3, then head prefix) to exercise backward-shift
        // deletion and multiple in-place compactions.
        let mut expected: Vec<B256> = txs.clone();
        for (idx, &tx) in txs.iter().enumerate() {
            if idx % 3 == 1 || (200..650).contains(&idx) {
                writes.settled(tx);
                assert!(!writes.is_unsettled(tx), "settled tx {tx} must be absent");
            }
        }
        expected.retain(|tx| writes.is_unsettled(*tx));
        assert_eq!(
            writes.unsettled(),
            expected,
            "order preserved after interleaved out-of-order removals and compaction"
        );

        // Snapshot matches exact remaining order with zero duplicates.
        match writes.snapshot_unsettled() {
            UnsettledBatch::Many(batch) => assert_eq!(batch, expected),
            other => assert!(
                matches!(other, UnsettledBatch::Many(_)),
                "expected Many batch"
            ),
        }

        // Re-admitting a previously settled tx succeeds and appends at the tail.
        if let Some(&re_tx) = txs.get(1) {
            assert!(
                writes.admit_handed_out_send(re_tx).is_ok(),
                "re-admitting settled tx must succeed"
            );
            expected.push(re_tx);
            assert_eq!(writes.unsettled(), expected);
        }

        // Settling every remaining tx empties the queue cleanly (including redundant calls).
        for &tx in &expected {
            writes.settled(tx);
            writes.settled(tx);
        }
        assert!(writes.unsettled().is_empty(), "queue must be empty");
        assert!(matches!(writes.snapshot_unsettled(), UnsettledBatch::Empty));
        for &tx in &txs {
            assert!(!writes.is_unsettled(tx), "no stale hash may remain");
        }
    }
}
