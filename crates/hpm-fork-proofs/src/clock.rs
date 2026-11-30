//! The fork's chain clock (ADR-003 amendment 1, design §11.4).
//!
//! This is the only module in the workspace that issues clock RPCs. [`ChainClock`] moves a fork's
//! time forward only (`evm_increaseTime` immediately followed by `evm_mine`) and mines empty
//! blocks (`evm_mine`). It talks only to the loopback node the harness spawned, through the
//! harness's raw client, never to eRPC (whose method allowlist rejects `evm_*`) or to a shared or
//! remote endpoint.
//!
//! Every advance is tied to a named gate and shows it from both sides ([`GateEvidence`]). The
//! clock observes the gate through a [`GateProbe`] at the head before it moves time and refuses
//! to move when the gate is not in its "before" state; after the advance it observes the block
//! the advance mined and checks the "after" state. Each observation is pinned to its block by
//! hash, and the head must not move while the clock relies on it, on either side. Every move is
//! logged with the seconds and the block before and after, and a successful advance returns the
//! full record ([`ClockAdvance`]).
//!
//! Chain writes are serialised per harness: transactions the harness submits,
//! [`ChainClock::mine`] and the `evm_increaseTime` + `evm_mine` pair of [`ChainClock::advance`]
//! take turns, so no block can land between the two halves of an advance. From the moment an
//! advance starts its pair until it has shown its gate after the move, every other harness write
//! is refused ([`ClockRefusal::AdvanceInProgress`]). An advance that stops in that window (an RPC
//! failure, a node that mined otherwise, a gate not shown after the move, or a caller that
//! dropped the future) is abandoned: the harness freezes its node with `SIGSTOP`, so no client of
//! the node (a runtime's broadcaster included) lands another block, and refuses every later call
//! ([`ClockRefusal::Unconfirmed`]).
//!
//! [`ChainTime`] carries the head's time to the broadcasters of the runtimes the harness builds,
//! so approval expiry and leases follow the chain after an advance.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_eips::{BlockId, RpcBlockHash};
use alloy_primitives::{Address, B256, Bytes, Selector, U256};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_sol_types::SolError;
use hpm_exec::BroadcastClock;
use tokio::sync::{Mutex, MutexGuard};
use url::{Host, Url};

use crate::error::ForkProofError;
use crate::harness::EphemeralAnvilHarness;
use crate::node::{Frozen, ProofRole, admit_account};

/// Moves the time of the next mined block forward (ADR-003 C1).
const INCREASE_TIME: &str = "evm_increaseTime";

/// Mines one block (ADR-003 C1).
const MINE: &str = "evm_mine";

/// The longest single advance: 366 days.
///
/// The gates of this change are at most a week (the term extension); a longer gate needs a
/// deliberate change here, and a threshold gate's own bound is the duration the fact proofs
/// measured (ADR-003 C5 (c)).
pub const MAX_ADVANCE_SECS: u64 = 31_622_400;

/// The most blocks one [`ChainClock::mine`] call mines (a confirmation depth, never a time jump).
pub const MAX_MINED_BLOCKS: u64 = 64;

/// The fork's chain-head time, shared with the broadcasters of the runtimes the harness builds.
///
/// Seeded with the head timestamp when the node starts, it follows every head the harness reads
/// (blocks mined by transactions and by [`ChainClock`]) and never moves back. It is the
/// in-process counterpart of the runtime's `ClockSource::ChainHead` (DD-35).
#[derive(Debug)]
pub struct ChainTime(Arc<AtomicU64>);

impl ChainTime {
    pub(crate) fn starting_at(unix_secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(unix_secs)))
    }

    /// The chain time in Unix seconds: the latest head timestamp the harness has read.
    #[must_use]
    pub fn now_unix_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Moves the time to `unix_secs` if that is later; chain time never moves back.
    pub(crate) fn observe_head(&self, unix_secs: u64) {
        self.0.fetch_max(unix_secs, Ordering::SeqCst);
    }

    /// A broadcaster clock that reads this chain time.
    pub(crate) fn broadcast_clock(&self) -> BroadcastClock {
        BroadcastClock::Deterministic(Arc::clone(&self.0))
    }
}

/// A block's number, hash and timestamp. Two stamps are equal only for the same block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockStamp {
    /// Block number.
    pub number: u64,
    /// Block hash.
    pub hash: B256,
    /// Block timestamp in Unix seconds.
    pub timestamp: u64,
}

impl BlockStamp {
    /// The stamp of block `number` with hash `hash`, mined at `timestamp`.
    #[must_use]
    pub const fn new(number: u64, hash: B256, timestamp: u64) -> Self {
        Self {
            number,
            hash,
            timestamp,
        }
    }
}

impl fmt::Display for BlockStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "block {} ({}) at {}",
            self.number, self.hash, self.timestamp
        )
    }
}

/// An advance whose `evm_increaseTime` + `evm_mine` pair was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StartedAdvance {
    gate: &'static str,
    secs: u64,
}

/// Where the harness's chain writes stand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum WriteState {
    /// Writes take turns.
    #[default]
    Open,
    /// An advance started its pair and has not yet shown its gate after the move.
    Advancing(StartedAdvance),
    /// An advance stopped before it showed its gate after the move; the node is frozen.
    Abandoned(StartedAdvance),
}

/// The chain writes of one harness: one at a time, none while an advance is moving the clock
/// and showing its gate after the move, and no call at all once an advance was abandoned (its
/// time change may still be pending on the node, or its gate was never shown after it).
#[derive(Debug, Default)]
pub(crate) struct ChainWrites {
    turn: Mutex<()>,
    state: parking_lot::Mutex<WriteState>,
}

impl ChainWrites {
    fn state(&self) -> WriteState {
        *self.state.lock()
    }

    fn set(&self, state: WriteState) {
        *self.state.lock() = state;
    }

    /// Refuses every call once an advance was abandoned.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRefusal::Unconfirmed`] once an advance was abandoned.
    pub(crate) fn require_usable(&self) -> Result<(), ClockRefusal> {
        match self.state() {
            WriteState::Abandoned(StartedAdvance { gate, secs }) => {
                Err(ClockRefusal::Unconfirmed { gate, secs })
            }
            WriteState::Open | WriteState::Advancing(_) => Ok(()),
        }
    }

    fn require_writable(&self) -> Result<(), ClockRefusal> {
        match self.state() {
            WriteState::Open => Ok(()),
            WriteState::Advancing(StartedAdvance { gate, secs }) => {
                Err(ClockRefusal::AdvanceInProgress { gate, secs })
            }
            WriteState::Abandoned(StartedAdvance { gate, secs }) => {
                Err(ClockRefusal::Unconfirmed { gate, secs })
            }
        }
    }

    /// Waits for the harness's turn to write.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRefusal::AdvanceInProgress`] while an advance has not shown its gate after
    /// the move, and [`ClockRefusal::Unconfirmed`] once an advance was abandoned.
    pub(crate) async fn lock(&self) -> Result<WriteTurn<'_>, ClockRefusal> {
        self.require_writable()?;
        let turn = self.turn.lock().await;
        self.require_writable()?;
        Ok(WriteTurn { _held: turn })
    }

    /// Marks an advance as started, in the turn `_turn`.
    fn begin_advance(&self, _turn: &WriteTurn<'_>, gate: &'static str, secs: u64) {
        self.set(WriteState::Advancing(StartedAdvance { gate, secs }));
    }

    /// The started advance showed its gate after the move: writes take turns again.
    fn confirm(&self) {
        if matches!(self.state(), WriteState::Advancing(_)) {
            self.set(WriteState::Open);
        }
    }

    /// The started advance stopped first: refuse every later call. Returns the advance.
    fn abandon(&self) -> Option<StartedAdvance> {
        let mut state = self.state.lock();
        match *state {
            WriteState::Advancing(advance) => {
                *state = WriteState::Abandoned(advance);
                Some(advance)
            }
            WriteState::Open | WriteState::Abandoned(_) => None,
        }
    }

    /// Whether an advance was abandoned.
    #[cfg(test)]
    pub(crate) fn abandoned(&self) -> bool {
        matches!(self.state(), WriteState::Abandoned(_))
    }

    /// Whether an advance started its pair and has not shown its gate after the move yet.
    #[cfg(test)]
    pub(crate) fn advancing(&self) -> bool {
        matches!(self.state(), WriteState::Advancing(_))
    }
}

/// The harness's turn to write; the next writer waits until it is dropped.
#[derive(Debug)]
pub(crate) struct WriteTurn<'a> {
    _held: MutexGuard<'a, ()>,
}

/// An advance that started its `evm_increaseTime` + `evm_mine` pair and has not shown its gate
/// after the move yet. Dropping it unconfirmed (an error, a panic or a dropped caller) abandons
/// the advance: the harness freezes its node and refuses every later call.
struct PendingAdvance<'h> {
    harness: &'h EphemeralAnvilHarness,
    confirmed: bool,
}

impl<'h> PendingAdvance<'h> {
    fn begin(
        harness: &'h EphemeralAnvilHarness,
        turn: &WriteTurn<'_>,
        gate: &'static str,
        secs: u64,
    ) -> Self {
        harness.chain_writes().begin_advance(turn, gate, secs);
        Self {
            harness,
            confirmed: false,
        }
    }

    fn confirm(mut self) {
        self.harness.chain_writes().confirm();
        self.confirmed = true;
    }
}

impl Drop for PendingAdvance<'_> {
    fn drop(&mut self) {
        if self.confirmed {
            return;
        }
        let Some(StartedAdvance { gate, secs }) = self.harness.chain_writes().abandon() else {
            return;
        };
        match self.harness.freeze_node() {
            Ok(Frozen::Stopped) => tracing::warn!(
                gate,
                secs,
                "chain clock advance abandoned before it showed its gate after the move; the \
                 node is frozen (SIGSTOP) and the harness refuses every later call"
            ),
            Ok(Frozen::Killed) => tracing::warn!(
                gate,
                secs,
                "chain clock advance abandoned; the node did not confirm its stop and was \
                 killed, and the harness refuses every later call"
            ),
            Ok(Frozen::AlreadyExited) => tracing::warn!(
                gate,
                secs,
                "chain clock advance abandoned; the node had already exited"
            ),
            Err(e) => tracing::error!(
                gate,
                secs,
                error = %e,
                "chain clock advance abandoned and the node could not be frozen; the harness \
                 refuses its own calls, but other clients of the node are not stopped"
            ),
        }
    }
}

/// The named gate a clock advance crosses, and what crossing it looks like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateEvidence {
    /// Gate name for the proof log, such as `allocation cooldown`.
    pub name: &'static str,
    /// What the gate shows before and after the advance.
    pub direction: GateDirection,
}

/// What a gate shows on each side of a clock advance (ADR-003 C5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "ADR-003 C5 admits exactly these three gate kinds"
)]
pub enum GateDirection {
    /// A protocol time gate (an allocation cooldown, a term-extension week): the gated call
    /// reverts with the expected error before the advance and succeeds after it.
    OpensAfter(RevertExpectation),
    /// An approval deadline (the guard's `DeadlineExpired`): the gated call succeeds before the
    /// advance and reverts with the expected error after it.
    ClosesAfter(RevertExpectation),
    /// A policy threshold for rewards that accrue per second: `hpm plan` shows `plan_before`
    /// before the advance and `plan_after` after it, which must be nothing due, then due
    /// (ADR-003 C5 (c)); the advance is at most `max_secs`.
    ThresholdCrossed {
        /// The plan before the advance: [`PlanExpectation::NothingDue`].
        plan_before: PlanExpectation,
        /// The plan after the advance: [`PlanExpectation::Due`].
        plan_after: PlanExpectation,
        /// The longest advance this threshold admits: the duration the fact proofs measured for
        /// the fixture (ADR-003 C5 (c), task 10.4).
        max_secs: u64,
    },
}

impl GateDirection {
    /// The gate kind for the proof log.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::OpensAfter(_) => "opens after",
            Self::ClosesAfter(_) => "closes after",
            Self::ThresholdCrossed { .. } => "threshold crossed",
        }
    }

    /// What this gate must show on `side` of the advance.
    #[must_use]
    pub const fn expected(&self, side: GateSide) -> GateExpectation {
        match (self, side) {
            (Self::OpensAfter(revert), GateSide::Before)
            | (Self::ClosesAfter(revert), GateSide::After) => GateExpectation::Revert(*revert),
            (Self::OpensAfter(_), GateSide::After) | (Self::ClosesAfter(_), GateSide::Before) => {
                GateExpectation::Success
            }
            (Self::ThresholdCrossed { plan_before, .. }, GateSide::Before) => {
                GateExpectation::Plan(*plan_before)
            }
            (Self::ThresholdCrossed { plan_after, .. }, GateSide::After) => {
                GateExpectation::Plan(*plan_after)
            }
        }
    }
}

/// What a gate must show on one side of an advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "one expectation per GateObservation shape"
)]
pub enum GateExpectation {
    /// The gated call reverts with this error.
    Revert(RevertExpectation),
    /// The gated call succeeds.
    Success,
    /// The plan is in this state.
    Plan(PlanExpectation),
}

impl GateExpectation {
    fn matches(self, observed: &GateObservation) -> bool {
        match (self, observed) {
            (Self::Revert(revert), GateObservation::Reverted { data }) => revert.matches(data),
            (Self::Success, GateObservation::Succeeded) => true,
            (Self::Plan(plan), GateObservation::Plan(seen)) => plan == *seen,
            _ => false,
        }
    }
}

impl fmt::Display for GateExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revert(revert) => write!(f, "a revert with {revert}"),
            Self::Success => f.write_str("success"),
            Self::Plan(plan) => write!(f, "a plan with {plan}"),
        }
    }
}

/// A side of a clock advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "an advance has exactly two sides")]
pub enum GateSide {
    /// At the head before the advance.
    Before,
    /// At the head the advance mined.
    After,
}

impl fmt::Display for GateSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Before => "before",
            Self::After => "after",
        })
    }
}

/// The custom error a gated call reverts with, identified by its selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevertExpectation {
    /// Error signature for the proof log, such as `CooldownActive()`.
    pub error: &'static str,
    /// The error's 4-byte selector, such as `0xaa9a98df`.
    pub selector: Selector,
}

impl RevertExpectation {
    /// Expects the error `error` with `selector`.
    #[must_use]
    pub const fn new(error: &'static str, selector: [u8; 4]) -> Self {
        Self {
            error,
            selector: Selector::new(selector),
        }
    }

    /// Expects the Solidity custom error `E`.
    #[must_use]
    pub const fn of<E: SolError>() -> Self {
        Self::new(E::SIGNATURE, E::SELECTOR)
    }

    /// Whether revert `data` carries this error.
    #[must_use]
    pub fn matches(&self, data: &[u8]) -> bool {
        data.starts_with(self.selector.as_slice())
    }
}

impl fmt::Display for RevertExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.error, self.selector)
    }
}

/// Whether `hpm plan` has the gated action due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a threshold is either crossed or not"
)]
pub enum PlanExpectation {
    /// The plan holds no due action for the gate (for example "no changes").
    NothingDue,
    /// The plan holds the gated action (for example a harvest).
    Due,
}

impl fmt::Display for PlanExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NothingDue => "nothing due",
            Self::Due => "the gated action due",
        })
    }
}

/// What a [`GateProbe`] saw at a head.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "one observation per GateDirection shape"
)]
pub enum GateObservation {
    /// The gated call succeeded.
    Succeeded,
    /// The gated call reverted with `data`.
    Reverted {
        /// Revert data (selector and arguments; empty for a bare `revert()`).
        data: Bytes,
    },
    /// The plan's state for the gated action.
    Plan(PlanExpectation),
}

impl fmt::Display for GateObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded => f.write_str("success"),
            Self::Reverted { data } => write!(f, "a revert with data {data}"),
            Self::Plan(plan) => write!(f, "a plan with {plan}"),
        }
    }
}

/// Observes a gate at one block, without changing the chain.
///
/// [`CallProbe`] covers protocol time gates and deadlines; a scenario driver implements it for
/// threshold gates by running `hpm plan`.
pub trait GateProbe {
    /// Observes the gate at block `at`, the clock's head: the head before the advance, then the
    /// block the advance mined. A probe that can pin its reads to `at.hash` does so; the clock
    /// re-reads the head after every observation and refuses the advance when it moved.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] when the gate cannot be observed (an RPC failure, a plan that
    /// does not run, a refused party); a revert of the gated call is an observation, not an
    /// error.
    fn observe(
        &self,
        clock: &ChainClock<'_>,
        at: BlockStamp,
    ) -> impl Future<Output = Result<GateObservation, ForkProofError>> + Send;
}

/// Observes a gate by `eth_call`ing the gated call at the observed block, by hash (EIP-1898,
/// canonical only). Its caller and callee are proof parties, so no anvil dev account may be
/// either ([`admit_account`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallProbe {
    /// Caller, admitted as [`ProofRole::Submitter`].
    pub from: Address,
    /// Called contract, admitted as [`ProofRole::Recipient`].
    pub to: Address,
    /// Calldata.
    pub input: Bytes,
    /// Native value sent.
    pub value: U256,
}

impl CallProbe {
    /// A call from `from` to `to` with `input` and no value.
    #[must_use]
    pub const fn new(from: Address, to: Address, input: Bytes) -> Self {
        Self {
            from,
            to,
            input,
            value: U256::ZERO,
        }
    }
}

impl GateProbe for CallProbe {
    fn observe(
        &self,
        clock: &ChainClock<'_>,
        at: BlockStamp,
    ) -> impl Future<Output = Result<GateObservation, ForkProofError>> + Send {
        clock.call(self, at)
    }
}

/// One clock advance and its evidence, as the proof log records it (ADR-003 C5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClockAdvance {
    /// The gate the advance crossed.
    pub gate: GateEvidence,
    /// Seconds requested.
    pub seconds: u64,
    /// The head before the advance.
    pub before: BlockStamp,
    /// The block the advance mined.
    pub after: BlockStamp,
    /// The gate as observed before the advance.
    pub observed_before: GateObservation,
    /// The gate as observed after the advance.
    pub observed_after: GateObservation,
}

impl fmt::Display for ClockAdvance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gate `{}` ({}): advanced {} s from {} to {}; before: {}; after: {}",
            self.gate.name,
            self.gate.direction.kind(),
            self.seconds,
            self.before,
            self.after,
            self.observed_before,
            self.observed_after
        )
    }
}

/// A gate that did not show what it had to on one side of an advance.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct GateMismatch {
    /// The gate.
    pub gate: &'static str,
    /// The side that failed.
    pub side: GateSide,
    /// The head the gate was observed at.
    pub at: BlockStamp,
    /// What the gate had to show.
    pub expected: GateExpectation,
    /// What it showed.
    pub observed: GateObservation,
}

impl fmt::Display for GateMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gate `{}` not shown {} the advance at {}: expected {}, observed {}",
            self.gate, self.side, self.at, self.expected, self.observed
        )
    }
}

/// The head moved while the clock relied on it, so an observation is not evidence about the
/// block the clock recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeadMove {
    /// The gate.
    pub gate: &'static str,
    /// The side of the advance the clock was on.
    pub side: GateSide,
    /// The head the clock relied on: the head before the advance, or the block it mined.
    pub expected: BlockStamp,
    /// The head the node served instead.
    pub found: BlockStamp,
}

impl fmt::Display for HeadMove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gate `{}`: the head moved {} the advance, from {} to {}; a probe only observes and \
             nothing else writes while the clock relies on a head",
            self.gate, self.side, self.expected, self.found
        )
    }
}

/// The block an advance mined is not a child of the head the advance started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OffHead {
    /// The head the advance started from.
    pub before: BlockStamp,
    /// The block the node reported as mined.
    pub after: BlockStamp,
    /// That block's parent hash.
    pub parent: B256,
}

impl fmt::Display for OffHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the advance mined {} on parent {}, not on the head {}",
            self.after, self.parent, self.before
        )
    }
}

/// Why the chain clock refused a move.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClockRefusal {
    /// Time moves forward by at least one second (ADR-003 C2).
    #[error("gate `{gate}`: an advance moves time forward by at least one second")]
    ZeroAdvance {
        /// The gate.
        gate: &'static str,
    },
    /// The advance is longer than [`MAX_ADVANCE_SECS`].
    #[error("gate `{gate}`: an advance of {secs} s exceeds the {max} s limit")]
    TooLong {
        /// The gate.
        gate: &'static str,
        /// Seconds requested.
        secs: u64,
        /// The limit.
        max: u64,
    },
    /// The advance would carry the timestamp past `u64::MAX`.
    #[error("gate `{gate}`: an advance of {secs} s from timestamp {from} overflows")]
    Overflow {
        /// The gate.
        gate: &'static str,
        /// Seconds requested.
        secs: u64,
        /// The head timestamp.
        from: u64,
    },
    /// [`ChainClock::mine`] mines 1 to [`MAX_MINED_BLOCKS`] blocks.
    #[error("mining {blocks} blocks is outside 1 to {MAX_MINED_BLOCKS}")]
    MineRange {
        /// Blocks requested.
        blocks: u64,
    },
    /// Clock RPCs go only to the loopback node the harness spawned (ADR-003 C3).
    #[error("clock RPCs go only to a loopback node, not {url}")]
    NotLoopback {
        /// The refused endpoint.
        url: String,
    },
    /// A threshold gate goes from nothing due before the advance to due after it, and no other
    /// way (ADR-003 C5 (c)).
    #[error("gate `{gate}`: a threshold gate goes from nothing due to due across the advance")]
    NotACrossing {
        /// The gate.
        gate: &'static str,
    },
    /// The advance is longer than the threshold gate's measured bound (ADR-003 C5 (c)).
    #[error(
        "gate `{gate}`: an advance of {secs} s exceeds the {max_secs} s the fixture's threshold was measured to need"
    )]
    BeyondMeasuredBound {
        /// The gate.
        gate: &'static str,
        /// Seconds requested.
        secs: u64,
        /// The gate's measured bound.
        max_secs: u64,
    },
    /// The head moved while the clock relied on it: during or after an observation, or before
    /// the clock took its turn to write. Before the advance the clock did not move; after it,
    /// the move is already logged and the advance is abandoned.
    #[error("{0}")]
    HeadMoved(Box<HeadMove>),
    /// Another advance started its `evm_increaseTime` + `evm_mine` pair and has not shown its
    /// gate after the move yet, so no other harness write may land; this write was refused
    /// before it reached the node.
    #[error(
        "an advance of {secs} s across gate `{gate}` has not shown its gate after the move yet; no other write lands before it has"
    )]
    AdvanceInProgress {
        /// The gate of the advance in progress.
        gate: &'static str,
        /// Its seconds.
        secs: u64,
    },
    /// An earlier advance stopped after it started its `evm_increaseTime` + `evm_mine` pair and
    /// before it showed its gate after the move (an RPC failure, a node that mined otherwise, a
    /// refusal after the move, or a dropped caller). A time change may be pending on the node, or
    /// time moved with no evidence after it, so the harness froze its node (`SIGSTOP`) and
    /// refuses every later call.
    #[error(
        "an advance of {secs} s across gate `{gate}` stopped before it showed its gate after the move; the node is frozen and this harness refuses every later call"
    )]
    Unconfirmed {
        /// The gate of the abandoned advance.
        gate: &'static str,
        /// Its seconds.
        secs: u64,
    },
    /// The gate did not show its expected state (ADR-003 C5). Before the advance this refusal
    /// leaves the clock untouched; after it, the move is already logged.
    #[error("{0}")]
    GateNotShown(Box<GateMismatch>),
    /// The node did not mine exactly the requested blocks.
    #[error("expected the head at block {expected}, the node is at block {found}")]
    BlockCount {
        /// Expected head number.
        expected: u64,
        /// Actual head number.
        found: u64,
    },
    /// The block the advance mined is not a child of the head it started from.
    #[error("{0}")]
    NotMinedOnHead(Box<OffHead>),
    /// The mined block's timestamp is not at least the previous one plus the advance.
    #[error("an advance of {secs} s from timestamp {before} mined timestamp {after}")]
    ShortAdvance {
        /// Seconds requested.
        secs: u64,
        /// Timestamp before.
        before: u64,
        /// Timestamp mined.
        after: u64,
    },
}

/// The fork's clock, bound to one harness node (ADR-003 amendment 1).
#[derive(Clone, Copy, Debug)]
pub struct ChainClock<'h> {
    harness: &'h EphemeralAnvilHarness,
}

impl<'h> ChainClock<'h> {
    /// The clock of `harness`'s node, over the harness's raw client on its loopback URL.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRefusal::NotLoopback`] for a node that is not on a loopback address.
    pub fn new(harness: &'h EphemeralAnvilHarness) -> Result<Self, ForkProofError> {
        require_loopback(harness.rpc_url())?;
        Ok(Self { harness })
    }

    /// The node's latest block (the harness's chain time follows it).
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Rpc`] when the head cannot be read,
    /// [`ForkProofError::AnvilProcess`] when the node the harness started has exited, and
    /// [`ClockRefusal::Unconfirmed`] once an advance was abandoned.
    pub async fn head(&self) -> Result<BlockStamp, ForkProofError> {
        let header = self.harness.latest_header().await?;
        Ok(BlockStamp::new(
            header.block_number,
            header.block_hash,
            header.timestamp,
        ))
    }

    /// Advances the chain by `secs` seconds across `gate`.
    ///
    /// The clock observes the gate with `probe` at the head and refuses unless it shows its
    /// "before" state and the head did not move. It then takes the harness's turn to write,
    /// checks the head once more, marks the advance as started, calls `evm_increaseTime(secs)`
    /// then `evm_mine`, logs the move, checks that exactly one block was mined on that head at
    /// least `secs` later, and gives the turn back. Finally it observes the gate's "after" state
    /// at the mined block and checks that the head is still that block. Only then is the advance
    /// confirmed; until then every other harness write is refused
    /// ([`ClockRefusal::AdvanceInProgress`]). The returned record is also logged.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Clock`] for a zero, too long or overflowing advance, a threshold
    /// gate that is not nothing due to due or exceeds its measured bound, a head that moved on
    /// either side, a gate not shown on either side, a node that did not mine as asked, another
    /// advance in progress, or a harness whose earlier advance was abandoned; RPC and probe
    /// failures pass through. Every refusal raised before the move leaves the chain clock
    /// untouched. Any error after the advance started (and a future dropped then) abandons it:
    /// the node is frozen and the harness refuses every later call
    /// ([`ClockRefusal::Unconfirmed`]).
    pub async fn advance<P: GateProbe + Sync>(
        &self,
        secs: u64,
        gate: GateEvidence,
        probe: &P,
    ) -> Result<ClockAdvance, ForkProofError> {
        check_request(secs, &gate)?;
        let before = self.head().await?;
        let observed = probe.observe(self, before).await?;
        self.require_head(gate.name, GateSide::Before, before)
            .await?;
        let earliest = earliest_after(gate.name, before, secs)?;
        let observed_before = require_shown(&gate, GateSide::Before, before, observed)?;

        let (pending, after) = self.move_clock(&gate, secs, before, earliest).await?;

        let observed = probe.observe(self, after).await?;
        self.require_head(gate.name, GateSide::After, after).await?;
        let observed_after = require_shown(&gate, GateSide::After, after, observed)?;
        pending.confirm();
        let advance = ClockAdvance {
            gate,
            seconds: secs,
            before,
            after,
            observed_before,
            observed_after,
        };
        tracing::info!("{advance}");
        Ok(advance)
    }

    /// The `evm_increaseTime(secs)` + `evm_mine` pair, in the harness's turn to write, from the
    /// head `before`. Returns the started advance, to be confirmed once its gate is shown after
    /// the move, and the mined block.
    async fn move_clock(
        &self,
        gate: &GateEvidence,
        secs: u64,
        before: BlockStamp,
        earliest: u64,
    ) -> Result<(PendingAdvance<'h>, BlockStamp), ForkProofError> {
        let turn = self.harness.write_turn().await?;
        self.require_head(gate.name, GateSide::Before, before)
            .await?;
        let pending = PendingAdvance::begin(self.harness, &turn, gate.name, secs);
        self.increase_time(secs).await?;
        self.mine_block().await?;
        let header = self.harness.latest_header().await?;
        let after = BlockStamp::new(header.block_number, header.block_hash, header.timestamp);
        tracing::info!(
            gate = gate.name,
            kind = gate.direction.kind(),
            secs,
            %before,
            %after,
            "chain clock advanced"
        );
        check_advance(before, after, header.parent_hash, secs, earliest)?;
        drop(turn);
        Ok((pending, after))
    }

    /// Refuses when the head is no longer `expected`, the block the clock relies on.
    async fn require_head(
        &self,
        gate: &'static str,
        side: GateSide,
        expected: BlockStamp,
    ) -> Result<(), ForkProofError> {
        let found = self.head().await?;
        if found == expected {
            Ok(())
        } else {
            Err(ClockRefusal::HeadMoved(Box::new(HeadMove {
                gate,
                side,
                expected,
                found,
            }))
            .into())
        }
    }

    /// Mines `blocks` (1 to [`MAX_MINED_BLOCKS`]) empty blocks with `evm_mine`, in the
    /// harness's turn to write, and returns the new head. This is local-fork settlement: one
    /// block per `apply.awaiting_depth`.
    ///
    /// Each block takes the node's next timestamp, as an automined transaction's block would:
    /// stock anvil 1.10 stamps it from its own clock, at least one second after the previous
    /// block, and base-anvil v1.5.1 keeps the head's timestamp. So `mine` moves time no further
    /// than mining as many transactions would; crossing a time gate is an [`Self::advance`].
    ///
    /// # Errors
    ///
    /// Returns [`ClockRefusal::MineRange`] for zero or too many blocks,
    /// [`ClockRefusal::BlockCount`] when the head did not move by exactly `blocks`,
    /// [`ClockRefusal::AdvanceInProgress`] while an advance has not shown its gate after the
    /// move, and [`ClockRefusal::Unconfirmed`] once an advance was abandoned; RPC failures and a
    /// node that exited pass through.
    pub async fn mine(&self, blocks: u64) -> Result<BlockStamp, ForkProofError> {
        if blocks == 0 || blocks > MAX_MINED_BLOCKS {
            return Err(ClockRefusal::MineRange { blocks }.into());
        }
        let _turn = self.harness.write_turn().await?;
        let before = self.head().await?;
        for _ in 0..blocks {
            self.mine_block().await?;
        }
        let after = self.head().await?;
        tracing::info!(blocks, %before, %after, "chain clock mined empty blocks");
        let expected = before.number.saturating_add(blocks);
        if after.number != expected {
            return Err(ClockRefusal::BlockCount {
                expected,
                found: after.number,
            }
            .into());
        }
        Ok(after)
    }

    /// `eth_call`s `probe` at block `at`, by hash; a revert is an observation. The caller and
    /// the callee are admitted as proof parties first.
    async fn call(
        &self,
        probe: &CallProbe,
        at: BlockStamp,
    ) -> Result<GateObservation, ForkProofError> {
        const ETH_CALL: &str = "eth_call";
        admit_account(probe.from, ProofRole::Submitter)?;
        admit_account(probe.to, ProofRole::Recipient)?;
        self.harness.chain_writes().require_usable()?;
        let request = TransactionRequest::default()
            .from(probe.from)
            .to(probe.to)
            .value(probe.value)
            .input(TransactionInput::new(Bytes::clone(&probe.input)));
        let block = BlockId::Hash(RpcBlockHash::from_hash(at.hash, Some(true)));
        let outcome: Result<Bytes, _> = self.rpc().request(ETH_CALL, (request, block)).await;
        self.harness.require_own_answer()?;
        match outcome {
            Ok(_) => Ok(GateObservation::Succeeded),
            Err(err) => match err.as_error_resp() {
                Some(payload) if is_revert(payload.code, &payload.message) => {
                    Ok(GateObservation::Reverted {
                        data: payload.as_revert_data().unwrap_or_default(),
                    })
                }
                _ => Err(node_rpc(ETH_CALL, &err)),
            },
        }
    }

    /// `evm_increaseTime(secs)` on the loopback node.
    async fn increase_time(&self, secs: u64) -> Result<(), ForkProofError> {
        let _: serde_json::Value = self
            .rpc()
            .request(INCREASE_TIME, [secs])
            .await
            .map_err(|e| node_rpc(INCREASE_TIME, &e))?;
        Ok(())
    }

    /// `evm_mine` on the loopback node.
    async fn mine_block(&self) -> Result<(), ForkProofError> {
        let _: serde_json::Value = self
            .rpc()
            .request_noparams(MINE)
            .await
            .map_err(|e| node_rpc(MINE, &e))?;
        Ok(())
    }

    const fn rpc(self) -> &'h RpcClient {
        self.harness.raw_rpc()
    }
}

fn node_rpc(method: &'static str, err: &impl fmt::Display) -> ForkProofError {
    ForkProofError::NodeRpc {
        method,
        detail: err.to_string(),
    }
}

fn require_loopback(url: &Url) -> Result<(), ClockRefusal> {
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => domain == "localhost",
        None => false,
    };
    if loopback {
        Ok(())
    } else {
        Err(ClockRefusal::NotLoopback {
            url: String::from(url.as_str()),
        })
    }
}

/// An advance moves time forward by 1 to [`MAX_ADVANCE_SECS`] seconds across a gate that
/// crosses: a threshold gate only from nothing due to due, and by at most its measured bound
/// (ADR-003 C2, C5).
fn check_request(secs: u64, gate: &GateEvidence) -> Result<(), ClockRefusal> {
    if secs == 0 {
        return Err(ClockRefusal::ZeroAdvance { gate: gate.name });
    }
    if secs > MAX_ADVANCE_SECS {
        return Err(ClockRefusal::TooLong {
            gate: gate.name,
            secs,
            max: MAX_ADVANCE_SECS,
        });
    }
    if let GateDirection::ThresholdCrossed {
        plan_before,
        plan_after,
        max_secs,
    } = gate.direction
    {
        if (plan_before, plan_after) != (PlanExpectation::NothingDue, PlanExpectation::Due) {
            return Err(ClockRefusal::NotACrossing { gate: gate.name });
        }
        if secs > max_secs {
            return Err(ClockRefusal::BeyondMeasuredBound {
                gate: gate.name,
                secs,
                max_secs,
            });
        }
    }
    Ok(())
}

/// The earliest timestamp an advance of `secs` from `before` may mine.
const fn earliest_after(
    gate: &'static str,
    before: BlockStamp,
    secs: u64,
) -> Result<u64, ClockRefusal> {
    match before.timestamp.checked_add(secs) {
        Some(earliest) => Ok(earliest),
        None => Err(ClockRefusal::Overflow {
            gate,
            secs,
            from: before.timestamp,
        }),
    }
}

/// `observed` if it is what `gate` must show on `side`, observed at `at`.
fn require_shown(
    gate: &GateEvidence,
    side: GateSide,
    at: BlockStamp,
    observed: GateObservation,
) -> Result<GateObservation, ClockRefusal> {
    let expected = gate.direction.expected(side);
    if expected.matches(&observed) {
        Ok(observed)
    } else {
        Err(ClockRefusal::GateNotShown(Box::new(GateMismatch {
            gate: gate.name,
            side,
            at,
            expected,
            observed,
        })))
    }
}

/// An advance of `secs` mines exactly one block, on the head `before`, at or after `earliest`
/// (ADR-003 C1, C2). `parent` is the mined block's parent hash.
fn check_advance(
    before: BlockStamp,
    after: BlockStamp,
    parent: B256,
    secs: u64,
    earliest: u64,
) -> Result<(), ClockRefusal> {
    let expected = before.number.saturating_add(1);
    if after.number != expected {
        return Err(ClockRefusal::BlockCount {
            expected,
            found: after.number,
        });
    }
    if parent != before.hash {
        return Err(ClockRefusal::NotMinedOnHead(Box::new(OffHead {
            before,
            after,
            parent,
        })));
    }
    if after.timestamp < earliest {
        return Err(ClockRefusal::ShortAdvance {
            secs,
            before: before.timestamp,
            after: after.timestamp,
        });
    }
    Ok(())
}

/// JSON-RPC code 3 is an execution revert; some nodes only say so in the message.
fn is_revert(code: i64, message: &str) -> bool {
    code == 3 || message.contains("revert")
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::Poll;
    use std::time::Duration;

    use alloy_sol_types::{SolCall, sol};
    use hpm_lowering::assertDeadlineCall;

    use super::*;
    use crate::fixtures::load_guard_creation_bytecode;
    use crate::harness::workspace_root_dir;
    use crate::node::{ANVIL_DEV_ACCOUNTS, AccountRefusal, AnvilLaunchConfig, ProofRole};

    sol! {
        /// The sAERO allocation cooldown error (`0xaa9a98df`).
        error CooldownActive();
        /// `HpmPostConditionGuard`'s deadline error.
        error DeadlineExpired(uint256 nowTs, uint256 deadline);
    }

    const ONE_ETH: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

    /// Initcode of a gate fixture whose runtime reverts with `selector` while
    /// `block.timestamp < opens_at` and succeeds afterwards (32 bytes, hand-assembled).
    fn time_gate_initcode(opens_at: u64, selector: [u8; 4]) -> Bytes {
        let mut runtime = vec![0x67]; // PUSH8 opens_at
        runtime.extend_from_slice(&opens_at.to_be_bytes());
        runtime.extend_from_slice(&[
            0x42, // TIMESTAMP
            0x10, // LT: block.timestamp < opens_at
            0x60, 0x0f, // PUSH1 revert label
            0x57, // JUMPI
            0x00, // STOP: the gate is open
            0x5b, // JUMPDEST
            0x63, // PUSH4 selector
        ]);
        runtime.extend_from_slice(&selector);
        runtime.extend_from_slice(&[
            0x60, 0xe0, 0x1b, // PUSH1 224, SHL
            0x60, 0x00, 0x52, // PUSH1 0, MSTORE
            0x60, 0x04, 0x60, 0x00, 0xfd, // REVERT(0, 4)
        ]);
        assert_eq!(runtime.len(), 32, "fixture runtime length");
        // CODECOPY(0, 12, 32), RETURN(0, 32): the runtime follows this 12-byte prologue.
        let mut initcode = vec![
            0x60, 0x20, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        initcode.extend_from_slice(&runtime);
        Bytes::from(initcode)
    }

    struct Fixture {
        harness: EphemeralAnvilHarness,
        caller: Address,
    }

    async fn local_node() -> Fixture {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let caller = harness.create_funded_eoa(ONE_ETH).await.unwrap().address();
        Fixture { harness, caller }
    }

    async fn deploy(fx: &Fixture, name: &'static str, initcode: Bytes) -> Address {
        let deployer = fx.harness.create_funded_eoa(ONE_ETH).await.unwrap();
        fx.harness
            .deploy_contract_signed(&deployer, name, initcode, 3_000_000)
            .await
            .unwrap()
            .0
    }

    async fn time_gate(fx: &Fixture, clock: &ChainClock<'_>, opens_in: u64) -> CallProbe {
        let opens_at = clock
            .head()
            .await
            .unwrap()
            .timestamp
            .saturating_add(opens_in);
        let gate = deploy(
            fx,
            "TimeGateFixture",
            time_gate_initcode(opens_at, CooldownActive::SELECTOR),
        )
        .await;
        CallProbe::new(fx.caller, gate, Bytes::new())
    }

    fn cooldown() -> GateEvidence {
        GateEvidence {
            name: "allocation cooldown",
            direction: GateDirection::OpensAfter(RevertExpectation::of::<CooldownActive>()),
        }
    }

    fn revert_data(observed: &GateObservation) -> &[u8] {
        match observed {
            GateObservation::Reverted { data } => data,
            GateObservation::Succeeded | GateObservation::Plan(_) => &[],
        }
    }

    /// Reports the plan as due once the head reaches `due_at`, like a per-second accrual.
    struct AccrualPlan {
        due_at: u64,
    }

    impl GateProbe for AccrualPlan {
        fn observe(
            &self,
            _clock: &ChainClock<'_>,
            at: BlockStamp,
        ) -> impl Future<Output = Result<GateObservation, ForkProofError>> + Send {
            std::future::ready(Ok(GateObservation::Plan(if at.timestamp >= self.due_at {
                PlanExpectation::Due
            } else {
                PlanExpectation::NothingDue
            })))
        }
    }

    #[tokio::test]
    async fn chain_clock_advance_opens_a_time_gate() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 1_000).await;

        let advance = clock.advance(2_000, cooldown(), &probe).await.unwrap();

        assert_eq!(
            advance.after.number,
            advance.before.number.saturating_add(1),
            "one block"
        );
        assert!(
            advance.after.timestamp >= advance.before.timestamp.saturating_add(2_000),
            "{advance}"
        );
        assert!(
            matches!(&advance.observed_before, GateObservation::Reverted { data } if data.as_ref() == CooldownActive::SELECTOR),
            "{advance}"
        );
        assert_eq!(advance.observed_after, GateObservation::Succeeded);
        assert_eq!(advance.seconds, 2_000);
        assert_eq!(clock.head().await.unwrap(), advance.after);
        assert_eq!(
            fx.harness.chain_time().now_unix_secs(),
            advance.after.timestamp,
            "runtimes read the advanced chain time"
        );
        let log = advance.to_string();
        assert!(
            log.contains("allocation cooldown") && log.contains("opens after"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn chain_clock_advance_closes_the_guard_deadline() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let guard = deploy(
            &fx,
            "HpmPostConditionGuard",
            load_guard_creation_bytecode(&workspace_root_dir()).unwrap(),
        )
        .await;
        let deadline = clock.head().await.unwrap().timestamp.saturating_add(600);
        let probe = CallProbe::new(
            fx.caller,
            guard,
            Bytes::from(
                assertDeadlineCall {
                    deadline: U256::from(deadline),
                }
                .abi_encode(),
            ),
        );
        let gate = GateEvidence {
            name: "approval deadline",
            direction: GateDirection::ClosesAfter(RevertExpectation::of::<DeadlineExpired>()),
        };

        let advance = clock.advance(1_200, gate, &probe).await.unwrap();

        assert_eq!(advance.observed_before, GateObservation::Succeeded);
        let decoded = DeadlineExpired::abi_decode(revert_data(&advance.observed_after)).unwrap();
        assert_eq!(decoded.deadline, U256::from(deadline));
        assert_eq!(decoded.nowTs, U256::from(advance.after.timestamp));
    }

    #[tokio::test]
    async fn chain_clock_advance_crosses_a_policy_threshold() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = AccrualPlan {
            due_at: clock.head().await.unwrap().timestamp.saturating_add(3_600),
        };
        let gate = GateEvidence {
            name: "compounding threshold",
            direction: GateDirection::ThresholdCrossed {
                plan_before: PlanExpectation::NothingDue,
                plan_after: PlanExpectation::Due,
                max_secs: 3_600,
            },
        };

        let advance = clock.advance(3_600, gate, &probe).await.unwrap();

        assert_eq!(
            advance.observed_before,
            GateObservation::Plan(PlanExpectation::NothingDue)
        );
        assert_eq!(
            advance.observed_after,
            GateObservation::Plan(PlanExpectation::Due)
        );
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_zero_or_too_long_advance_without_moving() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 1_000).await;
        let head = clock.head().await.unwrap();

        let err = clock.advance(0, cooldown(), &probe).await.unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::Clock(ClockRefusal::ZeroAdvance {
                    gate: "allocation cooldown"
                })
            ),
            "{err}"
        );
        for secs in [MAX_ADVANCE_SECS.saturating_add(1), u64::MAX] {
            let err = clock.advance(secs, cooldown(), &probe).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    ForkProofError::Clock(ClockRefusal::TooLong { secs: refused, max: MAX_ADVANCE_SECS, .. })
                        if refused == secs
                ),
                "{err}"
            );
        }
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
        assert_eq!(
            fx.harness.chain_time().now_unix_secs(),
            head.timestamp,
            "chain time untouched"
        );
    }

    #[test]
    fn chain_clock_refuses_an_overflowing_advance() {
        let near_end = BlockStamp::new(1, B256::ZERO, u64::MAX.saturating_sub(10));
        assert_eq!(earliest_after("gate", near_end, 10), Ok(u64::MAX));
        assert_eq!(
            earliest_after("gate", near_end, 11),
            Err(ClockRefusal::Overflow {
                gate: "gate",
                secs: 11,
                from: near_end.timestamp
            })
        );
    }

    /// Lands a funding transfer while it observes, so it changes the chain it reports on.
    struct MiningProbe;

    impl GateProbe for MiningProbe {
        async fn observe(
            &self,
            clock: &ChainClock<'_>,
            _at: BlockStamp,
        ) -> Result<GateObservation, ForkProofError> {
            clock.harness.create_funded_eoa(U256::from(1_u8)).await?;
            Ok(GateObservation::Reverted {
                data: Bytes::copy_from_slice(&CooldownActive::SELECTOR),
            })
        }
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_probe_that_moves_the_head() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let head = clock.head().await.unwrap();

        let err = clock
            .advance(2_000, cooldown(), &MiningProbe)
            .await
            .unwrap_err();

        assert!(
            matches!(
                &err,
                ForkProofError::Clock(ClockRefusal::HeadMoved(moved))
                    if moved.side == GateSide::Before
                        && moved.expected == head
                        && moved.found.number == head.number.saturating_add(1)
            ),
            "{err}"
        );
        let now = clock.head().await.unwrap();
        assert!(
            now.timestamp < head.timestamp.saturating_add(2_000),
            "the clock did not move: {head} -> {now}"
        );
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_gate_not_shown_before_without_moving() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        // Opens at the current head: already open, so an advance would prove nothing.
        let probe = time_gate(&fx, &clock, 0).await;
        let head = clock.head().await.unwrap();

        let err = clock.advance(2_000, cooldown(), &probe).await.unwrap_err();

        assert!(
            matches!(
                &err,
                ForkProofError::Clock(ClockRefusal::GateNotShown(mismatch))
                    if mismatch.side == GateSide::Before
                        && mismatch.at == head
                        && matches!(mismatch.expected, GateExpectation::Revert(_))
                        && mismatch.observed == GateObservation::Succeeded
            ),
            "{err}"
        );
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    #[tokio::test]
    async fn chain_clock_refuses_an_advance_that_leaves_the_gate_closed() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 100_000).await;
        let head = clock.head().await.unwrap();

        let err = clock.advance(100, cooldown(), &probe).await.unwrap_err();

        assert!(
            matches!(
                &err,
                ForkProofError::Clock(ClockRefusal::GateNotShown(mismatch))
                    if mismatch.side == GateSide::After
                        && mismatch.at.number == head.number.saturating_add(1)
                        && mismatch.at.timestamp >= head.timestamp.saturating_add(100)
                        && mismatch.expected == GateExpectation::Success
                        && matches!(mismatch.observed, GateObservation::Reverted { .. })
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn chain_clock_mines_empty_blocks() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let before = clock.head().await.unwrap();

        let after = clock.mine(3).await.unwrap();

        assert_eq!(after.number, before.number.saturating_add(3));
        assert!(after.timestamp >= before.timestamp, "forward only");
        assert_eq!(clock.head().await.unwrap(), after);
        for blocks in [0, MAX_MINED_BLOCKS.saturating_add(1)] {
            assert!(matches!(
                clock.mine(blocks).await.unwrap_err(),
                ForkProofError::Clock(ClockRefusal::MineRange { blocks: refused }) if refused == blocks
            ));
        }
        assert_eq!(
            clock.head().await.unwrap(),
            after,
            "refused counts mine nothing"
        );
    }

    #[test]
    fn chain_clock_refuses_short_or_backward_heads() {
        let stamp = |number, timestamp| BlockStamp::new(number, B256::repeat_byte(0x0b), timestamp);
        let before = stamp(100, 1_000);
        let check = |after| check_advance(before, after, before.hash, 60, 1_060);
        assert_eq!(check(stamp(101, 1_060)), Ok(()));
        assert_eq!(check(stamp(101, 1_061)), Ok(()));
        assert_eq!(
            check(stamp(101, 1_059)),
            Err(ClockRefusal::ShortAdvance {
                secs: 60,
                before: 1_000,
                after: 1_059
            })
        );
        assert_eq!(
            check(stamp(101, 999)),
            Err(ClockRefusal::ShortAdvance {
                secs: 60,
                before: 1_000,
                after: 999
            }),
            "time never moves back"
        );
        for found in [100, 102] {
            assert_eq!(
                check(stamp(found, 2_000)),
                Err(ClockRefusal::BlockCount {
                    expected: 101,
                    found
                }),
                "exactly one block"
            );
        }
        // Integrity review nit / races review R3: a block at the right height and time that is
        // not a child of the head (another node's block) is refused.
        let elsewhere = BlockStamp::new(101, B256::repeat_byte(0x0c), 1_060);
        let parent = B256::repeat_byte(0x0d);
        assert_eq!(
            check_advance(before, elsewhere, parent, 60, 1_060),
            Err(ClockRefusal::NotMinedOnHead(Box::new(OffHead {
                before,
                after: elsewhere,
                parent
            })))
        );
    }

    fn shows(direction: &GateDirection, side: GateSide, observed: &GateObservation) -> bool {
        direction.expected(side).matches(observed)
    }

    #[test]
    fn chain_clock_gate_directions_show_both_sides() {
        let cooldown = RevertExpectation::of::<CooldownActive>();
        let reverted = GateObservation::Reverted {
            data: Bytes::copy_from_slice(&CooldownActive::SELECTOR),
        };
        let other_revert = GateObservation::Reverted {
            data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        };
        let bare_revert = GateObservation::Reverted { data: Bytes::new() };
        let ok = GateObservation::Succeeded;
        let due = GateObservation::Plan(PlanExpectation::Due);
        let idle = GateObservation::Plan(PlanExpectation::NothingDue);

        let opens = GateDirection::OpensAfter(cooldown);
        assert!(shows(&opens, GateSide::Before, &reverted));
        assert!(shows(&opens, GateSide::After, &ok));
        for wrong in [&ok, &other_revert, &bare_revert, &due] {
            assert!(!shows(&opens, GateSide::Before, wrong), "{wrong}");
        }
        assert!(!shows(&opens, GateSide::After, &reverted));

        let closes = GateDirection::ClosesAfter(cooldown);
        assert!(shows(&closes, GateSide::Before, &ok));
        assert!(shows(&closes, GateSide::After, &reverted));
        assert!(!shows(&closes, GateSide::After, &other_revert));
        assert!(!shows(&closes, GateSide::Before, &reverted));

        let threshold = GateDirection::ThresholdCrossed {
            plan_before: PlanExpectation::NothingDue,
            plan_after: PlanExpectation::Due,
            max_secs: 3_600,
        };
        assert!(shows(&threshold, GateSide::Before, &idle));
        assert!(shows(&threshold, GateSide::After, &due));
        assert!(!shows(&threshold, GateSide::Before, &due));
        assert!(!shows(&threshold, GateSide::After, &ok));
        assert_eq!(
            opens.expected(GateSide::Before),
            GateExpectation::Revert(cooldown)
        );
        assert_eq!(
            opens.expected(GateSide::Before).to_string(),
            "a revert with CooldownActive() (0xaa9a98df)"
        );
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_threshold_that_does_not_change_the_plan() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let head = clock.head().await.unwrap();
        for plan in [PlanExpectation::NothingDue, PlanExpectation::Due] {
            let gate = GateEvidence {
                name: "flat threshold",
                direction: GateDirection::ThresholdCrossed {
                    plan_before: plan,
                    plan_after: plan,
                    max_secs: 3_600,
                },
            };
            let err = clock
                .advance(60, gate, &AccrualPlan { due_at: 0 })
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ForkProofError::Clock(ClockRefusal::NotACrossing {
                        gate: "flat threshold"
                    })
                ),
                "{err}"
            );
        }
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    /// Reports the plan due before the advance and nothing due after it: the reverse of a
    /// threshold crossing.
    struct DecayingPlan {
        due_until: u64,
    }

    impl GateProbe for DecayingPlan {
        fn observe(
            &self,
            _clock: &ChainClock<'_>,
            at: BlockStamp,
        ) -> impl Future<Output = Result<GateObservation, ForkProofError>> + Send {
            std::future::ready(Ok(GateObservation::Plan(
                if at.timestamp < self.due_until {
                    PlanExpectation::Due
                } else {
                    PlanExpectation::NothingDue
                },
            )))
        }
    }

    /// ADR-003 C5 (c): a threshold gate goes from nothing due to due, never the other way.
    #[tokio::test]
    async fn chain_clock_refuses_a_reversed_threshold_without_moving() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let head = clock.head().await.unwrap();
        let gate = GateEvidence {
            name: "reversed threshold",
            direction: GateDirection::ThresholdCrossed {
                plan_before: PlanExpectation::Due,
                plan_after: PlanExpectation::NothingDue,
                max_secs: 3_600,
            },
        };
        let probe = DecayingPlan {
            due_until: head.timestamp.saturating_add(60),
        };

        let err = clock.advance(3_600, gate, &probe).await.unwrap_err();

        assert!(
            matches!(
                err,
                ForkProofError::Clock(ClockRefusal::NotACrossing {
                    gate: "reversed threshold"
                })
            ),
            "{err}"
        );
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    /// A gate probe's caller and callee are proof parties: no dev account plays either part
    /// (ADR-003, design §11.3).
    #[tokio::test]
    async fn chain_clock_call_probe_refuses_dev_accounts_without_moving() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 1_000).await;
        let head = clock.head().await.unwrap();
        let dev = |index: usize| ANVIL_DEV_ACCOUNTS.get(index).copied().unwrap();
        let cases = [
            (dev(5), probe.to, ProofRole::Submitter, 5),
            (probe.from, dev(5), ProofRole::Recipient, 5),
            (dev(0), probe.to, ProofRole::Submitter, 0),
            (probe.from, dev(0), ProofRole::Recipient, 0),
        ];
        for (from, to, role, index) in cases {
            let dev_probe = CallProbe::new(from, to, Bytes::new());
            let err = clock
                .advance(2_000, cooldown(), &dev_probe)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ForkProofError::AccountRefused {
                        role: refused_role,
                        reason: AccountRefusal::DevAccount { index: refused },
                        ..
                    } if refused_role == role && refused == index
                ),
                "dev #{index} as {role}: {err}"
            );
        }
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    /// Another client of the node, as a runtime's broadcaster is: it never takes the harness's
    /// turn to write.
    fn other_client(harness: &EphemeralAnvilHarness) -> RpcClient {
        RpcClient::new_http_with_client(
            hpm_rpc::build_strict_erpc_http_client().unwrap(),
            harness.rpc_url().clone(),
        )
    }

    /// Shows the gate shut, then has another client of the node mine a block while it observes
    /// the "after" side, so its "after" evidence is about a later block than the one the
    /// advance mined.
    struct MovesHeadAfter {
        calls: std::sync::atomic::AtomicU8,
        other: RpcClient,
    }

    impl GateProbe for MovesHeadAfter {
        async fn observe(
            &self,
            _clock: &ChainClock<'_>,
            _at: BlockStamp,
        ) -> Result<GateObservation, ForkProofError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(GateObservation::Reverted {
                    data: Bytes::copy_from_slice(&CooldownActive::SELECTOR),
                });
            }
            let _: serde_json::Value = self
                .other
                .request_noparams(MINE)
                .await
                .map_err(|e| node_rpc(MINE, &e))?;
            Ok(GateObservation::Succeeded)
        }
    }

    /// The "after" evidence is about the block the advance mined, or the advance is refused and
    /// abandoned.
    #[tokio::test]
    async fn chain_clock_refuses_after_evidence_from_a_later_head() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let head = clock.head().await.unwrap();
        let probe = MovesHeadAfter {
            calls: std::sync::atomic::AtomicU8::new(0),
            other: other_client(&fx.harness),
        };

        let err = clock.advance(2_000, cooldown(), &probe).await.unwrap_err();

        assert!(
            matches!(
                &err,
                ForkProofError::Clock(ClockRefusal::HeadMoved(moved))
                    if moved.side == GateSide::After
                        && moved.expected.number == head.number.saturating_add(1)
                        && moved.found.number == head.number.saturating_add(2)
            ),
            "{err}"
        );
        assert!(
            matches!(
                clock.head().await,
                Err(ForkProofError::Clock(ClockRefusal::Unconfirmed {
                    gate: "allocation cooldown",
                    secs: 2_000
                }))
            ),
            "an advance refused after the move is abandoned"
        );
    }

    /// Tries a write through the harness while it observes the "after" side, and keeps the
    /// outcome.
    struct WritesWhileShowingAfter {
        calls: std::sync::atomic::AtomicU8,
        write: parking_lot::Mutex<Option<Result<(), ForkProofError>>>,
    }

    impl GateProbe for WritesWhileShowingAfter {
        async fn observe(
            &self,
            clock: &ChainClock<'_>,
            _at: BlockStamp,
        ) -> Result<GateObservation, ForkProofError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(GateObservation::Reverted {
                    data: Bytes::copy_from_slice(&CooldownActive::SELECTOR),
                });
            }
            let write = clock.harness.create_funded_eoa(U256::from(1_u8)).await;
            *self.write.lock() = Some(write.map(|_| ()));
            Ok(GateObservation::Succeeded)
        }
    }

    /// Races review R2: no harness write lands between the move and its "after" evidence; one
    /// that tries is refused before it reaches the node, and the advance completes.
    #[tokio::test]
    async fn chain_clock_refuses_a_harness_write_until_the_gate_is_shown_after() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = WritesWhileShowingAfter {
            calls: std::sync::atomic::AtomicU8::new(0),
            write: parking_lot::Mutex::new(None),
        };

        let advance = clock.advance(2_000, cooldown(), &probe).await.unwrap();

        assert!(
            matches!(
                probe.write.lock().take(),
                Some(Err(ForkProofError::Clock(
                    ClockRefusal::AdvanceInProgress {
                        gate: "allocation cooldown",
                        secs: 2_000
                    }
                )))
            ),
            "a write during the after observation is refused"
        );
        assert_eq!(clock.head().await.unwrap(), advance.after, "nothing landed");
        fx.harness
            .create_funded_eoa(U256::from(1_u8))
            .await
            .unwrap();
        fx.harness.finish().await.unwrap();
    }

    fn threshold(name: &'static str, max_secs: u64) -> GateEvidence {
        GateEvidence {
            name,
            direction: GateDirection::ThresholdCrossed {
                plan_before: PlanExpectation::NothingDue,
                plan_after: PlanExpectation::Due,
                max_secs,
            },
        }
    }

    /// ADR-003 C5 (c): a threshold advance is no longer than the duration measured for it.
    #[tokio::test]
    async fn chain_clock_refuses_a_threshold_advance_beyond_its_measured_bound() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let head = clock.head().await.unwrap();
        let probe = AccrualPlan {
            due_at: head.timestamp.saturating_add(600),
        };

        let err = clock
            .advance(601, threshold("measured threshold", 600), &probe)
            .await
            .unwrap_err();

        assert!(
            matches!(
                err,
                ForkProofError::Clock(ClockRefusal::BeyondMeasuredBound {
                    gate: "measured threshold",
                    secs: 601,
                    max_secs: 600
                })
            ),
            "{err}"
        );
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
        let advance = clock
            .advance(600, threshold("measured threshold", 600), &probe)
            .await
            .unwrap();
        assert_eq!(
            advance.observed_after,
            GateObservation::Plan(PlanExpectation::Due),
            "the bound itself is admitted"
        );
    }

    /// A call probe reads the block it is given, by hash, not whatever the head is by then.
    #[tokio::test]
    async fn chain_clock_call_probe_observes_the_block_it_is_given() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 1_000).await;
        let shut = clock.head().await.unwrap();

        let advance = clock.advance(2_000, cooldown(), &probe).await.unwrap();

        assert!(
            matches!(
                probe.observe(&clock, shut).await.unwrap(),
                GateObservation::Reverted { .. }
            ),
            "the gate is still shut at {shut}"
        );
        assert_eq!(
            probe.observe(&clock, advance.after).await.unwrap(),
            GateObservation::Succeeded
        );
        let mut unknown = advance.after;
        unknown.hash = B256::repeat_byte(0x5a);
        assert!(
            matches!(
                probe.observe(&clock, unknown).await,
                Err(ForkProofError::NodeRpc {
                    method: "eth_call",
                    ..
                })
            ),
            "a block the node does not have is an error, not an observation"
        );
    }

    /// Clock moves and other writes take turns, so a block mined concurrently never lands
    /// between `evm_increaseTime` and `evm_mine`, nor between the move and its "after" evidence:
    /// a mine that comes while the advance is in progress is refused, and no time change leaks.
    #[tokio::test]
    async fn chain_clock_serialises_an_advance_with_a_concurrent_mine() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        for delay_ms in 0..16_u64 {
            let start = clock.head().await.unwrap();
            let probe = AccrualPlan {
                due_at: start.timestamp.saturating_add(60),
            };
            let (advanced, mined) = tokio::join!(
                clock.advance(60, threshold("concurrent threshold", 60), &probe),
                async {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    clock.mine(1).await
                }
            );
            let end = clock.head().await.unwrap();
            let moved = start.timestamp.saturating_add(60);
            let safe = match (&advanced, &mined) {
                // The mine took the turn first: the advance refused before it moved.
                (Err(ForkProofError::Clock(ClockRefusal::HeadMoved(head))), Ok(mined))
                    if head.side == GateSide::Before =>
                {
                    *mined == end
                        && end.number == start.number.saturating_add(1)
                        && end.timestamp < moved
                }
                // Both landed: the mine before the advance looked, or after it was confirmed.
                (Ok(advance), Ok(mined)) => {
                    end.number == start.number.saturating_add(2)
                        && if mined.number < advance.after.number {
                            mined.timestamp < moved
                        } else {
                            *mined == end
                        }
                }
                // The mine came while the advance was in progress and never reached the node.
                (
                    Ok(advance),
                    Err(ForkProofError::Clock(ClockRefusal::AdvanceInProgress {
                        gate: "concurrent threshold",
                        secs: 60,
                    })),
                ) => advance.after == end && end.number == start.number.saturating_add(1),
                _ => false,
            };
            assert!(
                safe,
                "delay {delay_ms} ms: {advanced:?}, {mined:?}, {start} -> {end}"
            );
        }
    }

    /// Polls `future` once.
    async fn poll_once<F: Future + ?Sized>(mut future: Pin<&mut F>) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    /// Reports the plan like [`AccrualPlan`], yielding once inside every observation so a caller
    /// can drop the advance there, and records whether it observed the block the advance mined.
    struct YieldingAccrual {
        start: BlockStamp,
        saw_after: std::sync::atomic::AtomicBool,
    }

    impl GateProbe for YieldingAccrual {
        async fn observe(
            &self,
            _clock: &ChainClock<'_>,
            at: BlockStamp,
        ) -> Result<GateObservation, ForkProofError> {
            if at.number > self.start.number {
                self.saw_after.store(true, Ordering::SeqCst);
            }
            tokio::task::yield_now().await;
            Ok(GateObservation::Plan(
                if at.timestamp >= self.start.timestamp.saturating_add(600) {
                    PlanExpectation::Due
                } else {
                    PlanExpectation::NothingDue
                },
            ))
        }
    }

    /// Where a test drops an advance.
    #[derive(Clone, Copy, Debug)]
    enum Cut {
        /// After this many polls.
        AtPoll(u32),
        /// At the first poll that leaves the `evm_increaseTime` + `evm_mine` pair started.
        DuringPair,
        /// At the first poll that leaves the probe observing the block the advance mined.
        AfterMove,
    }

    /// How an advance dropped at a [`Cut`] left the harness.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CutOutcome {
        /// The advance completed before the cut.
        Finished,
        /// Nothing moved, and the harness still writes.
        Untouched,
        /// The advance was abandoned: every call is refused and the node is frozen. `after_move`
        /// when the probe had already observed the mined block.
        Abandoned { after_move: bool },
    }

    /// Runs an advance of 600 s on a fresh node, drops it at `cut`, and checks the harness it
    /// leaves: either untouched and writable, or abandoned, refusing every call, with a node
    /// that answers no other client either (a runtime's broadcaster cannot land a block).
    async fn drop_advance_at(cut: Cut) -> CutOutcome {
        let unconfirmed = |err: &ForkProofError| {
            matches!(
                err,
                ForkProofError::Clock(ClockRefusal::Unconfirmed {
                    gate: "dropped",
                    secs: 600
                })
            )
        };
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let clock = ChainClock::new(&harness).unwrap();
        let start = clock.head().await.unwrap();
        let probe = YieldingAccrual {
            start,
            saw_after: std::sync::atomic::AtomicBool::new(false),
        };
        let mut advance = Box::pin(clock.advance(600, threshold("dropped", 600), &probe));
        let mut polls = 0_u32;
        let finished = loop {
            if poll_once(advance.as_mut()).await.is_ready() {
                break true;
            }
            polls = polls.saturating_add(1);
            let saw_after = probe.saw_after.load(Ordering::SeqCst);
            let reached = match cut {
                Cut::AtPoll(at) => polls >= at,
                Cut::DuringPair => harness.chain_writes().advancing() && !saw_after,
                Cut::AfterMove => saw_after,
            };
            if reached {
                break false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        drop(advance);
        if finished {
            harness.finish().await.unwrap();
            return CutOutcome::Finished;
        }
        if !harness.chain_writes().abandoned() {
            assert_eq!(
                clock.head().await.unwrap(),
                start,
                "{cut:?}: an advance that was not abandoned moved nothing"
            );
            let next = clock.mine(1).await.unwrap();
            assert!(
                next.timestamp < start.timestamp.saturating_add(600),
                "{cut:?}: a dropped advance leaked into {next}"
            );
            harness.finish().await.unwrap();
            return CutOutcome::Untouched;
        }
        assert!(
            clock.head().await.as_ref().is_err_and(unconfirmed),
            "{cut:?}: reads refused"
        );
        assert!(
            clock.mine(1).await.as_ref().is_err_and(unconfirmed),
            "{cut:?}: mines refused"
        );
        assert!(
            harness
                .create_funded_eoa(U256::from(1_u8))
                .await
                .as_ref()
                .is_err_and(unconfirmed),
            "{cut:?}: transactions refused"
        );
        let other = other_client(&harness);
        let mined = tokio::time::timeout(
            Duration::from_millis(300),
            other.request_noparams::<serde_json::Value>(MINE),
        )
        .await;
        assert!(
            mined.is_err(),
            "{cut:?}: another client mined on an abandoned advance: {mined:?}"
        );
        assert!(
            harness.finish().await.as_ref().is_err_and(unconfirmed),
            "{cut:?}: finish"
        );
        CutOutcome::Abandoned {
            after_move: probe.saw_after.load(Ordering::SeqCst),
        }
    }

    /// Integrity review ISSUE 2 and races review R2: an advance dropped between
    /// `evm_increaseTime` and `evm_mine`, or after the move but before its "after" evidence, is
    /// abandoned: the harness refuses every call and its node, frozen, lands no block for any
    /// other client, so a pending time change never reaches an unlogged block. Dropped at any
    /// other poll, it moved nothing or completed.
    #[tokio::test]
    async fn chain_clock_a_dropped_advance_leaves_no_unlogged_time_change() {
        assert_eq!(
            drop_advance_at(Cut::DuringPair).await,
            CutOutcome::Abandoned { after_move: false },
            "dropped inside the pair"
        );
        assert_eq!(
            drop_advance_at(Cut::AfterMove).await,
            CutOutcome::Abandoned { after_move: true },
            "dropped while the gate was shown after the move"
        );
        for at in 1_u32.. {
            if drop_advance_at(Cut::AtPoll(at)).await == CutOutcome::Finished {
                break;
            }
        }
    }

    #[test]
    fn chain_clock_talks_only_to_loopback_nodes() {
        for url in [
            "http://127.0.0.1:8545",
            "http://127.9.9.9:1",
            "http://[::1]:8545",
            "http://localhost:8545",
        ] {
            assert_eq!(require_loopback(&Url::parse(url).unwrap()), Ok(()), "{url}");
        }
        for url in [
            "https://mainnet.base.org",
            "http://10.0.0.7:8545",
            "http://erpc.internal:4000/main/evm/8453",
            "http://[2001:db8::1]:8545",
        ] {
            assert!(
                matches!(
                    require_loopback(&Url::parse(url).unwrap()),
                    Err(ClockRefusal::NotLoopback { .. })
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn chain_clock_reverts_are_recognised_by_code_or_message() {
        assert!(is_revert(3, "execution reverted: custom error 0xaa9a98df"));
        assert!(is_revert(-32_003, "execution reverted"));
        assert!(!is_revert(-32_000, "header not found"));
    }

    #[test]
    fn chain_clock_time_never_moves_back() {
        let time = ChainTime::starting_at(1_000);
        time.observe_head(900);
        assert_eq!(time.now_unix_secs(), 1_000);
        time.observe_head(1_500);
        assert_eq!(time.now_unix_secs(), 1_500);
        let broadcaster_clock = time.broadcast_clock();
        time.observe_head(2_000);
        assert_eq!(
            broadcaster_clock.now_unix_secs().unwrap(),
            2_000,
            "broadcasters follow the chain"
        );
    }
}
