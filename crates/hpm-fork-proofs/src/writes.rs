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

use std::sync::Arc;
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

/// The gate's state.
#[derive(Debug)]
struct GateState {
    phase: Phase,
    /// A [`WritePermit`] is held.
    permit: bool,
    /// Transactions submitted whose receipt has not been seen yet.
    unsettled: Vec<B256>,
    /// How long an unsettled transaction may take to show its receipt ([`SETTLE_TIMEOUT`]).
    settle_timeout: Duration,
}

impl Default for GateState {
    fn default() -> Self {
        Self {
            phase: Phase::Open,
            permit: false,
            unsettled: Vec::new(),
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
        if state.unsettled.contains(&tx_hash) {
            return Err(WriteRefusal::AlreadyUnsettled { tx_hash }.into());
        }
        state.unsettled.push(tx_hash);
        Ok(())
    }

    /// Records `tx_hash` as submitted (before it is sent).
    fn submitted(&self, tx_hash: B256) {
        self.state.lock().unsettled.push(tx_hash);
    }

    /// `tx_hash` settled: its receipt was seen, or the node refused it.
    pub(crate) fn settled(&self, tx_hash: B256) {
        self.state.lock().unsettled.retain(|hash| *hash != tx_hash);
        self.settled_notify.notify_waiters();
    }

    fn is_unsettled(&self, tx_hash: B256) -> bool {
        self.state.lock().unsettled.contains(&tx_hash)
    }

    fn next_unsettled(&self) -> Option<B256> {
        self.state.lock().unsettled.first().copied()
    }

    /// Waits until every unsettled transaction shows its receipt or is settled concurrently (e.g.
    /// when detached [`send_recorded`] observes a JSON-RPC refusal from the node). One that does
    /// not settle within the settle timeout ([`SETTLE_TIMEOUT`]) retires the link.
    pub(crate) async fn settle(&self, link: &NodeLink) -> Result<(), ForkProofError> {
        let settle_timeout = self.state.lock().settle_timeout;
        while let Some(tx_hash) = self.next_unsettled() {
            let started = Instant::now();
            let receipt = tokio::time::timeout(settle_timeout, async {
                let mut backoff = PollBackoff::new(1, SETTLE_POLL_CAP_MS);
                loop {
                    // Register the Notify waiter BEFORE checking `is_unsettled` so a concurrent
                    // `settled(tx_hash)` from `send_recorded` cannot race between check and await!
                    let notified = self.settled_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !self.is_unsettled(tx_hash) {
                        return Ok::<(), LinkError>(());
                    }
                    let receipt: Option<Value> = tokio::select! {
                        biased;
                        () = notified.as_mut() => {
                            if !self.is_unsettled(tx_hash) {
                                return Ok::<(), LinkError>(());
                            }
                            continue;
                        }
                        res = link.request(NodeMethod::GetTransactionReceipt, (tx_hash,)) => res?,
                    };
                    if receipt.is_some() || !self.is_unsettled(tx_hash) {
                        return Ok::<(), LinkError>(());
                    }
                    let sleep_notified = self.settled_notify.notified();
                    tokio::pin!(sleep_notified);
                    sleep_notified.as_mut().enable();
                    if !self.is_unsettled(tx_hash) {
                        return Ok::<(), LinkError>(());
                    }
                    let remaining = settle_timeout
                        .saturating_sub(started.elapsed())
                        .min(SETTLE_POLL);
                    let delay = backoff.next_delay(remaining);
                    tokio::select! {
                        biased;
                        () = sleep_notified => {}
                        () = tokio::time::sleep(delay) => {}
                    }
                }
            })
            .await;
            let Ok(receipt) = receipt else {
                // Re-check once after timeout in case concurrent settlement beat retirement.
                if !self.is_unsettled(tx_hash) {
                    continue;
                }
                link.retire(Retirement::Unsettled { tx_hash });
                return Err(WriteRefusal::Unsettled { tx_hash }.into());
            };
            receipt?;
            self.settled(tx_hash);
        }
        Ok(())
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
            self.state.lock().unsettled.clone()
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
}
