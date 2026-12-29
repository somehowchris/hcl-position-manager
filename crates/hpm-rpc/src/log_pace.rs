//! Pace of `eth_getLogs` calls, shared by every scan of one client on one chain.
//!
//! Gateways grant a fixed number of log calls per second. Scans that back off on their own keep
//! colliding in the same second, so all of them queue here once the node refuses a call.
//!
//! - Nothing is delayed or counted until the first refusal.
//! - After a refusal, single calls test the node after growing pauses. Once one is granted, calls
//!   leave at an even rate. It drops with each new refusal and is raised while there is none.
//! - When every call was refused for [`GIVE_UP_AFTER`], all waiting scans fail. Until a call is
//!   granted, or nobody has asked for [`IDLE_RESET`], later scans fail on their first refusal.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

/// Time without a single granted call after which scans fail.
///
/// Shorter than the API's 30 s request deadline, so that its callers see the reason.
pub(crate) const GIVE_UP_AFTER: Duration = Duration::from_secs(20);

/// Refused tries of one window after which its scan fails, even if other calls are granted.
pub(crate) const MAX_REFUSALS_PER_WINDOW: u8 = 16;

/// Calls per second right after the first refusal.
const START_RATE: u32 = 8;
/// Pacing ends above this many calls per second.
const MAX_RATE: u32 = 128;
const FIRST_PAUSE: Duration = Duration::from_millis(250);
/// A slot left unused for this long means that the scans which were refused are gone.
const IDLE_RESET: Duration = Duration::from_secs(5);
/// Pacing ends after this long without a refusal.
const QUIET_RESET: Duration = Duration::from_secs(30);

/// The node refused every log call for [`GIVE_UP_AFTER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

/// Marks the start of a scan. The scan fails with the first give-up after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScanStart(u32);

/// Permission to send one request. `None` if it left unpaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ticket(Option<u32>);

/// What the node said about the calls of one request.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Reply {
    pub(crate) granted: u32,
    pub(crate) refused: u32,
    /// Delay asked for by the node.
    pub(crate) retry_after: Option<Duration>,
}

#[derive(Debug)]
pub(crate) struct LogPace {
    paced: AtomicBool,
    give_ups: AtomicU32,
    /// Lets one caller at a time wait for the next slot, in order of arrival.
    turn: Semaphore,
    state: watch::Sender<State>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Growth {
    /// No granted rate was refused yet, so double it quickly.
    Search,
    Careful,
}

#[derive(Clone, Copy, Debug)]
struct State {
    paced: bool,
    /// Number of refusals acted on. Replies to requests sent before the last one are ignored,
    /// so that a burst counts once.
    epoch: u32,
    calls_per_sec: u32,
    /// The rate at the last refusal. It is only tried again after a while.
    refused_rate: u32,
    growth: Growth,
    raised_at: Instant,
    next_slot: Instant,
    /// Refusals since the last granted call.
    refusals: u32,
    refused_since: Instant,
    refused_at: Instant,
}

enum Claim {
    Granted(Ticket),
    WaitUntil(Instant),
}

impl State {
    const fn new(now: Instant) -> Self {
        Self {
            paced: false,
            epoch: 0,
            calls_per_sec: START_RATE,
            refused_rate: u32::MAX,
            growth: Growth::Search,
            raised_at: now,
            next_slot: now,
            refusals: 0,
            refused_since: now,
            refused_at: now,
        }
    }

    /// 250 ms, 750 ms, 2.25 s, 6.75 s. The next one ends at the last try.
    fn pause(refusals: u32) -> Duration {
        FIRST_PAUSE.saturating_mul(3_u32.saturating_pow(refusals.saturating_sub(1).min(4)))
    }

    fn spacing(&self, calls: u32) -> Duration {
        (Duration::from_secs(1) / self.calls_per_sec.max(1)).saturating_mul(calls)
    }

    fn claim(&mut self, now: Instant, calls: u32) -> Claim {
        if self.refusals > 0 {
            if now >= self.next_slot + IDLE_RESET {
                self.refusals = 0;
            }
        } else if now >= self.refused_at + QUIET_RESET {
            self.paced = false;
        }
        if !self.paced {
            return Claim::Granted(Ticket(None));
        }
        if now < self.next_slot {
            return Claim::WaitUntil(self.next_slot);
        }
        // The next test call waits for the reply to this one, or for a pause if none comes.
        self.next_slot = now
            + if self.refusals > 0 {
                Self::pause(self.refusals.min(3) + 1)
            } else {
                self.spacing(calls)
            };
        Claim::Granted(Ticket(Some(self.epoch)))
    }

    fn on_refused(&mut self, now: Instant, ticket: Ticket, reply: Reply) -> Result<(), Exhausted> {
        if self.paced && ticket.0 != Some(self.epoch) {
            return Ok(());
        }
        self.epoch = self.epoch.wrapping_add(1);
        self.refused_at = now;
        if !self.paced {
            *self = Self {
                paced: true,
                epoch: self.epoch,
                ..Self::new(now)
            };
        } else if self.refusals == 0 {
            self.refused_rate = self.calls_per_sec;
            self.calls_per_sec = match self.growth {
                // The rate before the last doubling was granted.
                Growth::Search => self.calls_per_sec / 2,
                Growth::Careful => self.calls_per_sec.saturating_mul(3) / 4,
            }
            .max(1);
            self.growth = Growth::Careful;
        }
        if self.refusals == 0 || reply.granted > 0 {
            self.refusals = 0;
            self.refused_since = now;
        }
        self.refusals = self.refusals.saturating_add(1);
        let last_try = self.refused_since + GIVE_UP_AFTER;
        if now >= last_try {
            self.next_slot = now;
            return Err(Exhausted);
        }
        let pause = Self::pause(self.refusals).max(reply.retry_after.unwrap_or_default());
        self.next_slot = now
            .checked_add(pause)
            .map_or(last_try, |slot| slot.min(last_try));
        Ok(())
    }

    /// Returns whether the caller waiting for the next slot has to look again.
    fn on_granted(&mut self, now: Instant, ticket: Ticket) -> bool {
        if !self.paced || ticket.0 != Some(self.epoch) {
            return false;
        }
        if self.refusals > 0 {
            self.refusals = 0;
            self.raised_at = now;
            self.next_slot = now + self.spacing(1);
            return true;
        }
        let (step, raised) = match self.growth {
            Growth::Search => (
                Duration::from_millis(500),
                self.calls_per_sec.saturating_mul(2),
            ),
            Growth::Careful => {
                let raised = self
                    .calls_per_sec
                    .saturating_add((self.calls_per_sec / 8).max(1));
                let secs = if raised < self.refused_rate { 1 } else { 5 };
                (Duration::from_secs(secs), raised)
            }
        };
        if now < self.raised_at + step {
            return false;
        }
        self.raised_at = now;
        self.calls_per_sec = raised;
        self.paced = raised <= MAX_RATE;
        !self.paced
    }
}

impl LogPace {
    pub(crate) fn new() -> Self {
        Self {
            paced: AtomicBool::new(false),
            give_ups: AtomicU32::new(0),
            turn: Semaphore::new(1),
            state: watch::Sender::new(State::new(Instant::now())),
        }
    }

    pub(crate) fn start_scan(&self) -> ScanStart {
        ScanStart(self.give_ups.load(Ordering::Acquire))
    }

    /// Whether calls are being spaced out. Batches would only spend several calls at once.
    pub(crate) fn is_paced(&self) -> bool {
        self.paced.load(Ordering::Acquire)
    }

    fn check(&self, scan: ScanStart) -> Result<(), Exhausted> {
        if self.start_scan() == scan {
            Ok(())
        } else {
            Err(Exhausted)
        }
    }

    /// Waits until `calls` log calls may be sent. Dropping the future gives up the place in line.
    pub(crate) async fn admit(&self, scan: ScanStart, calls: u32) -> Result<Ticket, Exhausted> {
        self.check(scan)?;
        if !self.is_paced() {
            return Ok(Ticket(None));
        }
        let _turn = self.turn.acquire().await;
        let mut changes = self.state.subscribe();
        loop {
            let _ = changes.borrow_and_update();
            self.check(scan)?;
            let mut claim = Claim::Granted(Ticket(None));
            let _ = self.state.send_if_modified(|state| {
                claim = state.claim(Instant::now(), calls);
                self.paced.store(state.paced, Ordering::Release);
                false
            });
            match claim {
                Claim::Granted(ticket) => return Ok(ticket),
                Claim::WaitUntil(slot) => {
                    let _ = timeout_at(slot, changes.changed()).await;
                }
            }
        }
    }

    /// Records the node's reply. Fails once the scan has to give up.
    pub(crate) fn report(
        &self,
        scan: ScanStart,
        ticket: Ticket,
        reply: Reply,
    ) -> Result<(), Exhausted> {
        if reply.refused == 0 && (reply.granted == 0 || ticket.0.is_none()) {
            return Ok(());
        }
        let _ = self.state.send_if_modified(|state| {
            let now = Instant::now();
            let wake = if reply.refused == 0 {
                state.on_granted(now, ticket)
            } else {
                if state.on_refused(now, ticket, reply).is_err() {
                    let _ = self.give_ups.fetch_add(1, Ordering::AcqRel);
                }
                true
            };
            self.paced.store(state.paced, Ordering::Release);
            wake
        });
        self.check(scan)
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use futures_util::future::join_all;
    use tokio::sync::Mutex;
    use tokio::time::{Instant, sleep, timeout};

    use super::{
        Exhausted, GIVE_UP_AFTER, LogPace, MAX_REFUSALS_PER_WINDOW, Reply, ScanStart, Ticket,
    };

    /// A node that grants `per_second` calls in every second of the paused clock.
    struct Node {
        per_second: AtomicU32,
        opened: Instant,
        /// The current second and the calls granted in it.
        window: Mutex<(u64, u32)>,
        calls: AtomicU32,
        refused: AtomicU32,
        retry_after: Option<Duration>,
    }

    impl Node {
        fn new(per_second: u32) -> Self {
            Self {
                per_second: AtomicU32::new(per_second),
                opened: Instant::now(),
                window: Mutex::default(),
                calls: AtomicU32::new(0),
                refused: AtomicU32::new(0),
                retry_after: None,
            }
        }

        async fn call(&self) -> Reply {
            let _ = self.calls.fetch_add(1, Ordering::Relaxed);
            let second = self.opened.elapsed().as_secs();
            let is_granted = {
                let mut window = self.window.lock().await;
                if window.0 != second {
                    *window = (second, 0);
                }
                let is_granted = window.1 < self.per_second.load(Ordering::Relaxed);
                window.1 += u32::from(is_granted);
                is_granted
            };
            sleep(Duration::from_millis(50)).await;
            let _ = self
                .refused
                .fetch_add(u32::from(!is_granted), Ordering::Relaxed);
            Reply {
                granted: u32::from(is_granted),
                refused: u32::from(!is_granted),
                retry_after: self.retry_after,
            }
        }
    }

    /// Reads one window. Returns how often it was refused.
    async fn read(pace: &LogPace, scan: ScanStart, node: &Node) -> Result<u8, Exhausted> {
        let mut refusals = 0;
        loop {
            let ticket = pace.admit(scan, 1).await?;
            let reply = node.call().await;
            pace.report(scan, ticket, reply)?;
            if reply.granted > 0 {
                return Ok(refusals);
            }
            refusals += 1;
        }
    }

    fn scans<'a>(
        pace: &'a LogPace,
        node: &'a Node,
        count: usize,
        windows: usize,
    ) -> impl Future<Output = Vec<Result<u8, Exhausted>>> + Send + 'a {
        join_all((0..count).map(move |_| async move {
            let scan = pace.start_scan();
            let mut most = 0;
            for _ in 0..windows {
                most = most.max(read(pace, scan, node).await?);
            }
            Ok(most)
        }))
    }

    #[tokio::test(start_paused = true)]
    async fn idle_pace_neither_waits_nor_counts() {
        let (pace, node) = (LogPace::new(), Node::new(u32::MAX));
        let done = scans(&pace, &node, 24, 10).await;
        assert!(done.iter().all(|scan| *scan == Ok(0)));
        assert_eq!(node.calls.load(Ordering::Relaxed), 240);
        assert_eq!(node.opened.elapsed(), Duration::from_millis(500));
        assert!(!pace.is_paced());
    }

    #[tokio::test(start_paused = true)]
    async fn scans_share_a_budget_and_all_finish() {
        for per_second in [4, 8, 30] {
            for count in [1, 8, 24] {
                let (pace, node) = (LogPace::new(), Node::new(per_second));
                let done = scans(&pace, &node, count, 14).await;
                let case = format!("{per_second}/s, {count} scans");
                let most = done.into_iter().collect::<Result<Vec<_>, _>>();
                let most = most.expect(&case).into_iter().max().unwrap();
                assert!(most < MAX_REFUSALS_PER_WINDOW / 2, "{case}: {most}");

                let needed = u32::try_from(count).unwrap() * 14;
                let refused = node.refused.load(Ordering::Relaxed);
                assert_eq!(
                    node.calls.load(Ordering::Relaxed),
                    needed + refused,
                    "{case}"
                );
                assert!(
                    refused <= 24 + needed / 4,
                    "{case}: {refused} refused of {needed}"
                );
                let secs = u32::try_from(node.opened.elapsed().as_secs()).unwrap();
                assert!(secs <= 8 + 2 * needed / per_second, "{case}: {secs} s");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn node_that_always_refuses_fails_every_scan_in_bounded_time() {
        for (count, calls) in [(1, 6), (24, 29)] {
            let (pace, node) = (LogPace::new(), Node::new(0));
            let done = scans(&pace, &node, count, 1).await;
            assert!(done.iter().all(|scan| *scan == Err(Exhausted)));
            assert_eq!(node.calls.load(Ordering::Relaxed), calls);
            let took = node.opened.elapsed();
            assert!(
                took >= GIVE_UP_AFTER && took < GIVE_UP_AFTER + Duration::from_secs(1),
                "{took:?}"
            );

            // Follow-up scans do not wait that long again, unless the node was left alone.
            let again = Instant::now();
            assert_eq!(scans(&pace, &node, 6, 1).await, [Err(Exhausted); 6]);
            assert!(again.elapsed() < Duration::from_millis(100));
            assert_eq!(node.calls.load(Ordering::Relaxed), calls + 1);

            sleep(Duration::from_secs(12)).await;
            let again = Instant::now();
            assert_eq!(scans(&pace, &node, 1, 1).await, [Err(Exhausted)]);
            assert!(again.elapsed() >= GIVE_UP_AFTER);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn short_refusal_is_waited_out_and_pacing_ends() {
        let (pace, node) = (LogPace::new(), Node::new(0));
        let recover = async {
            sleep(Duration::from_secs(3)).await;
            node.per_second.store(u32::MAX, Ordering::Relaxed);
        };
        let (done, ()) = tokio::join!(scans(&pace, &node, 24, 14), recover);
        assert!(done.iter().all(Result::is_ok));
        assert_eq!(node.refused.load(Ordering::Relaxed), 24 + 2);
        assert!(node.opened.elapsed() < Duration::from_secs(8));
        assert!(!pace.is_paced());
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_is_honoured_up_to_the_limit() {
        for (asked, slot) in [(3, 3), (60, 20)] {
            let (pace, mut node) = (LogPace::new(), Node::new(0));
            node.retry_after = Some(Duration::from_secs(asked));
            let scan = pace.start_scan();
            let ticket = pace.admit(scan, 1).await.unwrap();
            pace.report(scan, ticket, node.call().await).unwrap();
            let refused = Instant::now();
            pace.admit(scan, 1).await.unwrap();
            assert_eq!(refused.elapsed().as_secs(), slot);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_scans_free_their_place() {
        let (pace, node) = (LogPace::new(), Node::new(0));
        let scan = pace.start_scan();
        let ticket = pace.admit(scan, 1).await.unwrap();
        pace.report(scan, ticket, node.call().await).unwrap();

        // One scan is dropped while it waits, one with its test call on the way.
        let limit = Duration::from_millis(200);
        assert!(timeout(limit, pace.admit(scan, 1)).await.is_err());
        let _lost: Ticket = pace.admit(scan, 1).await.unwrap();
        node.per_second.store(u32::MAX, Ordering::Relaxed);
        let from = Instant::now();
        assert_eq!(read(&pace, scan, &node).await, Ok(0));
        assert!(from.elapsed() < Duration::from_secs(1));
    }
}
