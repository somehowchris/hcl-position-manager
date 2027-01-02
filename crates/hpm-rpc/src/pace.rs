//! Shared waiting for a node that refuses calls because of its rate limit.
//!
//! Gateways grant a fixed number of calls per second. Callers that back off on their own keep
//! colliding in the same second, so all calls of one kind share a [`Pace`]:
//!
//! - Nothing waits or is counted until the node refuses a call.
//! - A refusal holds back all further calls. Every [`TEST_EVERY`], one of them tests the node.
//! - Once a test is granted, as many calls may leave as were granted before the refusal, and
//!   then more and more for as long as all of them are granted.
//! - A call that was refused several times moves up, so that it is not always the one that finds the
//!   budget used up.
//! - If every test fails for [`GIVE_UP_AFTER`], all waiting calls fail.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

/// Time without a granted call after which waiting calls fail.
pub(crate) const GIVE_UP_AFTER: Duration = Duration::from_secs(10);
/// Not a divisor of one second, so that the tests drift through the seconds that budgets count in.
const TEST_EVERY: Duration = Duration::from_millis(600);
/// If nobody has asked for this long, earlier refusals say nothing about the node any more.
const FORGET_AFTER: Duration = Duration::from_secs(5);
/// After this many refusals, and each time after as many more, a call moves up in line.
const MOVE_UP_EVERY: u32 = 4;
/// Calls stop being held back once this many were granted without a refusal.
const MAX_BURST: u32 = 128;

/// The node refused every test for [`GIVE_UP_AFTER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

/// Permission to send one call. `None` if nothing was held back at that time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ticket(Option<u32>);

/// What became of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// The node did not refuse the call, whatever else it answered.
    Granted,
    /// No answer came, and nothing says why. That does not hold back others by itself. But if they
    /// are held back already, they stay so, as after a refusal.
    Unclear,
    Refused {
        /// Delay that the node asked for.
        retry_after: Option<Duration>,
    },
}

#[derive(Debug)]
pub(crate) struct Pace {
    /// Whether calls are held back. Read without a lock by every call.
    is_active: AtomicBool,
    /// Lets one caller at a time wait for its `turn`, in order of arrival.
    line: Semaphore,
    /// Lets one caller at a time wait for the next permission.
    turn: Semaphore,
    state: watch::Sender<State>,
}

#[derive(Clone, Copy, Debug)]
struct State {
    /// Number of refusals acted on. A refusal of a call sent before the last one is ignored, so
    /// that a burst counts once.
    epoch: u32,
    give_ups: u32,
    /// Calls granted while others were held back.
    grants: u32,
    /// The value of `grants` when a call last moved up in line. Only one may per granted call.
    /// Otherwise calls that are always refused could do all tests until every caller gives up.
    moved_up_at: Option<u32>,
    /// Start of the refusals if no call was granted since.
    refused_since: Option<Instant>,
    /// The next call may leave now even if none is `free`.
    next_test: Instant,
    /// Calls that may leave at once.
    free: u32,
    /// Calls granted since the last successful test.
    granted: u32,
    /// Once `granted` reaches this, `step` more calls are freed.
    burst: u32,
    step: u32,
}

impl State {
    /// Lets a call leave, or says when to ask again.
    fn claim(&mut self, now: Instant) -> Result<Ticket, Instant> {
        if self.refused_since.is_none() && self.free > 0 {
            self.free = self.free.saturating_sub(1);
        } else if now < self.next_test {
            return Err(self.next_test);
        } else if self.refused_since.is_some() && now >= self.next_test + FORGET_AFTER {
            self.refused_since = Some(now);
        }
        // Another call may follow then, even if this one is cancelled or never answered.
        self.next_test = now + TEST_EVERY;
        Ok(Ticket(Some(self.epoch)))
    }

    /// Returns whether calls are still held back.
    fn on_granted(&mut self, ticket: Ticket) -> bool {
        let is_current = ticket.0 == Some(self.epoch);
        self.grants = self.grants.wrapping_add(1);
        if is_current && self.refused_since.take().is_some() {
            self.burst = self.granted.max(1);
            self.free = self.burst.saturating_sub(1);
            self.granted = 0;
            self.step = 1;
        }
        self.granted = self.granted.saturating_add(1);
        if is_current && self.granted >= self.burst {
            self.free = self.free.saturating_add(self.step);
            self.burst = self.burst.saturating_add(self.step);
            self.step = self.step.saturating_mul(2);
        }
        self.burst <= MAX_BURST
    }

    fn on_refused(&mut self, now: Instant, retry_after: Option<Duration>) -> Result<(), Exhausted> {
        self.epoch = self.epoch.wrapping_add(1);
        let last_test = *self.refused_since.get_or_insert(now) + GIVE_UP_AFTER;
        if now >= last_test {
            self.give_ups = self.give_ups.wrapping_add(1);
            self.next_test = now;
            return Err(Exhausted);
        }
        let pause = retry_after.map_or(TEST_EVERY, |asked| asked.max(TEST_EVERY));
        self.next_test = now
            .checked_add(pause)
            .map_or(last_test, |next| next.min(last_test));
        Ok(())
    }
}

impl Pace {
    pub(crate) fn new() -> Self {
        Self {
            is_active: AtomicBool::new(false),
            line: Semaphore::new(1),
            turn: Semaphore::new(1),
            state: watch::Sender::new(State {
                epoch: 0,
                give_ups: 0,
                grants: 0,
                moved_up_at: None,
                refused_since: None,
                next_test: Instant::now(),
                free: 0,
                granted: 0,
                burst: 1,
                step: 1,
            }),
        }
    }

    /// Whether calls are held back. A batch would only spend several of them at once.
    pub(crate) fn is_active(&self) -> bool {
        self.is_active.load(Ordering::Acquire)
    }

    /// Waits until a call may be sent that was refused `refusals` times so far. Dropping the future
    /// gives up the place in line.
    pub(crate) async fn admit(&self, refusals: u32) -> Result<Ticket, Exhausted> {
        if !self.is_active() {
            return Ok(Ticket(None));
        }
        // On the heap, since this future is part of every read, and few of them ever wait here.
        Box::pin(self.wait_in_line(refusals)).await
    }

    async fn wait_in_line(&self, refusals: u32) -> Result<Ticket, Exhausted> {
        let mut changes = self.state.subscribe();
        let give_ups = changes.borrow_and_update().give_ups;
        let _line = if self.moves_up(refusals) {
            None
        } else {
            Some(self.line.acquire().await)
        };
        let _turn = self.turn.acquire().await;
        loop {
            if changes.borrow_and_update().give_ups != give_ups {
                return Err(Exhausted);
            }
            if !self.is_active() {
                return Ok(Ticket(None));
            }
            let mut claim = Ok(Ticket(None));
            let _ = self.state.send_if_modified(|state| {
                claim = state.claim(Instant::now());
                false
            });
            match claim {
                Ok(ticket) => return Ok(ticket),
                Err(next_test) => {
                    let _ = timeout_at(next_test, changes.changed()).await;
                }
            }
        }
    }

    /// Whether a call that was refused `refusals` times may skip the line.
    fn moves_up(&self, refusals: u32) -> bool {
        let is_due = refusals > 0 && refusals.is_multiple_of(MOVE_UP_EVERY);
        let mut moves_up = false;
        if is_due {
            let _ = self.state.send_if_modified(|state| {
                moves_up = state.moved_up_at != Some(state.grants);
                state.moved_up_at = Some(state.grants);
                false
            });
        }
        moves_up
    }

    /// Records the reply. Fails if this was the last test before giving up.
    pub(crate) fn report(&self, ticket: Ticket, reply: Reply) -> Result<(), Exhausted> {
        if matches!(reply, Reply::Granted | Reply::Unclear) && !self.is_active() {
            return Ok(());
        }
        let mut result = Ok(());
        self.state.send_modify(|state| {
            let was_active = self.is_active();
            let is_active = match reply {
                Reply::Granted => was_active && state.on_granted(ticket),
                Reply::Unclear if !was_active => false,
                Reply::Unclear | Reply::Refused { .. } => {
                    let retry_after = match reply {
                        Reply::Refused { retry_after } => retry_after,
                        _ => None,
                    };
                    if !was_active {
                        state.refused_since = None;
                        state.granted = 0;
                        state.burst = 1;
                    }
                    if !was_active || ticket.0 == Some(state.epoch) {
                        result = state.on_refused(Instant::now(), retry_after);
                    }
                    true
                }
            };
            self.is_active.store(is_active, Ordering::Release);
        });
        result
    }

    /// Number of calls granted while others were held back. If it stays the same, the node granted
    /// nothing.
    pub(crate) fn grants(&self) -> u32 {
        self.state.borrow().grants
    }

    /// Records that a batch was refused, which is only sent while nothing is held back.
    pub(crate) fn on_batch_refused(&self) {
        let _ = self.report(Ticket(None), Reply::Refused { retry_after: None });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use futures_util::future::join_all;
    use tokio::sync::Mutex;
    use tokio::time::{Instant, sleep, timeout};

    use super::{Exhausted, FORGET_AFTER, GIVE_UP_AFTER, Pace, Reply, TEST_EVERY, Ticket};

    const REFUSED: Reply = Reply::Refused { retry_after: None };

    /// A node that grants `per_second` calls in every second of the paused clock.
    struct Node {
        per_second: AtomicU32,
        latency: Duration,
        opened: Instant,
        /// The current second and the calls granted in it.
        window: Mutex<(u64, u32)>,
        calls: AtomicU32,
        refused: AtomicU32,
    }

    impl Node {
        fn new(per_second: u32) -> Self {
            Self {
                per_second: AtomicU32::new(per_second),
                latency: Duration::from_millis(50),
                opened: Instant::now(),
                window: Mutex::default(),
                calls: AtomicU32::new(0),
                refused: AtomicU32::new(0),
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
                window.1 = window.1.saturating_add(1);
                window.1 <= self.per_second.load(Ordering::Relaxed)
            };
            sleep(self.latency).await;
            if is_granted {
                return Reply::Granted;
            }
            let _ = self.refused.fetch_add(1, Ordering::Relaxed);
            REFUSED
        }

        fn calls(&self) -> u32 {
            self.calls.load(Ordering::Relaxed)
        }

        fn refused(&self) -> u32 {
            self.refused.load(Ordering::Relaxed)
        }
    }

    /// Repeats one call until it is granted. Returns how often it was refused.
    async fn read(pace: &Pace, node: &Node) -> Result<u32, Exhausted> {
        let mut refusals = 0;
        loop {
            let ticket = pace.admit(refusals).await?;
            let reply = node.call().await;
            pace.report(ticket, reply)?;
            if reply == Reply::Granted {
                return Ok(refusals);
            }
            refusals += 1;
        }
    }

    /// `callers` tasks that make `calls` calls each, one after the other.
    async fn run(
        pace: &Pace,
        node: &Node,
        callers: usize,
        calls: usize,
    ) -> Vec<Result<u32, Exhausted>> {
        join_all((0..callers).map(|_| async move {
            let mut most = 0;
            for _ in 0..calls {
                most = most.max(read(pace, node).await?);
            }
            Ok(most)
        }))
        .await
    }

    /// A pace whose node has just refused a call.
    fn refused_pace() -> Pace {
        let pace = Pace::new();
        assert_eq!(pace.report(Ticket(None), REFUSED), Ok(()));
        pace
    }

    /// A gateway can leave out nodes for a while, and not say so.
    #[tokio::test(start_paused = true)]
    async fn calls_without_an_answer_do_not_use_up_the_queue() {
        let idle = Pace::new();
        assert_eq!(idle.report(Ticket(None), Reply::Unclear), Ok(()));
        assert!(!idle.is_active());

        let pace = refused_pace();
        for _ in 0..9 {
            let ticket = pace.admit(0).await.unwrap();
            assert_eq!(pace.report(ticket, Reply::Granted), Ok(()));
        }
        // All calls that are free now get no answer.
        let lost: Vec<_> = join_all((0..8).map(|_| pace.admit(0))).await;
        for ticket in lost {
            assert_eq!(pace.report(ticket.unwrap(), Reply::Unclear), Ok(()));
        }
        // After one answer, eight calls need no time worth mentioning.
        let ticket = pace.admit(0).await.unwrap();
        assert_eq!(pace.report(ticket, Reply::Granted), Ok(()));
        let answered = Instant::now();
        for _ in 0..8 {
            let ticket = pace.admit(0).await.unwrap();
            assert_eq!(pace.report(ticket, Reply::Granted), Ok(()));
        }
        assert!(answered.elapsed() <= TEST_EVERY, "{:?}", answered.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_waits_while_nothing_is_refused() {
        let (pace, node) = (Pace::new(), Node::new(u32::MAX));
        assert_eq!(run(&pace, &node, 24, 10).await, [Ok(0); 24]);
        assert_eq!(node.calls(), 240);
        assert_eq!(node.opened.elapsed(), Duration::from_millis(500));
        assert!(!pace.is_active());
    }

    #[tokio::test(start_paused = true)]
    async fn callers_share_a_budget_and_all_finish() {
        for per_second in [1, 4, 8, 30] {
            for callers in [1, 8, 24] {
                let (pace, node) = (Pace::new(), Node::new(per_second));
                let case = format!("{per_second}/s, {callers} callers");
                let done = run(&pace, &node, callers, 10).await;
                assert!(
                    done.iter().all(|most| matches!(most, Ok(0..=12))),
                    "{case}: {done:?}"
                );

                let needed = u32::try_from(callers * 10).unwrap();
                assert_eq!(node.calls(), needed + node.refused(), "{case}");
                let secs = u32::try_from(node.opened.elapsed().as_secs()).unwrap();
                assert!(
                    secs <= 3 + needed / per_second * 11 / 10,
                    "{case}: {secs} s"
                );
                let wasted = 24 + 4 * (secs + 1);
                assert!(
                    node.refused() <= wasted,
                    "{case}: {} refused",
                    node.refused()
                );
            }
        }
    }

    /// Budgets and callers can fall into step, so that whoever is last in line is refused.
    #[tokio::test(start_paused = true)]
    async fn refusals_do_not_keep_hitting_the_same_caller() {
        for (per_second, callers) in [(1, 16), (1, 32), (5, 32)] {
            let (pace, node) = (Pace::new(), Node::new(per_second));
            let done = run(&pace, &node, callers, 40).await;
            assert!(
                done.iter().all(|most| matches!(most, Ok(0..=16))),
                "{per_second}/s, {callers} callers: {done:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn calls_that_are_always_refused_do_not_stop_the_others() {
        let (pace, node) = (refused_pace(), Node::new(u32::MAX));
        let hopeless = join_all((0..12).map(|_| async {
            for refusals in 1..32 {
                let Ok(ticket) = pace.admit(refusals).await else {
                    return;
                };
                sleep(node.latency).await;
                let _ = pace.report(ticket, REFUSED);
            }
        }));
        let (done, _) = tokio::join!(run(&pace, &node, 4, 20), hopeless);
        assert!(done.iter().all(Result::is_ok), "{done:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn node_that_always_refuses_fails_every_caller_in_bounded_time() {
        for callers in [1, 24] {
            let (pace, node) = (Pace::new(), Node::new(0));
            let done = run(&pace, &node, callers, 1).await;
            assert!(done.iter().all(Result::is_err), "{done:?}");
            let took = node.opened.elapsed();
            assert!(
                took >= GIVE_UP_AFTER && took <= GIVE_UP_AFTER + TEST_EVERY,
                "{took:?}"
            );
            let calls = node.calls();
            assert!(calls <= u32::try_from(callers).unwrap() + 17, "{calls}");

            // Whoever comes next fails with its first call instead of waiting that long again.
            let again = Instant::now();
            assert_eq!(run(&pace, &node, 6, 1).await, [Err(Exhausted); 6]);
            assert!(again.elapsed() <= Duration::from_millis(100));
            assert_eq!(node.calls(), calls + 1);

            // But the first refusal after a quiet time says nothing about the time before.
            sleep(FORGET_AFTER + TEST_EVERY).await;
            let again = Instant::now();
            assert_eq!(run(&pace, &node, 1, 1).await, [Err(Exhausted)]);
            assert!(again.elapsed() >= GIVE_UP_AFTER);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn callers_around_a_give_up_recover_with_the_node() {
        let (pace, node) = (Pace::new(), Node::new(0));
        let late = async {
            sleep(Duration::from_millis(9_999)).await;
            let just_before = read(&pace, &node).await;
            node.per_second.store(u32::MAX, Ordering::Relaxed);
            (just_before, read(&pace, &node).await)
        };
        let (early, (just_before, after)) = tokio::join!(run(&pace, &node, 3, 1), late);
        assert_eq!(early, [Err(Exhausted); 3]);
        assert_eq!((just_before, after), (Err(Exhausted), Ok(0)));
        assert_eq!(run(&pace, &node, 24, 10).await, [Ok(0); 24]);
        assert!(!pace.is_active());
    }

    #[tokio::test(start_paused = true)]
    async fn short_refusal_is_waited_out_and_holding_back_ends() {
        let (pace, node) = (Pace::new(), Node::new(0));
        let recover = async {
            sleep(Duration::from_secs(3)).await;
            node.per_second.store(u32::MAX, Ordering::Relaxed);
        };
        let (done, ()) = tokio::join!(run(&pace, &node, 24, 14), recover);
        assert!(done.iter().all(Result::is_ok));
        assert!(node.refused() <= 24 + 5, "{}", node.refused());
        assert!(node.opened.elapsed() < Duration::from_secs(6));
        assert!(!pace.is_active());
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_is_honoured_up_to_the_limit() {
        let limit = GIVE_UP_AFTER;
        for (asked, waited) in [
            (Duration::ZERO, TEST_EVERY),
            (Duration::from_secs(3), Duration::from_secs(3)),
            (Duration::from_secs(60), limit),
            (Duration::MAX, limit),
        ] {
            let pace = Pace::new();
            let refused = Instant::now();
            let retry_after = Some(asked);
            let refusal = Reply::Refused { retry_after };
            assert_eq!(pace.report(Ticket(None), refusal), Ok(()));
            let last = pace.admit(0).await.unwrap();
            assert_eq!(refused.elapsed(), waited);
            let is_over = pace.report(last, refusal) == Err(Exhausted);
            assert_eq!(is_over, waited == limit);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_callers_never_block_the_next_one() {
        let (pace, node) = (refused_pace(), Node::new(u32::MAX));
        // Dropped while it waits for the next test, and dropped while queued behind that one.
        let short = Duration::from_millis(100);
        let (first, second) = tokio::join!(
            timeout(short, pace.admit(0)),
            timeout(short / 2, pace.admit(0))
        );
        assert!(first.is_err() && second.is_err());

        // Dropped with the test on its way: the next caller may test again after the pause.
        let _lost = pace.admit(0).await.unwrap();
        let from = Instant::now();
        assert_eq!(read(&pace, &node).await, Ok(0));
        assert_eq!(from.elapsed(), TEST_EVERY + node.latency);

        // Calls that never report use up the free ones, but do not stop the others.
        for _ in 0..20 {
            let from = Instant::now();
            let _lost = pace.admit(0).await.unwrap();
            assert!(from.elapsed() <= TEST_EVERY);
        }
        assert_eq!(run(&pace, &node, 24, 10).await, [Ok(0); 24]);
        assert!(!pace.is_active());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_node_is_not_taken_for_a_refusing_one() {
        let (pace, mut node) = (refused_pace(), Node::new(4));
        node.latency = GIVE_UP_AFTER + Duration::from_secs(5);
        assert!(run(&pace, &node, 8, 2).await.iter().all(Result::is_ok));
    }

    #[tokio::test(start_paused = true)]
    async fn burst_of_refusals_counts_once() {
        let pace = refused_pace();
        let test = pace.admit(0).await.unwrap();
        // Replies to calls from before the refusal neither prolong the pause nor end it.
        for _ in 0..50 {
            assert_eq!(pace.report(Ticket(None), REFUSED), Ok(()));
        }
        assert_eq!(pace.report(Ticket(None), Reply::Granted), Ok(()));
        assert!(timeout(TEST_EVERY / 2, pace.admit(0)).await.is_err());
        assert_eq!(pace.report(test, Reply::Granted), Ok(()));
        let from = Instant::now();
        let _ = pace.admit(0).await.unwrap();
        assert_eq!(from.elapsed(), Duration::ZERO);
    }
}
