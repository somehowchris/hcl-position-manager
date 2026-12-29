//! Request-independent `POST /v1/analyze` jobs.
//!
//! An analysis used to run inside its request, so the unary timeout, a proxy abort or a dropped
//! connection threw all of its work away and every retry started from zero. Here each analysis is
//! its own task: identical requests of one session share it, and a retry joins the running task or
//! takes its finished body.
//!
//! Everything is bounded by [`AnalyzeJobLimits`]. When no job slot is free the analysis runs inside
//! its request, exactly as it did before jobs existed, so nothing ever queues.
//!
//! A finished body is served again for `result_ttl` after it was built. Every request names a fixed
//! past window, so a fresh run could only differ after a reorg near the chain head, or where the
//! node failed to return a price that it returns now. The short lifetime bounds both. Failures are
//! handed to whoever is waiting and never kept.

#![expect(
    clippy::redundant_pub_crate,
    reason = "rustc's unreachable_pub asks for pub(crate) on these crate-internal items"
)]

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::dto::AnalyzeRequest;
use crate::error::{ApiError, ProblemDetailsDto};

/// Bounds on detached analyses and their retained results, sized for the 512 MiB pod.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AnalyzeJobLimits {
    /// Jobs running at once in this process.
    pub max_running: usize,
    /// Jobs running at once for one session.
    pub max_running_per_session: usize,
    /// Wall-clock limit of one job. Only a client that keeps asking can reach it: 365 days over a
    /// 200 ms link is the slowest request measured, at about 26 minutes.
    pub hard_limit: Duration,
    /// How long a job keeps running after its last waiting request went away.
    pub idle_limit: Duration,
    /// How long a finished body can be served again.
    pub result_ttl: Duration,
    /// Total size of retained bodies; a larger body is only handed to requests already waiting.
    pub max_result_bytes: usize,
}

impl Default for AnalyzeJobLimits {
    fn default() -> Self {
        Self {
            max_running: 3,
            max_running_per_session: 2,
            hard_limit: Duration::from_hours(1),
            idle_limit: Duration::from_mins(2),
            result_ttl: Duration::from_mins(2),
            max_result_bytes: 48 * 1024 * 1024,
        }
    }
}

/// Identity of a job: digests of the authenticated session and of the whole request.
///
/// Deliberately not `Debug`: a request can carry an RPC URL, and nothing here may reach a log.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct AnalyzeJobKey {
    session: [u8; 32],
    request: [u8; 32],
}

impl AnalyzeJobKey {
    /// Digests every field of `req`, so a field added later separates jobs without a change here.
    /// Returns `None` if the request cannot be encoded.
    pub(crate) fn new(session_key: &str, req: &AnalyzeRequest) -> Option<Self> {
        let encoded = serde_json::to_vec(req).ok()?;
        Some(Self {
            session: *blake3::hash(session_key.as_bytes()).as_bytes(),
            request: *blake3::hash(&encoded).as_bytes(),
        })
    }
}

/// What an analysis produced, in a form several requests can share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AnalyzeOutcome {
    /// Encoded `AnalyzeResponse` body.
    Body(Bytes),
    /// RFC 9457 failure. Its `trace_id` belongs to the request that started the job.
    Problem(StatusCode, Arc<ProblemDetailsDto>),
}

impl AnalyzeOutcome {
    /// Only bump reference counts while holding the watch channel's read guard.
    fn share(&self) -> Self {
        match self {
            Self::Body(body) => Self::Body(Bytes::clone(body)),
            Self::Problem(status, problem) => Self::Problem(*status, Arc::clone(problem)),
        }
    }
}

impl From<ApiError> for AnalyzeOutcome {
    fn from(err: ApiError) -> Self {
        let (status, problem) = err.into_status_and_problem();
        Self::Problem(status, Arc::new(problem))
    }
}

struct Job {
    outcome: watch::Sender<Option<AnalyzeOutcome>>,
    joined: Notify,
}

struct RunningJob {
    job: Arc<Job>,
    abort: AbortHandle,
}

struct FinishedJob {
    key: AnalyzeJobKey,
    finished_at: Instant,
    generation: u64,
}

struct FinishedEntry {
    body: Bytes,
    generation: u64,
}

/// Per-table `RandomState`-seeded universal hasher specialized for [`AnalyzeJobKey`]'s
/// 64-byte `(BLAKE3(session), BLAKE3(request))` digest pair.
///
/// Preserves per-table `HashDoS` resistance via secret 128-bit keys derived from OS randomness
/// while avoiding `SipHash`'s per-byte loop over 64 pre-hashed digest bytes.
#[derive(Clone, Copy)]
struct KeyedDigestBuildHasher {
    k0: u64,
    k1: u64,
}

impl Default for KeyedDigestBuildHasher {
    fn default() -> Self {
        let state = RandomState::new();
        let k0 = state.hash_one(0x243F_6A88_85A3_08D3u64) | 1;
        let k1 = state.hash_one(0x1319_8A2E_0370_7344u64) | 1;
        Self { k0, k1 }
    }
}

struct KeyedDigestHasher {
    acc: u64,
    k0: u64,
    k1: u64,
}

impl Hasher for KeyedDigestHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut x = self.acc;
        x ^= x >> 33;
        x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        x ^= x >> 33;
        x
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        let mut h = self.acc;
        for &chunk in chunks {
            let word = u64::from_le_bytes(chunk);
            h = h.wrapping_add(word).wrapping_mul(self.k0) ^ self.k1;
            h = h.rotate_left(23);
        }
        for &byte in rem {
            h = h.wrapping_add(u64::from(byte)).wrapping_mul(self.k0) ^ self.k1;
            h = h.rotate_left(7);
        }
        self.acc = h;
    }
}

impl BuildHasher for KeyedDigestBuildHasher {
    type Hasher = KeyedDigestHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        KeyedDigestHasher {
            acc: self.k0 ^ self.k1,
            k0: self.k0,
            k1: self.k1,
        }
    }
}

#[derive(Default)]
struct Jobs {
    running: HashMap<AnalyzeJobKey, RunningJob, KeyedDigestBuildHasher>,
    /// Oldest first, governing FIFO TTL expiration and byte-budget eviction.
    finished: VecDeque<FinishedJob>,
    /// O(1) lookup index mapping active retained keys to their latest body and generation.
    finished_index: HashMap<AnalyzeJobKey, FinishedEntry, KeyedDigestBuildHasher>,
    next_finished_generation: u64,
    finished_bytes: usize,
}

impl Jobs {
    fn drop_oldest_finished(&mut self) {
        if let Some(oldest) = self.finished.pop_front()
            && self
                .finished_index
                .get(&oldest.key)
                .is_some_and(|entry| entry.generation == oldest.generation)
            && let Some(removed) = self.finished_index.remove(&oldest.key)
        {
            self.finished_bytes = self.finished_bytes.saturating_sub(removed.body.len());
        }
    }

    fn drop_expired(&mut self, ttl: Duration) {
        while self
            .finished
            .front()
            .is_some_and(|oldest| oldest.finished_at.elapsed() >= ttl)
        {
            self.drop_oldest_finished();
        }
    }

    /// Returns `false` if `body` alone is over the bound and was not kept.
    fn keep_finished(&mut self, key: AnalyzeJobKey, body: Bytes, max_bytes: usize) -> bool {
        if body.len() > max_bytes {
            return false;
        }
        if let Some(replaced) = self.finished_index.remove(&key) {
            self.finished_bytes = self.finished_bytes.saturating_sub(replaced.body.len());
        }
        while self.finished_bytes.saturating_add(body.len()) > max_bytes
            && !self.finished.is_empty()
        {
            self.drop_oldest_finished();
        }
        let generation = self.next_finished_generation;
        self.next_finished_generation = self.next_finished_generation.wrapping_add(1);
        self.finished_bytes = self.finished_bytes.saturating_add(body.len());
        let _ = self
            .finished_index
            .insert(key, FinishedEntry { body, generation });
        self.finished.push_back(FinishedJob {
            key,
            finished_at: Instant::now(),
            generation,
        });
        true
    }
}

enum Admission<F> {
    Finished(Bytes),
    Waiting(watch::Receiver<Option<AnalyzeOutcome>>),
    AtCapacity(Pin<Box<F>>),
}

struct Shared {
    limits: AnalyzeJobLimits,
    jobs: Mutex<Jobs>,
}

/// Table of running analyses and recently finished results.
pub(crate) struct AnalyzeJobs {
    shared: Arc<Shared>,
}

impl fmt::Debug for AnalyzeJobs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnalyzeJobs")
            .field("limits", &self.shared.limits)
            .finish_non_exhaustive()
    }
}

impl AnalyzeJobs {
    pub(crate) fn new(limits: AnalyzeJobLimits) -> Self {
        Self {
            shared: Arc::new(Shared {
                limits,
                jobs: Mutex::new(Jobs::default()),
            }),
        }
    }

    /// Resolves to the outcome for `key`: from a retained result, from the job already running for
    /// it, or from a new job running `work`. With no free job slot `work` runs in this future.
    ///
    /// Dropping the returned future does not stop a job. Returns `None` if the job ended without an
    /// outcome, which means it panicked or was aborted.
    pub(crate) fn run<F>(
        &self,
        key: AnalyzeJobKey,
        work: F,
    ) -> impl Future<Output = Option<AnalyzeOutcome>> + Send
    where
        F: Future<Output = AnalyzeOutcome> + Send + 'static,
    {
        let work = Box::pin(work);
        async move {
            match self.admit(key, work) {
                Admission::Finished(body) => Some(AnalyzeOutcome::Body(body)),
                Admission::Waiting(mut outcome) => {
                    let done = outcome.wait_for(Option::is_some).await.ok()?;
                    done.as_ref().map(AnalyzeOutcome::share)
                }
                Admission::AtCapacity(work) => Some(work.await),
            }
        }
    }

    /// Stops every running job and forgets every result.
    pub(crate) fn abort_all(&self) {
        let jobs = std::mem::take(&mut *self.shared.jobs.lock());
        for running in jobs.running.values() {
            running.abort.abort();
        }
    }

    fn admit<F>(&self, key: AnalyzeJobKey, work: Pin<Box<F>>) -> Admission<F>
    where
        F: Future<Output = AnalyzeOutcome> + Send + 'static,
    {
        let limits = &self.shared.limits;
        let mut jobs = self.shared.jobs.lock();
        jobs.drop_expired(limits.result_ttl);
        if let Some(finished) = jobs.finished_index.get(&key) {
            return Admission::Finished(Bytes::clone(&finished.body));
        }
        if let Some(running) = jobs.running.get(&key) {
            running.job.joined.notify_one();
            return Admission::Waiting(running.job.outcome.subscribe());
        }
        let of_session = jobs
            .running
            .keys()
            .filter(|running| running.session == key.session)
            .count();
        if jobs.running.len() >= limits.max_running || of_session >= limits.max_running_per_session
        {
            return Admission::AtCapacity(work);
        }

        let (sender, receiver) = watch::channel(None);
        let job = Arc::new(Job {
            outcome: sender,
            joined: Notify::new(),
        });
        // Spawned while the table is locked, so the task cannot finish before it is listed.
        let task = tokio::spawn(run_job(
            Arc::clone(&self.shared),
            key,
            Arc::clone(&job),
            work,
        ));
        let abort = task.abort_handle();
        let _ = jobs.running.insert(key, RunningJob { job, abort });
        Admission::Waiting(receiver)
    }
}

/// Unlists the job if its task ends any other way than through [`publish`] or [`abandoned`], so a
/// panic or an abort cannot leave the key stuck.
struct UnlistOnDrop {
    shared: Arc<Shared>,
    key: AnalyzeJobKey,
    job: Arc<Job>,
}

impl Drop for UnlistOnDrop {
    fn drop(&mut self) {
        let mut jobs = self.shared.jobs.lock();
        if jobs
            .running
            .get(&self.key)
            .is_some_and(|running| Arc::ptr_eq(&running.job, &self.job))
        {
            let _ = jobs.running.remove(&self.key);
        }
    }
}

async fn run_job<F>(shared: Arc<Shared>, key: AnalyzeJobKey, job: Arc<Job>, mut work: Pin<Box<F>>)
where
    F: Future<Output = AnalyzeOutcome> + Send + 'static,
{
    let unlist = UnlistOnDrop {
        shared: Arc::clone(&shared),
        key,
        job: Arc::clone(&job),
    };
    let hard_limit = shared.limits.hard_limit;
    let outcome = tokio::select! {
        biased;
        outcome = &mut work => outcome,
        () = tokio::time::sleep(hard_limit) => {
            tracing::warn!(limit_secs = hard_limit.as_secs(), "analyze_job_hard_limit_reached");
            AnalyzeOutcome::from(ApiError::RequestTimeout {
                timeout_secs: hard_limit.as_secs(),
                instance: String::from("/v1/analyze"),
                trace_id: String::new(),
            })
        }
        () = abandoned(&shared, &key, &job) => {
            tracing::info!("analyze_job_abandoned");
            return;
        }
    };
    // On the hard limit this is what stops the analysis; do it before anyone sees the outcome.
    drop(work);
    let kept = publish(&shared, &key, &job, outcome);
    drop(unlist);
    drop(job);
    if kept {
        tokio::time::sleep(shared.limits.result_ttl).await;
        shared.jobs.lock().drop_expired(shared.limits.result_ttl);
    }
}

/// Unlists the job, keeps a successful body for retries, and hands the outcome to the waiting
/// requests. Returns whether the body was kept.
fn publish(shared: &Shared, key: &AnalyzeJobKey, job: &Job, outcome: AnalyzeOutcome) -> bool {
    let (waiting, kept) = {
        let mut jobs = shared.jobs.lock();
        let _ = jobs.running.remove(key);
        let kept = match &outcome {
            AnalyzeOutcome::Body(body) => {
                jobs.keep_finished(*key, Bytes::clone(body), shared.limits.max_result_bytes)
            }
            AnalyzeOutcome::Problem(..) => false,
        };
        // After this no request can join, so everyone counted here gets the outcome.
        (job.outcome.receiver_count(), kept)
    };
    match &outcome {
        AnalyzeOutcome::Body(body) => {
            tracing::info!(bytes = body.len(), waiting, kept, "analyze_job_completed");
        }
        AnalyzeOutcome::Problem(status, problem) => {
            tracing::info!(
                http.status = status.as_u16(),
                code = %problem.code,
                trace_id = %problem.trace_id,
                waiting,
                "analyze_job_failed"
            );
        }
    }
    let _ = job.outcome.send_replace(Some(outcome));
    kept
}

/// Resolves once no request has waited on the job for `idle_limit`, with the job already unlisted.
async fn abandoned(shared: &Shared, key: &AnalyzeJobKey, job: &Job) {
    loop {
        job.outcome.closed().await;
        tokio::select! {
            () = job.joined.notified() => continue,
            () = tokio::time::sleep(shared.limits.idle_limit) => {}
        }
        // Requests join under the same lock, so none can slip in between the check and the removal.
        let mut jobs = shared.jobs.lock();
        if job.outcome.receiver_count() == 0 {
            let _ = jobs.running.remove(key);
            return;
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::panic,
    reason = "unit tests assert loudly on job admission, limits and result retention"
)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::time::{advance, sleep, timeout};

    use super::*;

    const WORK: Duration = Duration::from_secs(100);
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

    fn limits() -> AnalyzeJobLimits {
        AnalyzeJobLimits {
            max_running: 3,
            max_running_per_session: 2,
            hard_limit: Duration::from_secs(1_000),
            idle_limit: Duration::from_secs(120),
            result_ttl: Duration::from_secs(60),
            max_result_bytes: 100,
        }
    }

    fn request(to_unix_secs: u64) -> AnalyzeRequest {
        AnalyzeRequest {
            address: String::from("0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38"),
            chain: String::from("base"),
            from_unix_secs: 1,
            to_unix_secs,
            search_low_block: None,
            search_high_block: None,
            interval: None,
            cost_basis_method: None,
            base_currency: None,
            rpc_url: None,
            max_stale_blocks: None,
        }
    }

    fn key(session: &str, to_unix_secs: u64) -> AnalyzeJobKey {
        AnalyzeJobKey::new(session, &request(to_unix_secs)).expect("encodable request")
    }

    /// Counts how often an analysis was started, ran to its end, or was dropped before that.
    #[derive(Default)]
    struct Work {
        started: AtomicUsize,
        finished: AtomicUsize,
        dropped: AtomicUsize,
    }

    struct DropCount<'a>(&'a Work);

    impl Drop for DropCount<'_> {
        fn drop(&mut self) {
            let _ = self.0.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Work {
        fn counts(&self) -> (usize, usize, usize) {
            let dropped = self.dropped.load(Ordering::SeqCst);
            let finished = self.finished.load(Ordering::SeqCst);
            let started = self.started.load(Ordering::SeqCst);
            (started, finished, dropped.saturating_sub(finished))
        }

        async fn run(self: Arc<Self>, outcome: AnalyzeOutcome) -> AnalyzeOutcome {
            let _ = self.started.fetch_add(1, Ordering::SeqCst);
            let _counted = DropCount(&self);
            sleep(WORK).await;
            let _ = self.finished.fetch_add(1, Ordering::SeqCst);
            outcome
        }
    }

    fn body(bytes: &'static [u8]) -> AnalyzeOutcome {
        AnalyzeOutcome::Body(Bytes::from_static(bytes))
    }

    fn failure() -> AnalyzeOutcome {
        AnalyzeOutcome::from(ApiError::RequestTimeout {
            timeout_secs: 1,
            instance: String::new(),
            trace_id: String::new(),
        })
    }

    /// Lets spawned job tasks run without moving the paused clock.
    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn identical_concurrent_requests_share_one_run() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let started = Instant::now();
        let results = tokio::join!(
            jobs.run(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            jobs.run(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            jobs.run(key("a", 9), Arc::clone(&work).run(body(b"x"))),
        );
        let expected = Some(body(b"x"));
        assert_eq!(results, (expected.clone(), expected.clone(), expected));
        assert_eq!(work.counts(), (1, 1, 0));
        assert_eq!(started.elapsed(), WORK);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_after_timeouts_join_the_run_and_a_late_retry_takes_its_result() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let started = Instant::now();
        let ask = || {
            timeout(
                REQUEST_TIMEOUT,
                jobs.run(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            )
        };
        for _ in 0..3 {
            assert!(ask().await.is_err());
        }
        assert_eq!(ask().await.expect("fourth try"), Some(body(b"x")));
        assert_eq!(started.elapsed(), WORK);

        // Same again, but the job ends while nobody is waiting.
        advance(limits().result_ttl).await;
        settle().await;
        assert!(ask().await.is_err());
        sleep(WORK).await;
        assert_eq!(ask().await.expect("retained result"), Some(body(b"x")));
        assert_eq!(work.counts(), (2, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_never_share_a_run_or_a_result() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let (a, b) = tokio::join!(
            jobs.run(key("a", 9), Arc::clone(&work).run(body(b"of a"))),
            jobs.run(key("b", 9), Arc::clone(&work).run(body(b"of b"))),
        );
        assert_eq!((a, b), (Some(body(b"of a")), Some(body(b"of b"))));
        assert_eq!(work.counts(), (2, 2, 0));
        // Both results are retained now; a third session still gets neither.
        let c = jobs
            .run(key("c", 9), Arc::clone(&work).run(body(b"of c")))
            .await;
        assert_eq!(c, Some(body(b"of c")));
    }

    #[test]
    fn every_request_field_separates_jobs() {
        type Change = fn(&mut AnalyzeRequest);
        let changes: [Change; 11] = [
            |r| r.address = String::from("0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5"),
            |r| r.chain = String::from("mainnet"),
            |r| r.from_unix_secs = 2,
            |r| r.to_unix_secs = 8,
            |r| r.search_low_block = Some(1),
            |r| r.search_high_block = Some(1),
            |r| r.interval = Some(String::from("hourly")),
            |r| r.cost_basis_method = Some(String::from("fifo")),
            |r| r.base_currency = Some(String::from("USDC")),
            |r| r.rpc_url = Some(String::from("http://127.0.0.1:8545")),
            |r| r.max_stale_blocks = Some(1),
        ];
        let mut seen = std::collections::HashSet::from([key("a", 9)]);
        for change in changes {
            let mut req = request(9);
            change(&mut req);
            assert!(seen.insert(AnalyzeJobKey::new("a", &req).expect("encodable request")));
        }
        assert!(!seen.insert(key("a", 9)));
        assert!(seen.insert(key("b", 9)));
    }

    #[tokio::test(start_paused = true)]
    async fn failures_reach_waiting_requests_but_are_not_kept() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let results = tokio::join!(
            jobs.run(key("a", 9), Arc::clone(&work).run(failure())),
            jobs.run(key("a", 9), Arc::clone(&work).run(failure())),
        );
        assert_eq!(results, (Some(failure()), Some(failure())));
        assert!(matches!(
            &results,
            (Some(AnalyzeOutcome::Problem(_, first)), Some(AnalyzeOutcome::Problem(_, second)))
                if Arc::ptr_eq(first, second)
        ));
        assert_eq!(work.counts(), (1, 1, 0));
        let retry = jobs
            .run(key("a", 9), Arc::clone(&work).run(body(b"x")))
            .await;
        assert_eq!(retry, Some(body(b"x")));
        assert_eq!(work.counts(), (2, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_free_slot_the_analysis_runs_inside_its_request() {
        let jobs = AnalyzeJobs::new(limits());
        let detached = Arc::new(Work::default());
        let inline = Arc::new(Work::default());
        let ask = |session, to, work: &Arc<Work>| {
            timeout(
                REQUEST_TIMEOUT,
                jobs.run(key(session, to), Arc::clone(work).run(body(b"x"))),
            )
        };
        let results = tokio::join!(
            ask("a", 1, &detached),
            ask("a", 2, &detached),
            ask("a", 3, &inline), // over the session cap
            ask("b", 1, &detached),
            ask("c", 1, &inline),   // over the process cap
            ask("a", 1, &detached), // joins, needs no slot
        );
        assert!(results.0.is_err() && results.2.is_err() && results.5.is_err());
        assert_eq!(detached.counts(), (3, 0, 0));
        assert_eq!(inline.counts(), (2, 0, 2));

        sleep(WORK).await;
        assert_eq!(detached.counts(), (3, 3, 0));
        assert!(ask("a", 3, &inline).await.is_err());
        assert_eq!(inline.counts(), (3, 0, 2), "a freed slot is used again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_job_nobody_waits_for_is_cancelled_after_the_idle_limit() {
        let slow = Duration::from_mins(15);
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let ask = || {
            let work = Arc::clone(&work);
            timeout(
                REQUEST_TIMEOUT,
                jobs.run(key("a", 9), async move {
                    let _ = work.started.fetch_add(1, Ordering::SeqCst);
                    let _counted = DropCount(&work);
                    sleep(slow).await;
                    body(b"x")
                }),
            )
        };
        assert!(ask().await.is_err());
        // Asking again just before the limit restarts the idle clock.
        sleep(Duration::from_secs(119)).await;
        assert!(ask().await.is_err());
        sleep(Duration::from_secs(119)).await;
        assert_eq!(work.counts(), (1, 0, 0));
        sleep(Duration::from_secs(2)).await;
        assert_eq!(work.counts(), (1, 0, 1));
        assert!(jobs.shared.jobs.lock().running.is_empty());
        assert!(ask().await.is_err());
        assert_eq!(work.counts(), (2, 0, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn the_hard_limit_ends_a_job_that_still_has_a_waiter() {
        let jobs = AnalyzeJobs::new(limits());
        let started = Instant::now();
        let outcome = jobs
            .run(key("a", 9), std::future::pending::<AnalyzeOutcome>())
            .await;
        assert_eq!(started.elapsed(), limits().hard_limit);
        let Some(AnalyzeOutcome::Problem(status, problem)) = outcome else {
            panic!("expected a timeout problem, got {outcome:?}");
        };
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            problem.detail,
            "request exceeded configured timeout of 1000s"
        );
        let retry = jobs.run(key("a", 9), async { body(b"x") }).await;
        assert_eq!(retry, Some(body(b"x")));
    }

    #[tokio::test(start_paused = true)]
    async fn retained_results_stay_within_the_byte_bound() {
        static CHUNK: [u8; 101] = [7; 101];
        let jobs = AnalyzeJobs::new(limits());
        let kept = |to| {
            let jobs = jobs.shared.jobs.lock();
            jobs.finished.iter().any(|f| f.key == key("a", to))
        };
        for (to, len) in [(1, 40), (2, 40), (3, 40)] {
            let bytes = CHUNK.get(..len).expect("within chunk");
            assert_eq!(
                jobs.run(key("a", to), async move { body(bytes) }).await,
                Some(body(bytes))
            );
        }
        assert_eq!((kept(1), kept(2), kept(3)), (false, true, true));
        assert_eq!(jobs.shared.jobs.lock().finished_bytes, 80);
        // Larger than the whole bound: delivered, not kept, and nothing is evicted for it.
        assert_eq!(
            jobs.run(key("a", 4), async { body(&CHUNK) }).await,
            Some(body(&CHUNK))
        );
        assert_eq!((kept(2), kept(3), kept(4)), (true, true, false));
        assert_eq!(jobs.shared.jobs.lock().finished_bytes, 80);
    }

    #[tokio::test(start_paused = true)]
    async fn a_result_expires_and_is_freed_without_another_request() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let ask = || jobs.run(key("a", 9), Arc::clone(&work).run(body(b"x")));
        let _ = ask().await;
        advance(limits().result_ttl.saturating_sub(Duration::from_secs(1))).await;
        // Being served does not extend the lifetime.
        assert_eq!(ask().await, Some(body(b"x")));
        assert_eq!(work.counts(), (1, 1, 0));
        sleep(Duration::from_secs(1)).await;
        settle().await;
        {
            let table = jobs.shared.jobs.lock();
            assert_eq!((table.finished.len(), table.finished_bytes), (0, 0));
        }
        let _ = ask().await;
        assert_eq!(work.counts(), (2, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_or_aborted_job_frees_its_key() {
        let jobs = AnalyzeJobs::new(limits());
        let panicked = jobs
            .run(key("a", 9), async { panic!("job panic under test") })
            .await;
        assert_eq!(panicked, None);
        assert!(jobs.shared.jobs.lock().running.is_empty());

        let work = Arc::new(Work::default());
        let (aborted, ()) = tokio::join!(
            jobs.run(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            async {
                settle().await;
                jobs.abort_all();
            }
        );
        assert_eq!(aborted, None);
        assert_eq!(work.counts(), (1, 0, 1));
        let retry = jobs.run(key("a", 9), async { body(b"x") }).await;
        assert_eq!(retry, Some(body(b"x")));
    }

    #[tokio::test(start_paused = true)]
    async fn finished_index_stays_consistent_across_scale_eviction_replacement_and_abort() {
        let mut lim = limits();
        lim.max_result_bytes = 512;
        let jobs = AnalyzeJobs::new(lim);

        // Insert 256 distinct 8-byte results (2,048 B total > 512 B cap -> keeps latest 64).
        for idx in 0u64..256 {
            let payload = Bytes::from(idx.to_le_bytes().to_vec());
            let expected = Some(AnalyzeOutcome::Body(Bytes::clone(&payload)));
            let out = jobs
                .run(
                    key("scale", idx),
                    async move { AnalyzeOutcome::Body(payload) },
                )
                .await;
            assert_eq!(out, expected);
        }

        {
            let table = jobs.shared.jobs.lock();
            assert_eq!(table.finished.len(), 64);
            assert_eq!(table.finished_index.len(), 64);
            assert_eq!(table.finished_bytes, 512);
            for evicted in 0u64..192 {
                assert!(!table.finished_index.contains_key(&key("scale", evicted)));
            }
            for retained in 192u64..256 {
                let entry = table
                    .finished_index
                    .get(&key("scale", retained))
                    .expect("retained key present in O(1) index");
                assert_eq!(entry.body.as_ref(), &retained.to_le_bytes());
            }
        }

        // Verify cache hit serves retained body without re-running work.
        let hit = jobs
            .run(key("scale", 255), async {
                panic!("cached result must not re-run work")
            })
            .await;
        assert_eq!(
            hit,
            Some(AnalyzeOutcome::Body(Bytes::from(
                255u64.to_le_bytes().to_vec()
            )))
        );

        // Direct duplicate-key replacement preserves exact byte accounting across later eviction.
        {
            let mut table = jobs.shared.jobs.lock();
            let dup_key = key("scale", 200);
            assert!(table.keep_finished(dup_key, Bytes::from_static(&[0xAB; 16]), 512));
            let live_sum: usize = table.finished_index.values().map(|e| e.body.len()).sum();
            assert_eq!(table.finished_bytes, live_sum);
            assert!(table.finished_bytes <= 512);
            // Drain queue completely and confirm both index and byte counter reach zero.
            while !table.finished.is_empty() {
                table.drop_oldest_finished();
            }
            assert!(table.finished_index.is_empty());
            assert_eq!(table.finished_bytes, 0);
        }

        // `abort_all` clears both queue and O(1) index cleanly.
        let _ = jobs.run(key("a", 1), async { body(b"keep") }).await;
        jobs.abort_all();
        let table = jobs.shared.jobs.lock();
        assert!(table.finished.is_empty());
        assert!(table.finished_index.is_empty());
        assert_eq!(table.finished_bytes, 0);
    }
}
