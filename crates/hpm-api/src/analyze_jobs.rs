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
//! past window, so a fresh run could differ in two ways. The chain can have been reorganised: every
//! request that did not start the run itself therefore has the last block of the window confirmed
//! before it gets the body. And the node can now return a price it failed to return before, which
//! only the short lifetime bounds. Failures are handed to whoever is waiting and never kept.

#![expect(
    clippy::redundant_pub_crate,
    reason = "rustc's unreachable_pub asks for pub(crate) on these crate-internal items"
)]

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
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

/// Last block an analysis covered. While it is canonical, so is everything before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EndBlock {
    pub number: u64,
    pub hash: B256,
}

/// What an analysis produced, in a form several requests can share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AnalyzeOutcome {
    /// Encoded `AnalyzeResponse` body.
    Body(Bytes, EndBlock),
    /// RFC 9457 failure. Its `trace_id` belongs to the request that started the job.
    Problem(StatusCode, Arc<ProblemDetailsDto>),
}

impl AnalyzeOutcome {
    /// Only bump reference counts while holding the watch channel's read guard.
    fn share(&self) -> Self {
        match self {
            Self::Body(body, end) => Self::Body(Bytes::clone(body), *end),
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
    /// Tells apart the runs of one key.
    run_id: u64,
    outcome: watch::Sender<Option<AnalyzeOutcome>>,
    joined: Notify,
    /// Ends the job without an outcome.
    stop: Notify,
}

struct FinishedJob {
    body: Bytes,
    end: EndBlock,
    run_id: u64,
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
    running: HashMap<AnalyzeJobKey, Arc<Job>, KeyedDigestBuildHasher>,
    /// Retained results.
    finished: HashMap<AnalyzeJobKey, FinishedJob, KeyedDigestBuildHasher>,
    /// Exactly the keys of `finished` with their time of completion, oldest first.
    expiry: VecDeque<(AnalyzeJobKey, Instant)>,
    finished_bytes: usize,
    next_run_id: u64,
    /// The one task running [`sweep_finished`], while there are results to expire.
    sweeper: Option<AbortHandle>,
    /// Servers currently answering requests from this table.
    servers: usize,
}

impl Jobs {
    fn drop_oldest_finished(&mut self) {
        if let Some((key, _)) = self.expiry.pop_front()
            && let Some(removed) = self.finished.remove(&key)
        {
            self.finished_bytes = self.finished_bytes.saturating_sub(removed.body.len());
        }
    }

    fn drop_expired(&mut self, ttl: Duration) {
        while self
            .expiry
            .front()
            .is_some_and(|(_, finished_at)| finished_at.elapsed() >= ttl)
        {
            self.drop_oldest_finished();
        }
    }

    fn drop_finished(&mut self, key: &AnalyzeJobKey) {
        if let Some(removed) = self.finished.remove(key) {
            self.finished_bytes = self.finished_bytes.saturating_sub(removed.body.len());
            self.expiry.retain(|(kept, _)| kept != key);
        }
    }

    /// Returns `false` if the body alone is over the bound and was not kept.
    fn keep_finished(&mut self, key: AnalyzeJobKey, finished: FinishedJob, max: usize) -> bool {
        let len = finished.body.len();
        if len > max {
            return false;
        }
        while self.finished_bytes.saturating_add(len) > max && !self.expiry.is_empty() {
            self.drop_oldest_finished();
        }
        self.finished_bytes = self.finished_bytes.saturating_add(len);
        let _ = self.finished.insert(key, finished);
        self.expiry.push_back((key, Instant::now()));
        true
    }

    /// Stops every running job and forgets every result.
    fn stop_all(&mut self) {
        self.finished.clear();
        self.expiry.clear();
        self.finished_bytes = 0;
        for (_, job) in self.running.drain() {
            job.stop.notify_one();
        }
        if let Some(sweeper) = self.sweeper.take() {
            sweeper.abort();
        }
    }
}

enum Admission<F> {
    Finished(FinishedJob, Pin<Box<F>>),
    Joined(watch::Receiver<Option<AnalyzeOutcome>>, u64, Pin<Box<F>>),
    Started(watch::Receiver<Option<AnalyzeOutcome>>),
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
    /// A body that another request's run produced is only returned once `still_ends_at` confirms
    /// its last block. On `Ok(false)` it is dropped and the request starts over. An error becomes
    /// the outcome of this request alone, and the body stays available for the next one.
    ///
    /// Dropping the returned future does not stop a job. Returns `None` if the job ended without an
    /// outcome, which means it panicked, was stopped, or its runtime ended.
    pub(crate) fn run<F, C, V>(
        &self,
        key: AnalyzeJobKey,
        work: F,
        still_ends_at: C,
    ) -> impl Future<Output = Option<AnalyzeOutcome>> + Send
    where
        F: Future<Output = AnalyzeOutcome> + Send + 'static,
        C: Fn(EndBlock) -> V + Send + Sync,
        V: Future<Output = Result<bool, ApiError>> + Send,
    {
        let mut work = Box::pin(work);
        async move {
            loop {
                let (outcome, run_id, unused) = match self.admit(key, work) {
                    Admission::Finished(FinishedJob { body, end, run_id }, work) => {
                        (AnalyzeOutcome::Body(body, end), run_id, work)
                    }
                    Admission::Joined(outcome, run_id, work) => {
                        (delivered(outcome).await?, run_id, work)
                    }
                    Admission::Started(outcome) => return delivered(outcome).await,
                    Admission::AtCapacity(work) => return Some(work.await),
                };
                let AnalyzeOutcome::Body(_, end) = outcome else {
                    return Some(outcome);
                };
                match still_ends_at(end).await {
                    Ok(true) => return Some(outcome),
                    Ok(false) => {
                        tracing::info!(end_block = end.number, "analyze_result_reorged");
                        self.forget(&key, run_id);
                        work = unused;
                    }
                    Err(err) => return Some(AnalyzeOutcome::from(err)),
                }
            }
        }
    }

    /// Whether repeating the request behind `key` joins a running job or takes its finished body. If
    /// not, a repeat starts the analysis over.
    pub(crate) fn can_resume(&self, key: &AnalyzeJobKey) -> bool {
        let jobs = self.shared.jobs.lock();
        jobs.running.contains_key(key) || jobs.finished.contains_key(key)
    }

    /// Registers a server that answers requests from this table. When the last one is dropped,
    /// nobody is left to wait on a job, so all of them stop.
    pub(crate) fn serve(&self) -> ServingJobs {
        let mut jobs = self.shared.jobs.lock();
        jobs.servers = jobs.servers.saturating_add(1);
        ServingJobs {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Drops the result of run `run_id`, but not one that a newer run left for `key` since.
    fn forget(&self, key: &AnalyzeJobKey, run_id: u64) {
        let mut jobs = self.shared.jobs.lock();
        if jobs
            .finished
            .get(key)
            .is_some_and(|finished| finished.run_id == run_id)
        {
            jobs.drop_finished(key);
        }
    }

    fn admit<F>(&self, key: AnalyzeJobKey, work: Pin<Box<F>>) -> Admission<F>
    where
        F: Future<Output = AnalyzeOutcome> + Send + 'static,
    {
        let limits = &self.shared.limits;
        let (listing, outcome) = {
            let mut jobs = self.shared.jobs.lock();
            jobs.drop_expired(limits.result_ttl);
            if let Some(&FinishedJob {
                ref body,
                end,
                run_id,
            }) = jobs.finished.get(&key)
            {
                let body = Bytes::clone(body);
                return Admission::Finished(FinishedJob { body, end, run_id }, work);
            }
            if let Some(job) = jobs.running.get(&key) {
                // In this order: the job can wake at once and must then already see this request.
                let outcome = job.outcome.subscribe();
                job.joined.notify_one();
                return Admission::Joined(outcome, job.run_id, work);
            }
            let of_session = jobs
                .running
                .keys()
                .filter(|running| running.session == key.session)
                .count();
            if jobs.running.len() >= limits.max_running
                || of_session >= limits.max_running_per_session
            {
                return Admission::AtCapacity(work);
            }

            let (sender, outcome) = watch::channel(None);
            let run_id = jobs.next_run_id;
            jobs.next_run_id = run_id.wrapping_add(1);
            let job = Arc::new(Job {
                run_id,
                outcome: sender,
                joined: Notify::new(),
                stop: Notify::new(),
            });
            let _ = jobs.running.insert(key, Arc::clone(&job));
            let shared = Arc::clone(&self.shared);
            (Listing { shared, key, job }, outcome)
        };
        // Not under the lock: a runtime that is shutting down drops the task right here, and the
        // listing in it takes the lock.
        tokio::spawn(run_job(listing, work));
        Admission::Started(outcome)
    }
}

async fn delivered(mut outcome: watch::Receiver<Option<AnalyzeOutcome>>) -> Option<AnalyzeOutcome> {
    let done = outcome.wait_for(Option::is_some).await.ok()?;
    done.as_ref().map(AnalyzeOutcome::share)
}

/// See [`AnalyzeJobs::serve`].
#[must_use]
pub(crate) struct ServingJobs {
    shared: Arc<Shared>,
}

impl Drop for ServingJobs {
    fn drop(&mut self) {
        // Under one lock, so that a server that registers next finds the table already cleared.
        let mut jobs = self.shared.jobs.lock();
        jobs.servers = jobs.servers.saturating_sub(1);
        if jobs.servers == 0 {
            jobs.stop_all();
        }
    }
}

/// A job's entry in the table. It is made together with the entry and moved into the task, so the
/// key is freed however the task ends, even if it never ran.
struct Listing {
    shared: Arc<Shared>,
    key: AnalyzeJobKey,
    job: Arc<Job>,
}

impl Listing {
    /// Removes the entry and returns `true`, unless [`Jobs::stop_all`] removed it before. By then
    /// a newer job can have the key.
    fn unlist(&self, jobs: &mut Jobs) -> bool {
        let own = jobs
            .running
            .get(&self.key)
            .is_some_and(|job| Arc::ptr_eq(job, &self.job));
        if own {
            let _ = jobs.running.remove(&self.key);
        }
        own
    }
}

impl Drop for Listing {
    fn drop(&mut self) {
        let _ = self.unlist(&mut self.shared.jobs.lock());
    }
}

async fn run_job<F>(listing: Listing, mut work: Pin<Box<F>>)
where
    F: Future<Output = AnalyzeOutcome> + Send + 'static,
{
    let hard_limit = listing.shared.limits.hard_limit;
    let outcome = tokio::select! {
        biased;
        () = listing.job.stop.notified() => return,
        outcome = &mut work => outcome,
        () = tokio::time::sleep(hard_limit) => {
            tracing::warn!(limit_secs = hard_limit.as_secs(), "analyze_job_hard_limit_reached");
            AnalyzeOutcome::from(ApiError::RequestTimeout {
                timeout_secs: hard_limit.as_secs(),
                instance: String::from("/v1/analyze"),
                trace_id: String::new(),
            })
        }
        () = abandoned(&listing) => {
            tracing::info!("analyze_job_abandoned");
            return;
        }
    };
    // On the hard limit this is what stops the analysis; do it before anyone sees the outcome.
    drop(work);
    publish(&listing, outcome);
}

/// Unlists the job, keeps a successful body for retries, and hands the outcome to the waiting
/// requests. A job that was stopped before it got here keeps nothing.
fn publish(listing: &Listing, outcome: AnalyzeOutcome) {
    let Listing { shared, key, job } = listing;
    let (waiting, kept) = {
        let mut jobs = shared.jobs.lock();
        let own = listing.unlist(&mut jobs);
        let kept = match &outcome {
            AnalyzeOutcome::Body(body, end) if own => {
                let finished = FinishedJob {
                    body: Bytes::clone(body),
                    end: *end,
                    run_id: job.run_id,
                };
                jobs.keep_finished(*key, finished, shared.limits.max_result_bytes)
            }
            _ => false,
        };
        // A sweeper also counts as finished if its runtime is gone.
        if kept && jobs.sweeper.as_ref().is_none_or(AbortHandle::is_finished) {
            let sweeper = tokio::spawn(sweep_finished(Arc::clone(shared)));
            jobs.sweeper = Some(sweeper.abort_handle());
        }
        // After this no request can join, so everyone counted here gets the outcome.
        (job.outcome.receiver_count(), kept)
    };
    match &outcome {
        AnalyzeOutcome::Body(body, _) => {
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
}

/// Frees each retained body when it expires, and returns once none is left.
///
/// If its runtime ends first, the next request or the next result does the same.
async fn sweep_finished(shared: Arc<Shared>) {
    let ttl = shared.limits.result_ttl;
    loop {
        let remaining = {
            let mut jobs = shared.jobs.lock();
            jobs.drop_expired(ttl);
            let Some((_, finished_at)) = jobs.expiry.front() else {
                jobs.sweeper = None;
                return;
            };
            ttl.saturating_sub(finished_at.elapsed())
        };
        tokio::time::sleep(remaining).await;
    }
}

/// Resolves once no request has waited on the job for `idle_limit`, with the job already unlisted.
async fn abandoned(listing: &Listing) {
    let Listing { shared, job, .. } = listing;
    loop {
        job.outcome.closed().await;
        tokio::select! {
            biased;
            () = job.joined.notified() => continue,
            () = tokio::time::sleep(shared.limits.idle_limit) => {}
        }
        // Requests join under the same lock, so this sees all of them, also one that left again.
        let mut jobs = shared.jobs.lock();
        if job.outcome.receiver_count() == 0 && !pin!(job.joined.notified()).enable() {
            let _ = listing.unlist(&mut jobs);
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use tokio::time::{advance, sleep, timeout};

    use super::*;

    const WORK: Duration = Duration::from_secs(100);
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

    const END: EndBlock = EndBlock {
        number: 7,
        hash: B256::repeat_byte(7),
    };

    impl AnalyzeJobs {
        /// [`AnalyzeJobs::run`] on a chain without reorgs.
        fn ask<F>(
            &self,
            key: AnalyzeJobKey,
            work: F,
        ) -> impl Future<Output = Option<AnalyzeOutcome>> + Send
        where
            F: Future<Output = AnalyzeOutcome> + Send + 'static,
        {
            self.run(key, work, |_| std::future::ready(Ok(true)))
        }

        fn running(&self, key: &AnalyzeJobKey) -> Arc<Job> {
            let jobs = self.shared.jobs.lock();
            Arc::clone(jobs.running.get(key).expect("running job"))
        }
    }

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
        AnalyzeOutcome::Body(Bytes::from_static(bytes), END)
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
            jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x"))),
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
                jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x"))),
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
            jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"of a"))),
            jobs.ask(key("b", 9), Arc::clone(&work).run(body(b"of b"))),
        );
        assert_eq!((a, b), (Some(body(b"of a")), Some(body(b"of b"))));
        assert_eq!(work.counts(), (2, 2, 0));
        // Both results are retained now; a third session still gets neither.
        let c = jobs
            .ask(key("c", 9), Arc::clone(&work).run(body(b"of c")))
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
            jobs.ask(key("a", 9), Arc::clone(&work).run(failure())),
            jobs.ask(key("a", 9), Arc::clone(&work).run(failure())),
        );
        assert_eq!(results, (Some(failure()), Some(failure())));
        assert!(matches!(
            &results,
            (Some(AnalyzeOutcome::Problem(_, first)), Some(AnalyzeOutcome::Problem(_, second)))
                if Arc::ptr_eq(first, second)
        ));
        assert_eq!(work.counts(), (1, 1, 0));
        let retry = jobs
            .ask(key("a", 9), Arc::clone(&work).run(body(b"x")))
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
                jobs.ask(key(session, to), Arc::clone(work).run(body(b"x"))),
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
                jobs.ask(key("a", 9), async move {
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
            .ask(key("a", 9), std::future::pending::<AnalyzeOutcome>())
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
        let retry = jobs.ask(key("a", 9), async { body(b"x") }).await;
        assert_eq!(retry, Some(body(b"x")));
    }

    #[tokio::test(start_paused = true)]
    async fn retained_results_stay_within_the_byte_bound() {
        static CHUNK: [u8; 101] = [7; 101];
        let jobs = AnalyzeJobs::new(limits());
        let kept = |to| {
            let jobs = jobs.shared.jobs.lock();
            jobs.finished.contains_key(&key("a", to))
        };
        for (to, len) in [(1, 40), (2, 40), (3, 40)] {
            let bytes = CHUNK.get(..len).expect("within chunk");
            assert_eq!(
                jobs.ask(key("a", to), async move { body(bytes) }).await,
                Some(body(bytes))
            );
        }
        assert_eq!((kept(1), kept(2), kept(3)), (false, true, true));
        assert_eq!(jobs.shared.jobs.lock().finished_bytes, 80);
        // Larger than the whole bound: delivered, not kept, and nothing is evicted for it.
        assert_eq!(
            jobs.ask(key("a", 4), async { body(&CHUNK) }).await,
            Some(body(&CHUNK))
        );
        assert_eq!((kept(2), kept(3), kept(4)), (true, true, false));
        assert_eq!(jobs.shared.jobs.lock().finished_bytes, 80);
    }

    #[tokio::test(start_paused = true)]
    async fn a_result_expires_and_is_freed_without_another_request() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let ask = || jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x")));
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
            .ask(key("a", 9), async { panic!("job panic under test") })
            .await;
        assert_eq!(panicked, None);
        assert!(jobs.shared.jobs.lock().running.is_empty());

        let work = Arc::new(Work::default());
        let (aborted, ()) = tokio::join!(
            jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x"))),
            async {
                settle().await;
                jobs.shared.jobs.lock().stop_all();
            }
        );
        assert_eq!(aborted, None);
        assert_eq!(work.counts(), (1, 0, 1));
        let retry = jobs.ask(key("a", 9), async { body(b"x") }).await;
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
            let expected = Some(AnalyzeOutcome::Body(Bytes::clone(&payload), END));
            let out = jobs
                .ask(key("scale", idx), async move {
                    AnalyzeOutcome::Body(payload, END)
                })
                .await;
            assert_eq!(out, expected);
        }

        {
            let table = jobs.shared.jobs.lock();
            assert_eq!(table.finished.len(), 64);
            assert_eq!(table.expiry.len(), 64);
            assert_eq!(table.finished_bytes, 512);
            for evicted in 0u64..192 {
                assert!(!table.finished.contains_key(&key("scale", evicted)));
            }
            for retained in 192u64..256 {
                let entry = table
                    .finished
                    .get(&key("scale", retained))
                    .expect("retained key present in O(1) index");
                assert_eq!(entry.body.as_ref(), &retained.to_le_bytes());
            }
        }

        // Verify cache hit serves retained body without re-running work.
        let hit = jobs
            .ask(key("scale", 255), async {
                panic!("cached result must not re-run work")
            })
            .await;
        assert_eq!(
            hit,
            Some(AnalyzeOutcome::Body(
                Bytes::from(255u64.to_le_bytes().to_vec()),
                END
            ))
        );

        // The byte count stays exact until the queue is empty.
        {
            let mut table = jobs.shared.jobs.lock();
            let live_sum: usize = table.finished.values().map(|e| e.body.len()).sum();
            assert_eq!(table.finished_bytes, live_sum);
            assert!(table.finished_bytes <= 512);
            // Drain queue completely and confirm both index and byte counter reach zero.
            while !table.expiry.is_empty() {
                table.drop_oldest_finished();
            }
            assert!(table.finished.is_empty());
            assert_eq!(table.finished_bytes, 0);
        }

        // `stop_all` clears both queue and O(1) index cleanly.
        let _ = jobs.ask(key("a", 1), async { body(b"keep") }).await;
        jobs.shared.jobs.lock().stop_all();
        let table = jobs.shared.jobs.lock();
        assert!(table.finished.is_empty());
        assert!(table.expiry.is_empty());
        assert_eq!(table.finished_bytes, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_retained_result_is_served_only_while_its_end_block_stands() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let ask = |stands: bool, bytes| {
            let still_ends_at = move |end| {
                assert_eq!(end, END);
                std::future::ready(Ok(stands))
            };
            let work = Arc::clone(&work).run(body(bytes));
            jobs.run(key("a", 9), work, still_ends_at)
        };
        assert_eq!(ask(false, b"old").await, Some(body(b"old")));
        assert_eq!(ask(true, b"unused").await, Some(body(b"old")));
        assert_eq!(work.counts(), (1, 1, 0));
        assert_eq!(ask(false, b"new").await, Some(body(b"new")));
        assert_eq!(ask(true, b"unused").await, Some(body(b"new")));
        assert_eq!(work.counts(), (2, 2, 0));
        let table = jobs.shared.jobs.lock();
        assert_eq!((table.expiry.len(), table.finished_bytes), (1, 3));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_joined_a_run_does_not_take_its_reorged_result() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let reorged = AtomicBool::new(false);
        let ask = |bytes| {
            let stands = |_| std::future::ready(Ok(!reorged.load(Ordering::SeqCst)));
            jobs.run(key("a", 9), Arc::clone(&work).run(body(bytes)), stands)
        };
        assert!(timeout(REQUEST_TIMEOUT, ask(b"old")).await.is_err());
        reorged.store(true, Ordering::SeqCst);
        assert_eq!(ask(b"new").await, Some(body(b"new")));
        assert_eq!(work.counts(), (2, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_result_that_cannot_be_checked_is_withheld_but_not_lost() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let run = || Arc::clone(&work).run(body(b"x"));
        let _ = jobs.ask(key("a", 9), run()).await;
        let unreachable = |_| {
            std::future::ready(Err(ApiError::RequestTimeout {
                timeout_secs: 1,
                instance: String::new(),
                trace_id: String::new(),
            }))
        };
        let withheld = jobs.run(key("a", 9), run(), unreachable).await;
        assert_eq!(withheld, Some(failure()));
        assert_eq!(jobs.ask(key("a", 9), run()).await, Some(body(b"x")));
        assert_eq!(work.counts(), (1, 1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_verdict_on_an_old_result_leaves_its_replacement_alone() {
        let jobs = AnalyzeJobs::new(limits());
        let _ = jobs.ask(key("a", 9), async { body(b"old") }).await;
        // While this request checks the old result, another one replaces it. The chain went back
        // and forth, so that both end at the same block.
        let still_ends_at = |_| async {
            if jobs.shared.jobs.lock().next_run_id == 1 {
                jobs.shared.jobs.lock().drop_finished(&key("a", 9));
                let _ = jobs.ask(key("a", 9), async { body(b"new") }).await;
                return Ok(false);
            }
            Ok(true)
        };
        let served = jobs
            .run(key("a", 9), async { body(b"third") }, still_ends_at)
            .await;
        assert_eq!(served, Some(body(b"new")));
    }

    #[tokio::test(start_paused = true)]
    async fn invalidated_results_leave_nothing_behind() {
        let jobs = AnalyzeJobs::new(limits());
        for _ in 0..5 {
            let work = async { body(b"x") };
            let _ = jobs
                .run(key("a", 9), work, |_| std::future::ready(Ok(false)))
                .await;
            let table = jobs.shared.jobs.lock();
            assert_eq!((table.finished.len(), table.expiry.len()), (1, 1));
        }
    }

    /// Records how many requests a job had at the moment it was woken.
    struct WaitersAtWake {
        job: Arc<Job>,
        seen: AtomicUsize,
    }

    impl Wake for WaitersAtWake {
        fn wake(self: Arc<Self>) {
            let waiting = self.job.outcome.receiver_count();
            self.seen.store(waiting, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_job_woken_by_a_rejoin_already_sees_the_request() {
        let jobs = AnalyzeJobs::new(limits());
        let mut first = pin!(jobs.ask(key("a", 9), std::future::pending()));
        assert_eq!(futures_util::poll!(first.as_mut()), Poll::Pending);
        let job = jobs.running(&key("a", 9));
        let witness = Arc::new(WaitersAtWake {
            job: Arc::clone(&job),
            seen: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&witness));
        let mut joined = pin!(job.joined.notified());
        let polled = joined.as_mut().poll(&mut Context::from_waker(&waker));
        assert_eq!(polled, Poll::Pending);

        let mut second = pin!(jobs.ask(key("a", 9), std::future::pending()));
        assert_eq!(futures_util::poll!(second.as_mut()), Poll::Pending);
        assert_eq!(witness.seen.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_came_and_left_at_the_idle_limit_still_restarts_it() {
        let jobs = AnalyzeJobs::new(limits());
        let shared = Arc::clone(&jobs.shared);
        let job = Arc::new(Job {
            run_id: 0,
            outcome: watch::channel(None).0,
            joined: Notify::new(),
            stop: Notify::new(),
        });
        let _ = shared
            .jobs
            .lock()
            .running
            .insert(key("a", 9), Arc::clone(&job));
        let listing = Listing {
            shared,
            key: key("a", 9),
            job: Arc::clone(&job),
        };
        // Both sides of the race: the limit has passed, and a request came and left before the job
        // was polled again.
        let mut idle = pin!(abandoned(&listing));
        assert_eq!(futures_util::poll!(idle.as_mut()), Poll::Pending);
        advance(limits().idle_limit).await;
        drop(job.outcome.subscribe());
        job.joined.notify_one();
        assert_eq!(futures_util::poll!(idle.as_mut()), Poll::Pending);
        assert_eq!(jobs.shared.jobs.lock().running.len(), 1);
        advance(limits().idle_limit).await;
        assert_eq!(futures_util::poll!(idle.as_mut()), Poll::Ready(()));
        assert!(jobs.shared.jobs.lock().running.is_empty());
    }

    fn current_thread_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
    }

    #[test]
    fn a_job_dropped_before_its_first_poll_frees_its_key() {
        let jobs = AnalyzeJobs::new(limits());
        let runtime = current_thread_runtime();
        runtime.block_on(async {
            let mut ask = pin!(jobs.ask(key("a", 9), std::future::pending()));
            assert_eq!(futures_util::poll!(ask.as_mut()), Poll::Pending);
            assert_eq!(jobs.shared.jobs.lock().running.len(), 1);
        });
        drop(runtime);
        assert!(jobs.shared.jobs.lock().running.is_empty());
        let retry = current_thread_runtime()
            .block_on(async { jobs.ask(key("a", 9), async { body(b"x") }).await });
        assert_eq!(retry, Some(body(b"x")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_job_that_still_finishes_leaves_its_successor_alone() {
        let jobs = Arc::new(AnalyzeJobs::new(limits()));
        let successor = Arc::new(Work::default());
        let old = {
            let jobs = Arc::clone(&jobs);
            let successor = Arc::clone(&successor);
            async move {
                // Everything here happens in the poll that also completes the old job.
                jobs.shared.jobs.lock().stop_all();
                let mut ask = pin!(jobs.ask(key("a", 9), successor.run(body(b"new"))));
                assert_eq!(futures_util::poll!(ask.as_mut()), Poll::Pending);
                body(b"old")
            }
        };
        assert_eq!(jobs.ask(key("a", 9), old).await, Some(body(b"old")));
        {
            let table = jobs.shared.jobs.lock();
            assert_eq!((table.running.len(), table.finished.len()), (1, 0));
        }
        let joined = jobs.ask(key("a", 9), async { body(b"third") }).await;
        assert_eq!(joined, Some(body(b"new")));
        assert_eq!(successor.counts(), (1, 1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn jobs_stop_with_the_last_server_only() {
        let jobs = AnalyzeJobs::new(limits());
        let work = Arc::new(Work::default());
        let (first, second) = (jobs.serve(), jobs.serve());
        let ask = jobs.ask(key("a", 9), Arc::clone(&work).run(body(b"x")));
        assert!(timeout(REQUEST_TIMEOUT, ask).await.is_err());
        drop(first);
        settle().await;
        assert_eq!(work.counts(), (1, 0, 0));
        drop(second);
        settle().await;
        assert_eq!(work.counts(), (1, 0, 1));
        assert!(jobs.shared.jobs.lock().running.is_empty());
    }

    #[test]
    fn a_request_waiting_on_a_job_whose_runtime_ends_gets_no_outcome() {
        let jobs = AnalyzeJobs::new(limits());
        let owner = current_thread_runtime();
        owner.block_on(async {
            let mut ask = pin!(jobs.ask(key("a", 9), std::future::pending()));
            assert_eq!(futures_util::poll!(ask.as_mut()), Poll::Pending);
        });
        let outcome = current_thread_runtime().block_on(async {
            let mut ask = pin!(jobs.ask(key("a", 9), async { body(b"unused") }));
            assert_eq!(futures_util::poll!(ask.as_mut()), Poll::Pending);
            owner.shutdown_background();
            timeout(Duration::from_secs(10), ask).await
        });
        assert_eq!(outcome, Ok(None));
    }

    #[tokio::test(start_paused = true)]
    async fn one_task_expires_all_results_even_evicted_ones() {
        static HALF: [u8; 50] = [7; 50];
        let jobs = AnalyzeJobs::new(limits());
        let tasks = || {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        };
        for to in 1..=6 {
            let _ = jobs.ask(key("a", to), async { body(&HALF) }).await;
            sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(jobs.shared.jobs.lock().finished.len(), 2);
        assert_eq!(tasks(), 1);
        sleep(limits().result_ttl).await;
        settle().await;
        assert_eq!((jobs.shared.jobs.lock().finished_bytes, tasks()), (0, 0));
        // The next result gets a new one, which goes with the last server.
        let serving = jobs.serve();
        let _ = jobs.ask(key("a", 1), async { body(&HALF) }).await;
        settle().await;
        assert_eq!(tasks(), 1);
        drop(serving);
        settle().await;
        assert_eq!(tasks(), 0);
    }

    #[test]
    fn results_still_expire_after_the_runtime_was_replaced() {
        let jobs = AnalyzeJobs::new(AnalyzeJobLimits {
            result_ttl: Duration::from_millis(20),
            ..limits()
        });
        let _ = current_thread_runtime()
            .block_on(async { jobs.ask(key("a", 1), async { body(b"x") }).await });
        current_thread_runtime().block_on(async {
            let _ = jobs.ask(key("a", 2), async { body(b"x") }).await;
            let freed = async {
                while !jobs.shared.jobs.lock().finished.is_empty() {
                    sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(Duration::from_secs(30), freed)
                .await
                .expect("a sweeper in the new runtime");
        });
    }

    #[test]
    fn any_later_request_frees_expired_results_of_an_ended_runtime() {
        let ttl = Duration::from_millis(5);
        let jobs = AnalyzeJobs::new(AnalyzeJobLimits {
            result_ttl: ttl,
            ..limits()
        });
        let _ = current_thread_runtime()
            .block_on(async { jobs.ask(key("a", 1), async { body(b"x") }).await });
        assert_eq!(jobs.shared.jobs.lock().finished_bytes, 1);
        current_thread_runtime().block_on(async {
            sleep(ttl).await;
            // This one leaves no result itself.
            let _ = jobs.ask(key("a", 2), async { failure() }).await;
        });
        assert_eq!(jobs.shared.jobs.lock().finished_bytes, 0);
    }
}
