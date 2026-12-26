//! Concurrency permits for CPU-bound HCL work, sized from the CPUs the process may use.

#![expect(
    clippy::redundant_pub_crate,
    reason = "crate-private module uses pub(crate) to satisfy workspace unreachable_pub lint"
)]

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Largest HCL source that may use the reserved small-source permit on a one-CPU host.
///
/// Compile, plan and diff cost about 0.1 ms of CPU per KiB, so this bounds a typical small job to
/// 10-25 ms. The largest shipped example is 85 KiB.
const SMALL_SOURCE_MAX_BYTES: usize = 128 * 1024;

/// Concurrency permits for CPU-bound HCL work, sized from the CPUs the process may use.
///
/// `std::thread::available_parallelism` honours the cgroup CPU quota. On a one-CPU quota, two busy
/// compile threads spend each 100 ms CFS period's budget in 50 ms and the kernel then freezes the
/// whole process, including the Tokio worker that answers `/healthz`. One CPU therefore gets one
/// permit for large sources and one for small sources: each size runs one job at a time, a small
/// source never waits for a large one, and neither size can starve the other. The freeze remains
/// while both permits are busy. With two or more CPUs, both sizes share one semaphore of 2 to 8
/// permits.
#[derive(Debug)]
pub(crate) struct CpuWorkPermits {
    large: Arc<Semaphore>,
    small: Arc<Semaphore>,
}

impl CpuWorkPermits {
    /// `cpus` is `None` when the platform cannot report its parallelism.
    pub(crate) fn for_parallelism(cpus: Option<usize>) -> Self {
        if cpus == Some(1) {
            return Self {
                large: Arc::new(Semaphore::new(1)),
                small: Arc::new(Semaphore::new(1)),
            };
        }
        let shared = Arc::new(Semaphore::new(cpus.map_or(4, |n| n.clamp(2, 8))));
        Self {
            large: Arc::clone(&shared),
            small: shared,
        }
    }

    /// Waits for a permit; dropping the future leaves the queue. `None` means the queue is closed.
    pub(crate) async fn acquire(&self, source_bytes: usize) -> Option<OwnedSemaphorePermit> {
        let permits = if source_bytes <= SMALL_SOURCE_MAX_BYTES {
            &self.small
        } else {
            &self.large
        };
        Arc::clone(permits).acquire_owned().await.ok()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const LARGE: usize = SMALL_SOURCE_MAX_BYTES + 1;

    /// Polls once: `Some` when a permit is free right now, `None` when the caller would queue.
    async fn try_now(permits: &CpuWorkPermits, bytes: usize) -> Option<OwnedSemaphorePermit> {
        tokio::select! {
            biased;
            permit = permits.acquire(bytes) => permit,
            () = std::future::ready(()) => None,
        }
    }

    #[tokio::test]
    async fn one_cpu_runs_one_job_per_size_and_never_queues_small_behind_large() {
        let permits = CpuWorkPermits::for_parallelism(Some(1));
        let _large = try_now(&permits, LARGE).await.expect("first large runs");
        assert!(try_now(&permits, LARGE).await.is_none());
        let _small = try_now(&permits, SMALL_SOURCE_MAX_BYTES)
            .await
            .expect("small source must not wait for a large one");
        assert!(try_now(&permits, 0).await.is_none());
    }

    #[tokio::test]
    async fn two_or_more_cpus_share_one_pool_for_both_sizes() {
        for (cpus, expected) in [
            (Some(2), 2),
            (Some(3), 3),
            (Some(8), 8),
            (Some(32), 8),
            (None, 4),
        ] {
            for bytes in [0, LARGE] {
                let permits = CpuWorkPermits::for_parallelism(cpus);
                let mut held = Vec::new();
                while let Some(permit) = try_now(&permits, bytes).await {
                    held.push(permit);
                }
                assert_eq!(held.len(), expected, "cpus {cpus:?} bytes {bytes}");
                assert!(try_now(&permits, 0).await.is_none());
                assert!(try_now(&permits, LARGE).await.is_none());
            }
        }
    }

    #[tokio::test]
    async fn steady_small_work_does_not_starve_a_queued_large_source() {
        let permits = Arc::new(CpuWorkPermits::for_parallelism(Some(1)));
        let running_large = permits.acquire(LARGE).await.expect("large");
        let queue = Arc::clone(&permits);
        let mut queued_large = tokio::spawn(async move { queue.acquire(LARGE).await });
        for _ in 0..100 {
            let _small = permits.acquire(0).await.expect("small");
            tokio::task::yield_now().await;
        }
        assert!(!queued_large.is_finished());
        drop(running_large);
        let _small = permits.acquire(0).await.expect("small stays busy");
        let _large = tokio::time::timeout(Duration::from_secs(5), &mut queued_large)
            .await
            .expect("large must run once the running large finishes")
            .expect("task")
            .expect("permit");
    }

    #[tokio::test]
    async fn cancelled_waiters_and_panicking_jobs_release_their_permits() {
        let permits = Arc::new(CpuWorkPermits::for_parallelism(Some(1)));
        for bytes in [0, LARGE] {
            let running = permits.acquire(bytes).await.expect("running");
            let queue = Arc::clone(&permits);
            let cancelled = tokio::spawn(async move { queue.acquire(bytes).await });
            tokio::task::yield_now().await;
            cancelled.abort();
            assert!(cancelled.await.expect_err("aborted").is_cancelled());

            let job = tokio::task::spawn_blocking(move || {
                let _permit = running;
                std::panic::resume_unwind(Box::new("compile worker panic"));
            });
            assert!(job.await.expect_err("panicked").is_panic());
            assert!(
                try_now(&permits, bytes).await.is_some(),
                "permit leaked for {bytes} bytes"
            );
        }
    }
}
