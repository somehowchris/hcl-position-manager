//! Bounded recovery of idempotent reads whose connection failed.
//!
//! A dropped connection says nothing about the chain, so callers that would otherwise turn a
//! failed read into an unavailable value, or into a slower fallback, first repeat it here.
//! Broadcasts must never go through this module.

use core::future::Future;
use core::time::Duration;

use futures_util::stream::{self, StreamExt as _, TryStreamExt as _};
use tokio::time::Instant;

use crate::client::ErpcClient;
use crate::multicall::{MulticallRequest, MulticallResult, partition_multicall_batches};
use crate::types::{RpcError, SnapshotHeader};

/// Text in the JSON-RPC error of the CLI's relay once its own retries on the upstream are spent.
const RELAYED_TRANSPORT_FAILURE: &str = "upstream RPC transport error";

/// Attempts made for one read, the first included.
const MAX_ATTEMPTS: u32 = 3;
/// Wait before the second attempt; the third waits twice as long.
const BACKOFF: Duration = Duration::from_millis(200);
/// A read that took this long most likely hit the request timeout rather than a drop. Repeating it
/// would multiply the wait and the load on a struggling node.
const TIMED_OUT_AFTER: Duration = Duration::from_secs(10);
/// Multicall3 chunks in flight at once, as in [`ErpcClient::multicall3_pinned`].
const CHUNK_CONCURRENCY: usize = 8;

/// Whether `error` means the connection failed, or its reply was cut off, before a complete
/// answer arrived. An answer the node did give (an error, a revert, an HTTP status) is not one.
#[must_use]
pub fn is_connection_failure(error: &RpcError) -> bool {
    is_local_connection_failure(error)
        || matches!(error, RpcError::RpcCallFailed { detail, .. }
            if detail.contains(RELAYED_TRANSPORT_FAILURE))
}

fn is_local_connection_failure(error: &RpcError) -> bool {
    matches!(error, RpcError::RpcCallFailed { detail, .. }
        if [
            "error sending request",
            "error decoding response body",
            "request or response body error",
            "deserialization error: EOF while parsing",
        ]
        .iter()
        .any(|marker| detail.starts_with(marker)))
}

/// Runs the idempotent `read`, repeating it up to twice while its connection fails.
///
/// A failure reported by a relay is returned at once: the relay has already retried it. So is a
/// read that ran into the request timeout.
///
/// # Errors
///
/// Returns the last error of `read`.
pub async fn retry_dropped_read<T, Read>(
    mut read: impl FnMut() -> Read + Send,
) -> Result<T, RpcError>
where
    Read: Future<Output = Result<T, RpcError>> + Send,
{
    for attempt in 1..MAX_ATTEMPTS {
        let started = Instant::now();
        match read().await {
            Err(error)
                if is_local_connection_failure(&error) && started.elapsed() < TIMED_OUT_AFTER =>
            {
                tracing::debug!(attempt, %error, "retrying read after a dropped connection");
                tokio::time::sleep(BACKOFF.saturating_mul(attempt)).await;
            }
            result => return result,
        }
    }
    read().await
}

impl ErpcClient {
    /// [`Self::multicall3_pinned`], repeating only the chunks whose connection failed.
    ///
    /// # Errors
    ///
    /// Returns the error of the first chunk that still fails, as [`Self::multicall3_pinned`] does.
    /// [`is_connection_failure`] tells a lost connection from a node that cannot run Multicall3.
    pub async fn multicall3_pinned_retrying(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        let chunks = partition_multicall_batches(calls);
        let chunks = chunks.as_slice();
        // Iterating over indices keeps the stream `Send` for the API handlers.
        stream::iter(0..chunks.len())
            .map(|idx| {
                let chunk = chunks.get(idx).copied().unwrap_or_default();
                retry_dropped_read(move || self.multicall3_pinned(header, chunk))
            })
            .buffered(CHUNK_CONCURRENCY)
            .try_concat()
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use hpm_domain::Chain;

    use super::{RELAYED_TRANSPORT_FAILURE, is_connection_failure, retry_dropped_read};
    use crate::types::RpcError;

    fn failed(detail: &str) -> RpcError {
        RpcError::RpcCallFailed {
            chain: Chain::Base,
            method: "eth_call",
            detail: detail.to_owned(),
        }
    }

    #[test]
    fn only_lost_connections_count_as_connection_failures() {
        let relayed = format!("server returned an error response: {RELAYED_TRANSPORT_FAILURE}");
        for lost in [
            "error sending request for url (http://127.0.0.1:4000/)",
            "error decoding response body for url (http://127.0.0.1:4000/)",
            "request or response body error",
            "deserialization error: EOF while parsing a value at line 1 column 0",
            relayed.as_str(),
        ] {
            assert!(is_connection_failure(&failed(lost)), "{lost}");
        }
        for answered in [
            "server returned an error response: error code 3: execution reverted",
            "server returned an error response: error code -32005: block range too large",
            "server returned an error response: error code -32000: error sending request",
            "HTTP error 504 with body: Gateway Timeout",
            "deserialization error: expected value at line 1 column 1",
        ] {
            assert!(!is_connection_failure(&failed(answered)), "{answered}");
        }
        let undecodable = RpcError::MulticallDecode("truncated".to_owned());
        assert!(!is_connection_failure(&undecodable), "no Multicall3 here");
    }

    #[tokio::test]
    async fn dropped_reads_are_repeated_twice_and_answers_never() {
        // (failure, failing attempts, attempts made, succeeds)
        for (detail, failing, attempts, succeeds) in [
            ("error sending request", 1, 2, true),
            ("error decoding response body", 2, 3, true),
            ("error sending request", 3, 3, false),
            ("execution reverted", 1, 1, false),
            (RELAYED_TRANSPORT_FAILURE, 1, 1, false),
        ] {
            let made = AtomicU32::new(0);
            let result = retry_dropped_read(|| {
                let nth = made.fetch_add(1, Ordering::SeqCst);
                async move {
                    if nth < failing {
                        Err(failed(detail))
                    } else {
                        Ok(nth)
                    }
                }
            })
            .await;
            assert_eq!(result.is_ok(), succeeds, "{detail} x{failing}");
            assert_eq!(made.into_inner(), attempts, "{detail} x{failing}");
        }
    }
}
