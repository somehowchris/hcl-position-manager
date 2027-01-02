//! Bounded recovery of idempotent reads that got no answer.
//!
//! A revert, or a node saying it no longer holds the state, is an answer about the chain. A rate
//! budget, a failed consensus round, a timeout, a dropped connection or a 5xx is not: it says
//! nothing about the value that was asked for. The `_retrying` reads repeat the second kind for a
//! bounded time and then fail with [`RpcError::ReadUnanswered`], so a caller can tell "there is no
//! such value" from "nobody told us" by the error variant alone.
//!
//! Broadcasts must never go through this module.

use core::hash::{BuildHasher, Hasher};
use core::time::Duration;
use std::hash::RandomState;
use std::sync::OnceLock;

use alloy_primitives::{Address, U256};
use alloy_transport::{HttpError, TransportError, TransportErrorKind};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hpm_domain::{Chain, UnavailableReason};
use tokio::sync::SemaphorePermit;
use tokio::time::Instant;

use crate::apart::remember_unreadable;
use crate::client::ErpcClient;
use crate::evidence::KnownReplies;
use crate::multicall::{MulticallRequest, MulticallResult};
use crate::pruning::SURVEY_OVERTIME;
use crate::transport::excerpt;
use crate::types::{
    RpcError, SnapshotHeader, format_error_chain, is_absent_block, is_canonicality_failure,
    is_execution_revert, is_failed_consensus, is_relayed_failure, is_transport_failure,
    names_missing_state, names_size_limit, names_work_limit,
};

/// Default time during which an unanswered read is repeated, counted from its first failure.
///
/// Gateway budgets refill every second, so this spans many windows, while one dead gateway still
/// fails a run within half a minute. The first attempt may take the request timeout before that, so a
/// node that never replies is given up on after about 50 seconds.
pub const DEFAULT_READ_RETRY_WINDOW: Duration = Duration::from_secs(20);

/// Upper bound of the wait before the second attempt. It doubles up to [`MAX_WAIT`].
const FIRST_WAIT: Duration = Duration::from_millis(100);
/// Longest wait between two attempts: one refill period of a per-second rate budget.
const MAX_WAIT: Duration = Duration::from_secs(1);
/// As above, while a survey found that another node has the state. The read only has to reach that
/// node, and nobody refused it for its rate. If one in five replies comes from there and they take a
/// few milliseconds, a read still misses it in 1 of 100,000 windows, instead of 1 of 600. Slow replies
/// leave time for fewer attempts: 1 of 250 windows if they take half a second.
const MAX_WAIT_FOR_OTHER_NODE: Duration = Duration::from_millis(400);
/// If a repeat gets no reply for this long, the next one starts beside it, and then again after twice
/// that time. One lost reply would use up the window otherwise. The earlier ones still count, since a
/// slow node needs longer than this to answer.
const REPEAT_PATIENCE: Duration = Duration::from_secs(3);
/// Time for the header check of a read whose window is over.
const LAST_HEADER_CHECK: Duration = Duration::from_secs(1);

/// JSON-RPC code of a reverted call (`EIP-1474` extension used by geth, reth and eRPC).
const CODE_REVERTED: i64 = 3;
/// `EIP-4444` code for pruned history.
const CODE_PRUNED_HISTORY: i64 = 4444;
/// The request itself is at fault, so repeating it cannot help.
const CODES_BAD_REQUEST: [i64; 3] = [-32600, -32601, -32602];

/// What a failed read says about the value it asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The node answered: the call reverts there. An aggregate whose calls may all fail on their own
    /// cannot revert, see [`crate::apart`].
    Reverted,
    /// The node did not run an aggregate that cannot revert. One of the calls may be the cause. It may
    /// also run a smaller one if it named a limit of gas or time.
    RefusedTogether(Divisible),
    /// The node answered: it does not hold the state of that block. No other node is known to be
    /// silent, see [`ErpcClient::is_state_pruned`].
    MissingState,
    /// The node answered: there is no contract at the called address.
    NoContract,
    /// Nothing is known about the value. This includes every error not recognised here.
    NoAnswer,
    /// As [`Self::NoAnswer`], and the node may not have the block or may not count it as canonical.
    /// Only the header tells whether it was reorged out.
    BlockInDoubt,
    /// As [`Self::NoAnswer`], and the node names a size limit that a smaller batch may meet.
    TooLarge,
    /// As [`Self::TooLarge`] for a limit of gas or time, which a single call can exceed as well.
    TooMuchWork,
    /// As [`Self::NoAnswer`], and the same request would fail again or was already repeated.
    Rejected,
}

/// Only an error that the node itself returned can be an answer, and only if it carries the code
/// or the wording of a revert or of missing state. Codes such as `-32014` or `-32000` cover too
/// much to decide on their own, and gateways relay upstream names and transport errors as text.
fn classify(error: &TransportError) -> Failure {
    let response = match error {
        TransportError::ErrorResp(response) => response,
        TransportError::Transport(kind) => {
            return kind
                .as_http_error()
                .map_or(Failure::NoAnswer, classify_refusal);
        }
        _ => return Failure::NoAnswer,
    };
    let (code, lower) = (response.code, response.message.to_ascii_lowercase());
    if is_relayed_failure(&lower) {
        return Failure::Rejected;
    }
    if lower.starts_with("execution reverted") {
        return Failure::Reverted;
    }
    if is_failed_consensus(&lower) {
        return Failure::NoAnswer;
    }
    if let Some(limit) = find_limit(&lower) {
        return limit;
    }
    if is_transport_failure(&lower) {
        return Failure::NoAnswer;
    }
    if code == CODE_REVERTED || is_execution_revert(&lower) {
        // Nethermind names the reason only here. Objects are reports by gateways.
        let reason = response.data.as_ref().map(|data| data.get());
        let reason = reason.filter(|text| text.starts_with('"'));
        let limit = reason.and_then(|text| find_limit(&text.to_ascii_lowercase()));
        return limit.unwrap_or(Failure::Reverted);
    }
    if code == CODE_PRUNED_HISTORY || names_missing_state(&lower) {
        return match Tally::of(error) {
            Some(Tally { silent: 1.., .. }) => Failure::NoAnswer,
            _ => Failure::MissingState,
        };
    }
    if is_canonicality_failure(&lower) || is_absent_block(&lower) {
        return Failure::BlockInDoubt;
    }
    if CODES_BAD_REQUEST.contains(&code) {
        return Failure::Rejected;
    }
    Failure::NoAnswer
}

fn find_limit(lower: &str) -> Option<Failure> {
    if names_work_limit(lower) {
        Some(Failure::TooMuchWork)
    } else if names_size_limit(lower) {
        Some(Failure::TooLarge)
    } else {
        None
    }
}

/// For a refusal whose status alone counts, and for one without a JSON-RPC error in its body.
fn classify_refusal(refusal: &HttpError) -> Failure {
    if is_relayed_failure(&refusal.body.to_ascii_lowercase()) {
        return Failure::Rejected;
    }
    match refusal.status {
        // The key or the client is not admitted.
        401 | 403 => Failure::Rejected,
        413 => Failure::TooLarge,
        408 | 425 | 429 | 500..=599 => Failure::NoAnswer,
        _ => find_limit(&refusal.body.to_ascii_lowercase()).unwrap_or(Failure::NoAnswer),
    }
}

/// How many of the upstreams that eRPC asked lack the state, how many gave no answer, and how many it
/// left out for good reason.
///
/// eRPC relays one error for all of them, the most frequent one, and may add a tally such as
/// `(2 upstream missing data, 1 upstream timeout)`. A silent upstream may hold the state that the
/// others lack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) lacking: u32,
    pub(crate) silent: u32,
    pub(crate) settled: u32,
}

impl Tally {
    fn of(error: &TransportError) -> Option<Self> {
        match error {
            TransportError::ErrorResp(response) => Self::parse(response.data.as_ref()?.get()),
            TransportError::Transport(kind) => Self::parse(&kind.as_http_error()?.body),
            _ => None,
        }
    }

    fn parse(reply: &str) -> Option<Self> {
        const SETTLED: [&str; 6] = [
            "upstream unsupported method",
            "upstream method ignored",
            "upstream skipped",
            "upstream not synced",
            "node type mismatches",
            "hedges cancelled",
        ];
        let (_, entries) = reply.split_once("all upstream attempts failed (")?;
        let entries = entries
            .split_once(')')
            .map_or(entries, |(inside, _)| inside);
        let mut tally = Self {
            lacking: 0,
            silent: 0,
            settled: 0,
        };
        for entry in entries.split(", ") {
            let count = entry
                .split_once(' ')
                .and_then(|(count, _)| count.parse().ok());
            let count: u32 = count.unwrap_or(1);
            if entry.ends_with("upstream missing data") {
                tally.lacking = tally.lacking.saturating_add(count);
            } else if SETTLED.iter().any(|reason| entry.ends_with(reason)) {
                tally.settled = tally.settled.saturating_add(count);
            } else {
                tally.silent = tally.silent.saturating_add(count);
            }
        }
        Some(tally)
    }
}

/// A failed attempt together with its [`Failure`] class, taken before the typed error is lost.
pub(crate) struct FailedAttempt {
    error: RpcError,
    failure: Failure,
    tally: Option<Tally>,
    /// Delay before another attempt that the server asks for.
    retry_after: Option<Duration>,
}

impl FailedAttempt {
    pub(crate) fn new(chain: Chain, method: &'static str, error: &TransportError) -> Self {
        Self {
            failure: classify(error),
            tally: Tally::of(error),
            retry_after: error
                .as_transport_err()
                .and_then(TransportErrorKind::retry_after),
            error: RpcError::RpcCallFailed {
                chain,
                method,
                detail: format_error_chain(error),
            },
        }
    }

    const fn of(failure: Failure, error: RpcError) -> Self {
        Self {
            error,
            failure,
            tally: None,
            retry_after: None,
        }
    }

    /// The node says that no contract exists at the called address.
    pub(crate) const fn no_contract(error: RpcError) -> Self {
        Self::of(Failure::NoContract, error)
    }

    /// The reply arrived but is not what this call can return.
    pub(crate) const fn damaged(chain: Chain, method: &'static str, detail: String) -> Self {
        let error = RpcError::RpcCallFailed {
            chain,
            method,
            detail,
        };
        Self::of(Failure::NoAnswer, error)
    }

    /// The reply does not fit.
    pub(crate) fn too_large(chain: Chain, method: &'static str, detail: String) -> Self {
        Self {
            failure: Failure::TooLarge,
            ..Self::damaged(chain, method, detail)
        }
    }

    /// A failure on our side that no repetition can change.
    pub(crate) const fn local(error: RpcError) -> Self {
        Self::of(Failure::Rejected, error)
    }

    /// The same failure of a side question. What the node answers to that is no answer to the read.
    pub(crate) fn without_answer(self) -> Self {
        let failure = match self.failure {
            kept @ (Failure::BlockInDoubt | Failure::Rejected) => kept,
            _ => Failure::NoAnswer,
        };
        Self { failure, ..self }
    }

    /// As [`Self::without_answer`] for a read that cannot revert.
    pub(crate) fn without_revert(self) -> Self {
        if self.failure == Failure::Reverted {
            self.without_answer()
        } else {
            self
        }
    }

    /// The node did not run an aggregate, perhaps because of what its calls do.
    pub(crate) const fn is_refusal(&self) -> bool {
        matches!(
            self.failure,
            Failure::Reverted | Failure::TooLarge | Failure::TooMuchWork
        )
    }

    /// As [`Self::is_refusal`] for an aggregate of `calls` calls, and a smaller one may not help.
    pub(crate) const fn is_caused_by_a_call(&self, calls: usize) -> bool {
        self.is_refusal() && (calls == 1 || !matches!(self.failure, Failure::TooLarge))
    }

    pub(crate) const fn is_rejection(&self) -> bool {
        matches!(self.failure, Failure::Rejected)
    }

    pub(crate) fn of_some_call(self) -> Self {
        let divisible = if self.failure == Failure::TooMuchWork {
            Divisible::Yes
        } else {
            Divisible::No
        };
        Self {
            failure: Failure::RefusedTogether(divisible),
            ..self
        }
    }

    /// The caller asks for less if the node does not run this.
    pub(crate) fn into_limit(self) -> Self {
        if self.is_refusal() || self.is_rejection() {
            Self {
                failure: Failure::TooLarge,
                ..self
            }
        } else {
            self
        }
    }

    pub(crate) fn is_missing_state(&self) -> bool {
        self.failure == Failure::MissingState
    }

    pub(crate) const fn tally(&self) -> Option<Tally> {
        self.tally
    }
}

/// How a repeated read ended without a value.
pub(crate) enum Unread {
    /// The node named a limit, and the caller can ask for less.
    TooLarge(RpcError),
    /// See [`Failure::RefusedTogether`].
    RefusedTogether(RpcError, Divisible),
    /// This is the result of the read.
    Final(RpcError),
}

impl Unread {
    pub(crate) fn into_error(self) -> RpcError {
        match self {
            Self::TooLarge(error) | Self::RefusedTogether(error, _) => error.into_unanswered(1),
            Self::Final(error) => error,
        }
    }
}

fn overdue(chain: Chain, method: &'static str) -> RpcError {
    RpcError::ReadUnanswered {
        chain,
        method,
        attempts: 1,
        detail: String::from("no reply in the time left for this read"),
    }
}

/// Time for the repeats of one logical read. Every request that the read is split into shares it.
pub(crate) struct RetryBudget {
    window: Duration,
    give_up_at: OnceLock<Instant>,
}

impl RetryBudget {
    pub(crate) const fn new(window: Duration) -> Self {
        Self {
            window,
            give_up_at: OnceLock::new(),
        }
    }

    /// End of the window, which starts with the first call.
    fn give_up_at(&self) -> Instant {
        *self.give_up_at.get_or_init(|| Instant::now() + self.window)
    }

    /// End of the window if another request of the same read has started it.
    fn end(&self) -> Option<Instant> {
        self.give_up_at.get().copied()
    }
}

/// Between a half and all of `wait`, so that clients refused together do not return together.
fn jittered(wait: Duration) -> Duration {
    let half = wait / 2;
    let spread = u64::try_from(half.as_micros()).unwrap_or(u64::MAX).max(1);
    half + Duration::from_micros(RandomState::new().build_hasher().finish() % spread)
}

/// An attempt that holds the permit for running beside another one, if it does.
async fn attempt_with<F: Future>(attempt: F, _beside: Option<SemaphorePermit<'_>>) -> F::Output {
    attempt.await
}

/// The next outcome of the `open` attempts, or `None` at `give_up_at`. Starts another one beside them
/// whenever none replies for [`REPEAT_PATIENCE`], or in place of them if `client` has no permit for
/// more.
async fn next_outcome<'a, F: Future>(
    client: &'a ErpcClient,
    open: &mut FuturesUnordered<F>,
    start: &mut impl FnMut(Option<SemaphorePermit<'a>>) -> F,
    attempts: &mut u32,
    give_up_at: Instant,
) -> Option<F::Output> {
    let mut patience = REPEAT_PATIENCE;
    loop {
        let until = give_up_at.min(Instant::now() + patience);
        if let Ok(outcome) = tokio::time::timeout_at(until, open.next()).await {
            return outcome;
        }
        if until == give_up_at {
            return None;
        }
        let permit = client.permit_beside_another();
        if permit.is_none() {
            open.clear();
        }
        open.push(start(permit));
        *attempts = attempts.saturating_add(1);
        patience = patience.saturating_mul(2);
    }
}

/// Whether the caller can ask for less when a read is too large.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Divisible {
    Yes,
    No,
}

/// How a pinned aggregate is repeated.
pub(crate) struct RetryPlan<'a> {
    pub(crate) header: &'a SnapshotHeader,
    pub(crate) budget: &'a RetryBudget,
    pub(crate) known: &'a KnownReplies,
}

impl ErpcClient {
    /// Runs `attempt` until it is answered or `budget` is spent. The first attempt may take as long
    /// as the transport allows, unless another request has started the budget. Repeats, their waits
    /// included, end with the budget, and a survey ends [`SURVEY_OVERTIME`] later.
    pub(crate) async fn read_until_answered<T, F>(
        &self,
        header: &SnapshotHeader,
        method: &'static str,
        budget: &RetryBudget,
        divisible: Divisible,
        mut attempt: impl FnMut() -> F,
    ) -> Result<T, Unread>
    where
        F: Future<Output = Result<T, FailedAttempt>>,
    {
        let mut attempts: u32 = 1;
        let mut wait = FIRST_WAIT;
        let mut start = |beside| attempt_with(attempt(), beside);
        // Attempts that got no reply yet.
        let mut open = FuturesUnordered::new();
        let mut outcome = match budget.end() {
            Some(end) => {
                open.push(start(None));
                next_outcome(self, &mut open, &mut start, &mut attempts, end)
                    .await
                    .unwrap_or_else(|| Err(FailedAttempt::local(overdue(header.chain, method))))
            }
            None => start(None).await,
        };
        loop {
            let FailedAttempt {
                mut error,
                failure,
                retry_after,
                ..
            } = match outcome {
                Ok(value) => {
                    self.evidence().pruning.note_state(header).await;
                    return Ok(value);
                }
                Err(failed) => failed,
            };
            let mut max_wait = MAX_WAIT;
            let answer = match failure {
                Failure::Reverted => Some(UnavailableReason::ViewCallReverted),
                Failure::RefusedTogether(divisible) => {
                    return Err(Unread::RefusedTogether(error, divisible));
                }
                Failure::NoContract => return Err(Unread::Final(error)),
                Failure::TooLarge | Failure::TooMuchWork if divisible == Divisible::Yes => {
                    return Err(Unread::TooLarge(error));
                }
                Failure::Rejected => return Err(Unread::Final(error.into_unanswered(attempts))),
                Failure::MissingState => {
                    let check = self.is_state_pruned(header);
                    let until = budget.give_up_at() + SURVEY_OVERTIME;
                    let is_pruned = tokio::time::timeout_at(until, check).await;
                    if is_pruned == Ok(true) {
                        Some(UnavailableReason::ArchiveUnavailable)
                    } else {
                        error.note(self.doubt_about(header).await);
                        if self.evidence().pruning.was_state_found(header.chain).await {
                            max_wait = MAX_WAIT_FOR_OTHER_NODE;
                        }
                        None
                    }
                }
                Failure::NoAnswer
                | Failure::BlockInDoubt
                | Failure::TooLarge
                | Failure::TooMuchWork => None,
            };
            if let Some(reason) = answer {
                return Err(Unread::Final(error.into_answer(reason)));
            }
            let give_up_at = budget.give_up_at();
            let now = Instant::now();
            // A longer delay than the window allows is ignored, since the read would fail anyway.
            let asked = retry_after.map_or(now, |delay| now + delay);
            let backoff = now + jittered(wait.min(max_wait));
            let next_at = if asked < give_up_at {
                backoff.max(asked)
            } else {
                backoff
            };
            let is_last = next_at >= give_up_at;
            if failure == Failure::BlockInDoubt
                && (attempts == 1 || is_last)
                && let Some(reorg) = self.find_reorg(header, give_up_at).await
            {
                return Err(Unread::Final(reorg));
            }
            if is_last {
                return Err(Unread::Final(error.into_unanswered(attempts)));
            }
            let detail = error.to_string();
            tracing::debug!(attempts, error = %excerpt(&detail), "repeating a read that got no answer");
            tokio::time::sleep_until(next_at).await;
            wait = wait.saturating_mul(2).min(MAX_WAIT);
            attempts = attempts.saturating_add(1);
            open.push(start(None));
            outcome =
                match next_outcome(self, &mut open, &mut start, &mut attempts, give_up_at).await {
                    Some(finished) => finished,
                    None => return Err(Unread::Final(error.into_unanswered(attempts))),
                };
        }
    }

    /// Checks whether `header` was reorged out. A check that fails settles nothing.
    async fn find_reorg(&self, header: &SnapshotHeader, give_up_at: Instant) -> Option<RpcError> {
        let check_until = give_up_at.max(Instant::now() + LAST_HEADER_CHECK);
        let check = self.verify_header_canonical(header);
        match tokio::time::timeout_at(check_until, check).await {
            Ok(Err(reorg @ RpcError::ReorgDetected { .. })) => Some(reorg),
            _ => None,
        }
    }

    /// [`Self::multicall3_pinned`], repeating only the requests that got no answer.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReadUnanswered`] once the configured window is over, or
    /// [`RpcError::ReorgDetected`] if another block has replaced `header`. Any error for which
    /// [`RpcError::is_chain_answer`] holds is the node's own answer about this block: a call that may
    /// not fail reverts, the state is pruned, or no Multicall3 exists yet.
    ///
    /// A call that uses up all the gas or returns too much has a result for which
    /// [`MulticallResult::is_unreadable`] holds.
    pub async fn multicall3_pinned_retrying(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_pinned_retrying_known(header, calls, &KnownReplies::new())
            .await
    }

    /// As [`Self::multicall3_pinned_retrying`], and a shorter reply than `known` allows counts as no
    /// answer, unless the contract does not exist yet. So does a call to such a contract that uses up
    /// all the gas or returns too much.
    ///
    /// # Errors
    ///
    /// As [`Self::multicall3_pinned_retrying`].
    pub async fn multicall3_pinned_retrying_known(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
        known: &KnownReplies,
    ) -> Result<Vec<MulticallResult>, RpcError> {
        let budget = RetryBudget::new(self.config().read_retry_window());
        let plan = RetryPlan {
            header,
            budget: &budget,
            known,
        };
        remember_unreadable(self.multicall3_until_answered(&plan, calls)).await
    }

    /// [`Self::get_balance_pinned`], repeated while it gets no answer.
    ///
    /// # Errors
    ///
    /// As [`Self::multicall3_pinned_retrying`].
    pub async fn get_balance_pinned_retrying(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<U256, RpcError> {
        const METHOD: &str = "eth_getBalance";
        let budget = RetryBudget::new(self.config().read_retry_window());
        let params = (address, header.eip1898_block_id());
        Box::pin(
            self.read_until_answered(header, METHOD, &budget, Divisible::No, || {
                let reply = self.attempt(header.chain, METHOD, &params);
                async { reply.await.map_err(FailedAttempt::without_revert) }
            }),
        )
        .await
        .map_err(Unread::into_error)
    }
}
