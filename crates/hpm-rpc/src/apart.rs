//! Reads the calls of an aggregate that a node refused to run.
//!
//! An aggregate whose calls may all fail on their own cannot revert. Either the node failed, or one of
//! the calls used up the gas or returned more than the aggregate can hold. Anybody can send such a
//! token to a wallet, so it must not fail the read. To blame a contract for what a node did would leave
//! a readable value out.
//!
//! A [program](program) tells the two apart. It runs calls with a limited amount of gas each and
//! returns how each of them ended. All of that is one `eth_call`, which a single node runs, so its reply
//! proves that this node runs calls. Control calls in other requests, or in the same JSON-RPC array, can
//! reach another node behind a load balancer.
//!
//! The program is used in two ways. With [little gas](GAS_TOGETHER) for each call it only finds those
//! that need a request of their own, because a contract can return something else if it gets less gas.
//! With [as much as a transaction can have](GAS_WHOLE) it runs the aggregate itself, so the contracts see
//! the same caller as always.
//!
//! The reply does not depend on how much gas a node allows, since gateways compare the replies of
//! several nodes.

use core::time::Duration;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_eips::BlockId;
use alloy_primitives::{Address, Bytes as AlloyBytes, hex};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt, TryStreamExt};
use hpm_domain::Chain;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::client::{DEFAULT_MULTICALL_CONCURRENCY, ErpcClient, call_transaction};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallFailurePolicy, MulticallRequest, MulticallResult,
    encode_aggregate3_call,
};
use crate::retry::{Divisible, FailedAttempt, RetryBudget, RetryPlan, Unread};
use crate::types::RpcError;

/// Calls that run together, and the gas for each.
const CALLS_TOGETHER: usize = 50;
const GAS_TOGETHER: u32 = 200_000;
/// Gas for an aggregate, which leaves 19.6 million for a single call in it. No contract can rely on more
/// than the 16.8 million that a transaction may use (EIP-7825). Nodes allow 50 million by default.
const GAS_WHOLE: u32 = 20_000_000;
/// Gas that is left when the last call starts. The reply costs 200 per byte, and 1,530 since
/// Amsterdam. If there is too little for it, the node refuses the request.
const GAS_KEPT: u32 = 3_000_000;
/// Nodes return at most 24,576 bytes from a program (EIP-170), and accept one of at most 49,152
/// bytes including the calls (EIP-3860).
const MAX_REPLY: usize = 24_000;
/// For a single call, whose gas and reply together must cost less than 50 million.
const MAX_REPLY_ALONE: usize = 18_000;
const MAX_PROGRAM: usize = 49_152;
/// Size of the program without the calls.
const CALLS_START: usize = 192;
/// Time that nodes may work in one analysis on calls that run alone, until these turn out to be
/// readable. It is added up over all requests. A wallet can hold any number of such tokens.
const SEARCH_TIME: Duration = Duration::from_mins(30);

const METHOD: &str = "eth_call";

/// The function of a contract.
type Function = (Chain, Address, Option<[u8; 4]>);

/// What an analysis knows about a function that needs requests of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Apart {
    /// It used much gas or returned much, and was not read alone yet.
    Unsettled,
    /// It had a value when it was first read alone.
    Readable,
    /// It had none.
    Unreadable,
}

#[derive(Default)]
struct Findings {
    apart: BTreeMap<Function, Apart>,
    /// Contracts of which at least one value is missing.
    unreadable: BTreeSet<(Chain, Address)>,
    /// See [`SEARCH_TIME`].
    searched: Duration,
}

#[derive(Default)]
struct Analysis {
    findings: Mutex<Findings>,
    /// Checkpoints that are read at the same time meet the same tokens. Only one searches for them.
    search: tokio::sync::Mutex<()>,
}

tokio::task_local! {
    static ANALYSIS: Arc<Analysis>;
}

/// Runs the reads of one analysis.
///
/// They remember which functions turned out to be [unreadable](MulticallResult::is_unreadable) at one
/// block, so that later reads do not search for them again. Tasks that `work` spawns are not included.
/// A nested call belongs to the outer analysis.
pub async fn remember_unreadable<F: Future>(work: F) -> F::Output {
    let analysis = ANALYSIS.try_with(Arc::clone).unwrap_or_default();
    ANALYSIS.scope(analysis, Box::pin(work)).await
}

/// The contracts that were [unreadable](MulticallResult::is_unreadable) so far in the current
/// [analysis](remember_unreadable). Their values are missing in whatever is built from its reads.
#[must_use]
pub fn unreadable_contracts(chain: Chain) -> BTreeSet<Address> {
    with_findings(|found| {
        let of_chain = found.unreadable.iter().filter(|&&(on, _)| on == chain);
        of_chain.map(|&(_, contract)| contract).collect()
    })
}

/// The findings are empty and get lost outside of an analysis.
fn with_findings<T>(work: impl FnOnce(&mut Findings) -> T) -> T {
    let analysis = ANALYSIS.try_with(Arc::clone).unwrap_or_default();
    work(&mut analysis.findings.lock())
}

fn function_of(chain: Chain, call: &MulticallRequest) -> Function {
    (chain, call.target, call.call_data.first_chunk().copied())
}

/// What the current analysis knows about each of `calls`. Empty if it knows nothing about any of them,
/// and nothing about calls that may not fail.
fn known_apart(chain: Chain, calls: &[MulticallRequest]) -> Vec<Option<Apart>> {
    let find = |found: &mut Findings| -> Vec<Option<Apart>> {
        if found.apart.is_empty() {
            return Vec::new();
        }
        let known = |call: &MulticallRequest| {
            let known = found.apart.get(&function_of(chain, call));
            known
                .filter(|_| may_all_fail(core::slice::from_ref(call)))
                .copied()
        };
        calls.iter().map(known).collect()
    };
    let known = with_findings(find);
    if known.iter().any(Option::is_some) {
        known
    } else {
        Vec::new()
    }
}

/// Whether an aggregate of `calls` cannot revert.
pub(crate) fn may_all_fail(calls: &[MulticallRequest]) -> bool {
    calls
        .iter()
        .all(|call| call.failure_policy == MulticallFailurePolicy::AllowIndividualFailure)
}

/// What the program tells about a call.
struct Ran {
    flags: u8,
    return_data: Bytes,
}

impl Ran {
    const SUCCEEDED: u8 = 1;
    const HUNGRY: u8 = 2;
    const CUT: u8 = 4;

    /// It used more than half of its gas. A contract that failed might have succeeded with more, and one
    /// that succeeded may have hidden that a call of its own failed.
    const fn is_hungry(&self) -> bool {
        self.flags & Self::HUNGRY != 0
    }

    /// It returned more than fits into the reply, and the rest is missing.
    const fn is_cut(&self) -> bool {
        self.flags & Self::CUT != 0
    }

    const fn is_burnt(&self) -> bool {
        self.is_hungry() && self.flags & Self::SUCCEEDED == 0
    }
}

/// Init code that runs `calls` and returns how they ended.
///
/// Each call is the address, the length of the data in two bytes, and the data. The reply has four
/// bytes for each call, which are [flags](decode) and the length of the data, and then the data.
///
/// The program reverts if it has too little gas left for a call, because the call would fail for that
/// reason. It uses `CALL`, as Multicall3 does, since some functions that return a value also write.
fn program(calls: &[MulticallRequest], gas: u32) -> Option<Bytes> {
    let count = u16::try_from(calls.len()).ok()?;
    let longest = u16::try_from(longest_reply(calls.len())).ok()?;
    let needed = gas.checked_add(gas / 32)?.checked_add(GAS_KEPT)?;
    let mut code = Vec::with_capacity(MAX_PROGRAM.min(CALLS_START + calls.len() * 64));
    // m[0x20] = calls left, m[0x40] = offset of the next one. Stack: where its outcome goes (out).
    code.extend_from_slice(&hex!("61"));
    code.extend_from_slice(&count.to_be_bytes());
    code.extend_from_slice(&hex!(
        "602052 60c0604052 6080"
        // loop: if no call is left, goto end
        "5b 602051 15 60a1 57"
        // m[0] = address and length of the data; out, length
        "6020 604051 6000 39  600051 6050 1c 61ffff 16"
        // code[next + 22 ..] to m[out ..]
        "80 6016 604051 01 83 39"
        // next += 22 + length; left -= 1
        "80 6016 01 604051 01 604052  6001 602051 03 602052"
        // if GAS < needed, goto fail
        "63"
    ));
    code.extend_from_slice(&needed.to_be_bytes());
    code.extend_from_slice(&hex!(
        "5a 10 60a9 57"
        // out, length, GAS, CALL(gas, m[0] >> 96, 0, out, length, 0, 0), GAS
        "5a 6000 6000 83 85 6000 600051 6060 1c 63"
    ));
    code.extend_from_slice(&gas.to_be_bytes());
    code.extend_from_slice(&hex!(
        "f1 5a"
        // out, flags = has succeeded | (gas used > gas / 2) << 1
        "90 91 03 63"
    ));
    code.extend_from_slice(&(gas / 2).to_be_bytes());
    code.extend_from_slice(&hex!("10 6001 1b 17  90 50  61"));
    code.extend_from_slice(&longest.to_be_bytes());
    code.extend_from_slice(&hex!(
        // flags |= (RETURNDATASIZE > longest) << 2; out, flags, kept = the smaller one of the two
        "3d 81 81 11  80 6002 1b 84 17 93 50  6086 57 90 5b 50"
        // m[out ..] = flags (1 byte), kept (3 bytes); out += 4
        "80 91 6018 1b 17 60e0 1b 82 52  90 6004 01 90"
        // RETURNDATACOPY(out, 0, kept); out += kept; goto loop
        "80 6000 83 3e 01  600d 56"
        // end: return m[0x80 .. out]
        "5b 6080 90 03 6080 f3"
        // fail: revert
        "5b 6000 6000 fd"
    ));
    code.resize(CALLS_START, 0);
    for call in calls {
        code.extend_from_slice(call.target.as_slice());
        code.extend_from_slice(&u16::try_from(call.call_data.len()).ok()?.to_be_bytes());
        code.extend_from_slice(&call.call_data);
    }
    (code.len() <= MAX_PROGRAM).then(|| code.into())
}

/// Longest data that each of `count` calls can return.
fn longest_reply(count: usize) -> usize {
    let share = MAX_REPLY.checked_div(count).unwrap_or_default();
    share.saturating_sub(4).min(MAX_REPLY_ALONE)
}

/// Reads what the [program] returned for `count` calls. `None` if it cannot have returned that.
fn decode(mut reply: Bytes, count: usize) -> Option<Vec<Ran>> {
    let mut outcomes = Vec::with_capacity(count);
    for _ in 0..count {
        let &[flags, a, b, c] = reply.first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes([0, a, b, c])).ok()?;
        let end = length.checked_add(4)?;
        if flags > (Ran::SUCCEEDED | Ran::HUNGRY | Ran::CUT) || end > reply.len() {
            return None;
        }
        outcomes.push(Ran {
            flags,
            return_data: reply.split_to(end).split_off(4),
        });
    }
    reply.is_empty().then_some(outcomes)
}

/// Splits `calls` into those that fit into one program each.
fn batches(calls: &[MulticallRequest]) -> Vec<&[MulticallRequest]> {
    if calls.is_empty() {
        return Vec::new();
    }
    let mut batches = Vec::new();
    let (mut start, mut size) = (0_usize, CALLS_START);
    for (index, call) in calls.iter().enumerate() {
        let added = call.call_data.len().saturating_add(22);
        let count = index.saturating_sub(start);
        if count > 0 && (count == CALLS_TOGETHER || size.saturating_add(added) > MAX_PROGRAM) {
            batches.extend(calls.get(start..index));
            (start, size) = (index, CALLS_START);
        }
        size = size.saturating_add(added);
    }
    batches.extend(calls.get(start..));
    batches
}

/// A request that runs the [program].
fn request(plan: &RetryPlan<'_>, calls: &[MulticallRequest], gas: u32) -> Option<Request> {
    let code = TransactionInput::new(AlloyBytes::from(program(calls, gas)?));
    let request = TransactionRequest::default().input(code);
    Some((request, plan.header.eip1898_block_id()))
}

type Request = (TransactionRequest, BlockId);

/// The outcome of `calls` if they do not run as one aggregate. Multicall3 and the contracts that we
/// know neither use up the gas nor return too much.
fn without_value(
    plan: &RetryPlan<'_>,
    calls: &[MulticallRequest],
) -> Result<Option<Vec<MulticallResult>>, FailedAttempt> {
    match calls {
        [call] if plan.known.is_readable(call) || call.target == MULTICALL3_ADDRESS => {
            let contract = call.target;
            let detail = format!("contract {contract} used up the gas or returned too much");
            Err(FailedAttempt::damaged(plan.header.chain, METHOD, detail))
        }
        _ => Ok(None),
    }
}

impl ErpcClient {
    /// Runs `calls` until each of them has a result. `calldata` is the aggregate of them.
    ///
    /// Those that the analysis knows to need it get requests of their own. If a node refuses the
    /// others although their aggregate cannot revert, the ones to blame are found first. If there are
    /// none, the caller has to ask for less at once.
    pub(crate) async fn call_until_answered(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
        calldata: Bytes,
    ) -> Result<Vec<MulticallResult>, Unread> {
        let chain = plan.header.chain;
        let mut known = known_apart(chain, calls);
        let values = loop {
            let (together, calldata) = if known.is_empty() {
                (Cow::Borrowed(calls), Bytes::clone(&calldata))
            } else {
                let unknown = calls
                    .iter()
                    .zip(&known)
                    .filter(|(_, known)| known.is_none());
                let unknown: Vec<_> = unknown.map(|(call, _)| call.clone()).collect();
                let calldata = encode_aggregate3_call(&unknown);
                (Cow::Owned(unknown), calldata)
            };
            if together.is_empty() {
                break Vec::new();
            }
            let read = self.aggregate_until_answered(plan, &together, calldata);
            let (error, divisible) = match read.await {
                Err(Unread::RefusedTogether(error, divisible)) => (error, divisible),
                read => break read?,
            };
            if let [call] = &*together {
                let value = self.read_alone(plan, call).await;
                break vec![value.map_err(Unread::Final)?];
            }
            // A node that names a limit of gas or time is not broken.
            if divisible == Divisible::No
                && let Some(values) = self.read_whole(plan, &together).await?
            {
                break values;
            }
            let is_found = self.find_suspects(plan, &together).await;
            if is_found.map_err(Unread::Final)? != Some(true) {
                return Err(Unread::TooLarge(error));
            }
            known = known_apart(chain, calls);
        };
        if known.is_empty() {
            return Ok(values);
        }
        let apart = calls
            .iter()
            .zip(&known)
            .filter(|(_, known)| known.is_some());
        let apart: Vec<_> = apart.map(|(call, _)| call).collect();
        let apart = self.read_apart(plan, &apart).await.map_err(Unread::Final)?;
        let (mut values, mut apart) = (values.into_iter(), apart.into_iter());
        let in_order = known.iter().map(|known| match known {
            Some(_) => apart.next(),
            None => values.next(),
        });
        Ok(in_order.flatten().collect())
    }

    /// Reads calls of functions that are [known](Apart).
    async fn read_apart(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[&MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        let chain = plan.header.chain;
        let analysis = ANALYSIS.try_with(Arc::clone).unwrap_or_default();
        let state_of = |call: &MulticallRequest| {
            with_findings(|found| found.apart.get(&function_of(chain, call)).copied())
        };
        let is_unsettled = calls
            .iter()
            .any(|call| state_of(call) == Some(Apart::Unsettled));
        let _turn = if is_unsettled {
            Some(analysis.search.lock().await)
        } else {
            None
        };
        // A function without a value at one block may have one at another.
        let unreadable: Vec<_> = calls
            .iter()
            .filter(|call| state_of(call) == Some(Apart::Unreadable))
            .map(|&call| call.clone())
            .collect();
        let ran = self.run_together(plan, &unreadable).await?;
        let burnt = unreadable.iter().zip(ran.iter().flatten());
        let burnt: Vec<_> = burnt.filter(|(_, ran)| ran.is_burnt()).collect();
        let reads = calls.iter().map(|&call| {
            let is_burnt = burnt.iter().any(|&(known, _)| known == call);
            async move {
                if is_burnt {
                    Ok(MulticallResult::unreadable())
                } else {
                    self.read_alone(plan, call).await
                }
            }
        });
        let reads: Vec<_> = reads.collect();
        let reads = stream::iter(reads).buffered(DEFAULT_MULTICALL_CONCURRENCY);
        reads.try_collect().await
    }

    /// Notes which of `calls` used much gas or returned much. Returns whether there are any, or `None`
    /// if the node refuses to tell.
    async fn find_suspects(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
    ) -> Result<Option<bool>, RpcError> {
        let chain = plan.header.chain;
        let analysis = ANALYSIS.try_with(Arc::clone).unwrap_or_default();
        let _turn = analysis.search.lock().await;
        if !known_apart(chain, calls).is_empty() {
            return Ok(Some(true));
        }
        let Some(ran) = self.run_together(plan, calls).await? else {
            return Ok(None);
        };
        let suspects = calls.iter().zip(&ran);
        let suspects = suspects.filter(|(_, ran)| ran.is_hungry() || ran.is_cut());
        let suspects = suspects.map(|(call, _)| (function_of(chain, call), Apart::Unsettled));
        let suspects: Vec<_> = suspects.collect();
        let is_found = !suspects.is_empty();
        with_findings(|found| found.apart.extend(suspects));
        Ok(Some(is_found))
    }

    /// Runs `calls` with little gas each. `None` if the node refuses that.
    async fn run_together(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
    ) -> Result<Option<Vec<Ran>>, RpcError> {
        let reads = batches(calls).into_iter().map(|batch| async move {
            let Some(program) = request(plan, batch, GAS_TOGETHER) else {
                return Ok(None);
            };
            let attempt = || async {
                let (_, ran) = self.attempt_program(plan, &program, batch.len()).await;
                ran.map_err(FailedAttempt::into_limit)
            };
            let budget = RetryBudget::new(self.config().read_retry_window());
            let read =
                self.read_until_answered(plan.header, METHOD, &budget, Divisible::Yes, attempt);
            match Box::pin(read).await {
                Ok(ran) => Ok(Some(ran)),
                Err(Unread::TooLarge(_)) => Ok(None),
                Err(unread) => Err(unread.into_error()),
            }
        });
        let reads: Vec<_> = reads.collect();
        let reads = stream::iter(reads).buffered(DEFAULT_MULTICALL_CONCURRENCY);
        let ran: Vec<Option<Vec<Ran>>> = reads.try_collect().await?;
        let ran: Option<Vec<Vec<Ran>>> = ran.into_iter().collect();
        Ok(ran.map(|ran| ran.into_iter().flatten().collect()))
    }

    /// Reads a call in a request of its own. It is [unreadable](MulticallResult::is_unreadable) if it
    /// uses up the gas there or returns too much.
    async fn read_alone(
        &self,
        plan: &RetryPlan<'_>,
        call: &MulticallRequest,
    ) -> Result<MulticallResult, RpcError> {
        let chain = plan.header.chain;
        let function = function_of(chain, call);
        let is_over = |found: &mut Findings| {
            found.searched >= SEARCH_TIME && found.apart.get(&function) != Some(&Apart::Readable)
        };
        if with_findings(is_over) {
            let contract = call.target;
            return Err(RpcError::ReadUnanswered {
                chain,
                method: METHOD,
                attempts: 0,
                detail: format!(
                    "contract {contract} needs a request of its own, and nodes already worked {} minutes on such contracts",
                    SEARCH_TIME.as_secs() / 60
                ),
            });
        }
        let values = self.read_whole(plan, core::slice::from_ref(call)).await;
        let values = values.map_err(Unread::into_error)?;
        let value = values.and_then(|values| values.into_iter().next());
        if value.is_none() {
            tracing::warn!(%chain, contract = %call.target, "a call uses up the gas or returns too much");
        }
        with_findings(|found| {
            let state = if value.is_some() {
                Apart::Readable
            } else {
                let _ = found.unreadable.insert((chain, call.target));
                let _ = found.apart.entry(function).or_insert(Apart::Unsettled);
                Apart::Unreadable
            };
            if let Some(known @ Apart::Unsettled) = found.apart.get_mut(&function) {
                *known = state;
            }
        });
        Ok(value.unwrap_or_else(MulticallResult::unreadable))
    }

    /// Runs the aggregate of `calls` in the program, or as usual if the node does not run that or all of
    /// them return too much. `None` if one of them uses up the gas or returns too much.
    async fn read_whole(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
    ) -> Result<Option<Vec<MulticallResult>>, Unread> {
        let calldata = encode_aggregate3_call(calls);
        let whole = MulticallRequest::allow_failure(MULTICALL3_ADDRESS, Bytes::clone(&calldata));
        let program = request(plan, &[whole], GAS_WHOLE);
        let divisible = if calls.len() > 1 {
            Divisible::Yes
        } else {
            Divisible::No
        };
        let aggregate = (
            call_transaction(MULTICALL3_ADDRESS, calldata),
            plan.header.eip1898_block_id(),
        );
        let attempt = || async {
            if let Some(program) = &program {
                match self.attempt_whole(plan, calls, program).await {
                    Err(failed) if failed.is_refusal() || failed.is_rejection() => {}
                    outcome => return outcome,
                }
            }
            // Another node may run the aggregate, or this one may now.
            let values = match self.attempt_aggregate(plan, calls, &aggregate).await {
                Err(failed) if failed.is_refusal() => {
                    // Or a call is the cause, or this node only runs fewer calls.
                    if divisible == Divisible::No {
                        return Err(failed.without_answer());
                    }
                    let search = self.find_suspects(plan, calls).await;
                    return match search.map_err(FailedAttempt::local)? {
                        Some(true) => Ok(None),
                        Some(false) => Err(failed.into_limit()),
                        None => Err(failed.without_answer()),
                    };
                }
                values => values?,
            };
            let has_failed = values.iter().any(|value| !value.succeeded);
            let is_suspect = !known_apart(plan.header.chain, calls).is_empty();
            if has_failed && is_suspect {
                return without_value(plan, calls);
            }
            Ok(Some(values))
        };
        let budget = RetryBudget::new(self.config().read_retry_window());
        let read = self.read_until_answered(plan.header, METHOD, &budget, divisible, attempt);
        Box::pin(read).await
    }

    async fn attempt_whole(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
        program: &Request,
    ) -> Result<Option<Vec<MulticallResult>>, FailedAttempt> {
        let chain = plan.header.chain;
        let (took, ran) = self.attempt_program(plan, program, 1).await;
        if let [call] = calls {
            let function = function_of(chain, call);
            with_findings(|found| {
                if found.apart.get(&function) != Some(&Apart::Readable) {
                    found.searched = found.searched.saturating_add(took);
                }
            });
        }
        let ran = ran?.pop().ok_or_else(|| {
            FailedAttempt::damaged(chain, METHOD, String::from("no outcome of the aggregate"))
        })?;
        if ran.is_cut() && calls.len() > 1 {
            let detail = String::from("the calls return too much for the program");
            return Err(FailedAttempt::too_large(chain, METHOD, detail));
        }
        if ran.is_cut() || ran.is_burnt() {
            return without_value(plan, calls);
        }
        let read = self.check_aggregate(plan, calls, &ran.return_data);
        let values = read.await?;
        // The others may have failed because one used up the gas.
        if ran.is_hungry() && values.iter().any(|value| !value.succeeded) {
            return without_value(plan, calls);
        }
        Ok(Some(values))
    }

    /// Also returns how long a node worked on it.
    async fn attempt_program(
        &self,
        plan: &RetryPlan<'_>,
        program: &Request,
        count: usize,
    ) -> (Duration, Result<Vec<Ran>, FailedAttempt>) {
        let chain = plan.header.chain;
        let permit = match self.request_permit(chain, METHOD).await {
            Ok(permit) => permit,
            Err(failed) => return (Duration::ZERO, Err(failed)),
        };
        let began = Instant::now();
        let reply: Result<AlloyBytes, _> = self
            .attempt_with_permit(permit, chain, METHOD, program)
            .await;
        let took = began.elapsed();
        let ran = reply.and_then(|reply| {
            decode(reply.0, count).ok_or_else(|| {
                let detail = String::from("the reply is not what the program returns");
                FailedAttempt::damaged(chain, METHOD, detail)
            })
        });
        (took, ran)
    }
}

#[cfg(test)]
mod tests {
    use revm::context::result::{ExecutionResult, Output};
    use revm::context::{BlockEnv, CfgEnv, TxEnv};
    use revm::database::{CacheDB, EmptyDB};
    use revm::primitives::TxKind;
    use revm::primitives::hardfork::SpecId;
    use revm::state::{AccountInfo, Bytecode};
    use revm::{Context, ExecuteEvm, MainBuilder, MainContext};

    use super::*;

    /// Gas limits that nodes apply to the calls of an `eth_call`, by fork: none of their own, and since
    /// Amsterdam perhaps that of a transaction. The last node does not run the aggregate in the program.
    const NODES: [(SpecId, u64, u64); 4] = [
        (SpecId::OSAKA, u64::MAX, 50_000_000),
        (SpecId::OSAKA, u64::MAX, 30_000_000),
        (SpecId::AMSTERDAM, u64::MAX, 50_000_000),
        (SpecId::AMSTERDAM, 16_777_216, 50_000_000),
    ];
    const GOOD: &[u8] = &hex!("602a60005260206000f3");
    const USES_UP: &[u8] = &hex!("fe");
    const LOOPS: &[u8] = &hex!("5b600056");
    const REVERTS: &[u8] = &hex!("602a60005260206000fd");
    const WRITES: &[u8] = &hex!("6000600055602a60005260206000f3");
    /// Returns as many bytes as the two bytes of its data say.
    const RETURNS_MANY: &[u8] = &hex!("60003560f01c6000f3");
    /// Returns three megabytes, which takes 19.2 million gas.
    const BOMB: &[u8] = &hex!("623000006000f3");

    /// What the program returns for calls to contracts with this code and call data. Empty if the node
    /// does not run it.
    fn run(
        (spec, cap, limit): (SpecId, u64, u64),
        gas: u32,
        contracts: &[(&'static [u8], [u8; 2])],
    ) -> Bytes {
        let mut state = CacheDB::new(EmptyDB::default());
        let mut calls = Vec::new();
        for ((code, data), index) in contracts.iter().zip(0x1_0000_u32..) {
            let contract = Address::left_padding_from(&index.to_be_bytes());
            let code = Bytecode::new_raw(AlloyBytes::from_static(code));
            state.insert_account_info(contract, AccountInfo::from_bytecode(code));
            let data = Bytes::copy_from_slice(data);
            calls.push(MulticallRequest::allow_failure(contract, data));
        }
        let mut config = CfgEnv::new_with_spec(spec);
        config.tx_gas_limit_cap = Some(cap);
        let block = BlockEnv {
            gas_limit: u64::MAX,
            ..Default::default()
        };
        let node = Context::mainnet().with_db(state).with_cfg(config);
        let request = TxEnv::builder()
            .kind(TxKind::Create)
            .gas_limit(limit)
            .data(program(&calls, gas).unwrap().into());
        let ran = node.with_block(block).build_mainnet();
        let ran = { ran }.transact(request.build().unwrap()).unwrap();
        match ran.result {
            ExecutionResult::Success {
                output: Output::Create(reply, _),
                ..
            } => reply.0,
            _ => Bytes::new(),
        }
    }

    /// The reply for calls that each returned the number 42 or ended with these flags.
    fn reply(flags: &[u8]) -> Bytes {
        let mut reply = Vec::new();
        for &flag in flags {
            let length = if flag & 6 == 0 { 32 } else { 0 };
            reply.extend_from_slice(&[flag, 0, 0, length]);
            if length > 0 {
                reply.extend_from_slice(&[0; 31]);
                reply.push(42);
            }
        }
        reply.into()
    }

    #[test]
    fn the_program_runs_each_call_with_gas_of_its_own() {
        let none = [0, 0];
        let mut contracts = vec![
            (USES_UP, none),
            (LOOPS, none),
            (GOOD, none),
            (REVERTS, none),
        ];
        contracts.extend([(WRITES, none), (&[], none)]);
        contracts.resize(CALLS_TOGETHER - 1, (USES_UP, none));
        contracts.push((GOOD, none));
        let mut flags = vec![2, 2, 1, 0, 1];
        let mut expected = reply(&flags).to_vec();
        // A contract that does not exist returns nothing.
        expected.extend_from_slice(&[1, 0, 0, 0]);
        flags = vec![2; CALLS_TOGETHER - 7];
        flags.push(1);
        expected.extend_from_slice(&reply(&flags));
        for node in NODES {
            let got = run(node, GAS_TOGETHER, &contracts);
            assert_eq!(got, expected, "{node:?}");
            for (code, flag) in [
                (USES_UP, 2),
                (LOOPS, 2),
                (GOOD, 1),
                (REVERTS, 0),
                (WRITES, 1),
            ] {
                let got = run(node, GAS_WHOLE, &[(code, none)]);
                let expected = if node == NODES[3] {
                    Bytes::new()
                } else {
                    reply(&[flag])
                };
                assert_eq!(got, expected, "{node:?}");
            }
        }
    }

    /// The call could fail for that reason alone, and the contract would get the blame.
    #[test]
    fn the_program_fails_if_the_node_allows_too_little_gas() {
        let mut replies = Vec::new();
        for limit in (1..=30).map(|millions| millions * 1_000_000) {
            let node = (SpecId::OSAKA, u64::MAX, limit);
            replies.push(run(node, GAS_WHOLE, &[(USES_UP, [0, 0])]) == reply(&[2]));
            let together = run(node, GAS_TOGETHER, &[(GOOD, [0, 0]); CALLS_TOGETHER]);
            let all_good = reply(&[1; CALLS_TOGETHER]);
            assert!(together.is_empty() || together == all_good, "{limit}");
        }
        let first = replies.iter().position(|&ran| ran);
        // So nodes have to allow 24 million.
        assert_eq!(first, Some(23), "{replies:?}");
        assert!(replies.iter().skip(23).all(|&ran| ran), "{replies:?}");
    }

    #[test]
    fn the_program_cuts_what_does_not_fit_into_its_reply() {
        let many = |bytes: u16| (RETURNS_MANY, bytes.to_be_bytes());
        for node in NODES {
            let got = run(
                node,
                GAS_TOGETHER,
                &[many(476), many(477), many(0), (GOOD, [0, 0])],
            );
            // Four calls share the reply.
            let outcomes = decode(got, 4).unwrap();
            assert!(outcomes.iter().all(|one| one.flags == Ran::SUCCEEDED));
            let all = [many(477); CALLS_TOGETHER];
            let got = run(node, GAS_TOGETHER, &all);
            // A node that does not return that much refuses, and blames no contract.
            if !got.is_empty() {
                let outcomes = decode(got, all.len()).unwrap();
                let is_cut = outcomes.iter().all(Ran::is_cut);
                assert!(is_cut, "{node:?}");
            }
        }
        let calls = [
            (many(18_000), false),
            (many(18_001), true),
            ((BOMB, [0, 0]), true),
        ];
        for node in NODES.into_iter().take(3) {
            for (call, is_cut) in calls {
                let outcomes = decode(run(node, GAS_WHOLE, &[call]), 1).unwrap();
                let is_right = outcomes.iter().all(|one| one.is_cut() == is_cut);
                assert!(is_right, "{node:?}, {call:?}");
            }
        }
    }

    /// The value of such a contract depends on the gas that it gets.
    #[test]
    fn a_contract_that_hides_the_lack_of_gas_is_noticed() {
        // Counts down from 10,000, which takes 260,000 gas.
        const WORKS: &[u8] = &hex!("6127105b600190038060035700");
        // Returns whether its call to the second contract succeeded.
        const HIDES: &[u8] = &hex!("60006000600060006000620100015af160005260206000f3");
        let contracts = [(HIDES, [0, 0]), (WORKS, [0, 0])];
        for node in NODES {
            let ran = decode(run(node, GAS_TOGETHER, &contracts), 2).unwrap();
            assert!(ran.iter().all(Ran::is_hungry), "{node:?}");
            let more = GAS_TOGETHER * 20;
            let ran = decode(run(node, more, &contracts), 2).unwrap();
            assert!(ran.iter().all(|one| one.flags == Ran::SUCCEEDED));
            let value = ran.first().unwrap().return_data.last();
            assert_eq!(value, Some(&1), "{node:?}");
        }
    }

    /// A gateway may have cut it, or answered another request.
    #[test]
    fn a_reply_that_the_program_cannot_give_is_damaged() {
        let good = reply(&[1, 2, 0]);
        assert!(decode(good.clone(), 3).is_some());
        for end in 0..good.len() {
            assert!(decode(good.slice(..end), 3).is_none(), "{end}");
        }
        for count in [0, 1, 2, 4] {
            assert!(decode(good.clone(), count).is_none(), "{count}");
        }
        assert!(decode(Bytes::from_static(&[8, 0, 0, 0]), 1).is_none());
    }

    #[test]
    fn calls_are_split_by_number_and_by_size() {
        let of_size = |bytes: usize| {
            MulticallRequest::allow_failure(Address::ZERO, Bytes::from(vec![0; bytes]))
        };
        let sizes = |calls: &[MulticallRequest]| {
            let batches = batches(calls);
            assert_eq!(batches.concat(), calls);
            for batch in &batches {
                assert!(program(batch, GAS_TOGETHER).is_some());
            }
            batches.iter().map(|batch| batch.len()).collect::<Vec<_>>()
        };
        assert_eq!(sizes(&vec![of_size(36); 101]), [50, 50, 1]);
        assert_eq!(sizes(&vec![of_size(20_000); 5]), [2, 2, 1]);
        // It gets no program, and the aggregate has to do.
        let too_large = [of_size(MAX_PROGRAM)];
        assert_eq!(batches(&too_large).len(), 1);
        assert!(program(&too_large, GAS_WHOLE).is_none());
    }
}
