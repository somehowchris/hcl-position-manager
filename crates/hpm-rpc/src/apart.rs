//! Reads the calls of an aggregate that a node refused to run.
//!
//! An aggregate whose calls may all fail on their own cannot revert. Either the node failed, or one of
//! the calls used up the gas or returned more than the aggregate can hold. Anybody can send such a
//! token to a wallet, so it must not fail the read. To blame a contract for what a node did would leave
//! a readable value out.
//!
//! So the calls are sent again with a [program](program) that gives each of them gas of its own and
//! tells how it ended. All of that is one `eth_call`, which a single node runs, so its reply proves that
//! this node runs calls. Control calls in other requests, or in the same JSON-RPC array, can reach
//! another node behind a load balancer. A node that does not run the program gives no answer.
//!
//! The reply does not depend on how much gas a node allows, since gateways compare the replies of
//! several nodes.

use core::hash::{BuildHasher, Hasher};
use core::time::Duration;
use std::collections::BTreeSet;
use std::hash::RandomState;
use std::sync::Arc;

use alloy_eips::BlockId;
use alloy_primitives::{Address, Bytes as AlloyBytes, hex};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use hpm_domain::Chain;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::client::{DEFAULT_MULTICALL_CONCURRENCY, ErpcClient, call_transaction};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallFailurePolicy, MulticallRequest, MulticallResult,
    encode_aggregate3_call,
};
use crate::retry::{Divisible, FailedAttempt, RetryBudget, RetryPlan, Unread, overdue};
use crate::types::RpcError;

/// Calls that run together, and the gas for each. They use 10 million at most, as much as a
/// [single](GAS_ALONE) one.
const CALLS_TOGETHER: usize = 50;
const GAS_TOGETHER: u32 = 200_000;
/// Gas for a call that needs more than that. Nodes allow 50 million by default. Since Amsterdam, one
/// that treats `eth_call` as a transaction allows 16.7 million for the calls, and the rest only for
/// the reply (EIP-8037).
const GAS_ALONE: u32 = 10_000_000;
/// Gas that is left when the last call starts. The reply costs 200 per byte, and 1,530 since
/// Amsterdam. If there is too little for it, the node refuses the request.
const GAS_KEPT: u32 = 3_000_000;
/// Nodes return at most 24,576 bytes from a program (EIP-170), and accept one of at most 49,152
/// bytes including the calls (EIP-3860).
const MAX_REPLY: usize = 24_000;
const MAX_PROGRAM: usize = 49_152;
/// Size of the program without the calls.
const CALLS_START: usize = 192;
/// Time that the calls of one analysis that run alone may take, added up. A wallet can hold any number
/// of such tokens. Each call has a retry window of its own, and eight or more run at once.
const SEARCH_TIME: Duration = Duration::from_mins(30);

const METHOD: &str = "eth_call";

/// The function of a contract that is unreadable.
type Unreadable = (Chain, Address, Option<[u8; 4]>);

#[derive(Default)]
struct Analysis {
    unreadable: BTreeSet<Unreadable>,
    /// How long calls ran alone, see [`SEARCH_TIME`].
    searched: Duration,
}

tokio::task_local! {
    static ANALYSIS: Arc<Mutex<Analysis>>;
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
    let list = |analysis: &mut Analysis| {
        let of_chain = analysis.unreadable.iter().filter(|&&(on, ..)| on == chain);
        of_chain.map(|&(_, contract, _)| contract).collect()
    };
    in_analysis(list).unwrap_or_default()
}

/// `None` outside of an analysis.
fn in_analysis<T>(work: impl FnOnce(&mut Analysis) -> T) -> Option<T> {
    let locked = |analysis: &Arc<Mutex<Analysis>>| work(&mut analysis.lock());
    ANALYSIS.try_with(locked).ok()
}

fn function_of(chain: Chain, call: &MulticallRequest) -> Unreadable {
    (chain, call.target, call.call_data.first_chunk().copied())
}

/// Which of `calls` the current analysis knows to be unreadable, if any. Calls that may not fail are
/// not among them.
pub(crate) fn find_unreadable(chain: Chain, calls: &[MulticallRequest]) -> Option<Vec<bool>> {
    let find = |analysis: &mut Analysis| {
        let known = &analysis.unreadable;
        let is_known = |call: &MulticallRequest| {
            may_all_fail(core::slice::from_ref(call)) && known.contains(&function_of(chain, call))
        };
        let found: Vec<bool> = if known.is_empty() {
            Vec::new()
        } else {
            calls.iter().map(is_known).collect()
        };
        found.contains(&true).then_some(found)
    };
    in_analysis(find).flatten()
}

/// Whether an aggregate of `calls` cannot revert.
pub(crate) fn may_all_fail(calls: &[MulticallRequest]) -> bool {
    calls
        .iter()
        .all(|call| call.failure_policy == MulticallFailurePolicy::AllowIndividualFailure)
}

/// What the program tells about a call.
enum Ran {
    Settled(MulticallResult),
    /// The call may end in another way with more gas, or returned more than fits into the reply.
    Exhausted,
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
const fn longest_reply(count: usize) -> usize {
    match MAX_REPLY.checked_div(count) {
        Some(share) => share.saturating_sub(4),
        None => 0,
    }
}

/// Reads what the [program] returned for `count` calls with this `gas` each. `None` if it cannot have
/// returned that.
fn decode(mut reply: Bytes, count: usize, gas: u32) -> Option<Vec<Ran>> {
    const SUCCEEDED: u8 = 1;
    const USED_UP: u8 = 2;
    const CUT: u8 = 4;
    let mut outcomes = Vec::with_capacity(count);
    for _ in 0..count {
        let &[flags, a, b, c] = reply.first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes([0, a, b, c])).ok()?;
        let end = length.checked_add(4)?;
        if flags > (SUCCEEDED | USED_UP | CUT) || end > reply.len() {
            return None;
        }
        let return_data = reply.split_to(end).split_off(4);
        let succeeded = flags & SUCCEEDED != 0;
        let problem = match (succeeded, gas) {
            (false, _) => USED_UP,
            (true, GAS_ALONE) => CUT,
            // A contract can also return something else when a call of its own runs out of gas.
            (true, _) => CUT | USED_UP,
        };
        outcomes.push(if flags & problem == 0 {
            Ran::Settled(MulticallResult {
                succeeded,
                return_data,
            })
        } else {
            Ran::Exhausted
        });
    }
    reply.is_empty().then_some(outcomes)
}

/// Splits `calls` into those that fit into one program each, with the index of the first one.
fn batches(calls: &[MulticallRequest]) -> Vec<(usize, &[MulticallRequest])> {
    let mut batches = Vec::new();
    let (mut start, mut size) = (0_usize, CALLS_START);
    for (index, call) in calls.iter().enumerate() {
        let added = call.call_data.len().saturating_add(22);
        let count = index.saturating_sub(start);
        if count > 0 && (count == CALLS_TOGETHER || size.saturating_add(added) > MAX_PROGRAM) {
            batches.extend(calls.get(start..index).map(|batch| (start, batch)));
            (start, size) = (index, CALLS_START);
        }
        size = size.saturating_add(added);
    }
    batches.extend(calls.get(start..).map(|batch| (start, batch)));
    batches
}

fn in_parallel<F: Future>(reads: Vec<F>) -> impl Stream<Item = F::Output> + Unpin {
    stream::iter(reads).buffer_unordered(DEFAULT_MULTICALL_CONCURRENCY)
}

impl ErpcClient {
    /// Reads `calls`, which may all fail, one by one within as few requests as possible.
    ///
    /// A call that uses up its gas there gets a request and far more gas of its own. If it uses up that
    /// too, it is [unreadable](MulticallResult::is_unreadable).
    pub(crate) async fn read_apart(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        remember_unreadable(self.read_all_apart(plan, calls)).await
    }

    async fn read_all_apart(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        let chain = plan.header.chain;
        let mut results = vec![MulticallResult::unreadable(); calls.len()];
        let mut alone: Vec<(usize, &MulticallRequest)> = Vec::new();
        if let [call] = calls
            && find_unreadable(chain, calls).is_none()
        {
            alone.push((0, call));
        } else {
            let reads = batches(calls).into_iter().map(|(start, batch)| async move {
                let outcomes = self.run_apart(plan, batch, GAS_TOGETHER).await;
                (start, batch, outcomes)
            });
            let mut reads = in_parallel(reads.collect());
            while let Some((start, batch, outcomes)) = reads.next().await {
                for ((index, call), outcome) in (start..).zip(batch).zip(outcomes?) {
                    match (outcome, results.get_mut(index)) {
                        (Ran::Settled(result), Some(slot)) => *slot = result,
                        _ => alone.push((index, call)),
                    }
                }
            }
        }
        // Checkpoints that are read at the same time start with different calls, and learn about the
        // others from each other.
        let random = usize::try_from(RandomState::new().build_hasher().finish()).unwrap_or(0);
        let first = random.checked_rem(alone.len()).unwrap_or(0);
        alone.rotate_left(first);
        let reads = alone
            .into_iter()
            .map(|(index, call)| async move { (index, self.read_alone(plan, call).await) });
        let mut reads = in_parallel(reads.collect());
        while let Some((index, result)) = reads.next().await {
            if let Some(slot) = results.get_mut(index) {
                *slot = result?;
            }
        }
        Ok(results)
    }

    async fn read_alone(
        &self,
        plan: &RetryPlan<'_>,
        call: &MulticallRequest,
    ) -> Result<MulticallResult, RpcError> {
        let chain = plan.header.chain;
        let calls = core::slice::from_ref(call);
        if find_unreadable(chain, calls).is_some() {
            return Ok(MulticallResult::unreadable());
        }
        if in_analysis(|analysis| analysis.searched >= SEARCH_TIME) == Some(true) {
            return Err(overdue(chain, METHOD));
        }
        let began = Instant::now();
        let outcomes = self.run_apart(plan, calls, GAS_ALONE).await?;
        let _ = in_analysis(|analysis| {
            analysis.searched = analysis.searched.saturating_add(began.elapsed());
        });
        if let Some(Ran::Settled(result)) = outcomes.into_iter().next() {
            return Ok(result);
        }
        tracing::warn!(%chain, contract = %call.target, "a call uses up the gas or returns too much");
        let _ = in_analysis(|analysis| analysis.unreadable.insert(function_of(chain, call)));
        Ok(MulticallResult::unreadable())
    }

    /// Runs `calls` in one request, until a node answers.
    async fn run_apart(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
        gas: u32,
    ) -> Result<Vec<Ran>, RpcError> {
        let block = plan.header.eip1898_block_id();
        let program = program(calls, gas).map(|code| {
            let code = TransactionInput::new(AlloyBytes::from(code));
            (TransactionRequest::default().input(code), block)
        });
        let aggregate = (
            call_transaction(MULTICALL3_ADDRESS, encode_aggregate3_call(calls)),
            block,
        );
        let budget = RetryBudget::new(self.config().read_retry_window());
        let attempt = || async {
            if let Some(program) = &program {
                match self.attempt_apart(plan, calls, gas, program).await {
                    Err(failed) if failed.is_refusal() || failed.is_rejection() => {}
                    outcome => return outcome,
                }
            }
            // Another node may run the aggregate, or this one may now.
            let outcome = self.attempt_aggregate(plan, calls, &aggregate).await;
            match outcome {
                Ok(results) => Ok(results.into_iter().map(Ran::Settled).collect()),
                Err(failed) if failed.is_refusal() => Err(failed.without_answer()),
                Err(failed) => Err(failed),
            }
        };
        Box::pin(self.read_until_answered(plan.header, METHOD, &budget, Divisible::No, attempt))
            .await
            .map_err(Unread::into_error)
    }

    async fn attempt_apart(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
        gas: u32,
        program: &(TransactionRequest, BlockId),
    ) -> Result<Vec<Ran>, FailedAttempt> {
        let chain = plan.header.chain;
        let damaged = |detail| FailedAttempt::damaged(chain, METHOD, detail);
        let reply: AlloyBytes = self.attempt(chain, METHOD, program).await?;
        let outcomes = decode(reply.0, calls.len(), gas)
            .ok_or_else(|| damaged(String::from("the reply is not what the program returns")))?;
        for (call, outcome) in calls.iter().zip(&outcomes) {
            match outcome {
                Ran::Settled(result) => {
                    let (call, result) =
                        (core::slice::from_ref(call), core::slice::from_ref(result));
                    self.verify_known_replies(plan.header, plan.known, call, result)
                        .await?;
                }
                // Multicall3 and the contracts that we know do no such thing.
                Ran::Exhausted
                    if gas == GAS_ALONE
                        && (plan.known.is_readable(call) || call.target == MULTICALL3_ADDRESS) =>
                {
                    let contract = call.target;
                    return Err(damaged(format!(
                        "contract {contract} used up the gas or returned too much"
                    )));
                }
                Ran::Exhausted => {}
            }
        }
        Ok(outcomes)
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
    /// Amsterdam perhaps that of a transaction.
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
                let got = run(node, GAS_ALONE, &[(code, none)]);
                assert_eq!(got, reply(&[flag]), "{node:?}");
            }
        }
    }

    /// The call could fail for that reason alone, and the contract would get the blame.
    #[test]
    fn the_program_fails_if_the_node_allows_too_little_gas() {
        let mut replies = Vec::new();
        for limit in (1..=30).map(|millions| millions * 1_000_000) {
            let node = (SpecId::OSAKA, u64::MAX, limit);
            replies.push(run(node, GAS_ALONE, &[(USES_UP, [0, 0])]) == reply(&[2]));
            let together = run(node, GAS_TOGETHER, &[(GOOD, [0, 0]); CALLS_TOGETHER]);
            let all_good = reply(&[1; CALLS_TOGETHER]);
            assert!(together.is_empty() || together == all_good, "{limit}");
        }
        let first = replies.iter().position(|&ran| ran);
        assert_eq!(first, Some(13), "{replies:?}");
        assert!(replies.iter().skip(13).all(|&ran| ran), "{replies:?}");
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
            let outcomes = decode(got, 4, GAS_TOGETHER).unwrap();
            assert!(outcomes.iter().all(|one| matches!(one, Ran::Settled(_))));
            let all = [many(477); CALLS_TOGETHER];
            let got = run(node, GAS_TOGETHER, &all);
            // A node that does not return that much refuses, and blames no contract.
            if !got.is_empty() {
                let outcomes = decode(got, all.len(), GAS_TOGETHER).unwrap();
                let is_cut = outcomes.iter().all(|one| matches!(one, Ran::Exhausted));
                assert!(is_cut, "{node:?}");
            }
            let fits = run(node, GAS_ALONE, &[many(5_000)]);
            assert_eq!(fits.len(), 5_004, "{node:?}");
        }
        let [node, ..] = NODES;
        let longest = run(node, GAS_ALONE, &[many(23_996)]);
        assert!(matches!(
            decode(longest, 1, GAS_ALONE).unwrap()[..],
            [Ran::Settled(_)]
        ));
        let longer = run(node, GAS_ALONE, &[many(23_997)]);
        assert!(matches!(
            decode(longer, 1, GAS_ALONE).unwrap()[..],
            [Ran::Exhausted]
        ));
    }

    /// The value of such a contract depends on the gas that it gets.
    #[test]
    fn a_contract_that_hides_the_lack_of_gas_is_read_again_with_more() {
        // Counts down from 10,000, which takes 260,000 gas.
        const WORKS: &[u8] = &hex!("6127105b600190038060035700");
        // Returns whether its call to the second contract succeeded.
        const HIDES: &[u8] = &hex!("60006000600060006000620100015af160005260206000f3");
        let contracts = [(HIDES, [0, 0]), (WORKS, [0, 0])];
        for node in NODES {
            let ran = |gas| decode(run(node, gas, &contracts), 2, gas).unwrap();
            let together = ran(GAS_TOGETHER);
            assert!(together.iter().all(|one| matches!(one, Ran::Exhausted)));
            let alone = ran(GAS_ALONE);
            let values = alone.iter().map(|one| match one {
                Ran::Settled(result) if result.succeeded => result.return_data.last(),
                _ => None,
            });
            assert_eq!(values.collect::<Vec<_>>(), [Some(&1), None], "{node:?}");
            assert!(matches!(alone.last(), Some(Ran::Settled(works)) if works.succeeded));
        }
    }

    /// A gateway may have cut it, or answered another request.
    #[test]
    fn a_reply_that_the_program_cannot_give_is_damaged() {
        let good = reply(&[1, 2, 0]);
        assert!(decode(good.clone(), 3, GAS_ALONE).is_some());
        for end in 0..good.len() {
            assert!(decode(good.slice(..end), 3, GAS_ALONE).is_none(), "{end}");
        }
        for count in [0, 1, 2, 4] {
            assert!(decode(good.clone(), count, GAS_ALONE).is_none(), "{count}");
        }
        assert!(decode(Bytes::from_static(&[8, 0, 0, 0]), 1, GAS_ALONE).is_none());
    }

    #[test]
    fn calls_are_split_by_number_and_by_size() {
        let of_size = |bytes: usize| {
            MulticallRequest::allow_failure(Address::ZERO, Bytes::from(vec![0; bytes]))
        };
        let sizes = |calls: &[MulticallRequest]| {
            let batches = batches(calls);
            let mut next = 0;
            for &(start, batch) in &batches {
                assert_eq!(start, next);
                next += batch.len();
                assert!(program(batch, GAS_TOGETHER).is_some());
            }
            assert_eq!(next, calls.len());
            batches
                .iter()
                .map(|(_, batch)| batch.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(sizes(&vec![of_size(36); 101]), [50, 50, 1]);
        assert_eq!(sizes(&vec![of_size(20_000); 5]), [2, 2, 1]);
        // It gets no program, and the aggregate has to do.
        let too_large = [of_size(MAX_PROGRAM)];
        assert_eq!(batches(&too_large).len(), 1);
        assert!(program(&too_large, GAS_ALONE).is_none());
    }
}
