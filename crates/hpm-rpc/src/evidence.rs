//! What a client has learnt about contracts, to tell an answer from a damaged one.

use core::hash::{BuildHasher, Hasher};
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::hash::RandomState;
use std::sync::OnceLock;

use alloy_primitives::{Address, Bytes as AlloyBytes};
use alloy_sol_types::{SolCall, SolType};
use futures_util::stream::{self, StreamExt};
use hpm_domain::Chain;
use tokio::time::Instant;

use crate::client::{DEFAULT_CODE_BATCH_CONCURRENCY, ErpcClient, call_transaction};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallFailurePolicy, MulticallRequest, MulticallResult,
    decode_aggregate3_output_bytes, encode_aggregate3_call, getEthBalanceCall,
};
use crate::pruning::Pruning;
use crate::retry::{FailedAttempt, RetryPlan};
use crate::types::SnapshotHeader;

/// Contracts whose code is known, and the shortest reply that each of their functions can give.
///
/// List only such contracts. Any other contract may return too little every time, and would make a
/// read that relies on this fail for ever.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnownReplies(BTreeMap<(Address, [u8; 4]), usize>);

impl KnownReplies {
    /// No contract is known.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// `function` of `contract` returns at least `bytes`, see [`shortest_reply`].
    pub fn insert(&mut self, contract: Address, function: [u8; 4], bytes: usize) {
        let _ = self.0.insert((contract, function), bytes);
    }

    fn contains(&self, call: &MulticallRequest) -> bool {
        let function = call.call_data.first_chunk::<4>();
        function.is_some_and(|function| self.0.contains_key(&(call.target, *function)))
    }

    /// Why a successful `result` is not what the called function returns. Compilers of any version
    /// encode results as whole words of 32 bytes.
    fn find_damage(&self, call: &MulticallRequest, result: &MulticallResult) -> Option<Damage> {
        let function = call.call_data.first_chunk::<4>()?;
        let shortest = *self.0.get(&(call.target, *function))?;
        let length = result.return_data.len();
        if !result.succeeded || (length >= shortest && length.is_multiple_of(32)) {
            None
        } else if length == 0 {
            Some(Damage::EmptyUnlessAbsent(call.target))
        } else {
            Some(Damage::Certain(format!(
                "contract {} returned {length} bytes instead of at least {shortest}",
                call.target
            )))
        }
    }
}

/// Bytes of the shortest reply that `C` can have: its size if that is fixed, otherwise an offset
/// and a length.
#[must_use]
pub const fn shortest_reply<C: SolCall>() -> usize {
    match <C::ReturnTuple<'static> as SolType>::ENCODED_SIZE {
        Some(size) => size,
        None => 64,
    }
}

enum Damage {
    Certain(String),
    /// A call to an address without code succeeds and returns nothing.
    EmptyUnlessAbsent(Address),
}

/// Blocks at which a contract is known to have code or to have none. Deployments are taken to last.
#[derive(Clone, Copy, Default)]
struct CodeRange {
    present_from: Option<u64>,
    absent_to: Option<u64>,
}

impl CodeRange {
    fn has_code_at(self, block: u64) -> Option<bool> {
        if self.present_from.is_some_and(|from| block >= from) {
            Some(true)
        } else if self.absent_to.is_some_and(|to| block <= to) {
            Some(false)
        } else {
            None
        }
    }

    fn learn(&mut self, block: u64, code: &AlloyBytes) {
        if code.is_empty() {
            self.absent_to = Some(self.absent_to.map_or(block, |to| to.max(block)));
        } else {
            self.present_from = Some(self.present_from.map_or(block, |from| from.min(block)));
        }
    }
}

/// A call counts as unreadable once the node refused it this often and ran another call each time. If
/// every second reply of a load balancer comes from a node that refuses everything, 1 of 256 reads
/// that come down to a single call is misjudged.
const REFUSALS: u32 = 4;
/// As above, if the refusals take so long that the time for the read might end first.
const SLOW_REFUSALS: u32 = 2;
const SLOW_AFTER: Duration = Duration::from_secs(10);
/// Time for the other call.
const OTHER_CALL_TIME: Duration = Duration::from_secs(9);

/// How often in a row the node refused a single call and ran another one.
#[derive(Default)]
pub(crate) struct Refusals {
    count: AtomicU32,
    first: OnceLock<Instant>,
}

impl Refusals {
    /// Counts one more. Returns whether they are enough.
    fn add(&self) -> bool {
        let first = *self.first.get_or_init(Instant::now);
        let count = self.count.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        count >= REFUSALS || (count >= SLOW_REFUSALS && first.elapsed() >= SLOW_AFTER)
    }

    fn forget(&self) {
        self.count.store(0, Ordering::SeqCst);
    }
}

#[derive(Default)]
pub(crate) struct Evidence {
    code: scc::HashMap<(Chain, Address), CodeRange>,
    pub(crate) pruning: Pruning,
}

impl ErpcClient {
    /// Whether `address` has code at `header`. Asks once per contract and range of blocks.
    pub(crate) async fn has_code(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<bool, FailedAttempt> {
        let key = (header.chain, address);
        let ranges = &self.evidence().code;
        let known = ranges.read_async(&key, |_, range| *range).await;
        if let Some(has_code) = known.and_then(|range| range.has_code_at(header.block_number)) {
            return Ok(has_code);
        }
        let params = (address, header.eip1898_block_id());
        let code: AlloyBytes = self
            .attempt(header.chain, "eth_getCode", params)
            .await
            .map_err(FailedAttempt::without_answer)?;
        ranges
            .entry_async(key)
            .await
            .or_default()
            .learn(header.block_number, &code);
        Ok(!code.is_empty())
    }

    /// What it means that the node refused to run `calls`.
    ///
    /// An aggregate whose calls may all fail on their own cannot revert. Either the node failed, or
    /// one of the calls used up the gas or returned more than the aggregate can hold. Anybody can send
    /// such a token to a wallet, so that must not fail the read. The node failed if it does not run a
    /// harmless call either. Otherwise the calls are read separately, and one that the node keeps
    /// refusing is [unreadable](MulticallResult::is_unreadable). Known contracts do no such thing.
    pub(crate) async fn weigh_refusal(
        &self,
        plan: &RetryPlan<'_>,
        calls: &[MulticallRequest],
        refusals: &Refusals,
        failed: FailedAttempt,
    ) -> Result<Vec<MulticallResult>, FailedAttempt> {
        let may_fail = |call: &MulticallRequest| {
            call.failure_policy == MulticallFailurePolicy::AllowIndividualFailure
        };
        if !calls.iter().all(may_fail) {
            return Err(failed);
        }
        let [call] = calls else {
            return Err(if failed.names_limit() {
                failed
            } else if self.runs_another_call(plan.header).await {
                failed.of_some_call()
            } else {
                failed.without_answer()
            });
        };
        if plan.known.contains(call) || call.target == MULTICALL3_ADDRESS {
            return Err(failed.without_answer());
        }
        if !self.runs_another_call(plan.header).await {
            refusals.forget();
            return Err(failed.without_answer());
        }
        if !refusals.add() {
            return Err(failed.without_answer());
        }
        let chain = plan.header.chain;
        tracing::warn!(%chain, contract = %call.target, "no node runs this call");
        self.evidence()
            .pruning
            .note_unreadable(chain, call.target)
            .await;
        Ok(vec![MulticallResult::unreadable()])
    }

    /// Whether the node runs an aggregate that reads one balance. The account is random, since a
    /// gateway may have the results of earlier calls.
    async fn runs_another_call(&self, header: &SnapshotHeader) -> bool {
        let number = RandomState::new().build_hasher().finish();
        let addr = Address::left_padding_from(&number.to_be_bytes());
        let call = getEthBalanceCall { addr }.abi_encode().into();
        let call = MulticallRequest::allow_failure(MULTICALL3_ADDRESS, call);
        let params = (
            call_transaction(MULTICALL3_ADDRESS, encode_aggregate3_call(&[call])),
            header.eip1898_block_id(),
        );
        let reply = self.attempt::<_, AlloyBytes>(header.chain, "eth_call", &params);
        let Ok(Ok(output)) = tokio::time::timeout(OTHER_CALL_TIME, reply).await else {
            return false;
        };
        decode_aggregate3_output_bytes(&output.0, 1)
            .is_ok_and(|results| results.iter().all(|result| result.succeeded))
    }

    /// Fails if a known contract returned what it cannot return, for example because a gateway or
    /// proxy cut the reply.
    pub(crate) async fn verify_known_replies(
        &self,
        header: &SnapshotHeader,
        known: &KnownReplies,
        calls: &[MulticallRequest],
        results: &[MulticallResult],
    ) -> Result<(), FailedAttempt> {
        let damaged = |detail| FailedAttempt::damaged(header.chain, "eth_call", detail);
        let mut empty: Vec<Address> = Vec::new();
        for (call, result) in calls.iter().zip(results) {
            match known.find_damage(call, result) {
                Some(Damage::Certain(detail)) => return Err(damaged(detail)),
                Some(Damage::EmptyUnlessAbsent(contract)) => empty.push(contract),
                None => {}
            }
        }
        empty.sort_unstable();
        empty.dedup();
        let mut checks = stream::iter(empty)
            .map(|contract| async move { (contract, self.has_code(header, contract).await) })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
        while let Some((contract, has_code)) = checks.next().await {
            if has_code? {
                return Err(damaged(format!("contract {contract} returned nothing")));
            }
        }
        Ok(())
    }
}
