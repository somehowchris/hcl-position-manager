//! What a client has learnt about contracts and pruning, to tell an answer from a damaged or
//! incomplete one.

use core::time::Duration;
use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes as AlloyBytes, U256};
use alloy_sol_types::{SolCall, SolType};
use futures_util::stream::{self, StreamExt};
use hpm_domain::Chain;
use tokio::time::Instant;

use crate::client::{DEFAULT_CODE_BATCH_CONCURRENCY, ErpcClient};
use crate::guard::build_strict_erpc_http_client_with_timeouts;
use crate::multicall::{MulticallRequest, MulticallResult};
use crate::retry::{FailedAttempt, Tally};
use crate::transport::do_all_nodes_answer;
use crate::types::SnapshotHeader;

/// How long a confirmed lack of state counts. A gateway may be given another node later.
const PRUNED_VALID_FOR: Duration = Duration::from_secs(60);
/// How long a node that gave no answer is missed: as long as an analysis may take.
const SILENCE_VALID_FOR: Duration = Duration::from_hours(1);
/// As above, once eRPC finds that all nodes answer. It took up to a quarter of a minute to ask a node
/// again that was back.
const RETURN_TAKES: Duration = Duration::from_secs(60);
/// A failed health check is repeated, since one lost reply also fails it.
const HEALTH_REPEATS: u32 = 2;
const HEALTH_REPEAT_WAIT: Duration = Duration::from_millis(300);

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

/// Newest block whose state all asked nodes lack, and when they said so.
#[derive(Clone, Copy)]
struct Pruned {
    to: u64,
    seen: Instant,
}

/// eRPC named a node that gave no answer while others lacked the state.
#[derive(Clone, Copy)]
struct Silence {
    /// How many nodes have to lack the state before it counts as pruned: those that did, and the
    /// silent ones.
    nodes: u32,
    seen: Instant,
}

#[derive(Default)]
pub(crate) struct Evidence {
    code: scc::HashMap<(Chain, Address), CodeRange>,
    pruned: scc::HashMap<Chain, Pruned>,
    silent: scc::HashMap<Chain, Silence>,
}

impl Evidence {
    /// Remembers that at least one of `nodes` nodes gave no answer. eRPC stops asking a node some
    /// seconds after it began to fail, and from then on reports that all of its nodes lack the state.
    /// Nobody can tell whether the missing node has it, so reads fail until the node is back.
    pub(crate) async fn note_silence(&self, chain: Chain, nodes: u32) {
        let mut noted = self.silent.entry_async(chain).await.or_insert(Silence {
            nodes: 0,
            seen: Instant::now(),
        });
        let before = if noted.seen.elapsed() < SILENCE_VALID_FOR {
            noted.nodes
        } else {
            0
        };
        *noted = Silence {
            nodes: before.max(nodes),
            seen: Instant::now(),
        };
        drop(noted);
        let _ = self.pruned.remove_async(&chain).await;
    }

    /// Whether a node that was silent less than `valid_for` ago is not among the `lacking` ones.
    async fn misses_a_node(&self, chain: Chain, lacking: u32, valid_for: Duration) -> bool {
        // Forgotten once the node is back and lacks the state as well.
        let is_over =
            |noted: &mut Silence| noted.nodes <= lacking || noted.seen.elapsed() >= valid_for;
        let _ = self.silent.remove_if_async(&chain, is_over).await;
        self.silent.contains_async(&chain).await
    }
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

    /// Whether every node behind the endpoint lacks the state of `header`, after one of them said so.
    ///
    /// eRPC reports how each of its nodes replied, but not for methods that need a consensus, such
    /// as `eth_call`. `eth_getBalance` usually needs none. It returns a balance if any node has the
    /// state, and otherwise tells whether a node stayed silent.
    ///
    /// Nodes that eRPC does not ask at the moment only show in its health check. For some seconds
    /// after such a node is back, a client that did not see it fail takes the state as pruned.
    pub(crate) async fn is_state_pruned(&self, header: &SnapshotHeader) -> bool {
        let (chain, block) = (header.chain, header.block_number);
        let pruned = &self.evidence().pruned;
        // Nodes drop old state first, so one that lacks a block lacks all older ones.
        let known = pruned.read_async(&chain, |_, known| {
            block <= known.to && known.seen.elapsed() < PRUNED_VALID_FOR
        });
        if known.await == Some(true) {
            return true;
        }
        let params = (Address::ZERO, header.eip1898_block_id());
        let balance = self.attempt::<_, U256>(chain, "eth_getBalance", params);
        let Err(failed) = balance.await else {
            return false;
        };
        if !failed.is_missing_state() {
            return false;
        }
        let evidence = self.evidence();
        let is_pruned = match failed.tally() {
            Some(Tally { lacking, .. }) if lacking > 0 => {
                let valid_for = match self.health(chain).await {
                    Some(true) => RETURN_TAKES,
                    Some(false) => {
                        let nodes = lacking.saturating_add(1);
                        evidence.note_silence(chain, nodes).await;
                        return false;
                    }
                    None => SILENCE_VALID_FOR,
                };
                !evidence.misses_a_node(chain, lacking, valid_for).await
            }
            _ => true,
        };
        if is_pruned {
            let seen = Instant::now();
            let newest = Pruned { to: block, seen };
            // Concurrent reads confirm their blocks in any order.
            let _ = pruned
                .entry_async(chain)
                .await
                .and_modify(|known| {
                    if known.to <= block || known.seen.elapsed() >= PRUNED_VALID_FOR {
                        *known = newest;
                    }
                })
                .or_insert(newest);
        }
        is_pruned
    }

    /// Whether all nodes of the gateway answer now, if it can tell.
    async fn health(&self, chain: Chain) -> Option<bool> {
        let config = self.config();
        let url = config.endpoints().get(&chain)?;
        let (connect, request) = (config.connect_timeout(), config.request_timeout());
        let http = build_strict_erpc_http_client_with_timeouts(connect, request).ok()?;
        for _ in 0..HEALTH_REPEATS {
            let health = do_all_nodes_answer(&http, url).await;
            if health != Some(false) {
                return health;
            }
            tokio::time::sleep(HEALTH_REPEAT_WAIT).await;
        }
        do_all_nodes_answer(&http, url).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_silent_node_is_missed_until_it_is_back_or_long_gone() {
        let evidence = Evidence::default();
        let misses = |lacking, valid_for| evidence.misses_a_node(Chain::Base, lacking, valid_for);
        assert!(!misses(3, SILENCE_VALID_FOR).await);
        evidence.note_silence(Chain::Base, 4).await;
        // Fewer nodes may be asked later.
        evidence.note_silence(Chain::Base, 2).await;
        tokio::time::advance(RETURN_TAKES).await;
        assert!(misses(3, SILENCE_VALID_FOR).await);
        assert!(!misses(3, RETURN_TAKES).await);
        evidence.note_silence(Chain::Base, 4).await;
        assert!(misses(3, RETURN_TAKES).await);
        assert!(!misses(4, RETURN_TAKES).await);
        evidence.note_silence(Chain::Base, 4).await;
        tokio::time::advance(SILENCE_VALID_FOR).await;
        assert!(!misses(3, SILENCE_VALID_FOR).await);
    }
}
