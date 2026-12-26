//! Inventory: what each account can spend at the pinned block (design §5.3.3).
//!
//! `free = observed − reserved − held − earmarked`, per [`InventoryKey`], computed by
//! [`InventoryEntry::new`] with checked math. One key's overcommitment or missing balance never
//! fails the whole inventory: `hpm-flow` blocks only the intents that touch that key (`E6105`
//! for [`Free::Overcommitted`](hpm_execution_ir::model::Free::Overcommitted), `E6001` for
//! [`Free::Unavailable`](hpm_execution_ir::model::Free::Unavailable)).
//!
//! - [`reserve_policy`] gives every account its declared reserves and its gas reserve, by default
//!   [`DEFAULT_GAS_RESERVE_BASE_WEI`] on Base and [`DEFAULT_GAS_RESERVE_ETHEREUM_WEI`] on
//!   Ethereum.
//! - [`derive_holds`] turns the store's records into holds: an `InFlight` hold per spend of every
//!   pending executable that is not yet included at or below the observed block, and an
//!   `ActiveRun` hold per `MaxSpent` bound of every executable of an open run that has no pending
//!   record yet (an abandoned record counts as none, because its step runs again).
//! - [`compute_inventory`] sums the claims per key and builds one entry per key that has a
//!   balance or a claim; a claimed key whose balance was not read is unavailable, never zero.

use std::collections::{BTreeMap, HashMap, HashSet};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, Chain, ExecutableId, RunId, UnavailableReason};
use hpm_execution_ir::model::{
    AccountDecl, ApplyRun, BoundKind, EarmarkRecord, Inventory, InventoryEntry, InventoryHold,
    InventoryKey, Observed, ObservedState, PendingRecord, PendingState, ReservePolicy,
    SealedExecutable, StateSnapshot,
};

use crate::state::{is_open, remaining};

/// Gas reserve of an account on Base that declares none: 0.002 ETH.
pub const DEFAULT_GAS_RESERVE_BASE_WEI: U256 = U256::from_limbs([2_000_000_000_000_000, 0, 0, 0]);

/// Gas reserve of an account on Ethereum that declares none: 0.02 ETH.
pub const DEFAULT_GAS_RESERVE_ETHEREUM_WEI: U256 =
    U256::from_limbs([20_000_000_000_000_000, 0, 0, 0]);

/// The gas reserve of an account on `chain` that declares none; `None` on a chain the
/// desired-state engine does not plan on.
#[must_use]
pub const fn default_gas_reserve(chain: Chain) -> Option<U256> {
    match chain {
        Chain::Base => Some(DEFAULT_GAS_RESERVE_BASE_WEI),
        Chain::EthereumMainnet => Some(DEFAULT_GAS_RESERVE_ETHEREUM_WEI),
        Chain::Optimism | Chain::ArbitrumOne => None,
    }
}

/// The reserves of every declared account: its declared reserves, plus a gas reserve of the
/// native asset on each of its chains.
///
/// Every account, EOA or Safe, gets its declared `gas_reserve_wei` or the chain's default
/// (§5.3.3, the account grammar of §3). Amounts of one key add up, saturating at `U256::MAX`
/// (everything reserved).
#[must_use]
pub fn reserve_policy(accounts: &BTreeMap<String, AccountDecl>) -> ReservePolicy {
    let mut reserves = BTreeMap::new();
    for (key, amount) in accounts.values().flat_map(account_reserves) {
        add(&mut reserves, key, amount);
    }
    ReservePolicy { reserves }
}

/// The reserves one account declares or defaults to.
fn account_reserves(account: &AccountDecl) -> impl Iterator<Item = (InventoryKey, U256)> + '_ {
    let (AccountDecl::Eoa {
        address,
        chains,
        reserves,
        gas_reserve_wei,
    }
    | AccountDecl::Safe {
        address,
        chains,
        reserves,
        gas_reserve_wei,
        ..
    }) = account;
    let (address, gas_reserve) = (*address, *gas_reserve_wei);
    let gas = chains.iter().filter_map(move |&chain| {
        let asset = AssetId::native(chain);
        gas_reserve
            .or_else(|| default_gas_reserve(chain))
            .map(|amount| (inventory_key(chain, address, asset), amount))
    });
    let declared = reserves.iter().map(move |reserve| {
        let key = inventory_key(reserve.asset.chain, address, reserve.asset);
        (key, reserve.amount)
    });
    gas.chain(declared)
}

/// Entry-count threshold above which [`compute_inventory`] builds the output `BTreeMap` via bulk
/// `FromIterator` instead of sequential inserts, yielding densely packed leaves and fewer
/// allocations on large portfolios.
const BULK_BUILD_THRESHOLD: usize = 64;

/// Maximum run count for which [`RunIndex`] scans linearly instead of building a `HashMap`.
const LINEAR_RUN_SCAN_LEN: usize = 32;

/// Maximum number of live `plan_block` lookups performed linearly before [`RunIndex`] lazily
/// indexes a large run slice into a `HashMap`.
const LINEAR_RUN_LOOKUP_LIMIT: usize = 4;

/// Maximum unique open-run executables tracked on the stack with zero heap allocations.
const STACK_OPEN_EXEC_CAP: usize = 16;

/// The holds that the store's records put on inventory at the observed blocks.
///
/// - Each spend of a pending executable that is written, exported, broadcast, or included above
///   the observed block of its chain (or on a chain without one) is an `InFlight` hold; once it
///   is included at or below that block, the balance already reflects it.
/// - Each `MaxSpent` bound of an executable of an open run that has no pending record is an
///   `ActiveRun` hold keyed by the run (an `Abandoned` record counts as none).
///
/// `OutstandingSafeTx` holds come with the Safe runtime (task 34.1).
#[must_use]
pub fn derive_holds(records: &StateSnapshot, observed: &ObservedState) -> Vec<InventoryHold> {
    let mut open_exec_total: usize = 0;
    let mut first_open: Option<usize> = None;
    let mut last_open: usize = 0;
    for (idx, run) in records.runs.iter().enumerate() {
        if is_open(&run.state) && !run.artifact.executables.is_empty() {
            if first_open.is_none() {
                first_open = Some(idx);
            }
            last_open = idx;
            open_exec_total = open_exec_total.saturating_add(run.artifact.executables.len());
        }
    }

    let mut run_index = RunIndex::new(&records.runs);
    let mut holds = Vec::new();

    let Some(first_open_idx) = first_open else {
        // Fast idle path: zero open runs with executables, so only live `InFlight` pending
        // records can emit holds and no `written` tracking structure is needed.
        for record in &records.pending {
            push_in_flight_holds(record, &mut run_index, observed, &mut holds);
        }
        return holds;
    };

    let open_window = records.runs.get(first_open_idx..=last_open).unwrap_or(&[]);

    // Track up to `STACK_OPEN_EXEC_CAP` unique open executables on the stack (zero heap allocs);
    // spill to a `HashSet` sized to `open_exec_total` only if more than 16 unique open executables
    // exist across open runs.
    let mut stack_ids = [ExecutableId(B256::ZERO); STACK_OPEN_EXEC_CAP];
    let mut stack_len: usize = 0;
    let mut spilled: Option<HashSet<ExecutableId>> = None;

    for run in open_window {
        if !is_open(&run.state) {
            continue;
        }
        for sealed in &run.artifact.executables {
            if let Some(set) = &mut spilled {
                set.insert(sealed.id);
            } else if stack_ids
                .get(..stack_len)
                .is_some_and(|used| used.contains(&sealed.id))
            {
                // Already tracked in `stack_ids`.
            } else if let Some(slot) = stack_ids.get_mut(stack_len) {
                *slot = sealed.id;
                stack_len = stack_len.saturating_add(1);
            } else {
                let mut set = HashSet::with_capacity(open_exec_total);
                if let Some(used) = stack_ids.get(..stack_len) {
                    set.extend(used.iter().copied());
                }
                set.insert(sealed.id);
                spilled = Some(set);
            }
        }
    }

    if let Some(unwritten) = spilled {
        derive_holds_spilled(
            &records.pending,
            open_window,
            unwritten,
            &mut run_index,
            observed,
            &mut holds,
        );
    } else if let Some(id_slice) = stack_ids.get(..stack_len) {
        derive_holds_stack(
            &records.pending,
            open_window,
            id_slice,
            &mut run_index,
            observed,
            &mut holds,
        );
    }

    holds
}

/// Single-pass `InFlight` + `ActiveRun` hold derivation using a stack-resident written bitmap for
/// up to [`STACK_OPEN_EXEC_CAP`] unique open executables (zero heap allocations for tracking).
fn derive_holds_stack(
    pending: &[PendingRecord],
    open_window: &[ApplyRun],
    id_slice: &[ExecutableId],
    run_index: &mut RunIndex<'_>,
    observed: &ObservedState,
    holds: &mut Vec<InventoryHold>,
) {
    let stack_len = id_slice.len();
    let mut stack_written = [false; STACK_OPEN_EXEC_CAP];
    let mut matched: usize = 0;
    if let Some(written_slice) = stack_written.get_mut(..stack_len) {
        for record in pending {
            if matches!(record.state, PendingState::Abandoned) {
                continue;
            }
            if matched < stack_len
                && let Some(pos) = id_slice.iter().position(|&id| id == record.executable)
                && let Some(is_written) = written_slice.get_mut(pos)
                && !*is_written
            {
                *is_written = true;
                matched = matched.saturating_add(1);
            }
            push_in_flight_holds(record, run_index, observed, holds);
        }
    }
    if matched < stack_len
        && let Some(written_slice) = stack_written.get(..stack_len)
    {
        for run in open_window {
            if is_open(&run.state) {
                push_active_run_holds(
                    run,
                    |id| {
                        id_slice
                            .iter()
                            .zip(written_slice.iter())
                            .any(|(slot_id, &is_written)| *slot_id == id && !is_written)
                    },
                    holds,
                );
            }
        }
    }
}

/// Single-pass `InFlight` + `ActiveRun` hold derivation using a scoped `HashSet` of open
/// executables when open runs hold more than [`STACK_OPEN_EXEC_CAP`] unique executables.
fn derive_holds_spilled(
    pending: &[PendingRecord],
    open_window: &[ApplyRun],
    mut unwritten: HashSet<ExecutableId>,
    run_index: &mut RunIndex<'_>,
    observed: &ObservedState,
    holds: &mut Vec<InventoryHold>,
) {
    for record in pending {
        if matches!(record.state, PendingState::Abandoned) {
            continue;
        }
        if !unwritten.is_empty() {
            unwritten.remove(&record.executable);
        }
        push_in_flight_holds(record, run_index, observed, holds);
    }
    if !unwritten.is_empty() {
        for run in open_window {
            if is_open(&run.state) {
                push_active_run_holds(run, |id| unwritten.contains(&id), holds);
            }
        }
    }
}

/// Lazy lookup table over a snapshot's runs preserving first-match (`or_insert`) precedence.
struct RunIndex<'a> {
    runs: &'a [ApplyRun],
    lookups: usize,
    by_id: Option<HashMap<RunId, &'a ApplyRun>>,
}

impl<'a> RunIndex<'a> {
    const fn new(runs: &'a [ApplyRun]) -> Self {
        Self {
            runs,
            lookups: 0,
            by_id: None,
        }
    }

    /// Returns the plan block of `run_id` on `chain`, or `0` if the run or chain block is absent.
    /// Matches the first occurrence of `run_id` in `self.runs` in both linear and indexed modes.
    fn plan_block(&mut self, run_id: RunId, chain: Chain) -> u64 {
        let run = if let Some(index) = &self.by_id {
            index.get(&run_id).copied()
        } else if self.runs.len() <= LINEAR_RUN_SCAN_LEN || self.lookups < LINEAR_RUN_LOOKUP_LIMIT {
            self.lookups = self.lookups.saturating_add(1);
            self.runs.iter().find(|run| run.run == run_id)
        } else {
            let mut index = HashMap::with_capacity(self.runs.len());
            for run in self.runs {
                let _ = index.entry(run.run).or_insert(run);
            }
            let found = index.get(&run_id).copied();
            self.by_id = Some(index);
            found
        };
        run.and_then(|found| found.artifact.blocks.get(&chain))
            .map_or(0, |block| block.number)
    }
}

/// Appends the `InFlight` holds of one pending record directly into `holds`.
///
/// Skips terminal/abandoned states and empty `spends` without resolving `plan_block` or
/// allocating.
fn push_in_flight_holds(
    record: &PendingRecord,
    run_index: &mut RunIndex<'_>,
    observed: &ObservedState,
    holds: &mut Vec<InventoryHold>,
) {
    let broadcast_block = match record.state {
        PendingState::Settled { .. }
        | PendingState::Reverted { .. }
        | PendingState::Dropped { .. }
        | PendingState::Abandoned => return,
        PendingState::Exported {
            exported_at_block, ..
        } => {
            if record.spends.is_empty() {
                return;
            }
            exported_at_block
        }
        PendingState::Written { .. } | PendingState::Broadcast { .. } => {
            if record.spends.is_empty() {
                return;
            }
            run_index.plan_block(record.run, record.chain)
        }
        PendingState::Included {
            block, block_hash, ..
        } => {
            if record.spends.is_empty() {
                return;
            }
            let reflected = observed.block(record.chain).is_some_and(|pinned| {
                block < pinned.number || (block == pinned.number && block_hash == pinned.hash)
            });
            if reflected {
                return;
            }
            run_index.plan_block(record.run, record.chain)
        }
    };
    holds.reserve(record.spends.len());
    for &(asset, amount) in &record.spends {
        holds.push(InventoryHold::InFlight {
            executable: record.executable,
            key: inventory_key(record.chain, record.holder, asset),
            amount,
            broadcast_block,
        });
    }
}

/// Appends the `ActiveRun` holds of an open run for executables satisfying `is_unwritten`.
fn push_active_run_holds(
    run: &ApplyRun,
    mut is_unwritten: impl FnMut(ExecutableId) -> bool,
    holds: &mut Vec<InventoryHold>,
) {
    let holder = run.artifact.account.holder();
    for sealed in &run.artifact.executables {
        if !is_unwritten(sealed.id) {
            continue;
        }
        for (key, amount) in spend_ceilings(sealed, holder) {
            holds.push(InventoryHold::ActiveRun {
                run: run.run,
                key,
                amount,
            });
        }
    }
}

/// The `MaxSpent` bounds of an executable, as inventory claims of `holder`.
fn spend_ceilings(
    sealed: &SealedExecutable,
    holder: Address,
) -> impl Iterator<Item = (InventoryKey, U256)> + '_ {
    sealed
        .bounds
        .iter()
        .filter_map(move |step| match step.bound {
            BoundKind::MaxSpent { asset, amount } => {
                Some((inventory_key(sealed.chain, holder, asset), amount))
            }
            BoundKind::MinReceived { .. }
            | BoundKind::Deadline { .. }
            | BoundKind::Recipient { .. }
            | BoundKind::CodeIdentity { .. } => None,
        })
}

/// The earmarks of one holder: `EarmarkRecord` names no account, so the snapshot's holder comes
/// with them.
#[derive(Clone, Copy, Debug)]
pub struct HolderEarmarks<'a> {
    /// The account the proceeds were paid to.
    pub holder: Address,
    /// Its earmarks.
    pub records: &'a [EarmarkRecord],
}

/// The inventory at the observed blocks: one entry per key that has an observed balance, a
/// reserve, a hold or an earmark.
///
/// `held` sums the holds of a key and `earmarked` what its unsettled and spendable earmarks have
/// left (an earmark's reserved part is in its run's `ActiveRun` holds instead). Sums saturate at
/// `U256::MAX`, which overcommits the key. An earmark that breaks conservation claims everything
/// it received. A claimed key with no balance read is unavailable.
#[must_use]
pub fn compute_inventory(
    observed: &ObservedState,
    reserves: &ReservePolicy,
    holds: &[InventoryHold],
    earmarks: HolderEarmarks<'_>,
) -> Inventory {
    let claim_cap = reserves
        .reserves
        .len()
        .max(holds.len())
        .max(earmarks.records.len());
    let mut claims: HashMap<InventoryKey, Claims> = HashMap::with_capacity(claim_cap);
    // `reserves.reserves` is a `BTreeMap`, so keys are already unique.
    for (&key, &amount) in &reserves.reserves {
        claims.insert(
            key,
            Claims {
                reserved: Sum(amount),
                held: Sum(U256::ZERO),
                earmarked: Sum(U256::ZERO),
            },
        );
    }
    for hold in holds {
        let (key, amount) = held(hold);
        claims.entry(key).or_default().held.add(amount);
    }
    for record in earmarks.records {
        let key = inventory_key(record.key.chain, earmarks.holder, record.asset);
        claims
            .entry(key)
            .or_default()
            .earmarked
            .add(earmarked(record));
    }

    let observed_count: usize = observed
        .chains
        .values()
        .map(|chain_observation| chain_observation.balances.len())
        .fold(0_usize, usize::saturating_add);
    let est_entries = observed_count.saturating_add(claims.len());

    let entries = if est_entries <= BULK_BUILD_THRESHOLD {
        let mut map = BTreeMap::new();
        for (&chain, chain_observation) in &observed.chains {
            for (&(account, asset), balance) in &chain_observation.balances {
                let key = inventory_key(chain, account, asset);
                let claim = claims.remove(&key).unwrap_or_default();
                map.insert(key, claim.entry(clone_balance(balance)));
            }
        }
        for (key, claim) in claims {
            let unread = Observed::Unavailable(UnavailableReason::MissingWitness);
            map.insert(key, claim.entry(unread));
        }
        map
    } else {
        let mut pairs = Vec::with_capacity(est_entries);
        for (&chain, chain_observation) in &observed.chains {
            for (&(account, asset), balance) in &chain_observation.balances {
                let key = inventory_key(chain, account, asset);
                let claim = claims.remove(&key).unwrap_or_default();
                pairs.push((key, claim.entry(clone_balance(balance))));
            }
        }
        for (key, claim) in claims.drain() {
            let unread = Observed::Unavailable(UnavailableReason::MissingWitness);
            pairs.push((key, claim.entry(unread)));
        }
        drop(claims);
        pairs.into_iter().collect()
    };

    Inventory::from(entries)
}

/// Clones a `U256` balance observation in one shared call site.
fn clone_balance(balance: &Observed<U256>) -> Observed<U256> {
    balance.clone()
}

/// The claims on one key.
#[derive(Clone, Copy, Default)]
struct Claims {
    reserved: Sum,
    held: Sum,
    earmarked: Sum,
}

impl Claims {
    /// The key's entry over `balance`.
    fn entry(self, balance: Observed<U256>) -> InventoryEntry {
        InventoryEntry::new(balance, self.reserved.0, self.held.0, self.earmarked.0)
    }
}

/// A sum of claims that saturates at `U256::MAX`.
#[derive(Clone, Copy, Default)]
struct Sum(U256);

impl Sum {
    /// Adds `amount`, saturating.
    const fn add(&mut self, amount: U256) {
        self.0 = self.0.saturating_add(amount);
    }
}

/// The key and amount of a hold.
const fn held(hold: &InventoryHold) -> (InventoryKey, U256) {
    match *hold {
        InventoryHold::InFlight { key, amount, .. }
        | InventoryHold::ActiveRun { key, amount, .. }
        | InventoryHold::OutstandingSafeTx { key, amount, .. } => (key, amount),
    }
}

/// What an earmark claims: what it has left, or all it received if its claims exceed that.
fn earmarked(record: &EarmarkRecord) -> U256 {
    U256::from(remaining(record).unwrap_or(record.received))
}

/// Adds `amount` to the reserve of `key`, saturating.
fn add(reserves: &mut BTreeMap<InventoryKey, U256>, key: InventoryKey, amount: U256) {
    let reserve = reserves.entry(key).or_default();
    *reserve = reserve.saturating_add(amount);
}

/// The inventory key of `account`'s `asset` on `chain`.
const fn inventory_key(chain: Chain, account: Address, asset: AssetId) -> InventoryKey {
    InventoryKey {
        chain,
        account,
        asset,
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, Bytes, address, keccak256};
    use hpm_domain::{AccountStack, BlockRef, EarmarkKey, EoaAccount, EoaCode, IntentId, PolicyId};
    use hpm_execution_ir::model::{
        ApprovedExecutable, ChainObservation, ChainRulesProbe, EarmarkKind, EarmarkState,
        EnforcementMode, Envelope, EoaTx, IntentSet, PLAN_ARTIFACT_SCHEMA, PendingKind,
        PlanApproval, PlanArtifact, RECORD_SCHEMA_VERSION, ReceiptRules, RunState, SimOnlyReason,
        StepBound,
    };

    use super::*;

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const PLAN_BLOCK: u64 = 64_184_800;

    fn reference_compute_inventory(
        observed: &ObservedState,
        reserves: &ReservePolicy,
        holds: &[InventoryHold],
        earmarks: HolderEarmarks<'_>,
    ) -> Inventory {
        let mut claims: BTreeMap<InventoryKey, Claims> = BTreeMap::new();
        for (&key, &amount) in &reserves.reserves {
            claims.entry(key).or_default().reserved.add(amount);
        }
        for hold in holds {
            let (key, amount) = held(hold);
            claims.entry(key).or_default().held.add(amount);
        }
        for record in earmarks.records {
            let key = inventory_key(record.key.chain, earmarks.holder, record.asset);
            claims
                .entry(key)
                .or_default()
                .earmarked
                .add(earmarked(record));
        }
        let mut entries = BTreeMap::new();
        for (&chain, chain_observation) in &observed.chains {
            for (&(account, asset), balance) in &chain_observation.balances {
                let key = inventory_key(chain, account, asset);
                let claim = claims.remove(&key).unwrap_or_default();
                entries.insert(key, claim.entry(balance.clone()));
            }
        }
        for (key, claim) in claims {
            let unread = Observed::Unavailable(UnavailableReason::MissingWitness);
            entries.insert(key, claim.entry(unread));
        }
        Inventory::from(entries)
    }

    fn reference_hold_block(
        record: &PendingRecord,
        runs_by_id: &HashMap<RunId, &ApplyRun>,
        observed: &ObservedState,
    ) -> Option<u64> {
        let plan_block = || {
            runs_by_id
                .get(&record.run)
                .and_then(|run| run.artifact.blocks.get(&record.chain))
                .map_or(0, |block| block.number)
        };
        match record.state {
            PendingState::Exported {
                exported_at_block, ..
            } => Some(exported_at_block),
            PendingState::Written { .. } | PendingState::Broadcast { .. } => Some(plan_block()),
            PendingState::Included {
                block, block_hash, ..
            } => {
                let reflected = observed.block(record.chain).is_some_and(|pinned| {
                    block < pinned.number || (block == pinned.number && block_hash == pinned.hash)
                });
                (!reflected).then(plan_block)
            }
            PendingState::Settled { .. }
            | PendingState::Reverted { .. }
            | PendingState::Dropped { .. }
            | PendingState::Abandoned => None,
        }
    }

    fn reference_derive_holds(
        records: &StateSnapshot,
        observed: &ObservedState,
    ) -> Vec<InventoryHold> {
        let written: HashSet<ExecutableId> = records
            .pending
            .iter()
            .filter(|record| record.state != PendingState::Abandoned)
            .map(|record| record.executable)
            .collect();
        let runs_by_id: HashMap<RunId, &ApplyRun> = if records.pending.is_empty() {
            HashMap::new()
        } else {
            let mut index = HashMap::with_capacity(records.runs.len());
            for run in &records.runs {
                let _ = index.entry(run.run).or_insert(run);
            }
            index
        };
        let in_flight_holds = records.pending.iter().flat_map(|record| {
            reference_hold_block(record, &runs_by_id, observed)
                .into_iter()
                .flat_map(move |broadcast_block| {
                    record
                        .spends
                        .iter()
                        .map(move |&(asset, amount)| InventoryHold::InFlight {
                            executable: record.executable,
                            key: inventory_key(record.chain, record.holder, asset),
                            amount,
                            broadcast_block,
                        })
                })
        });
        let active_holds = records
            .runs
            .iter()
            .filter(|run| is_open(&run.state))
            .flat_map(|run| {
                let holder = run.artifact.account.holder();
                run.artifact
                    .executables
                    .iter()
                    .filter(|sealed| !written.contains(&sealed.id))
                    .flat_map(move |sealed| spend_ceilings(sealed, holder))
                    .map(move |(key, amount)| InventoryHold::ActiveRun {
                        run: run.run,
                        key,
                        amount,
                    })
            });
        in_flight_holds.chain(active_holds).collect()
    }

    fn synth_asset(chain: Chain, idx: u32) -> AssetId {
        let mut bytes = [0_u8; 20];
        let be = idx.to_be_bytes();
        if let Some(tail) = bytes.get_mut(16..20) {
            tail.copy_from_slice(&be);
        }
        AssetId::erc20(chain, Address::from(bytes))
    }

    fn synth_block(chain: Chain, number: u64) -> BlockRef {
        BlockRef {
            chain,
            number,
            hash: keccak256(number.to_be_bytes()),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_764_000_000,
        }
    }

    fn synth_earmark(chain: Chain, asset: AssetId, idx: u32) -> EarmarkRecord {
        EarmarkRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            key: EarmarkKey {
                chain,
                tx_hash: keccak256(idx.to_be_bytes()),
                log_index: idx,
                leg: 0,
                part: 0,
            },
            policy: "compound".into(),
            policy_id: PolicyId(B256::repeat_byte(0x01)),
            source: "position.vault".parse().expect("valid address"),
            origin: HOLDER,
            origin_assets: vec![asset],
            asset,
            received: 120,
            leg: 0,
            kind: EarmarkKind::Harvest,
            locked_to: None,
            reserved: None,
            spent: Vec::new(),
            state: EarmarkState::Spendable,
            block: PLAN_BLOCK,
            block_hash: keccak256(PLAN_BLOCK.to_be_bytes()),
            timestamp: 1_764_000_000,
        }
    }

    fn synth_chain_observation(
        chain: Chain,
        balances: BTreeMap<(Address, AssetId), Observed<U256>>,
    ) -> ChainObservation {
        ChainObservation {
            block: synth_block(chain, PLAN_BLOCK),
            base_fee_per_gas: 0,
            priority_fee_per_gas: 0,
            accounts: BTreeMap::new(),
            balances,
            allowances: BTreeMap::new(),
            nft_approvals: BTreeMap::new(),
            resources: BTreeMap::new(),
            prices: BTreeMap::new(),
            code: BTreeMap::new(),
            nft_custody: BTreeMap::new(),
            outflows: BTreeMap::new(),
            chain_rules: ChainRulesProbe::default(),
        }
    }

    fn build_workload(
        count: u32,
        unread_extra: u32,
    ) -> (
        ObservedState,
        ReservePolicy,
        Vec<InventoryHold>,
        Vec<EarmarkRecord>,
    ) {
        let mut base_balances = BTreeMap::new();
        let mut eth_balances = BTreeMap::new();
        let mut reserves = BTreeMap::new();
        let mut holds = Vec::new();
        let mut earmarks = Vec::new();

        for i in 0..count {
            let chain = if i % 2 == 0 {
                Chain::Base
            } else {
                Chain::EthereumMainnet
            };
            let asset = synth_asset(chain, i.saturating_add(1));
            let key = inventory_key(chain, HOLDER, asset);
            let bal = if i % 17 == 0 {
                Observed::Unavailable(UnavailableReason::RpcTimeout)
            } else {
                Observed::Known(U256::from(
                    u64::from(i).saturating_mul(1000).saturating_add(500),
                ))
            };
            if chain == Chain::Base {
                base_balances.insert((HOLDER, asset), bal);
            } else {
                eth_balances.insert((HOLDER, asset), bal);
            }
            if i % 3 == 0 {
                reserves.insert(key, U256::from(u64::from(i).saturating_add(10)));
            }
            if i % 4 == 0 {
                holds.push(InventoryHold::InFlight {
                    executable: ExecutableId(keccak256(i.to_be_bytes())),
                    key,
                    amount: U256::from(75_u64),
                    broadcast_block: PLAN_BLOCK,
                });
            }
            if i % 5 == 0 {
                earmarks.push(synth_earmark(chain, asset, i));
            }
        }

        // Unread claimed keys (present in claims only, absent from observed balances).
        for j in 0..unread_extra {
            let idx = count.saturating_add(j).saturating_add(100);
            let asset = synth_asset(Chain::Base, idx);
            let key = inventory_key(Chain::Base, HOLDER, asset);
            reserves.insert(key, U256::from(25_u64));
            holds.push(InventoryHold::ActiveRun {
                run: RunId(keccak256(idx.to_be_bytes())),
                key,
                amount: U256::from(50_u64),
            });
        }

        let observed = ObservedState {
            chains: BTreeMap::from([
                (
                    Chain::EthereumMainnet,
                    synth_chain_observation(Chain::EthereumMainnet, eth_balances),
                ),
                (
                    Chain::Base,
                    synth_chain_observation(Chain::Base, base_balances),
                ),
            ]),
        };

        (observed, ReservePolicy { reserves }, holds, earmarks)
    }

    #[test]
    fn compute_inventory_matches_reference_across_normal_boundary_and_stress() {
        for (observed_count, unread_extra) in [(20, 4), (60, 4), (61, 4), (5_000, 250)] {
            let (observed, reserves, holds, earmarks) =
                build_workload(observed_count, unread_extra);
            let holder_earmarks = HolderEarmarks {
                holder: HOLDER,
                records: &earmarks,
            };
            let actual = compute_inventory(&observed, &reserves, &holds, holder_earmarks);
            let expected =
                reference_compute_inventory(&observed, &reserves, &holds, holder_earmarks);
            assert_eq!(
                actual, expected,
                "inventory mismatch for observed={observed_count} unread={unread_extra}"
            );
            let actual_digest = keccak256(serde_json::to_vec(&actual).expect("serialize actual"));
            let expected_digest =
                keccak256(serde_json::to_vec(&expected).expect("serialize expected"));
            assert_eq!(actual_digest, expected_digest);
        }
    }

    fn synth_sealed(asset: AssetId, id: ExecutableId, step: u16, amount: u64) -> SealedExecutable {
        SealedExecutable {
            id,
            step,
            chain: Chain::Base,
            envelope: Envelope::Eoa(EoaTx {
                from: HOLDER,
                nonce: u64::from(step),
                to: HOLDER,
                value: U256::ZERO,
                data: Bytes::new(),
            }),
            bounds: vec![StepBound {
                bound: BoundKind::MaxSpent {
                    asset,
                    amount: U256::from(amount),
                },
                mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::NoDeadlineArg),
            }],
            code_pins: Vec::new(),
            gas_ceiling: 100_000,
            deadline: 1_764_000_600,
            verify: Vec::new(),
            intents: Vec::new(),
        }
    }

    fn synth_apply_run(
        run: RunId,
        executables: Vec<SealedExecutable>,
        state: RunState,
    ) -> ApplyRun {
        let intent = IntentId(B256::repeat_byte(0x1d));
        ApplyRun {
            schema_version: RECORD_SCHEMA_VERSION,
            run,
            intent,
            artifact: PlanArtifact {
                schema: PLAN_ARTIFACT_SCHEMA.into(),
                intent_id: intent,
                workspace: "test".into(),
                desired_digest: B256::ZERO,
                mandate_hash: B256::ZERO,
                providers: Vec::new(),
                account: AccountStack::Eoa(EoaAccount {
                    address: HOLDER,
                    code: EoaCode::Empty,
                }),
                blocks: BTreeMap::from([(Chain::Base, synth_block(Chain::Base, PLAN_BLOCK))]),
                inputs_digest: B256::ZERO,
                intent_set: IntentSet {
                    intents: Vec::new(),
                    buckets: Vec::new(),
                    spend_ceilings: BTreeMap::new(),
                },
                intents: Vec::new(),
                next_round: Vec::new(),
                approval: PlanApproval {
                    intent_id: intent,
                    executables: executables
                        .iter()
                        .map(|s| ApprovedExecutable {
                            id: s.id,
                            gas_ceiling: s.gas_ceiling,
                        })
                        .collect(),
                    fee_ceilings: BTreeMap::new(),
                    cancel_fee_ceilings: BTreeMap::new(),
                    expires_at_unix: 1_764_000_600,
                    digest: run,
                },
                executables,
                simulation: Vec::new(),
            },
            next_step: 0,
            state,
            started_at_unix: 1_764_000_000,
        }
    }

    fn synth_pending(
        asset: AssetId,
        run: RunId,
        executable: ExecutableId,
        state: PendingState,
    ) -> PendingRecord {
        PendingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            executable,
            run,
            intent: IntentId(B256::repeat_byte(0x1d)),
            step: 0,
            chain: Chain::Base,
            holder: HOLDER,
            kind: PendingKind::Approval,
            rules: ReceiptRules::default(),
            spends: vec![(asset, U256::from(250_u64))],
            state,
        }
    }

    #[test]
    fn derive_holds_matches_reference_with_and_without_open_runs() {
        let asset = synth_asset(Chain::Base, 1);
        let run_closed = RunId(B256::repeat_byte(0x10));
        let run_open = RunId(B256::repeat_byte(0x20));
        let exec0 = ExecutableId(B256::repeat_byte(0x01));
        let exec1 = ExecutableId(B256::repeat_byte(0x02));
        let exec2 = ExecutableId(B256::repeat_byte(0x03));
        let (observed, _, _, _) = build_workload(2, 0);

        // Case 1: no open runs (skips `written: HashSet` allocation).
        let closed_only = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending: vec![
                synth_pending(
                    asset,
                    run_closed,
                    exec0,
                    PendingState::Broadcast {
                        tx_hash: B256::repeat_byte(0x99),
                        nonce: 1,
                    },
                ),
                synth_pending(asset, run_closed, exec1, PendingState::Abandoned),
            ],
            runs: vec![synth_apply_run(
                run_closed,
                vec![synth_sealed(asset, exec0, 0, 100)],
                RunState::Finished,
            )],
        };
        assert_eq!(
            derive_holds(&closed_only, &observed),
            reference_derive_holds(&closed_only, &observed)
        );

        // Case 2: mixed open + closed runs with abandoned + written pending records.
        let with_open = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending: vec![
                synth_pending(
                    asset,
                    run_open,
                    exec0,
                    PendingState::Written {
                        signed_tx_hash: None,
                    },
                ),
                synth_pending(asset, run_open, exec1, PendingState::Abandoned),
            ],
            runs: vec![
                synth_apply_run(
                    run_closed,
                    vec![synth_sealed(asset, exec0, 0, 100)],
                    RunState::Finished,
                ),
                synth_apply_run(
                    run_open,
                    vec![
                        synth_sealed(asset, exec0, 0, 100),
                        synth_sealed(asset, exec1, 1, 200),
                        synth_sealed(asset, exec2, 2, 300),
                    ],
                    RunState::Active,
                ),
            ],
        };
        assert_eq!(
            derive_holds(&with_open, &observed),
            reference_derive_holds(&with_open, &observed)
        );
    }

    fn assert_derive_holds_parity(
        label: &str,
        records: &StateSnapshot,
        observed: &ObservedState,
    ) -> Vec<InventoryHold> {
        let actual = derive_holds(records, observed);
        let expected = reference_derive_holds(records, observed);
        assert_eq!(actual, expected, "holds mismatch for {label}");
        let actual_digest = keccak256(serde_json::to_vec(&actual).expect("serialize actual"));
        let expected_digest = keccak256(serde_json::to_vec(&expected).expect("serialize expected"));
        assert_eq!(
            actual_digest, expected_digest,
            "keccak256 digest mismatch for {label}"
        );
        actual
    }

    fn synth_apply_run_at_block(
        run: RunId,
        executables: Vec<SealedExecutable>,
        state: RunState,
        plan_block: u64,
    ) -> ApplyRun {
        let mut apply_run = synth_apply_run(run, executables, state);
        apply_run.artifact.blocks =
            BTreeMap::from([(Chain::Base, synth_block(Chain::Base, plan_block))]);
        apply_run
    }

    fn build_settled_history(
        settled_runs: u32,
        asset: AssetId,
    ) -> (Vec<ApplyRun>, Vec<PendingRecord>) {
        let mut runs = Vec::with_capacity(usize::try_from(settled_runs).expect("fits usize"));
        let mut pending = Vec::with_capacity(usize::try_from(settled_runs).expect("fits usize"));
        for i in 0..settled_runs {
            let run_id = RunId(keccak256([b"run".as_slice(), &i.to_be_bytes()].concat()));
            let exec_id = ExecutableId(keccak256([b"exec".as_slice(), &i.to_be_bytes()].concat()));
            let block = PLAN_BLOCK.saturating_sub(u64::from(settled_runs.saturating_sub(i)));
            runs.push(synth_apply_run_at_block(
                run_id,
                vec![synth_sealed(asset, exec_id, 0, 100)],
                RunState::Finished,
                block,
            ));
            pending.push(synth_pending(
                asset,
                run_id,
                exec_id,
                PendingState::Settled { block },
            ));
        }
        (runs, pending)
    }

    #[test]
    fn derive_holds_parity_idle_normal_and_stress_open() {
        let asset = synth_asset(Chain::Base, 1);
        let (observed, _, _, _) = build_workload(4, 0);

        // 1. Idle: 1,000 settled runs + 0 open runs -> 0 holds.
        let (runs_idle, pending_idle) = build_settled_history(1_000, asset);
        let idle = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending: pending_idle,
            runs: runs_idle,
        };
        let idle_holds = assert_derive_holds_parity("idle_1000_settled_0_open", &idle, &observed);
        assert!(
            idle_holds.is_empty(),
            "idle snapshot must produce zero holds"
        );

        // 2. Normal: 20 runs (19 finished + 1 open with 1 written/broadcast + 1 unwritten).
        let (mut runs_norm, mut pending_norm) = build_settled_history(19, asset);
        let open_run = RunId(B256::repeat_byte(0xa1));
        let open_exec0 = ExecutableId(B256::repeat_byte(0xb1));
        let open_exec1 = ExecutableId(B256::repeat_byte(0xb2));
        runs_norm.push(synth_apply_run_at_block(
            open_run,
            vec![
                synth_sealed(asset, open_exec0, 0, 111),
                synth_sealed(asset, open_exec1, 1, 222),
            ],
            RunState::Active,
            PLAN_BLOCK.saturating_add(5),
        ));
        pending_norm.push(synth_pending(
            asset,
            open_run,
            open_exec0,
            PendingState::Broadcast {
                tx_hash: B256::repeat_byte(0xc1),
                nonce: 7,
            },
        ));
        let normal = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending: pending_norm,
            runs: runs_norm,
        };
        let normal_holds = assert_derive_holds_parity("normal_20runs_1open", &normal, &observed);
        assert_eq!(
            normal_holds.len(),
            2,
            "expected 1 InFlight + 1 ActiveRun hold"
        );

        // 3. Stress open: 1,000 settled + 2 open runs (1 with Included above pinned, 1 with
        //    Exported + Abandoned + unwritten execs).
        let (mut runs_stress, mut pending_stress) = build_settled_history(1_000, asset);
        for open_idx in 0_u8..2 {
            let run_id = RunId(B256::repeat_byte(0xd0_u8.saturating_add(open_idx)));
            let offset = open_idx.saturating_mul(4);
            let e0 = ExecutableId(B256::repeat_byte(0xe0_u8.saturating_add(offset)));
            let e1 = ExecutableId(B256::repeat_byte(0xe1_u8.saturating_add(offset)));
            let e2 = ExecutableId(B256::repeat_byte(0xe2_u8.saturating_add(offset)));
            runs_stress.push(synth_apply_run_at_block(
                run_id,
                vec![
                    synth_sealed(asset, e0, 0, 300),
                    synth_sealed(asset, e1, 1, 400),
                    synth_sealed(asset, e2, 2, 500),
                ],
                RunState::Active,
                PLAN_BLOCK.saturating_add(u64::from(open_idx).saturating_add(10)),
            ));
            pending_stress.push(synth_pending(
                asset,
                run_id,
                e0,
                if open_idx == 0 {
                    PendingState::Included {
                        tx_hash: B256::repeat_byte(0xf1),
                        block: PLAN_BLOCK.saturating_add(1),
                        block_hash: keccak256(b"above-pinned"),
                        success: true,
                    }
                } else {
                    PendingState::Broadcast {
                        tx_hash: B256::repeat_byte(0xf2),
                        nonce: 42,
                    }
                },
            ));
            pending_stress.push(synth_pending(asset, run_id, e1, PendingState::Abandoned));
        }
        let stress_open = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending: pending_stress,
            runs: runs_stress,
        };
        let stress_holds =
            assert_derive_holds_parity("stress_1000settled_2open", &stress_open, &observed);
        assert_eq!(
            stress_holds.len(),
            6,
            "expected 2 InFlight + 4 ActiveRun holds"
        );
    }

    #[test]
    fn derive_holds_parity_spill_over_16_open_executables_and_early_exit() {
        let asset = synth_asset(Chain::Base, 1);
        let (observed, _, _, _) = build_workload(2, 0);
        let (mut runs, mut pending) = build_settled_history(40, asset);

        // 24 unique open executables (> STACK_OPEN_EXEC_CAP = 16) across 2 open runs, forcing
        // the HashSet spill path.
        let mut all_open_execs = Vec::new();
        for run_idx in 0_u8..2 {
            let run_id = RunId(B256::repeat_byte(0x70_u8.saturating_add(run_idx)));
            let mut execs = Vec::new();
            for step in 0_u16..12 {
                let raw_idx = u32::from(run_idx)
                    .saturating_mul(12)
                    .saturating_add(u32::from(step));
                let exec_id = ExecutableId(keccak256(
                    [b"spill".as_slice(), &raw_idx.to_be_bytes()].concat(),
                ));
                execs.push(synth_sealed(
                    asset,
                    exec_id,
                    step,
                    1_000_u64.saturating_add(u64::from(raw_idx)),
                ));
                all_open_execs.push((run_id, exec_id));
            }
            runs.push(synth_apply_run_at_block(
                run_id,
                execs,
                RunState::Active,
                PLAN_BLOCK.saturating_add(u64::from(run_idx).saturating_add(1)),
            ));
        }

        // Half written (mix of Written/Broadcast/Settled/Exported), 2 abandoned, rest unwritten.
        for (idx, &(run_id, exec_id)) in all_open_execs.iter().enumerate() {
            let state = match idx {
                0..=5 => PendingState::Broadcast {
                    tx_hash: keccak256(idx.to_be_bytes()),
                    nonce: u64::try_from(idx).expect("fits u64"),
                },
                6..=9 => PendingState::Settled { block: PLAN_BLOCK },
                10..=11 => PendingState::Abandoned,
                _ => continue,
            };
            pending.push(synth_pending(asset, run_id, exec_id, state));
        }

        let partial_spill = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending: pending.clone(),
            runs: runs.clone(),
        };
        let holds_partial =
            assert_derive_holds_parity("spill_24_open_partial", &partial_spill, &observed);
        // 6 Broadcast InFlight + (24 - 10 non-abandoned) = 14 ActiveRun = 20 total.
        assert_eq!(
            holds_partial.len(),
            20,
            "expected 6 InFlight + 14 ActiveRun holds"
        );

        // Now mark all remaining 14 open executables as Settled to exercise spilled early exit
        // (`unwritten.is_empty()`).
        for &(run_id, exec_id) in all_open_execs.iter().skip(10) {
            pending.push(synth_pending(
                asset,
                run_id,
                exec_id,
                PendingState::Settled { block: PLAN_BLOCK },
            ));
        }
        let all_written_spill = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending,
            runs,
        };
        let holds_all_written = assert_derive_holds_parity(
            "spill_24_open_all_written_early_exit",
            &all_written_spill,
            &observed,
        );
        assert_eq!(
            holds_all_written.len(),
            6,
            "all ActiveRun holds must vanish once written"
        );
    }

    #[test]
    fn derive_holds_parity_duplicate_run_id_first_match_precedence() {
        let asset = synth_asset(Chain::Base, 1);
        let (observed, _, _, _) = build_workload(2, 0);

        // Seed 40 finished runs (> LINEAR_RUN_SCAN_LEN = 32) so both the linear scan (first 4
        // lookups) and the lazily built HashMap (lookup 5+) are exercised on duplicate RunIds.
        let (mut runs, mut pending) = build_settled_history(40, asset);

        let dup_run_a = RunId(B256::repeat_byte(0x55));
        let dup_run_b = RunId(B256::repeat_byte(0x66));

        // First occurrence of `dup_run_a` has plan block 111; second has plan block 999.
        // First-match (`or_insert`) precedence MUST pick 111.
        runs.push(synth_apply_run_at_block(
            dup_run_a,
            Vec::new(),
            RunState::Finished,
            111,
        ));
        runs.push(synth_apply_run_at_block(
            dup_run_a,
            Vec::new(),
            RunState::Finished,
            999,
        ));

        // First occurrence of `dup_run_b` lacks Chain::Base block; second has plan block 777.
        // First-match precedence MUST select the first run and therefore yield plan_block = 0.
        let mut missing_chain_run =
            synth_apply_run_at_block(dup_run_b, Vec::new(), RunState::Finished, 555);
        missing_chain_run.artifact.blocks.clear();
        runs.push(missing_chain_run);
        runs.push(synth_apply_run_at_block(
            dup_run_b,
            Vec::new(),
            RunState::Finished,
            777,
        ));

        // Push 8 live pending records (crossing LINEAR_RUN_LOOKUP_LIMIT = 4) referencing both
        // duplicate RunIds.
        for idx in 0_u8..8 {
            let run_id = if idx % 2 == 0 { dup_run_a } else { dup_run_b };
            let exec_id = ExecutableId(B256::repeat_byte(0x80_u8.saturating_add(idx)));
            pending.push(synth_pending(
                asset,
                run_id,
                exec_id,
                PendingState::Written {
                    signed_tx_hash: None,
                },
            ));
        }

        let snapshot = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending,
            runs,
        };
        let holds = assert_derive_holds_parity("duplicate_run_id_precedence", &snapshot, &observed);
        assert_eq!(holds.len(), 8, "expected 8 InFlight holds");
        for (i, hold) in holds.iter().enumerate() {
            let expected_block = if i % 2 == 0 { 111 } else { 0 };
            let actual_block = match *hold {
                InventoryHold::InFlight {
                    broadcast_block, ..
                } => Some(broadcast_block),
                InventoryHold::ActiveRun { .. } | InventoryHold::OutstandingSafeTx { .. } => None,
            };
            assert_eq!(
                actual_block,
                Some(expected_block),
                "duplicate RunId first-match precedence mismatch at index {i}"
            );
        }
    }

    #[test]
    fn derive_holds_parity_empty_spends_and_included_boundary() {
        let asset = synth_asset(Chain::Base, 1);
        let (observed, _, _, _) = build_workload(2, 0);
        let run_id = RunId(B256::repeat_byte(0x55));
        let runs = vec![synth_apply_run_at_block(
            run_id,
            Vec::new(),
            RunState::Finished,
            111,
        )];
        let mut pending = Vec::new();

        // Live InFlight records with empty `spends` across every live state must produce 0 holds.
        let empty_states = [
            PendingState::Written {
                signed_tx_hash: None,
            },
            PendingState::Broadcast {
                tx_hash: B256::repeat_byte(0xaa),
                nonce: 9,
            },
            PendingState::Exported {
                nonce: hpm_execution_ir::model::ExportNonce::Eoa(3),
                exported_at_block: PLAN_BLOCK,
            },
            PendingState::Included {
                tx_hash: B256::repeat_byte(0xbb),
                block: PLAN_BLOCK.saturating_add(10),
                block_hash: keccak256(b"empty-spends-included"),
                success: true,
            },
        ];
        for (idx, state) in empty_states.into_iter().enumerate() {
            let mut rec = synth_pending(
                asset,
                run_id,
                ExecutableId(keccak256(
                    [b"empty".as_slice(), &idx.to_be_bytes()].concat(),
                )),
                state,
            );
            rec.spends.clear();
            pending.push(rec);
        }

        // Included at exact pinned block: matching hash is reflected (0 holds), mismatched hash
        // is unreflected (1 hold at plan block 111).
        pending.push(synth_pending(
            asset,
            run_id,
            ExecutableId(B256::repeat_byte(0x91)),
            PendingState::Included {
                tx_hash: B256::repeat_byte(0x91),
                block: PLAN_BLOCK,
                block_hash: keccak256(PLAN_BLOCK.to_be_bytes()),
                success: true,
            },
        ));
        pending.push(synth_pending(
            asset,
            run_id,
            ExecutableId(B256::repeat_byte(0x92)),
            PendingState::Included {
                tx_hash: B256::repeat_byte(0x92),
                block: PLAN_BLOCK,
                block_hash: keccak256(b"reorged-hash"),
                success: true,
            },
        ));

        let snapshot = StateSnapshot {
            bindings: BTreeMap::new(),
            earmarks: Vec::new(),
            pending,
            runs,
        };
        let holds =
            assert_derive_holds_parity("empty_spends_and_included_boundary", &snapshot, &observed);
        assert_eq!(
            holds.len(),
            1,
            "expected only the unreflected reorged Included hold"
        );
    }
}
