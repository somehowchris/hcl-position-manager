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

use alloy_primitives::{Address, U256};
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
    let in_flight = records
        .pending
        .iter()
        .flat_map(|record| in_flight(record, &runs_by_id, observed));
    let active = records
        .runs
        .iter()
        .filter(|run| is_open(&run.state))
        .flat_map(|run| run_holds(run, &written));
    in_flight.chain(active).collect()
}

/// The `InFlight` holds of one pending record.
fn in_flight<'a>(
    record: &'a PendingRecord,
    runs_by_id: &HashMap<RunId, &ApplyRun>,
    observed: &ObservedState,
) -> impl Iterator<Item = InventoryHold> + 'a {
    hold_block(record, runs_by_id, observed)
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
}

/// The block a live pending record holds inventory from, or `None` when it holds nothing: the
/// export block of an exported envelope, else the plan block of its run on its chain (the
/// earliest block it can have been sent at; `0` if the run is not in the snapshot).
fn hold_block(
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

/// The `ActiveRun` holds of an open run: the spend ceilings of its executables that have no
/// pending record.
fn run_holds<'a>(
    run: &'a ApplyRun,
    written: &'a HashSet<ExecutableId>,
) -> impl Iterator<Item = InventoryHold> + 'a {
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
