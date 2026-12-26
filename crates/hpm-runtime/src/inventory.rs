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

/// Entry-count threshold above which [`compute_inventory`] builds the output `BTreeMap` via bulk
/// `FromIterator` instead of sequential inserts, yielding densely packed leaves and fewer
/// allocations on large portfolios.
const BULK_BUILD_THRESHOLD: usize = 64;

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
    let has_open_runs = records.runs.iter().any(|run| is_open(&run.state));
    let written: HashSet<ExecutableId> = if has_open_runs {
        let mut set = HashSet::with_capacity(records.pending.len());
        for record in &records.pending {
            if record.state != PendingState::Abandoned {
                set.insert(record.executable);
            }
        }
        set
    } else {
        HashSet::new()
    };
    let runs_by_id: HashMap<RunId, &ApplyRun> = if records.pending.is_empty() {
        HashMap::new()
    } else {
        let mut index = HashMap::with_capacity(records.runs.len());
        for run in &records.runs {
            let _ = index.entry(run.run).or_insert(run);
        }
        index
    };
    let mut holds = Vec::with_capacity(records.pending.len());
    for record in &records.pending {
        holds.extend(in_flight(record, &runs_by_id, observed));
    }
    if has_open_runs {
        for run in &records.runs {
            if is_open(&run.state) {
                holds.extend(run_holds(run, &written));
            }
        }
    }
    holds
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
        let in_flight_holds = records
            .pending
            .iter()
            .flat_map(|record| in_flight(record, &runs_by_id, observed));
        let active_holds = records
            .runs
            .iter()
            .filter(|run| is_open(&run.state))
            .flat_map(|run| run_holds(run, &written));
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
}
