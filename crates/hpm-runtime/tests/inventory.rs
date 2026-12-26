//! Inventory suite (task 20.4; design §5.3.3).
//!
//! `free` never wraps; an `InFlight` hold stops counting once its transaction is included at or
//! below the observed block; `ActiveRun` holds are keyed by `RunId`; an overcommitted key
//! blocks only itself; and accounts that declare no gas reserve keep 0.002 ETH on Base and
//! 0.02 ETH on Ethereum.

#![expect(
    clippy::expect_used,
    reason = "integration tests assert loudly on fixture setup"
)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use hpm_domain::{
    AccountStack, AssetId, BlockRef, Chain, EarmarkKey, EoaAccount, EoaCode, ExecutableId,
    IntentId, PolicyId, RunId, UnavailableReason,
};
use hpm_execution_ir::model::{
    AccountDecl, ApplyRun, ApprovedExecutable, BoundKind, ChainObservation, ChainRulesProbe,
    EarmarkKind, EarmarkRecord, EarmarkState, EnforcementMode, Envelope, EoaTx, Free, IntentSet,
    InventoryHold, InventoryKey, Observed, ObservedState, PLAN_ARTIFACT_SCHEMA, PendingKind,
    PendingRecord, PendingState, PlanApproval, PlanArtifact, RECORD_SCHEMA_VERSION, ReceiptRules,
    Reserve, ReservePolicy, RunState, SealedExecutable, SimOnlyReason, StateSnapshot, StepBound,
};
use hpm_runtime::inventory::{
    DEFAULT_GAS_RESERVE_BASE_WEI, DEFAULT_GAS_RESERVE_ETHEREUM_WEI, HolderEarmarks,
    compute_inventory, default_gas_reserve, derive_holds, reserve_policy,
};
use proptest::prelude::*;

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
const TOKEN: Address = address!("0x00000000000000000000000000000000000000a1");
const OTHER_TOKEN: Address = address!("0x00000000000000000000000000000000000000a2");
const PLAN_BLOCK: u64 = 64_184_800;

const fn usdc() -> AssetId {
    AssetId::erc20(Chain::Base, TOKEN)
}

const fn key(asset: AssetId) -> InventoryKey {
    InventoryKey {
        chain: asset.chain,
        account: HOLDER,
        asset,
    }
}

fn block(number: u64) -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number,
        hash: keccak256(number.to_be_bytes()),
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1_764_000_000,
    }
}

fn observed(number: u64, balances: &[(AssetId, Observed<U256>)]) -> ObservedState {
    let chain = ChainObservation {
        block: block(number),
        base_fee_per_gas: 0,
        priority_fee_per_gas: 0,
        accounts: BTreeMap::new(),
        balances: balances
            .iter()
            .map(|(asset, balance)| ((HOLDER, *asset), balance.clone()))
            .collect(),
        allowances: BTreeMap::new(),
        nft_approvals: BTreeMap::new(),
        resources: BTreeMap::new(),
        prices: BTreeMap::new(),
        code: BTreeMap::new(),
        nft_custody: BTreeMap::new(),
        outflows: BTreeMap::new(),
        chain_rules: ChainRulesProbe::default(),
    };
    ObservedState {
        chains: BTreeMap::from([(Chain::Base, chain)]),
    }
}

fn known(amount: u128) -> Observed<U256> {
    Observed::Known(U256::from(amount))
}

fn executable_id(run: RunId, step: u16) -> ExecutableId {
    ExecutableId(keccak256([run.0.as_slice(), &step.to_be_bytes()].concat()))
}

fn sealed(run: RunId, step: u16, ceiling: u128) -> SealedExecutable {
    SealedExecutable {
        id: executable_id(run, step),
        step,
        chain: Chain::Base,
        envelope: Envelope::Eoa(EoaTx {
            from: HOLDER,
            nonce: u64::from(step),
            to: TOKEN,
            value: U256::ZERO,
            data: Bytes::new(),
        }),
        bounds: vec![
            StepBound {
                bound: BoundKind::MaxSpent {
                    asset: usdc(),
                    amount: U256::from(ceiling),
                },
                mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::NoDeadlineArg),
            },
            StepBound {
                bound: BoundKind::Deadline {
                    unix: 1_764_000_600,
                },
                mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::NoDeadlineArg),
            },
        ],
        code_pins: Vec::new(),
        gas_ceiling: 200_000,
        deadline: 1_764_000_600,
        verify: Vec::new(),
        intents: Vec::new(),
    }
}

fn apply_run(run: RunId, ceilings: &[u128], state: RunState) -> ApplyRun {
    let executables: Vec<SealedExecutable> = ceilings
        .iter()
        .zip(0_u16..)
        .map(|(&ceiling, step)| sealed(run, step, ceiling))
        .collect();
    let intent = IntentId(B256::repeat_byte(0x1d));
    ApplyRun {
        schema_version: RECORD_SCHEMA_VERSION,
        run,
        intent,
        artifact: PlanArtifact {
            schema: PLAN_ARTIFACT_SCHEMA.into(),
            intent_id: intent,
            workspace: "inventory".into(),
            desired_digest: B256::ZERO,
            mandate_hash: B256::ZERO,
            providers: Vec::new(),
            account: AccountStack::Eoa(EoaAccount {
                address: HOLDER,
                code: EoaCode::Empty,
            }),
            blocks: BTreeMap::from([(Chain::Base, block(PLAN_BLOCK))]),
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
                    .map(|sealed| ApprovedExecutable {
                        id: sealed.id,
                        gas_ceiling: sealed.gas_ceiling,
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

fn pending(run: RunId, step: u16, amount: u128, state: PendingState) -> PendingRecord {
    PendingRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        executable: executable_id(run, step),
        run,
        intent: IntentId(B256::repeat_byte(0x1d)),
        step,
        chain: Chain::Base,
        holder: HOLDER,
        kind: PendingKind::Approval,
        rules: ReceiptRules::default(),
        spends: vec![(usdc(), U256::from(amount))],
        state,
    }
}

fn included(number: u64) -> PendingState {
    PendingState::Included {
        tx_hash: B256::repeat_byte(0x7c),
        block: number,
        block_hash: keccak256(number.to_be_bytes()),
        success: true,
    }
}

fn earmark(received: u128, reserved: Option<u128>, state: EarmarkState) -> EarmarkRecord {
    EarmarkRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        key: EarmarkKey {
            chain: Chain::Base,
            tx_hash: B256::repeat_byte(0x7d),
            log_index: 1,
            leg: 0,
            part: 0,
        },
        policy: "compound".into(),
        policy_id: PolicyId(B256::repeat_byte(0x01)),
        source: "position.vault".parse().expect("address"),
        origin: TOKEN,
        origin_assets: vec![usdc()],
        asset: usdc(),
        received,
        leg: 0,
        kind: EarmarkKind::Harvest,
        locked_to: None,
        reserved: reserved.map(|amount| (RunId(B256::repeat_byte(0xa1)), amount)),
        spent: Vec::new(),
        state,
        block: PLAN_BLOCK,
        block_hash: keccak256(PLAN_BLOCK.to_be_bytes()),
        timestamp: 1_764_000_000,
    }
}

const fn no_earmarks() -> HolderEarmarks<'static> {
    HolderEarmarks {
        holder: HOLDER,
        records: &[],
    }
}

fn reserves(entries: &[(AssetId, U256)]) -> ReservePolicy {
    ReservePolicy {
        reserves: entries
            .iter()
            .map(|&(asset, amount)| (key(asset), amount))
            .collect(),
    }
}

const fn hold(amount: U256) -> InventoryHold {
    InventoryHold::ActiveRun {
        run: RunId(B256::repeat_byte(0xa1)),
        key: key(usdc()),
        amount,
    }
}

fn u256() -> impl Strategy<Value = U256> {
    prop_oneof![
        any::<u128>().prop_map(U256::from),
        any::<[u8; 32]>().prop_map(U256::from_be_bytes),
        Just(U256::MAX),
        Just(U256::ZERO),
    ]
}

proptest! {
    #[test]
    fn inventory_free_never_wraps(
        balance in u256(),
        reserved in u256(),
        held in prop::collection::vec(u256(), 0..4),
        received in any::<u128>(),
    ) {
        let records = [earmark(received, None, EarmarkState::Spendable)];
        let holds: Vec<InventoryHold> = held.iter().copied().map(hold).collect();
        let inventory = compute_inventory(
            &observed(PLAN_BLOCK, &[(usdc(), Observed::Known(balance))]),
            &reserves(&[(usdc(), reserved)]),
            &holds,
            HolderEarmarks { holder: HOLDER, records: &records },
        );
        let entry = inventory.get(&key(usdc())).expect("the key has an entry");
        let claims = [reserved, entry.held(), U256::from(received)]
            .into_iter()
            .try_fold(U256::ZERO, U256::checked_add);
        match (*entry.free(), claims) {
            (Free::Available(free), Some(claims)) => {
                prop_assert_eq!(free.checked_add(claims), Some(balance));
            }
            (Free::Overcommitted { deficit }, Some(claims)) => {
                prop_assert!(claims > balance);
                prop_assert_eq!(deficit, claims - balance);
            }
            (Free::Overcommitted { deficit }, None) => prop_assert_eq!(deficit, U256::MAX),
            (free @ (Free::Available(_) | Free::Unavailable), claims) => {
                return Err(TestCaseError::fail(format!("{free:?} for claims {claims:?}")));
            }
        }
        let held_sum = held.iter().try_fold(U256::ZERO, |sum, amount| sum.checked_add(*amount));
        prop_assert_eq!(entry.held(), held_sum.unwrap_or(U256::MAX));
    }

    #[test]
    fn inventory_in_flight_hold_counts_until_included_at_or_below_the_observed_block(
        included_at in PLAN_BLOCK..PLAN_BLOCK + 20,
        observed_at in PLAN_BLOCK..PLAN_BLOCK + 20,
    ) {
        let run = RunId(B256::repeat_byte(0xa1));
        let records = StateSnapshot {
            pending: vec![pending(run, 0, 500, included(included_at))],
            ..StateSnapshot::default()
        };
        let holds = derive_holds(&records, &observed(observed_at, &[]));
        prop_assert_eq!(holds.is_empty(), included_at <= observed_at);
    }
}

#[test]
fn inventory_in_flight_holds_follow_the_pending_state() {
    let run = RunId(B256::repeat_byte(0xa1));
    let at = |state: PendingState| {
        let records = StateSnapshot {
            pending: vec![pending(run, 0, 500, state)],
            runs: vec![apply_run(run, &[500], RunState::Active)],
            ..StateSnapshot::default()
        };
        derive_holds(&records, &observed(PLAN_BLOCK + 5, &[]))
    };
    let in_flight = |broadcast_block| {
        vec![InventoryHold::InFlight {
            executable: executable_id(run, 0),
            key: key(usdc()),
            amount: U256::from(500_u32),
            broadcast_block,
        }]
    };
    let written = PendingState::Written {
        signed_tx_hash: Some(B256::repeat_byte(0x7c)),
    };
    assert_eq!(at(written), in_flight(PLAN_BLOCK));
    let sent = PendingState::Broadcast {
        tx_hash: B256::repeat_byte(0x7c),
        nonce: 0,
    };
    assert_eq!(at(sent), in_flight(PLAN_BLOCK));
    let exported = PendingState::Exported {
        nonce: hpm_execution_ir::model::ExportNonce::Eoa(0),
        exported_at_block: PLAN_BLOCK + 2,
    };
    assert_eq!(at(exported), in_flight(PLAN_BLOCK + 2));
    assert_eq!(at(included(PLAN_BLOCK + 6)), in_flight(PLAN_BLOCK));
    assert_eq!(
        at(included(PLAN_BLOCK + 5)),
        Vec::new(),
        "the balance reflects it"
    );
    // Same-height fork reorg: block number equals the pinned observation, but block_hash differs,
    // so the observed balance does NOT reflect this transaction and the InFlight hold MUST stay!
    let same_height_fork = PendingState::Included {
        tx_hash: B256::repeat_byte(0x7c),
        block: PLAN_BLOCK + 5,
        block_hash: B256::repeat_byte(0xff),
        success: true,
    };
    assert_eq!(
        at(same_height_fork),
        in_flight(PLAN_BLOCK),
        "same-height fork block_hash mismatch must retain InFlight hold"
    );
    assert_eq!(
        at(PendingState::Settled {
            block: PLAN_BLOCK + 3
        }),
        Vec::new()
    );
    let reverted = PendingState::Reverted {
        tx_hash: B256::ZERO,
        block: PLAN_BLOCK + 3,
    };
    assert_eq!(at(reverted), Vec::new());
    // An abandoned step runs again, so its run holds its spend ceiling instead.
    assert!(matches!(
        at(PendingState::Abandoned).as_slice(),
        [InventoryHold::ActiveRun { run: held, .. }] if *held == run
    ));
}

#[test]
fn inventory_active_run_holds_are_keyed_by_run_id() {
    let active = RunId(B256::repeat_byte(0xa1));
    let finished = RunId(B256::repeat_byte(0xa2));
    let records = StateSnapshot {
        pending: vec![pending(active, 0, 300, included(PLAN_BLOCK + 1))],
        runs: vec![
            apply_run(active, &[300, 400, 500], RunState::Active),
            apply_run(finished, &[900], RunState::Finished),
        ],
        ..StateSnapshot::default()
    };
    let holds = derive_holds(&records, &observed(PLAN_BLOCK + 1, &[]));
    let expected: Vec<InventoryHold> = [400_u32, 500]
        .into_iter()
        .map(|amount| InventoryHold::ActiveRun {
            run: active,
            key: key(usdc()),
            amount: U256::from(amount),
        })
        .collect();
    assert_eq!(
        holds, expected,
        "one hold per unwritten executable's MaxSpent, by run id"
    );
    let runs: BTreeSet<RunId> = holds
        .iter()
        .filter_map(|hold| match hold {
            InventoryHold::ActiveRun { run, .. } => Some(*run),
            InventoryHold::InFlight { .. } | InventoryHold::OutstandingSafeTx { .. } => None,
        })
        .collect();
    assert_eq!(runs, BTreeSet::from([active]));
    let inventory = compute_inventory(
        &observed(PLAN_BLOCK + 1, &[(usdc(), known(1_000))]),
        &ReservePolicy::default(),
        &holds,
        no_earmarks(),
    );
    assert_eq!(
        *inventory.get(&key(usdc())).expect("entry").free(),
        Free::Available(U256::from(100_u32))
    );
}

#[test]
fn inventory_overcommitment_blocks_only_its_key() {
    let other = AssetId::erc20(Chain::Base, OTHER_TOKEN);
    let records = [earmark(300, Some(100), EarmarkState::Spendable)];
    let inventory = compute_inventory(
        &observed(PLAN_BLOCK, &[(usdc(), known(250)), (other, known(80))]),
        &reserves(&[(other, U256::from(30_u32))]),
        &[hold(U256::from(60_u32))],
        HolderEarmarks {
            holder: HOLDER,
            records: &records,
        },
    );
    let overcommitted = inventory.get(&key(usdc())).expect("entry");
    // The earmark claims what it has left (300 − 100 reserved), the hold 60: 260 > 250.
    assert_eq!(overcommitted.earmarked(), U256::from(200_u32));
    assert_eq!(
        *overcommitted.free(),
        Free::Overcommitted {
            deficit: U256::from(10_u32)
        }
    );
    assert_eq!(
        *inventory.get(&key(other)).expect("entry").free(),
        Free::Available(U256::from(50_u32))
    );
    assert_eq!(inventory.len(), 2);
}

#[test]
fn inventory_claims_on_an_unread_balance_are_unavailable() {
    let native = AssetId::native(Chain::Base);
    let inventory = compute_inventory(
        &observed(
            PLAN_BLOCK,
            &[(
                usdc(),
                Observed::Unavailable(UnavailableReason::ViewCallReverted),
            )],
        ),
        &reserves(&[(native, U256::from(1_u8))]),
        &[],
        no_earmarks(),
    );
    assert_eq!(
        *inventory.get(&key(usdc())).expect("entry").free(),
        Free::Unavailable
    );
    let unread = inventory
        .get(&key(native))
        .expect("a claimed key has an entry");
    assert_eq!(*unread.free(), Free::Unavailable, "never zero");
    assert_eq!(unread.reserved(), U256::from(1_u8));
}

#[test]
fn inventory_spent_and_exhausted_earmarks_claim_what_they_have_left() {
    let exhausted = EarmarkRecord {
        spent: vec![hpm_execution_ir::model::EarmarkSpend {
            run: RunId(B256::repeat_byte(0xa1)),
            executable: ExecutableId(B256::repeat_byte(0x01)),
            amount: 40,
            tx_hash: B256::repeat_byte(0x7e),
            timestamp: 1_764_000_100,
            destination: hpm_execution_ir::model::SpendDestination::Released,
        }],
        ..earmark(40, None, EarmarkState::Exhausted)
    };
    let unsettled = EarmarkRecord {
        key: EarmarkKey {
            log_index: 2,
            ..exhausted.key
        },
        ..earmark(25, None, EarmarkState::Unsettled)
    };
    let records = [exhausted, unsettled];
    let inventory = compute_inventory(
        &observed(PLAN_BLOCK, &[(usdc(), known(100))]),
        &ReservePolicy::default(),
        &[],
        HolderEarmarks {
            holder: HOLDER,
            records: &records,
        },
    );
    assert_eq!(
        inventory.get(&key(usdc())).expect("entry").earmarked(),
        U256::from(25_u8)
    );
}

/// A Safe on Base that declares no reserves but, perhaps, a gas reserve.
fn safe_on_base(address: Address, gas_reserve_wei: Option<U256>) -> AccountDecl {
    AccountDecl::Safe {
        address,
        submitter: "default".into(),
        chains: BTreeSet::from([Chain::Base]),
        reserves: Vec::new(),
        gas_reserve_wei,
    }
}

#[test]
fn inventory_default_gas_reserves_are_0_002_eth_on_base_and_0_02_eth_on_ethereum() {
    assert_eq!(
        DEFAULT_GAS_RESERVE_BASE_WEI,
        U256::from(2_000_000_000_000_000_u64)
    );
    assert_eq!(
        DEFAULT_GAS_RESERVE_ETHEREUM_WEI,
        U256::from(20_000_000_000_000_000_u64)
    );
    assert_eq!(
        default_gas_reserve(Chain::Base),
        Some(DEFAULT_GAS_RESERVE_BASE_WEI)
    );
    assert_eq!(
        default_gas_reserve(Chain::EthereumMainnet),
        Some(DEFAULT_GAS_RESERVE_ETHEREUM_WEI)
    );

    let safe = address!("0x3333333333333333333333333333333333333333");
    let declared = address!("0x4444444444444444444444444444444444444444");
    let declared_safe = address!("0x5555555555555555555555555555555555555555");
    let accounts = BTreeMap::from([
        (
            "default".to_owned(),
            AccountDecl::Eoa {
                address: HOLDER,
                chains: BTreeSet::from([Chain::Base, Chain::EthereumMainnet]),
                reserves: vec![Reserve {
                    asset: usdc(),
                    amount: U256::from(5_u8),
                }],
                gas_reserve_wei: None,
            },
        ),
        (
            "declared".to_owned(),
            AccountDecl::Eoa {
                address: declared,
                chains: BTreeSet::from([Chain::Base]),
                reserves: vec![Reserve {
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(1_u8),
                }],
                gas_reserve_wei: Some(U256::from(7_u8)),
            },
        ),
        ("treasury".to_owned(), safe_on_base(safe, None)),
        (
            "vault".to_owned(),
            safe_on_base(declared_safe, Some(U256::from(9_u8))),
        ),
    ]);
    let policy = reserve_policy(&accounts);
    let native = |chain, account| InventoryKey {
        chain,
        account,
        asset: AssetId::native(chain),
    };
    let expected = BTreeMap::from([
        (native(Chain::Base, HOLDER), DEFAULT_GAS_RESERVE_BASE_WEI),
        (
            native(Chain::EthereumMainnet, HOLDER),
            DEFAULT_GAS_RESERVE_ETHEREUM_WEI,
        ),
        (key(usdc()), U256::from(5_u8)),
        (native(Chain::Base, declared), U256::from(8_u8)),
        (native(Chain::Base, safe), DEFAULT_GAS_RESERVE_BASE_WEI),
        (native(Chain::Base, declared_safe), U256::from(9_u8)),
    ]);
    assert_eq!(
        policy.reserves, expected,
        "every account, EOA or Safe, keeps its declared gas reserve or the chain's default"
    );

    let inventory = compute_inventory(
        &observed(
            PLAN_BLOCK,
            &[(
                AssetId::native(Chain::Base),
                Observed::Known(U256::from(3_000_000_000_000_000_u64)),
            )],
        ),
        &policy,
        &[],
        no_earmarks(),
    );
    assert_eq!(
        *inventory
            .get(&native(Chain::Base, HOLDER))
            .expect("entry")
            .free(),
        Free::Available(U256::from(1_000_000_000_000_000_u64))
    );
}

#[test]
fn derive_holds_resolves_plan_blocks_across_many_runs_and_pending_records() {
    let mut runs = Vec::with_capacity(64);
    let mut pending_records = Vec::with_capacity(64);
    for idx in 0_u8..64 {
        let id = RunId(B256::repeat_byte(idx.saturating_add(1)));
        let plan_block = PLAN_BLOCK.saturating_add(u64::from(idx).saturating_mul(10));
        let mut run = apply_run(
            id,
            &[1_000, 2_000],
            if idx == 63 {
                RunState::Active
            } else {
                RunState::Finished
            },
        );
        run.artifact.blocks.insert(Chain::Base, block(plan_block));
        runs.push(run);
        pending_records.push(pending(
            id,
            0,
            500,
            PendingState::Broadcast {
                tx_hash: B256::repeat_byte(idx.saturating_add(100)),
                nonce: u64::from(idx),
            },
        ));
    }
    let snapshot = StateSnapshot {
        bindings: BTreeMap::new(),
        pending: pending_records,
        earmarks: Vec::new(),
        runs,
    };
    let holds = derive_holds(&snapshot, &observed(PLAN_BLOCK, &[]));
    assert_eq!(
        holds.len(),
        65,
        "64 broadcast in-flight holds plus 1 unstarted step on the single open run"
    );
    for (idx, hold_item) in holds.iter().take(64).enumerate() {
        let expected_block = PLAN_BLOCK.saturating_add(
            u64::try_from(idx)
                .expect("index fits u64")
                .saturating_mul(10),
        );
        assert!(
            matches!(
                hold_item,
                InventoryHold::InFlight { broadcast_block, .. } if *broadcast_block == expected_block
            ),
            "pending hold {idx} must resolve its run's plan block {expected_block}"
        );
    }
    assert!(
        matches!(
            holds.last(),
            Some(InventoryHold::ActiveRun { run, amount, .. })
                if *run == RunId(B256::repeat_byte(64)) && *amount == U256::from(2_000_u32)
        ),
        "open run's unstarted step 1 must produce an ActiveRun hold"
    );
}
