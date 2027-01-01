//! State store suite (tasks 20.1, 20.2, 20.3 and 20.5; design §5.3.4, §8).
//!
//! - Tables and codec: key encodings sort as specified, a store or record of another schema
//!   version is `E8105`, and a second process gets `StateError::Locked`.
//! - Store and pending machine: every transition of §8.2 accepted and every other refused;
//!   `settle` writes everything in one transaction and repeats safely; runs, reservations and
//!   state-only operations.
//! - Recovery and invariants: `drop_reorged`, `unsettled_sources`, `mark_final` and
//!   `verify_invariants` (which runs `verify_round_conservation` on every earmark).
//! - Crash-order replays of §8.1: every prefix of a run's write order recovers to the state an
//!   uninterrupted run reaches.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert loudly on fixture setup and on a recovery that does not converge"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use hpm_domain::{
    AccountStack, AssetId, BlockRef, Bps, Chain, DiagCode, EarmarkKey, EoaAccount, EoaCode,
    ExecutableId, IntentId, PolicyId, ResourceAddress, ResourceTypeRef, RunId,
};
use hpm_execution_ir::model::{
    ApplyRun, BindingIdentity, BindingOrigin, BindingRecord, BoundKind, ChainObservation,
    ChainRulesProbe, CompiledPolicy, Destination, DistributionLeg, DropReason, EarmarkKind,
    EarmarkRecord, EarmarkSpend, EarmarkState, EnforcementMode, Envelope, EoaTx, ExportNonce,
    Finality, Free, IntentSet, InventoryKey, LegWeights, Management, Observed, ObservedState,
    PLAN_ARTIFACT_SCHEMA, PendingKind, PendingRecord, PendingState, PlanApproval, PlanArtifact,
    RECORD_SCHEMA_VERSION, ReceiptRules, ReleaseReason, ReservePolicy, RunState, SealedExecutable,
    SimOnlyReason, SpendDestination, StateOp, StepBound, Trigger, Unmatched,
};
use hpm_runtime::inventory::{HolderEarmarks, compute_inventory, derive_holds};
use hpm_runtime::state::codec::{
    SCHEMA_VERSION_KEY, binding_key, binding_prefix, earmark_key, pending_key, run_key,
    workspace_key,
};
use hpm_runtime::state::{
    ConservationBreach, PendingMove, PendingStateKind, PolicyRefusal, RecordRefusal, RunRefusal,
    SettleOutcome, ShowKey, StateError, StateStore, StoreItem, Table, pending_move, remaining,
};
use proptest::prelude::*;
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
const OTHER_HOLDER: Address = address!("0x2222222222222222222222222222222222222222");
const TOKEN: Address = address!("0x00000000000000000000000000000000000000a1");
const VAULT: Address = address!("0x00000000000000000000000000000000000000b2");
const PLAN_BLOCK: u64 = 64_184_800;
const PLAN_TIME: u64 = 1_764_000_000;
const LOCK_PROBE: &str = "HPM_STATE_STORE_LOCK_PROBE";

const RAW_META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const RAW_BINDINGS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("bindings");
const RAW_EARMARKS: TableDefinition<'_, &[u8; 48], &[u8]> = TableDefinition::new("earmarks");
const RAW_ACTIVE_EARMARKS: TableDefinition<'_, &[u8; 76], ()> =
    TableDefinition::new("idx_active_earmarks");

// --- Fixtures -----------------------------------------------------------------------------

/// A store in a fresh temporary directory.
struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("state.redb");
        Self { _dir: dir, path }
    }

    fn open(&self) -> StateStore {
        StateStore::open(&self.path).expect("store opens")
    }
}

const fn usdc() -> AssetId {
    AssetId::erc20(Chain::Base, TOKEN)
}

fn position(name: &str) -> ResourceAddress {
    format!("position.{name}").parse().expect("valid address")
}

const fn run_id(byte: u8) -> RunId {
    RunId(B256::repeat_byte(byte))
}

const fn intent() -> IntentId {
    IntentId(B256::repeat_byte(0x1d))
}

fn block(number: u64) -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number,
        hash: block_hash(number),
        parent_hash: block_hash(number.saturating_sub(1)),
        state_root: B256::repeat_byte(0x5e),
        timestamp: PLAN_TIME + (number - PLAN_BLOCK) * 2,
    }
}

fn block_hash(number: u64) -> B256 {
    keccak256(number.to_be_bytes())
}

fn tx_hash(run: RunId, step: u16) -> B256 {
    keccak256([run.0.as_slice(), b"tx", &step.to_be_bytes()].concat())
}

fn executable_id(run: RunId, step: u16) -> ExecutableId {
    ExecutableId(keccak256([run.0.as_slice(), &step.to_be_bytes()].concat()))
}

fn sealed(run: RunId, holder: Address, step: u16) -> SealedExecutable {
    SealedExecutable {
        id: executable_id(run, step),
        step,
        chain: Chain::Base,
        envelope: Envelope::Eoa(EoaTx {
            from: holder,
            nonce: nonce(step),
            to: VAULT,
            value: U256::ZERO,
            data: Bytes::new(),
        }),
        bounds: vec![StepBound {
            bound: BoundKind::MaxSpent {
                asset: usdc(),
                amount: U256::from(1_000_u32),
            },
            mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::NoDeadlineArg),
        }],
        code_pins: Vec::new(),
        gas_ceiling: 200_000,
        deadline: PLAN_TIME + 600,
        verify: Vec::new(),
        intents: Vec::new(),
    }
}

fn nonce(step: u16) -> u64 {
    7 + u64::from(step)
}

fn apply_run(run: RunId, holder: Address, steps: u16) -> ApplyRun {
    let executables: Vec<SealedExecutable> =
        (0..steps).map(|step| sealed(run, holder, step)).collect();
    let approved = executables
        .iter()
        .map(|sealed| hpm_execution_ir::model::ApprovedExecutable {
            id: sealed.id,
            gas_ceiling: sealed.gas_ceiling,
        })
        .collect();
    ApplyRun {
        schema_version: RECORD_SCHEMA_VERSION,
        run,
        intent: intent(),
        artifact: PlanArtifact {
            schema: PLAN_ARTIFACT_SCHEMA.into(),
            intent_id: intent(),
            workspace: "suite".into(),
            desired_digest: B256::repeat_byte(0xde),
            mandate_hash: B256::repeat_byte(0x3a),
            providers: Vec::new(),
            account: AccountStack::Eoa(EoaAccount {
                address: holder,
                code: EoaCode::Empty,
            }),
            blocks: BTreeMap::from([(Chain::Base, block(PLAN_BLOCK))]),
            inputs_digest: B256::repeat_byte(0x1a),
            intent_set: IntentSet {
                intents: Vec::new(),
                buckets: Vec::new(),
                spend_ceilings: BTreeMap::new(),
            },
            intents: Vec::new(),
            next_round: Vec::new(),
            executables,
            simulation: Vec::new(),
            approval: PlanApproval {
                intent_id: intent(),
                executables: approved,
                fee_ceilings: BTreeMap::new(),
                cancel_fee_ceilings: BTreeMap::new(),
                expires_at_unix: PLAN_TIME + 600,
                digest: run,
            },
        },
        next_step: 0,
        state: RunState::Active,
        started_at_unix: PLAN_TIME,
    }
}

fn pending(run: &ApplyRun, step: u16, kind: PendingKind, state: PendingState) -> PendingRecord {
    PendingRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        executable: executable_id(run.run, step),
        run: run.run,
        intent: run.intent,
        step,
        chain: Chain::Base,
        holder: run.artifact.account.holder(),
        kind,
        rules: ReceiptRules::default(),
        spends: vec![(usdc(), U256::from(1_000_u32))],
        state,
    }
}

fn written(run: RunId, step: u16) -> PendingState {
    PendingState::Written {
        signed_tx_hash: Some(tx_hash(run, step)),
    }
}

fn broadcast(run: RunId, step: u16) -> PendingState {
    PendingState::Broadcast {
        tx_hash: tx_hash(run, step),
        nonce: nonce(step),
    }
}

fn included(run: RunId, step: u16, number: u64) -> PendingState {
    PendingState::Included {
        tx_hash: tx_hash(run, step),
        block: number,
        block_hash: block_hash(number),
        success: true,
    }
}

/// The block step `step` of a run is included in.
fn step_number(step: u16) -> u64 {
    PLAN_BLOCK + 10 + u64::from(step) * 10
}

fn outcome(number: u64) -> SettleOutcome {
    SettleOutcome {
        block: number,
        block_hash: block_hash(number),
        timestamp: block(number).timestamp,
        binding: None,
        basis: None,
        earmarks: Vec::new(),
        spends: Vec::new(),
    }
}

fn type_ref() -> ResourceTypeRef {
    ResourceTypeRef {
        module_source: "protocols/example/provider.hcl".into(),
        module_sha256: B256::repeat_byte(0x01),
        resource: "vault_position".into(),
    }
}

fn binding(
    name: &str,
    holder: Address,
    origin: BindingOrigin,
    finality: Finality,
) -> BindingRecord {
    BindingRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        workspace: "suite".into(),
        address: position(name),
        type_ref: type_ref(),
        chain: Chain::Base,
        holder,
        identity: BindingIdentity::Derived {
            key_digest: B256::repeat_byte(0x44),
        },
        management: Management::Managed,
        origin,
        basis: None,
        last_intent: None,
        finality,
        updated_at_block: PLAN_BLOCK,
        operators: None,
    }
}

fn settled_at(number: u64) -> Finality {
    Finality::Settled {
        block: number,
        block_hash: block_hash(number),
    }
}

fn earmark_key_of(run: RunId, step: u16, log_index: u32, leg: u16) -> EarmarkKey {
    EarmarkKey {
        chain: Chain::Base,
        tx_hash: tx_hash(run, step),
        log_index,
        leg,
        part: 0,
    }
}

const fn policy_id(byte: u8) -> PolicyId {
    PolicyId(B256::repeat_byte(byte))
}

fn earmark(key: EarmarkKey, policy: &str, number: u64, received: u128) -> EarmarkRecord {
    EarmarkRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        key,
        policy: policy.into(),
        policy_id: policy_id(0x01),
        source: position("vault"),
        origin: VAULT,
        origin_assets: vec![usdc()],
        asset: usdc(),
        received,
        leg: key.leg,
        kind: EarmarkKind::Harvest,
        locked_to: None,
        reserved: None,
        spent: Vec::new(),
        state: EarmarkState::Spendable,
        block: number,
        block_hash: block_hash(number),
        timestamp: block(number).timestamp,
    }
}

fn spend(run: RunId, step: u16, number: u64, amount: u128) -> EarmarkSpend {
    EarmarkSpend {
        run,
        executable: executable_id(run, step),
        amount,
        tx_hash: tx_hash(run, step),
        timestamp: block(number).timestamp,
        destination: SpendDestination::Bucket(hpm_execution_ir::model::BucketDestination::Hold),
    }
}

fn policy(id: PolicyId, shares: &[u32]) -> CompiledPolicy {
    CompiledPolicy {
        id,
        name: "compound".into(),
        version: "2".into(),
        mandate: "default".into(),
        sources: vec![position("vault")],
        trigger: Trigger::ThresholdOptimal {
            max_fee_drag_bps: Bps::new(100).expect("bps"),
            min_interval_secs: 0,
        },
        legs: shares
            .iter()
            .zip(0_u16..)
            .map(|(&share, index)| DistributionLeg {
                index,
                share: Bps::new(share).expect("bps"),
                to: Destination::Hold,
                as_asset: Some(usdc()),
                weights: LegWeights::Equal,
                unmatched: Unmatched::Hold,
                min: None,
            })
            .collect(),
    }
}

/// Writes, sends and includes step `step` of `run` in block `number`, then settles `outcome`.
fn land(store: &StateStore, run: &ApplyRun, step: u16, kind: PendingKind, settle: &SettleOutcome) {
    let record = pending(run, step, kind, written(run.run, step));
    store.write_pending(&record).expect("pending written");
    store
        .mark_pending(record.executable, broadcast(run.run, step))
        .expect("broadcast");
    store
        .mark_pending(record.executable, included(run.run, step, settle.block))
        .expect("included");
    store.settle(record.executable, settle).expect("settled");
}

/// A finished one-step harvest run of `holder` that settles `earmarks` in block `number`.
fn harvest(
    store: &StateStore,
    run: RunId,
    holder: Address,
    number: u64,
    earmarks: Vec<EarmarkRecord>,
) -> ApplyRun {
    let record = apply_run(run, holder, 1);
    store.begin_run(&record).expect("run begins");
    let kind = PendingKind::Harvest {
        resources: vec![position("vault")],
    };
    land(
        store,
        &record,
        0,
        kind,
        &SettleOutcome {
            earmarks,
            ..outcome(number)
        },
    );
    store
        .advance_run(run, 1, RunState::Finished)
        .expect("run finishes");
    record
}

fn snapshot(store: &StateStore) -> hpm_execution_ir::model::StateSnapshot {
    store.snapshot(Chain::Base, HOLDER).expect("snapshot")
}

fn earmark_of(store: &StateStore, key: &EarmarkKey) -> EarmarkRecord {
    snapshot(store)
        .earmarks
        .into_iter()
        .find(|earmark| earmark.key == *key)
        .expect("earmark stored")
}

fn pending_state(store: &StateStore, exec: ExecutableId) -> PendingState {
    snapshot(store)
        .pending
        .into_iter()
        .find(|record| record.executable == exec)
        .expect("pending stored")
        .state
}

fn aborted() -> RunState {
    RunState::Aborted {
        code: DiagCode::E8102,
        reason: "a step reverted".into(),
    }
}

const fn swap() -> PendingKind {
    PendingKind::Swap {
        buckets: Vec::new(),
    }
}

/// `(earmarked, held, free)` of the holder's USDC on Base, with `balance` observed at block
/// `number`, from the store's snapshot.
fn usdc_inventory(store: &StateStore, number: u64, balance: u128) -> (U256, U256, Free) {
    let records = snapshot(store);
    let chain = ChainObservation {
        block: block(number),
        base_fee_per_gas: 0,
        priority_fee_per_gas: 0,
        accounts: BTreeMap::new(),
        balances: BTreeMap::from([((HOLDER, usdc()), Observed::Known(U256::from(balance)))]),
        allowances: BTreeMap::new(),
        nft_approvals: BTreeMap::new(),
        resources: BTreeMap::new(),
        prices: BTreeMap::new(),
        code: BTreeMap::new(),
        nft_custody: BTreeMap::new(),
        outflows: BTreeMap::new(),
        chain_rules: ChainRulesProbe::default(),
    };
    let observed = ObservedState {
        chains: BTreeMap::from([(Chain::Base, chain)]),
    };
    let inventory = compute_inventory(
        &observed,
        &ReservePolicy {
            reserves: BTreeMap::new(),
        },
        &derive_holds(&records, &observed),
        HolderEarmarks {
            holder: HOLDER,
            records: &records.earmarks,
        },
    );
    let entry = inventory
        .get(&InventoryKey {
            chain: Chain::Base,
            account: HOLDER,
            asset: usdc(),
        })
        .expect("usdc entry");
    (entry.earmarked(), entry.held(), *entry.free())
}

// --- 20.1 Tables and codec ----------------------------------------------------------------

fn chain_strategy() -> impl Strategy<Value = Chain> {
    prop::sample::select(Chain::ALL.to_vec())
}

fn address_strategy() -> impl Strategy<Value = ResourceAddress> {
    (
        "[a-z_][a-z0-9_]{0,6}",
        prop::option::of("[A-Za-z0-9_-]{1,8}"),
    )
        .prop_map(|(name, key)| {
            ResourceAddress::new(&name, key.as_deref()).expect("generated address is valid")
        })
}

fn holder_strategy() -> impl Strategy<Value = Address> {
    prop::sample::select(vec![HOLDER, OTHER_HOLDER, VAULT])
}

proptest! {
    #[test]
    fn state_store_binding_keys_sort_by_chain_id_holder_and_address(
        entries in prop::collection::vec((chain_strategy(), holder_strategy(), address_strategy()), 2..24),
    ) {
        let mut by_key = entries.clone();
        by_key.sort_by_key(|a| binding_key(a.0, a.1, &a.2));
        let mut by_fields = entries;
        by_fields.sort_by(|a, b| (a.0.chain_id().0, a.1, &a.2).cmp(&(b.0.chain_id().0, b.1, &b.2)));
        prop_assert_eq!(by_key, by_fields);
    }

    #[test]
    fn state_store_earmark_keys_sort_like_earmark_key(
        keys in prop::collection::vec(
            (chain_strategy(), any::<[u8; 32]>(), any::<u32>(), any::<u16>(), any::<u16>()),
            2..24,
        ),
    ) {
        let keys: Vec<EarmarkKey> = keys
            .into_iter()
            .map(|(chain, hash, log_index, leg, part)| EarmarkKey { chain, tx_hash: B256::from(hash), log_index, leg, part })
            .collect();
        let mut by_bytes = keys.clone();
        by_bytes.sort_by_key(earmark_key);
        let mut by_order = keys;
        by_order.sort();
        prop_assert_eq!(by_bytes, by_order);
    }

    #[test]
    fn state_store_runs_and_pending_records_sort_by_their_ids(
        ids in prop::collection::vec(any::<[u8; 32]>(), 2..24),
    ) {
        let runs: Vec<RunId> = ids.iter().map(|id| RunId(B256::from(*id))).collect();
        let mut by_bytes = runs.clone();
        by_bytes.sort_by_key(run_key);
        let mut by_id = runs;
        by_id.sort();
        prop_assert_eq!(by_bytes, by_id);
        let executables: Vec<ExecutableId> = ids.iter().map(|id| ExecutableId(B256::from(*id))).collect();
        let mut by_bytes = executables.clone();
        by_bytes.sort_by_key(pending_key);
        let mut by_id = executables;
        by_id.sort();
        prop_assert_eq!(by_bytes, by_id);
    }
}

#[test]
fn state_store_key_layouts_are_big_endian_and_fixed_width() {
    let address = position("vault");
    let key = binding_key(Chain::Base, HOLDER, &address);
    let mut expected = 8453_u64.to_be_bytes().to_vec();
    expected.extend_from_slice(HOLDER.as_slice());
    expected.extend_from_slice(b"position.vault");
    assert_eq!(key, expected);

    let earmark = EarmarkKey {
        chain: Chain::EthereumMainnet,
        tx_hash: B256::repeat_byte(0xab),
        log_index: 0x0102_0304,
        leg: 0x0506,
        part: 0x0708,
    };
    let mut expected = 1_u64.to_be_bytes().to_vec();
    expected.extend_from_slice(&[0xab; 32]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(earmark_key(&earmark).to_vec(), expected);
    assert_eq!(workspace_key("main"), "workspace:main");
    // Optimism (10) sorts before Base (8453) by chain id, although `Chain` declares it later.
    assert!(binding_key(Chain::Optimism, HOLDER, &address) < key);
}

#[test]
fn state_store_creates_five_tables_and_schema_version_one() {
    let fixture = Fixture::new();
    drop(fixture.open());
    let db = redb::Database::open(&fixture.path).expect("raw open");
    let txn = db.begin_read().expect("read");
    let mut names: Vec<String> = txn
        .list_tables()
        .expect("tables")
        .map(|table| table.name().to_owned())
        .collect();
    names.sort();
    let mut expected: Vec<String> = Table::ALL
        .iter()
        .map(|table| table.name().to_owned())
        .chain(Table::INDEX_NAMES.iter().map(|name| (*name).to_owned()))
        .collect();
    expected.sort();
    assert_eq!(names, expected);
    let meta = txn.open_table(RAW_META).expect("meta");
    let version = meta.get(SCHEMA_VERSION_KEY).expect("get").expect("version");
    assert_eq!(version.value(), b"1");
}

#[test]
fn state_store_with_another_schema_version_is_e8105() {
    let fixture = Fixture::new();
    drop(fixture.open());
    {
        let db = redb::Database::open(&fixture.path).expect("raw open");
        let txn = db.begin_write().expect("write");
        txn.open_table(RAW_META)
            .expect("meta")
            .insert(SCHEMA_VERSION_KEY, b"2".as_slice())
            .expect("insert");
        txn.commit().expect("commit");
    }
    let error = StateStore::open(&fixture.path).expect_err("another version is refused");
    assert!(matches!(
        error,
        StateError::VersionMismatch {
            item: StoreItem::Store,
            found: 2,
            expected: 1
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E8105);
}

#[test]
fn state_store_another_programs_redb_file_is_e8105() {
    const FOREIGN: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("settings");
    let fixture = Fixture::new();
    {
        let db = redb::Database::create(&fixture.path).expect("raw create");
        let txn = db.begin_write().expect("write");
        txn.open_table(FOREIGN)
            .expect("table")
            .insert("theme", b"dark".as_slice())
            .expect("insert");
        txn.commit().expect("commit");
    }
    let error = StateStore::open(&fixture.path).expect_err("a file with tables but no version");
    assert!(matches!(
        error,
        StateError::VersionMismatch {
            item: StoreItem::Store,
            found: 0,
            expected: 1
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E8105);

    let emptied = Fixture::new();
    drop(emptied.open());
    {
        let db = redb::Database::open(&emptied.path).expect("raw open");
        let txn = db.begin_write().expect("write");
        txn.open_table(RAW_META)
            .expect("meta")
            .remove(SCHEMA_VERSION_KEY)
            .expect("remove");
        txn.commit().expect("commit");
    }
    let error = StateStore::open(&emptied.path).expect_err("a store that lost its version");
    assert_eq!(error.diag_code(), DiagCode::E8105);
}

#[test]
fn state_store_record_of_another_schema_version_is_e8105() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let record = binding(
        "vault",
        HOLDER,
        BindingOrigin::Imported { block: PLAN_BLOCK },
        settled_at(PLAN_BLOCK),
    );
    store.import_binding(&record).expect("imported");
    drop(store);
    {
        let db = redb::Database::open(&fixture.path).expect("raw open");
        let txn = db.begin_write().expect("write");
        let mut future = serde_json::to_value(&record).expect("json");
        let fields = future.as_object_mut().expect("a record is an object");
        fields.insert("schema_version".into(), serde_json::json!(2));
        fields.insert("field_of_version_2".into(), serde_json::json!(true));
        let bytes = serde_json::to_vec(&future).expect("bytes");
        let key = binding_key(Chain::Base, HOLDER, &record.address);
        txn.open_table(RAW_BINDINGS)
            .expect("bindings")
            .insert(key.as_slice(), bytes.as_slice())
            .expect("insert");
        txn.commit().expect("commit");
    }
    let store = fixture.open();
    let error = store
        .snapshot(Chain::Base, HOLDER)
        .expect_err("record refused");
    assert!(matches!(
        error,
        StateError::VersionMismatch {
            item: StoreItem::Record(Table::Bindings),
            found: 2,
            ..
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E8105);
    let refused = BindingRecord {
        schema_version: 2,
        ..record
    };
    assert!(matches!(
        store.import_binding(&refused),
        Err(StateError::VersionMismatch { found: 2, .. })
    ));
}

#[test]
fn state_store_second_handle_is_locked() {
    let fixture = Fixture::new();
    let _held = fixture.open();
    let error = StateStore::open(&fixture.path).expect_err("second handle refused");
    assert!(matches!(error, StateError::Locked { .. }));
    assert_eq!(error.diag_code(), DiagCode::E8020);
}

#[test]
fn state_store_second_process_is_locked() {
    let fixture = Fixture::new();
    let _held = fixture.open();
    let marker = fixture.path.with_extension("locked");
    let status = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "state_store_lock_probe_in_child", "--nocapture"])
        .env(LOCK_PROBE, &fixture.path)
        .status()
        .expect("child runs");
    assert!(status.success(), "the child process failed: {status}");
    assert!(marker.exists(), "the child process never saw the lock");
}

/// The child half of [`state_store_second_process_is_locked`]; a no-op in the suite itself.
#[test]
fn state_store_lock_probe_in_child() {
    let Some(path) = std::env::var_os(LOCK_PROBE) else {
        return;
    };
    let path = PathBuf::from(path);
    let error = StateStore::open(&path).expect_err("the parent holds the store");
    assert!(matches!(error, StateError::Locked { .. }), "{error}");
    std::fs::write(path.with_extension("locked"), b"locked").expect("marker");
}

#[test]
fn state_store_reopens_with_its_records() {
    let fixture = Fixture::new();
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    {
        let store = fixture.open();
        store.begin_run(&run).expect("run begins");
    }
    let reopened = fixture.open();
    assert_eq!(snapshot(&reopened).runs, vec![run]);
    reopened.verify_invariants().expect("invariants hold");
}

// --- 20.2 Store API and the pending machine -----------------------------------------------

/// One sample of every pending state and its shapes (a Safe batch written before its
/// signatures, a Safe export, a failed receipt), each consistent with the others (same
/// transaction).
fn sample_states() -> Vec<PendingState> {
    let run = run_id(0xa1);
    vec![
        written(run, 0),
        PendingState::Written {
            signed_tx_hash: None,
        },
        PendingState::Exported {
            nonce: ExportNonce::Eoa(nonce(0)),
            exported_at_block: PLAN_BLOCK,
        },
        PendingState::Exported {
            nonce: ExportNonce::Safe(U256::from(4_u8)),
            exported_at_block: PLAN_BLOCK,
        },
        broadcast(run, 0),
        included(run, 0, PLAN_BLOCK + 1),
        PendingState::Included {
            tx_hash: tx_hash(run, 0),
            block: PLAN_BLOCK + 1,
            block_hash: block_hash(PLAN_BLOCK + 1),
            success: false,
        },
        PendingState::Settled {
            block: PLAN_BLOCK + 1,
        },
        PendingState::Reverted {
            tx_hash: tx_hash(run, 0),
            block: PLAN_BLOCK + 1,
        },
        PendingState::Dropped {
            reason: DropReason::NonceConsumedByOther,
        },
        PendingState::Dropped {
            reason: DropReason::ReorgedOut,
        },
        PendingState::Dropped {
            reason: DropReason::Expired,
        },
        PendingState::Abandoned,
    ]
}

/// The rows of design §8.2 as (from, to) state names; drops name their reason, and a failed
/// receipt (`Included { success: false }`) has no row.
const DESIGN_TABLE: &[(&str, &str)] = &[
    ("written", "broadcast"),
    ("written", "abandoned"),
    ("exported", "broadcast"),
    ("exported", "included"),
    ("exported", "dropped:nonce_consumed_by_other"),
    ("exported", "dropped:expired"),
    ("broadcast", "included"),
    ("broadcast", "reverted"),
    ("broadcast", "dropped:nonce_consumed_by_other"),
    ("broadcast", "dropped:expired"),
    ("included", "broadcast"),
    ("included", "settled"),
    ("settled", "broadcast"),
    // Extensions the store notes as deviations: a broadcast transaction whose block was
    // reorganised and that never lands again is dropped as `ReorgedOut` (the reason the model
    // names), and a reorg returns an exported transaction found by its Safe log to `Exported`.
    ("broadcast", "dropped:reorged_out"),
    ("included", "exported"),
    ("settled", "exported"),
];

fn name(state: &PendingState) -> String {
    let tag = serde_json::to_value(state).expect("json");
    match state {
        PendingState::Included { success: false, .. } => "included:failed".into(),
        PendingState::Dropped { reason } => format!(
            "dropped:{}",
            serde_json::to_value(reason)
                .expect("json")
                .as_str()
                .expect("text")
        ),
        PendingState::Abandoned => "abandoned".into(),
        _ => tag
            .as_object()
            .and_then(|object| object.keys().next().cloned())
            .expect("externally tagged"),
    }
}

#[test]
fn state_store_pending_transitions_are_exactly_the_design_table() {
    let states = sample_states();
    for from in &states {
        for to in &states {
            let expected = if from == to {
                PendingMove::Repeat
            } else if DESIGN_TABLE.contains(&(name(from).as_str(), name(to).as_str())) {
                PendingMove::Allowed
            } else {
                PendingMove::Refused
            };
            assert_eq!(
                pending_move(from, to),
                expected,
                "{} -> {}",
                name(from),
                name(to)
            );
        }
    }
}

#[test]
fn state_store_pending_transitions_keep_their_transaction() {
    let run = run_id(0xa1);
    let other = run_id(0xa2);
    let cases = [
        (written(run, 0), broadcast(other, 0)),
        (broadcast(run, 0), included(other, 0, PLAN_BLOCK + 1)),
        (
            broadcast(run, 0),
            PendingState::Included {
                tx_hash: tx_hash(run, 0),
                block: PLAN_BLOCK + 1,
                block_hash: block_hash(PLAN_BLOCK + 1),
                success: false,
            },
        ),
        (
            broadcast(run, 0),
            PendingState::Reverted {
                tx_hash: tx_hash(other, 0),
                block: PLAN_BLOCK + 1,
            },
        ),
        (included(run, 0, PLAN_BLOCK + 1), broadcast(other, 0)),
        (
            included(run, 0, PLAN_BLOCK + 1),
            PendingState::Settled {
                block: PLAN_BLOCK + 2,
            },
        ),
        (
            PendingState::Exported {
                nonce: ExportNonce::Eoa(nonce(0)),
                exported_at_block: PLAN_BLOCK,
            },
            PendingState::Broadcast {
                tx_hash: tx_hash(run, 0),
                nonce: nonce(0) + 1,
            },
        ),
    ];
    for (from, to) in cases {
        assert_eq!(
            pending_move(&from, &to),
            PendingMove::Refused,
            "{from:?} -> {to:?}"
        );
    }
    let unsigned_safe_batch = PendingState::Written {
        signed_tx_hash: None,
    };
    assert_eq!(
        pending_move(&unsigned_safe_batch, &broadcast(run, 0)),
        PendingMove::Allowed
    );
}

#[test]
fn state_store_mark_pending_walks_the_lifecycle_and_refuses_the_rest() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let record = pending(&run, 0, PendingKind::Approval, written(run.run, 0));
    let exec = record.executable;
    store.write_pending(&record).expect("written");

    let refused = store
        .mark_pending(exec, included(run.run, 0, PLAN_BLOCK + 1))
        .expect_err("written cannot be included");
    assert!(matches!(
        refused,
        StateError::PendingTransition {
            from: PendingStateKind::Written,
            to: PendingStateKind::Included,
            ..
        }
    ));
    assert_eq!(refused.diag_code(), DiagCode::E8103);
    assert_eq!(pending_state(&store, exec), written(run.run, 0));

    store
        .mark_pending(exec, broadcast(run.run, 0))
        .expect("broadcast");
    store
        .mark_pending(exec, broadcast(run.run, 0))
        .expect("a repeat is a no-op");
    store
        .mark_pending(exec, included(run.run, 0, PLAN_BLOCK + 1))
        .expect("included");
    let settled = PendingState::Settled {
        block: PLAN_BLOCK + 1,
    };
    assert!(matches!(
        store.mark_pending(exec, settled),
        Err(StateError::PendingTransition {
            to: PendingStateKind::Settled,
            ..
        })
    ));
    store
        .settle(exec, &outcome(PLAN_BLOCK + 1))
        .expect("settled");
    store
        .settle(exec, &outcome(PLAN_BLOCK + 1))
        .expect("settling again is a no-op");
    assert_eq!(pending_state(&store, exec), settled);
    assert!(matches!(
        store.mark_pending(exec, broadcast(run.run, 0)),
        Err(StateError::PendingTransition {
            from: PendingStateKind::Settled,
            ..
        })
    ));
    assert!(matches!(
        store.settle(exec, &outcome(PLAN_BLOCK + 2)),
        Err(StateError::PendingTransition {
            from: PendingStateKind::Settled,
            ..
        })
    ));
    assert!(matches!(
        store.mark_pending(executable_id(run.run, 9), broadcast(run.run, 0)),
        Err(StateError::PendingNotFound(_))
    ));
}

#[test]
fn state_store_exported_envelopes_resolve_by_nonce() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 2);
    store.begin_run(&run).expect("run begins");
    let exported = |step| PendingState::Exported {
        nonce: ExportNonce::Eoa(nonce(step)),
        exported_at_block: PLAN_BLOCK,
    };
    let first = pending(&run, 0, PendingKind::Approval, exported(0));
    store
        .write_pending(&first)
        .expect("exported before the file is written");
    store
        .mark_pending(first.executable, included(run.run, 0, PLAN_BLOCK + 3))
        .expect("the wallet's transaction is found by nonce");
    store
        .drop_reorged(Chain::Base, block_hash(PLAN_BLOCK + 3))
        .expect("its block was reorged");
    assert_eq!(
        pending_state(&store, first.executable),
        broadcast(run.run, 0),
        "the nonce comes from the export"
    );

    let second = pending(&run, 1, PendingKind::Approval, exported(1));
    let early = store
        .write_pending(&second)
        .expect_err("step 0 is not included");
    assert!(matches!(
        early,
        StateError::RunTransition {
            reason: RunRefusal::NotNextStep,
            ..
        }
    ));
    assert_eq!(early.diag_code(), DiagCode::E8103);
    store
        .mark_pending(first.executable, included(run.run, 0, PLAN_BLOCK + 4))
        .expect("included again");
    store
        .advance_run(run.run, 1, RunState::Active)
        .expect("next step");
    store.write_pending(&second).expect("exported");
    assert!(matches!(
        store.mark_pending(
            second.executable,
            PendingState::Dropped {
                reason: DropReason::ReorgedOut
            }
        ),
        Err(StateError::PendingTransition { .. })
    ));
    store
        .mark_pending(
            second.executable,
            PendingState::Dropped {
                reason: DropReason::NonceConsumedByOther,
            },
        )
        .expect("other bytes used the nonce");
}

#[test]
fn state_store_write_pending_needs_its_run_and_replaces_only_an_abandoned_record() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    let record = pending(&run, 0, PendingKind::Approval, written(run.run, 0));
    assert!(matches!(
        store.write_pending(&record),
        Err(StateError::RunNotFound(_))
    ));
    store.begin_run(&run).expect("run begins");

    let stray = PendingRecord {
        executable: executable_id(run.run, 5),
        ..record.clone()
    };
    let error = store.write_pending(&stray).expect_err("not in its run");
    assert!(matches!(
        error,
        StateError::InvalidRecord {
            reason: RecordRefusal::NotInRun
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E8100);
    let other_holder = PendingRecord {
        holder: OTHER_HOLDER,
        ..record.clone()
    };
    assert!(matches!(
        store.write_pending(&other_holder),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::HolderDiffers
        })
    ));
    let sent = PendingRecord {
        state: broadcast(run.run, 0),
        ..record.clone()
    };
    assert!(matches!(
        store.write_pending(&sent),
        Err(StateError::PendingTransition {
            from: PendingStateKind::Absent,
            to: PendingStateKind::Broadcast,
            ..
        })
    ));

    store.write_pending(&record).expect("written");
    store
        .write_pending(&record)
        .expect("writing it again is a no-op");
    let regated = PendingRecord {
        state: PendingState::Written {
            signed_tx_hash: Some(B256::repeat_byte(0x99)),
        },
        ..record.clone()
    };
    assert!(matches!(
        store.write_pending(&regated),
        Err(StateError::PendingExists(_))
    ));
    store
        .mark_pending(record.executable, PendingState::Abandoned)
        .expect("recovery found no journal row");
    store
        .write_pending(&regated)
        .expect("the abandoned step resumes with a fresh gate");
    assert_eq!(pending_state(&store, record.executable), regated.state);
}

#[test]
fn state_store_settle_writes_every_record_in_one_transaction() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let old = run_id(0xb0);
    let source = earmark_key_of(old, 0, 3, 0);
    harvest(
        &store,
        old,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(source, "compound", PLAN_BLOCK + 1, 900)],
    );

    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .reserve_earmarks(run.run, &[(source, 600)])
        .expect("reserved");
    let record = pending(
        &run,
        0,
        PendingKind::Create {
            resource: position("vault"),
        },
        written(run.run, 0),
    );
    store.write_pending(&record).expect("written");
    store
        .mark_pending(record.executable, broadcast(run.run, 0))
        .expect("broadcast");
    store
        .mark_pending(record.executable, included(run.run, 0, PLAN_BLOCK + 5))
        .expect("included");

    let created = binding(
        "vault",
        HOLDER,
        BindingOrigin::Created {
            tx_hash: tx_hash(run.run, 0),
        },
        settled_at(PLAN_BLOCK + 5),
    );
    let proceed = earmark_key_of(run.run, 0, 1, 0);
    let settle = SettleOutcome {
        binding: Some(created.clone()),
        basis: Some((position("vault"), U256::from(600_u32))),
        earmarks: vec![earmark(proceed, "compound", PLAN_BLOCK + 5, 40)],
        spends: vec![(source, spend(run.run, 0, PLAN_BLOCK + 5, 600))],
        ..outcome(PLAN_BLOCK + 5)
    };

    let mut bad = settle.clone();
    bad.earmarks.push(earmark(
        earmark_key_of(old, 0, 9, 0),
        "compound",
        PLAN_BLOCK + 5,
        1,
    ));
    let error = store
        .settle(record.executable, &bad)
        .expect_err("a foreign earmark is refused");
    assert!(matches!(
        error,
        StateError::InvalidRecord {
            reason: RecordRefusal::EarmarkNotOfReceipt
        }
    ));
    let untouched = snapshot(&store);
    assert!(
        untouched.bindings.is_empty(),
        "nothing of the refused settle is written"
    );
    assert_eq!(
        pending_state(&store, record.executable),
        included(run.run, 0, PLAN_BLOCK + 5)
    );
    assert_eq!(earmark_of(&store, &source).reserved, Some((run.run, 600)));

    store.settle(record.executable, &settle).expect("settled");
    store
        .settle(record.executable, &settle)
        .expect("settling again is a no-op");
    let after = snapshot(&store);
    let bound = after.bindings.get(&position("vault")).expect("bound");
    assert_eq!(bound.basis, Some(U256::from(600_u32)));
    assert_eq!(bound.last_intent, Some(run.intent));
    assert_eq!(bound.finality, created.finality);
    let drawn = earmark_of(&store, &source);
    assert_eq!(
        (
            drawn.reserved,
            drawn.spent.len(),
            remaining(&drawn).expect("conserved")
        ),
        (None, 1, 300)
    );
    assert_eq!(drawn.state, EarmarkState::Spendable);
    assert_eq!(earmark_of(&store, &proceed).received, 40);
    store.verify_invariants().expect("invariants hold");
}

#[test]
fn state_store_settle_of_a_destroy_drops_the_binding() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let imported = binding(
        "vault",
        HOLDER,
        BindingOrigin::Imported { block: PLAN_BLOCK },
        Finality::Final,
    );
    store.import_binding(&imported).expect("imported");
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    land(
        &store,
        &run,
        0,
        PendingKind::Destroy {
            resource: position("vault"),
        },
        &outcome(PLAN_BLOCK + 2),
    );
    assert!(snapshot(&store).bindings.is_empty());
}

#[test]
fn state_store_a_settled_binding_carries_its_receipt_block() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let record = pending(
        &run,
        0,
        PendingKind::Create {
            resource: position("vault"),
        },
        written(run.run, 0),
    );
    store.write_pending(&record).expect("written");
    store
        .mark_pending(record.executable, broadcast(run.run, 0))
        .expect("broadcast");
    store
        .mark_pending(record.executable, included(run.run, 0, PLAN_BLOCK + 5))
        .expect("included");
    let stale = SettleOutcome {
        binding: Some(binding(
            "vault",
            HOLDER,
            BindingOrigin::Created {
                tx_hash: tx_hash(run.run, 0),
            },
            settled_at(PLAN_BLOCK),
        )),
        ..outcome(PLAN_BLOCK + 5)
    };
    assert!(matches!(
        store.settle(record.executable, &stale),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::NewBindingElsewhere
        })
    ));
    let elsewhere = SettleOutcome {
        binding: Some(binding(
            "vault",
            OTHER_HOLDER,
            BindingOrigin::Created {
                tx_hash: tx_hash(run.run, 0),
            },
            settled_at(PLAN_BLOCK + 5),
        )),
        ..outcome(PLAN_BLOCK + 5)
    };
    assert!(store.settle(record.executable, &elsewhere).is_err());
    let unbound_basis = SettleOutcome {
        basis: Some((position("vault"), U256::from(1_u8))),
        ..outcome(PLAN_BLOCK + 5)
    };
    let error = store
        .settle(record.executable, &unbound_basis)
        .expect_err("no binding to update");
    assert_eq!(error.diag_code(), DiagCode::E6102);

    // A record of outcome must agree with the executable and its transaction.
    let created = |name: &str, origin| SettleOutcome {
        binding: Some(binding(name, HOLDER, origin, settled_at(PLAN_BLOCK + 5))),
        ..outcome(PLAN_BLOCK + 5)
    };
    let this_tx = BindingOrigin::Created {
        tx_hash: tx_hash(run.run, 0),
    };
    let contradictions = [
        (created("other", this_tx), RecordRefusal::BindingNotNamed),
        (
            created(
                "vault",
                BindingOrigin::Created {
                    tx_hash: B256::repeat_byte(0xee),
                },
            ),
            RecordRefusal::NewBindingNotCreated,
        ),
        (
            created("vault", BindingOrigin::Imported { block: PLAN_BLOCK }),
            RecordRefusal::NewBindingNotCreated,
        ),
        (
            SettleOutcome {
                basis: Some((position("other"), U256::from(1_u8))),
                ..outcome(PLAN_BLOCK + 5)
            },
            RecordRefusal::BasisNotNamed,
        ),
    ];
    for (contradiction, expected) in &contradictions {
        let error = store
            .settle(record.executable, contradiction)
            .expect_err("contradicts the executable");
        assert!(
            matches!(error, StateError::InvalidRecord { reason } if reason == *expected),
            "{contradiction:?}: {error:?}"
        );
    }
    store
        .settle(record.executable, &created("vault", this_tx))
        .expect("the create's own binding settles");
}

#[test]
fn state_store_a_harvest_neither_creates_nor_updates_another_binding() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let harvest_run = apply_run(run_id(0xa2), OTHER_HOLDER, 1);
    store.begin_run(&harvest_run).expect("run begins");
    let harvest = PendingKind::Harvest {
        resources: vec![position("vault")],
    };
    let harvested = pending(&harvest_run, 0, harvest, written(harvest_run.run, 0));
    store.write_pending(&harvested).expect("written");
    store
        .mark_pending(harvested.executable, broadcast(harvest_run.run, 0))
        .expect("broadcast");
    store
        .mark_pending(
            harvested.executable,
            included(harvest_run.run, 0, PLAN_BLOCK + 6),
        )
        .expect("included");
    // A harvest names its position but creates no binding.
    let minted = SettleOutcome {
        binding: Some(binding(
            "vault",
            OTHER_HOLDER,
            BindingOrigin::Created {
                tx_hash: tx_hash(harvest_run.run, 0),
            },
            settled_at(PLAN_BLOCK + 6),
        )),
        ..outcome(PLAN_BLOCK + 6)
    };
    assert!(matches!(
        store.settle(harvested.executable, &minted),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::NewBindingNotCreated
        })
    ));
    // Nor does it update a position it does not name.
    let other = binding(
        "other",
        OTHER_HOLDER,
        BindingOrigin::Imported { block: PLAN_BLOCK },
        Finality::Final,
    );
    store.import_binding(&other).expect("imported");
    let unnamed = SettleOutcome {
        binding: Some(BindingRecord {
            basis: Some(U256::from(9_u8)),
            ..other
        }),
        ..outcome(PLAN_BLOCK + 6)
    };
    assert!(matches!(
        store.settle(harvested.executable, &unnamed),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::BindingNotNamed
        })
    ));
}

#[test]
fn state_store_one_active_run_per_holder() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let first = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&first).expect("run begins");
    store
        .begin_run(&first)
        .expect("beginning it again is a no-op");
    let second = apply_run(run_id(0xa2), HOLDER, 1);
    let error = store
        .begin_run(&second)
        .expect_err("one active run per holder");
    assert!(
        matches!(error, StateError::RunActive { holder: HOLDER, active } if active == first.run)
    );
    assert_eq!(error.diag_code(), DiagCode::E6106);
    store
        .begin_run(&apply_run(run_id(0xa3), OTHER_HOLDER, 1))
        .expect("another holder runs in parallel");

    let changed = ApplyRun {
        started_at_unix: PLAN_TIME + 1,
        ..first.clone()
    };
    assert!(matches!(
        store.begin_run(&changed),
        Err(StateError::RunExists(_))
    ));
    let unkeyed = ApplyRun {
        run: run_id(0xa4),
        ..second.clone()
    };
    assert!(matches!(
        store.begin_run(&unkeyed),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::RunNotKeyedByDigest
        })
    ));

    store
        .advance_run(
            first.run,
            0,
            RunState::Aborted {
                code: DiagCode::E8102,
                reason: "gate".into(),
            },
        )
        .expect("aborted");
    store
        .begin_run(&second)
        .expect("the holder's slot is free again");
}

#[test]
fn state_store_runs_only_move_forward() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 2);
    store.begin_run(&run).expect("run begins");
    let refused = |result: Result<(), StateError>, expected: RunRefusal| {
        assert!(
            matches!(result, Err(StateError::RunTransition { reason, .. }) if reason == expected),
            "{result:?}, not {expected}"
        );
    };
    let send = |step| {
        let record = pending(&run, step, PendingKind::Approval, written(run.run, step));
        store.write_pending(&record).expect("written");
        store
            .mark_pending(record.executable, broadcast(run.run, step))
            .expect("broadcast");
        store
            .mark_pending(
                record.executable,
                included(run.run, step, step_number(step)),
            )
            .expect("included");
    };
    refused(
        store.advance_run(run.run, 3, RunState::Active),
        RunRefusal::PastLastStep,
    );
    refused(
        store.advance_run(run.run, 1, RunState::Active),
        RunRefusal::StepNotIncluded,
    );
    send(0);
    refused(
        store.advance_run(run.run, 2, RunState::Active),
        RunRefusal::StepNotIncluded,
    );
    store
        .advance_run(run.run, 1, RunState::Active)
        .expect("step 0 is included");
    store
        .advance_run(run.run, 1, RunState::Active)
        .expect("a repeat is a no-op");
    refused(
        store.advance_run(run.run, 0, RunState::Active),
        RunRefusal::Backwards,
    );
    refused(
        store.advance_run(run.run, 1, RunState::Finished),
        RunRefusal::FinishBeforeLast,
    );
    send(1);
    store
        .advance_run(run.run, 2, RunState::Active)
        .expect("step 1 is included");
    refused(
        store.advance_run(run.run, 2, RunState::Finished),
        RunRefusal::NotAllSettled,
    );
    for step in 0..2 {
        store
            .settle(executable_id(run.run, step), &outcome(step_number(step)))
            .expect("settled");
    }
    store
        .advance_run(run.run, 2, RunState::Finished)
        .expect("every executable has settled");
    refused(
        store.advance_run(run.run, 2, RunState::Active),
        RunRefusal::Ended,
    );
    assert!(matches!(
        store.advance_run(run_id(0xee), 1, RunState::Active),
        Err(StateError::RunNotFound(_))
    ));
}

#[test]
fn state_store_reservations_of_one_run_are_released_without_touching_another() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let first_key = earmark_key_of(source, 0, 1, 0);
    let second_key = earmark_key_of(source, 0, 2, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![
            earmark(first_key, "compound", PLAN_BLOCK + 1, 100),
            earmark(second_key, "compound", PLAN_BLOCK + 1, 100),
        ],
    );
    // Two runs of one intent id: the run id is the approval digest (DD-38).
    let first = apply_run(run_id(0xa1), HOLDER, 1);
    let second = apply_run(run_id(0xa2), HOLDER, 1);
    assert_eq!(first.intent, second.intent);
    store.begin_run(&first).expect("first run");
    store
        .reserve_earmarks(first.run, &[(first_key, 60)])
        .expect("reserved");
    store
        .advance_run(
            first.run,
            0,
            RunState::Aborted {
                code: DiagCode::E8102,
                reason: "gate".into(),
            },
        )
        .expect("aborted");
    store.begin_run(&second).expect("second run");
    store
        .reserve_earmarks(second.run, &[(second_key, 70)])
        .expect("reserved");

    // On Unix the file can be read while redb holds its exclusive lock. Compare while
    // the store is open, since closing it can itself change the file.
    #[cfg(unix)]
    let before = std::fs::read(&fixture.path).expect("read store before cleanup");
    store.release_reservations(first.run).expect("released");
    store
        .release_reservations(first.run)
        .expect("releasing again is a no-op");
    #[cfg(unix)]
    assert!(
        before == std::fs::read(&fixture.path).expect("read store after cleanup"),
        "cleanup after abort must not commit an empty transaction"
    );
    assert_eq!(earmark_of(&store, &first_key).reserved, None);
    assert_eq!(
        earmark_of(&store, &second_key).reserved,
        Some((second.run, 70))
    );

    store
        .release_reservations(second.run)
        .expect("the second run still has work");
    drop(store);
    assert_eq!(earmark_of(&fixture.open(), &second_key).reserved, None);
}

#[test]
fn state_store_empty_release_still_reports_an_incompatible_earmark_table() {
    let fixture = Fixture::new();
    drop(fixture.open());
    let db = redb::Database::open(&fixture.path).expect("raw open");
    let txn = db.begin_write().expect("write");
    txn.delete_table(RAW_ACTIVE_EARMARKS).expect("delete index");
    let wrong: TableDefinition<'_, u64, ()> = TableDefinition::new("idx_active_earmarks");
    txn.open_table(wrong)
        .expect("replace index with wrong key type");
    txn.commit().expect("commit");
    drop(db);

    let store = fixture.open();
    assert!(matches!(
        store.release_reservations(run_id(0xa1)),
        Err(StateError::Storage(redb::Error::TableTypeMismatch(error)))
            if error.table() == RAW_ACTIVE_EARMARKS.name()
    ));
}

#[test]
fn state_store_reservations_are_exact_and_fail_closed() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let key = earmark_key_of(source, 0, 1, 0);
    let fresh = earmark_key_of(source, 0, 2, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![
            earmark(key, "compound", PLAN_BLOCK + 1, 100),
            EarmarkRecord {
                state: EarmarkState::Unsettled,
                ..earmark(fresh, "compound", PLAN_BLOCK + 1, 100)
            },
        ],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let over = store
        .reserve_earmarks(run.run, &[(key, 101)])
        .expect_err("over-reservation");
    assert!(matches!(
        over,
        StateError::EarmarkOvercommitted {
            wanted: 101,
            available: 100,
            ..
        }
    ));
    assert_eq!(over.diag_code(), DiagCode::E6105);
    assert!(matches!(
        store.reserve_earmarks(run.run, &[(fresh, 1)]),
        Err(StateError::EarmarkUnsettled(_))
    ));
    assert!(matches!(
        store.reserve_earmarks(run.run, &[(key, 1), (key, 2)]),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::ReservationShape
        })
    ));
    assert!(matches!(
        store.reserve_earmarks(run.run, &[(key, 0)]),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::ReservationShape
        })
    ));

    // DSE-009: 100 received, 60 reserved by the active run: only 40 are left for anything else.
    store
        .reserve_earmarks(run.run, &[(key, 60)])
        .expect("reserved");
    store
        .reserve_earmarks(run.run, &[(key, 60)])
        .expect("reserving it again is a no-op");
    assert_eq!(remaining(&earmark_of(&store, &key)).expect("conserved"), 40);
    let other = store
        .reserve_earmarks(run.run, &[(key, 50)])
        .expect_err("another amount");
    assert!(matches!(other, StateError::EarmarkReserved { by, .. } if by == run.run));

    let stranger = apply_run(run_id(0xa9), OTHER_HOLDER, 1);
    store.begin_run(&stranger).expect("another holder");
    assert!(matches!(
        store.reserve_earmarks(stranger.run, &[(key, 1)]),
        Err(StateError::EarmarkNotFound(_))
    ));
}

/// A store with a settled harvest of policy `compound` (two legs of version 1, one earmark of
/// version 2) and of policy `retired`, two imported bindings, and an open run.
#[test]
fn state_store_a_receipt_spends_only_settled_earmarks_towards_a_bucket() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let unsettled = earmark_key_of(source, 0, 1, 0);
    let settled = earmark_key_of(source, 0, 2, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![
            EarmarkRecord {
                state: EarmarkState::Unsettled,
                ..earmark(unsettled, "compound", PLAN_BLOCK + 1, 100)
            },
            earmark(settled, "compound", PLAN_BLOCK + 1, 100),
        ],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let record = pending(&run, 0, swap(), written(run.run, 0));
    store.write_pending(&record).expect("written");
    store
        .mark_pending(record.executable, broadcast(run.run, 0))
        .expect("broadcast");
    let number = PLAN_BLOCK + 5;
    store
        .mark_pending(record.executable, included(run.run, 0, number))
        .expect("included");
    let spending = |key, spend| SettleOutcome {
        spends: vec![(key, spend)],
        ..outcome(number)
    };
    let error = store
        .settle(
            record.executable,
            &spending(unsettled, spend(run.run, 0, number, 100)),
        )
        .expect_err("not yet settle_confirmations deep");
    assert!(matches!(error, StateError::EarmarkUnsettled(key) if key == unsettled));
    assert_eq!(
        earmark_of(&store, &unsettled).state,
        EarmarkState::Unsettled,
        "so a reorg of a spend can never make an unsettled earmark spendable"
    );
    for destination in [
        SpendDestination::Released,
        SpendDestination::Resplit {
            to: policy_id(0x02),
        },
    ] {
        let state_only = EarmarkSpend {
            destination,
            ..spend(run.run, 0, number, 10)
        };
        assert!(matches!(
            store.settle(record.executable, &spending(settled, state_only)),
            Err(StateError::InvalidRecord {
                reason: RecordRefusal::SpendNotOwned
            })
        ));
    }
    store
        .settle(
            record.executable,
            &spending(settled, spend(run.run, 0, number, 10)),
        )
        .expect("a bucket spend of a spendable earmark");
}

fn bucket_key(row: u32) -> EarmarkKey {
    earmark_key_of(run_id(0xb0), 0, row, 0)
}

/// A swap included after reserving the same amount on each harvest row.
fn bucket_spend_fixture(rows: u32, received: u128, held: u128) -> (Fixture, RunId) {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let keys = (0..rows).map(bucket_key);
    harvest(
        &store,
        source,
        HOLDER,
        at,
        keys.clone()
            .map(|k| earmark(k, "compound", at, received))
            .collect(),
    );
    let run = apply_run(run_id(0xcd), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .reserve_earmarks(run.run, &keys.map(|k| (k, held)).collect::<Vec<_>>())
        .expect("reserve");
    let record = pending(&run, 0, swap(), written(run.run, 0));
    store.write_pending(&record).expect("written");
    store
        .mark_pending(record.executable, broadcast(run.run, 0))
        .expect("broadcast");
    store
        .mark_pending(record.executable, included(run.run, 0, step_number(0)))
        .expect("included");
    (fixture, run.run)
}

fn bucket_spend(run: RunId, row: u32, bucket: u32, amount: u128) -> (EarmarkKey, EarmarkSpend) {
    use hpm_execution_ir::model::BucketDestination;
    let mut part = spend(run, 0, step_number(0), amount);
    part.destination = SpendDestination::Bucket(BucketDestination::Position(vault(bucket)));
    (bucket_key(row), part)
}

// verify_invariants checks primary records. Compare the stored bytes and every
// earmark index directly, before a subsequent operation can repair stale entries.
fn assert_earmark_tables_match(left: &Fixture, right: &Fixture) {
    fn keys<const N: usize>(txn: &redb::ReadTransaction, name: &str) -> Vec<[u8; N]> {
        txn.open_table(TableDefinition::<&[u8; N], ()>::new(name))
            .expect("index")
            .iter()
            .expect("index entries")
            .map(|entry| *entry.expect("index key").0.value())
            .collect()
    }
    let read = |fixture: &Fixture| {
        let db = redb::Database::open(&fixture.path).expect("raw open");
        let txn = db.begin_read().expect("read");
        let primary = txn
            .open_table(RAW_EARMARKS)
            .expect("earmarks")
            .iter()
            .expect("rows")
            .map(|entry| {
                let (key, value) = entry.expect("row");
                (*key.value(), value.value().to_vec())
            })
            .collect::<Vec<_>>();
        (
            primary,
            keys::<76>(&txn, "idx_holder_earmarks"),
            keys::<76>(&txn, "idx_active_earmarks"),
            keys::<80>(&txn, "idx_reserved_earmarks"),
            keys::<88>(&txn, "idx_earmarks_by_block"),
            keys::<88>(&txn, "idx_earmarks_by_spend_tx"),
            keys::<96>(&txn, "idx_active_earmark_blocks"),
        )
    };
    assert_eq!(
        read(left),
        read(right),
        "earmark rows and indexes must match"
    );
}

#[test]
fn state_store_adjacent_spends_match_interleaved_writes_and_reorg() {
    let (fixture, run) = bucket_spend_fixture(2, 100, 40);
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("identical starting stores");
    let exec = executable_id(run, 0);
    let a = |bucket, amount| bucket_spend(run, 0, bucket, amount);
    let b = |bucket, amount| bucket_spend(run, 1, bucket, amount);
    let settle = |fixture: &Fixture, spends| {
        let receipt = SettleOutcome {
            spends,
            ..outcome(step_number(0))
        };
        let store = fixture.open();
        store.settle(exec, &receipt).expect("settle");
        let after = snapshot(&store);
        store.settle(exec, &receipt).expect("retry");
        drop(store);
        let reopened = fixture.open();
        reopened.verify_invariants().expect("valid after reopen");
        assert_eq!(snapshot(&reopened), after);
        after
    };

    // A consumes its reservation before its first group ends. B keeps a partial
    // reservation. Returning to A must see both earlier spends in order.
    let grouped = settle(
        &fixture,
        vec![a(0, 40), a(1, 10), b(2, 10), b(3, 5), a(4, 50)],
    );
    let individual = settle(
        &reference,
        vec![a(0, 40), b(2, 10), a(1, 10), b(3, 5), a(4, 50)],
    );
    assert_eq!(grouped, individual);
    assert_earmark_tables_match(&fixture, &reference);
    let [first, second] = grouped.earmarks.as_slice() else {
        panic!("expected both harvested rows");
    };
    assert_eq!(first.state, EarmarkState::Exhausted);
    assert_eq!(first.reserved, None);
    assert_eq!(first.spent, [a(0, 40).1, a(1, 10).1, a(4, 50).1]);
    assert_eq!(second.reserved, Some((run, 25)));

    for trial in [&fixture, &reference] {
        trial
            .open()
            .drop_reorged(Chain::Base, block_hash(step_number(0)))
            .expect("undo");
        let reopened = trial.open();
        reopened.verify_invariants().expect("valid after reorg");
        assert_eq!(pending_state(&reopened, exec), broadcast(run, 0));
        for (key, held) in [(first.key, 100), (second.key, 40)] {
            let restored = earmark_of(&reopened, &key);
            assert_eq!(restored.spent, Vec::new());
            assert_eq!(restored.reserved, Some((run, held)));
        }
    }
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
    assert_earmark_tables_match(&fixture, &reference);
}

#[test]
fn state_store_adjacent_spends_refuse_the_first_error_and_roll_back() {
    let (fixture, run) = bucket_spend_fixture(2, 100, 40);
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("original store");
    let too_much = bucket_spend(run, 0, 4, 61);
    let foreign = bucket_spend(run_id(0xff), 0, 5, 1);
    let attempt = |second, third| {
        let receipt = SettleOutcome {
            // The receipt has already created a row and exhausted one key.
            // The next key has two staged debits when the first error occurs.
            earmarks: vec![earmark(
                earmark_key_of(run, 0, 6, 0),
                "compound",
                step_number(0),
                1,
            )],
            spends: vec![
                bucket_spend(run, 1, 0, 40),
                bucket_spend(run, 1, 1, 60),
                bucket_spend(run, 0, 2, 15),
                bucket_spend(run, 0, 3, 25),
                second,
                third,
            ],
            ..outcome(step_number(0))
        };
        let result = fixture.open().settle(executable_id(run, 0), &receipt);
        assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
        assert_earmark_tables_match(&fixture, &reference);
        result
    };
    assert!(matches!(
        attempt(too_much.clone(), foreign.clone()),
        Err(StateError::EarmarkOvercommitted { key, wanted: 61, available: 60 }) if key == bucket_key(0)
    ));
    // Ownership wins before even a missing-key lookup.
    for invalid in [foreign, bucket_spend(run_id(0xff), 9, 5, 1)] {
        assert!(matches!(
            attempt(invalid, too_much.clone()),
            Err(StateError::InvalidRecord {
                reason: RecordRefusal::SpendNotOwned
            })
        ));
    }
}

#[test]
fn state_store_adjacent_spends_reload_a_misfiled_earmark() {
    let (fixture, run) = bucket_spend_fixture(2, 100, 40);
    let first = bucket_spend(run, 0, 0, 40);
    let other = earmark_of(&fixture.open(), &bucket_key(1));
    overwrite_earmark(&fixture, &first.0, &other);
    // Writing the first debit targets the embedded key, leaving the misfiled
    // source unchanged. The second debit must see the original 100 available.
    let receipt = SettleOutcome {
        spends: vec![first, bucket_spend(run, 0, 1, 101)],
        ..outcome(step_number(0))
    };
    assert!(matches!(
        fixture.open().settle(executable_id(run, 0), &receipt),
        Err(StateError::EarmarkOvercommitted { key, wanted: 101, available: 100 }) if key == other.key
    ));
}

#[test]
#[ignore = "empirical settlement benchmark"]
fn bench_state_store_settle_bucket_spends() {
    for (count, group) in [
        (1, 1),
        (2, 1),
        (2, 2),
        (16, 1),
        (64, 1),
        (16, 4),
        (16, 16),
        (32, 32),
        (64, 64),
        (128, 128),
    ] {
        let amount = u128::from(group) * 10;
        let (seed, run) = bucket_spend_fixture(count / group, amount, amount);
        let exec = executable_id(run, 0);
        let receipt = SettleOutcome {
            spends: (0..count)
                .map(|i| bucket_spend(run, i / group, i, 10))
                .collect(),
            ..outcome(step_number(0))
        };
        for trial in 0..=15 {
            let fixture = Fixture::new();
            std::fs::copy(&seed.path, &fixture.path).expect("fresh store");
            let store = fixture.open();
            let start = std::time::Instant::now();
            store.settle(exec, &receipt).expect("settled");
            let elapsed = start.elapsed().as_nanos();
            drop(store);
            let reopened = fixture.open();
            reopened.verify_invariants().expect("conserved");
            let settled = snapshot(&reopened);
            assert_eq!(
                settled.earmarks.len(),
                usize::try_from(count / group).expect("row count")
            );
            assert!(
                settled
                    .earmarks
                    .iter()
                    .all(|r| r.state == EarmarkState::Exhausted)
            );
            reopened
                .drop_reorged(Chain::Base, receipt.block_hash)
                .expect("undo");
            reopened.verify_invariants().expect("restored");
            assert!(
                snapshot(&reopened)
                    .earmarks
                    .iter()
                    .all(|r| r.reserved == Some((run, amount)))
            );
            if trial > 0 {
                println!("{count} {group} {trial} {elapsed}");
            }
        }
    }
}

fn state_ops_store() -> (Fixture, StateStore, ApplyRun) {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    harvest(
        &store,
        source,
        HOLDER,
        at,
        vec![
            earmark(earmark_key_of(source, 0, 1, 0), "compound", at, 600),
            earmark(earmark_key_of(source, 0, 1, 1), "compound", at, 401),
            EarmarkRecord {
                policy_id: policy_id(0x02),
                ..earmark(earmark_key_of(source, 0, 2, 0), "compound", at, 50)
            },
            earmark(earmark_key_of(source, 0, 3, 0), "retired", at, 77),
        ],
    );
    for name in ["vault", "old"] {
        let imported = BindingOrigin::Imported { block: PLAN_BLOCK };
        store
            .import_binding(&binding(name, HOLDER, imported, Finality::Final))
            .expect("imported");
    }
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    (fixture, store, run)
}

fn compound_v2() -> BTreeMap<String, CompiledPolicy> {
    BTreeMap::from([(
        "compound".to_owned(),
        policy(policy_id(0x02), &[5_000, 3_000, 2_000]),
    )])
}

fn edit_policy(name: &str, from: u8, to: u8) -> StateOp {
    StateOp::ResplitEarmarks {
        policy: name.into(),
        from: policy_id(from),
        to: policy_id(to),
    }
}

fn resplit_op() -> StateOp {
    edit_policy("compound", 1, 2)
}

#[test]
fn state_store_state_ops_resplit_earmarks_with_conservation() {
    let (_fixture, store, run) = state_ops_store();
    let source = run_id(0xb0);
    let reserved = earmark_key_of(source, 0, 1, 0);
    store
        .reserve_earmarks(run.run, &[(reserved, 100)])
        .expect("the run reserves part of leg 0");
    store
        .apply_state_ops(run.run, &[resplit_op()], &compound_v2())
        .expect("re-split");
    let after = snapshot(&store);
    store
        .apply_state_ops(run.run, &[resplit_op()], &compound_v2())
        .expect("re-splitting again is a no-op");
    assert_eq!(snapshot(&store), after);

    for (leg, amount, state) in [
        (0, 500, EarmarkState::Spendable),
        (1, 401, EarmarkState::Exhausted),
    ] {
        let parent = earmark_of(&store, &earmark_key_of(source, 0, 1, leg));
        assert_eq!(parent.state, state);
        assert!(matches!(
            parent.spent.as_slice(),
            [EarmarkSpend { destination: SpendDestination::Resplit { to }, timestamp, amount: moved, .. }]
                if *to == policy_id(0x02) && *timestamp == PLAN_TIME && *moved == amount
        ));
    }
    assert_eq!(
        earmark_of(&store, &reserved).reserved,
        Some((run.run, 100)),
        "the run's own reservation is not re-split"
    );
    // The unreserved 500 splits 250/150/100 and 401 splits 200/120/81: one child per leg and
    // parent, each at the next free part of its leg.
    let children: Vec<(u32, u16, u16, u128)> = after
        .earmarks
        .iter()
        .filter(|child| child.policy_id == policy_id(0x02) && child.key.log_index == 1)
        .map(|child| {
            (
                child.key.log_index,
                child.leg,
                child.key.part,
                child.received,
            )
        })
        .collect();
    assert_eq!(
        children,
        vec![
            (1, 0, 1, 250),
            (1, 0, 2, 200),
            (1, 1, 1, 150),
            (1, 1, 2, 120),
            (1, 2, 0, 100),
            (1, 2, 1, 81),
        ]
    );
    assert_eq!(
        earmark_of(&store, &earmark_key_of(source, 0, 2, 0)).spent,
        Vec::new(),
        "an earmark of the current version is not re-split"
    );
    store
        .verify_invariants()
        .expect("conservation holds across the edit");

    let stale = BTreeMap::from([("compound".to_owned(), policy(policy_id(0x03), &[10_000]))]);
    let error = store
        .apply_state_ops(run.run, &[resplit_op()], &stale)
        .expect_err("another version");
    assert!(matches!(
        error,
        StateError::PolicyOp {
            reason: PolicyRefusal::OtherVersion,
            ..
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E5038);
}

/// Single-operation calls force the original selection path.
fn apply_individually(
    store: &StateStore,
    run: RunId,
    ops: &[StateOp],
    desired: &BTreeMap<String, CompiledPolicy>,
) {
    for op in ops {
        store
            .apply_state_ops(run, std::slice::from_ref(op), desired)
            .expect("single op");
    }
}

#[test]
fn state_store_resplit_batch_preserves_parent_and_child_order() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    // The same receipt log has several old legs. Their children compete for
    // part numbers, first by operation order, then by parent key within a version.
    let mut parents: Vec<_> = [
        ("compound", 1),
        ("other", 1),
        ("compound", 3),
        ("compound", 1),
    ]
    .into_iter()
    .zip(0_u16..)
    .map(|((name, version), leg)| EarmarkRecord {
        policy_id: policy_id(version),
        ..earmark(
            earmark_key_of(source, 0, 1, leg),
            name,
            at,
            101 + u128::from(leg),
        )
    })
    .collect();
    let fully_reserved = earmark_key_of(source, 0, 2, 0);
    parents.push(earmark(fully_reserved, "compound", at, 75));
    parents.push(earmark(earmark_key_of(source, 0, 3, 0), "compound", at, 99));
    harvest(&store, source, HOLDER, at, parents);
    let run = apply_run(run_id(0xa1), HOLDER, 0);
    store.begin_run(&run).expect("run");
    store
        .reserve_earmarks(
            run.run,
            &[(earmark_key_of(source, 0, 1, 0), 10), (fully_reserved, 75)],
        )
        .expect("reserve");
    drop(store);

    let mut desired = compound_v2();
    desired.insert(
        "other".into(),
        CompiledPolicy {
            name: "other".into(),
            sources: Vec::new(),
            ..policy(policy_id(2), &[7_500, 2_500])
        },
    );
    let ops = [
        edit_policy("compound", 3, 2),
        edit_policy("other", 1, 2),
        resplit_op(),
        resplit_op(),
        StateOp::ReleaseEarmarks {
            policy: "other".into(),
            reason: ReleaseReason::SourceRemoved {
                source: position("vault"),
            },
        },
    ];
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("identical starting stores");
    let individual = reference.open();
    apply_individually(&individual, run.run, &ops, &desired);
    let expected = snapshot(&individual);
    fixture
        .open()
        .apply_state_ops(run.run, &ops, &desired)
        .expect("batch");
    let reopened = fixture.open();
    assert_eq!(snapshot(&reopened), expected);
    reopened
        .apply_state_ops(run.run, &ops, &desired)
        .expect("retry");
    assert_eq!(snapshot(&reopened), expected);
    reopened.verify_invariants().expect("conserved");
    // Both the partial and full reservations become available on release.
    // The next batch must split only what has just become free.
    for store in [&reopened, &individual] {
        store.release_reservations(run.run).expect("release holds");
    }
    apply_individually(&individual, run.run, &ops, &desired);
    reopened
        .apply_state_ops(run.run, &ops, &desired)
        .expect("batch after release");
    assert_eq!(snapshot(&reopened), snapshot(&individual));
    assert_eq!(
        earmark_of(&reopened, &fully_reserved).state,
        EarmarkState::Exhausted
    );
    reopened
        .verify_invariants()
        .expect("conserved after release");

    for store in [&reopened, &individual] {
        store
            .drop_reorged(Chain::Base, block_hash(at))
            .expect("reorg");
        store.verify_invariants().expect("valid after reorg");
    }
    assert_eq!(snapshot(&reopened), snapshot(&individual));
    assert_eq!(snapshot(&reopened).earmarks, Vec::new());
}

#[test]
fn state_store_resplit_batch_reports_first_failure_and_rolls_back() {
    let (fixture, store, run) = state_ops_store();
    let before = snapshot(&store);
    let mut desired = compound_v2();
    desired.insert(
        "retired".into(),
        CompiledPolicy {
            name: "retired".into(),
            ..policy(policy_id(2), &[])
        },
    );
    // The first valid edit writes children before the next edit fails.
    for (last, reason) in [
        (resplit_op(), PolicyRefusal::SharesCannotSplit),
        (edit_policy("compound", 2, 2), PolicyRefusal::SameVersion),
        (edit_policy("compound", 3, 3), PolicyRefusal::OtherVersion),
        (edit_policy("missing", 1, 2), PolicyRefusal::NotDesired),
    ] {
        let mut ops = [
            resplit_op(),
            edit_policy("retired", 1, 2),
            resplit_op(),
            last,
        ];
        assert!(matches!(
            store.apply_state_ops(run.run, &ops, &desired),
            Err(StateError::PolicyOp { policy, reason: PolicyRefusal::SharesCannotSplit }) if policy == "retired"
        ));
        ops.rotate_right(1);
        assert!(matches!(
            store.apply_state_ops(run.run, &ops, &desired),
            Err(StateError::PolicyOp { reason: actual, .. }) if actual == reason
        ));
    }
    drop(store);
    assert_eq!(snapshot(&fixture.open()), before);
}

#[test]
fn state_store_resplit_batch_matches_individual_selection_when_a_child_reuses_a_key() {
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let key = earmark_key_of(source, 0, 1, 0);
    let middle = EarmarkKey { part: 1, ..key };
    let later = EarmarkKey { part: 2, ..key };
    let ops = [
        resplit_op(),
        edit_policy("compound", 3, 2),
        resplit_op(),
        resplit_op(),
    ];
    let desired = BTreeMap::from([("compound".to_owned(), policy(policy_id(2), &[10_000]))]);

    // A damaged tail outside the active index reports part 1 at part 3. Two
    // children overwrite part 2 before its turn. The same edit must still see
    // the original reserved parent, but a later edit must see the last child.
    for version in [1, 3] {
        let fixture = Fixture::new();
        let store = fixture.open();
        let first = earmark(key, "compound", at, 100);
        let second = earmark(middle, "compound", at, 150);
        let mut third = earmark(later, "compound", at, 200);
        third.policy_id = policy_id(version);
        harvest(&store, source, HOLDER, at, vec![first, second, third]);
        let run = apply_run(run_id(0xa1), HOLDER, 0);
        store.begin_run(&run).expect("run");
        store
            .reserve_earmarks(run.run, &[(later, 40)])
            .expect("reserve");
        drop(store);
        let wrong = earmark(middle, "compound", at, 1);
        overwrite_earmark(&fixture, &EarmarkKey { part: 3, ..key }, &wrong);

        let reference = Fixture::new();
        std::fs::copy(&fixture.path, &reference.path).expect("identical starting stores");
        let individual = reference.open();
        apply_individually(&individual, run.run, &ops, &desired);
        fixture
            .open()
            .apply_state_ops(run.run, &ops, &desired)
            .expect("batch");
        assert_eq!(snapshot(&fixture.open()), snapshot(&individual));
    }
}

#[test]
fn state_store_resplit_keeps_pending_parts_in_the_last_of_several_logs() {
    let fixture = Fixture::new();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let key = |log_index, part| EarmarkKey {
        log_index,
        part,
        ..earmark_key_of(source, 0, 1, 0)
    };
    let last = u32::MAX;
    let mut rows: Vec<_> = [6, 4, 2, 0]
        .map(|offset| {
            earmark(
                key(last - offset, 0),
                "compound",
                at,
                100 + u128::from(offset),
            )
        })
        .into();
    let pending = key(last, 2);
    rows.push(earmark(pending, "compound", at, 200));
    harvest(&fixture.open(), source, HOLDER, at, rows);
    let run = run_id(0xa1);
    fixture
        .open()
        .begin_run(&apply_run(run, HOLDER, 0))
        .expect("begin");
    fixture
        .open()
        .reserve_earmarks(run, &[(pending, 40)])
        .expect("reserve");
    // The first child in the last log reuses part 2. That original parent
    // must survive even though part 0 ends a run across several logs.
    overwrite_earmark(
        &fixture,
        &key(last, 3),
        &earmark(key(last, 1), "compound", at, 1),
    );
    let desired = BTreeMap::from([("compound".into(), policy(policy_id(2), &[10_000]))]);
    let ops = [1, 3, 4, 5].map(|from| edit_policy("compound", from, 2));
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy");
    apply_individually(&reference.open(), run, &ops, &desired);
    fixture
        .open()
        .apply_state_ops(run, &ops, &desired)
        .expect("batch");
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
}

#[test]
fn state_store_resplit_displaces_pending_parents_on_several_legs() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let key = |leg, part| EarmarkKey {
        part,
        ..earmark_key_of(source, 0, 1, leg)
    };
    let mut parents = Vec::new();
    let mut holds = Vec::new();
    for leg in 0..4 {
        for part in 0..96 {
            let mut row = earmark(key(leg, part), "compound", at, 1_000 + u128::from(part));
            if leg == 2 && part == 95 {
                row.policy_id = policy_id(3);
            }
            parents.push(row);
        }
        holds.extend([(key(leg, 62), 1_062), (key(leg, 95), 31)]);
    }
    harvest(&store, source, HOLDER, at, parents);
    let run = run_id(0xa1);
    store.begin_run(&apply_run(run, HOLDER, 0)).expect("begin");
    store.reserve_earmarks(run, &holds).expect("reserve");
    drop(store);

    // Each malformed tail points the next child at part 95. Many children
    // overwrite it before its turn. Only legs 0, 1 and 3 have a parent
    // in this edit there. A later edit must see the last child on leg 2.
    for leg in 0..4 {
        overwrite_earmark(
            &fixture,
            &key(leg, 96),
            &earmark(key(leg, 94), "compound", at, 1),
        );
    }
    let desired = BTreeMap::from([("compound".into(), policy(policy_id(2), &[2_500; 4]))]);
    let ops = [1, 3, 4, 5].map(|from| edit_policy("compound", from, 2));
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy");
    apply_individually(&reference.open(), run, &ops, &desired);

    let limited = Fixture::new();
    std::fs::copy(&fixture.path, &limited.path).expect("copy");
    fixture
        .open()
        .apply_state_ops(run, &ops, &desired)
        .expect("batch");
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));

    // The last leg fills only after many children have been written.
    let tail = key(3, u16::MAX - 70);
    overwrite_earmark(&limited, &tail, &earmark(tail, "compound", at, 1));
    let before = snapshot(&limited.open());
    assert!(matches!(
        limited.open().apply_state_ops(run, &ops, &desired),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::LegFull
        })
    ));
    assert_eq!(snapshot(&limited.open()), before);
}

#[test]
fn state_store_resplit_late_refusal_rolls_back_earlier_windows() {
    let fixture = Fixture::new();
    let name = |i| format!("policy{i}");
    // Sixty-five distinct transactions grow each list to 128 slots. At
    // eighteen targets the selection crosses the sparse planning threshold.
    let run = policy_harvests(&fixture.open(), 18, 65, name);
    let mut desired = BTreeMap::new();
    let mut ops = Vec::new();
    for i in 0..18 {
        let mut target = policy(policy_id(2), &[7_500, 2_500]);
        target.name = name(i);
        target.sources = vec![vault(i)];
        ops.push(edit_policy(&target.name, 1, 2));
        desired.insert(target.name.clone(), target);
    }
    let before = snapshot(&fixture.open());
    let mut refused = desired.clone();
    refused
        .get_mut(&name(17))
        .expect("last policy")
        .legs
        .clear();
    assert!(matches!(
        fixture.open().apply_state_ops(run, &ops, &refused),
        Err(StateError::PolicyOp { policy, reason: PolicyRefusal::SharesCannotSplit }) if policy == name(17)
    ));
    assert_eq!(snapshot(&fixture.open()), before);

    let individual = Fixture::new();
    std::fs::copy(&fixture.path, &individual.path).expect("identical stores");
    apply_individually(&individual.open(), run, &ops, &desired);
    let expected = snapshot(&individual.open());
    for _ in 0..2 {
        fixture
            .open()
            .apply_state_ops(run, &ops, &desired)
            .expect("batch");
        assert_eq!(snapshot(&fixture.open()), expected);
    }
}

#[test]
fn state_store_resplit_retry_checks_edits_after_the_first_window() {
    let (fixture, run) = single_log_fixture(2);
    let store = fixture.open();
    let mut desired = compound_v2();
    // The first window is empty even though the last edit has work.
    let mut ops = vec![edit_policy("compound", 3, 2); 256];
    ops.push(resplit_op());
    store.apply_state_ops(run, &ops, &desired).expect("initial");
    let before = snapshot(&store);
    ops.pop();

    // Every active row already has the desired version. The last edit
    // must still be checked, including when it selects by compiled name.
    ops.push(edit_policy("compound", 2, 2));
    assert!(matches!(
        store.apply_state_ops(run, &ops, &desired),
        Err(StateError::PolicyOp {
            reason: PolicyRefusal::SameVersion,
            ..
        })
    ));
    assert_eq!(snapshot(&store), before);
    ops.pop();
    desired.insert("alias".into(), policy(policy_id(3), &[10_000]));
    ops.push(edit_policy("alias", 2, 3));
    store.apply_state_ops(run, &ops, &desired).expect("alias");
    assert_eq!(
        snapshot(&store)
            .earmarks
            .iter()
            .filter(|row| row.policy_id == policy_id(3))
            .map(|row| row.received)
            .sum::<u128>(),
        2_001
    );
    store.verify_invariants().expect("conservation");
}

#[test]
fn state_store_resplit_empty_retry_stops_skipping_at_a_late_alias() {
    let (fixture, run) = single_log_fixture(3);
    let mut desired = compound_v2();
    let mut edits = vec![resplit_op(); 767];
    fixture
        .open()
        .apply_state_ops(run, &[resplit_op()], &desired)
        .expect("all active parents now have version 2");

    // Two whole windows and most of a third have no work. The alias
    // produces version 3 in the last slot, so the next window must read it.
    desired.insert("alias".into(), policy(policy_id(3), &[10_000]));
    let tail = [edit_policy("alias", 2, 3), edit_policy("compound", 3, 2)];
    edits.extend_from_slice(&tail);
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy");
    apply_individually(&reference.open(), run, &tail, &desired);
    fixture
        .open()
        .apply_state_ops(run, &edits, &desired)
        .expect("alias and later re-split");
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
    fixture.open().verify_invariants().expect("conserved");
}

#[test]
fn state_store_resplit_rereads_alias_children_across_empty_windows() {
    let (fixture, run) = single_log_fixture(2);
    let mut desired = compound_v2();
    desired.insert("alias".into(), policy(policy_id(3), &[10_000]));
    let alias = edit_policy("alias", 2, 3);
    let last = edit_policy("compound", 3, 2);
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy");
    apply_individually(
        &reference.open(),
        run,
        &[resplit_op(), alias.clone(), last.clone()],
        &desired,
    );

    // The first window has a parent. The alias closes the first half
    // of the five remaining windows, creating work in the final window.
    let mut ops = vec![resplit_op()];
    ops.resize(1_023, edit_policy("compound", 4, 2));
    ops.push(alias);
    ops.resize(1_535, edit_policy("compound", 4, 2));
    ops.push(last);
    fixture
        .open()
        .apply_state_ops(run, &ops, &desired)
        .expect("apply");
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
    fixture.open().verify_invariants().expect("conserved");
}

#[test]
fn state_store_resplit_retry_checks_versions_outside_the_first_window() {
    for from in [1, 3] {
        let (fixture, run) = single_log_fixture(3);
        let desired = compound_v2();
        if from == 3 {
            // The first two parents have the same unrequested version.
            // The last one still matches an edit in the third window.
            let key = EarmarkKey {
                part: 2,
                ..earmark_key_of(run_id(0xb0), 0, 1, 0)
            };
            let mut row = earmark_of(&fixture.open(), &key);
            row.policy_id = policy_id(from);
            overwrite_earmark(&fixture, &key, &row);
        }
        let reference = Fixture::new();
        std::fs::copy(&fixture.path, &reference.path).expect("copy");
        let last = edit_policy("compound", from, 2);
        apply_individually(
            &reference.open(),
            run,
            std::slice::from_ref(&last),
            &desired,
        );
        let mut edits = vec![edit_policy("compound", 4, 2); 512];
        edits.push(last);
        fixture
            .open()
            .apply_state_ops(run, &edits, &desired)
            .expect("late match");
        assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
        fixture.open().verify_invariants().expect("conserved");
    }
}

#[test]
fn state_store_resplit_retry_keeps_late_matches_after_distinct_stale_versions() {
    // After 32 misses we can sort references to 513 edits. A longer
    // request must fall back to scans when the index exceeds its budget.
    for (count, prefix) in [(2_u8, 512), (32, 512), (33, 512), (64, 16_384)] {
        let fixture = Fixture::new();
        let source = run_id(0xb0);
        let at = PLAN_BLOCK + 1;
        let rows = (0..=count)
            .map(|i| EarmarkRecord {
                policy_id: policy_id(i + 3),
                ..earmark(
                    earmark_key_of(source, 0, u32::from(i), 0),
                    "compound",
                    at,
                    1_000,
                )
            })
            .collect();
        let store = fixture.open();
        harvest(&store, source, HOLDER, at, rows);
        let run = run_id(0xa1);
        store.begin_run(&apply_run(run, HOLDER, 0)).expect("run");
        let desired = compound_v2();
        // The matching source sorts before every edit in the prefix.
        let mut edits = vec![edit_policy("compound", 100, 2); prefix];
        edits.push(edit_policy("compound", count + 3, 2));
        store
            .apply_state_ops(run, &edits, &desired)
            .expect("late edit");
        let result = snapshot(&store);
        for i in 0..=count {
            let row = earmark_of(&store, &earmark_key_of(source, 0, u32::from(i), 0));
            assert_eq!(row.spent.len(), usize::from(i == count));
        }
        drop(store);
        let reopened = fixture.open();
        reopened
            .apply_state_ops(run, &edits, &desired)
            .expect("retry");
        assert_eq!(snapshot(&reopened), result);
        reopened.verify_invariants().expect("conserved");
    }
}

#[test]
fn state_store_resplit_sparse_windows_preserve_order_and_retry_at_capacity() {
    // The earliest edit comes last in the active index. All parents
    // compete for the same child part numbers. Cover the old boundary,
    // the last compact slot, and the fallback to ordinary windows.
    for count in [256_u16, 257, 1_024, 2_048, 2_049] {
        let fixture = Fixture::new();
        let source = run_id(0xb0);
        let at = PLAN_BLOCK + 1;
        let root = earmark_key_of(source, 0, 1, 0);
        let version = |part: u16| PolicyId(B256::left_padding_from(&part.to_be_bytes()));
        let rows = (0..count)
            .map(|part| EarmarkRecord {
                policy_id: version(part),
                ..earmark(
                    EarmarkKey { part, ..root },
                    "compound",
                    at,
                    1000 + u128::from(part),
                )
            })
            .collect();
        let store = fixture.open();
        harvest(&store, source, HOLDER, at, rows);
        let run = run_id(0xa1);
        store.begin_run(&apply_run(run, HOLDER, 0)).expect("run");
        let desired = BTreeMap::from([("compound".into(), policy(policy_id(2), &[10_000]))]);
        let mut ops = Vec::new();
        for part in (0..count).rev() {
            if count < 1_024 {
                ops.extend(vec![edit_policy("compound", 9, 2); 3]);
            }
            ops.push(StateOp::ResplitEarmarks {
                policy: "compound".into(),
                from: version(part),
                to: policy_id(2),
            });
        }
        // A repeated edit must not move the first version to the end.
        ops.push(StateOp::ResplitEarmarks {
            policy: "compound".into(),
            from: version(count - 1),
            to: policy_id(2),
        });
        store.apply_state_ops(run, &ops, &desired).expect("batch");
        let result = snapshot(&store);
        let children: Vec<_> = result
            .earmarks
            .iter()
            .filter(|row| row.policy_id == policy_id(2))
            .map(|row| (row.key.part, row.received))
            .collect();
        let expected: Vec<_> = (count..)
            .zip((0..count).rev().map(|part| 1000 + u128::from(part)))
            .collect();
        assert_eq!(children, expected);
        drop(store);
        let reopened = fixture.open();
        reopened
            .apply_state_ops(run, &ops, &desired)
            .expect("retry");
        assert_eq!(snapshot(&reopened), result);
        reopened.verify_invariants().expect("conserved");
    }
}

/// One harvest log split into many parts of the same leg.
fn single_log_fixture(parts: u16) -> (Fixture, RunId) {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let key = earmark_key_of(source, 0, 1, 0);
    let parents = (0..parts)
        .map(|part| {
            earmark(
                EarmarkKey { part, ..key },
                "compound",
                at,
                1_000 + u128::from(part),
            )
        })
        .collect();
    harvest(&store, source, HOLDER, at, parents);
    let run = apply_run(run_id(0xa1), HOLDER, 0);
    store.begin_run(&run).expect("run");
    (fixture, run.run)
}

#[test]
fn state_store_resplit_streams_sparse_parts_after_the_selection_fills() {
    let fixture = Fixture::new();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let key = |part| EarmarkKey {
        part,
        ..earmark_key_of(source, 0, 1, 0)
    };
    // Alternating gaps of two and one force a new run every pair.
    // One edit exceeds 128 KiB even with a shared transaction hash.
    let last = 33_000;
    let rows = (0..=last)
        .filter(|part| part % 3 != 1)
        .map(|part| earmark(key(part), "compound", at, 1_000 + u128::from(part)))
        .collect();
    harvest(&fixture.open(), source, HOLDER, at, rows);
    let run = run_id(0xa1);
    let store = fixture.open();
    store.begin_run(&apply_run(run, HOLDER, 0)).expect("run");
    store
        .reserve_earmarks(run, &[(key(2), 1_002), (key(last), 37)])
        .expect("reserve");
    drop(store);

    // A damaged tail makes each child overwrite the last parent before
    // its turn. The original reservation and remainder must survive.
    overwrite_earmark(
        &fixture,
        &key(u16::MAX),
        &earmark(key(last - 1), "compound", at, 1),
    );
    let desired = BTreeMap::from([("compound".into(), policy(policy_id(2), &[10_000]))]);
    let ops = [1, 3, 4, 5].map(|from| edit_policy("compound", from, 2));
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy");
    apply_individually(&reference.open(), run, &ops, &desired);
    fixture
        .open()
        .apply_state_ops(run, &ops, &desired)
        .expect("batch");
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
}

#[test]
fn state_store_resplit_many_parts_preserves_order_and_rolls_back_a_full_leg() {
    let (fixture, run) = single_log_fixture(128);
    let key = earmark_key_of(run_id(0xb0), 0, 1, 0);
    let last = EarmarkKey { part: 127, ..key };
    fixture
        .open()
        .reserve_earmarks(run, &[(key, 1_000), (last, 37)])
        .expect("reserve");
    let ops = [1, 3, 4, 5].map(|from| edit_policy("compound", from, 2));
    let desired = compound_v2();
    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("identical stores");
    let individual = reference.open();
    apply_individually(&individual, run, &ops, &desired);
    fixture
        .open()
        .apply_state_ops(run, &ops, &desired)
        .expect("batch");
    let reopened = fixture.open();
    assert_eq!(snapshot(&reopened), snapshot(&individual));
    reopened.verify_invariants().expect("conserved");

    // Leave room for one child on leg 0. Failure on the next parent must
    // roll back the first parent's children and spend in the same log.
    let (limited, run) = single_log_fixture(128);
    let tail = EarmarkKey {
        part: u16::MAX - 1,
        ..key
    };
    overwrite_earmark(
        &limited,
        &tail,
        &earmark(tail, "compound", PLAN_BLOCK + 1, 1),
    );
    let before = snapshot(&limited.open());
    assert!(matches!(
        limited.open().apply_state_ops(run, &ops, &desired),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::LegFull
        })
    ));
    assert_eq!(snapshot(&limited.open()), before);
}

#[test]
fn state_store_resplit_batch_preserves_scan_errors_and_rolls_back_earlier_logs() {
    let (fixture, run) = release_fixture(4, 1);
    let mut full = earmark_of(&fixture.open(), &earmark_key_of(run_id(1), 0, 1, 0));
    full.key.part = u16::MAX;
    overwrite_earmark(&fixture, &full.key, &full);
    let mut last = earmark_of(&fixture.open(), &earmark_key_of(run_id(1), 0, 3, 0));
    let ops = [
        resplit_op(),
        edit_policy("compound", 3, 2),
        resplit_op(),
        resplit_op(),
    ];
    let desired = compound_v2();
    let attempt = || {
        let before = snapshot(&fixture.open());
        let error = fixture
            .open()
            .apply_state_ops(run, &ops, &desired)
            .expect_err("invalid ledger");
        assert_eq!(snapshot(&fixture.open()), before);
        error
    };
    // Log 0 has already written a child when the allocator reaches the full leg.
    assert!(matches!(
        attempt(),
        StateError::InvalidRecord {
            reason: RecordRefusal::LegFull
        }
    ));
    // A bad reservation in this edit is a scan error, before any leg allocation.
    // If it belongs to the next edit, the first edit's allocation fails first.
    last.reserved = Some((run, last.received + 1));
    overwrite_earmark(&fixture, &last.key, &last);
    assert!(
        matches!(attempt(), StateError::Conservation { key, reason: ConservationBreach::ClaimsExceedReceived } if key == last.key)
    );
    last.policy_id = policy_id(3);
    overwrite_earmark(&fixture, &last.key, &last);
    assert!(matches!(
        attempt(),
        StateError::InvalidRecord {
            reason: RecordRefusal::LegFull
        }
    ));
}

#[test]
fn state_store_resplit_reselects_alias_children_before_a_later_refusal() {
    let (fixture, run) = single_log_fixture(3);
    let mut desired = compound_v2();
    desired.insert("alias".into(), policy(policy_id(3), &[10_000]));
    // Both groups are long enough to batch. The first creates version 2,
    // the alias consumes it, and the second must now select version 3.
    let mut edits = vec![resplit_op(); 4];
    edits.push(edit_policy("alias", 2, 3));
    edits.extend(vec![edit_policy("compound", 3, 2); 4]);

    let before = snapshot(&fixture.open());
    let mut refused = desired.clone();
    refused.insert("refused".into(), policy(policy_id(4), &[]));
    let mut failed = edits.clone();
    failed.push(edit_policy("refused", 2, 4));
    failed.push(edit_policy("missing", 1, 2));
    assert!(matches!(
        fixture.open().apply_state_ops(run, &failed, &refused),
        Err(StateError::PolicyOp {
            reason: PolicyRefusal::SharesCannotSplit,
            ..
        })
    ));
    assert_eq!(snapshot(&fixture.open()), before);

    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy");
    apply_individually(&reference.open(), run, &edits, &desired);
    fixture
        .open()
        .apply_state_ops(run, &edits, &desired)
        .expect("batch");
    assert_eq!(snapshot(&fixture.open()), snapshot(&reference.open()));
    fixture.open().verify_invariants().expect("conserved");
}

#[test]
fn state_store_resplit_alias_can_select_children_from_an_earlier_edit() {
    let (_fixture, store, run) = state_ops_store();
    let mut desired = compound_v2();
    // The scalar path selects by the compiled name, even when the map key differs.
    desired.insert("alias".into(), policy(policy_id(3), &[10_000]));
    let ops = [
        resplit_op(),
        edit_policy("alias", 2, 3),
        resplit_op(),
        resplit_op(),
    ];
    store
        .apply_state_ops(run.run, &ops, &desired)
        .expect("alias");
    let rows = snapshot(&store).earmarks;
    assert_eq!(
        rows.iter()
            .filter(|row| row.policy_id == policy_id(3))
            .map(|row| row.received)
            .sum::<u128>(),
        600 + 401 + 50,
        "the alias must see both new children and pre-existing version 2 rows"
    );
    store
        .verify_invariants()
        .expect("conserved across both edits");
}

#[test]
fn state_store_a_resplit_unlocks_a_residual_for_its_new_leg() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let key = earmark_key_of(source, 0, 1, 0);
    let locked = EarmarkRecord {
        kind: EarmarkKind::Residual,
        locked_to: Some(hpm_execution_ir::model::BucketDestination::Hold),
        ..earmark(key, "compound", PLAN_BLOCK + 1, 100)
    };
    harvest(&store, source, HOLDER, PLAN_BLOCK + 1, vec![locked]);
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .apply_state_ops(run.run, &[resplit_op()], &compound_v2())
        .expect("re-split");
    let children: Vec<EarmarkRecord> = snapshot(&store)
        .earmarks
        .into_iter()
        .filter(|record| record.policy_id == policy_id(0x02))
        .collect();
    assert_eq!(children.len(), 3);
    assert!(
        children
            .iter()
            .all(|child| child.kind == EarmarkKind::Residual && child.locked_to.is_none()),
        "the new legs decide where a re-split residual goes"
    );
    store.verify_invariants().expect("conservation holds");
}

#[test]
fn state_store_verify_invariants_checks_what_a_resplit_gave_its_children() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let key = earmark_key_of(source, 0, 1, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(key, "compound", PLAN_BLOCK + 1, 100)],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let desired = BTreeMap::from([(
        "compound".to_owned(),
        policy(policy_id(0x02), &[7_000, 3_000]),
    )]);
    store
        .apply_state_ops(run.run, &[resplit_op()], &desired)
        .expect("re-split");
    store
        .verify_invariants()
        .expect("the children received 70 and 30");
    let child = snapshot(&store)
        .earmarks
        .into_iter()
        .find(|record| record.policy_id == policy_id(0x02))
        .expect("a child");
    drop(store);
    // Each child is conserved on its own, so only the family check sees the extra tokens.
    let db = redb::Database::open(&fixture.path).expect("raw open");
    let txn = db.begin_write().expect("write");
    let minted = EarmarkRecord {
        received: 7_000,
        ..child
    };
    let row = serde_json::json!({
        "schema_version": 1,
        "holder": HOLDER,
        "resplit_from": key,
        "record": minted,
    });
    txn.open_table(RAW_EARMARKS)
        .expect("earmarks")
        .insert(
            &earmark_key(&minted.key),
            serde_json::to_vec(&row).expect("bytes").as_slice(),
        )
        .expect("insert");
    txn.commit().expect("commit");
    drop(db);
    let error = fixture
        .open()
        .verify_invariants()
        .expect_err("the re-split minted tokens");
    assert!(matches!(
        error,
        StateError::Conservation {
            key: parent,
            reason: ConservationBreach::ResplitChildren,
        } if parent == key
    ));
}

#[test]
fn state_store_state_ops_release_unmanage_and_forget() {
    let (_fixture, store, run) = state_ops_store();
    let ops = [
        StateOp::ReleaseEarmarks {
            policy: "retired".into(),
            reason: ReleaseReason::PolicyRemoved,
        },
        StateOp::Unmanage {
            resource: position("vault"),
            ends_at: None,
        },
        StateOp::Forget {
            resource: position("old"),
        },
    ];
    let retired = earmark_key_of(run_id(0xb0), 0, 3, 0);
    store
        .reserve_earmarks(run.run, &[(retired, 20)])
        .expect("the run reserves part of the retired earmark");
    store
        .apply_state_ops(run.run, &ops, &BTreeMap::new())
        .expect("applied");
    let after = snapshot(&store);
    store
        .apply_state_ops(run.run, &ops, &BTreeMap::new())
        .expect("applying again is a no-op");
    assert_eq!(snapshot(&store), after);

    let released = earmark_of(&store, &retired);
    assert!(matches!(
        released.spent.as_slice(),
        [EarmarkSpend {
            destination: SpendDestination::Released,
            amount: 57,
            ..
        }]
    ));
    assert_eq!(
        released.reserved,
        Some((run.run, 20)),
        "the reservation survives"
    );
    store
        .release_reservations(run.run)
        .expect("the run releases");
    assert_eq!(
        earmark_of(&store, &retired).state,
        EarmarkState::Spendable,
        "the reserved 20 return to the earmark"
    );
    assert_eq!(
        after.bindings.get(&position("vault")).map(|b| b.management),
        Some(Management::Unmanaged)
    );
    assert!(!after.bindings.contains_key(&position("old")));
    store
        .verify_invariants()
        .expect("conservation holds across the release");

    let missing = [StateOp::Unmanage {
        resource: position("nowhere"),
        ends_at: None,
    }];
    let error = store
        .apply_state_ops(run.run, &missing, &BTreeMap::new())
        .expect_err("unbound");
    assert_eq!(error.diag_code(), DiagCode::E6102);
}

#[test]
fn state_store_release_for_a_removed_source_keeps_the_sources_in_scope() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let at = PLAN_BLOCK + 1;
    let kept = earmark_key_of(source, 0, 1, 0);
    let gone = earmark_key_of(source, 0, 2, 0);
    let other_detached = earmark_key_of(source, 0, 3, 0);
    harvest(
        &store,
        source,
        HOLDER,
        at,
        vec![
            earmark(kept, "compound", at, 100),
            EarmarkRecord {
                source: position("other"),
                ..earmark(gone, "compound", at, 40)
            },
            EarmarkRecord {
                source: position("third"),
                ..earmark(other_detached, "compound", at, 25)
            },
        ],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    // The desired policy still attaches `position.vault` only: `position.other` and
    // `position.third` are detached.
    let desired = BTreeMap::from([("compound".to_owned(), policy(policy_id(0x01), &[10_000]))]);
    let release = |reason| {
        [StateOp::ReleaseEarmarks {
            policy: "compound".into(),
            reason,
        }]
    };
    // Releasing `position.other` frees ONLY `position.other`, leaving both `position.vault`
    // (still attached) and `position.third` (another detached source) untouched.
    store
        .apply_state_ops(
            run.run,
            &release(ReleaseReason::SourceRemoved {
                source: position("other"),
            }),
            &desired,
        )
        .expect("released");
    assert_eq!(
        earmark_of(&store, &kept).spent,
        Vec::new(),
        "the source still attached keeps its earmark"
    );
    assert_eq!(
        earmark_of(&store, &other_detached).spent,
        Vec::new(),
        "an unmentioned detached source keeps its earmark until named"
    );
    let released = earmark_of(&store, &gone);
    assert!(matches!(
        released.spent.as_slice(),
        [EarmarkSpend {
            destination: SpendDestination::Released,
            amount: 40,
            ..
        }]
    ));
    assert_eq!(released.state, EarmarkState::Exhausted);
    store.verify_invariants().expect("conservation holds");

    let error = store
        .apply_state_ops(run.run, &release(ReleaseReason::PolicyRemoved), &desired)
        .expect_err("the policy is still desired");
    assert_eq!(error.diag_code(), DiagCode::E5038);
    let error = store
        .apply_state_ops(
            run.run,
            &release(ReleaseReason::SourceRemoved {
                source: position("third"),
            }),
            &BTreeMap::new(),
        )
        .expect_err("a removed source names a desired policy");
    assert_eq!(error.diag_code(), DiagCode::E5038);
    store
        .apply_state_ops(
            run.run,
            &release(ReleaseReason::PolicyRemoved),
            &BTreeMap::new(),
        )
        .expect("the removed policy releases everything");
    assert_eq!(earmark_of(&store, &kept).state, EarmarkState::Exhausted);
    assert_eq!(
        earmark_of(&store, &other_detached).state,
        EarmarkState::Exhausted
    );
    store.verify_invariants().expect("conservation holds");
}

#[test]
fn state_store_release_refuses_source_still_attached() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa2), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let desired = BTreeMap::from([("compound".to_owned(), policy(policy_id(0x01), &[10_000]))]);
    let ops = [StateOp::ReleaseEarmarks {
        policy: "compound".into(),
        reason: ReleaseReason::SourceRemoved {
            source: position("vault"),
        },
    }];
    let error = store
        .apply_state_ops(run.run, &ops, &desired)
        .expect_err("a still-attached source cannot be released as removed");
    assert_eq!(error.diag_code(), DiagCode::E5038);
    assert!(matches!(
        error,
        StateError::PolicyOp {
            reason: PolicyRefusal::SourceStillAttached,
            ..
        }
    ));
}

fn vault(index: u32) -> ResourceAddress {
    position(&format!("vault_{index:03}"))
}

fn detach(index: u32) -> StateOp {
    StateOp::ReleaseEarmarks {
        policy: "compound".into(),
        reason: ReleaseReason::SourceRemoved {
            source: vault(index),
        },
    }
}

/// Each completed harvest leaves one earmark per source for the next run.
fn policy_harvests(
    store: &StateStore,
    sources: u32,
    harvests: u8,
    policy_name: impl Fn(u32) -> String,
) -> RunId {
    for round in 1..=harvests {
        let run = apply_run(run_id(round), HOLDER, 1);
        let at = PLAN_BLOCK + u64::from(round);
        let earmarks = (0..sources)
            .map(|i| EarmarkRecord {
                source: vault(i),
                ..earmark(earmark_key_of(run.run, 0, i, 0), &policy_name(i), at, 1_000)
            })
            .collect();
        store.begin_run(&run).expect("harvest begins");
        land(
            store,
            &run,
            0,
            PendingKind::Harvest {
                resources: (0..sources).map(vault).collect(),
            },
            &SettleOutcome {
                earmarks,
                ..outcome(at)
            },
        );
        store
            .advance_run(run.run, 1, RunState::Finished)
            .expect("harvest finishes");
    }
    let mut run = apply_run(run_id(0xcd), HOLDER, 0);
    run.artifact
        .blocks
        .insert(Chain::Base, block(PLAN_BLOCK + u64::from(harvests) + 1));
    store.begin_run(&run).expect("run begins");
    run.run
}

/// The partial reservation keeps the first row active even after a release.
fn release_fixture(sources: u32, harvests: u8) -> (Fixture, RunId) {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = policy_harvests(&store, sources, harvests, |_| "compound".into());
    store
        .reserve_earmarks(run, &[(earmark_key_of(run_id(1), 0, 0, 0), 100)])
        .expect("partial reservation");
    (fixture, run)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn state_store_release_batches_match_individual_ops(
        first in prop::collection::vec(0_u32..5, 4..12),
        second in prop::collection::vec(0_u32..7, 4..12),
    ) {
        let (fixture, run) = release_fixture(8, 2);
        fixture.open().reserve_earmarks(run, &[(earmark_key_of(run_id(1), 0, 1, 0), 1_000)])
            .expect("full reservation");
        let reference = Fixture::new();
        std::fs::copy(&fixture.path, &reference.path).expect("identical starting stores");
        let desired = compound_v2();
        // Target both reservations and repeat the first. Source 6 is first touched after the
        // re-split, so the second scan has to see and release its new children.
        let mut ops = vec![detach(0), detach(1), detach(0)];
        ops.extend(first.into_iter().map(detach));
        ops.extend([resplit_op(), detach(6)]);
        ops.extend(second.into_iter().map(detach));

        let individual = reference.open();
        apply_individually(&individual, run, &ops, &desired);
        let expected = snapshot(&individual);
        let store = fixture.open();
        store.apply_state_ops(run, &ops, &desired).expect("batch");
        prop_assert_eq!(&snapshot(&store), &expected);
        drop(store);
        let reopened = fixture.open();
        prop_assert_eq!(&snapshot(&reopened), &expected);
        reopened.apply_state_ops(run, &ops, &desired).expect("retry");
        prop_assert_eq!(snapshot(&reopened), expected);
        prop_assert_eq!(
            reopened.unsettled_sources().expect("active"),
            individual.unsettled_sources().expect("active"),
        );
        reopened.verify_invariants().expect("conserved after reopen");
    }
}

#[test]
fn state_store_release_batch_rolls_back_on_a_later_failure() {
    let (fixture, store, run) = state_ops_store();
    let before = snapshot(&store);
    let mut desired = compound_v2();
    desired
        .get_mut("compound")
        .expect("desired policy")
        .sources
        .clear();
    let retired = StateOp::ReleaseEarmarks {
        policy: "retired".into(),
        reason: ReleaseReason::PolicyRemoved,
    };
    let releases = [
        retired.clone(),
        detach(8),
        retired,
        StateOp::ReleaseEarmarks {
            policy: "compound".into(),
            reason: ReleaseReason::SourceRemoved {
                source: position("vault"),
            },
        },
    ];
    let mut ops = releases.to_vec();
    ops.push(StateOp::Unmanage {
        resource: position("missing"),
        ends_at: None,
    });
    ops.push(StateOp::ReleaseEarmarks {
        policy: "compound".into(),
        reason: ReleaseReason::PolicyRemoved,
    });
    assert!(matches!(
        store.apply_state_ops(run.run, &ops, &desired),
        Err(StateError::BindingNotFound { .. })
    ));
    drop(store);
    let reopened = fixture.open();
    assert_eq!(snapshot(&reopened), before);
    reopened.verify_invariants().expect("no partial writes");

    reopened
        .apply_state_ops(run.run, &releases, &desired)
        .expect("mixed releases");
    for row in snapshot(&reopened).earmarks {
        assert_eq!(row.state, EarmarkState::Exhausted);
        assert_eq!(row.spent.len(), 1);
    }
}

#[test]
fn state_store_release_batch_reports_errors_in_op_order() {
    let (fixture, run) = release_fixture(4, 1);
    let desired = compound_v2();
    let rows = snapshot(&fixture.open()).earmarks;
    // The first invalid row in index order is the last target in the request.
    for mut row in rows {
        if matches!(row.key.log_index, 0 | 3) {
            row.spent.push(spend(run, 0, PLAN_BLOCK + 2, 1_001));
            overwrite_earmark(&fixture, &row.key, &row);
        }
    }
    let store = fixture.open();
    let before = snapshot(&store);
    let mut ops = vec![detach(1), detach(3), detach(2), detach(0)];
    let check_first_error = |ops: &[StateOp]| {
        assert!(matches!(
            store.apply_state_ops(run, ops, &desired),
            Err(StateError::Conservation { key, reason: ConservationBreach::ClaimsExceedReceived })
                if key.log_index == 3
        ));
        assert_eq!(snapshot(&store), before);
    };
    check_first_error(&ops);
    ops.push(StateOp::ReleaseEarmarks {
        policy: "compound".into(),
        reason: ReleaseReason::PolicyRemoved,
    });
    check_first_error(&ops);
    ops.rotate_right(1);
    assert!(matches!(
        store.apply_state_ops(run, &ops, &desired),
        Err(StateError::PolicyOp {
            reason: PolicyRefusal::StillDesired,
            ..
        })
    ));
}

#[test]
fn state_store_release_batch_stops_at_the_first_policy_refusal() {
    let (fixture, run) = release_fixture(6, 1);
    // A later target would fail conservation if the scan planned past the refusal.
    let mut later = earmark_of(&fixture.open(), &earmark_key_of(run_id(1), 0, 5, 0));
    later.spent.push(spend(run, 0, PLAN_BLOCK + 2, 1_001));
    overwrite_earmark(&fixture, &later.key, &later);
    let store = fixture.open();
    let before = snapshot(&store);
    let mut policy = policy(policy_id(1), &[10_000]);
    policy.sources = vec![vault(4)];
    let desired = BTreeMap::from([("compound".to_owned(), policy)]);
    let ops = [0, 1, 2, 3, 4, 5].map(detach);
    assert!(matches!(
        store.apply_state_ops(run, &ops, &desired),
        Err(StateError::PolicyOp {
            reason: PolicyRefusal::SourceStillAttached,
            ..
        })
    ));
    drop(store);
    assert_eq!(snapshot(&fixture.open()), before);
}

#[test]
fn state_store_release_batch_ignores_stale_active_index_entries() {
    let (fixture, run) = release_fixture(4, 1);
    let store = fixture.open();
    let other = run_id(0x80);
    let key = earmark_key_of(other, 0, 0, 0);
    harvest(
        &store,
        other,
        OTHER_HOLDER,
        PLAN_BLOCK + 1,
        vec![EarmarkRecord {
            source: vault(0),
            ..earmark(key, "compound", PLAN_BLOCK + 1, 500)
        }],
    );
    let before = store
        .snapshot(Chain::Base, OTHER_HOLDER)
        .expect("other holder");
    drop(store);

    // Two stale entries under HOLDER: a foreign primary row and a missing one.
    let db = redb::Database::open(&fixture.path).expect("raw open");
    let txn = db.begin_write().expect("raw write");
    for stale in [key, EarmarkKey { part: 1, ..key }] {
        let index_key: [u8; 76] = [
            binding_prefix(Chain::Base, HOLDER).as_slice(),
            earmark_key(&stale).as_slice(),
        ]
        .concat()
        .try_into()
        .expect("holder index key");
        txn.open_table(RAW_ACTIVE_EARMARKS)
            .expect("active index")
            .insert(&index_key, ())
            .expect("stale entry");
    }
    txn.commit().expect("commit");
    drop(db);

    let ops = [0, 1, 2, 3].map(detach);
    fixture
        .open()
        .apply_state_ops(run, &ops, &compound_v2())
        .expect("release");
    let reopened = fixture.open();
    assert_eq!(
        reopened
            .snapshot(Chain::Base, OTHER_HOLDER)
            .expect("other holder"),
        before
    );
    for row in snapshot(&reopened).earmarks {
        assert_eq!(row.spent.len(), 1);
    }
}

#[test]
fn state_store_release_batch_preserves_scan_errors_on_late_matches() {
    let (fixture, run) = release_fixture(4, 1);
    let store = fixture.open();
    let mut early = earmark_of(&store, &earmark_key_of(run_id(1), 0, 1, 0));
    let mut late = earmark_of(&store, &earmark_key_of(run_id(1), 0, 3, 0));
    drop(store);
    early.spent.push(spend(run, 0, PLAN_BLOCK + 2, 1_001));
    late.schema_version = u16::MAX;
    overwrite_earmark(&fixture, &early.key, &early);
    overwrite_earmark(&fixture, &late.key, &late);

    // Every operation decodes all active rows, but checks conservation only for
    // its own matches. Changing the first target changes which error comes first.
    let store = fixture.open();
    let desired = compound_v2();
    assert!(matches!(
        store.apply_state_ops(run, &[1, 2, 0, 3].map(detach), &desired),
        Err(StateError::Conservation { key, .. }) if key == early.key
    ));
    assert!(matches!(
        store.apply_state_ops(run, &[2, 1, 0, 3].map(detach), &desired),
        Err(StateError::VersionMismatch {
            item: StoreItem::Record(Table::Earmarks),
            found: u16::MAX,
            ..
        })
    ));
}

/// Time only the first write and identical retry on a fresh copy of the seed.
fn time_state_ops(
    seed: &Fixture,
    run: RunId,
    ops: &[StateOp],
    policies: &BTreeMap<String, CompiledPolicy>,
) -> [u128; 2] {
    let fixture = Fixture::new();
    std::fs::copy(&seed.path, &fixture.path).expect("fresh store");
    let store = fixture.open();
    let mut times = [0; 2];
    for time in &mut times {
        let start = std::time::Instant::now();
        store
            .apply_state_ops(run, ops, policies)
            .expect("state ops");
        *time = start.elapsed().as_nanos();
    }
    drop(store);
    fixture.open().verify_invariants().expect("conservation");
    times
}

#[test]
#[ignore = "empirical re-split benchmark"]
fn bench_state_store_resplit_batches() {
    for (count, harvests) in [
        (1, 1),
        (1, 16),
        (2, 4),
        (3, 4),
        (4, 1),
        (4, 4),
        (8, 4),
        (8, 16),
        (64, 16),
        (256, 4),
    ] {
        let seed = Fixture::new();
        let name = |i| format!("policy{i}");
        let run = policy_harvests(&seed.open(), count, harvests, name);
        let mut desired = BTreeMap::new();
        let mut ops = Vec::new();
        for i in 0..count {
            let mut target = policy(policy_id(2), &[7_500, 2_500]);
            target.name = name(i);
            target.sources = vec![vault(i)];
            ops.push(edit_policy(&target.name, 1, 2));
            desired.insert(target.name.clone(), target);
        }
        for trial in 0..=7 {
            let [first_ns, retry_ns] = time_state_ops(&seed, run, &ops, &desired);
            if trial > 0 {
                println!("{count} {harvests} {trial} {first_ns} {retry_ns}");
            }
        }
    }
}

#[test]
#[ignore = "empirical single-log re-split benchmark"]
fn bench_state_store_resplit_single_log() {
    let ops = [1, 3, 4, 5].map(|from| edit_policy("compound", from, 2));
    let desired = compound_v2();
    for count in [1, 16, 256, 4096] {
        let (seed, run) = single_log_fixture(count);
        for trial in 0..=7 {
            let [first_ns, retry_ns] = time_state_ops(&seed, run, &ops, &desired);
            if trial > 0 {
                println!("{count} {trial} {first_ns} {retry_ns}");
            }
        }
    }
}

#[test]
#[ignore = "empirical release benchmark"]
fn bench_state_store_release_batches() {
    for (sources, removed) in [(128, 1), (128, 4), (128, 64), (256, 64)] {
        let (seed, run) = release_fixture(sources, 4);
        let mut desired = policy(policy_id(1), &[10_000]);
        desired.sources = (removed..sources).map(vault).collect();
        let policies = BTreeMap::from([("compound".to_owned(), desired)]);
        let ops: Vec<_> = (0..removed).map(detach).collect();
        for trial in 0..=15 {
            let [first_ns, retry_ns] = time_state_ops(&seed, run, &ops, &policies);
            if trial > 0 {
                println!("{sources} {removed} {trial} {first_ns} {retry_ns}");
            }
        }
    }
}

#[test]
fn state_store_a_run_that_ends_releases_its_reservations() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let key = earmark_key_of(source, 0, 1, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(key, "compound", PLAN_BLOCK + 1, 100)],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .reserve_earmarks(run.run, &[(key, 60)])
        .expect("reserved");
    let number = PLAN_BLOCK + 3;
    land(
        &store,
        &run,
        0,
        swap(),
        &SettleOutcome {
            spends: vec![(key, spend(run.run, 0, number, 40))],
            ..outcome(number)
        },
    );
    assert_eq!(earmark_of(&store, &key).reserved, Some((run.run, 20)));
    store
        .advance_run(run.run, 1, RunState::Finished)
        .expect("finished");
    let left = earmark_of(&store, &key);
    assert_eq!(
        (
            left.reserved,
            remaining(&left).expect("conserved"),
            left.state
        ),
        (None, 60, EarmarkState::Spendable),
        "a finished run gives back what it reserved and did not spend"
    );
    store.verify_invariants().expect("invariants hold");

    let next = apply_run(run_id(0xa2), HOLDER, 1);
    store.begin_run(&next).expect("the next run begins");
    store
        .reserve_earmarks(next.run, &[(key, 60)])
        .expect("the next run reserves what is left");
    assert_eq!(
        usdc_inventory(&store, number, 60),
        (
            U256::ZERO,
            U256::from(1_000_u32),
            Free::Overcommitted {
                deficit: U256::from(940_u32)
            }
        ),
        "an open run's reservation is its ActiveRun hold"
    );
    store
        .advance_run(next.run, 0, aborted())
        .expect("the run aborts");
    assert_eq!(earmark_of(&store, &key).reserved, None);
    assert_eq!(
        usdc_inventory(&store, number, 60),
        (U256::from(60_u8), U256::ZERO, Free::Available(U256::ZERO)),
        "an aborted run's reservation is earmarked again, never free"
    );
    store.verify_invariants().expect("invariants hold");
}

#[test]
fn state_store_forget_keeps_a_binding_an_executable_in_flight_may_settle() {
    let fixture = Fixture::new();
    let store = fixture.open();
    store
        .import_binding(&binding(
            "vault",
            HOLDER,
            BindingOrigin::Imported {
                block: PLAN_BLOCK - 50,
            },
            Finality::Final,
        ))
        .expect("imported");
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let update = PendingKind::Update {
        resource: position("vault"),
    };
    let record = pending(&run, 0, update, written(run.run, 0));
    store.write_pending(&record).expect("written");
    store
        .mark_pending(record.executable, broadcast(run.run, 0))
        .expect("broadcast");
    let number = PLAN_BLOCK + 2;
    store
        .mark_pending(record.executable, included(run.run, 0, number))
        .expect("included");
    let error = store
        .forget(Chain::Base, HOLDER, &position("vault"))
        .expect_err("the update may still settle");
    assert!(matches!(
        error,
        StateError::BindingInFlight { executable, .. } if executable == record.executable
    ));
    assert_eq!(error.diag_code(), DiagCode::E6106);
    let forget = [StateOp::Forget {
        resource: position("vault"),
    }];
    let error = store
        .apply_state_ops(run.run, &forget, &BTreeMap::new())
        .expect_err("the state op is refused the same way");
    assert_eq!(error.diag_code(), DiagCode::E6106);
    store
        .forget(Chain::Base, HOLDER, &position("other"))
        .expect("another position is not in flight");

    let settle = SettleOutcome {
        basis: Some((position("vault"), U256::from(1_500_u32))),
        ..outcome(number)
    };
    store.settle(record.executable, &settle).expect("settled");
    store
        .forget(Chain::Base, HOLDER, &position("vault"))
        .expect("forgotten once settled");
    assert!(snapshot(&store).bindings.is_empty());
}

fn forget_op(name: &str) -> StateOp {
    StateOp::Forget {
        resource: position(name),
    }
}

#[test]
fn state_store_forget_batch_removes_bindings_and_unsettled_sources_on_pinned_chains() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let mut run = apply_run(run_id(0xa1), HOLDER, 1);
    let mainnet = Chain::EthereumMainnet;
    run.artifact.blocks.insert(
        mainnet,
        BlockRef {
            chain: mainnet,
            ..block(PLAN_BLOCK)
        },
    );
    for &chain in run.artifact.blocks.keys() {
        for name in ["old", "vault"] {
            let imported = BindingOrigin::Imported { block: PLAN_BLOCK };
            store
                .import_binding(&BindingRecord {
                    chain,
                    ..binding(name, HOLDER, imported, settled_at(PLAN_BLOCK))
                })
                .expect("imported");
        }
    }
    store.begin_run(&run).expect("run begins");
    let approval = pending(&run, 0, PendingKind::Approval, written(run.run, 0));
    store.write_pending(&approval).expect("unrelated approval");
    let ops = [forget_op("old"), forget_op("old"), forget_op("vault")];
    store
        .apply_state_ops(run.run, &ops, &BTreeMap::new())
        .expect("duplicate removal is harmless");
    drop(store);

    let reopened = fixture.open();
    assert!(snapshot(&reopened).bindings.is_empty());
    assert!(
        reopened
            .snapshot(mainnet, HOLDER)
            .expect("mainnet")
            .bindings
            .is_empty()
    );
    assert_eq!(reopened.unsettled_sources().expect("sources"), Vec::new());
    assert_eq!(snapshot(&reopened).pending, [approval]);
}

#[test]
fn state_store_forget_batch_reports_the_first_blocked_op_and_rolls_back() {
    let fixture = Fixture::new();
    let store = fixture.open();
    for (name, number) in [
        ("old", PLAN_BLOCK),
        ("spare", PLAN_BLOCK + 1),
        ("left", PLAN_BLOCK + 2),
        ("right", PLAN_BLOCK + 2),
        ("both", PLAN_BLOCK + 2),
    ] {
        let imported = BindingOrigin::Imported { block: number };
        store
            .import_binding(&binding(name, HOLDER, imported, settled_at(number)))
            .expect("imported");
    }
    let run = apply_run(run_id(0xa1), HOLDER, 2);
    store.begin_run(&run).expect("run begins");
    for (step, name) in [(0, "left"), (1, "right")] {
        let kind = PendingKind::Harvest {
            resources: vec![position(name), position("both")],
        };
        let record = pending(&run, step, kind, written(run.run, step));
        store.write_pending(&record).expect("written");
        store
            .mark_pending(record.executable, broadcast(run.run, step))
            .expect("broadcast");
        let landed = included(run.run, step, step_number(step));
        store
            .mark_pending(record.executable, landed)
            .expect("included");
        store
            .advance_run(run.run, step + 1, RunState::Active)
            .expect("advance without settling");
    }
    let before = snapshot(&store);
    let sources = store.unsettled_sources().expect("sources");
    let left = executable_id(run.run, 0);
    let right = executable_id(run.run, 1);
    // Both op orders must win over index order. A shared target breaks the tie by executable ID.
    for (first, last, expected) in [
        ("left", "right", left),
        ("right", "left", right),
        ("both", "right", left.min(right)),
    ] {
        let ops = [
            forget_op("old"),
            forget_op("spare"),
            forget_op(first),
            forget_op(last),
        ];
        assert!(matches!(
            store.apply_state_ops(run.run, &ops, &BTreeMap::new()),
            Err(StateError::BindingInFlight { chain: Chain::Base, holder: HOLDER, address, executable })
                if address == position(first).to_string() && executable == expected
        ));
    }
    let mixed = [
        forget_op("old"),
        forget_op("spare"),
        StateOp::Unmanage {
            resource: position("spare"),
            ends_at: None,
        },
        forget_op("left"),
        forget_op("right"),
    ];
    assert!(matches!(
        store.apply_state_ops(run.run, &mixed, &BTreeMap::new()),
        Err(StateError::BindingNotFound { address, .. }) if address == position("spare").to_string()
    ));
    drop(store);

    let reopened = fixture.open();
    assert_eq!(snapshot(&reopened), before);
    assert_eq!(reopened.unsettled_sources().expect("sources"), sources);
    reopened.verify_invariants().expect("no partial writes");
}

#[test]
fn state_store_forget_batches_preserve_errors_and_roll_back_intervening_earmark_edits() {
    let (fixture, store, run) = state_ops_store();
    let kind = PendingKind::Update {
        resource: position("vault"),
    };
    let blocker = pending(&run, 0, kind, written(run.run, 0));
    store.write_pending(&blocker).expect("pending update");
    let mut desired = compound_v2();
    desired
        .get_mut("compound")
        .expect("desired policy")
        .sources
        .clear();
    let release = StateOp::ReleaseEarmarks {
        policy: "compound".into(),
        reason: ReleaseReason::SourceRemoved {
            source: position("vault"),
        },
    };
    let invalid = StateOp::ReleaseEarmarks {
        policy: "compound".into(),
        reason: ReleaseReason::PolicyRemoved,
    };

    // Both earmark batches must run between the removals. The release sees the new children.
    let mut ops = vec![forget_op("old"), forget_op("missing")];
    ops.extend(vec![resplit_op(); 4]);
    ops.extend([detach(0), detach(1), detach(2), release]);
    let prefix = ops.len();
    ops.extend([forget_op("missing"), forget_op("vault"), invalid]);
    let before = snapshot(&store);
    let sources = store.unsettled_sources().expect("sources");
    assert!(matches!(
        store.apply_state_ops(run.run, &ops, &desired),
        Err(StateError::BindingInFlight { chain: Chain::Base, holder: HOLDER, address, executable })
            if address == position("vault").to_string() && executable == blocker.executable
    ));
    assert_eq!(snapshot(&store), before);
    ops.get_mut(prefix..).expect("tail").rotate_right(1);
    assert!(matches!(
        store.apply_state_ops(run.run, &ops, &desired),
        Err(StateError::PolicyOp {
            reason: PolicyRefusal::StillDesired,
            ..
        })
    ));
    drop(store);

    let reference = Fixture::new();
    std::fs::copy(&fixture.path, &reference.path).expect("copy after rollback");
    let reopened = fixture.open();
    assert_eq!(snapshot(&reopened), before);
    assert_eq!(reopened.unsettled_sources().expect("sources"), sources);
    ops.truncate(prefix);
    let individual = reference.open();
    for op in &ops {
        individual
            .apply_state_ops(run.run, std::slice::from_ref(op), &desired)
            .expect("single op");
    }
    reopened
        .apply_state_ops(run.run, &ops, &desired)
        .expect("valid prefix");
    assert_eq!(snapshot(&reopened), snapshot(&individual));
    reopened.verify_invariants().expect("conserved after retry");
}

#[test]
fn state_store_import_manage_and_forget_keep_bindings_by_chain_holder_and_address() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let created = binding(
        "vault",
        HOLDER,
        BindingOrigin::Created {
            tx_hash: B256::ZERO,
        },
        Finality::Final,
    );
    assert!(matches!(
        store.import_binding(&created),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::NotImported
        })
    ));
    let imported = BindingRecord {
        workspace: "renamed-later".into(),
        ..binding(
            "vault",
            HOLDER,
            BindingOrigin::Imported { block: PLAN_BLOCK },
            settled_at(PLAN_BLOCK),
        )
    };
    store.import_binding(&imported).expect("imported");
    store
        .import_binding(&imported)
        .expect("importing it again is a no-op");
    let error = store
        .import_binding(&BindingRecord {
            basis: Some(U256::from(1_u8)),
            ..imported.clone()
        })
        .expect_err("already bound");
    assert_eq!(error.diag_code(), DiagCode::E6108);
    // DD-40: the key has no workspace, so a plan under any workspace name finds the binding.
    assert_eq!(
        snapshot(&store).bindings.get(&position("vault")),
        Some(&imported)
    );
    assert!(
        store
            .snapshot(Chain::Base, OTHER_HOLDER)
            .expect("snapshot")
            .bindings
            .is_empty()
    );
    assert!(
        store
            .snapshot(Chain::EthereumMainnet, HOLDER)
            .expect("snapshot")
            .bindings
            .is_empty()
    );

    store
        .set_managed(
            Chain::Base,
            HOLDER,
            &position("vault"),
            Management::Unmanaged,
        )
        .expect("unmanaged");
    assert_eq!(
        snapshot(&store)
            .bindings
            .get(&position("vault"))
            .map(|b| b.management),
        Some(Management::Unmanaged)
    );
    assert_eq!(
        store
            .set_managed(
                Chain::Base,
                HOLDER,
                &position("nowhere"),
                Management::Managed
            )
            .expect_err("unbound")
            .diag_code(),
        DiagCode::E6102
    );
    store
        .forget(Chain::Base, HOLDER, &position("vault"))
        .expect("forgotten");
    store
        .forget(Chain::Base, HOLDER, &position("vault"))
        .expect("forgetting again is a no-op");
    assert!(snapshot(&store).bindings.is_empty());
    drop(store);
    let db = redb::Database::open(&fixture.path).expect("raw open");
    let txn = db.begin_read().expect("read");
    let meta = txn.open_table(RAW_META).expect("meta");
    assert!(
        meta.get(workspace_key("renamed-later").as_str())
            .expect("get")
            .is_some()
    );
}

// --- 20.3 Recovery and invariants ---------------------------------------------------------

#[test]
fn state_store_drop_reorged_removes_what_the_block_created() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let old = run_id(0xb0);
    let source = earmark_key_of(old, 0, 1, 0);
    harvest(
        &store,
        old,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(source, "compound", PLAN_BLOCK + 1, 900)],
    );

    let reorged = PLAN_BLOCK + 5;
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .reserve_earmarks(run.run, &[(source, 900)])
        .expect("reserved");
    let proceed = earmark_key_of(run.run, 0, 2, 0);
    let settle = SettleOutcome {
        binding: Some(binding(
            "vault",
            HOLDER,
            BindingOrigin::Created {
                tx_hash: tx_hash(run.run, 0),
            },
            settled_at(reorged),
        )),
        earmarks: vec![earmark(proceed, "compound", reorged, 40)],
        spends: vec![(source, spend(run.run, 0, reorged, 900))],
        ..outcome(reorged)
    };
    land(
        &store,
        &run,
        0,
        PendingKind::Create {
            resource: position("vault"),
        },
        &settle,
    );
    assert_eq!(earmark_of(&store, &source).state, EarmarkState::Exhausted);
    // The harvest's settled block, and the block the binding, the proceed and the spending
    // transaction share, listed once.
    assert_eq!(
        store.unsettled_sources().expect("sources"),
        vec![
            (Chain::Base, block_hash(PLAN_BLOCK + 1), PLAN_BLOCK + 1),
            (Chain::Base, block_hash(reorged), reorged)
        ]
    );

    store
        .drop_reorged(Chain::Base, block_hash(reorged))
        .expect("dropped");
    let after = snapshot(&store);
    assert!(
        after.bindings.is_empty(),
        "the reorged create's binding is gone"
    );
    assert!(
        after.earmarks.iter().all(|record| record.key != proceed),
        "the reorged proceed is gone"
    );
    let restored = earmark_of(&store, &source);
    assert_eq!(
        (
            restored.spent.len(),
            restored.state,
            restored.reserved,
            remaining(&restored).expect("conserved")
        ),
        (0, EarmarkState::Spendable, Some((run.run, 900)), 0)
    );
    assert_eq!(
        pending_state(&store, executable_id(run.run, 0)),
        broadcast(run.run, 0)
    );
    store.verify_invariants().expect("invariants hold");
    store
        .drop_reorged(Chain::Base, block_hash(reorged))
        .expect("dropping again is a no-op");
    assert_eq!(snapshot(&store), after);

    // The same transaction lands again in another block and settles as before.
    store
        .mark_pending(executable_id(run.run, 0), included(run.run, 0, reorged + 1))
        .expect("re-included");
    let again = SettleOutcome {
        binding: Some(binding(
            "vault",
            HOLDER,
            BindingOrigin::Created {
                tx_hash: tx_hash(run.run, 0),
            },
            settled_at(reorged + 1),
        )),
        earmarks: vec![earmark(proceed, "compound", reorged + 1, 40)],
        spends: vec![(source, spend(run.run, 0, reorged + 1, 900))],
        ..outcome(reorged + 1)
    };
    store
        .settle(executable_id(run.run, 0), &again)
        .expect("settled again");
    store.verify_invariants().expect("invariants hold");
}

#[test]
fn state_store_drop_reorged_reopens_finished_run_and_avoids_inventory_double_count() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let harvest_run = run_id(0xb0);
    let source = earmark_key_of(harvest_run, 0, 1, 0);
    harvest(
        &store,
        harvest_run,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(source, "compound", PLAN_BLOCK + 1, 1_000)],
    );

    let reorged = PLAN_BLOCK + 5;
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .reserve_earmarks(run.run, &[(source, 1_000)])
        .expect("reserved");
    land(
        &store,
        &run,
        0,
        swap(),
        &SettleOutcome {
            spends: vec![(source, spend(run.run, 0, reorged, 1_000))],
            ..outcome(reorged)
        },
    );
    store
        .advance_run(run.run, 1, RunState::Finished)
        .expect("run finishes");

    // Reorg removes the spending block of a `Finished` run.
    store
        .drop_reorged(Chain::Base, block_hash(reorged))
        .expect("dropped");
    store.verify_invariants().expect("invariants hold");

    // Run MUST re-open to Active with next_step rewound to 0.
    let reopened = snapshot(&store)
        .runs
        .into_iter()
        .find(|r| r.run == run.run)
        .expect("run present");
    assert_eq!(reopened.state, RunState::Active);
    assert_eq!(reopened.next_step, 0);

    // Starting a competing run for the same holder MUST fail while the reorged tx is in flight.
    let competing = apply_run(run_id(0xc2), HOLDER, 1);
    assert!(matches!(
        store.begin_run(&competing),
        Err(StateError::RunActive { active, .. }) if active == run.run
    ));

    // Earmark reservation MUST be restored to the reopened run so remaining == 0 and inventory
    // does NOT double-count between the re-broadcast InFlight hold (1000) and earmarked remaining.
    let restored = earmark_of(&store, &source);
    assert_eq!(restored.spent.len(), 0);
    assert_eq!(restored.state, EarmarkState::Spendable);
    assert_eq!(restored.reserved, Some((run.run, 1_000)));
    assert_eq!(remaining(&restored).expect("conserved"), 0);
    assert_eq!(
        usdc_inventory(&store, reorged, 1_000),
        (
            U256::ZERO,
            U256::from(1_000_u32),
            Free::Available(U256::ZERO)
        ),
        "reorged earmark spend must not double-count against InFlight hold"
    );

    // Re-inclusion, re-settlement, and finishing the reopened run all succeed cleanly.
    store
        .mark_pending(executable_id(run.run, 0), included(run.run, 0, reorged + 1))
        .expect("re-included");
    store
        .settle(
            executable_id(run.run, 0),
            &SettleOutcome {
                spends: vec![(source, spend(run.run, 0, reorged + 1, 1_000))],
                ..outcome(reorged + 1)
            },
        )
        .expect("settled again");
    store
        .advance_run(run.run, 1, RunState::Finished)
        .expect("re-finished");
    store.verify_invariants().expect("invariants hold");
}

#[test]
fn state_store_drop_reorged_returns_an_included_record_to_broadcast() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let record = pending(&run, 0, PendingKind::Approval, written(run.run, 0));
    store.write_pending(&record).expect("written");
    store
        .mark_pending(record.executable, broadcast(run.run, 0))
        .expect("broadcast");
    store
        .mark_pending(record.executable, included(run.run, 0, PLAN_BLOCK + 2))
        .expect("included");
    assert_eq!(
        store.unsettled_sources().expect("sources"),
        vec![(Chain::Base, block_hash(PLAN_BLOCK + 2), PLAN_BLOCK + 2)]
    );
    store
        .drop_reorged(Chain::Base, block_hash(PLAN_BLOCK + 3))
        .expect("another block");
    assert_eq!(
        pending_state(&store, record.executable),
        included(run.run, 0, PLAN_BLOCK + 2)
    );
    store
        .drop_reorged(Chain::Base, block_hash(PLAN_BLOCK + 2))
        .expect("dropped");
    assert_eq!(
        pending_state(&store, record.executable),
        broadcast(run.run, 0)
    );
    assert_eq!(store.unsettled_sources().expect("sources"), Vec::new());
}

#[test]
fn state_store_drop_reorged_removes_a_released_earmark_of_the_block() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    let key = earmark_key_of(source, 0, 3, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(key, "retired", PLAN_BLOCK + 1, 77)],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let release = [StateOp::ReleaseEarmarks {
        policy: "retired".into(),
        reason: ReleaseReason::PolicyRemoved,
    }];
    store
        .apply_state_ops(run.run, &release, &BTreeMap::new())
        .expect("released");
    assert_eq!(earmark_of(&store, &key).state, EarmarkState::Exhausted);

    store
        .drop_reorged(Chain::Base, block_hash(PLAN_BLOCK + 1))
        .expect("the harvest block was reorged");
    assert_eq!(
        snapshot(&store).earmarks,
        Vec::new(),
        "a release keeps no earmark of a reorged block"
    );
    let harvest_exec = executable_id(source, 0);
    store
        .mark_pending(harvest_exec, included(source, 0, PLAN_BLOCK + 2))
        .expect("the harvest lands again");
    let again = SettleOutcome {
        earmarks: vec![earmark(key, "retired", PLAN_BLOCK + 2, 77)],
        ..outcome(PLAN_BLOCK + 2)
    };
    store.settle(harvest_exec, &again).expect("settled again");
    store.verify_invariants().expect("invariants hold");
}

const HARVEST_BLOCK: u64 = PLAN_BLOCK + 1;
const SPEND_BLOCK: u64 = PLAN_BLOCK + 5;

/// A harvest settles earmark E (100) in `HARVEST_BLOCK`; a later run reserves 60 of it and
/// spends them in `SPEND_BLOCK`, a descendant, creating nothing. Returns E's key.
fn spend_in_a_descendant(store: &StateStore) -> EarmarkKey {
    let source = run_id(0xb0);
    let key = earmark_key_of(source, 0, 1, 0);
    harvest(
        store,
        source,
        HOLDER,
        HARVEST_BLOCK,
        vec![earmark(key, "compound", HARVEST_BLOCK, 100)],
    );
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    store
        .reserve_earmarks(run.run, &[(key, 60)])
        .expect("reserved");
    land(
        store,
        &run,
        0,
        swap(),
        &SettleOutcome {
            spends: vec![(key, spend(run.run, 0, SPEND_BLOCK, 60))],
            ..outcome(SPEND_BLOCK)
        },
    );
    store
        .advance_run(run.run, 1, RunState::Finished)
        .expect("run finishes");
    key
}

#[test]
fn state_store_drop_reorged_drops_a_branch_in_any_order() {
    let mut dropped = Vec::new();
    for newest_first in [false, true] {
        let fixture = Fixture::new();
        let store = fixture.open();
        let key = spend_in_a_descendant(&store);
        let mut sources = store.unsettled_sources().expect("sources");
        assert_eq!(
            sources,
            vec![
                (Chain::Base, block_hash(HARVEST_BLOCK), HARVEST_BLOCK),
                (Chain::Base, block_hash(SPEND_BLOCK), SPEND_BLOCK),
            ],
            "the spending transaction's block is listed although it created nothing"
        );
        if newest_first {
            sources.reverse();
        }
        // A reorg at the harvest's height removes both blocks.
        for (chain, hash, _) in sources {
            store.drop_reorged(chain, hash).expect("dropped");
        }
        store.verify_invariants().expect("invariants hold");
        let after = snapshot(&store);
        assert_eq!(
            after.earmarks,
            Vec::new(),
            "the reorged harvest keeps no earmark"
        );
        for run in [run_id(0xb0), run_id(0xa1)] {
            assert_eq!(
                pending_state(&store, executable_id(run, 0)),
                broadcast(run, 0)
            );
        }
        // The harvest lands again and settles the same proceed.
        let harvest_exec = executable_id(run_id(0xb0), 0);
        store
            .mark_pending(harvest_exec, included(run_id(0xb0), 0, SPEND_BLOCK + 1))
            .expect("re-included");
        let again = SettleOutcome {
            earmarks: vec![earmark(key, "compound", SPEND_BLOCK + 1, 100)],
            ..outcome(SPEND_BLOCK + 1)
        };
        store.settle(harvest_exec, &again).expect("settled again");
        store.verify_invariants().expect("invariants hold");
        dropped.push(snapshot(&store));
    }
    assert_eq!(
        dropped.first(),
        dropped.last(),
        "both orders reach one store"
    );
}

#[test]
fn state_store_drop_reorged_restores_a_destroyed_binding() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let imported = binding(
        "vault",
        HOLDER,
        BindingOrigin::Imported {
            block: PLAN_BLOCK - 100,
        },
        Finality::Final,
    );
    store.import_binding(&imported).expect("imported");
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let number = PLAN_BLOCK + 2;
    let destroy = PendingKind::Destroy {
        resource: position("vault"),
    };
    land(&store, &run, 0, destroy, &outcome(number));
    assert!(snapshot(&store).bindings.is_empty());
    assert_eq!(
        store.unsettled_sources().expect("sources"),
        vec![(Chain::Base, block_hash(number), number)],
        "the destroy's block is re-verified"
    );

    store
        .drop_reorged(Chain::Base, block_hash(number))
        .expect("dropped");
    let exec = executable_id(run.run, 0);
    assert_eq!(pending_state(&store, exec), broadcast(run.run, 0));
    assert_eq!(
        snapshot(&store).bindings.get(&position("vault")),
        Some(&imported),
        "the position is still on chain, so its binding is back"
    );
    store
        .mark_pending(
            exec,
            PendingState::Dropped {
                reason: DropReason::ReorgedOut,
            },
        )
        .expect("it never lands again");
    assert_eq!(
        snapshot(&store).bindings.get(&position("vault")),
        Some(&imported)
    );
    store.verify_invariants().expect("invariants hold");
}

#[test]
fn state_store_repeated_block_sources_keep_forks_and_chain_boundaries() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = run_id(0xa1);
    let number = PLAN_BLOCK + 1;
    let marks = (0..128)
        .map(|i| earmark(earmark_key_of(run, 0, i, 0), "compound", number, 100))
        .collect();
    harvest(&store, run, HOLDER, number, marks);
    let hash = block_hash(number);
    let fork = B256::repeat_byte(0xaa);
    for (name, chain, block_hash) in [
        ("first", Chain::Base, hash),
        ("second", Chain::Base, hash),
        ("fork", Chain::Base, fork),
        ("other", Chain::Optimism, hash),
    ] {
        let mut rec = binding(
            name,
            HOLDER,
            BindingOrigin::Imported { block: number },
            Finality::Settled {
                block: number,
                block_hash,
            },
        );
        rec.chain = chain;
        store.import_binding(&rec).expect("imported");
    }
    let sources = store.unsettled_sources().expect("sources");
    assert_eq!(
        sources,
        vec![
            (Chain::Optimism, hash, number),
            (Chain::Base, hash.min(fork), number),
            (Chain::Base, hash.max(fork), number)
        ]
    );
    assert!(
        sources.capacity() < 128,
        "repeated earmarks should not expand the output per row"
    );
    store.mark_final(Chain::Base, number).expect("safe");
    assert_eq!(
        store.unsettled_sources().expect("unsettled"),
        vec![(Chain::Optimism, hash, number)]
    );
}

#[test]
fn state_store_a_settled_transaction_is_reverified_until_final() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let number = PLAN_BLOCK + 2;
    land(&store, &run, 0, PendingKind::Approval, &outcome(number));
    let listed = vec![(Chain::Base, block_hash(number), number)];
    assert_eq!(
        store.unsettled_sources().expect("sources"),
        listed,
        "an approval leaves no binding or earmark, yet its block is listed"
    );
    store
        .mark_final(Chain::Base, number - 1)
        .expect("not yet safe");
    assert_eq!(store.unsettled_sources().expect("sources"), listed);
    store.mark_final(Chain::Base, number).expect("safe");
    assert_eq!(store.unsettled_sources().expect("sources"), Vec::new());
    store
        .mark_final(Chain::Base, number - 1)
        .expect("an older safe head never lowers the final block");
    assert_eq!(store.unsettled_sources().expect("sources"), Vec::new());
}

#[test]
fn state_store_drop_reorged_returns_an_exported_safe_transaction_to_its_export() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let number = PLAN_BLOCK + 3;
    let run = apply_run(run_id(0xa1), HOLDER, 1);
    store.begin_run(&run).expect("run begins");
    let exported = PendingState::Exported {
        nonce: ExportNonce::Safe(U256::from(4_u8)),
        exported_at_block: PLAN_BLOCK,
    };
    let record = pending(&run, 0, PendingKind::Approval, exported);
    store.write_pending(&record).expect("exported");
    // §8.5: found by the Safe's `ExecutionSuccess` log, so no account nonce is ever known.
    store
        .mark_pending(record.executable, included(run.run, 0, number))
        .expect("found by its log");
    store
        .settle(record.executable, &outcome(number))
        .expect("settled");
    let other = apply_run(run_id(0xa2), OTHER_HOLDER, 1);
    store
        .begin_run(&other)
        .expect("another holder's run begins");
    let create = PendingKind::Create {
        resource: position("vault"),
    };
    let created = SettleOutcome {
        binding: Some(binding(
            "vault",
            OTHER_HOLDER,
            BindingOrigin::Created {
                tx_hash: tx_hash(other.run, 0),
            },
            settled_at(number),
        )),
        ..outcome(number)
    };
    land(&store, &other, 0, create, &created);

    store
        .drop_reorged(Chain::Base, block_hash(number))
        .expect("the whole block drops");
    assert_eq!(pending_state(&store, record.executable), exported);
    let other_records = store.snapshot(Chain::Base, OTHER_HOLDER).expect("snapshot");
    assert!(other_records.bindings.is_empty());
    assert_eq!(
        other_records
            .pending
            .first()
            .map(|other_record| other_record.state),
        Some(broadcast(other.run, 0))
    );
    assert_eq!(store.unsettled_sources().expect("sources"), Vec::new());
    assert!(matches!(
        store.mark_pending(record.executable, exported),
        Ok(())
    ));
    assert!(
        matches!(
            store.mark_pending(
                record.executable,
                PendingState::Exported {
                    nonce: ExportNonce::Safe(U256::from(5_u8)),
                    exported_at_block: PLAN_BLOCK,
                }
            ),
            Err(StateError::PendingTransition {
                from: PendingStateKind::Exported,
                to: PendingStateKind::Exported,
                ..
            })
        ),
        "only write_pending and drop_reorged write an export"
    );
    store
        .mark_pending(record.executable, included(run.run, 0, number + 1))
        .expect("found again in another block");
}

#[test]
fn state_store_mark_final_stops_reverifying_a_binding() {
    let fixture = Fixture::new();
    let store = fixture.open();
    store
        .import_binding(&binding(
            "vault",
            HOLDER,
            BindingOrigin::Imported { block: PLAN_BLOCK },
            settled_at(PLAN_BLOCK),
        ))
        .expect("imported");
    assert_eq!(store.unsettled_sources().expect("sources").len(), 1);
    store
        .mark_final(Chain::Base, PLAN_BLOCK - 1)
        .expect("not yet safe");
    assert_eq!(store.unsettled_sources().expect("sources").len(), 1);
    store.mark_final(Chain::Base, PLAN_BLOCK).expect("safe");
    assert_eq!(store.unsettled_sources().expect("sources"), Vec::new());
    assert_eq!(
        snapshot(&store)
            .bindings
            .get(&position("vault"))
            .map(|b| b.finality),
        Some(Finality::Final)
    );
}

fn overwrite_earmark(fixture: &Fixture, key: &EarmarkKey, record: &EarmarkRecord) {
    let db = redb::Database::open(&fixture.path).expect("raw open");
    let txn = db.begin_write().expect("write");
    let row = serde_json::json!({ "schema_version": 1, "holder": HOLDER, "record": record });
    let bytes = serde_json::to_vec(&row).expect("bytes");
    txn.open_table(RAW_EARMARKS)
        .expect("earmarks")
        .insert(&earmark_key(key), bytes.as_slice())
        .expect("insert");
    txn.commit().expect("commit");
}

#[test]
fn state_store_verify_invariants_runs_conservation_on_every_earmark() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let source = run_id(0xb0);
    // Three earmarks; the one tampered with has the highest key, so a check that stopped at the
    // first earmark would miss it.
    let key = earmark_key_of(source, 0, 3, 0);
    harvest(
        &store,
        source,
        HOLDER,
        PLAN_BLOCK + 1,
        [1, 2, 3]
            .map(|log| {
                earmark(
                    earmark_key_of(source, 0, log, 0),
                    "compound",
                    PLAN_BLOCK + 1,
                    100,
                )
            })
            .into(),
    );
    store.verify_invariants().expect("a healthy store");
    drop(store);

    let tamper = |record: &EarmarkRecord| overwrite_earmark(&fixture, &key, record);
    let overspent = EarmarkRecord {
        spent: vec![spend(source, 0, PLAN_BLOCK + 2, 101)],
        ..earmark(key, "compound", PLAN_BLOCK + 1, 100)
    };
    tamper(&overspent);
    let error = fixture.open().verify_invariants().expect_err("overspent");
    assert!(matches!(
        error,
        StateError::Conservation {
            reason: ConservationBreach::ClaimsExceedReceived,
            ..
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E6105);

    let drained_but_spendable = EarmarkRecord {
        spent: vec![spend(source, 0, PLAN_BLOCK + 2, 100)],
        ..earmark(key, "compound", PLAN_BLOCK + 1, 100)
    };
    tamper(&drained_but_spendable);
    assert!(matches!(
        fixture.open().verify_invariants(),
        Err(StateError::Conservation {
            reason: ConservationBreach::StateMismatch,
            ..
        })
    ));

    let reserved_by_a_finished_run = EarmarkRecord {
        reserved: Some((source, 10)),
        ..earmark(key, "compound", PLAN_BLOCK + 1, 100)
    };
    tamper(&reserved_by_a_finished_run);
    assert!(matches!(
        fixture.open().verify_invariants(),
        Err(StateError::Conservation {
            reason: ConservationBreach::ReservedByEndedRun,
            ..
        })
    ));

    let misfiled = EarmarkRecord {
        key: EarmarkKey { part: 7, ..key },
        ..earmark(key, "compound", PLAN_BLOCK + 1, 100)
    };
    tamper(&misfiled);
    let error = fixture.open().verify_invariants().expect_err("misfiled");
    assert!(matches!(
        error,
        StateError::Misfiled {
            table: Table::Earmarks
        }
    ));
    assert_eq!(error.diag_code(), DiagCode::E8020);
    assert_eq!(
        StateError::EarmarkNotFound(key).to_string(),
        format!("no earmark base:{}#3/0.0", tx_hash(source, 0)),
        "an earmark key reads as chain:tx_hash#log_index/leg.part"
    );
    assert_eq!(
        ShowKey(&key).to_string(),
        format!("base:{}#3/0.0", tx_hash(source, 0))
    );
}

// --- 20.5 Crash-order replays (§8.1) ------------------------------------------------------

/// One durable write of a run.
#[derive(Clone, Copy, Debug)]
enum Write {
    BeginRun,
    Reserve,
    Pending(u16),
    Export(u16),
    Broadcast(u16),
    Include(u16),
    Settle(u16),
    Advance(u16),
    Finish,
}

/// Who signs the run's executables, and what recovery finds for a record that was neither
/// sent nor included when the process stopped (§8.5).
#[derive(Clone, Copy, Debug)]
enum World {
    /// `hpm` signs; for a `Written` record the journal (`hpm-exec`'s) has no row, so the step is
    /// abandoned and re-gated, or a row with the signed bytes, which are re-sent.
    Signed { journal_row: bool },
    /// The envelope is exported (`--unsigned-out`); for an `Exported` record the signed bytes
    /// come back and are sent, or the nonce was used and the transaction is found by nonce.
    External { found_by_nonce: bool },
}

const STEPS: u16 = 3;
const RESERVED: u128 = 60;

fn crash_run() -> ApplyRun {
    apply_run(run_id(0xc1), HOLDER, STEPS)
}

/// The earmark a finished harvest left before the crash run; the run reserves `RESERVED` of
/// it when it starts and step 0 spends 40.
fn prior_earmark() -> EarmarkKey {
    earmark_key_of(run_id(0xc0), 0, 1, 0)
}

/// A store holding the prior harvest.
fn crash_store(fixture: &Fixture) -> StateStore {
    let store = fixture.open();
    harvest(
        &store,
        run_id(0xc0),
        HOLDER,
        PLAN_BLOCK + 1,
        vec![earmark(prior_earmark(), "compound", PLAN_BLOCK + 1, 100)],
    );
    store
}

/// The run's writes, with each step's own writes in between.
fn write_order(step_writes: impl Fn(u16) -> Vec<Write>) -> Vec<Write> {
    let mut order = vec![Write::BeginRun, Write::Reserve];
    order.extend((0..STEPS).flat_map(step_writes));
    order.push(Write::Finish);
    order
}

/// §8.1 read per executable: each receipt settles before the run moves on.
fn settle_each_step() -> Vec<Write> {
    write_order(|step| {
        vec![
            Write::Pending(step),
            Write::Broadcast(step),
            Write::Include(step),
            Write::Settle(step),
            Write::Advance(step),
        ]
    })
}

/// §5.3.8: the next executable waits only for its predecessor's inclusion, and every receipt
/// settles after the last one.
fn settle_after_the_last_step() -> Vec<Write> {
    let mut order = write_order(|step| {
        vec![
            Write::Pending(step),
            Write::Broadcast(step),
            Write::Include(step),
            Write::Advance(step),
        ]
    });
    let finish = order.pop();
    order.extend((0..STEPS).map(Write::Settle));
    order.extend(finish);
    order
}

/// §8.1's external signing: each envelope is exported, its signed bytes come back and are sent.
fn export_each_step() -> Vec<Write> {
    write_order(|step| {
        vec![
            Write::Export(step),
            Write::Broadcast(step),
            Write::Include(step),
            Write::Settle(step),
            Write::Advance(step),
        ]
    })
}

/// External signing where the signer sends the transaction itself, and `hpm` finds it by nonce.
fn export_found_by_nonce() -> Vec<Write> {
    write_order(|step| {
        vec![
            Write::Export(step),
            Write::Include(step),
            Write::Settle(step),
            Write::Advance(step),
        ]
    })
}

/// Step 0 swaps reserved earmarks, step 1 creates the position, step 2 harvests it.
fn step_kind(step: u16) -> PendingKind {
    match step {
        0 => swap(),
        1 => PendingKind::Create {
            resource: position("vault"),
        },
        _ => PendingKind::Harvest {
            resources: vec![position("vault")],
        },
    }
}

fn step_outcome(run: RunId, step: u16) -> SettleOutcome {
    let number = step_number(step);
    match step {
        0 => SettleOutcome {
            spends: vec![(prior_earmark(), spend(run, 0, number, 40))],
            ..outcome(number)
        },
        1 => SettleOutcome {
            binding: Some(binding(
                "vault",
                HOLDER,
                BindingOrigin::Created {
                    tx_hash: tx_hash(run, 1),
                },
                settled_at(number),
            )),
            basis: Some((position("vault"), U256::from(1_000_u32))),
            ..outcome(number)
        },
        _ => SettleOutcome {
            earmarks: vec![
                earmark(earmark_key_of(run, 2, 4, 0), "compound", number, 70),
                earmark(earmark_key_of(run, 2, 4, 1), "compound", number, 30),
            ],
            ..outcome(number)
        },
    }
}

fn apply_write(store: &StateStore, write: Write) -> Result<(), StateError> {
    let run = crash_run();
    let exec = |step| executable_id(run.run, step);
    match write {
        Write::BeginRun => store.begin_run(&run),
        Write::Reserve => store.reserve_earmarks(run.run, &[(prior_earmark(), RESERVED)]),
        Write::Pending(step) => store.write_pending(&pending(
            &run,
            step,
            step_kind(step),
            written(run.run, step),
        )),
        Write::Export(step) => store.write_pending(&pending(
            &run,
            step,
            step_kind(step),
            PendingState::Exported {
                nonce: ExportNonce::Eoa(nonce(step)),
                exported_at_block: PLAN_BLOCK,
            },
        )),
        Write::Broadcast(step) => store.mark_pending(exec(step), broadcast(run.run, step)),
        Write::Include(step) => {
            store.mark_pending(exec(step), included(run.run, step, step_number(step)))
        }
        Write::Settle(step) => store.settle(exec(step), &step_outcome(run.run, step)),
        Write::Advance(step) => store.advance_run(run.run, step + 1, RunState::Active),
        Write::Finish => store.advance_run(run.run, STEPS, RunState::Finished),
    }
}

/// Recovery as `hpm apply` drives it (§8.5), reduced to the store's writes: it reads the
/// snapshot and makes the next write until the run finishes. Every receipt in this world is
/// deep enough to settle as soon as recovery sees it.
fn recover(store: &StateStore, mut world: World) {
    let run = crash_run();
    for _ in 0..64 {
        let records = snapshot(store);
        let Some(stored) = records.runs.iter().find(|stored| stored.run == run.run) else {
            apply_write(store, Write::BeginRun).expect("the run starts");
            continue;
        };
        let state_of = |step| {
            records
                .pending
                .iter()
                .find(|record| record.executable == executable_id(run.run, step))
                .map(|record| record.state)
        };
        let reserved = records.earmarks.iter().any(|record| {
            record.key == prior_earmark()
                && matches!(record.reserved, Some((by, _)) if by == run.run)
        });
        let included =
            (0..STEPS).find(|&step| matches!(state_of(step), Some(PendingState::Included { .. })));
        let step = stored.next_step;
        let next = match (included, state_of(step), world) {
            _ if stored.state == RunState::Finished => return,
            (Some(included), _, _) => Write::Settle(included),
            _ if step == STEPS => Write::Finish,
            // A fresh gate: the run reserves what it consumes before its first step.
            (None, None | Some(PendingState::Abandoned), _) if step == 0 && !reserved => {
                Write::Reserve
            }
            (None, None | Some(PendingState::Abandoned), World::Signed { .. }) => {
                Write::Pending(step)
            }
            (None, None, World::External { .. }) => Write::Export(step),
            (None, Some(PendingState::Written { .. }), World::Signed { journal_row: true }) => {
                Write::Broadcast(step)
            }
            (None, Some(PendingState::Written { .. }), World::Signed { journal_row: false }) => {
                store
                    .mark_pending(executable_id(run.run, step), PendingState::Abandoned)
                    .expect("abandoned");
                // Every record written from here on gets its journal row before the send.
                world = World::Signed { journal_row: true };
                continue;
            }
            (None, Some(PendingState::Exported { .. }), World::External { found_by_nonce }) => {
                if found_by_nonce {
                    Write::Include(step)
                } else {
                    Write::Broadcast(step)
                }
            }
            (None, Some(PendingState::Broadcast { .. }), _) => Write::Include(step),
            (None, Some(PendingState::Settled { .. }), _) => Write::Advance(step),
            (None, Some(other), _) => panic!("a run without failures never reaches {other:?}"),
        };
        apply_write(store, next).expect("recovery write");
    }
    panic!("recovery did not converge");
}

fn verify_crash_prefix_recovery(
    order: &[Write],
    prefix: usize,
    world: World,
    reference: &hpm_execution_ir::model::StateSnapshot,
) {
    let fixture = Fixture::new();
    {
        let store = crash_store(&fixture);
        for &write in order.iter().take(prefix) {
            apply_write(&store, write).expect("prefix");
        }
        if let Some(&last) = prefix.checked_sub(1).and_then(|last| order.get(last)) {
            apply_write(&store, last).expect("the last write repeats safely");
        }
    } // crash: the process ends, nothing else is written
    let store = fixture.open();
    store
        .verify_invariants()
        .expect("every prefix is consistent");
    recover(&store, world);
    store
        .verify_invariants()
        .expect("the recovered store is consistent");
    assert_eq!(
        &snapshot(&store),
        reference,
        "prefix {prefix} of {order:?} in {world:?}"
    );
}

#[test]
fn state_store_every_prefix_of_the_write_order_recovers() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::num::NonZeroUsize;
    use std::thread;

    const MAX_CRASH_PREFIX_WORKERS: usize = 12;

    let reference = {
        let fixture = Fixture::new();
        let store = crash_store(&fixture);
        for write in settle_each_step() {
            apply_write(&store, write).expect("uninterrupted run");
        }
        store.verify_invariants().expect("invariants hold");
        snapshot(&store)
    };
    assert_eq!(reference.bindings.len(), 1);
    assert_eq!(reference.earmarks.len(), 3);
    assert!(
        reference
            .pending
            .iter()
            .all(|record| matches!(record.state, PendingState::Settled { .. }))
    );
    let prior = reference
        .earmarks
        .iter()
        .find(|record| record.key == prior_earmark())
        .expect("the prior earmark");
    assert_eq!(
        (prior.reserved, remaining(prior).expect("conserved")),
        (None, 60),
        "the finished run spent 40 and released the 20 it reserved and did not spend"
    );

    let signed = [
        World::Signed { journal_row: false },
        World::Signed { journal_row: true },
    ];
    let external = [
        World::External {
            found_by_nonce: false,
        },
        World::External {
            found_by_nonce: true,
        },
    ];
    let cases = [
        (settle_each_step(), signed),
        (settle_after_the_last_step(), signed),
        (export_each_step(), external),
        (export_found_by_nonce(), external),
    ];
    let mut work_items: Vec<(usize, usize, World)> = Vec::new();
    for (case_idx, (order, worlds)) in cases.iter().enumerate() {
        for prefix in 0..=order.len() {
            for &world in worlds {
                work_items.push((case_idx, prefix, world));
            }
        }
    }

    let worker_count = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_CRASH_PREFIX_WORKERS)
        .min(work_items.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let cases_ref = &cases;
    let items_ref = &work_items;
    let reference_ref = &reference;

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let next = &next_idx;
            handles.push(scope.spawn(move || {
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(case_idx, prefix, world)) = items_ref.get(idx) else {
                        break;
                    };
                    let (order, _) = cases_ref.get(case_idx).expect("valid case_idx");
                    verify_crash_prefix_recovery(order, prefix, world, reference_ref);
                }
            }));
        }
        for handle in handles {
            handle
                .join()
                .expect("crash-prefix recovery worker panicked");
        }
    });
}

fn strip_secondary_indexes(path: &std::path::Path) {
    const IDX_ACTIVE_RUNS: TableDefinition<'_, &[u8; 52], ()> =
        TableDefinition::new("idx_active_runs");
    const IDX_HOLDER_RUNS: TableDefinition<'_, &[u8; 60], ()> =
        TableDefinition::new("idx_holder_runs");
    const IDX_HOLDER_PENDING: TableDefinition<'_, &[u8; 60], ()> =
        TableDefinition::new("idx_holder_pending");
    const IDX_INFLIGHT_PENDING: TableDefinition<'_, &[u8; 60], &[u8; 32]> =
        TableDefinition::new("idx_inflight_pending");
    const IDX_LANDED_PENDING: TableDefinition<'_, &[u8; 72], u64> =
        TableDefinition::new("idx_landed_pending");
    const IDX_HOLDER_EARMARKS: TableDefinition<'_, &[u8; 76], ()> =
        TableDefinition::new("idx_holder_earmarks");
    const IDX_RESERVED_EARMARKS: TableDefinition<'_, &[u8; 80], ()> =
        TableDefinition::new("idx_reserved_earmarks");

    let db = redb::Database::open(path).expect("raw open");
    let txn = db.begin_write().expect("raw write");
    txn.open_table(RAW_META)
        .expect("meta")
        .remove("index_version")
        .expect("remove index_version");
    assert!(
        txn.delete_table(IDX_ACTIVE_RUNS)
            .expect("delete active runs idx"),
        "idx_active_runs must exist before legacy strip"
    );
    assert!(
        txn.delete_table(IDX_HOLDER_RUNS)
            .expect("delete holder runs idx"),
        "idx_holder_runs must exist before legacy strip"
    );
    assert!(
        txn.delete_table(IDX_HOLDER_PENDING)
            .expect("delete holder pending idx"),
        "idx_holder_pending must exist before legacy strip"
    );
    assert!(
        txn.delete_table(IDX_INFLIGHT_PENDING)
            .expect("delete inflight pending idx"),
        "idx_inflight_pending must exist before legacy strip"
    );
    assert!(
        txn.delete_table(IDX_LANDED_PENDING)
            .expect("delete landed pending idx"),
        "idx_landed_pending must exist before legacy strip"
    );
    assert!(
        txn.delete_table(IDX_HOLDER_EARMARKS)
            .expect("delete holder earmarks idx"),
        "idx_holder_earmarks must exist before legacy strip"
    );
    assert!(
        txn.delete_table(RAW_ACTIVE_EARMARKS)
            .expect("delete active earmarks idx"),
        "idx_active_earmarks must exist before legacy strip"
    );
    assert!(
        txn.delete_table(IDX_RESERVED_EARMARKS)
            .expect("delete reserved earmarks idx"),
        "idx_reserved_earmarks must exist before legacy strip"
    );
    txn.commit().expect("commit legacy strip");
}

fn seed_multi_holder_history(
    fixture: &Fixture,
    finished_run: &ApplyRun,
    active_run: &ApplyRun,
    other_run: &ApplyRun,
    settled_key: EarmarkKey,
    active_key: EarmarkKey,
    other_key: EarmarkKey,
) {
    let store = fixture.open();
    store.begin_run(finished_run).expect("begin finished run");
    let fin_block = step_number(0);
    let fin_outcome = SettleOutcome {
        earmarks: vec![earmark(settled_key, "compound", fin_block, 1_000)],
        ..outcome(fin_block)
    };
    land(
        &store,
        finished_run,
        0,
        PendingKind::Harvest {
            resources: vec![position("vault")],
        },
        &fin_outcome,
    );
    store
        .advance_run(finished_run.run, 1, RunState::Finished)
        .expect("finish first run");

    store.begin_run(active_run).expect("begin active run");
    store
        .reserve_earmarks(active_run.run, &[(settled_key, 400)])
        .expect("reserve settled earmark");
    let step0_block = step_number(1);
    let step0_outcome = SettleOutcome {
        earmarks: vec![earmark(active_key, "compound", step0_block, 500)],
        ..outcome(step0_block)
    };
    land(
        &store,
        active_run,
        0,
        PendingKind::Harvest {
            resources: vec![position("vault")],
        },
        &step0_outcome,
    );
    store
        .advance_run(active_run.run, 1, RunState::Active)
        .expect("advance to step 1");
    store
        .write_pending(&pending(
            active_run,
            1,
            PendingKind::Update {
                resource: position("vault"),
            },
            written(active_run.run, 1),
        ))
        .expect("write inflight step 1");

    store.begin_run(other_run).expect("begin other holder run");
    let other_block = step_number(2);
    let other_outcome = SettleOutcome {
        earmarks: vec![earmark(other_key, "compound", other_block, 250)],
        ..outcome(other_block)
    };
    land(
        &store,
        other_run,
        0,
        PendingKind::Harvest {
            resources: vec![position("other")],
        },
        &other_outcome,
    );
    store
        .advance_run(other_run.run, 1, RunState::Finished)
        .expect("finish other run");
}

#[test]
fn state_store_backfills_secondary_indexes_when_opening_legacy_v1_db() {
    let fixture = Fixture::new();
    let finished_run = apply_run(run_id(0x71), HOLDER, 1);
    let active_run = apply_run(run_id(0x72), HOLDER, 2);
    let other_run = apply_run(run_id(0x73), OTHER_HOLDER, 1);

    let settled_key = earmark_key_of(finished_run.run, 0, 1, 0);
    let active_key = earmark_key_of(active_run.run, 0, 2, 0);
    let other_key = earmark_key_of(other_run.run, 0, 3, 0);

    seed_multi_holder_history(
        &fixture,
        &finished_run,
        &active_run,
        &other_run,
        settled_key,
        active_key,
        other_key,
    );
    strip_secondary_indexes(&fixture.path);

    // Reopening must backfill every secondary index atomically and serve exact queries.
    let store = fixture.open();
    store
        .verify_invariants()
        .expect("backfilled store passes invariants");

    let snap = snapshot(&store);
    assert_eq!(snap.runs.len(), 2, "HOLDER owns two runs on Base");
    assert_eq!(snap.pending.len(), 3, "HOLDER owns three pending records");
    assert_eq!(snap.earmarks.len(), 2, "HOLDER owns two earmarks");

    let other_snap = store
        .snapshot(Chain::Base, OTHER_HOLDER)
        .expect("other snapshot");
    assert_eq!(other_snap.runs.len(), 1, "OTHER_HOLDER owns one run");
    assert_eq!(other_snap.pending.len(), 1, "OTHER_HOLDER owns one pending");
    assert_eq!(
        other_snap.earmarks.len(),
        1,
        "OTHER_HOLDER owns one earmark"
    );

    let conflicting = apply_run(run_id(0x74), HOLDER, 1);
    assert!(
        matches!(
            store.begin_run(&conflicting),
            Err(StateError::RunActive { holder, active }) if holder == HOLDER && active == active_run.run
        ),
        "backfilled active-run index must enforce one open run per holder"
    );
    assert!(
        matches!(
            store.forget(Chain::Base, HOLDER, &position("vault")),
            Err(StateError::BindingInFlight { executable, .. })
                if executable == executable_id(active_run.run, 1)
        ),
        "backfilled in-flight index must protect pending binding"
    );
    store
        .release_reservations(active_run.run)
        .expect("release via backfilled reserved index");
    assert_eq!(
        earmark_of(&store, &settled_key).reserved,
        None,
        "reservation must be cleared"
    );

    let unsettled = store.unsettled_sources().expect("unsettled sources");
    assert!(
        unsettled.contains(&(Chain::Base, block_hash(step_number(1)), step_number(1))),
        "landed pending block must appear in unsettled_sources"
    );
    store
        .drop_reorged(Chain::Base, block_hash(step_number(1)))
        .expect("drop reorged step 0 block");
    assert!(
        matches!(
            pending_state(&store, executable_id(active_run.run, 0)),
            PendingState::Broadcast { .. }
        ),
        "reorged step 0 must return to Broadcast via landed index"
    );
    store
        .verify_invariants()
        .expect("invariants hold after drop_reorged");
}

#[test]
fn state_store_rebuilds_missing_index_table_when_index_version_marker_is_current() {
    const IDX_ACTIVE_RUNS: TableDefinition<'_, &[u8; 52], ()> =
        TableDefinition::new("idx_active_runs");

    let fixture = Fixture::new();
    let active_run = apply_run(run_id(0x81), HOLDER, 1);
    {
        let store = fixture.open();
        store.begin_run(&active_run).expect("begin active run");
    }

    // Delete ONLY `idx_active_runs` while preserving `meta.index_version` and every other table.
    {
        let db = redb::Database::open(&fixture.path).expect("raw open");
        let txn = db.begin_write().expect("raw write");
        {
            let meta = txn.open_table(RAW_META).expect("open meta");
            assert!(
                meta.get("index_version")
                    .expect("read index_version")
                    .is_some(),
                "index_version marker must remain intact for this regression test"
            );
        }
        assert!(
            txn.delete_table(IDX_ACTIVE_RUNS)
                .expect("delete idx_active_runs"),
            "idx_active_runs must exist before targeted deletion"
        );
        txn.commit().expect("commit targeted index deletion");
    }

    // Reopening must detect the missing index table BEFORE create_all, backfill it from `runs`,
    // and continue rejecting a second open run for the same holder.
    let store = fixture.open();
    store
        .verify_invariants()
        .expect("rebuilt store must satisfy all primary/index invariants");
    let duplicate = apply_run(run_id(0x82), HOLDER, 1);
    assert!(
        matches!(
            store.begin_run(&duplicate),
            Err(StateError::RunActive { holder, active })
                if holder == HOLDER && active == active_run.run
        ),
        "rebuilt idx_active_runs must reject a second open run for the same holder"
    );
}
