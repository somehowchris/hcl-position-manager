//! Typed diff (design §5.4.1), through the public [`hpm_flow::diff`]: one test per row of the
//! lifecycle table (task 21.1), the per-attribute rules (task 21.2) and the entry point's purity
//! (task 21.3).
//!
//! Every fixture is synthetic: three provider resources (`balance`, a derived fungible amount;
//! `stake`, a bound NFT with an amount, a weight allocation and a lock term; `range`, a bound NFT
//! whose tick range is its identity) on one chain, held by one account.

#![expect(
    clippy::expect_used,
    reason = "integration test fixture helpers assert their setup invariants with expect"
)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256, address};
use hpm_domain::{
    AccountStack, AssetId, AssetKind, BlockRef, Bps, Chain, DiagCode, EoaAccount, EoaCode,
    ExecutableId, IntentId, PolicyId, ResourceAddress, ResourceTypeRef, RunId, UnavailableReason,
};
use hpm_execution_ir::model::{
    AbsorbsDecl, AccountDecl, Accrual, ApplyRun, AttrKind, AttrName, AttrRole, AttrSpec, AttrValue,
    BindingIdentity, BindingOrigin, BindingRecord, Bucket, BucketDestination, BucketId,
    BucketTarget, ChainObservation, ChainRulesProbe, ChangeReason, Completion, CustomDrift,
    DesiredResource, DesiredState, DestroyMode, Discovery, Finality, FundingMode, Fungibility,
    GateOutcome, IdentityKind, InitialFunding, InitialPolicy, Intent, IntentIndex, IntentKind,
    IntentSet, IntentStatus, Management, MinChange, NftCustody, Observed, ObservedAttr,
    ObservedState, ObservedWeights, OperatorScan, PLAN_ARTIFACT_SCHEMA, PendingKind, PendingRecord,
    PendingState, PlanApproval, PlanArtifact, RECORD_SCHEMA_VERSION, ReadValues, ReceiptRules,
    RecipeHandle, RequestQuantity, ResolvedTransition, ResourceObservation, ResourceSpec,
    ResourceSpecs, Reversibility, RoundOpener, RunState, StateOp, StateSnapshot, TermSpec,
    TransitionKey, TransitionRequest, WeightMap,
};
use hpm_flow::{DiffSet, diff};
use proptest::prelude::*;

// --- Fixtures ------------------------------------------------------------------------------

const HOLDER: Address = address!("0x1000000000000000000000000000000000000001");
const TOKEN: Address = address!("0x2000000000000000000000000000000000000002");
const COLLECTION: Address = address!("0x3000000000000000000000000000000000000003");
const OPERATOR: Address = address!("0x4000000000000000000000000000000000000004");
const GAUGES: [Address; 5] = [
    address!("0xa000000000000000000000000000000000000001"),
    address!("0xa000000000000000000000000000000000000002"),
    address!("0xa000000000000000000000000000000000000003"),
    address!("0xa000000000000000000000000000000000000004"),
    address!("0xa000000000000000000000000000000000000005"),
];
const CHAIN: Chain = Chain::Base;

fn attr(name: &str) -> AttrName {
    AttrName::new(name).expect("a valid attribute name")
}

fn position(name: &str) -> ResourceAddress {
    ResourceAddress::new(name, None).expect("a valid position name")
}

fn type_ref(resource: &str) -> ResourceTypeRef {
    ResourceTypeRef {
        module_source: "protocols/fixture/provider.hcl".to_owned(),
        module_sha256: B256::repeat_byte(0x11),
        resource: resource.to_owned(),
    }
}

fn bps(raw: u32) -> Bps {
    Bps::new(raw).expect("at most 10000 basis points")
}

fn amount(raw: u128) -> U256 {
    U256::from(raw)
}

const fn token() -> AssetId {
    AssetId {
        chain: CHAIN,
        kind: AssetKind::Erc20(TOKEN),
    }
}

const fn target(role: AttrRole, kind: AttrKind) -> AttrSpec {
    AttrSpec {
        role,
        kind,
        required: true,
    }
}

fn quantity_kind(tolerance: u32, min_change: u128, accrual: Accrual) -> AttrKind {
    AttrKind::Quantity {
        tolerance_bps: bps(tolerance),
        min_change: MinChange::Raw(amount(min_change)),
        accrual,
    }
}

/// A derived, fungible amount of `token()`, like a lending supply or a vault share balance.
fn balance_spec(
    resource: &str,
    accrual: Accrual,
    tolerance: u32,
    min_change: u128,
) -> ResourceSpec {
    ResourceSpec {
        type_ref: type_ref(resource),
        identity: IdentityKind::Derived,
        fungibility: Fungibility::Fungible,
        chains: BTreeSet::from([CHAIN]),
        attrs: BTreeMap::from([
            (attr("asset"), target(AttrRole::Identity, AttrKind::Exact)),
            (
                attr("amount"),
                target(
                    AttrRole::Target,
                    quantity_kind(tolerance, min_change, accrual),
                ),
            ),
        ]),
        transitions: BTreeSet::from([
            TransitionKey::Create,
            TransitionKey::Increase,
            TransitionKey::Decrease,
            TransitionKey::Destroy,
        ]),
        followed_by: BTreeMap::new(),
        destroy: DestroyMode::Action,
        absorbs: AbsorbsDecl::Declared,
        discovery: Discovery::Absent,
        initial: InitialPolicy::Refused,
        funding: FundingMode::Single,
    }
}

/// A bound lock NFT: an amount, a weight allocation over gauges, a lock term and a
/// policy-owned flag; removing it unmanages it.
fn stake_spec() -> ResourceSpec {
    ResourceSpec {
        type_ref: type_ref("stake"),
        identity: IdentityKind::Bound,
        fungibility: Fungibility::NonFungible,
        chains: BTreeSet::from([CHAIN]),
        attrs: BTreeMap::from([
            (
                attr("allocation"),
                target(
                    AttrRole::Target,
                    AttrKind::Weights {
                        tolerance_bps: bps(1),
                        max_items: 20,
                    },
                ),
            ),
            (
                attr("amount"),
                target(AttrRole::Target, quantity_kind(0, 1, Accrual::None)),
            ),
            (attr("compound"), target(AttrRole::Policy, AttrKind::Exact)),
            (attr("term"), target(AttrRole::Target, AttrKind::Term)),
        ]),
        transitions: BTreeSet::from([
            TransitionKey::Create,
            TransitionKey::Increase,
            TransitionKey::Update(attr("allocation")),
            TransitionKey::Update(attr("term")),
            TransitionKey::Harvest,
        ]),
        followed_by: BTreeMap::from([(TransitionKey::Increase, vec![attr("allocation")])]),
        destroy: DestroyMode::Unmanage,
        absorbs: AbsorbsDecl::Declared,
        discovery: Discovery::Declared,
        initial: InitialPolicy::Accepted,
        funding: FundingMode::Single,
    }
}

/// A bound concentrated-liquidity NFT whose tick range is its identity; removing it destroys it.
fn range_spec() -> ResourceSpec {
    ResourceSpec {
        type_ref: type_ref("range"),
        identity: IdentityKind::Bound,
        fungibility: Fungibility::NonFungible,
        chains: BTreeSet::from([CHAIN]),
        attrs: BTreeMap::from([
            (attr("range"), target(AttrRole::Identity, AttrKind::Exact)),
            (attr("staked"), target(AttrRole::Target, AttrKind::Exact)),
        ]),
        transitions: BTreeSet::from([
            TransitionKey::Create,
            TransitionKey::Update(attr("staked")),
            TransitionKey::Harvest,
            TransitionKey::Destroy,
        ]),
        followed_by: BTreeMap::new(),
        destroy: DestroyMode::Action,
        absorbs: AbsorbsDecl::Declared,
        discovery: Discovery::Declared,
        initial: InitialPolicy::Accepted,
        funding: FundingMode::ClmmPair,
    }
}

fn specs() -> ResourceSpecs {
    [
        balance_spec("balance", Accrual::Up, 10, 1),
        balance_spec("plain", Accrual::None, 10, 1),
        stake_spec(),
        range_spec(),
    ]
    .into_iter()
    .map(|spec| (spec.type_ref.clone(), spec))
    .collect()
}

const fn known<T>(value: T) -> Observed<T> {
    Observed::Known(value)
}

const fn unavailable<T>() -> Observed<T> {
    Observed::Unavailable(UnavailableReason::RpcTimeout)
}

fn observed_amount(raw: u128) -> Observed<ObservedAttr> {
    known(ObservedAttr::Quantity(amount(raw)))
}

fn weights(entries: &[(Address, u32)]) -> WeightMap {
    WeightMap::new(
        entries
            .iter()
            .map(|&(key, share)| (key, bps(share)))
            .collect(),
    )
    .expect("a valid weight map")
}

fn observed_weights(total: u128, entries: &[(Address, u128)]) -> ObservedWeights {
    ObservedWeights {
        total: amount(total),
        entries: entries
            .iter()
            .map(|&(key, value)| (key, amount(value)))
            .collect(),
        unassigned: U256::ZERO,
        foreign: BTreeMap::new(),
    }
}

const fn tick_range(lower: i32, upper: i32) -> AttrValue {
    AttrValue::TickRange { lower, upper }
}

/// Whether a provider `drift` verdict says an update is due.
#[derive(Clone, Copy, Debug)]
enum Due {
    Yes,
    No,
}

fn drift_verdict(due: Due, blocked: Option<&str>) -> Observed<ObservedAttr> {
    known(ObservedAttr::Custom(CustomDrift {
        due: matches!(due, Due::Yes),
        blocked: blocked.map(str::to_owned),
        display: "52 weeks".to_owned(),
    }))
}

fn observation(
    present: Observed<bool>,
    attrs: Vec<(&str, Observed<ObservedAttr>)>,
) -> ResourceObservation {
    ResourceObservation {
        present,
        attrs: attrs
            .into_iter()
            .map(|(name, value)| (attr(name), value))
            .collect(),
        absorbs: None,
        origin_assets: BTreeMap::new(),
        discovered: None,
        valuation: Vec::new(),
        estimates: Vec::new(),
        reads: ReadValues::default(),
    }
}

const fn block() -> BlockRef {
    BlockRef {
        chain: CHAIN,
        number: 64_184_800,
        hash: B256::repeat_byte(0xb1),
        parent_hash: B256::repeat_byte(0xb0),
        state_root: B256::repeat_byte(0x5e),
        timestamp: 1_764_500_000,
    }
}

const fn chain_observation() -> ChainObservation {
    ChainObservation {
        block: block(),
        base_fee_per_gas: 1_000_000,
        priority_fee_per_gas: 1_000,
        accounts: BTreeMap::new(),
        balances: BTreeMap::new(),
        allowances: BTreeMap::new(),
        nft_approvals: BTreeMap::new(),
        resources: BTreeMap::new(),
        prices: BTreeMap::new(),
        code: BTreeMap::new(),
        nft_custody: BTreeMap::new(),
        outflows: BTreeMap::new(),
        chain_rules: ChainRulesProbe {
            upgrade: None,
            predeploys: BTreeMap::new(),
            canary: None,
        },
    }
}

fn binding(name: &str, resource: &str, identity: BindingIdentity) -> BindingRecord {
    let operators = match identity {
        BindingIdentity::Bound { .. } => Some(OperatorScan {
            collection: COLLECTION,
            approved: Vec::new(),
            scanned_to_block: 64_184_000,
        }),
        BindingIdentity::Derived { .. } => None,
    };
    BindingRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        workspace: "fixture".to_owned(),
        address: position(name),
        type_ref: type_ref(resource),
        chain: CHAIN,
        holder: HOLDER,
        identity,
        management: Management::Managed,
        origin: BindingOrigin::Imported { block: 64_184_000 },
        basis: None,
        last_intent: None,
        finality: Finality::Final,
        updated_at_block: 64_184_000,
        operators,
    }
}

const fn derived() -> BindingIdentity {
    BindingIdentity::Derived {
        key_digest: B256::repeat_byte(0xde),
    }
}

fn bound(id: u64) -> BindingIdentity {
    BindingIdentity::Bound { id: U256::from(id) }
}

const fn custody(approved: Address, operators: Vec<Address>) -> NftCustody {
    NftCustody {
        approved: known(approved),
        operators: known(operators),
        scanned_to_block: 64_184_800,
    }
}

/// The inputs of one diff, built position by position.
#[derive(Clone, Debug)]
struct World {
    desired: DesiredState,
    observed: ObservedState,
    records: StateSnapshot,
    specs: ResourceSpecs,
}

impl World {
    fn new() -> Self {
        Self {
            desired: DesiredState {
                workspace: "fixture".to_owned(),
                base_currency: token(),
                accounts: BTreeMap::from([(
                    "main".to_owned(),
                    AccountDecl::Eoa {
                        address: HOLDER,
                        chains: BTreeSet::from([CHAIN]),
                        reserves: Vec::new(),
                        gas_reserve_wei: None,
                    },
                )]),
                resources: BTreeMap::new(),
                policies: BTreeMap::new(),
                mandates: BTreeMap::new(),
            },
            observed: ObservedState {
                chains: BTreeMap::from([(CHAIN, chain_observation())]),
            },
            records: StateSnapshot::default(),
            specs: specs(),
        }
    }

    fn run(&self) -> DiffSet {
        diff(&self.desired, &self.observed, &self.records, &self.specs)
    }

    fn declare(
        &mut self,
        name: &str,
        resource: &str,
        attrs: Vec<(&str, AttrValue)>,
    ) -> &mut DesiredResource {
        let address = position(name);
        self.desired.resources.insert(
            address.clone(),
            DesiredResource {
                address,
                type_ref: type_ref(resource),
                chain: CHAIN,
                account: "main".to_owned(),
                attrs: attrs
                    .into_iter()
                    .map(|(name, value)| (attr(name), value))
                    .collect(),
                quantity_decimals: BTreeMap::new(),
                initial: None,
            },
        );
        self.desired
            .resources
            .get_mut(&position(name))
            .expect("just declared")
    }

    fn observe(
        &mut self,
        name: &str,
        observation: ResourceObservation,
    ) -> &mut ResourceObservation {
        let resources = &mut self.chain_mut().resources;
        resources.insert(position(name), observation);
        resources.get_mut(&position(name)).expect("just observed")
    }

    fn bind(&mut self, record: BindingRecord) -> &mut BindingRecord {
        let address = record.address.clone();
        self.records.bindings.insert(address.clone(), record);
        self.records.bindings.get_mut(&address).expect("just bound")
    }

    fn chain_mut(&mut self) -> &mut ChainObservation {
        self.observed
            .chains
            .get_mut(&CHAIN)
            .expect("the fixture observes its chain")
    }

    /// A managed `balance` position declared at `target`, observed at `observed`, with `basis`.
    fn vault(&mut self, target: u128, observed: u128, basis: Option<u128>) {
        self.declare(
            "vault",
            "balance",
            vec![
                ("asset", AttrValue::Asset(token())),
                ("amount", AttrValue::Quantity(amount(target))),
            ],
        );
        self.observe(
            "vault",
            observation(known(true), vec![("amount", observed_amount(observed))]),
        );
        self.bind(binding("vault", "balance", derived())).basis = basis.map(amount);
    }

    /// A managed `stake` with id 9, declared and observed in step: amount 1000, a 50/50
    /// allocation of the whole amount, and a term with no drift.
    fn stake(&mut self) {
        self.declare(
            "stake",
            "stake",
            vec![
                ("amount", AttrValue::Quantity(amount(1_000))),
                (
                    "allocation",
                    AttrValue::Weights(weights(&[(GAUGES[0], 5_000), (GAUGES[1], 5_000)])),
                ),
                ("term", AttrValue::Term(TermSpec::Max)),
                ("compound", AttrValue::Enum("on".to_owned())),
            ],
        );
        self.observe(
            "stake",
            observation(
                known(true),
                vec![
                    ("amount", observed_amount(1_000)),
                    (
                        "allocation",
                        known(ObservedAttr::Weights(observed_weights(
                            1_000,
                            &[(GAUGES[0], 500), (GAUGES[1], 500)],
                        ))),
                    ),
                    ("term", drift_verdict(Due::No, None)),
                    (
                        "compound",
                        known(ObservedAttr::Exact(AttrValue::Enum("off".to_owned()))),
                    ),
                ],
            ),
        );
        self.bind(binding("stake", "stake", bound(9)));
        self.chain_mut().nft_custody.insert(
            (COLLECTION, U256::from(9)),
            custody(Address::ZERO, Vec::new()),
        );
    }

    /// A managed `range` with id 4 over ticks `[-600, 600]`, staked.
    fn range(&mut self) {
        self.declare(
            "lp",
            "range",
            vec![
                ("range", tick_range(-600, 600)),
                ("staked", AttrValue::Flag(true)),
            ],
        );
        self.observe(
            "lp",
            observation(
                known(true),
                vec![
                    ("range", known(ObservedAttr::Exact(tick_range(-600, 600)))),
                    ("staked", known(ObservedAttr::Exact(AttrValue::Flag(true)))),
                ],
            ),
        );
        self.bind(binding("lp", "range", bound(4)));
        self.chain_mut().nft_custody.insert(
            (COLLECTION, U256::from(4)),
            custody(Address::ZERO, Vec::new()),
        );
    }

    fn observation_mut(&mut self, name: &str) -> &mut ResourceObservation {
        self.chain_mut()
            .resources
            .get_mut(&position(name))
            .expect("observed")
    }

    fn set_observed(&mut self, name: &str, attr_name: &str, value: Observed<ObservedAttr>) {
        self.observation_mut(name)
            .attrs
            .insert(attr(attr_name), value);
    }

    fn set_declared(&mut self, name: &str, attr_name: &str, value: AttrValue) {
        self.desired
            .resources
            .get_mut(&position(name))
            .expect("declared")
            .attrs
            .insert(attr(attr_name), value);
    }

    fn set_custody(&mut self, id: u64, custody: NftCustody) {
        self.chain_mut()
            .nft_custody
            .insert((COLLECTION, U256::from(id)), custody);
    }

    fn forget_desired(&mut self, name: &str) {
        self.desired.resources.remove(&position(name));
    }
}

fn request(
    name: &str,
    transition: TransitionKey,
    reason: ChangeReason,
    quantity: RequestQuantity,
) -> TransitionRequest {
    TransitionRequest {
        resource: position(name),
        transition,
        reason,
        quantity,
    }
}

fn drifted(name: &str) -> ChangeReason {
    ChangeReason::Drift { attr: attr(name) }
}

fn create(name: &str, quantity: RequestQuantity) -> TransitionRequest {
    request(name, TransitionKey::Create, ChangeReason::Create, quantity)
}

/// An increase of `name`'s amount by `delta`, for drift.
fn increase(name: &str, delta: u128) -> TransitionRequest {
    let quantity = RequestQuantity::Delta(amount(delta));
    request(name, TransitionKey::Increase, drifted("amount"), quantity)
}

/// A decrease of `name`'s amount by `delta`, for drift.
fn decrease(name: &str, delta: u128) -> TransitionRequest {
    let quantity = RequestQuantity::Delta(amount(delta));
    request(name, TransitionKey::Decrease, drifted("amount"), quantity)
}

fn update(name: &str, attr_name: &str) -> TransitionRequest {
    request(
        name,
        TransitionKey::Update(attr(attr_name)),
        drifted(attr_name),
        RequestQuantity::None,
    )
}

/// The `(position, code)` of every blocked entry.
fn codes(set: &DiffSet) -> Vec<(ResourceAddress, DiagCode)> {
    set.blocked
        .iter()
        .map(|(address, code, _)| (address.clone(), *code))
        .collect()
}

/// The reason of the first blocked entry, or `""`.
fn first_reason(set: &DiffSet) -> &str {
    set.blocked
        .first()
        .map_or("", |(_, _, reason)| reason.as_str())
}

/// Asserts that `set` blocks only `name`, with `code`, for a reason containing `reason`.
fn assert_only_blocked(set: &DiffSet, name: &str, code: DiagCode, reason: &str) {
    assert_eq!(
        codes(set),
        vec![(position(name), code)],
        "blocked entries of {set:#?}"
    );
    let text = first_reason(set);
    assert!(
        text.contains(reason),
        "reason {text:?} should contain {reason:?}"
    );
    assert!(
        set.requests.is_empty() && set.state_ops.is_empty() && set.unchanged.is_empty(),
        "a position blocked as a whole has nothing else: {set:#?}"
    );
}

/// Asserts that `set` blocks only `name`, with `code` and exactly the reason `reason`.
fn assert_only_blocked_exactly(set: &DiffSet, name: &str, code: DiagCode, reason: &str) {
    assert_eq!(
        set.blocked,
        vec![(position(name), code, reason.to_owned())],
        "blocked entries of {set:#?}"
    );
    assert!(
        set.requests.is_empty() && set.state_ops.is_empty() && set.unchanged.is_empty(),
        "a position blocked as a whole has nothing else: {set:#?}"
    );
}

/// A set with `requests` only.
fn requests(requests: Vec<TransitionRequest>) -> DiffSet {
    DiffSet {
        requests,
        ..DiffSet::default()
    }
}

fn unchanged(names: &[&str]) -> DiffSet {
    DiffSet {
        unchanged: names.iter().map(|name| position(name)).collect(),
        ..DiffSet::default()
    }
}

// --- Records that touch positions ----------------------------------------------------------

fn resolved(name: &str, resource: &str, transition: TransitionKey) -> ResolvedTransition {
    ResolvedTransition {
        request: request(
            name,
            transition.clone(),
            ChangeReason::Create,
            RequestQuantity::None,
        ),
        chain: CHAIN,
        holder: HOLDER,
        consumes: Vec::new(),
        yields: Vec::new(),
        approvals: Vec::new(),
        preconditions: Vec::new(),
        gate: GateOutcome::Open,
        followed_by: Vec::new(),
        completion: Completion::Immediate,
        reversibility: Reversibility::Reversible,
        receipt_rules: no_rules(),
        gas_hint: 250_000,
        recipe: RecipeHandle {
            resource: type_ref(resource),
            action: transition,
        },
    }
}

const fn no_rules() -> ReceiptRules {
    ReceiptRules {
        binds: None,
        yields: Vec::new(),
        outputs: Vec::new(),
    }
}

fn bucket_into(name: &str) -> Bucket {
    Bucket {
        id: BucketId(B256::repeat_byte(0xbc)),
        policy: "compound".to_owned(),
        policy_id: PolicyId(B256::repeat_byte(0x90)),
        leg: 0,
        destination: BucketDestination::Position(position(name)),
        inputs: Vec::new(),
        target: BucketTarget::Single(token()),
        opened_by: RoundOpener::DueHarvest,
    }
}

fn apply_run(id: u8, state: RunState, intents: Vec<IntentKind>, buckets: Vec<Bucket>) -> ApplyRun {
    let run = RunId(B256::repeat_byte(id));
    let intent = IntentId(B256::repeat_byte(id.wrapping_add(1)));
    let intents = (0_u32..)
        .zip(intents)
        .map(|(index, kind)| Intent {
            index: IntentIndex(index),
            kind,
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        })
        .collect();
    ApplyRun {
        schema_version: RECORD_SCHEMA_VERSION,
        run,
        intent,
        artifact: PlanArtifact {
            schema: PLAN_ARTIFACT_SCHEMA.to_owned(),
            intent_id: intent,
            workspace: "fixture".to_owned(),
            desired_digest: B256::ZERO,
            mandate_hash: B256::ZERO,
            providers: Vec::new(),
            account: AccountStack::Eoa(EoaAccount {
                address: HOLDER,
                code: EoaCode::Empty,
            }),
            blocks: BTreeMap::from([(CHAIN, block())]),
            inputs_digest: B256::ZERO,
            intent_set: IntentSet {
                intents,
                buckets,
                spend_ceilings: BTreeMap::new(),
            },
            intents: Vec::new(),
            next_round: Vec::new(),
            executables: Vec::new(),
            simulation: Vec::new(),
            approval: PlanApproval {
                intent_id: intent,
                executables: Vec::new(),
                fee_ceilings: BTreeMap::new(),
                cancel_fee_ceilings: BTreeMap::new(),
                expires_at_unix: 1_764_503_600,
                digest: run,
            },
        },
        next_step: 0,
        state,
        started_at_unix: 1_764_500_100,
    }
}

const fn pending(run: u8, kind: PendingKind, state: PendingState) -> PendingRecord {
    PendingRecord {
        schema_version: RECORD_SCHEMA_VERSION,
        executable: ExecutableId(B256::repeat_byte(0xe0)),
        run: RunId(B256::repeat_byte(run)),
        intent: IntentId(B256::repeat_byte(run.wrapping_add(1))),
        step: 0,
        chain: CHAIN,
        holder: HOLDER,
        kind,
        rules: no_rules(),
        spends: Vec::new(),
        state,
    }
}

const fn broadcast() -> PendingState {
    PendingState::Broadcast {
        tx_hash: B256::repeat_byte(0x7a),
        nonce: 3,
    }
}

/// Two converged managed positions, `vault` and `stake`.
fn two_positions() -> World {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.stake();
    world
}

// --- 21.1 Lifecycle table ------------------------------------------------------------------

#[test]
fn row_1_a_pending_record_blocks_the_position_it_names() {
    let mut world = two_positions();
    world.records.pending.push(pending(
        1,
        PendingKind::Update {
            resource: position("vault"),
        },
        broadcast(),
    ));
    let set = world.run();
    assert_eq!(codes(&set), vec![(position("vault"), DiagCode::E6106)]);
    assert_eq!(
        set.unchanged,
        vec![position("stake")],
        "the other position is planned"
    );
}

#[test]
fn row_1_every_outstanding_pending_state_blocks_and_no_terminal_one_does() {
    let outstanding = [
        PendingState::Written {
            signed_tx_hash: None,
        },
        PendingState::Exported {
            nonce: hpm_execution_ir::model::ExportNonce::Eoa(3),
            exported_at_block: 64_184_790,
        },
        broadcast(),
        PendingState::Included {
            tx_hash: B256::repeat_byte(0x7a),
            block: 64_184_795,
            block_hash: B256::repeat_byte(0x7b),
            success: true,
        },
    ];
    let terminal = [
        PendingState::Settled { block: 64_184_799 },
        PendingState::Reverted {
            tx_hash: B256::repeat_byte(0x7a),
            block: 64_184_795,
        },
        PendingState::Dropped {
            reason: hpm_execution_ir::model::DropReason::ReorgedOut,
        },
        PendingState::Abandoned,
    ];
    for (state, blocks) in outstanding
        .into_iter()
        .map(|state| (state, true))
        .chain(terminal.into_iter().map(|state| (state, false)))
    {
        let mut world = World::new();
        world.vault(25_000, 25_000, Some(25_000));
        world.records.pending.push(pending(
            1,
            PendingKind::Harvest {
                resources: vec![position("vault")],
            },
            state,
        ));
        let expected = if blocks {
            vec![(position("vault"), DiagCode::E6106)]
        } else {
            Vec::new()
        };
        assert_eq!(codes(&world.run()), expected, "pending state {state:?}");
    }
}

#[test]
fn row_1_an_active_run_blocks_the_positions_its_intents_and_buckets_touch() {
    let mut world = two_positions();
    world.records.runs.push(apply_run(
        1,
        RunState::Active,
        vec![IntentKind::Transition(Box::new(resolved(
            "vault",
            "balance",
            TransitionKey::Increase,
        )))],
        vec![bucket_into("stake")],
    ));
    assert_eq!(
        codes(&world.run()),
        vec![
            (position("stake"), DiagCode::E6106),
            (position("vault"), DiagCode::E6106)
        ]
    );

    for state in [
        RunState::Finished,
        RunState::Aborted {
            code: DiagCode::E8102,
            reason: "gate failed".to_owned(),
        },
    ] {
        if let Some(run) = world.records.runs.first_mut() {
            run.state = state;
        }
        assert_eq!(
            world.run(),
            unchanged(&["stake", "vault"]),
            "a run that ended blocks nothing"
        );
    }
}

#[test]
fn row_1_an_awaiting_run_blocks_its_state_only_intents() {
    let mut world = two_positions();
    world.records.runs.push(apply_run(
        1,
        RunState::AwaitingSignatures,
        vec![IntentKind::StateOnly(StateOp::Unmanage {
            resource: position("stake"),
            ends_at: None,
        })],
        Vec::new(),
    ));
    assert_eq!(
        codes(&world.run()),
        vec![(position("stake"), DiagCode::E6106)]
    );
}

#[test]
fn row_1_a_pending_swap_blocks_what_its_run_pays_into() {
    let mut world = two_positions();
    world.records.runs.push(apply_run(
        2,
        RunState::Finished,
        Vec::new(),
        vec![bucket_into("vault")],
    ));
    world.records.pending.push(pending(
        2,
        PendingKind::Swap {
            buckets: vec![BucketId(B256::repeat_byte(0xbc))],
        },
        broadcast(),
    ));
    assert_eq!(
        codes(&world.run()),
        vec![(position("vault"), DiagCode::E6106)]
    );
}

#[test]
fn row_1_a_pending_record_without_its_run_blocks_its_whole_chain() {
    let mut world = two_positions();
    world
        .records
        .pending
        .push(pending(3, PendingKind::Approval, broadcast()));
    assert_eq!(
        codes(&world.run()),
        vec![
            (position("stake"), DiagCode::E6106),
            (position("vault"), DiagCode::E6106)
        ],
        "a record that names nothing and whose run is lost fails closed"
    );
}

#[test]
fn row_1_pending_wins_over_an_unknown_presence() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.observation_mut("vault").present = unavailable();
    world.records.pending.push(pending(
        1,
        PendingKind::Destroy {
            resource: position("vault"),
        },
        broadcast(),
    ));
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E6106,
        "outstanding transaction",
    );
}

#[test]
fn row_2_an_unavailable_presence_blocks_only_that_position() {
    let mut world = two_positions();
    world.observation_mut("vault").present = unavailable();
    let set = world.run();
    assert_eq!(codes(&set), vec![(position("vault"), DiagCode::E6001)]);
    assert_eq!(set.unchanged, vec![position("stake")]);
}

#[test]
fn row_2_a_position_the_observation_lacks_is_unknown() {
    let mut world = World::new();
    world.declare(
        "vault",
        "plain",
        vec![("amount", AttrValue::Quantity(amount(5)))],
    );
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E6001,
        "whether the position exists",
    );
}

#[test]
fn row_3_a_derived_position_is_created_from_its_target_quantity() {
    let mut world = World::new();
    world.declare(
        "vault",
        "balance",
        vec![
            ("asset", AttrValue::Asset(token())),
            ("amount", AttrValue::Quantity(amount(25_000))),
        ],
    );
    world.observe("vault", observation(known(false), Vec::new()));
    assert_eq!(
        world.run(),
        requests(vec![create(
            "vault",
            RequestQuantity::Delta(amount(25_000))
        )])
    );
}

#[test]
fn row_3_initial_funds_a_derived_create_before_the_target() {
    let mut world = World::new();
    world
        .declare(
            "vault",
            "balance",
            vec![("amount", AttrValue::Quantity(amount(25_000)))],
        )
        .initial = Some(InitialFunding {
        asset: token(),
        amount: amount(10_000),
    });
    world.observe("vault", observation(known(false), Vec::new()));
    let set = world.run();
    assert_eq!(
        set.requests,
        vec![create("vault", RequestQuantity::Initial(amount(10_000)))]
    );
}

#[test]
fn row_3_a_derived_position_without_an_amount_is_left_to_a_policy_leg() {
    let mut world = World::new();
    world.declare(
        "vault",
        "balance",
        vec![("asset", AttrValue::Asset(token()))],
    );
    world.observe("vault", observation(known(false), Vec::new()));
    assert_eq!(world.run(), unchanged(&["vault"]));

    world.set_declared("vault", "amount", AttrValue::Quantity(U256::ZERO));
    assert_eq!(
        world.run(),
        unchanged(&["vault"]),
        "a zero target creates nothing"
    );
}

/// A desired, unbound `stake` whose discovery found `ids`.
fn unbound_stake(ids: Option<Observed<Vec<u64>>>, initial: Option<u128>) -> World {
    let mut world = World::new();
    world
        .declare(
            "stake",
            "stake",
            vec![("amount", AttrValue::Quantity(amount(1_000)))],
        )
        .initial = initial.map(|raw| InitialFunding {
        asset: token(),
        amount: amount(raw),
    });
    world
        .observe("stake", observation(known(false), Vec::new()))
        .discovered = ids.map(|ids| ids.map(|ids| ids.into_iter().map(U256::from).collect()));
    world
}

#[test]
fn row_3_a_bound_position_with_unbound_discovered_ids_must_be_imported() {
    let set = unbound_stake(Some(known(vec![7, 3])), Some(1_000)).run();
    assert_only_blocked(&set, "stake", DiagCode::E6104, "no binding claims: 3 7");
}

#[test]
fn row_3_a_bound_position_with_empty_discovery_and_initial_is_created() {
    let set = unbound_stake(Some(known(Vec::new())), Some(1_000)).run();
    assert_eq!(
        set,
        requests(vec![create(
            "stake",
            RequestQuantity::Initial(amount(1_000))
        )])
    );
}

#[test]
fn row_3_a_bound_position_with_empty_discovery_and_no_initial_has_nothing_to_manage() {
    let set = unbound_stake(Some(known(Vec::new())), None).run();
    assert_only_blocked(
        &set,
        "stake",
        DiagCode::E6104,
        "declare `initial` or import",
    );
}

#[test]
fn row_3_an_unavailable_discovery_fails_closed() {
    let set = unbound_stake(Some(unavailable()), Some(1_000)).run();
    assert_only_blocked(&set, "stake", DiagCode::E6001, "ids discovery finds");
}

#[test]
fn row_3_a_bound_position_without_discovery_is_never_created() {
    let mut world = unbound_stake(Some(known(Vec::new())), Some(1_000));
    world.specs.entry(type_ref("stake")).and_modify(|spec| {
        spec.discovery = Discovery::Absent;
    });
    assert_only_blocked(
        &world.run(),
        "stake",
        DiagCode::E6104,
        "declares no discovery",
    );
}

#[test]
fn row_3_a_declared_discovery_the_observation_lacks_fails_closed() {
    let set = unbound_stake(None, Some(1_000)).run();
    assert_only_blocked(&set, "stake", DiagCode::E6001, "ids discovery finds");
}

#[test]
fn row_3_ids_claimed_by_a_binding_of_the_same_type_do_not_block() {
    let mut world = unbound_stake(Some(known(vec![5])), Some(1_000));
    world.bind(binding("other", "stake", bound(5)));
    world.observe("other", observation(known(true), Vec::new()));
    let set = world.run();
    assert_eq!(
        set.requests,
        vec![create("stake", RequestQuantity::Initial(amount(1_000)))],
        "id 5 is another stake's, so nothing unbound is held"
    );
}

#[test]
fn row_3_an_equal_id_of_another_resource_type_does_not_claim() {
    let mut world = unbound_stake(Some(known(vec![5])), Some(1_000));
    world.bind(binding("lp", "range", bound(5))).management = Management::Unmanaged;
    world.observe("lp", observation(known(true), Vec::new()));
    let set = world.run();
    assert_eq!(codes(&set), vec![(position("stake"), DiagCode::E6104)]);
    assert!(
        set.requests.is_empty(),
        "no second stake is created: {set:#?}"
    );
}

#[test]
fn row_4_a_held_position_without_a_binding_must_be_imported() {
    let mut world = World::new();
    world.declare(
        "vault",
        "balance",
        vec![("amount", AttrValue::Quantity(amount(25_000)))],
    );
    world.observe(
        "vault",
        observation(known(true), vec![("amount", observed_amount(25_000))]),
    );
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E6104,
        "already holds this position",
    );
}

#[test]
fn row_5_a_converged_managed_position_is_unchanged() {
    assert_eq!(two_positions().run(), unchanged(&["stake", "vault"]));
}

#[test]
fn row_6_an_approved_operator_holds_back_every_transition() {
    // No action is known not to move value (an update can unstake the NFT into the holder's
    // wallet, where the operator can take it), so an exposed position gets no request at all.
    let mut world = World::new();
    world.stake();
    world.set_custody(9, custody(Address::ZERO, vec![OPERATOR]));
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_500)));
    world.set_observed("stake", "term", drift_verdict(Due::Yes, None));
    let set = world.run();
    assert!(
        set.requests.is_empty(),
        "the increase and the update are held back: {set:#?}"
    );
    assert_eq!(codes(&set), vec![(position("stake"), DiagCode::E6113)]);
    let reason = first_reason(&set);
    assert!(
        reason.contains(&OPERATOR.to_string()) && reason.contains("harvest and transitions"),
        "{reason}"
    );

    world.range();
    world.set_custody(4, custody(OPERATOR, Vec::new()));
    world.set_declared("lp", "staked", AttrValue::Flag(false));
    assert!(
        world.run().requests.is_empty(),
        "an exposed position is not unstaked"
    );
}

#[test]
fn row_6_an_exposed_position_keeps_its_drift_blocks() {
    let mut world = World::new();
    world.stake();
    world.set_custody(9, custody(Address::ZERO, vec![OPERATOR]));
    world.set_observed(
        "stake",
        "term",
        drift_verdict(Due::No, Some("mode differs")),
    );
    assert_eq!(
        codes(&world.run()),
        vec![
            (position("stake"), DiagCode::E6103),
            (position("stake"), DiagCode::E6113),
        ]
    );
}

#[test]
fn row_6_an_exposed_position_without_drift_still_blocks_its_harvest() {
    let mut world = World::new();
    world.stake();
    world.set_custody(9, custody(OPERATOR, Vec::new()));
    let set = world.run();
    assert_eq!(codes(&set), vec![(position("stake"), DiagCode::E6113)]);
    assert!(
        set.unchanged.is_empty() && set.requests.is_empty(),
        "{set:#?}"
    );
}

#[test]
fn row_6_custody_that_cannot_be_read_fails_closed() {
    let mut world = World::new();
    world.stake();
    world.set_custody(
        9,
        NftCustody {
            approved: known(Address::ZERO),
            operators: unavailable(),
            scanned_to_block: 64_184_800,
        },
    );
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_500)));
    let set = world.run();
    assert_eq!(codes(&set), vec![(position("stake"), DiagCode::E6001)]);
    assert!(set.requests.is_empty(), "the increase is blocked: {set:#?}");

    world.chain_mut().nft_custody.clear();
    assert_eq!(
        codes(&world.run()),
        vec![(position("stake"), DiagCode::E6001)],
        "no custody read"
    );

    world.set_custody(9, custody(Address::ZERO, Vec::new()));
    if let Some(binding) = world.records.bindings.get_mut(&position("stake")) {
        binding.operators = None;
    }
    let set = world.run();
    assert_eq!(
        codes(&set),
        vec![(position("stake"), DiagCode::E6001)],
        "a binding with no operator scan names no collection"
    );
    assert_eq!(
        first_reason(&set),
        "the binding records no operator scan, so the NFT's collection is unknown; re-import \
         the position: its harvest and transitions are blocked"
    );
}

#[test]
fn row_7_a_derived_fungible_balance_gone_out_of_band_is_created_again() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.observe("vault", observation(known(false), Vec::new()));
    assert_eq!(
        world.run(),
        DiffSet {
            requests: vec![create("vault", RequestQuantity::Delta(amount(25_000)))],
            basis: vec![(position("vault"), U256::ZERO)],
            ..DiffSet::default()
        },
        "the principal basis of an absent balance is zero"
    );
}

#[test]
fn row_7_a_bound_position_gone_is_absent() {
    let mut world = World::new();
    world.stake();
    world.observe("stake", observation(known(false), Vec::new()));
    assert_only_blocked(
        &world.run(),
        "stake",
        DiagCode::E6102,
        "absent or no longer owned",
    );
}

#[test]
fn row_8_an_unmanaged_binding_must_be_imported_again() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.management = Management::Unmanaged;
    }
    assert_only_blocked(&world.run(), "vault", DiagCode::E6104, "unmanaged");
}

#[test]
fn row_8_a_binding_of_another_resource_type_or_chain_must_be_imported() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.type_ref = type_ref("plain");
    }
    assert_only_blocked_exactly(
        &world.run(),
        "vault",
        DiagCode::E6104,
        "import required: the binding records resource `plain`, not the declared one",
    );

    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.type_ref = type_ref("balance");
        binding.chain = Chain::EthereumMainnet;
    }
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E6104,
        "records chain mainnet, not the declared base",
    );

    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.chain = CHAIN;
        binding.type_ref.module_source = "protocols/other/provider.hcl".to_owned();
    }
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E6104,
        "records provider file protocols/other/provider.hcl, not the declared one",
    );
}

#[test]
fn row_8_a_binding_of_another_provider_digest_must_be_imported() {
    // Pinned as built (DEFECTS 15): the whole `type_ref` must match (design §5.3.4), so a
    // binding written under an older digest of the same provider file no longer describes the
    // position, and the reason names both digests.
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.type_ref.module_sha256 = B256::repeat_byte(0x22);
    }
    assert_only_blocked_exactly(
        &world.run(),
        "vault",
        DiagCode::E6104,
        &format!(
            "import required: the binding records provider file digest {}, not the declared {}",
            B256::repeat_byte(0x22),
            B256::repeat_byte(0x11)
        ),
    );

    // Removed from the strategy, the old-digest binding finds no spec (E2100), and the reason
    // names the digest it looked for.
    world.forget_desired("vault");
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E2100,
        &format!("at digest {}", B256::repeat_byte(0x22)),
    );
}

#[test]
fn row_9_a_removed_managed_position_is_destroyed_as_a_whole() {
    let mut world = World::new();
    world.vault(25_000, 25_400, Some(25_000));
    world.forget_desired("vault");
    assert_eq!(
        world.run(),
        requests(vec![request(
            "vault",
            TransitionKey::Destroy,
            ChangeReason::Destroy,
            RequestQuantity::Whole(amount(25_400)),
        )])
    );
}

#[test]
fn row_9_a_removed_unmanage_position_is_unmanaged() {
    let mut world = World::new();
    world.stake();
    world.forget_desired("stake");
    assert_eq!(
        world.run(),
        DiffSet {
            state_ops: vec![StateOp::Unmanage {
                resource: position("stake"),
                ends_at: None,
            }],
            ..DiffSet::default()
        }
    );
}

#[test]
fn row_10_an_exposed_removed_position_is_not_destroyed() {
    let mut world = World::new();
    world.range();
    world.forget_desired("lp");
    world.set_custody(4, custody(OPERATOR, Vec::new()));
    assert_only_blocked(&world.run(), "lp", DiagCode::E6113, "approved: ");
}

#[test]
fn row_10_an_exposed_removed_unmanage_position_is_still_unmanaged() {
    let mut world = World::new();
    world.stake();
    world.forget_desired("stake");
    world.set_custody(9, custody(Address::ZERO, vec![OPERATOR]));
    assert_eq!(
        world.run().state_ops,
        vec![StateOp::Unmanage {
            resource: position("stake"),
            ends_at: None,
        }]
    );
}

#[test]
fn row_11_a_removed_managed_position_that_is_gone_is_forgotten() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.forget_desired("vault");
    world.observe("vault", observation(known(false), Vec::new()));
    assert_eq!(
        world.run(),
        DiffSet {
            state_ops: vec![StateOp::Forget {
                resource: position("vault"),
            }],
            ..DiffSet::default()
        }
    );
}

#[test]
fn row_12_an_unmanaged_binding_the_strategy_does_not_declare_is_left_alone() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.forget_desired("vault");
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.management = Management::Unmanaged;
    }
    assert_eq!(world.run(), DiffSet::default());
}

#[test]
fn row_12_first_match_wins_over_an_unmanaged_binding_the_strategy_does_not_declare() {
    // The table puts the pending and unavailable-presence rows first, so they shadow row 12: an
    // unmanaged, undeclared binding whose presence could not be read is blocked, not ignored.
    // One the observation has no entry for at all is ignored (the next test).
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.forget_desired("vault");
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.management = Management::Unmanaged;
    }
    world.observation_mut("vault").present = unavailable();
    assert_eq!(
        codes(&world.run()),
        vec![(position("vault"), DiagCode::E6001)]
    );
}

#[test]
fn row_12_an_unmanaged_binding_the_strategy_does_not_declare_needs_no_observation() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.forget_desired("vault");
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.management = Management::Unmanaged;
    }
    world.chain_mut().resources.clear();
    assert_eq!(world.run(), DiffSet::default());

    // A managed one is still read: rows 9 to 11 need its presence.
    if let Some(binding) = world.records.bindings.get_mut(&position("vault")) {
        binding.management = Management::Managed;
    }
    assert_only_blocked(
        &world.run(),
        "vault",
        DiagCode::E6001,
        "whether the position exists",
    );
}

#[test]
fn a_position_of_an_unknown_resource_type_is_blocked() {
    let mut world = World::new();
    world.declare(
        "vault",
        "missing",
        vec![("amount", AttrValue::Quantity(amount(5)))],
    );
    world.observe("vault", observation(known(false), Vec::new()));
    assert_only_blocked(&world.run(), "vault", DiagCode::E2100, "resource `missing`");
}

#[test]
fn row_6_an_exposed_position_keeps_its_custody_entry_when_a_rule_blocks_it() {
    let mut world = World::new();
    world.stake();
    world.set_custody(9, custody(Address::ZERO, vec![OPERATOR]));
    world.set_observed("stake", "allocation", unavailable());
    let set = world.run();
    assert_eq!(
        codes(&set),
        vec![
            (position("stake"), DiagCode::E6001),
            (position("stake"), DiagCode::E6113),
        ],
        "the harvest stays blocked by custody"
    );
    assert!(
        set.requests.is_empty() && set.unchanged.is_empty(),
        "{set:#?}"
    );
}

#[test]
fn row_10_an_exposed_removed_position_keeps_its_custody_entry_when_its_spec_is_missing() {
    let mut world = World::new();
    world.range();
    world.forget_desired("lp");
    world.set_custody(4, custody(OPERATOR, Vec::new()));
    world.specs.remove(&type_ref("range"));
    assert_eq!(
        codes(&world.run()),
        vec![
            (position("lp"), DiagCode::E2100),
            (position("lp"), DiagCode::E6113)
        ]
    );
}

#[test]
fn row_7_a_derived_non_fungible_position_gone_is_absent() {
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.observe("vault", observation(known(false), Vec::new()));
    world.specs.entry(type_ref("balance")).and_modify(|spec| {
        spec.fungibility = Fungibility::NonFungible;
    });
    assert_only_blocked(&world.run(), "vault", DiagCode::E6102, "absent");
}

#[test]
fn row_7_an_accruing_balance_gone_without_a_basis_records_a_zero_basis() {
    let mut world = World::new();
    world.vault(25_000, 25_000, None);
    world.observe("vault", observation(known(false), Vec::new()));
    let set = world.run();
    assert_eq!(set.basis, vec![(position("vault"), U256::ZERO)]);
    assert_eq!(
        set.requests,
        vec![create("vault", RequestQuantity::Delta(amount(25_000)))]
    );
}

#[test]
fn two_managed_bindings_of_one_nft_id_block_both_positions() {
    let mut world = World::new();
    world.stake();
    world.declare(
        "stake2",
        "stake",
        vec![("amount", AttrValue::Quantity(amount(1_500)))],
    );
    world.observe(
        "stake2",
        observation(known(true), vec![("amount", observed_amount(1_000))]),
    );
    world.bind(binding("stake2", "stake", bound(9)));
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_500)));
    let set = world.run();
    let reason = "import required: NFT id 9 is bound to more than one managed position \
                  (position.stake, position.stake2); keep one binding and forget the others";
    assert_eq!(
        set.blocked,
        vec![
            (position("stake"), DiagCode::E6104, reason.to_owned()),
            (position("stake2"), DiagCode::E6104, reason.to_owned()),
        ]
    );
    assert!(
        set.requests.is_empty(),
        "no increase of the shared NFT: {set:#?}"
    );

    // Removed from the strategy, the shared NFT is not destroyed either.
    let mut world = World::new();
    world.range();
    world.bind(binding("lp2", "range", bound(4)));
    world.observe("lp2", observation(known(true), Vec::new()));
    world.forget_desired("lp");
    assert_eq!(
        codes(&world.run()),
        vec![
            (position("lp"), DiagCode::E6104),
            (position("lp2"), DiagCode::E6104)
        ]
    );
}

#[test]
fn an_unmanaged_binding_of_the_same_nft_id_does_not_block() {
    // `hpm state forget` keeps the binding as unmanaged (design §8.3), so the NFT can be
    // imported again under another name.
    let mut world = World::new();
    world.stake();
    world.bind(binding("old", "stake", bound(9))).management = Management::Unmanaged;
    assert_eq!(world.run(), unchanged(&["stake"]));
}

// --- 21.2 Per-attribute rules --------------------------------------------------------------

/// A managed `plain` (accrual none, 10 bps, `min_change` 1) position at `target` and
/// `observed`.
fn plain(target: u128, observed: u128) -> World {
    let mut world = World::new();
    world.declare(
        "vault",
        "plain",
        vec![("amount", AttrValue::Quantity(amount(target)))],
    );
    world.observe(
        "vault",
        observation(known(true), vec![("amount", observed_amount(observed))]),
    );
    world.bind(binding("vault", "plain", derived()));
    world
}

const USDC: u128 = 1_000_000;

#[test]
fn quantity_inside_the_tolerance_is_unchanged() {
    // 24,990 against 25,000 with 10 bps is 4 bps off.
    assert_eq!(
        plain(25_000 * USDC, 24_990 * USDC).run(),
        unchanged(&["vault"])
    );
}

#[test]
fn quantity_beyond_the_tolerance_increases_or_decreases_by_the_deviation() {
    assert_eq!(
        plain(25_000 * USDC, 24_900 * USDC).run().requests,
        vec![increase("vault", 100 * USDC)]
    );
    assert_eq!(
        plain(25_000 * USDC, 25_100 * USDC).run().requests,
        vec![decrease("vault", 100 * USDC)]
    );
}

#[test]
fn quantity_below_min_change_is_unchanged() {
    let mut world = plain(1_000, 900);
    world.specs.insert(
        type_ref("plain"),
        balance_spec("plain", Accrual::None, 10, 101),
    );
    assert_eq!(
        world.run(),
        unchanged(&["vault"]),
        "100 units is below min_change 101"
    );
    world.specs.insert(
        type_ref("plain"),
        balance_spec("plain", Accrual::None, 10, 100),
    );
    assert_eq!(
        world.run().requests.len(),
        1,
        "100 units meets min_change 100"
    );
}

#[test]
fn accrual_up_interest_never_triggers_a_decrease() {
    let mut world = World::new();
    world.vault(25_000 * USDC, 25_400 * USDC, Some(25_000 * USDC));
    assert_eq!(world.run(), unchanged(&["vault"]));
}

#[test]
fn accrual_up_an_out_of_band_withdrawal_lowers_the_basis_and_is_repaired() {
    let mut world = World::new();
    world.vault(25_000 * USDC, 15_000 * USDC, Some(25_000 * USDC));
    assert_eq!(
        world.run(),
        DiffSet {
            requests: vec![increase("vault", 10_000 * USDC)],
            basis: vec![(position("vault"), amount(15_000 * USDC))],
            ..DiffSet::default()
        }
    );
}

#[test]
fn accrual_up_a_lower_target_decreases_from_the_basis_and_keeps_the_interest() {
    let mut world = World::new();
    world.vault(20_000 * USDC, 25_400 * USDC, Some(25_000 * USDC));
    assert_eq!(world.run(), requests(vec![decrease("vault", 5_000 * USDC)]));
}

#[test]
fn accrual_up_without_a_recorded_basis_writes_one_and_decreases_nothing() {
    let mut world = World::new();
    world.vault(25_000 * USDC, 25_400 * USDC, None);
    assert_eq!(
        world.run(),
        DiffSet {
            unchanged: vec![position("vault")],
            basis: vec![(position("vault"), amount(25_400 * USDC))],
            ..DiffSet::default()
        }
    );
}

#[test]
fn weights_within_one_basis_point_are_unchanged() {
    let mut world = World::new();
    world.stake();
    world.set_declared(
        "stake",
        "allocation",
        AttrValue::Weights(weights(&[
            (GAUGES[0], 2_000),
            (GAUGES[1], 3_000),
            (GAUGES[2], 5_000),
        ])),
    );
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_000_000)));
    world.set_observed("stake", "amount", observed_amount(1_000_000));
    world.set_observed(
        "stake",
        "allocation",
        known(ObservedAttr::Weights(observed_weights(
            1_000_000,
            &[
                (GAUGES[0], 200_050),
                (GAUGES[1], 299_950),
                (GAUGES[2], 500_000),
            ],
        ))),
    );
    assert_eq!(world.run(), unchanged(&["stake"]));

    world.set_observed(
        "stake",
        "allocation",
        known(ObservedAttr::Weights(observed_weights(
            1_000_000,
            &[
                (GAUGES[0], 200_101),
                (GAUGES[1], 299_899),
                (GAUGES[2], 500_000),
            ],
        ))),
    );
    assert_eq!(
        world.run().requests,
        vec![update("stake", "allocation")],
        "1.01 bp off drifts"
    );
}

/// A stake allocated over five gauges at `tolerance` from a total of 100 units, observed at
/// `amounts`.
fn five_gauges(tolerance: u32, amounts: [u128; 5]) -> World {
    let mut world = World::new();
    world.stake();
    world.specs.entry(type_ref("stake")).and_modify(|spec| {
        spec.attrs.insert(
            attr("allocation"),
            target(
                AttrRole::Target,
                AttrKind::Weights {
                    tolerance_bps: bps(tolerance),
                    max_items: 20,
                },
            ),
        );
    });
    let shares = [3_333, 3_333, 1_111, 1_111, 1_112];
    world.set_declared(
        "stake",
        "allocation",
        AttrValue::Weights(weights(
            &GAUGES.iter().copied().zip(shares).collect::<Vec<_>>(),
        )),
    );
    world.set_observed(
        "stake",
        "allocation",
        known(ObservedAttr::Weights(observed_weights(
            100,
            &GAUGES.iter().copied().zip(amounts).collect::<Vec<_>>(),
        ))),
    );
    world
}

#[test]
fn weights_an_exact_split_never_drifts_at_zero_tolerance() {
    // split_exact_u128(100, [3333, 3333, 1111, 1111, 1112]) = [33, 33, 11, 11, 12]: the last
    // gauge holds the rounding remainder, which no 0 bp band admits.
    assert_eq!(
        five_gauges(0, [33, 33, 11, 11, 12]).run(),
        unchanged(&["stake"])
    );
}

#[test]
fn weights_off_the_exact_split_at_zero_tolerance_drift() {
    assert_eq!(
        five_gauges(0, [34, 32, 11, 11, 12]).run().requests,
        vec![update("stake", "allocation")]
    );
}

#[test]
fn weights_drift_on_a_missing_key_an_idle_amount_or_a_foreign_key() {
    let mut world = World::new();
    world.stake();
    world.set_observed(
        "stake",
        "allocation",
        known(ObservedAttr::Weights(observed_weights(
            1_000,
            &[(GAUGES[0], 1_000)],
        ))),
    );
    assert_eq!(
        world.run().requests,
        vec![update("stake", "allocation")],
        "missing key"
    );

    let mut idle = observed_weights(1_000, &[(GAUGES[0], 500), (GAUGES[1], 500)]);
    idle.unassigned = amount(250);
    world.set_observed("stake", "allocation", known(ObservedAttr::Weights(idle)));
    assert_eq!(
        world.run().requests,
        vec![update("stake", "allocation")],
        "new stake lands idle"
    );

    let mut foreign = observed_weights(1_000, &[(GAUGES[0], 500), (GAUGES[1], 500)]);
    foreign.foreign.insert(GAUGES[4], amount(1));
    world.set_observed("stake", "allocation", known(ObservedAttr::Weights(foreign)));
    assert_eq!(
        world.run().requests,
        vec![update("stake", "allocation")],
        "foreign key"
    );

    world.set_observed(
        "stake",
        "allocation",
        known(ObservedAttr::Weights(observed_weights(
            1_000,
            &[(GAUGES[0], 500), (GAUGES[1], 500), (GAUGES[3], 0)],
        ))),
    );
    assert_eq!(
        world.run().requests,
        vec![update("stake", "allocation")],
        "an undeclared key among the entries"
    );
}

#[test]
fn exact_attributes_update_on_inequality() {
    let mut world = World::new();
    world.range();
    assert_eq!(world.run(), unchanged(&["lp"]));
    world.set_declared("lp", "staked", AttrValue::Flag(false));
    assert_eq!(world.run().requests, vec![update("lp", "staked")]);
}

#[test]
fn term_custom_drift_blocks_or_is_due() {
    let mut world = World::new();
    world.stake();
    world.set_observed("stake", "term", drift_verdict(Due::Yes, None));
    assert_eq!(world.run().requests, vec![update("stake", "term")], "due");

    world.set_observed(
        "stake",
        "term",
        drift_verdict(
            Due::Yes,
            Some("the stake's mode differs from the declared term"),
        ),
    );
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_200)));
    let set = world.run();
    assert_eq!(codes(&set), vec![(position("stake"), DiagCode::E6103)]);
    let reason = first_reason(&set);
    assert!(
        reason.contains("`term`") && reason.contains("mode differs"),
        "{reason}"
    );
    assert_eq!(
        set.requests,
        vec![increase("stake", 200)],
        "a blocked term leaves the amount to converge"
    );

    // A provider reports a declared value that can never be reached (a lock mode the engine
    // never switches) as blocked and not due; the block still shows (design §5.4.1).
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_000)));
    world.set_observed(
        "stake",
        "term",
        drift_verdict(
            Due::No,
            Some("the stake's mode differs from the declared term"),
        ),
    );
    assert_only_blocked_exactly(
        &world.run(),
        "stake",
        DiagCode::E6103,
        "`term`: cannot be updated: the stake's mode differs from the declared term",
    );
}

#[test]
fn an_enum_with_a_drift_override_follows_its_verdict() {
    let mut world = World::new();
    world.range();
    world.set_observed("lp", "staked", drift_verdict(Due::Yes, None));
    assert_eq!(world.run().requests, vec![update("lp", "staked")]);
}

/// The managed `range` of [`World::range`] declared over ticks `[-1200, 1200]` instead, funded
/// by `initial`, with discovery for the new range finding `discovered`.
fn moved_range(initial: Option<u128>, discovered: Option<Observed<Vec<u64>>>) -> World {
    let mut world = World::new();
    world.range();
    world.set_declared("lp", "range", tick_range(-1_200, 1_200));
    world
        .desired
        .resources
        .get_mut(&position("lp"))
        .expect("declared")
        .initial = initial.map(|raw| InitialFunding {
        asset: token(),
        amount: amount(raw),
    });
    world.observation_mut("lp").discovered =
        discovered.map(|ids| ids.map(|ids| ids.into_iter().map(U256::from).collect()));
    world
}

/// The destroy and the create of a replace of `lp` for its `range`.
fn range_replace() -> Vec<TransitionRequest> {
    let replace = ChangeReason::Replace {
        attr: attr("range"),
    };
    vec![
        request(
            "lp",
            TransitionKey::Destroy,
            replace.clone(),
            RequestQuantity::None,
        ),
        request(
            "lp",
            TransitionKey::Create,
            replace,
            RequestQuantity::Initial(amount(5_000)),
        ),
    ]
}

#[test]
fn identity_mismatch_replaces_the_position() {
    let mut world = moved_range(Some(5_000), Some(known(Vec::new())));
    assert_eq!(world.run(), requests(range_replace()));

    world.set_custody(4, custody(Address::ZERO, vec![OPERATOR]));
    let set = world.run();
    assert!(
        set.requests.is_empty(),
        "an exposed position is not replaced: {set:#?}"
    );
    assert_eq!(codes(&set), vec![(position("lp"), DiagCode::E6113)]);
}

#[test]
fn a_replace_follows_the_discovery_rule_of_a_create() {
    // DD-40: only an empty discovery allows a bound create, the create of a replace included;
    // otherwise the whole replace is blocked and the old position stays.
    assert_only_blocked_exactly(
        &moved_range(Some(5_000), Some(known(vec![77]))).run(),
        "lp",
        DiagCode::E6104,
        "import required: the holder owns matching ids that no binding claims: 77",
    );
    for discovered in [Some(unavailable()), None] {
        assert_only_blocked(
            &moved_range(Some(5_000), discovered).run(),
            "lp",
            DiagCode::E6001,
            "ids discovery finds",
        );
    }

    let mut world = moved_range(Some(5_000), Some(known(Vec::new())));
    world.specs.entry(type_ref("range")).and_modify(|spec| {
        spec.discovery = Discovery::Absent;
    });
    assert_only_blocked(&world.run(), "lp", DiagCode::E6104, "declares no discovery");

    // The position's own id is claimed by its binding.
    assert_eq!(
        moved_range(Some(5_000), Some(known(vec![4]))).run(),
        requests(range_replace())
    );
}

#[test]
fn a_bound_replace_that_nothing_funds_is_blocked() {
    // A destroy alone would withdraw a position the strategy still declares, and no later plan
    // could create it either.
    assert_only_blocked_exactly(
        &moved_range(None, Some(known(Vec::new()))).run(),
        "lp",
        DiagCode::E6104,
        "import required: identity `range` changed and nothing funds the new position: \
         declare `initial`, or remove the block and import the new position",
    );
}

#[test]
fn a_derived_replace_without_funding_leaves_the_create_to_a_policy_leg() {
    // Row 3 leaves an unfunded derived position to a policy leg; a replace does the same.
    let mut world = World::new();
    world.vault(25_000, 25_000, Some(25_000));
    world.set_observed(
        "vault",
        "asset",
        known(ObservedAttr::Exact(AttrValue::Asset(AssetId {
            chain: CHAIN,
            kind: AssetKind::Native,
        }))),
    );
    let replace = ChangeReason::Replace {
        attr: attr("asset"),
    };
    assert_eq!(
        world.run().requests,
        vec![
            request(
                "vault",
                TransitionKey::Destroy,
                replace.clone(),
                RequestQuantity::Whole(amount(25_000)),
            ),
            request(
                "vault",
                TransitionKey::Create,
                replace.clone(),
                RequestQuantity::Delta(amount(25_000)),
            ),
        ],
        "a target quantity funds the create"
    );

    world
        .desired
        .resources
        .get_mut(&position("vault"))
        .expect("declared")
        .attrs
        .remove(&attr("amount"));
    assert_eq!(
        world.run().requests,
        vec![request(
            "vault",
            TransitionKey::Destroy,
            replace,
            RequestQuantity::Whole(amount(25_000)),
        )]
    );
}

#[test]
fn a_replace_destroys_even_when_the_provider_unmanages_removed_positions() {
    // Pinned as built: `destroy = "unmanage"` governs a removed position block (rows 9 and 10),
    // while a replace always asks for the destroy action (design §5.4.1 is silent; DEFECTS 14).
    let mut world = moved_range(Some(5_000), Some(known(Vec::new())));
    world.specs.entry(type_ref("range")).and_modify(|spec| {
        spec.destroy = DestroyMode::Unmanage;
    });
    assert_eq!(world.run(), requests(range_replace()));
}

#[test]
fn policy_owned_attributes_are_skipped() {
    let mut world = World::new();
    world.stake();
    // `compound` is declared "on" and observed "off", but its policy owns it.
    assert_eq!(world.run(), unchanged(&["stake"]));
}

#[test]
fn an_unavailable_target_value_blocks_the_position() {
    let mut world = World::new();
    world.stake();
    world.set_observed("stake", "allocation", unavailable());
    assert_only_blocked(&world.run(), "stake", DiagCode::E6001, "`allocation`");

    world
        .observation_mut("stake")
        .attrs
        .remove(&attr("allocation"));
    assert_only_blocked(&world.run(), "stake", DiagCode::E6001, "`allocation`");
}

#[test]
fn code_pin_presence_blocks_with_e6101() {
    let mut world = plain(1_000, 1_000);
    world.observation_mut("vault").present = Observed::Unavailable(UnavailableReason::CodePin);
    assert_only_blocked(&world.run(), "vault", DiagCode::E6101, "code pin");
}

#[test]
fn unavailable_allocation_blocks_followed_by_term_and_increase_while_other_attrs_diff() {
    // 1. Non-CodePin unavailable allocation blocks its own update AND `followed_by` actions
    // (`Increase` and `Update("term")`) with E6001.
    let mut world = World::new();
    world.stake();
    world.specs.entry(type_ref("stake")).and_modify(|spec| {
        spec.followed_by.insert(
            TransitionKey::Update(attr("term")),
            vec![attr("allocation")],
        );
    });
    world.set_declared("stake", "amount", AttrValue::Quantity(amount(1_500)));
    world.set_observed("stake", "allocation", unavailable());
    world.set_observed(
        "stake",
        "term",
        known(ObservedAttr::Custom(CustomDrift {
            due: true,
            blocked: None,
            display: "extend term".to_owned(),
        })),
    );
    let set = world.run();
    assert!(
        set.requests.is_empty(),
        "followed_by Increase and Update(term) must be suppressed when allocation is unavailable: {set:?}"
    );
    assert_eq!(
        codes(&set),
        vec![
            (position("stake"), DiagCode::E6001),
            (position("stake"), DiagCode::E6001),
            (position("stake"), DiagCode::E6001),
        ],
        "allocation + Increase + Update(term) must each be Blocked(E6001): {:?}",
        set.blocked
    );

    // 2. CodePin on allocation blocks its update and followed_by term/Increase with E6101.
    world.set_observed(
        "stake",
        "allocation",
        Observed::Unavailable(UnavailableReason::CodePin),
    );
    let set = world.run();
    assert!(
        set.requests.is_empty(),
        "CodePin on allocation must block followed_by Increase and Update(term): {set:?}"
    );
    assert_eq!(
        codes(&set),
        vec![
            (position("stake"), DiagCode::E6101),
            (position("stake"), DiagCode::E6101),
            (position("stake"), DiagCode::E6101),
        ],
        "allocation + Increase + Update(term) must each be Blocked(E6101): {:?}",
        set.blocked
    );

    // 3. When `term` is NOT in `followed_by` of `allocation`, `term` still diffs while
    // `allocation` (and `Increase`) remain blocked.
    world.specs.entry(type_ref("stake")).and_modify(|spec| {
        spec.followed_by
            .remove(&TransitionKey::Update(attr("term")));
    });
    let set = world.run();
    assert_eq!(
        set.requests.len(),
        1,
        "unrelated term update must still diff when allocation fails its code pin: {set:?}"
    );
    assert_eq!(
        set.requests.first().map(|req| &req.transition),
        Some(&TransitionKey::Update(attr("term")))
    );
    assert_eq!(
        codes(&set),
        vec![
            (position("stake"), DiagCode::E6101),
            (position("stake"), DiagCode::E6101),
        ]
    );
}

#[test]
fn create_blocks_on_code_pin_desired_attribute_but_allows_absent_attributes() {
    let mut world = World::new();
    let initial = InitialFunding {
        asset: token(),
        amount: amount(1_000),
    };
    world
        .declare(
            "stake",
            "stake",
            vec![
                ("amount", AttrValue::Quantity(amount(1_000))),
                ("term", AttrValue::Term(TermSpec::Max)),
                (
                    "allocation",
                    AttrValue::Weights(weights(&[(GAUGES[0], 10_000)])),
                ),
            ],
        )
        .initial = Some(initial);
    // Position is absent and has no binding; attributes are simply absent (no id yet) -> Create!
    let mut obs = ResourceObservation {
        present: known(false),
        attrs: BTreeMap::new(),
        absorbs: None,
        origin_assets: BTreeMap::new(),
        discovered: Some(known(Vec::new())),
        valuation: Vec::new(),
        estimates: Vec::new(),
        reads: ReadValues::default(),
    };
    world
        .chain_mut()
        .resources
        .insert(position("stake"), obs.clone());
    let created = world.run();
    assert_eq!(created.requests.len(), 1);
    assert_eq!(
        created.requests.first().map(|req| &req.transition),
        Some(&TransitionKey::Create)
    );
    assert_eq!(created.blocked.len(), 0);

    // Now the named pool in `allocation` fails its code pin -> Blocked(E6101)!
    obs.attrs.insert(
        attr("allocation"),
        Observed::Unavailable(UnavailableReason::CodePin),
    );
    world.chain_mut().resources.insert(position("stake"), obs);
    assert_only_blocked(&world.run(), "stake", DiagCode::E6101, "`allocation`");
}

fn decimal_supply_spec() -> ResourceSpec {
    ResourceSpec {
        type_ref: type_ref("supply"),
        identity: IdentityKind::Derived,
        fungibility: Fungibility::Fungible,
        chains: BTreeSet::from([CHAIN]),
        attrs: BTreeMap::from([
            (attr("asset"), target(AttrRole::Identity, AttrKind::Exact)),
            (
                attr("amount"),
                target(
                    AttrRole::Target,
                    AttrKind::Quantity {
                        tolerance_bps: bps(0),
                        min_change: MinChange::parse_decimal("1").expect("valid decimal"),
                        accrual: Accrual::None,
                    },
                ),
            ),
        ]),
        transitions: BTreeSet::from([
            TransitionKey::Create,
            TransitionKey::Increase,
            TransitionKey::Decrease,
            TransitionKey::Destroy,
        ]),
        followed_by: BTreeMap::new(),
        destroy: DestroyMode::Action,
        absorbs: AbsorbsDecl::Undeclared,
        discovery: Discovery::Absent,
        initial: InitialPolicy::Refused,
        funding: FundingMode::Single,
    }
}

fn add_supply_position(
    world: &mut World,
    name: &str,
    asset_id: AssetId,
    decimals: u8,
    target_amt: u128,
    observed_amt: u128,
) {
    let res = world.declare(
        name,
        "supply",
        vec![
            ("asset", AttrValue::Asset(asset_id)),
            ("amount", AttrValue::Quantity(amount(target_amt))),
        ],
    );
    res.quantity_decimals.insert(attr("amount"), decimals);
    world.bind(binding(name, "supply", derived()));
    world.observe(
        name,
        observation(
            known(true),
            vec![
                (
                    "asset",
                    known(ObservedAttr::Exact(AttrValue::Asset(asset_id))),
                ),
                ("amount", observed_amount(observed_amt)),
            ],
        ),
    );
}

#[test]
fn multi_asset_decimal_min_change_scales_per_position_decimals() {
    let mut world = World::new();
    world
        .specs
        .insert(type_ref("supply"), decimal_supply_spec());
    let weth_one: u128 = 1_000_000_000_000_000_000;
    add_supply_position(&mut world, "usdc", token(), 6, 10_000_000, 9_000_001);
    add_supply_position(
        &mut world,
        "weth",
        AssetId::native(CHAIN),
        18,
        10 * weth_one,
        9 * weth_one,
    );

    let set = world.run();
    assert_eq!(set.unchanged, vec![position("usdc")]);
    assert_eq!(set.requests.len(), 1);
    let first = set.requests.first().expect("one increase request");
    assert_eq!(first.resource, position("weth"));
    assert_eq!(first.transition, TransitionKey::Increase);
    assert_eq!(first.quantity, RequestQuantity::Delta(amount(weth_one)));

    world.set_observed("usdc", "amount", observed_amount(9_000_000));
    world.set_observed("weth", "amount", observed_amount(9 * weth_one + 1));
    let set2 = world.run();
    assert_eq!(set2.unchanged, vec![position("weth")]);
    assert_eq!(set2.requests.len(), 1);
    let second = set2.requests.first().expect("one increase request");
    assert_eq!(second.resource, position("usdc"));
    assert_eq!(second.quantity, RequestQuantity::Delta(amount(1_000_000)));
}

#[test]
fn an_unavailable_identity_value_blocks_the_position() {
    let mut world = World::new();
    world.range();
    world.set_observed("lp", "range", unavailable());
    assert_only_blocked(&world.run(), "lp", DiagCode::E6001, "`range`");
}

#[test]
fn an_amount_beyond_128_bits_blocks_the_position() {
    let mut world = plain(1_000, 1_000);
    world.set_observed("vault", "amount", known(ObservedAttr::Quantity(U256::MAX)));
    assert_only_blocked_exactly(
        &world.run(),
        "vault",
        DiagCode::E6112,
        "`amount`: the observed amount exceeds the 128-bit planning range",
    );

    let mut world = World::new();
    world.stake();
    let mut huge = observed_weights(500, &[(GAUGES[0], 250), (GAUGES[1], 250)]);
    huge.total = U256::MAX;
    world.set_observed("stake", "allocation", known(ObservedAttr::Weights(huge)));
    assert_only_blocked(&world.run(), "stake", DiagCode::E6112, "weights total");
}

#[test]
fn amounts_beyond_128_bits_that_need_no_change_do_not_block() {
    // Kernel D's first test (a change of zero, or below `min_change`) runs on 256 bits, so a
    // converged position keeps its harvest.
    let huge = U256::from(u128::MAX) + U256::from(5_u8);
    let mut world = plain(1_000, 1_000);
    world.set_declared("vault", "amount", AttrValue::Quantity(huge));
    world.set_observed("vault", "amount", known(ObservedAttr::Quantity(huge)));
    assert_eq!(world.run(), unchanged(&["vault"]));

    let mut world = plain(1_000, 1_200);
    world.specs.entry(type_ref("plain")).and_modify(|spec| {
        spec.attrs.insert(
            attr("amount"),
            target(
                AttrRole::Target,
                AttrKind::Quantity {
                    tolerance_bps: bps(10),
                    min_change: MinChange::Raw(U256::from(u128::MAX) + U256::from(1_u8)),
                    accrual: Accrual::None,
                },
            ),
        );
    });
    assert_eq!(
        world.run(),
        unchanged(&["vault"]),
        "no change reaches a `min_change` beyond 128 bits"
    );
}

#[test]
fn a_value_of_the_wrong_kind_blocks_the_position() {
    let mut world = plain(1_000, 1_000);
    world.set_declared("vault", "amount", AttrValue::Flag(true));
    assert_only_blocked_exactly(
        &world.run(),
        "vault",
        DiagCode::E3107,
        "`amount`: a quantity target must be declared as an amount",
    );

    let mut world = plain(1_000, 1_000);
    world.set_observed(
        "vault",
        "amount",
        known(ObservedAttr::Exact(AttrValue::Flag(true))),
    );
    assert_only_blocked_exactly(
        &world.run(),
        "vault",
        DiagCode::E3107,
        "`amount`: a quantity target must be observed as an amount",
    );

    let mut world = World::new();
    world.range();
    world.set_observed("lp", "range", observed_amount(1));
    assert_only_blocked_exactly(
        &world.run(),
        "lp",
        DiagCode::E3107,
        "`range`: an identity attribute must be observed as an exact value",
    );

    let mut world = World::new();
    world.stake();
    world.set_observed("stake", "allocation", observed_amount(1));
    assert_only_blocked_exactly(
        &world.run(),
        "stake",
        DiagCode::E3107,
        "`allocation`: the declared and observed values must have the attribute's kind",
    );
}

#[test]
fn a_resource_with_two_quantity_targets_is_refused() {
    let mut world = plain(1_000, 1_000);
    world.specs.entry(type_ref("plain")).and_modify(|spec| {
        spec.attrs.insert(
            attr("extra"),
            target(AttrRole::Target, quantity_kind(10, 1, Accrual::None)),
        );
    });
    assert_only_blocked_exactly(
        &world.run(),
        "vault",
        DiagCode::E3107,
        "`extra`: a resource declares at most one quantity target",
    );
}

/// A strictly ascending set of 1 to 8 gauges with shares that sum to 10 000, none zero.
fn weight_map() -> impl Strategy<Value = Vec<(Address, u32)>> {
    prop::collection::vec(1_u32..1_000, 1..8).prop_map(|raw| {
        let sum: u32 = raw.iter().sum();
        let mut shares: Vec<u32> = raw
            .iter()
            .map(|&share| (share * 9_000 / sum).max(1))
            .collect();
        let assigned: u32 = shares.iter().sum();
        if let Some(last) = shares.last_mut() {
            *last += 10_000 - assigned;
        }
        (1_u8..)
            .zip(shares)
            .map(|(n, share)| (Address::repeat_byte(n), share))
            .collect()
    })
}

proptest! {
    #[test]
    fn accrual_up_interest_never_decreases(
        target in 1_u128..1_000_000_000_000,
        interest in 0_u128..1_000_000_000,
    ) {
        let mut world = World::new();
        world.vault(target, target + interest, Some(target));
        let set = world.run();
        prop_assert!(
            set.requests
                .iter()
                .all(|request| request.transition != TransitionKey::Decrease),
            "{:?}",
            set
        );
        prop_assert!(set.basis.is_empty(), "the basis never rises: {:?}", set.basis);
    }

    #[test]
    fn accrual_none_moves_by_the_exact_deviation(
        target in 0_u128..1_000_000_000_000,
        observed in 0_u128..1_000_000_000_000,
    ) {
        let set = plain(target, observed).run();
        let outside =
            hpm_kernel::deviation_exceeds(observed, target, 10, 1).expect("valid bps");
        let expected = if outside {
            let transition = if observed < target {
                TransitionKey::Increase
            } else {
                TransitionKey::Decrease
            };
            let delta = RequestQuantity::Delta(amount(observed.abs_diff(target)));
            vec![request("vault", transition, drifted("amount"), delta)]
        } else {
            Vec::new()
        };
        prop_assert_eq!(set.requests, expected);
    }

    #[test]
    fn weights_an_exact_split_never_drifts(
        entries in weight_map(),
        total in 0_u128..1_000_000_000_000_000_000_000_000,
        tolerance in 0_u32..3,
    ) {
        let shares: Vec<u128> = entries.iter().map(|&(_, share)| u128::from(share)).collect();
        let mut split = vec![0_u128; shares.len()];
        hpm_kernel::split_exact_u128(total, &shares, &mut split).expect("valid shares");
        let mut world = World::new();
        world.stake();
        world.specs.entry(type_ref("stake")).and_modify(|spec| {
            spec.attrs.insert(
                attr("allocation"),
                target(
                    AttrRole::Target,
                    AttrKind::Weights {
                        tolerance_bps: bps(tolerance),
                        max_items: 20,
                    },
                ),
            );
        });
        world.set_declared("stake", "allocation", AttrValue::Weights(weights(&entries)));
        let observed: Vec<(Address, u128)> =
            entries.iter().map(|&(key, _)| key).zip(split).collect();
        world.set_observed(
            "stake",
            "allocation",
            known(ObservedAttr::Weights(observed_weights(total, &observed))),
        );
        prop_assert_eq!(world.run(), unchanged(&["stake"]));
    }
}

// --- 21.3 Purity ---------------------------------------------------------------------------

/// One generated position: which resource, and where it stands.
#[derive(Clone, Debug)]
struct Case {
    resource: u8,
    desired: bool,
    binding: u8,
    present: u8,
    target: u128,
    observed: u128,
    discovered: Vec<u64>,
    operators: Vec<u8>,
}

fn case() -> impl Strategy<Value = Case> {
    (
        0_u8..3,
        any::<bool>(),
        0_u8..3,
        0_u8..3,
        0_u128..2_000,
        0_u128..2_000,
        prop::collection::vec(1_u64..12, 0..4),
        prop::collection::vec(0_u8..4, 0..3),
    )
        .prop_map(
            |(resource, desired, binding, present, target, observed, discovered, operators)| Case {
                resource,
                desired,
                binding,
                present,
                target,
                observed,
                discovered,
                operators,
            },
        )
}

/// Builds a world from generated cases, with pending records and runs naming some of them.
fn generated(cases: &[Case], touched: &[(usize, u8)]) -> World {
    let mut world = World::new();
    for (index, case) in (0_u64..).zip(cases) {
        let name = format!("p{index}");
        let (resource, identity) = match case.resource {
            0 => ("balance", derived()),
            1 => ("stake", bound(index.wrapping_add(100))),
            _ => ("plain", derived()),
        };
        if case.desired {
            let declared = world.declare(
                &name,
                resource,
                vec![("amount", AttrValue::Quantity(amount(case.target)))],
            );
            declared.initial = (case.resource == 1).then(|| InitialFunding {
                asset: token(),
                amount: amount(case.target),
            });
        }
        let present = match case.present {
            0 => known(true),
            1 => known(false),
            _ => unavailable(),
        };
        let observed = world.observe(
            &name,
            observation(present, vec![("amount", observed_amount(case.observed))]),
        );
        observed.discovered = Some(known(
            case.discovered.iter().copied().map(U256::from).collect(),
        ));
        if case.binding > 0 {
            let record = world.bind(binding(&name, resource, identity));
            record.basis = Some(amount(case.target));
            if case.binding == 2 {
                record.management = Management::Unmanaged;
            }
        }
        if let BindingIdentity::Bound { id } = identity {
            let operators = case
                .operators
                .iter()
                .map(|&n| Address::repeat_byte(n.wrapping_add(0x40)))
                .collect();
            world
                .chain_mut()
                .nft_custody
                .insert((COLLECTION, id), custody(Address::ZERO, operators));
        }
    }
    for (&(index, kind), run) in touched.iter().zip(0x10_u8..) {
        let name = format!("p{}", index % cases.len().max(1));
        match kind {
            0 => world.records.pending.push(pending(
                1,
                PendingKind::Update {
                    resource: position(&name),
                },
                broadcast(),
            )),
            1 => world.records.runs.push(apply_run(
                run,
                RunState::Active,
                Vec::new(),
                vec![bucket_into(&name)],
            )),
            2 => world.records.pending.push(pending(
                3,
                PendingKind::Destroy {
                    resource: position(&name),
                },
                PendingState::Settled { block: 1 },
            )),
            // A finished run that a pending record names reaches the position only through
            // that run, so the run lookup sees the order of both lists.
            _ => {
                world.records.runs.push(apply_run(
                    run,
                    RunState::Finished,
                    Vec::new(),
                    vec![bucket_into(&name)],
                ));
                world
                    .records
                    .pending
                    .push(pending(run, PendingKind::Approval, broadcast()));
            }
        }
    }
    world
}

/// The same world with every list of the records and the observation in another order.
fn permuted(world: &World, shift: usize) -> World {
    let mut other = world.clone();
    let rotate = |len: usize| if len == 0 { 0 } else { shift % len };
    other.records.pending.reverse();
    let pending_shift = rotate(other.records.pending.len());
    other.records.pending.rotate_left(pending_shift);
    other.records.runs.reverse();
    for observation in other.chain_mut().resources.values_mut() {
        if let Some(Observed::Known(ids)) = &mut observation.discovered {
            ids.reverse();
            let ids_shift = rotate(ids.len());
            ids.rotate_left(ids_shift);
        }
    }
    for custody in other.chain_mut().nft_custody.values_mut() {
        if let Observed::Known(operators) = &mut custody.operators {
            operators.reverse();
        }
    }
    // `desired.resources`, `records.bindings` and every observation map are `BTreeMap`s, so
    // their order is not observable: only the lists above can be permuted.
    other
}

proptest! {
    #[test]
    fn diff_is_pure_and_ignores_the_order_of_every_list(
        cases in prop::collection::vec(case(), 0..6),
        touched in prop::collection::vec((0_usize..6, 0_u8..4), 0..4),
        shift in 0_usize..7,
    ) {
        let world = generated(&cases, &touched);
        let first = world.run();
        prop_assert_eq!(&first, &world.run(), "equal inputs give equal sets");
        prop_assert_eq!(&first, &permuted(&world, shift).run(), "list order changes nothing");

        // Every position is reported at most once across the exclusive lists, and every
        // declared one somewhere.
        let state_only = first.state_ops.iter().filter_map(|op| match op {
            StateOp::Unmanage { resource, .. } | StateOp::Forget { resource } => Some(resource),
            StateOp::ResplitEarmarks { .. } | StateOp::ReleaseEarmarks { .. } => None,
        });
        let mut seen: BTreeSet<&ResourceAddress> = BTreeSet::new();
        for address in first.unchanged.iter().chain(state_only) {
            prop_assert!(seen.insert(address), "{} listed twice", address);
        }
        let reported: BTreeSet<&ResourceAddress> = seen
            .into_iter()
            .chain(first.requests.iter().map(|request| &request.resource))
            .chain(first.blocked.iter().map(|(address, _, _)| address))
            .collect();
        for address in world.desired.resources.keys() {
            prop_assert!(reported.contains(address), "{} is not reported", address);
        }
    }
}
