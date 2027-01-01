//! Sans-IO call binder for schema-2.0.0 strategies (design §5.1 "Binding").
//!
//! [`CallBinder`] runs post-route with final [`RoundPlan`] amounts: executes action `quote` reads
//! at the pinned block (checking code pins for any unpinned dynamic target or swap venue router),
//! evaluates `vars` and late `precondition`s (reporting failures and their dependent `followed_by`
//! actions in [`BoundRound::blocked`]), encodes each transition call into exact ABI calldata with
//! declared [`DeclaredBound`]s, verified code `pins`, and post-settlement [`ReadBackSpec`]s, and
//! binds swap groups into [`SwapBatchSpec`]s (command-batch venues) or per-leg [`BoundCall`]s
//! (including wrapped-native `deposit()` legs).
//!
//! Zero I/O, zero `tokio`, zero `dyn`, zero `unsafe`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::{Arc, OnceLock};

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_primitives::{Address, B256, Bytes, U256};
use bytes::BytesMut;
use hpm_domain::{
    AssetId, AssetKind, BlockRef, Bps, Chain, DiagCode, MetamorphicPolicy, ResourceAddress,
    UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, AccountDecl, ApprovalSpec, ArgPath, AttrKind, AttrName,
    AttrValue, BalanceCheckSpec, BoundCall, BoundKind, BoundSource, BucketId, ChainObservation,
    CodeIdentity, CommandField, DeclaredBound, DesiredResource, Intent, IntentIndex, IntentKind,
    IntentSet, LegKind, Observed, ObservedState, PerLegSpec, PoolKindSlug, ReadBackSpec, ReadBatch,
    ReadCall, ReadCallId, ReadEntry, ReadKind, ReadOutcome, ReadResult, ReadValues,
    RequestQuantity, ResolvedTransition, ResourceObservation, RoundPlan, SwapBatchSpec, SwapGroup,
    SwapLegSpec, TokenStandard, TransitionKey, VenueKind, YieldClass,
};
use hpm_registry::ProxyVerificationMode;
use smallvec::SmallVec;

use crate::abi_shape::decode_outputs;
use crate::contracts::ContractSource;
use crate::observe::{
    ActionScopeCtx, BOUND_ID_READ_KEY, ContractMaps, ERC20_APPROVE_SELECTOR,
    ERC20_TRANSFER_SELECTOR, PinRequirement, PinStepOutcome, VerifiedPinKey, asset_address,
    attr_value_to_recipe, cached_contract_maps, call_output_shape, code_identity_rank,
    copy_code_identity, copy_pin_requirement, copy_resource_address, copy_transition_key,
    copy_unavailable_reason, copy_verified_pin_key, decode_call_outcome, encode_addr_u256_call,
    evaluate_pin_step, expr_all_nodes, first_read_slot_name, holder_address, is_native_asset,
    lookup_verified_pin, obs_code_satisfies_requirement, prepare_provider_eth_call,
    primary_observed_quantity, provider_call_all_nodes, recipe_error_to_unavailable,
    record_verified_pin, resolve_call_target_address, resolve_pin_requirement,
    strongest_verified_code, unavailable_provider_call_quote_dep,
};
use crate::provider::{
    ActionBoundKind, BoundBySpec, CallNamespace, CompiledProvider, CompiledResource, CompiledVenue,
    PackedPathTemplate, ProviderAction, ProviderPin, VerifyExpectation, copy_venue_spec,
};
use crate::recipe::eval::ReadMapRef;
use crate::recipe::{
    BinaryOp, BuiltinId, Coercion, Literal, Node, PlanValues, PlanVar, RecipeError, RecipeValue,
    Scope, Slot, TypedExpr, eval,
};
use crate::resolve::recompute_read_call_ids;
use crate::v2::CompiledStrategy;

/// One executable unit in a [`BoundRound`]'s execution order.
#[expect(
    clippy::exhaustive_enums,
    reason = "a bound round executes individual calls or packed swap batches"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BoundUnit {
    /// Index into [`BoundRound::calls`].
    Call(u16),
    /// Index into [`BoundRound::swap_batches`].
    SwapBatch(u16),
}

/// Mapping from a bucket-funded intent to the bound unit and amount that covers its debit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundLegCoverage {
    /// Covered intent index.
    pub intent: IntentIndex,
    /// Unit executing the debit.
    pub unit: BoundUnit,
    /// Spent asset.
    pub asset: AssetId,
    /// Debited amount.
    pub amount: U256,
}

/// Complete post-route bound round produced by [`CallBinder::finish`] (design §5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundRound {
    /// Bound individual calls in call-index order.
    pub calls: Vec<BoundCall>,
    /// Packed swap batches for command-batch venues.
    pub swap_batches: Vec<SwapBatchSpec>,
    /// Canonical execution order over `calls` and `swap_batches`.
    pub order: Vec<BoundUnit>,
    /// Projected/bucket debit coverage entries.
    pub coverage: Vec<BoundLegCoverage>,
    /// Intents blocked by late preconditions, code-pin failures, or `followed_by` cascades.
    pub blocked: Vec<(IntentIndex, DiagCode, String)>,
}

/// Error returned by [`CallBinder`].
#[expect(clippy::exhaustive_enums, reason = "closed call binder error taxonomy")]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BindError {
    /// Strategy does not declare exactly one risk mandate (`E5050`).
    #[error("desired-state strategy must declare exactly one risk_mandate")]
    MissingMandate,
    /// Swap group references a venue not declared by any loaded provider on `chain` (`E2100`).
    #[error("unknown swap venue `{venue}` on {chain}")]
    UnknownVenue {
        /// Venue name.
        venue: String,
        /// Chain of the swap group.
        chain: Chain,
    },
    /// Swap leg requires a pool kind or wrap command not supported by the venue (`E3107`).
    #[error("swap venue `{venue}` does not support `{pool_kind}`")]
    UnsupportedPoolKind {
        /// Venue name.
        venue: String,
        /// Missing pool kind slug or `"wrap_native"`.
        pool_kind: String,
    },
    /// Native-asset recipient transfers are reserved (DD-27, `E1212`).
    #[error("native payouts are reserved: no pinned native-transfer history")]
    NativeTransferReserved,
    /// Round plan names an [`IntentIndex`] absent from the [`IntentSet`] (`E6100`).
    #[error("round plan references unknown intent {index}")]
    UnknownIntent {
        /// Missing intent index.
        index: IntentIndex,
    },
    /// Transition intent references an undeclared resource (`E2100`).
    #[error("unknown desired resource `{address}`")]
    UnknownResource {
        /// Missing resource address.
        address: ResourceAddress,
    },
    /// Resource does not declare the requested provider action (`E2100`).
    #[error("resource `{address}` declares no `{action:?}` action on {chain}")]
    UnknownAction {
        /// Resource address.
        address: ResourceAddress,
        /// Chain of the resource.
        chain: Chain,
        /// Missing action key.
        action: TransitionKey,
    },
    /// Observed state lacks an observation for the resource's chain or instance (`E6001`).
    #[error("missing observation for `{address}` on {chain}")]
    MissingObservation {
        /// Resource address.
        address: ResourceAddress,
        /// Chain of the resource.
        chain: Chain,
    },
    /// Bucket-funded intent has no post-route amount in [`RoundPlan::bucket_amounts`] (`E6001`).
    #[error("missing post-route bucket amount for {bucket}")]
    MissingBucketAmount {
        /// Missing bucket id.
        bucket: BucketId,
    },
    /// [`CallBinder::ingest`] called when no quote batch was in flight (`E6100`).
    #[error("cannot ingest read results when no quote batch is in flight")]
    UnexpectedIngest,
    /// Ingested result carried an unknown [`ReadCallId`] (`E6100`).
    #[error("read result {id} was not requested in the active quote batch")]
    UnexpectedReadResult {
        /// Unexpected read call id.
        id: ReadCallId,
    },
    /// Active quote batch contained a read id omitted from ingested results (`E6100`).
    #[error("missing read result for {id} in active quote batch")]
    MissingReadResult {
        /// Missing read call id.
        id: ReadCallId,
    },
    /// Duplicate outcomes for the same [`ReadCallId`] disagreed (`E6100`).
    #[error("conflicting duplicate read results for {id}")]
    InconsistentReadResult {
        /// Conflicting read call id.
        id: ReadCallId,
    },
    /// [`CallBinder::finish`] called before all quote batches were drained (`E6001`).
    #[error("call binder still has pending quote batches")]
    Incomplete,
    /// Bound round exceeded `u16::MAX` calls (`E6100`).
    #[error("bound round exceeds maximum call count")]
    CallLimitExceeded,
    /// Recipe evaluation failed while encoding a call or bound.
    #[error(transparent)]
    Recipe(#[from] RecipeError),
    /// Evaluated call/bound/verify field had an invalid runtime value (`E3107`).
    #[error("invalid bound value for `{field}`")]
    InvalidBound {
        /// Offending field name.
        field: &'static str,
    },
}

impl BindError {
    /// Stable diagnostic code for this error.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::MissingMandate => DiagCode::E5050,
            Self::NativeTransferReserved => DiagCode::E1212,
            Self::UnknownIntent { .. }
            | Self::UnexpectedIngest
            | Self::UnexpectedReadResult { .. }
            | Self::MissingReadResult { .. }
            | Self::InconsistentReadResult { .. }
            | Self::CallLimitExceeded => DiagCode::E6100,
            Self::UnknownResource { .. }
            | Self::UnknownAction { .. }
            | Self::UnknownVenue { .. } => DiagCode::E2100,
            Self::MissingObservation { .. }
            | Self::MissingBucketAmount { .. }
            | Self::Incomplete => DiagCode::E6001,
            Self::Recipe(err) => err.diag_code(),
            Self::InvalidBound { .. } | Self::UnsupportedPoolKind { .. } => DiagCode::E3107,
        }
    }
}

const READ_CALL_DOMAIN: &str = "hpm.dev/v2/read-call";
const FAST_HASH_K: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Default)]
struct FastHasher(u64);

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for c in chunks {
            self.0 = (self.0 ^ u64::from_le_bytes(*c)).wrapping_mul(FAST_HASH_K);
        }
        for &b in rem {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(FAST_HASH_K);
        }
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 ^ u64::from(i)).wrapping_mul(FAST_HASH_K);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0 ^ self.0.wrapping_shr(32)
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
type AnsweredTable = FastMap<ReadCallId, ReadOutcome>;
type PoolIdTable = FastMap<(Chain, PoolQueryKey), [ReadCallId; 3]>;
type PoolHopTable = FastMap<Address, CachedPoolHop>;
type IntentSlotTable = FastMap<IntentIndex, usize>;

struct ReadCallIdHasher(blake3::Hasher);

impl ReadCallIdHasher {
    fn new() -> Self {
        Self(blake3::Hasher::new_derive_key(READ_CALL_DOMAIN))
    }

    fn eth_call_sel(&mut self, chain: Chain, target: Address, sel: [u8; 4]) -> ReadCallId {
        let mut buf = [0_u8; 41];
        for (r, s) in [
            (0..8, chain.chain_id().0.to_le_bytes().as_slice()),
            (9..29, target.as_slice()),
            (29..37, 4_u64.to_le_bytes().as_slice()),
            (37..41, sel.as_slice()),
        ] {
            if let Some(d) = buf.get_mut(r) {
                d.copy_from_slice(s);
            }
        }
        self.0.reset();
        ReadCallId(B256::from(*self.0.update(&buf).finalize().as_bytes()))
    }
}

#[inline]
fn slab_addr_u256_call(slab: &mut BytesMut, sel: [u8; 4], addr: Address, amt: U256) -> Bytes {
    slab.clear();
    slab.extend_from_slice(&sel);
    slab.extend_from_slice(&[0_u8; 12]);
    slab.extend_from_slice(addr.as_slice());
    slab.extend_from_slice(&amt.to_be_bytes::<32>());
    Bytes::from(slab.split().freeze())
}

#[derive(Debug)]
struct ExpectedReadIds {
    sorted: Vec<ReadCallId>,
    table: FastMap<ReadCallId, usize>,
}

impl ExpectedReadIds {
    fn from_sorted_dedup(sorted: Vec<ReadCallId>) -> Self {
        let table = sorted.iter().enumerate().map(|(i, &id)| (id, i)).collect();
        Self { sorted, table }
    }

    fn validate_and_dedup(
        &self,
        results: Vec<ReadResult>,
    ) -> Result<Vec<(ReadCallId, ReadOutcome)>, BindError> {
        let mut seen: Vec<Option<ReadOutcome>> = (0..self.sorted.len()).map(|_| None).collect();
        for res in results {
            let Some(slot) = self.table.get(&res.id).and_then(|&i| seen.get_mut(i)) else {
                return Err(BindError::UnexpectedReadResult { id: res.id });
            };
            match slot {
                Some(prev) if *prev != res.outcome => {
                    return Err(BindError::InconsistentReadResult { id: res.id });
                }
                Some(_) => {}
                None => *slot = Some(res.outcome),
            }
        }
        self.sorted
            .iter()
            .zip(seen)
            .map(|(&id, opt)| {
                opt.map(|o| (id, o))
                    .ok_or(BindError::MissingReadResult { id })
            })
            .collect()
    }
}

/// Normal planner output is dense. Check the full slice before using direct
/// indexing because callers may supply arbitrary (even repeated) indices.
#[derive(Debug)]
struct IntentLookup<'a> {
    intents: &'a [Intent],
    fallback: Option<FastMap<IntentIndex, &'a Intent>>,
}

impl<'a> IntentLookup<'a> {
    fn new(intents: &'a [Intent]) -> Self {
        let dense = intents
            .iter()
            .enumerate()
            .all(|(i, intent)| usize::try_from(intent.index.0) == Ok(i));
        Self {
            intents,
            fallback: (!dense).then(|| intents.iter().map(|i| (i.index, i)).collect()),
        }
    }

    #[inline]
    fn get(&self, index: IntentIndex) -> Option<&'a Intent> {
        match &self.fallback {
            Some(map) => map.get(&index).copied(),
            None => self.intents.get(usize::try_from(index.0).ok()?),
        }
    }
}

fn copy_read_outcome(outcome: &ReadOutcome) -> ReadOutcome {
    match outcome {
        ReadOutcome::Returned(b) => ReadOutcome::Returned(Bytes::clone(b)),
        ReadOutcome::Reverted(b) => ReadOutcome::Reverted(Bytes::clone(b)),
        ReadOutcome::Unavailable(r) => ReadOutcome::Unavailable(copy_unavailable_reason(r)),
    }
}

/// Sans-IO session binding one planned round into exact [`BoundCall`]s and [`SwapBatchSpec`]s.
#[derive(Debug)]
pub struct CallBinder<'a> {
    obs: &'a ObservedState,
    intent_map: IntentLookup<'a>,
    round: &'a RoundPlan,
    deadline: u64,
    max_slippage_bps: Bps,
    metamorphic: MetamorphicPolicy,
    init_error: Option<BindError>,
    ordered_chains: SmallVec<[Chain; 8]>,
    transitions: BTreeMap<IntentIndex, BoundTransitionState<'a>>,
    transitions_by_chain: BTreeMap<Chain, Vec<IntentIndex>>,
    quote_active_by_chain: BTreeMap<Chain, Vec<IntentIndex>>,
    awaiting_pin_quotes: BTreeMap<Chain, Vec<PendingBindQuote>>,
    swap_groups: Vec<BoundSwapGroupState<'a>>,
    swap_group_of_intent: IntentSlotTable,
    answered: AnsweredTable,
    answered_pins: BTreeMap<ReadCallId, ReadOutcome>,
    swap_path_pool_ids: PoolIdTable,
    verified_pins: BTreeMap<VerifiedPinKey, CodeIdentity>,
    failed_pins: BTreeSet<VerifiedPinKey>,
    pending_pin_reads: BTreeMap<VerifiedPinKey, Vec<ReadCall>>,
    evaluated_preconditions: Option<EvaluatedPreconditions>,
    swap_paths_chain_pos: usize,
    phase: BindPhase,
    in_flight: Option<InFlightBindBatch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindPhase {
    Quotes,
    SwapPaths,
    WritePins,
    Done,
}

#[derive(Debug)]
enum InFlightBindBatch {
    Quotes {
        chain: Chain,
        expected: ExpectedReadIds,
        pin_read_ids: Vec<ReadCallId>,
        entries: Vec<PendingBindQuote>,
    },
    SwapPaths {
        expected: ExpectedReadIds,
    },
    WritePins {
        chain: Chain,
        expected: ExpectedReadIds,
        entries: Vec<PendingWritePin>,
    },
}

#[derive(Debug)]
struct PendingBindQuote {
    intent: IntentIndex,
    quote_idx: usize,
    target: Address,
    requirement: PinRequirement,
    eth_call_id: ReadCallId,
}

#[derive(Clone, Copy, Debug)]
enum WritePinSource {
    Transition(IntentIndex),
    SwapGroup(usize),
}

#[derive(Debug)]
struct PendingWritePin {
    source: WritePinSource,
    target: Address,
    requirement: PinRequirement,
}

#[derive(Debug)]
struct BoundSwapGroupState<'a> {
    chain: Chain,
    block: BlockRef,
    holder: Address,
    venue: &'a CompiledVenue,
    provider: &'a CompiledProvider,
    target: Address,
    legs: Vec<IntentIndex>,
    checks: Vec<BalanceCheckSpec>,
}

#[derive(Debug)]
enum BindReadCacheKeyKind {
    Uncacheable,
    Static,
    SingleAttr(AttrName),
}

#[derive(Debug)]
struct NeededBindReadMeta {
    read_idx: usize,
    cache_key: BindReadCacheKeyKind,
}

#[derive(Debug)]
enum BindReadPlan {
    All,
    Selected(Vec<NeededBindReadMeta>),
}

/// Precompiled direct code-pin verification plan for static manifest or `clone_of` calls.
#[derive(Debug)]
enum FastPinPlan {
    StaticManifest(Address, String, B256),
    CloneOfRead(String, Address, String, B256),
    Fallback,
}

/// Precomputed immutable metadata shared across all transition intents invoking the same
/// `(CompiledResource, ProviderAction, Chain)` within a [`CallBinder`] session.
#[derive(Debug)]
struct ActionBindTemplate {
    read_plan: BindReadPlan,
    needed_var_indices: SmallVec<[usize; 4]>,
    needed_attrs: SmallVec<[AttrName; 4]>,
    needs_contract_maps: bool,
    has_quantity_attr: bool,
    quote_deps: Vec<SmallVec<[String; 2]>>,
    fast_call_pins: SmallVec<[FastPinPlan; 4]>,
    fast_verify_pins: SmallVec<[FastPinPlan; 2]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReadCacheAttrKey {
    None,
    Asset(AssetId),
    Address(Address),
}

type BindReadIdCacheKey = (*const CompiledResource, usize, Chain, ReadCacheAttrKey);
type BindTemplateCacheKey = (*const CompiledResource, *const ProviderAction, Chain);

#[derive(Debug)]
struct BoundTransitionState<'a> {
    intent: IntentIndex,
    resolved: &'a ResolvedTransition,
    chain: Chain,
    block: BlockRef,
    holder: Address,
    desired: &'a DesiredResource,
    provider: &'a CompiledProvider,
    action: &'a ProviderAction,
    res_obs: &'a ResourceObservation,
    attrs: OnceLock<BTreeMap<String, RecipeValue>>,
    contract_maps: Arc<ContractMaps>,
    template: Arc<ActionBindTemplate>,
    plan: PlanValues,
    resolved_quotes: BTreeMap<String, ReadEntry>,
    has_unavailable_quote: bool,
    remaining_quotes: Vec<usize>,
    awaiting_quotes: Vec<usize>,
    read_call_ids: BTreeMap<String, ReadCallId>,
}

impl BoundTransitionState<'_> {
    #[inline]
    fn attrs_map(&self) -> &BTreeMap<String, RecipeValue> {
        self.attrs.get_or_init(|| {
            build_needed_bind_attrs(&self.desired.attrs, self.template.needed_attrs.as_slice())
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindPinStatus {
    Ready,
    Pending,
    Failed,
}

impl<'a> CallBinder<'a> {
    /// Creates a new sans-IO call binder for `round` using `obs` and `set`.
    #[must_use]
    pub fn new(
        strategy: &'a CompiledStrategy,
        obs: &'a ObservedState,
        set: &'a IntentSet,
        round: &'a RoundPlan,
        deadline: u64,
    ) -> Self {
        let mut init_error = None;
        let mut max_slippage_bps = Bps::ZERO;
        let mut metamorphic = MetamorphicPolicy::RejectSelfDestruct;
        let mut transitions = BTreeMap::new();
        let mut transitions_by_chain = BTreeMap::new();
        let mut quote_active_by_chain = BTreeMap::new();
        let mut swap_groups = Vec::new();
        let mut swap_group_of_intent = IntentSlotTable::default();
        let mut ordered_chains: SmallVec<[Chain; 8]> = SmallVec::new();

        match strategy.mandate() {
            Ok(mandate) => {
                max_slippage_bps = mandate.max_slippage_bps();
                metamorphic = if mandate.allow_metamorphic() {
                    MetamorphicPolicy::AllowExplicitlyWaived
                } else {
                    MetamorphicPolicy::RejectSelfDestruct
                };
            }
            Err(_) => {
                init_error = Some(BindError::MissingMandate);
            }
        }

        let intent_map = IntentLookup::new(if init_error.is_none() {
            &set.intents
        } else {
            &[]
        });
        if init_error.is_none()
            && let Err(err) = init_binder_entries(
                strategy,
                obs,
                &intent_map,
                round,
                deadline,
                max_slippage_bps,
                &mut transitions,
                &mut transitions_by_chain,
                &mut quote_active_by_chain,
                &mut swap_groups,
                &mut swap_group_of_intent,
                &mut ordered_chains,
            )
        {
            init_error = Some(err);
        }

        ordered_chains.sort_unstable_by_key(|c| c.chain_id().0);

        Self {
            obs,
            intent_map,
            round,
            deadline,
            max_slippage_bps,
            metamorphic,
            init_error,
            ordered_chains,
            transitions,
            transitions_by_chain,
            quote_active_by_chain,
            awaiting_pin_quotes: BTreeMap::new(),
            swap_groups,
            swap_group_of_intent,
            answered: AnsweredTable::default(),
            answered_pins: BTreeMap::new(),
            swap_path_pool_ids: PoolIdTable::default(),
            verified_pins: BTreeMap::new(),
            failed_pins: BTreeSet::new(),
            pending_pin_reads: BTreeMap::new(),
            evaluated_preconditions: None,
            swap_paths_chain_pos: 0,
            phase: BindPhase::Quotes,
            in_flight: None,
        }
    }

    /// Returns the next deduplicated [`ReadBatch`] for post-route action quotes or unverified
    /// write/verify code pins, or `None` when binding is ready to finish (or an initialization
    /// error occurred).
    pub fn next_batch(&mut self) -> Option<ReadBatch> {
        if self.init_error.is_some() || self.in_flight.is_some() {
            return None;
        }
        loop {
            match self.phase {
                BindPhase::Quotes => {
                    let chains_len = self.ordered_chains.len();
                    for idx in 0..chains_len {
                        let Some(&chain) = self.ordered_chains.get(idx) else {
                            break;
                        };
                        if let Some(batch) = self.plan_quote_batch_for_chain(chain) {
                            return Some(batch);
                        }
                    }
                    self.phase = BindPhase::SwapPaths;
                }
                BindPhase::SwapPaths => {
                    while let Some(&chain) = self.ordered_chains.get(self.swap_paths_chain_pos) {
                        self.swap_paths_chain_pos = self.swap_paths_chain_pos.saturating_add(1);
                        if let Some(batch) = self.plan_swap_path_batch_for_chain(chain) {
                            return Some(batch);
                        }
                    }
                    self.phase = BindPhase::WritePins;
                }
                BindPhase::WritePins => {
                    let chains_len = self.ordered_chains.len();
                    for idx in 0..chains_len {
                        let Some(&chain) = self.ordered_chains.get(idx) else {
                            break;
                        };
                        if let Some(batch) = self.plan_write_pin_batch_for_chain(chain) {
                            return Some(batch);
                        }
                    }
                    self.phase = BindPhase::Done;
                    return None;
                }
                BindPhase::Done => return None,
            }
        }
    }

    /// Ingests raw [`ReadResult`]s for the active quote or pin-verification batch.
    ///
    /// # Errors
    ///
    /// Returns [`BindError`] on unexpected ingest, unknown/missing read ids, or conflicting
    /// duplicate outcomes.
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), BindError> {
        if let Some(err) = self.init_error.take() {
            return Err(err);
        }
        let Some(batch) = self.in_flight.take() else {
            return Err(BindError::UnexpectedIngest);
        };
        let expected = match &batch {
            InFlightBindBatch::Quotes { expected, .. }
            | InFlightBindBatch::SwapPaths { expected }
            | InFlightBindBatch::WritePins { expected, .. } => expected,
        };
        let ingested = expected.validate_and_dedup(results)?;
        let record_all_pins = matches!(batch, InFlightBindBatch::WritePins { .. });
        let quote_pin_ids: &[ReadCallId] = match &batch {
            InFlightBindBatch::Quotes { pin_read_ids, .. } => pin_read_ids.as_slice(),
            InFlightBindBatch::SwapPaths { .. } | InFlightBindBatch::WritePins { .. } => &[],
        };
        self.answered.reserve(ingested.len());
        for (id, outcome) in ingested {
            if record_all_pins || (!quote_pin_ids.is_empty() && quote_pin_ids.contains(&id)) {
                self.answered_pins.insert(id, copy_read_outcome(&outcome));
            }
            self.answered.insert(id, outcome);
        }
        self.pending_pin_reads.clear();
        match batch {
            InFlightBindBatch::Quotes { chain, entries, .. } => {
                self.apply_quote_entries(chain, entries);
            }
            InFlightBindBatch::SwapPaths { .. } => {}
            InFlightBindBatch::WritePins { chain, entries, .. } => {
                self.apply_write_pin_entries(chain, &entries);
            }
        }
        Ok(())
    }

    /// Consumes the binder and returns the encoded [`BoundRound`].
    ///
    /// # Errors
    ///
    /// Returns [`BindError`] on initialization errors (including `E1212` for swap groups),
    /// unexecuted quote batches, or recipe/ABI encoding errors.
    pub fn finish(mut self) -> Result<BoundRound, BindError> {
        if let Some(err) = self.init_error.take() {
            return Err(err);
        }
        if self.in_flight.is_some() || self.next_batch().is_some() {
            return Err(BindError::Incomplete);
        }

        let EvaluatedPreconditions {
            vars: evaluated_vars,
            blocked: mut blocked_map,
        } = self
            .evaluated_preconditions
            .take()
            .unwrap_or_else(|| self.evaluate_late_preconditions());

        let intent_map = &self.intent_map;
        let finish_index = self.build_finish_index();
        let mut parsed_per_leg_inputs: HashMap<&'a str, DynSolType> = HashMap::new();

        let est_calls = self.estimated_call_count();
        let (mut calls, mut cd_slab) = (
            Vec::with_capacity(est_calls),
            BytesMut::with_capacity(est_calls.saturating_mul(256)),
        );
        let mut swap_batches = Vec::with_capacity(self.swap_groups.len());
        let mut order = Vec::with_capacity(self.round.order.len());
        let mut coverage = Vec::new();
        let mut approval_call_indices = BTreeMap::new();
        let mut emitted_groups: SmallVec<[bool; 16]> =
            SmallVec::from_elem(false, self.swap_groups.len());

        for &intent_idx in &self.round.order {
            if !blocked_map.is_empty() && blocked_map.contains_key(&intent_idx) {
                continue;
            }
            if let Some(&group_idx) = self.swap_group_of_intent.get(&intent_idx) {
                if emitted_groups
                    .get_mut(group_idx)
                    .is_some_and(|e| !std::mem::replace(e, true))
                {
                    self.bind_swap_group(
                        group_idx,
                        intent_map,
                        &approval_call_indices,
                        &mut parsed_per_leg_inputs,
                        &mut cd_slab,
                        &mut calls,
                        &mut swap_batches,
                        &mut order,
                        &mut coverage,
                        &mut blocked_map,
                    )?;
                }
                continue;
            }
            let Some(intent) = intent_map.get(intent_idx) else {
                return Err(BindError::UnknownIntent { index: intent_idx });
            };
            self.bind_single_intent(
                intent,
                &finish_index,
                &evaluated_vars,
                &mut approval_call_indices,
                &mut cd_slab,
                &mut calls,
                &mut order,
                &mut coverage,
                &mut blocked_map,
            )?;
        }

        // Bind any swap groups whose legs were not listed in `round.order`.
        for group_idx in 0..self.swap_groups.len() {
            if emitted_groups
                .get_mut(group_idx)
                .is_some_and(|e| !std::mem::replace(e, true))
            {
                self.bind_swap_group(
                    group_idx,
                    intent_map,
                    &approval_call_indices,
                    &mut parsed_per_leg_inputs,
                    &mut cd_slab,
                    &mut calls,
                    &mut swap_batches,
                    &mut order,
                    &mut coverage,
                    &mut blocked_map,
                )?;
            }
        }

        Ok(BoundRound {
            calls,
            swap_batches,
            order,
            coverage,
            blocked: order_blocked(&self.round.order, blocked_map),
        })
    }

    fn estimated_call_count(&self) -> usize {
        let mut est = self.round.order.len();
        for g in &self.swap_groups {
            if matches!(g.venue.spec.kind, VenueKind::CommandBatch(_)) {
                est = est.saturating_sub(g.legs.len());
            }
        }
        for s in self.transitions.values() {
            est = est.saturating_add(s.action.calls.len().saturating_sub(1));
        }
        est
    }
}

fn order_blocked(
    order: &[IntentIndex],
    mut blocked_map: BTreeMap<IntentIndex, (DiagCode, String)>,
) -> Vec<(IntentIndex, DiagCode, String)> {
    if blocked_map.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(blocked_map.len());
    for &id in order {
        if let Some((c, r)) = blocked_map.remove(&id) {
            out.push((id, c, r));
        }
    }
    out.extend(blocked_map.into_iter().map(|(i, (c, r))| (i, c, r)));
    out
}

impl<'a> CallBinder<'a> {
    fn evaluate_late_preconditions(&self) -> EvaluatedPreconditions {
        let mut evaluated_vars: BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>> =
            BTreeMap::new();
        let mut blocked_map: BTreeMap<IntentIndex, (DiagCode, String)> = BTreeMap::new();
        let mut blocked_updates: HashMap<(&'a ResourceAddress, &'a str), (DiagCode, String)> =
            HashMap::new();

        for (&intent_idx, state) in &self.transitions {
            if state.template.needed_var_indices.is_empty() && state.action.preconditions.is_empty()
            {
                continue;
            }
            if state.template.needed_var_indices.is_empty() && all_fast_preconds_pass(state) {
                continue;
            }
            let quotes = ReadMapRef::Map(&state.resolved_quotes);
            let (vars, var_failures) = eval_action_vars(state, self.max_slippage_bps, quotes);
            if !state.action.preconditions.is_empty() {
                let scope = build_transition_scope(
                    state,
                    self.max_slippage_bps,
                    quotes,
                    (!vars.is_empty()).then_some(&vars),
                );

                if let Some((code, reason)) =
                    check_action_preconditions(state, &scope, quotes, &var_failures)
                {
                    if let TransitionKey::Update(attr) = &state.resolved.request.transition {
                        blocked_updates.insert(
                            (&state.resolved.request.resource, attr.as_str()),
                            (code, String::from(reason.as_str())),
                        );
                    }
                    blocked_map.insert(intent_idx, (code, reason));
                    continue;
                }
            }
            if !vars.is_empty() {
                evaluated_vars.insert(intent_idx, vars);
            }
        }

        if !blocked_updates.is_empty() {
            for (&intent_idx, state) in &self.transitions {
                if blocked_map.contains_key(&intent_idx) {
                    continue;
                }
                for attr in &state.resolved.followed_by {
                    let key = (&state.resolved.request.resource, attr.as_str());
                    if let Some((code, reason)) = blocked_updates.get(&key) {
                        blocked_map.insert(intent_idx, (*code, String::from(reason.as_str())));
                        break;
                    }
                }
            }
        }

        EvaluatedPreconditions {
            vars: evaluated_vars,
            blocked: blocked_map,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "dispatches atomic per-intent binding without cloning binder tables"
    )]
    fn bind_single_intent(
        &self,
        intent: &Intent,
        finish_index: &FinishIndex<'_>,
        evaluated_vars: &BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>>,
        approval_call_indices: &mut BTreeMap<(Chain, Address, Address), u16>,
        cd_slab: &mut BytesMut,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<(), BindError> {
        let intent_idx = intent.index;
        match &intent.kind {
            IntentKind::Approve(spec) => {
                self.stage_approve_intent(
                    intent_idx,
                    spec,
                    finish_index,
                    approval_call_indices,
                    cd_slab,
                    calls,
                    order,
                )?;
            }
            IntentKind::Revoke(spec) => {
                self.stage_revoke_intent(intent_idx, spec, finish_index, calls, order)?;
            }
            IntentKind::Transfer(transfer) => {
                self.bind_transfer_intent(intent, transfer, finish_index, calls, order, coverage)?;
            }
            IntentKind::StateOnly(_) | IntentKind::Swap(_) => {}
            IntentKind::Transition(_) => {
                let Some(state) = self.transitions.get(&intent_idx) else {
                    return Err(BindError::UnknownIntent { index: intent_idx });
                };
                let calls_mark = calls.len();
                let order_mark = order.len();
                let cov_mark = coverage.len();
                let committed = self.bind_transition_calls(
                    intent,
                    state,
                    evaluated_vars,
                    approval_call_indices,
                    cd_slab,
                    calls,
                    order,
                    coverage,
                    blocked_map,
                )?;
                if !committed {
                    calls.truncate(calls_mark);
                    order.truncate(order_mark);
                    coverage.truncate(cov_mark);
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "stages an ERC-20/721 approval call reusing the shared calldata slab"
    )]
    fn stage_approve_intent(
        &self,
        intent_idx: IntentIndex,
        spec: &ApprovalSpec,
        finish_index: &FinishIndex<'_>,
        approval_call_indices: &mut BTreeMap<(Chain, Address, Address), u16>,
        cd_slab: &mut BytesMut,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
    ) -> Result<(), BindError> {
        let call_idx = next_staged_call_index(calls.len(), 0)?;
        let chain = self.infer_approval_chain(spec, finish_index);
        let calldata =
            slab_addr_u256_call(cd_slab, ERC20_APPROVE_SELECTOR, spec.spender, spec.amount);
        let pins = self.lookup_pin_list(chain, spec.token, finish_index);
        approval_call_indices.insert((chain, spec.token, spec.spender), call_idx);
        calls.push(BoundCall {
            index: call_idx,
            chain,
            intent: intent_idx,
            target: spec.token,
            value: U256::ZERO,
            calldata,
            bounds: Vec::new(),
            pins,
            approval: Some(*spec),
            verify: Vec::new(),
        });
        order.push(BoundUnit::Call(call_idx));
        Ok(())
    }

    fn stage_revoke_intent(
        &self,
        intent_idx: IntentIndex,
        spec: &ApprovalSpec,
        finish_index: &FinishIndex<'_>,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
    ) -> Result<(), BindError> {
        let call_idx = next_staged_call_index(calls.len(), 0)?;
        let chain = self.infer_approval_chain(spec, finish_index);
        let (spender_arg, amount_arg) = match spec.standard {
            TokenStandard::Erc20 => (spec.spender, U256::ZERO),
            TokenStandard::Erc721 => (Address::ZERO, spec.amount),
        };
        let calldata = encode_addr_u256_call(ERC20_APPROVE_SELECTOR, spender_arg, amount_arg);
        let pins = self.lookup_pin_list(chain, spec.token, finish_index);
        calls.push(BoundCall {
            index: call_idx,
            chain,
            intent: intent_idx,
            target: spec.token,
            value: U256::ZERO,
            calldata,
            bounds: Vec::new(),
            pins,
            approval: Some(ApprovalSpec {
                token: spec.token,
                spender: spender_arg,
                standard: spec.standard,
                amount: amount_arg,
            }),
            verify: Vec::new(),
        });
        order.push(BoundUnit::Call(call_idx));
        Ok(())
    }

    fn bind_transfer_intent(
        &self,
        intent: &Intent,
        transfer: &hpm_execution_ir::model::TransferIntent,
        finish_index: &FinishIndex<'_>,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
    ) -> Result<(), BindError> {
        let token = asset_address(transfer.asset).ok_or(BindError::NativeTransferReserved)?;
        let call_idx = next_staged_call_index(calls.len(), 0)?;
        let chain = transfer.asset.chain;
        let calldata = encode_addr_u256_call(ERC20_TRANSFER_SELECTOR, transfer.to, transfer.amount);
        let pins = self.lookup_pin_list(chain, token, finish_index);
        let bounds = vec![
            DeclaredBound {
                call: call_idx,
                kind: BoundKind::Recipient {
                    address: transfer.to,
                },
                by: BoundSource::None,
            },
            DeclaredBound {
                call: call_idx,
                kind: BoundKind::MaxSpent {
                    asset: transfer.asset,
                    amount: transfer.amount,
                },
                by: BoundSource::None,
            },
        ];
        calls.push(BoundCall {
            index: call_idx,
            chain,
            intent: intent.index,
            target: token,
            value: U256::ZERO,
            calldata,
            bounds,
            pins,
            approval: None,
            verify: Vec::new(),
        });
        order.push(BoundUnit::Call(call_idx));
        if !intent.inputs.is_empty() {
            coverage.push(BoundLegCoverage {
                intent: intent.index,
                unit: BoundUnit::Call(call_idx),
                asset: transfer.asset,
                amount: transfer.amount,
            });
        }
        Ok(())
    }

    /// Appends all calls, bounds, pins, verify read-backs, and coverage for one transition intent.
    /// Returns `Ok(true)` iff EVERY call and `verify` bound cleanly; returns `Ok(false)` after
    /// recording the block reason in `blocked_map` so callers truncate back to rollback marks.
    #[expect(
        clippy::too_many_arguments,
        reason = "stages all calls, bounds, pins, and verify read-backs for one transition intent atomically"
    )]
    fn bind_transition_calls(
        &self,
        intent: &Intent,
        state: &BoundTransitionState<'_>,
        evaluated_vars: &BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>>,
        approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
        cd_slab: &mut BytesMut,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<bool, BindError> {
        let call_count = state.action.calls.len();
        let mut first_call_idx: Option<u16> = None;
        let mut ctx = TransitionEvalCtx {
            fast: FastEval {
                state,
                slippage: self.max_slippage_bps,
                quotes: ReadMapRef::Map(&state.resolved_quotes),
            },
            vars: evaluated_vars.get(&state.intent),
            obs: self.obs,
            chain_obs: self.obs.chains.get(&state.chain),
            verified_pins: &self.verified_pins,
            scope: None,
        };

        for (pos, call_spec) in state.action.calls.iter().enumerate() {
            let call_idx = next_staged_call_index(calls.len(), 0)?;
            first_call_idx.get_or_insert(call_idx);
            let (target, pins) =
                match ctx.resolve_pins(&call_spec.call, state.template.fast_call_pins.get(pos)) {
                    Ok(pair) => pair,
                    Err(reason) => {
                        blocked_map.insert(state.intent, (DiagCode::E6101, reason));
                        return Ok(false);
                    }
                };
            let calldata = match ctx.calldata(
                &call_spec.call.call,
                "call",
                "call.calldata",
                call_spec.name.as_str(),
                cd_slab,
            )? {
                Ok(bytes) => bytes,
                Err(block) => {
                    blocked_map.insert(state.intent, block);
                    return Ok(false);
                }
            };
            let value = match &call_spec.value {
                Some(val_expr) => match eval(val_expr, ctx.scope())? {
                    RecipeValue::Uint(v) => v,
                    _ => {
                        return Err(BindError::InvalidBound {
                            field: "call.value",
                        });
                    }
                },
                None => U256::ZERO,
            };
            let bounds = ctx.bounds(call_idx, &call_spec.bounds, target, approval_call_indices)?;
            let verify = if pos.saturating_add(1) == call_count && !state.action.verifies.is_empty()
            {
                match ctx.verifies(cd_slab)? {
                    Ok(specs) => specs,
                    Err(block) => {
                        blocked_map.insert(state.intent, block);
                        return Ok(false);
                    }
                }
            } else {
                Vec::new()
            };

            calls.push(BoundCall {
                index: call_idx,
                chain: state.chain,
                intent: state.intent,
                target,
                value,
                calldata,
                bounds,
                pins,
                approval: None,
                verify,
            });
            order.push(BoundUnit::Call(call_idx));
        }

        if let Some(unit_idx) = first_call_idx
            && !intent.inputs.is_empty()
            && let Some(flow) = state.resolved.consumes.first()
            && let Some(amount) = state.plan.amount
        {
            coverage.push(BoundLegCoverage {
                intent: state.intent,
                unit: BoundUnit::Call(unit_idx),
                asset: flow.asset,
                amount,
            });
        }

        Ok(true)
    }

    fn plan_quote_batch_for_chain(&mut self, chain: Chain) -> Option<ReadBatch> {
        let block = self.obs.block(chain).copied()?;
        loop {
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            let mut pin_read_ids: Vec<ReadCallId> = Vec::new();
            let mut enqueued_pins: BTreeSet<VerifiedPinKey> = BTreeSet::new();
            let mut ready_pins: BTreeSet<VerifiedPinKey> = BTreeSet::new();
            let mut entries: Vec<PendingBindQuote> = Vec::new();
            let mut resolved_inline = false;

            if let Some(awaiting) = self.awaiting_pin_quotes.get_mut(&chain).map(std::mem::take) {
                for entry in awaiting {
                    self.requeue_awaiting_pin_quote(
                        entry,
                        &mut batch_calls,
                        &mut pin_read_ids,
                        &mut enqueued_pins,
                        &mut ready_pins,
                        &mut entries,
                        &mut resolved_inline,
                    );
                }
            }

            let active_list = self
                .quote_active_by_chain
                .get_mut(&chain)
                .map_or_default(std::mem::take);
            let mut still_active = Vec::with_capacity(active_list.len());

            for intent_idx in active_list {
                let ready = {
                    let Some(state) = self.transitions.get(&intent_idx) else {
                        continue;
                    };
                    if state.remaining_quotes.is_empty() {
                        continue;
                    }
                    collect_ready_bind_quotes(state)
                };
                for quote_idx in ready {
                    self.schedule_quote(
                        intent_idx,
                        quote_idx,
                        chain,
                        &mut batch_calls,
                        &mut pin_read_ids,
                        &mut enqueued_pins,
                        &mut ready_pins,
                        &mut entries,
                        &mut resolved_inline,
                    );
                }
                if self
                    .transitions
                    .get(&intent_idx)
                    .is_some_and(|s| !s.remaining_quotes.is_empty())
                {
                    still_active.push(intent_idx);
                }
            }
            if !still_active.is_empty() {
                self.quote_active_by_chain.insert(chain, still_active);
            }

            if !batch_calls.is_empty() {
                let sorted_ids: Vec<ReadCallId> = batch_calls.keys().copied().collect();
                let expected = ExpectedReadIds::from_sorted_dedup(sorted_ids);
                let calls: Vec<ReadCall> = batch_calls.into_values().collect();
                self.in_flight = Some(InFlightBindBatch::Quotes {
                    chain,
                    expected,
                    pin_read_ids,
                    entries,
                });
                return Some(ReadBatch {
                    chain,
                    block,
                    calls,
                });
            }

            if !entries.is_empty() {
                self.apply_quote_entries(chain, entries);
                resolved_inline = true;
            }

            if !resolved_inline {
                return None;
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "ensures a quote pin is verified or enqueues its next round of reads once per wave"
    )]
    fn ensure_quote_pin_ready_for_wave(
        &mut self,
        block: &BlockRef,
        target: Address,
        requirement: &PinRequirement,
        provider: &CompiledProvider,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        pin_read_ids: &mut Vec<ReadCallId>,
        enqueued_pins: &mut BTreeSet<VerifiedPinKey>,
        ready_pins: &mut BTreeSet<VerifiedPinKey>,
    ) -> BindPinStatus {
        if self.obs_pin_satisfied(block, target, requirement, provider) {
            return BindPinStatus::Ready;
        }
        let pin_key = VerifiedPinKey::new(block, target, copy_pin_requirement(requirement));
        if ready_pins.contains(&pin_key) || self.verified_pins.contains_key(&pin_key) {
            return BindPinStatus::Ready;
        }
        if self.failed_pins.contains(&pin_key) {
            return BindPinStatus::Failed;
        }
        if enqueued_pins.contains(&pin_key) {
            return BindPinStatus::Pending;
        }
        if obs_code_satisfies_requirement(self.obs, block, target, requirement, provider).is_some()
        {
            ready_pins.insert(pin_key);
            return BindPinStatus::Ready;
        }
        if let Some(cached_reads) = self.pending_pin_reads.get(&pin_key) {
            for rc in cached_reads {
                if !self.answered_pins.contains_key(&rc.id) {
                    pin_read_ids.push(rc.id);
                    batch_calls
                        .entry(rc.id)
                        .or_insert_with(|| copy_read_call(rc));
                }
            }
            enqueued_pins.insert(pin_key);
            return BindPinStatus::Pending;
        }
        match evaluate_pin_step(
            requirement,
            provider,
            block.chain,
            target,
            &self.answered_pins,
            self.metamorphic,
        ) {
            PinStepOutcome::Failed => {
                self.failed_pins.insert(pin_key);
                BindPinStatus::Failed
            }
            PinStepOutcome::Verified(verified) => {
                record_verified_pin(
                    block,
                    target,
                    requirement,
                    *verified,
                    &mut self.verified_pins,
                    None,
                );
                ready_pins.insert(pin_key);
                BindPinStatus::Ready
            }
            PinStepOutcome::NeedReads(pin_reads) => {
                for rc in &pin_reads {
                    if !self.answered_pins.contains_key(&rc.id) {
                        pin_read_ids.push(rc.id);
                        batch_calls
                            .entry(rc.id)
                            .or_insert_with(|| copy_read_call(rc));
                    }
                }
                self.pending_pin_reads
                    .insert(copy_verified_pin_key(&pin_key), pin_reads);
                enqueued_pins.insert(pin_key);
                BindPinStatus::Pending
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "requeues quote awaiting pin verification with per-wave pin deduplication"
    )]
    fn requeue_awaiting_pin_quote(
        &mut self,
        entry: PendingBindQuote,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        pin_read_ids: &mut Vec<ReadCallId>,
        enqueued_pins: &mut BTreeSet<VerifiedPinKey>,
        ready_pins: &mut BTreeSet<VerifiedPinKey>,
        entries: &mut Vec<PendingBindQuote>,
        resolved_inline: &mut bool,
    ) {
        let Some((block, provider)) = self
            .transitions
            .get(&entry.intent)
            .map(|s| (s.block, s.provider))
        else {
            return;
        };
        if self.ensure_quote_pin_ready_for_wave(
            &block,
            entry.target,
            &entry.requirement,
            provider,
            batch_calls,
            pin_read_ids,
            enqueued_pins,
            ready_pins,
        ) == BindPinStatus::Failed
        {
            if let Some(state) = self.transitions.get_mut(&entry.intent)
                && let Some(quote_spec) = state.action.quotes.get(entry.quote_idx)
            {
                state.awaiting_quotes.retain(|&idx| idx != entry.quote_idx);
                state.remaining_quotes.retain(|&idx| idx != entry.quote_idx);
                state.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                );
                *resolved_inline = true;
            }
            return;
        }
        entries.push(entry);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "schedules one quote read with per-wave pin deduplication"
    )]
    fn schedule_quote(
        &mut self,
        intent_idx: IntentIndex,
        quote_idx: usize,
        chain: Chain,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        pin_read_ids: &mut Vec<ReadCallId>,
        enqueued_pins: &mut BTreeSet<VerifiedPinKey>,
        ready_pins: &mut BTreeSet<VerifiedPinKey>,
        entries: &mut Vec<PendingBindQuote>,
        resolved_inline: &mut bool,
    ) {
        let Some(state) = self.transitions.get(&intent_idx) else {
            return;
        };
        let Some(quote_spec) = state.action.quotes.get(quote_idx) else {
            return;
        };

        // Propagate any already-unavailable quote dependency without re-walking ASTs when no
        // dependency has failed.
        if state.has_unavailable_quote
            && let Some(reason) =
                unavailable_provider_call_quote_dep(&quote_spec.call, &state.resolved_quotes)
        {
            if let Some(state_mut) = self.transitions.get_mut(&intent_idx) {
                state_mut.remaining_quotes.retain(|&idx| idx != quote_idx);
                state_mut.has_unavailable_quote = true;
                state_mut.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
            }
            *resolved_inline = true;
            return;
        }

        let block = state.block;
        let provider = state.provider;
        let quotes_ref = ReadMapRef::Map(&state.resolved_quotes);
        let (target, eth_call, requirement) = match prepare_bind_call_and_pin(
            &quote_spec.call,
            state,
            chain,
            self.max_slippage_bps,
            quotes_ref,
        ) {
            Ok(triple) => triple,
            Err(reason) => {
                if let Some(state_mut) = self.transitions.get_mut(&intent_idx) {
                    state_mut.remaining_quotes.retain(|&idx| idx != quote_idx);
                    state_mut.has_unavailable_quote = true;
                    state_mut.resolved_quotes.insert(
                        String::from(quote_spec.name.as_str()),
                        ReadEntry::Single(Observed::Unavailable(reason)),
                    );
                }
                *resolved_inline = true;
                return;
            }
        };

        if self.ensure_quote_pin_ready_for_wave(
            &block,
            target,
            &requirement,
            provider,
            batch_calls,
            pin_read_ids,
            enqueued_pins,
            ready_pins,
        ) == BindPinStatus::Failed
        {
            if let Some(state_mut) = self.transitions.get_mut(&intent_idx) {
                state_mut.remaining_quotes.retain(|&idx| idx != quote_idx);
                state_mut.has_unavailable_quote = true;
                state_mut.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                );
            }
            *resolved_inline = true;
            return;
        }

        let eth_call_id = eth_call.id;
        if !self.answered.contains_key(&eth_call_id) {
            batch_calls.entry(eth_call_id).or_insert(eth_call);
        }

        entries.push(PendingBindQuote {
            intent: intent_idx,
            quote_idx,
            target,
            requirement,
            eth_call_id,
        });
    }

    fn check_quote_pin_after_ingest(
        &mut self,
        chain: Chain,
        block: &BlockRef,
        provider: &CompiledProvider,
        target: Address,
        requirement: &PinRequirement,
        ready_pins: &mut BTreeSet<VerifiedPinKey>,
    ) -> BindPinStatus {
        if self.pending_pin_reads.is_empty()
            && self.obs_pin_satisfied(block, target, requirement, provider)
        {
            return BindPinStatus::Ready;
        }
        let pin_key = VerifiedPinKey::new(block, target, copy_pin_requirement(requirement));
        if ready_pins.contains(&pin_key) || self.verified_pins.contains_key(&pin_key) {
            return BindPinStatus::Ready;
        }
        if self.failed_pins.contains(&pin_key) {
            return BindPinStatus::Failed;
        }
        if self.pending_pin_reads.contains_key(&pin_key) {
            return BindPinStatus::Pending;
        }
        if obs_code_satisfies_requirement(self.obs, block, target, requirement, provider).is_some()
        {
            ready_pins.insert(pin_key);
            return BindPinStatus::Ready;
        }
        match evaluate_pin_step(
            requirement,
            provider,
            chain,
            target,
            &self.answered_pins,
            self.metamorphic,
        ) {
            PinStepOutcome::NeedReads(next_reads) => {
                self.pending_pin_reads.insert(pin_key, next_reads);
                BindPinStatus::Pending
            }
            PinStepOutcome::Failed => {
                self.failed_pins.insert(pin_key);
                BindPinStatus::Failed
            }
            PinStepOutcome::Verified(verified) => {
                record_verified_pin(
                    block,
                    target,
                    requirement,
                    *verified,
                    &mut self.verified_pins,
                    None,
                );
                ready_pins.insert(pin_key);
                BindPinStatus::Ready
            }
        }
    }

    fn apply_quote_entries(&mut self, chain: Chain, entries: Vec<PendingBindQuote>) {
        let mut ready_pins: BTreeSet<VerifiedPinKey> = BTreeSet::new();
        for entry in entries {
            let Some((block, provider, quote_spec)) =
                self.transitions.get(&entry.intent).and_then(|s| {
                    s.action
                        .quotes
                        .get(entry.quote_idx)
                        .map(|q| (s.block, s.provider, q))
                })
            else {
                continue;
            };

            let pin_status = self.check_quote_pin_after_ingest(
                chain,
                &block,
                provider,
                entry.target,
                &entry.requirement,
                &mut ready_pins,
            );

            match pin_status {
                BindPinStatus::Pending => {
                    if let Some(state) = self.transitions.get_mut(&entry.intent)
                        && !state.awaiting_quotes.contains(&entry.quote_idx)
                    {
                        state.awaiting_quotes.push(entry.quote_idx);
                    }
                    self.awaiting_pin_quotes
                        .entry(chain)
                        .or_default()
                        .push(entry);
                    continue;
                }
                BindPinStatus::Failed => {
                    if let Some(state) = self.transitions.get_mut(&entry.intent) {
                        state.awaiting_quotes.retain(|&idx| idx != entry.quote_idx);
                        state.remaining_quotes.retain(|&idx| idx != entry.quote_idx);
                        state.has_unavailable_quote = true;
                        state.resolved_quotes.insert(
                            String::from(quote_spec.name.as_str()),
                            ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                        );
                    }
                    continue;
                }
                BindPinStatus::Ready => {}
            }

            let decoded = decode_quote_call_outcome_fast(
                self.answered.get(&entry.eth_call_id),
                &quote_spec.call.call,
            );
            if let Some(state) = self.transitions.get_mut(&entry.intent) {
                state.awaiting_quotes.retain(|&idx| idx != entry.quote_idx);
                state.remaining_quotes.retain(|&idx| idx != entry.quote_idx);
                if matches!(decoded, Observed::Unavailable(_)) {
                    state.has_unavailable_quote = true;
                }
                state.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(decoded),
                );
            }
        }
    }

    fn plan_write_pin_batch_for_chain(&mut self, chain: Chain) -> Option<ReadBatch> {
        let chain_obs = self.obs.chains.get(&chain)?;
        let block = chain_obs.block;
        if self.evaluated_preconditions.is_none() {
            self.evaluated_preconditions = Some(self.evaluate_late_preconditions());
        }

        let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
        let mut entries: Vec<PendingWritePin> = Vec::new();
        let mut seen_keys: BTreeSet<VerifiedPinKey> = BTreeSet::new();
        let mut seen_static_ns: SmallVec<[(&'a str, &'a str); 8]> = SmallVec::new();
        let fast_obs_only = self.verified_pins.is_empty() && self.failed_pins.is_empty();

        if let Some(pre) = &self.evaluated_preconditions
            && let Some(chain_intents) = self.transitions_by_chain.get(&chain)
        {
            for &intent_idx in chain_intents {
                if !pre.blocked.is_empty() && pre.blocked.contains_key(&intent_idx) {
                    continue;
                }
                let Some(state) = self.transitions.get(&intent_idx) else {
                    continue;
                };
                let module_src = state.desired.type_ref.module_source.as_str();
                let mut scope_opt: Option<Scope<'_>> = None;
                let vars = pre.vars.get(&intent_idx);
                let quotes = ReadMapRef::Map(&state.resolved_quotes);
                let calls_and_pins = state
                    .action
                    .calls
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (&c.call, state.template.fast_call_pins.get(i)))
                    .chain(
                        state
                            .action
                            .verifies
                            .iter()
                            .enumerate()
                            .map(|(i, v)| (&v.call, state.template.fast_verify_pins.get(i))),
                    );
                for (call, fast_pin) in calls_and_pins {
                    if call.target.is_none() {
                        let ns_key = (module_src, call.namespace.as_str());
                        if seen_static_ns.contains(&ns_key) {
                            continue;
                        }
                        seen_static_ns.push(ns_key);
                    }
                    if fast_obs_only
                        && let Some(pin_plan) = fast_pin
                        && resolve_fast_pin_parts(pin_plan, state, chain_obs).is_some()
                    {
                        continue;
                    }
                    let scope = scope_opt.get_or_insert_with(|| {
                        build_transition_scope(state, self.max_slippage_bps, quotes, vars)
                    });
                    schedule_write_pin_check(
                        intent_idx,
                        call,
                        state,
                        scope,
                        self.obs,
                        &self.answered_pins,
                        self.metamorphic,
                        &mut self.verified_pins,
                        &mut self.failed_pins,
                        &mut self.pending_pin_reads,
                        &mut seen_keys,
                        &mut batch_calls,
                        &mut entries,
                    );
                }
            }
        }

        self.schedule_swap_group_pin_checks(chain, &mut seen_keys, &mut batch_calls, &mut entries);

        if batch_calls.is_empty() {
            return None;
        }
        let sorted_ids: Vec<ReadCallId> = batch_calls.keys().copied().collect();
        let expected = ExpectedReadIds::from_sorted_dedup(sorted_ids);
        let calls: Vec<ReadCall> = batch_calls.into_values().collect();
        self.in_flight = Some(InFlightBindBatch::WritePins {
            chain,
            expected,
            entries,
        });
        Some(ReadBatch {
            chain,
            block,
            calls,
        })
    }

    fn schedule_swap_group_pin_checks(
        &mut self,
        chain: Chain,
        seen_keys: &mut BTreeSet<VerifiedPinKey>,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        entries: &mut Vec<PendingWritePin>,
    ) {
        for (group_idx, group) in self.swap_groups.iter().enumerate() {
            if group.chain != chain {
                continue;
            }
            let requirement =
                PinRequirement::Manifest(String::from(group.venue.target_contract_id.as_str()));
            if self.obs_pin_satisfied(&group.block, group.target, &requirement, group.provider) {
                continue;
            }
            let key = VerifiedPinKey::new(
                &group.block,
                group.target,
                copy_pin_requirement(&requirement),
            );
            if !seen_keys.insert(copy_verified_pin_key(&key))
                || self.failed_pins.contains(&key)
                || lookup_verified_pin_fast(
                    self.obs,
                    &self.verified_pins,
                    &group.block,
                    group.target,
                    &requirement,
                    group.provider,
                )
                .is_some()
            {
                continue;
            }
            if let Some(cached_reads) = self.pending_pin_reads.get(&key) {
                for rc in cached_reads {
                    if !self.answered_pins.contains_key(&rc.id) {
                        batch_calls
                            .entry(rc.id)
                            .or_insert_with(|| copy_read_call(rc));
                    }
                }
                entries.push(PendingWritePin {
                    source: WritePinSource::SwapGroup(group_idx),
                    target: group.target,
                    requirement,
                });
                continue;
            }
            match evaluate_pin_step(
                &requirement,
                group.provider,
                chain,
                group.target,
                &self.answered_pins,
                self.metamorphic,
            ) {
                PinStepOutcome::Failed => {
                    self.failed_pins.insert(key);
                }
                PinStepOutcome::Verified(verified) => {
                    record_verified_pin(
                        &group.block,
                        group.target,
                        &requirement,
                        *verified,
                        &mut self.verified_pins,
                        None,
                    );
                }
                PinStepOutcome::NeedReads(pin_reads) => {
                    for rc in &pin_reads {
                        if !self.answered_pins.contains_key(&rc.id) {
                            batch_calls
                                .entry(rc.id)
                                .or_insert_with(|| copy_read_call(rc));
                        }
                    }
                    self.pending_pin_reads.insert(key, pin_reads);
                    entries.push(PendingWritePin {
                        source: WritePinSource::SwapGroup(group_idx),
                        target: group.target,
                        requirement,
                    });
                }
            }
        }
    }

    fn apply_write_pin_entries(&mut self, chain: Chain, entries: &[PendingWritePin]) {
        for entry in entries {
            let (block, provider) = match entry.source {
                WritePinSource::Transition(intent_idx) => {
                    let Some(state) = self.transitions.get(&intent_idx) else {
                        continue;
                    };
                    (state.block, state.provider)
                }
                WritePinSource::SwapGroup(group_idx) => {
                    let Some(group) = self.swap_groups.get(group_idx) else {
                        continue;
                    };
                    (group.block, group.provider)
                }
            };
            let key = VerifiedPinKey::new(
                &block,
                entry.target,
                copy_pin_requirement(&entry.requirement),
            );
            if self.verified_pins.contains_key(&key)
                || self.failed_pins.contains(&key)
                || self.pending_pin_reads.contains_key(&key)
                || lookup_verified_pin(
                    self.obs,
                    &self.verified_pins,
                    &block,
                    entry.target,
                    &entry.requirement,
                    provider,
                )
                .is_some()
            {
                continue;
            }
            match evaluate_pin_step(
                &entry.requirement,
                provider,
                chain,
                entry.target,
                &self.answered_pins,
                self.metamorphic,
            ) {
                PinStepOutcome::NeedReads(next_reads) => {
                    self.pending_pin_reads.insert(key, next_reads);
                }
                PinStepOutcome::Failed => {
                    self.failed_pins.insert(key);
                }
                PinStepOutcome::Verified(verified) => {
                    record_verified_pin(
                        &block,
                        entry.target,
                        &entry.requirement,
                        *verified,
                        &mut self.verified_pins,
                        None,
                    );
                }
            }
        }
    }

    fn plan_swap_path_batch_for_chain(&mut self, chain: Chain) -> Option<ReadBatch> {
        let has_packed_path = self
            .swap_groups
            .iter()
            .any(|g| g.chain == chain && g.venue.per_leg_packed_path.is_some());
        if !has_packed_path {
            return None;
        }
        let mut id_hasher = ReadCallIdHasher::new();
        let mut calls: Vec<ReadCall> = Vec::new();
        let mut chain_block: Option<BlockRef> = None;

        for group in &self.swap_groups {
            if group.chain != chain {
                continue;
            }
            let Some(tpl) = &group.venue.per_leg_packed_path else {
                continue;
            };
            chain_block = Some(group.block);
            let sel_bytes = [
                Bytes::copy_from_slice(&tpl.token0_selector),
                Bytes::copy_from_slice(&tpl.token1_selector),
                Bytes::copy_from_slice(&tpl.fee_selector),
            ];

            for &leg_idx in &group.legs {
                // Preserve the original first-match semantics for small non-dense sets.
                let intent = if self.intent_map.intents.len() <= 16 {
                    self.intent_map.intents.iter().find(|i| i.index == leg_idx)
                } else {
                    self.intent_map.get(leg_idx)
                };
                let Some(intent) = intent else {
                    continue;
                };
                let IntentKind::Swap(swap) = &intent.kind else {
                    continue;
                };
                let LegKind::Pool { pools, .. } = &swap.leg.kind else {
                    continue;
                };
                for &pool_addr in pools {
                    let key = (
                        chain,
                        (
                            pool_addr,
                            tpl.token0_selector,
                            tpl.token1_selector,
                            tpl.fee_selector,
                        ),
                    );
                    let std::collections::hash_map::Entry::Vacant(slot) =
                        self.swap_path_pool_ids.entry(key)
                    else {
                        continue;
                    };
                    let ids = [
                        id_hasher.eth_call_sel(chain, pool_addr, tpl.token0_selector),
                        id_hasher.eth_call_sel(chain, pool_addr, tpl.token1_selector),
                        id_hasher.eth_call_sel(chain, pool_addr, tpl.fee_selector),
                    ];
                    slot.insert(ids);
                    for (id, cd) in ids.into_iter().zip(&sel_bytes) {
                        if !self.answered.contains_key(&id) {
                            calls.push(ReadCall {
                                id,
                                kind: ReadKind::EthCall {
                                    target: pool_addr,
                                    calldata: Bytes::clone(cd),
                                },
                            });
                        }
                    }
                }
            }
        }

        if calls.is_empty() {
            return None;
        }
        calls.sort_unstable_by_key(|c| c.id);
        calls.dedup_by_key(|c| c.id);
        let block = chain_block?;
        let sorted_ids: Vec<ReadCallId> = calls.iter().map(|c| c.id).collect();
        let expected = ExpectedReadIds::from_sorted_dedup(sorted_ids);
        self.in_flight = Some(InFlightBindBatch::SwapPaths { expected });
        Some(ReadBatch {
            chain,
            block,
            calls,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "binds one swap group into SwapBatchSpec or per-leg BoundCalls without cloning tables"
    )]
    fn bind_swap_group(
        &self,
        group_idx: usize,
        intent_lookup: &IntentLookup<'_>,
        approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
        parsed_per_leg_inputs: &mut HashMap<&'a str, DynSolType>,
        cd_slab: &mut BytesMut,
        calls: &mut Vec<BoundCall>,
        swap_batches: &mut Vec<SwapBatchSpec>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<(), BindError> {
        let Some(group) = self.swap_groups.get(group_idx) else {
            return Ok(());
        };
        let pin_req =
            PinRequirement::Manifest(String::from(group.venue.target_contract_id.as_str()));
        let Some(verified_pin) = lookup_verified_pin(
            self.obs,
            &self.verified_pins,
            &group.block,
            group.target,
            &pin_req,
            group.provider,
        ) else {
            let reason = format!(
                "missing or unsatisfied code pin for swap venue `{}` target {} on {}",
                group.venue.spec.name, group.target, group.chain
            );
            for &leg_idx in &group.legs {
                blocked_map.insert(leg_idx, (DiagCode::E6101, String::from(reason.as_str())));
            }
            return Ok(());
        };

        match &group.venue.spec.kind {
            VenueKind::CommandBatch(_) => bind_command_batch_group(
                group,
                self.deadline,
                intent_lookup,
                swap_batches,
                order,
                coverage,
            ),
            VenueKind::PerLeg(per_leg) => bind_per_leg_group(
                group,
                per_leg,
                &verified_pin,
                self.deadline,
                intent_lookup,
                approval_call_indices,
                &self.answered,
                &self.swap_path_pool_ids,
                parsed_per_leg_inputs,
                cd_slab,
                calls,
                order,
                coverage,
                blocked_map,
            ),
        }
    }

    fn build_finish_index(&self) -> FinishIndex<'_> {
        let index_approvals = self.ordered_chains.len() > 1
            && self
                .transitions
                .len()
                .saturating_add(self.swap_groups.len())
                > 16;
        let (transition_approval_chains, swap_spender_chains) = if index_approvals {
            let mut ta = HashMap::new();
            for state in self.transitions.values() {
                for a in &state.resolved.approvals {
                    ta.entry((a.token, a.spender)).or_insert(state.chain);
                }
            }
            let mut ss = HashMap::with_capacity(self.swap_groups.len());
            for group in &self.swap_groups {
                ss.entry(group.target).or_insert(group.chain);
            }
            (Some(ta), Some(ss))
        } else {
            (None, None)
        };

        let strongest_pins = (self.verified_pins.len() > 16).then(|| {
            let mut map: HashMap<(Chain, Address), &CodeIdentity> =
                HashMap::with_capacity(self.verified_pins.len());
            for (key, id) in &self.verified_pins {
                let Some(block) = self.obs.block(key.chain) else {
                    continue;
                };
                if key.number != block.number || key.hash != block.hash {
                    continue;
                }
                match map.entry((key.chain, key.address)) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(id);
                    }
                    std::collections::hash_map::Entry::Occupied(mut slot) => {
                        if code_identity_rank(id) > code_identity_rank(slot.get()) {
                            slot.insert(id);
                        }
                    }
                }
            }
            map
        });

        FinishIndex {
            transition_approval_chains,
            swap_spender_chains,
            strongest_pins,
        }
    }

    fn infer_approval_chain(&self, spec: &ApprovalSpec, finish_index: &FinishIndex<'_>) -> Chain {
        if let [only] = self.ordered_chains.as_slice() {
            return *only;
        }
        if let (Some(ta), Some(ss)) = (
            &finish_index.transition_approval_chains,
            &finish_index.swap_spender_chains,
        ) {
            if let Some(&chain) = ta.get(&(spec.token, spec.spender)) {
                return chain;
            }
            if let Some(&chain) = ss.get(&spec.spender) {
                return chain;
            }
        } else {
            for state in self.transitions.values() {
                if state
                    .resolved
                    .approvals
                    .iter()
                    .any(|a| a.token == spec.token && a.spender == spec.spender)
                {
                    return state.chain;
                }
            }
            for group in &self.swap_groups {
                if group.target == spec.spender {
                    return group.chain;
                }
            }
        }
        if let Some(&first) = self.ordered_chains.first() {
            return first;
        }
        self.obs
            .chains
            .keys()
            .next()
            .copied()
            .unwrap_or(Chain::EthereumMainnet)
    }

    fn obs_pin_satisfied(
        &self,
        block: &BlockRef,
        target: Address,
        req: &PinRequirement,
        provider: &CompiledProvider,
    ) -> bool {
        self.verified_pins.is_empty()
            && self.failed_pins.is_empty()
            && obs_code_satisfies_requirement(self.obs, block, target, req, provider).is_some()
    }

    fn lookup_pin_list(
        &self,
        chain: Chain,
        addr: Address,
        finish_index: &FinishIndex<'_>,
    ) -> Vec<(Address, CodeIdentity)> {
        let Some(co) = self.obs.chains.get(&chain) else {
            return Vec::new();
        };
        if self.verified_pins.is_empty() {
            return co
                .code
                .get(&addr)
                .map_or_else(Vec::new, |pin| vec![(addr, copy_code_identity(pin))]);
        }
        if let Some(pin_index) = &finish_index.strongest_pins {
            let obs_pin = co.code.get(&addr);
            let verified_pin = pin_index.get(&(chain, addr)).copied();
            let best = match (obs_pin, verified_pin) {
                (Some(o), Some(v)) if code_identity_rank(v) > code_identity_rank(o) => Some(v),
                (Some(o), _) => Some(o),
                (None, v) => v,
            };
            return best.map_or_else(Vec::new, |pin| vec![(addr, copy_code_identity(pin))]);
        }
        strongest_verified_code(self.obs, &self.verified_pins, &co.block, addr)
            .map_or_else(Vec::new, |pin| vec![(addr, pin)])
    }
}

/// Optional O(1) lookup tables built once per large [`CallBinder::finish`] call.
struct FinishIndex<'a> {
    transition_approval_chains: Option<HashMap<(Address, Address), Chain>>,
    swap_spender_chains: Option<HashMap<Address, Chain>>,
    strongest_pins: Option<HashMap<(Chain, Address), &'a CodeIdentity>>,
}

#[inline]
fn build_transition_scope<'s>(
    state: &'s BoundTransitionState<'_>,
    max_slippage_bps: Bps,
    quotes: ReadMapRef<'s>,
    vars: Option<&'s BTreeMap<String, RecipeValue>>,
) -> Scope<'s> {
    ActionScopeCtx {
        holder: state.holder,
        block: &state.block,
        max_slippage_bps,
        desired: state.desired,
        attrs: state.attrs_map(),
        contracts: &state.contract_maps.contracts,
        deployments: &state.contract_maps.deployments,
        reads: ReadMapRef::Values(&state.res_obs.reads),
        quotes: Some(quotes),
        vars,
        plan: state.plan,
    }
    .to_scope()
}

type LastRes<'a> = (
    &'a ResourceAddress,
    &'a DesiredResource,
    &'a CompiledProvider,
    &'a CompiledResource,
    BlockRef,
    &'a ResourceObservation,
    Address,
);

fn resolve_transition_resource<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    resolved: &'a ResolvedTransition,
    last: &mut Option<LastRes<'a>>,
) -> Result<LastRes<'a>, BindError> {
    let addr = &resolved.request.resource;
    if let Some(c) = *last
        && c.0 == addr
    {
        return Ok(c);
    }
    let unknown = || BindError::UnknownResource {
        address: copy_resource_address(addr),
    };
    let desired = strategy.desired.resources.get(addr).ok_or_else(unknown)?;
    let provider = strategy
        .providers
        .provider_for_source(desired.type_ref.module_source.as_str())
        .ok_or_else(unknown)?;
    let resource = provider
        .resources
        .get(desired.type_ref.resource.as_str())
        .ok_or_else(unknown)?;
    let missing = || BindError::MissingObservation {
        address: copy_resource_address(addr),
        chain: desired.chain,
    };
    let co = obs.chains.get(&desired.chain).ok_or_else(missing)?;
    let res_obs = co.resources.get(addr).ok_or_else(missing)?;
    let holder =
        holder_address(&strategy.desired, desired.account.as_str()).unwrap_or(resolved.holder);
    Ok(*last.insert((addr, desired, provider, resource, co.block, res_obs, holder)))
}

#[expect(
    clippy::too_many_arguments,
    reason = "initializes one transition state reusing session caches without cloning maps"
)]
fn build_bound_transition<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    round: &'a RoundPlan,
    intent: IntentIndex,
    resolved: &'a ResolvedTransition,
    deadline: u64,
    max_slippage_bps: Bps,
    last_res: &mut Option<LastRes<'a>>,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
    empty_contract_maps: &Arc<ContractMaps>,
    template_cache: &mut HashMap<BindTemplateCacheKey, Arc<ActionBindTemplate>>,
    read_id_cache: &mut HashMap<BindReadIdCacheKey, ReadCallId>,
) -> Result<BoundTransitionState<'a>, BindError> {
    let (_, desired, provider, resource, block, res_obs, holder) =
        resolve_transition_resource(strategy, obs, resolved, last_res)?;
    let action = resource
        .action(desired.chain, &resolved.request.transition)
        .ok_or_else(|| BindError::UnknownAction {
            address: copy_resource_address(&resolved.request.resource),
            chain: desired.chain,
            action: copy_transition_key(&resolved.request.transition),
        })?;

    let template = cached_bind_template(template_cache, provider, resource, desired.chain, action);
    let plan = plan_values_post_route(
        &resolved.request.quantity,
        round,
        template
            .has_quantity_attr
            .then(|| primary_observed_quantity(resource, res_obs))
            .flatten(),
        round
            .coupled_increase
            .get(&resolved.request.resource)
            .copied(),
        deadline,
    )?;

    let attrs = OnceLock::new();
    let contract_maps = if template.needs_contract_maps {
        cached_contract_maps(
            contract_maps_cache,
            desired.type_ref.module_source.as_str(),
            provider,
            desired.chain,
        )
    } else {
        Arc::clone(empty_contract_maps)
    };
    let read_call_ids = match &template.read_plan {
        BindReadPlan::Selected(metas) if metas.is_empty() => BTreeMap::new(),
        _ => resolve_bind_read_call_ids(
            &template.read_plan,
            resource,
            provider,
            desired,
            holder,
            &block,
            max_slippage_bps,
            attrs.get_or_init(|| {
                build_needed_bind_attrs(&desired.attrs, template.needed_attrs.as_slice())
            }),
            &contract_maps,
            &res_obs.reads,
            read_id_cache,
        ),
    };
    Ok(BoundTransitionState {
        intent,
        resolved,
        chain: desired.chain,
        block,
        holder,
        desired,
        provider,
        action,
        res_obs,
        attrs,
        contract_maps,
        template,
        plan,
        resolved_quotes: BTreeMap::new(),
        has_unavailable_quote: false,
        remaining_quotes: (0..action.quotes.len()).collect(),
        awaiting_quotes: Vec::new(),
        read_call_ids,
    })
}

fn build_needed_bind_attrs(
    desired_attrs: &BTreeMap<AttrName, AttrValue>,
    needed_attrs: &[AttrName],
) -> BTreeMap<String, RecipeValue> {
    let mut out = BTreeMap::new();
    for attr_name in needed_attrs {
        if let Some(val) = desired_attrs.get(attr_name) {
            out.insert(String::from(attr_name.as_str()), attr_value_to_recipe(val));
        }
    }
    out
}

fn cached_bind_template(
    cache: &mut HashMap<BindTemplateCacheKey, Arc<ActionBindTemplate>>,
    provider: &CompiledProvider,
    resource: &CompiledResource,
    chain: Chain,
    action: &ProviderAction,
) -> Arc<ActionBindTemplate> {
    let key = (
        std::ptr::from_ref(resource),
        std::ptr::from_ref(action),
        chain,
    );
    Arc::clone(cache.entry(key).or_insert_with(|| {
        Arc::new(build_action_bind_template(
            provider, resource, chain, action,
        ))
    }))
}

fn record_bind_slot_needs(
    node: &Node,
    needed_attrs: &mut SmallVec<[AttrName; 4]>,
    needs_contract_maps: &mut bool,
) {
    match node {
        Node::Slot(Slot::Attr(name)) => {
            if let Ok(a) = AttrName::new(name.as_str())
                && !needed_attrs.contains(&a)
            {
                needed_attrs.push(a);
            }
        }
        Node::Slot(Slot::Contract(_) | Slot::Deployment(_)) => *needs_contract_maps = true,
        _ => {}
    }
}

fn visit_bind_stage_nodes<'a>(action: &'a ProviderAction, f: &mut impl FnMut(&'a Node) -> bool) {
    for pre in &action.preconditions {
        let _ = expr_all_nodes(&pre.holds, f);
        let _ = expr_all_nodes(&pre.reason, f);
    }
    for c in &action.calls {
        let _ = provider_call_all_nodes(&c.call, f);
        if let Some(val) = &c.value {
            let _ = expr_all_nodes(val, f);
        }
        for b in &c.bounds {
            match &b.kind {
                ActionBoundKind::MaxSpent { asset, amount }
                | ActionBoundKind::MinReceived { asset, amount } => {
                    let _ = expr_all_nodes(asset, f);
                    let _ = expr_all_nodes(amount, f);
                }
                ActionBoundKind::Deadline { at } => {
                    let _ = expr_all_nodes(at, f);
                }
                ActionBoundKind::Recipient { address } => {
                    let _ = expr_all_nodes(address, f);
                }
            }
        }
    }
    for v in &action.verifies {
        let _ = provider_call_all_nodes(&v.call, f);
        let (VerifyExpectation::Equals(e) | VerifyExpectation::AtLeast(e)) = &v.expected;
        let _ = expr_all_nodes(e, f);
        let _ = expr_all_nodes(&v.reason, f);
    }
}

fn single_cacheable_attr_of_call(call: &crate::provider::ProviderCall) -> BindReadCacheKeyKind {
    let mut single_attr: Option<AttrName> = None;
    let mut ok = true;
    let _ = provider_call_all_nodes(call, &mut |node| {
        if let Node::Slot(slot) = node {
            match slot {
                Slot::Contract(_)
                | Slot::Deployment(_)
                | Slot::Chain
                | Slot::Timestamp
                | Slot::Number => {}
                Slot::Attr(name) => match AttrName::new(name.as_str()) {
                    Ok(a) if single_attr.as_ref().is_none_or(|e| *e == a) => single_attr = Some(a),
                    _ => {
                        ok = false;
                        return false;
                    }
                },
                _ => {
                    ok = false;
                    return false;
                }
            }
        }
        true
    });
    if ok {
        single_attr.map_or(
            BindReadCacheKeyKind::Static,
            BindReadCacheKeyKind::SingleAttr,
        )
    } else {
        BindReadCacheKeyKind::Uncacheable
    }
}

fn collect_needed_bind_read_plan(
    resource: &CompiledResource,
    chain: Chain,
    action: &ProviderAction,
) -> BindReadPlan {
    let mut needed_names: SmallVec<[&str; 4]> = SmallVec::new();
    let all_calls = action
        .quotes
        .iter()
        .map(|q| &q.call)
        .chain(action.calls.iter().map(|c| &c.call))
        .chain(action.verifies.iter().map(|v| &v.call));
    for call in all_calls {
        if call.target.is_some()
            && let ProviderPin::AttestedBy(expr) = &call.pin
        {
            let Some(read_name) = first_read_slot_name(expr) else {
                return BindReadPlan::All;
            };
            if !needed_names.contains(&read_name) {
                needed_names.push(read_name);
            }
        }
    }
    let mut metas = Vec::new();
    if !needed_names.is_empty()
        && let Some(obs_recipe) = resource.observation(chain)
    {
        for (idx, read_spec) in obs_recipe.reads.iter().enumerate() {
            if read_spec.for_each.is_none()
                && let Some(call_spec) = read_spec.call()
                && needed_names.contains(&read_spec.name.as_str())
            {
                metas.push(NeededBindReadMeta {
                    read_idx: idx,
                    cache_key: single_cacheable_attr_of_call(call_spec),
                });
            }
        }
    }
    BindReadPlan::Selected(metas)
}

fn build_action_bind_template(
    provider: &CompiledProvider,
    resource: &CompiledResource,
    chain: Chain,
    action: &ProviderAction,
) -> ActionBindTemplate {
    let read_plan = collect_needed_bind_read_plan(resource, chain, action);
    let mut needed_vars: SmallVec<[bool; 8]> = SmallVec::from_elem(false, action.vars.len());
    let mut needed_attrs: SmallVec<[AttrName; 4]> = SmallVec::new();
    let mut needs_contract_maps = false;

    let mark_var = |node: &Node, needed: &mut [bool]| {
        if let Node::Slot(Slot::Var(name)) = node {
            for ((var_name, _), flag) in action.vars.iter().zip(needed.iter_mut()) {
                if var_name == name {
                    *flag = true;
                }
            }
        }
    };
    visit_bind_stage_nodes(action, &mut |node| {
        mark_var(node, &mut needed_vars);
        record_bind_slot_needs(node, &mut needed_attrs, &mut needs_contract_maps);
        true
    });

    let mut needed_var_indices: SmallVec<[usize; 4]> = SmallVec::new();
    for (i, (_, expr)) in action.vars.iter().enumerate().rev() {
        if needed_vars.get(i).copied().unwrap_or(false) {
            needed_var_indices.push(i);
            let _ = expr_all_nodes(expr, &mut |node| {
                mark_var(node, &mut needed_vars);
                record_bind_slot_needs(node, &mut needed_attrs, &mut needs_contract_maps);
                true
            });
        }
    }
    needed_var_indices.reverse();

    let mut quote_deps = Vec::with_capacity(action.quotes.len());
    for q in &action.quotes {
        let mut deps: SmallVec<[String; 2]> = SmallVec::new();
        let _ = provider_call_all_nodes(&q.call, &mut |node| {
            if let Node::Slot(Slot::Quote(dep)) = node
                && !deps.iter().any(|existing| existing == dep)
            {
                deps.push(String::from(dep.as_str()));
            }
            record_bind_slot_needs(node, &mut needed_attrs, &mut needs_contract_maps);
            true
        });
        quote_deps.push(deps);
    }

    if let Some(obs) = resource.observation(chain) {
        let mut on_read_node = |n: &Node| {
            record_bind_slot_needs(n, &mut needed_attrs, &mut needs_contract_maps);
            true
        };
        match &read_plan {
            BindReadPlan::All => obs
                .reads
                .iter()
                .filter(|r| r.for_each.is_none())
                .filter_map(|r| r.call())
                .for_each(|c| {
                    let _ = provider_call_all_nodes(c, &mut on_read_node);
                }),
            BindReadPlan::Selected(metas) => metas
                .iter()
                .filter_map(|m| obs.reads.get(m.read_idx).and_then(|r| r.call()))
                .for_each(|c| {
                    let _ = provider_call_all_nodes(c, &mut on_read_node);
                }),
        }
    }

    let has_quantity_attr = resource
        .header
        .spec
        .attrs
        .values()
        .any(|spec| matches!(spec.kind, AttrKind::Quantity { .. }));

    let fast_call_pins = action
        .calls
        .iter()
        .map(|c| compile_fast_pin_plan(&c.call, provider, chain))
        .collect();
    let fast_verify_pins = action
        .verifies
        .iter()
        .map(|v| compile_fast_pin_plan(&v.call, provider, chain))
        .collect();

    ActionBindTemplate {
        read_plan,
        needed_var_indices,
        needed_attrs,
        needs_contract_maps,
        has_quantity_attr,
        quote_deps,
        fast_call_pins,
        fast_verify_pins,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "recomputes canonical ReadCallIds strictly for attested_by observed reads with cross-intent caching"
)]
fn resolve_bind_read_call_ids(
    read_plan: &BindReadPlan,
    resource: &CompiledResource,
    provider: &CompiledProvider,
    desired: &DesiredResource,
    holder: Address,
    block: &BlockRef,
    max_slippage_bps: Bps,
    attrs: &BTreeMap<String, RecipeValue>,
    contract_maps: &ContractMaps,
    reads: &ReadValues,
    read_id_cache: &mut HashMap<BindReadIdCacheKey, ReadCallId>,
) -> BTreeMap<String, ReadCallId> {
    let metas = match read_plan {
        BindReadPlan::All => {
            return recompute_read_call_ids(
                resource,
                provider,
                desired,
                holder,
                block,
                max_slippage_bps,
                attrs,
                &contract_maps.contracts,
                &contract_maps.deployments,
                reads,
            );
        }
        BindReadPlan::Selected(metas) if metas.is_empty() => return BTreeMap::new(),
        BindReadPlan::Selected(metas) => metas.as_slice(),
    };
    let Some(obs_recipe) = resource.observation(desired.chain) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    let reads_ref = ReadMapRef::Values(reads);
    let mut scope_opt: Option<Scope<'_>> = None;
    let ctx = ActionScopeCtx {
        holder,
        block,
        max_slippage_bps,
        desired,
        attrs,
        contracts: &contract_maps.contracts,
        deployments: &contract_maps.deployments,
        reads: reads_ref,
        quotes: None,
        vars: None,
        plan: PlanValues::default(),
    };
    let res_ptr = std::ptr::from_ref(resource);
    for meta in metas {
        let Some(read_spec) = obs_recipe.reads.get(meta.read_idx) else {
            continue;
        };
        let Some(call_spec) = read_spec.call() else {
            continue;
        };
        if !matches!(
            reads.get(read_spec.name.as_str()),
            Some(ReadEntry::Single(Observed::Known(_)))
        ) {
            continue;
        }
        let cache_key = match &meta.cache_key {
            BindReadCacheKeyKind::Uncacheable => None,
            BindReadCacheKeyKind::Static => Some((
                res_ptr,
                meta.read_idx,
                desired.chain,
                ReadCacheAttrKey::None,
            )),
            BindReadCacheKeyKind::SingleAttr(attr) => desired.attrs.get(attr).and_then(|v| {
                let k = match v {
                    AttrValue::Asset(a) => ReadCacheAttrKey::Asset(*a),
                    AttrValue::Address(addr) => ReadCacheAttrKey::Address(*addr),
                    _ => return None,
                };
                Some((res_ptr, meta.read_idx, desired.chain, k))
            }),
        };
        if let Some(key) = cache_key
            && let Some(&cached_id) = read_id_cache.get(&key)
        {
            out.insert(String::from(read_spec.name.as_str()), cached_id);
            continue;
        }
        let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
        if let Ok((_, eth_call)) =
            prepare_provider_eth_call(call_spec, provider, desired.chain, scope, reads_ref, None)
        {
            if let Some(key) = cache_key {
                read_id_cache.insert(key, eth_call.id);
            }
            out.insert(String::from(read_spec.name.as_str()), eth_call.id);
        }
    }
    out
}

#[inline]
fn lookup_desired_attr<'a>(
    state: &'a BoundTransitionState<'_>,
    name: &str,
) -> Option<&'a AttrValue> {
    state
        .template
        .needed_attrs
        .iter()
        .find(|a| a.as_str() == name)
        .and_then(|k| state.desired.attrs.get(k))
}

#[inline]
fn read_known<'a>(reads: &'a ReadValues, key: &str) -> Option<&'a AbiValue> {
    match reads.get(key) {
        Some(ReadEntry::Single(Observed::Known(v))) => Some(v),
        _ => None,
    }
}

fn compile_fast_pin_plan(
    call: &crate::provider::ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
) -> FastPinPlan {
    let verified = |c: &crate::CompiledContract| match &c.source {
        ContractSource::VerifiedHash {
            contract_id,
            expected_codehash,
            proxy_mode: ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. },
        } => Some((
            c.address,
            String::from(contract_id.as_str()),
            *expected_codehash,
        )),
        _ => None,
    };
    match (&call.target, &call.pin) {
        (None, _) => provider
            .namespaces
            .resolve(call.namespace.as_str(), chain, call.call.span)
            .ok()
            .and_then(|ns| match ns {
                CallNamespace::Contract(c) => verified(c),
                CallNamespace::Interface { .. } => None,
            })
            .map_or(FastPinPlan::Fallback, |(a, id, h)| {
                FastPinPlan::StaticManifest(a, id, h)
            }),
        (Some(t), ProviderPin::CloneOf(impl_id))
            if let Node::Slot(Slot::Read(rn)) = &t.node
                && let Some((a, id, h)) = provider
                    .namespaces
                    .contract_by_id(impl_id, chain)
                    .and_then(verified) =>
        {
            FastPinPlan::CloneOfRead(String::from(rn.as_str()), a, id, h)
        }
        _ => FastPinPlan::Fallback,
    }
}

fn all_fast_preconds_pass(state: &BoundTransitionState<'_>) -> bool {
    state
        .action
        .preconditions
        .iter()
        .all(|pre| match &pre.holds.node {
            Node::Slot(Slot::Attr(n)) => {
                matches!(
                    lookup_desired_attr(state, n.as_str()),
                    Some(AttrValue::Flag(true))
                )
            }
            Node::Binary { op, lhs, rhs }
                if matches!(op, BinaryOp::Eq | BinaryOp::NotEq)
                    && let Node::Slot(Slot::Read(rn)) = &lhs.node
                    && let Some(AbiValue::Address(a)) =
                        read_known(&state.res_obs.reads, rn.as_str()) =>
            {
                let rhs_addr = match &rhs.node {
                    Node::Builtin {
                        id: BuiltinId::ZeroAddress,
                        args,
                    } if args.is_empty() => Address::ZERO,
                    Node::Literal(Literal::Address(b)) => *b,
                    _ => return false,
                };
                (*a == rhs_addr) == matches!(op, BinaryOp::Eq)
            }
            _ => false,
        })
}

#[inline]
fn manifest_in_chain_obs<'c>(
    co: &'c ChainObservation,
    target: Address,
    exp_id: &str,
    exp_hash: B256,
) -> Option<&'c CodeIdentity> {
    co.code.get(&target).filter(|s| {
        matches!(s, CodeIdentity::Manifest { id, codehash, proxy: None } if id.as_str() == exp_id && *codehash == exp_hash)
    })
}

type FastPinParts<'c> = (
    Address,
    &'c CodeIdentity,
    Option<(Address, &'c CodeIdentity)>,
);

#[inline]
fn resolve_fast_pin_parts<'c>(
    plan: &FastPinPlan,
    state: &BoundTransitionState<'_>,
    co: &'c ChainObservation,
) -> Option<FastPinParts<'c>> {
    if co.block != state.block {
        return None;
    }
    match plan {
        FastPinPlan::StaticManifest(t, id, h) => {
            Some((*t, manifest_in_chain_obs(co, *t, id.as_str(), *h)?, None))
        }
        FastPinPlan::CloneOfRead(rn, ia, id, h) => {
            let Some(AbiValue::Address(t)) = read_known(&state.res_obs.reads, rn.as_str()) else {
                return None;
            };
            let stored = co.code.get(t).filter(
                |s| matches!(s, CodeIdentity::Clone { implementation } if *implementation == *ia),
            )?;
            let impl_stored = manifest_in_chain_obs(co, *ia, id.as_str(), *h)?;
            Some((*t, stored, Some((*ia, impl_stored))))
        }
        FastPinPlan::Fallback => None,
    }
}

#[derive(Clone, Copy)]
struct FastEval<'s, 'b> {
    state: &'s BoundTransitionState<'b>,
    slippage: Bps,
    quotes: ReadMapRef<'s>,
}

struct TransitionEvalCtx<'s, 'b> {
    fast: FastEval<'s, 'b>,
    vars: Option<&'s BTreeMap<String, RecipeValue>>,
    obs: &'s ObservedState,
    chain_obs: Option<&'s ChainObservation>,
    verified_pins: &'s BTreeMap<VerifiedPinKey, CodeIdentity>,
    scope: Option<Scope<'s>>,
}

impl FastEval<'_, '_> {
    #[inline]
    fn u256(&self, expr: &TypedExpr) -> Option<U256> {
        let ru = |k: &str| match read_known(&self.state.res_obs.reads, k) {
            Some(AbiValue::Uint(v, _)) => Some(*v),
            _ => None,
        };
        match &expr.node {
            Node::Slot(Slot::Id) => ru(BOUND_ID_READ_KEY),
            Node::Slot(Slot::Read(n)) => ru(n.as_str()),
            Node::Slot(Slot::Plan(v)) => match v {
                PlanVar::Amount => self.state.plan.amount,
                PlanVar::Amount0 => self.state.plan.amount0,
                PlanVar::Amount1 => self.state.plan.amount1,
                PlanVar::CoupledIncrease => self.state.plan.coupled_increase,
                PlanVar::Observed => self.state.plan.observed,
                PlanVar::Deadline => self.state.plan.deadline.map(U256::from),
            },
            Node::Slot(Slot::Attr(n)) => match lookup_desired_attr(self.state, n.as_str()) {
                Some(AttrValue::Quantity(v)) => Some(*v),
                _ => None,
            },
            Node::Slot(Slot::Quote(n)) => match self.quotes.get(n.as_str()) {
                Some(ReadEntry::Single(Observed::Known(AbiValue::Uint(v, _)))) => Some(*v),
                _ => None,
            },
            Node::Literal(Literal::Uint(v)) => Some(*v),
            Node::Builtin {
                id: BuiltinId::MinOut,
                args,
            } => {
                let [inner] = args.as_slice() else {
                    return None;
                };
                let x = self.u256(inner)?;
                let keep = 10_000_u128.checked_sub(u128::from(self.slippage.raw()))?;
                if x.is_zero() || keep == 0 {
                    return Some(U256::ZERO);
                }
                u128::try_from(x)
                    .ok()?
                    .checked_mul(keep)?
                    .checked_div(10_000)
                    .map(U256::from)
            }
            _ => None,
        }
    }

    #[inline]
    fn addr(&self, expr: &TypedExpr) -> Option<Address> {
        match &expr.node {
            Node::Slot(Slot::Account) => Some(self.state.holder),
            Node::Literal(Literal::Address(a)) => Some(*a),
            Node::Slot(Slot::Attr(n)) => match lookup_desired_attr(self.state, n.as_str()) {
                Some(AttrValue::Address(a)) => Some(*a),
                _ => None,
            },
            Node::Slot(Slot::Read(n)) => match read_known(&self.state.res_obs.reads, n.as_str()) {
                Some(AbiValue::Address(a)) => Some(*a),
                _ => None,
            },
            Node::Coerce {
                coercion: Coercion::AssetToAddress,
                inner,
            } => {
                let Node::Slot(Slot::Attr(n)) = &inner.node else {
                    return None;
                };
                match lookup_desired_attr(self.state, n.as_str()) {
                    Some(AttrValue::Asset(a)) => asset_address(*a),
                    _ => None,
                }
            }
            Node::Field {
                base,
                position,
                name,
            } => {
                let Node::Slot(Slot::Attr(n)) = &base.node else {
                    return None;
                };
                match (
                    lookup_desired_attr(self.state, n.as_str()),
                    position,
                    name.as_deref(),
                ) {
                    (Some(AttrValue::PoolKey { token0, .. }), 0, Some("token0")) => Some(*token0),
                    (Some(AttrValue::PoolKey { token1, .. }), 1, Some("token1")) => Some(*token1),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    #[inline]
    fn write_abi_word(&self, scalar: AbiScalar, arg: &TypedExpr, out: &mut BytesMut) -> Option<()> {
        match scalar {
            AbiScalar::Uint(bits) => {
                let v = self.u256(arg)?;
                if bits < 256 && v >= U256::from(1_u8).checked_shl(usize::from(bits))? {
                    return None;
                }
                out.extend_from_slice(&v.to_be_bytes::<32>());
            }
            AbiScalar::Int(bits) => {
                let Node::Field {
                    base,
                    position,
                    name,
                } = &arg.node
                else {
                    return None;
                };
                let Node::Slot(Slot::Attr(n)) = &base.node else {
                    return None;
                };
                let raw = match (
                    lookup_desired_attr(self.state, n.as_str()),
                    position,
                    name.as_deref(),
                ) {
                    (Some(AttrValue::PoolKey { tick_spacing, .. }), 2, Some("tick_spacing")) => {
                        *tick_spacing
                    }
                    (Some(AttrValue::TickRange { lower, .. }), 0, Some("lower")) => *lower,
                    (Some(AttrValue::TickRange { upper, .. }), 1, Some("upper")) => *upper,
                    _ => return None,
                };
                if bits < 32 {
                    let half = 1_i64.checked_shl(u32::from(bits.checked_sub(1)?))?;
                    if i64::from(raw) < half.checked_neg()? || i64::from(raw) >= half {
                        return None;
                    }
                }
                let mut word = [if raw < 0 { 0xff } else { 0 }; 32];
                if let Some(tail) = word.get_mut(28..32) {
                    tail.copy_from_slice(&raw.to_be_bytes());
                }
                out.extend_from_slice(&word);
            }
            AbiScalar::Address => {
                out.extend_from_slice(&[0_u8; 12]);
                out.extend_from_slice(self.addr(arg)?.as_slice());
            }
            AbiScalar::Bool | AbiScalar::Bytes | AbiScalar::String | AbiScalar::FixedBytes(_) => {
                return None;
            }
        }
        Some(())
    }

    fn encode_fast_call_into(&self, call_expr: &TypedExpr, slab: &mut BytesMut) -> Option<Bytes> {
        let Node::Call { function, args } = &call_expr.node else {
            return None;
        };
        let AbiShape::Tuple(params) = &function.inputs else {
            return None;
        };
        let (shapes, tuple_fields, flat_args) = if let ([(_, AbiShape::Tuple(c))], [single]) =
            (params.as_slice(), args.as_slice())
            && let Node::Tuple(f) = &single.node
            && c.len() == f.len()
            && !c.is_empty()
            && c.len() <= 16
            && (f.iter().all(|(n, _)| n.is_none())
                || c.iter()
                    .zip(f)
                    .all(|((cn, _), (fn_, _))| cn.is_some() && cn == fn_))
        {
            (c.as_slice(), Some(f.as_slice()), [].as_slice())
        } else if params.len() == args.len() && params.len() <= 8 {
            (params.as_slice(), None, args.as_slice())
        } else {
            return None;
        };
        slab.clear();
        slab.reserve(4_usize.saturating_add(shapes.len().saturating_mul(32)));
        slab.extend_from_slice(&function.selector);
        let ok = shapes.iter().enumerate().all(|(idx, (_, shape))| {
            let AbiShape::Scalar(scalar) = *shape else {
                return false;
            };
            tuple_fields
                .map_or_else(|| flat_args.get(idx), |f| f.get(idx).map(|(_, e)| e))
                .and_then(|arg| self.write_abi_word(scalar, arg, slab))
                .is_some()
        });
        if ok {
            Some(Bytes::from(slab.split().freeze()))
        } else {
            slab.clear();
            None
        }
    }

    fn bound_kind(&self, kind: &ActionBoundKind) -> Option<(BoundKind, Option<Address>)> {
        match kind {
            ActionBoundKind::MaxSpent { asset, amount } => {
                let a = match &asset.node {
                    Node::Slot(Slot::Attr(n)) => {
                        match lookup_desired_attr(self.state, n.as_str()) {
                            Some(AttrValue::Asset(a)) => *a,
                            _ => return None,
                        }
                    }
                    Node::Coerce {
                        coercion: Coercion::AddressToAsset,
                        inner,
                    } => AssetId {
                        chain: self.state.chain,
                        kind: AssetKind::Erc20(self.addr(inner)?),
                    },
                    _ => return None,
                };
                Some((
                    BoundKind::MaxSpent {
                        asset: a,
                        amount: self.u256(amount)?,
                    },
                    asset_address(a),
                ))
            }
            ActionBoundKind::Deadline { at } => Some((
                BoundKind::Deadline {
                    unix: u64::try_from(self.u256(at)?).ok()?,
                },
                None,
            )),
            ActionBoundKind::Recipient { address } => Some((
                BoundKind::Recipient {
                    address: self.addr(address)?,
                },
                None,
            )),
            ActionBoundKind::MinReceived { .. } => None,
        }
    }
}

impl<'s> TransitionEvalCtx<'s, '_> {
    #[inline]
    fn scope(&mut self) -> &Scope<'s> {
        let (fast, vars) = (self.fast, self.vars);
        self.scope.get_or_insert_with(|| {
            build_transition_scope(fast.state, fast.slippage, fast.quotes, vars)
        })
    }

    fn resolve_pins(
        &mut self,
        call: &crate::provider::ProviderCall,
        fast_plan: Option<&FastPinPlan>,
    ) -> Result<(Address, Vec<(Address, CodeIdentity)>), String> {
        if self.verified_pins.is_empty()
            && let Some(plan) = fast_plan
            && let Some(co) = self.chain_obs
            && let Some((t, primary, impl_pair)) = resolve_fast_pin_parts(plan, self.fast.state, co)
        {
            let mut pins = Vec::with_capacity(if impl_pair.is_some() { 2 } else { 1 });
            pins.push((t, copy_code_identity(primary)));
            if let Some((ia, ic)) = impl_pair {
                pins.push((ia, copy_code_identity(ic)));
            }
            return Ok((t, pins));
        }
        let (fast, obs, vp) = (self.fast, self.obs, self.verified_pins);
        resolve_call_target_and_pins(call, fast.state, self.scope(), obs, vp)
    }

    fn calldata(
        &mut self,
        expr: &TypedExpr,
        kind: &'static str,
        field: &'static str,
        name: &str,
        cd_slab: &mut BytesMut,
    ) -> Result<Result<Bytes, (DiagCode, String)>, BindError> {
        if let Some(bytes) = self.fast.encode_fast_call_into(expr, cd_slab) {
            return Ok(Ok(bytes));
        }
        let fast = self.fast;
        match eval(expr, self.scope()) {
            Ok(RecipeValue::Call(bytes)) => Ok(Ok(bytes)),
            Ok(_) => Err(BindError::InvalidBound { field }),
            Err(err @ RecipeError::Unavailable { .. }) => Ok(Err((
                unavail_code(&err, fast),
                format!("{kind} `{name}` unavailable ({err})"),
            ))),
            Err(err) => Err(BindError::Recipe(err)),
        }
    }

    fn bounds(
        &mut self,
        call_idx: u16,
        specs: &[crate::provider::ActionBoundSpec],
        target: Address,
        approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
    ) -> Result<Vec<DeclaredBound>, BindError> {
        let fast = self.fast;
        let mut out = Vec::with_capacity(specs.len());
        for bspec in specs {
            let (kind, spent_token) = if let Some(f) = fast.bound_kind(&bspec.kind) {
                f
            } else {
                eval_bound_kind(&bspec.kind, fast.state, self.scope())?
            };
            let by = match &bspec.by {
                BoundBySpec::Arg(path) => BoundSource::Arg {
                    path: ArgPath::new(path.as_str()).map_err(|_| BindError::InvalidBound {
                        field: "bound.by.arg",
                    })?,
                },
                BoundBySpec::TxValue => BoundSource::TxValue,
                BoundBySpec::Allowance => spent_token
                    .and_then(|t| {
                        approval_call_indices
                            .get(&(fast.state.chain, t, target))
                            .copied()
                            .or_else(|| {
                                approval_call_indices
                                    .range(
                                        (fast.state.chain, t, Address::ZERO)
                                            ..=(fast.state.chain, t, Address::repeat_byte(0xff)),
                                    )
                                    .next()
                                    .map(|(_, &i)| i)
                            })
                    })
                    .map_or(BoundSource::None, |approval_call| BoundSource::Allowance {
                        approval_call,
                    }),
            };
            out.push(DeclaredBound {
                call: call_idx,
                kind,
                by,
            });
        }
        Ok(out)
    }

    fn verifies(
        &mut self,
        cd_slab: &mut BytesMut,
    ) -> Result<Result<Vec<ReadBackSpec>, (DiagCode, String)>, BindError> {
        let (fast, obs, vp) = (self.fast, self.obs, self.verified_pins);
        let mut specs = Vec::with_capacity(fast.state.action.verifies.len());
        for (v_pos, ver) in fast.state.action.verifies.iter().enumerate() {
            let target = if vp.is_empty()
                && let Some(plan) = fast.state.template.fast_verify_pins.get(v_pos)
                && let Some(co) = self.chain_obs
                && let Some((t, _, _)) = resolve_fast_pin_parts(plan, fast.state, co)
            {
                t
            } else {
                match resolve_call_target_and_pins(&ver.call, fast.state, self.scope(), obs, vp) {
                    Ok((t, _)) => t,
                    Err(reason) => return Ok(Err((DiagCode::E6101, reason))),
                }
            };
            let calldata = match self.calldata(
                &ver.call.call,
                "verify",
                "verify.call",
                ver.name.as_str(),
                cd_slab,
            )? {
                Ok(bytes) => bytes,
                Err(block) => return Ok(Err(block)),
            };
            let expect_expr = match &ver.expected {
                VerifyExpectation::Equals(e) | VerifyExpectation::AtLeast(e) => e,
            };
            let expect = if let Node::Literal(Literal::Bool(b)) = &expect_expr.node {
                AbiValue::Bool(*b)
            } else {
                match eval(expect_expr, self.scope()) {
                    Ok(val) => val.into_abi()?,
                    Err(err @ RecipeError::Unavailable { .. }) => {
                        return Ok(Err((
                            unavail_code(&err, fast),
                            format!("verify `{}` expectation unavailable ({err})", ver.name),
                        )));
                    }
                    Err(err) => return Err(BindError::Recipe(err)),
                }
            };
            let reason = if let Node::Literal(Literal::Text(lit)) = &ver.reason.node {
                String::from(lit.as_str())
            } else {
                match eval(&ver.reason, self.scope())? {
                    RecipeValue::Text(text) => text,
                    _ => String::from(ver.name.as_str()),
                }
            };
            specs.push(ReadBackSpec {
                name: String::from(ver.name.as_str()),
                target,
                calldata,
                expect,
                reason,
            });
        }
        Ok(Ok(specs))
    }
}

fn unavail_code(err: &RecipeError, f: FastEval<'_, '_>) -> DiagCode {
    let r = ReadMapRef::Values(&f.state.res_obs.reads);
    match recipe_error_to_unavailable(err, r, Some(f.quotes), None) {
        UnavailableReason::CodePin => DiagCode::E6101,
        _ => DiagCode::E6001,
    }
}

fn decode_quote_call_outcome_fast(
    outcome: Option<&ReadOutcome>,
    call_expr: &TypedExpr,
) -> Observed<AbiValue> {
    if let Some(ReadOutcome::Returned(bytes)) = outcome
        && let Some(AbiShape::Tuple(fields)) = call_output_shape(call_expr)
        && let [(_, AbiShape::Scalar(scalar))] = fields.as_slice()
        && let Some(v) = match *scalar {
            AbiScalar::Uint(b) => {
                decode_canonical_uint_word(bytes.as_ref(), b).map(|v| AbiValue::Uint(v, b))
            }
            AbiScalar::Address => {
                decode_canonical_address_word(bytes.as_ref()).map(AbiValue::Address)
            }
            _ => None,
        }
    {
        return Observed::Known(v);
    }
    decode_call_outcome(outcome, call_expr)
}

fn abi_value_contains_address(value: &AbiValue, target: Address) -> bool {
    match value {
        AbiValue::Address(addr) => *addr == target,
        AbiValue::Array(items) => items.iter().any(|v| abi_value_contains_address(v, target)),
        AbiValue::Tuple(fields) => fields
            .iter()
            .any(|(_, v)| abi_value_contains_address(v, target)),
        _ => false,
    }
}

fn resolve_bind_pin_requirement(
    call: &crate::provider::ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
    target: Address,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    read_call_ids: &BTreeMap<String, ReadCallId>,
) -> Result<PinRequirement, UnavailableReason> {
    if call.target.is_some()
        && let ProviderPin::AttestedBy(expr) = &call.pin
        && let Node::Slot(Slot::Read(read_name)) = &expr.node
    {
        let Some(ReadEntry::Single(Observed::Known(abi_val))) = reads.get(read_name.as_str())
        else {
            return Err(UnavailableReason::CodePin);
        };
        if !abi_value_contains_address(abi_val, target) {
            return Err(UnavailableReason::CodePin);
        }
        let &by = read_call_ids
            .get(read_name.as_str())
            .ok_or(UnavailableReason::CodePin)?;
        return Ok(PinRequirement::AttestedBy { by });
    }
    resolve_pin_requirement(call, provider, chain, target, scope, read_call_ids)
}

fn prepare_bind_call_and_pin(
    call: &crate::provider::ProviderCall,
    state: &BoundTransitionState<'_>,
    chain: Chain,
    max_slippage_bps: Bps,
    quotes: ReadMapRef<'_>,
) -> Result<(Address, ReadCall, PinRequirement), UnavailableReason> {
    let reads = ReadMapRef::Values(&state.res_obs.reads);
    if let Some(target_expr) = &call.target
        && let Node::Field {
            base,
            position,
            name,
        } = &target_expr.node
        && let Node::Slot(Slot::Read(read_name)) = &base.node
        && let Some(ReadEntry::Single(Observed::Known(abi_val))) = reads.get(read_name.as_str())
        && let AbiValue::Tuple(fields) = abi_val
        && let Some((found, AbiValue::Address(target))) = fields.get(*position)
        && (name.is_none() || found.as_deref() == name.as_deref())
        && let ProviderPin::AttestedBy(pin_expr) = &call.pin
        && let Node::Slot(Slot::Read(pin_read)) = &pin_expr.node
        && pin_read == read_name
        && let Some(&by) = state.read_call_ids.get(pin_read.as_str())
        && let Some(calldata) = (FastEval {
            state,
            slippage: max_slippage_bps,
            quotes,
        })
        .encode_fast_call_into(&call.call, &mut BytesMut::new())
    {
        let eth_call = ReadCall::new(
            chain,
            ReadKind::EthCall {
                target: *target,
                calldata,
            },
        );
        return Ok((*target, eth_call, PinRequirement::AttestedBy { by }));
    }
    let scope = build_transition_scope(state, max_slippage_bps, quotes, None);
    let (target, eth_call) =
        prepare_provider_eth_call(call, state.provider, chain, &scope, reads, None)?;
    let requirement = resolve_bind_pin_requirement(
        call,
        state.provider,
        chain,
        target,
        &scope,
        reads,
        &state.read_call_ids,
    )?;
    Ok((target, eth_call, requirement))
}

fn lookup_verified_pin_fast(
    obs: &ObservedState,
    verified_pins: &BTreeMap<VerifiedPinKey, CodeIdentity>,
    block: &BlockRef,
    target: Address,
    req: &PinRequirement,
    provider: &CompiledProvider,
) -> Option<CodeIdentity> {
    if verified_pins.is_empty() {
        return obs_code_satisfies_requirement(obs, block, target, req, provider);
    }
    lookup_verified_pin(obs, verified_pins, block, target, req, provider)
}

fn copy_read_call(call: &ReadCall) -> ReadCall {
    let kind = match &call.kind {
        ReadKind::EthCall { target, calldata } => ReadKind::EthCall {
            target: *target,
            calldata: Bytes::clone(calldata),
        },
        ReadKind::Code { address } => ReadKind::Code { address: *address },
        ReadKind::NativeBalance { address } => ReadKind::NativeBalance { address: *address },
        ReadKind::Nonce { address } => ReadKind::Nonce { address: *address },
        ReadKind::Storage { address, slot } => ReadKind::Storage {
            address: *address,
            slot: *slot,
        },
        ReadKind::Logs {
            address,
            topics,
            from_block,
        } => ReadKind::Logs {
            address: *address,
            topics: Box::new(**topics),
            from_block: *from_block,
        },
    };
    ReadCall { id: call.id, kind }
}

fn plan_values_post_route(
    quantity: &RequestQuantity,
    round: &RoundPlan,
    observed: Option<U256>,
    coupled_increase: Option<U256>,
    deadline: u64,
) -> Result<PlanValues, BindError> {
    let mut plan = PlanValues {
        amount: None,
        amount0: None,
        amount1: None,
        coupled_increase,
        observed,
        deadline: Some(deadline),
    };
    match quantity {
        RequestQuantity::None => {}
        RequestQuantity::Delta(v) | RequestQuantity::Whole(v) | RequestQuantity::Initial(v) => {
            plan.amount = Some(*v);
        }
        RequestQuantity::Bucket(bid) => {
            let amount = round
                .bucket_amounts
                .get(bid)
                .copied()
                .ok_or(BindError::MissingBucketAmount { bucket: *bid })?;
            plan.amount = Some(amount);
        }
        RequestQuantity::Pair { amount0, amount1 }
        | RequestQuantity::PairBucket {
            amount0, amount1, ..
        } => {
            plan.amount0 = Some(*amount0);
            plan.amount1 = Some(*amount1);
        }
    }
    Ok(plan)
}

fn collect_ready_bind_quotes(state: &BoundTransitionState<'_>) -> SmallVec<[usize; 4]> {
    let mut ready = SmallVec::new();
    for &quote_idx in &state.remaining_quotes {
        if state.awaiting_quotes.contains(&quote_idx) {
            continue;
        }
        let Some(deps) = state.template.quote_deps.get(quote_idx) else {
            continue;
        };
        if deps
            .iter()
            .all(|dep| state.resolved_quotes.contains_key(dep.as_str()))
        {
            ready.push(quote_idx);
        }
    }
    ready
}

fn eval_action_vars(
    state: &BoundTransitionState<'_>,
    max_slippage_bps: Bps,
    quotes: ReadMapRef<'_>,
) -> (
    BTreeMap<String, RecipeValue>,
    BTreeMap<String, UnavailableReason>,
) {
    if state.template.needed_var_indices.is_empty() {
        return (BTreeMap::new(), BTreeMap::new());
    }
    let mut vars = BTreeMap::new();
    let mut failures = BTreeMap::new();
    let reads = ReadMapRef::Values(&state.res_obs.reads);
    for &var_idx in &state.template.needed_var_indices {
        let Some((name, expr)) = state.action.vars.get(var_idx) else {
            continue;
        };
        let ctx = ActionScopeCtx {
            holder: state.holder,
            block: &state.block,
            max_slippage_bps,
            desired: state.desired,
            attrs: state.attrs_map(),
            contracts: &state.contract_maps.contracts,
            deployments: &state.contract_maps.deployments,
            reads,
            quotes: Some(quotes),
            vars: Some(&vars),
            plan: state.plan,
        };
        let scope = ctx.to_scope();
        match eval(expr, &scope) {
            Ok(val) => {
                vars.insert(String::from(name.as_str()), val);
            }
            Err(err) => {
                let reason =
                    recipe_error_to_unavailable(&err, reads, Some(quotes), Some(&failures));
                failures.insert(String::from(name.as_str()), reason);
            }
        }
    }
    (vars, failures)
}

type PoolQueryKey = (Address, [u8; 4], [u8; 4], [u8; 4]);

fn resolve_write_pin_target_and_req(
    call: &crate::provider::ProviderCall,
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
) -> Option<(Address, PinRequirement)> {
    if call.target.is_none() {
        let CallNamespace::Contract(contract) = state
            .provider
            .namespaces
            .resolve(call.namespace.as_str(), state.chain, call.call.span)
            .ok()?
        else {
            return None;
        };
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return None;
        };
        return Some((
            contract.address,
            PinRequirement::Manifest(String::from(contract_id.as_str())),
        ));
    }
    let target = resolve_call_target_address(
        call,
        state.provider,
        state.chain,
        scope,
        ReadMapRef::Values(&state.res_obs.reads),
        None,
    )
    .ok()?;
    let requirement = resolve_bind_pin_requirement(
        call,
        state.provider,
        state.chain,
        target,
        scope,
        ReadMapRef::Values(&state.res_obs.reads),
        &state.read_call_ids,
    )
    .ok()?;
    Some((target, requirement))
}

#[expect(
    clippy::too_many_arguments,
    reason = "schedules write/verify pin verification reads without cloning binder tables"
)]
fn schedule_write_pin_check(
    intent_idx: IntentIndex,
    call: &crate::provider::ProviderCall,
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
    obs: &ObservedState,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    metamorphic: MetamorphicPolicy,
    verified_pins: &mut BTreeMap<VerifiedPinKey, CodeIdentity>,
    failed_pins: &mut BTreeSet<VerifiedPinKey>,
    pending_pin_reads: &mut BTreeMap<VerifiedPinKey, Vec<ReadCall>>,
    seen_keys: &mut BTreeSet<VerifiedPinKey>,
    batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
    entries: &mut Vec<PendingWritePin>,
) {
    let Some((target, requirement)) = resolve_write_pin_target_and_req(call, state, scope) else {
        return;
    };
    if verified_pins.is_empty()
        && failed_pins.is_empty()
        && obs_code_satisfies_requirement(obs, &state.block, target, &requirement, state.provider)
            .is_some()
    {
        return;
    }
    let key = VerifiedPinKey::new(&state.block, target, copy_pin_requirement(&requirement));
    if !seen_keys.insert(copy_verified_pin_key(&key))
        || failed_pins.contains(&key)
        || lookup_verified_pin_fast(
            obs,
            verified_pins,
            &state.block,
            target,
            &requirement,
            state.provider,
        )
        .is_some()
    {
        return;
    }

    if let Some(cached_reads) = pending_pin_reads.get(&key) {
        for rc in cached_reads {
            if !answered.contains_key(&rc.id) {
                batch_calls
                    .entry(rc.id)
                    .or_insert_with(|| copy_read_call(rc));
            }
        }
        entries.push(PendingWritePin {
            source: WritePinSource::Transition(intent_idx),
            target,
            requirement,
        });
        return;
    }

    match evaluate_pin_step(
        &requirement,
        state.provider,
        state.chain,
        target,
        answered,
        metamorphic,
    ) {
        PinStepOutcome::Failed => {
            failed_pins.insert(key);
        }
        PinStepOutcome::Verified(verified) => {
            record_verified_pin(
                &state.block,
                target,
                &requirement,
                *verified,
                verified_pins,
                None,
            );
        }
        PinStepOutcome::NeedReads(pin_reads) => {
            for rc in &pin_reads {
                if !answered.contains_key(&rc.id) {
                    batch_calls
                        .entry(rc.id)
                        .or_insert_with(|| copy_read_call(rc));
                }
            }
            pending_pin_reads.insert(key, pin_reads);
            entries.push(PendingWritePin {
                source: WritePinSource::Transition(intent_idx),
                target,
                requirement,
            });
        }
    }
}

fn resolve_call_target_and_pins(
    call: &crate::provider::ProviderCall,
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
    obs: &ObservedState,
    verified_pins: &BTreeMap<VerifiedPinKey, CodeIdentity>,
) -> Result<(Address, Vec<(Address, CodeIdentity)>), String> {
    let (target, requirement) = match &call.target {
        None => {
            let resolved = state
                .provider
                .namespaces
                .resolve(call.namespace.as_str(), state.chain, call.call.span)
                .map_err(|d| d.message)?;
            let CallNamespace::Contract(contract) = resolved else {
                return Err(format!(
                    "namespace `{}` has no static target",
                    call.namespace
                ));
            };
            let target = contract.address;
            let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
                return Err(format!(
                    "code pin requirement unavailable ({:?}) for target {target} on {}",
                    UnavailableReason::CodePin,
                    state.chain
                ));
            };
            (
                target,
                PinRequirement::Manifest(String::from(contract_id.as_str())),
            )
        }
        Some(target_expr) => {
            let target = match eval(target_expr, scope) {
                Ok(RecipeValue::Address(addr)) => addr,
                Ok(RecipeValue::Asset(asset)) => asset_address(asset)
                    .ok_or_else(|| String::from("native asset cannot be a dynamic call target"))?,
                Ok(_) => {
                    return Err(String::from(
                        "dynamic call target did not evaluate to address",
                    ));
                }
                Err(err) => return Err(err.to_string()),
            };
            let requirement = resolve_bind_pin_requirement(
                call,
                state.provider,
                state.chain,
                target,
                scope,
                ReadMapRef::Values(&state.res_obs.reads),
                &state.read_call_ids,
            )
            .map_err(|reason| {
                format!(
                    "code pin requirement unavailable ({reason:?}) for target {target} on {}",
                    state.chain
                )
            })?;
            (target, requirement)
        }
    };

    let pin = lookup_verified_pin_fast(
        obs,
        verified_pins,
        &state.block,
        target,
        &requirement,
        state.provider,
    )
    .ok_or_else(|| {
        format!(
            "missing or unsatisfied code pin ({requirement:?}) for target {target} on {}",
            state.chain
        )
    })?;

    let mut pins = vec![(target, pin)];
    if let PinRequirement::CloneOf {
        impl_address,
        impl_id,
    } = &requirement
    {
        let impl_req = PinRequirement::Manifest(String::from(impl_id.as_str()));
        let impl_pin = lookup_verified_pin_fast(
            obs,
            verified_pins,
            &state.block,
            *impl_address,
            &impl_req,
            state.provider,
        )
        .ok_or_else(|| {
            format!(
                "missing verified implementation manifest pin `{impl_id}` for {impl_address} on {}",
                state.chain
            )
        })?;
        pins.push((*impl_address, impl_pin));
    }

    Ok((target, pins))
}

#[derive(Debug)]
struct EvaluatedPreconditions {
    vars: BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>>,
    blocked: BTreeMap<IntentIndex, (DiagCode, String)>,
}

fn check_action_preconditions(
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
    quotes: ReadMapRef<'_>,
    var_failures: &BTreeMap<String, UnavailableReason>,
) -> Option<(DiagCode, String)> {
    for pre in &state.action.preconditions {
        match eval(&pre.holds, scope) {
            Ok(RecipeValue::Bool(true)) => {}
            Ok(RecipeValue::Bool(false)) => {
                let reason = match eval(&pre.reason, scope) {
                    Ok(RecipeValue::Text(text)) => text,
                    _ => String::from(pre.name.as_str()),
                };
                return Some((DiagCode::E6103, reason));
            }
            Ok(_) => return Some((DiagCode::E6001, String::from(pre.name.as_str()))),
            Err(err) => {
                let unavail = recipe_error_to_unavailable(
                    &err,
                    ReadMapRef::Values(&state.res_obs.reads),
                    Some(quotes),
                    Some(var_failures),
                );
                let code = if unavail == UnavailableReason::CodePin {
                    DiagCode::E6101
                } else {
                    DiagCode::E6001
                };
                return Some((
                    code,
                    format!("precondition `{}` unavailable: {unavail:?}", pre.name),
                ));
            }
        }
    }
    None
}

fn eval_bound_kind(
    kind: &ActionBoundKind,
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
) -> Result<(BoundKind, Option<Address>), BindError> {
    match kind {
        ActionBoundKind::MaxSpent { asset, amount } => {
            let RecipeValue::Asset(asset) = eval(asset, scope)? else {
                return Err(BindError::InvalidBound {
                    field: "bound.max_spent.asset",
                });
            };
            let RecipeValue::Uint(amount) = eval(amount, scope)? else {
                return Err(BindError::InvalidBound {
                    field: "bound.max_spent.amount",
                });
            };
            Ok((BoundKind::MaxSpent { asset, amount }, asset_address(asset)))
        }
        ActionBoundKind::MinReceived { asset, amount } => {
            let RecipeValue::Asset(asset) = eval(asset, scope)? else {
                return Err(BindError::InvalidBound {
                    field: "bound.min_received.asset",
                });
            };
            let RecipeValue::Uint(amount) = eval(amount, scope)? else {
                return Err(BindError::InvalidBound {
                    field: "bound.min_received.amount",
                });
            };
            let class = state
                .resolved
                .yields
                .iter()
                .find(|y| {
                    matches!(y.asset, hpm_execution_ir::model::YieldAsset::Known(a) if a == asset)
                })
                .map_or(YieldClass::ProtocolRate, |y| y.class);
            Ok((
                BoundKind::MinReceived {
                    asset,
                    amount,
                    class,
                },
                None,
            ))
        }
        ActionBoundKind::Deadline { at } => {
            let RecipeValue::Uint(v) = eval(at, scope)? else {
                return Err(BindError::InvalidBound {
                    field: "bound.deadline.at",
                });
            };
            let unix = u64::try_from(v).map_err(|_| BindError::InvalidBound {
                field: "bound.deadline.at",
            })?;
            Ok((BoundKind::Deadline { unix }, None))
        }
        ActionBoundKind::Recipient { address } => {
            let RecipeValue::Address(address) = eval(address, scope)? else {
                return Err(BindError::InvalidBound {
                    field: "bound.recipient.address",
                });
            };
            Ok((BoundKind::Recipient { address }, None))
        }
    }
}

fn next_staged_call_index(committed_len: usize, staged_len: usize) -> Result<u16, BindError> {
    committed_len
        .checked_add(staged_len)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(BindError::CallLimitExceeded)
}

#[expect(
    clippy::too_many_arguments,
    reason = "initializes binder transition and swap-group tables"
)]
fn init_binder_entries<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    intent_map: &IntentLookup<'a>,
    round: &'a RoundPlan,
    deadline: u64,
    max_slippage_bps: Bps,
    transitions: &mut BTreeMap<IntentIndex, BoundTransitionState<'a>>,
    transitions_by_chain: &mut BTreeMap<Chain, Vec<IntentIndex>>,
    quote_active_by_chain: &mut BTreeMap<Chain, Vec<IntentIndex>>,
    swap_groups: &mut Vec<BoundSwapGroupState<'a>>,
    swap_group_of_intent: &mut IntentSlotTable,
    ordered_chains: &mut SmallVec<[Chain; 8]>,
) -> Result<(), BindError> {
    let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();
    let empty_contract_maps = Arc::new(ContractMaps {
        contracts: BTreeMap::new(),
        deployments: BTreeMap::new(),
    });
    let mut template_cache: HashMap<BindTemplateCacheKey, Arc<ActionBindTemplate>> = HashMap::new();
    let mut read_id_cache: HashMap<BindReadIdCacheKey, ReadCallId> = HashMap::new();

    for group in &round.swap_groups {
        let state = build_bound_swap_group(strategy, obs, intent_map, group)?;
        let g_idx = swap_groups.len();
        if !ordered_chains.contains(&state.chain) {
            ordered_chains.push(state.chain);
        }
        swap_group_of_intent.reserve(state.legs.len());
        for &leg_idx in &state.legs {
            swap_group_of_intent.insert(leg_idx, g_idx);
        }
        swap_groups.push(state);
    }

    let mut last_res: Option<LastRes<'a>> = None;
    for &intent_idx in &round.order {
        let Some(intent) = intent_map.get(intent_idx) else {
            return Err(BindError::UnknownIntent { index: intent_idx });
        };
        match &intent.kind {
            IntentKind::Swap(swap) => {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    swap_group_of_intent.entry(intent_idx)
                {
                    let synth = SwapGroup {
                        venue: String::from(swap.venue.as_str()),
                        legs: vec![intent_idx],
                        checks: Vec::new(),
                    };
                    let state = build_bound_swap_group(strategy, obs, intent_map, &synth)?;
                    let g_idx = swap_groups.len();
                    if !ordered_chains.contains(&state.chain) {
                        ordered_chains.push(state.chain);
                    }
                    slot.insert(g_idx);
                    swap_groups.push(state);
                }
            }
            IntentKind::Transfer(t) if is_native_asset(t.asset) => {
                return Err(BindError::NativeTransferReserved);
            }
            IntentKind::Transition(resolved) => {
                let state = build_bound_transition(
                    strategy,
                    obs,
                    round,
                    intent_idx,
                    resolved,
                    deadline,
                    max_slippage_bps,
                    &mut last_res,
                    &mut contract_maps_cache,
                    &empty_contract_maps,
                    &mut template_cache,
                    &mut read_id_cache,
                )?;
                let chain = state.chain;
                if !ordered_chains.contains(&chain) {
                    ordered_chains.push(chain);
                }
                transitions_by_chain
                    .entry(chain)
                    .or_default()
                    .push(intent_idx);
                if !state.remaining_quotes.is_empty() {
                    quote_active_by_chain
                        .entry(chain)
                        .or_default()
                        .push(intent_idx);
                }
                transitions.insert(intent_idx, state);
            }
            IntentKind::Approve(_)
            | IntentKind::Revoke(_)
            | IntentKind::Transfer(_)
            | IntentKind::StateOnly(_) => {}
        }
    }
    for list in quote_active_by_chain.values_mut() {
        list.sort_unstable();
    }
    Ok(())
}

fn bind_command_batch_group(
    group: &BoundSwapGroupState<'_>,
    deadline: u64,
    intent_map: &IntentLookup<'_>,
    swap_batches: &mut Vec<SwapBatchSpec>,
    order: &mut Vec<BoundUnit>,
    coverage: &mut Vec<BoundLegCoverage>,
) -> Result<(), BindError> {
    let batch_idx = u16::try_from(swap_batches.len()).map_err(|_| BindError::CallLimitExceeded)?;
    let mut sorted_leg_ids = Vec::with_capacity(group.legs.len());
    sorted_leg_ids.extend_from_slice(&group.legs);
    sorted_leg_ids.sort_unstable();

    let mut legs = Vec::with_capacity(sorted_leg_ids.len());
    for &leg_idx in &sorted_leg_ids {
        let Some(intent) = intent_map.get(leg_idx) else {
            return Err(BindError::UnknownIntent { index: leg_idx });
        };
        let IntentKind::Swap(swap) = &intent.kind else {
            return Err(BindError::InvalidBound {
                field: "swap_group.legs",
            });
        };
        legs.push(copy_swap_leg(&swap.leg)?);
        if !intent.inputs.is_empty() {
            coverage.push(BoundLegCoverage {
                intent: leg_idx,
                unit: BoundUnit::SwapBatch(batch_idx),
                asset: swap.leg.token_in,
                amount: swap.leg.amount_in,
            });
        }
    }

    swap_batches.push(SwapBatchSpec {
        venue: copy_venue_spec(&group.venue.spec),
        holder: group.holder,
        legs,
        checks: copy_checks(&group.checks),
        deadline,
    });
    order.push(BoundUnit::SwapBatch(batch_idx));
    Ok(())
}

struct CachedPoolHop {
    tokens: Result<(Address, Address), String>,
    fee: Option<Result<[u8; 3], String>>,
}

#[derive(Clone, Copy, Default)]
struct PerLegBoundPaths<'a> {
    max_spent: Option<&'a str>,
    min_received: Option<&'a str>,
    deadline: Option<&'a str>,
    recipient: Option<&'a str>,
}

impl<'a> PerLegBoundPaths<'a> {
    fn from_slice(bounds: &'a [(String, ArgPath)]) -> Self {
        let mut out = Self::default();
        for (kind, path) in bounds {
            let slot = match kind.as_str() {
                "max_spent" => &mut out.max_spent,
                "min_received" => &mut out.min_received,
                "deadline" => &mut out.deadline,
                "recipient" => &mut out.recipient,
                _ => continue,
            };
            slot.get_or_insert(path.as_str());
        }
        out
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "binds per-leg swap calls into BoundRound tables"
)]
fn bind_per_leg_group<'a>(
    group: &BoundSwapGroupState<'a>,
    per_leg: &'a PerLegSpec,
    verified_pin: &CodeIdentity,
    deadline: u64,
    intent_map: &IntentLookup<'_>,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    parsed_per_leg_inputs: &mut HashMap<&'a str, DynSolType>,
    cd_slab: &mut BytesMut,
    calls: &mut Vec<BoundCall>,
    order: &mut Vec<BoundUnit>,
    coverage: &mut Vec<BoundLegCoverage>,
    blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
) -> Result<(), BindError> {
    let bound_paths = PerLegBoundPaths::from_slice(&group.venue.per_leg_bounds);
    let mut pool_hop_cache = PoolHopTable::default();
    order.reserve(group.legs.len());
    cd_slab.reserve(group.legs.len().saturating_mul(416));

    let (parsed_spec, elem_types_slice): (Option<(TupleLayout, bool)>, &[DynSolType]) =
        if per_leg.fields.is_empty() {
            (None, &[])
        } else {
            let parsed = match parsed_per_leg_inputs.entry(per_leg.input.as_str()) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(s) => {
                    s.insert(DynSolType::parse(&per_leg.input).map_err(|_| {
                        BindError::InvalidBound {
                            field: "per_leg.input",
                        }
                    })?)
                }
            };
            let DynSolType::Tuple(outer) = parsed else {
                return Err(BindError::InvalidBound {
                    field: "per_leg.input",
                });
            };
            let (layout, elems) = match outer.as_slice() {
                [DynSolType::Tuple(inner)] => (TupleLayout::SingleNested, inner.as_slice()),
                elems => (TupleLayout::Flat, elems),
            };
            let direct = elems.len() == per_leg.fields.len()
                && elems
                    .iter()
                    .zip(&per_leg.fields)
                    .all(|(ty, &f)| can_direct_encode_field(ty, f));
            (Some((layout, direct)), elems)
        };

    for &leg_idx in &group.legs {
        let Some(intent) = intent_map.get(leg_idx) else {
            return Err(BindError::UnknownIntent { index: leg_idx });
        };
        let IntentKind::Swap(swap) = &intent.kind else {
            return Err(BindError::InvalidBound {
                field: "swap_group.legs",
            });
        };
        let call_idx = next_staged_call_index(calls.len(), 0)?;
        let encoded = match encode_per_leg_call(
            per_leg,
            parsed_spec,
            elem_types_slice,
            bound_paths,
            group.venue.per_leg_packed_path.as_ref(),
            &swap.leg,
            group.holder,
            deadline,
            call_idx,
            group.chain,
            approval_call_indices,
            answered,
            swap_path_pool_ids,
            &mut pool_hop_cache,
            cd_slab,
        )? {
            Ok(encoded) => encoded,
            Err((code, reason)) => {
                blocked_map.insert(leg_idx, (code, reason));
                continue;
            }
        };
        let (value, calldata, bounds) = encoded;
        calls.push(BoundCall {
            index: call_idx,
            chain: group.chain,
            intent: leg_idx,
            target: per_leg.target,
            value,
            calldata,
            bounds,
            pins: vec![(per_leg.target, copy_code_identity(verified_pin))],
            approval: None,
            verify: Vec::new(),
        });
        order.push(BoundUnit::Call(call_idx));
        if !intent.inputs.is_empty() {
            coverage.push(BoundLegCoverage {
                intent: leg_idx,
                unit: BoundUnit::Call(call_idx),
                asset: swap.leg.token_in,
                amount: swap.leg.amount_in,
            });
        }
    }
    Ok(())
}

fn build_bound_swap_group<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    intent_lookup: &IntentLookup<'_>,
    group: &SwapGroup,
) -> Result<BoundSwapGroupState<'a>, BindError> {
    let mut first_chain: Option<Chain> = None;
    for &leg_idx in &group.legs {
        let Some(intent) = intent_lookup.get(leg_idx) else {
            return Err(BindError::UnknownIntent { index: leg_idx });
        };
        let IntentKind::Swap(swap) = &intent.kind else {
            return Err(BindError::InvalidBound {
                field: "swap_group.legs",
            });
        };
        if swap.venue != group.venue {
            return Err(BindError::InvalidBound {
                field: "swap_group.venue",
            });
        }
        if first_chain.is_none() {
            first_chain = Some(swap.leg.token_in.chain);
        }
    }

    let chain = first_chain
        .or_else(|| group.checks.first().map(|c| c.asset.chain))
        .or_else(|| obs.chains.keys().next().copied())
        .unwrap_or(Chain::Base);

    for &leg_idx in &group.legs {
        if let Some(intent) = intent_lookup.get(leg_idx)
            && let IntentKind::Swap(swap) = &intent.kind
            && (swap.leg.token_in.chain != chain || swap.leg.token_out.chain != chain)
        {
            return Err(BindError::InvalidBound {
                field: "swap_group.chain",
            });
        }
    }
    for check in &group.checks {
        if check.asset.chain != chain {
            return Err(BindError::InvalidBound {
                field: "swap_group.checks",
            });
        }
    }

    let Some((venue, provider)) = strategy
        .providers
        .compiled_venue_with_provider(chain, group.venue.as_str())
    else {
        return Err(BindError::UnknownVenue {
            venue: String::from(group.venue.as_str()),
            chain,
        });
    };

    for &leg_idx in &group.legs {
        if let Some(intent) = intent_lookup.get(leg_idx)
            && let IntentKind::Swap(swap) = &intent.kind
        {
            validate_swap_leg_for_venue(venue, &swap.leg)?;
        }
    }

    let Some(chain_obs) = obs.chains.get(&chain) else {
        return Err(BindError::InvalidBound {
            field: "swap_group.observed_chain",
        });
    };

    let holder = group
        .checks
        .first()
        .map(|c| c.owner)
        .or_else(|| {
            strategy.desired.accounts.values().find_map(|a| match a {
                AccountDecl::Eoa {
                    address, chains, ..
                }
                | AccountDecl::Safe {
                    address, chains, ..
                } if chains.contains(&chain) => Some(*address),
                _ => None,
            })
        })
        .or_else(|| {
            strategy.desired.accounts.values().next().map(|a| match a {
                AccountDecl::Eoa { address, .. } | AccountDecl::Safe { address, .. } => *address,
            })
        })
        .ok_or(BindError::InvalidBound {
            field: "swap_group.holder",
        })?;

    let target = match &venue.spec.kind {
        VenueKind::CommandBatch(b) => b.target,
        VenueKind::PerLeg(p) => p.target,
    };

    let mut legs = Vec::with_capacity(group.legs.len());
    legs.extend_from_slice(&group.legs);

    Ok(BoundSwapGroupState {
        chain,
        block: chain_obs.block,
        holder,
        venue,
        provider,
        target,
        legs,
        checks: copy_checks(&group.checks),
    })
}

fn validate_swap_leg_for_venue(venue: &CompiledVenue, leg: &SwapLegSpec) -> Result<(), BindError> {
    match (&venue.spec.kind, &leg.kind) {
        (VenueKind::CommandBatch(batch), LegKind::Pool { pool_kind, .. }) => {
            if !batch.exact_in.contains_key(pool_kind) {
                return Err(BindError::UnsupportedPoolKind {
                    venue: String::from(venue.spec.name.as_str()),
                    pool_kind: String::from(pool_kind.as_str()),
                });
            }
        }
        (VenueKind::CommandBatch(batch), LegKind::WrapNative) => {
            if batch.wrap_native.is_none() {
                return Err(BindError::UnsupportedPoolKind {
                    venue: String::from(venue.spec.name.as_str()),
                    pool_kind: String::from("wrap_native"),
                });
            }
        }
        (VenueKind::PerLeg(_), LegKind::Pool { pool_kind, .. }) => {
            if !venue.spec.pool_kinds.contains(pool_kind) {
                return Err(BindError::UnsupportedPoolKind {
                    venue: String::from(venue.spec.name.as_str()),
                    pool_kind: String::from(pool_kind.as_str()),
                });
            }
        }
        (VenueKind::PerLeg(per_leg), LegKind::WrapNative) => {
            if !venue.spec.pool_kinds.is_empty() || !per_leg.fields.is_empty() {
                return Err(BindError::UnsupportedPoolKind {
                    venue: String::from(venue.spec.name.as_str()),
                    pool_kind: String::from("wrap_native"),
                });
            }
        }
    }
    Ok(())
}

type EncodedPerLegCall = Result<(U256, Bytes, Vec<DeclaredBound>), (DiagCode, String)>;

#[expect(
    clippy::too_many_arguments,
    reason = "encodes one per-leg swap or wrap call and its declared bounds"
)]
fn encode_per_leg_call(
    per_leg: &PerLegSpec,
    parsed_spec: Option<(TupleLayout, bool)>,
    elem_types: &[DynSolType],
    bound_paths: PerLegBoundPaths<'_>,
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    holder: Address,
    deadline: u64,
    call_idx: u16,
    chain: Chain,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    pool_hop_cache: &mut PoolHopTable,
    cd_slab: &mut BytesMut,
) -> Result<EncodedPerLegCall, BindError> {
    let value = if is_native_asset(leg.token_in) {
        leg.amount_in
    } else {
        U256::ZERO
    };

    let calldata = match &leg.kind {
        LegKind::WrapNative => per_leg.deadline_wrapper.map_or_else(
            || Bytes::copy_from_slice(&per_leg.selector),
            |wrapper_sel| wrap_with_deadline(wrapper_sel, deadline, &per_leg.selector),
        ),
        LegKind::Pool { pools, .. } => {
            match encode_per_leg_pool_calldata(
                per_leg,
                parsed_spec,
                elem_types,
                packed_path,
                leg,
                pools,
                holder,
                deadline,
                chain,
                answered,
                swap_path_pool_ids,
                pool_hop_cache,
                cd_slab,
            )? {
                Ok(bytes) => bytes,
                Err(block_err) => return Ok(Err(block_err)),
            }
        }
    };

    let bounds = build_per_leg_bounds(
        per_leg,
        bound_paths,
        leg,
        holder,
        deadline,
        call_idx,
        chain,
        approval_call_indices,
    )?;

    Ok(Ok((value, calldata, bounds)))
}

fn wrap_with_deadline(wrapper_sel: [u8; 4], deadline: u64, inner: &[u8]) -> Bytes {
    let padded = inner.len().div_ceil(32).saturating_mul(32);
    let mut out = Vec::with_capacity(4_usize.saturating_add(160).saturating_add(padded));
    out.extend_from_slice(&wrapper_sel);
    out.extend_from_slice(&U256::from(deadline).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(64_u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(1_u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(inner.len()).to_be_bytes::<32>());
    out.extend_from_slice(inner);
    let pad = padded.saturating_sub(inner.len());
    if pad > 0 {
        let zeros = [0_u8; 32];
        if let Some(slice) = zeros.get(..pad) {
            out.extend_from_slice(slice);
        }
    }
    Bytes::from(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TupleLayout {
    SingleNested,
    Flat,
}

fn can_direct_encode_field(ty: &DynSolType, field: CommandField) -> bool {
    match field {
        CommandField::Pools => {
            matches!(ty, DynSolType::Bytes)
                || matches!(ty, DynSolType::Array(inner) if matches!(inner.as_ref(), DynSolType::Address))
        }
        CommandField::TokenIn
        | CommandField::Asset
        | CommandField::Recipient
        | CommandField::Owner => matches!(ty, DynSolType::Address),
        CommandField::Amount
        | CommandField::AmountSpend
        | CommandField::MinOut
        | CommandField::MinBalance => matches!(ty, DynSolType::Uint(256)),
        CommandField::PayerIsUser => matches!(ty, DynSolType::Bool),
    }
}

fn push_abi_addr(out: &mut BytesMut, addr: Address) {
    out.extend_from_slice(&[0_u8; 12]);
    out.extend_from_slice(addr.as_slice());
}

fn push_abi_pad_to_32(out: &mut BytesMut, raw_len: usize) {
    let pad = raw_len
        .div_ceil(32)
        .saturating_mul(32)
        .saturating_sub(raw_len);
    if let Some(slice) = [0_u8; 32].get(..pad) {
        out.extend_from_slice(slice);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "writes one per-leg ABI field directly into the output buffer"
)]
fn write_direct_per_leg_field(
    ty: &DynSolType,
    field: CommandField,
    tuple_start: usize,
    slot_start: usize,
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    pools: &[Address],
    holder: Address,
    chain: Chain,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    pool_hop_cache: &mut PoolHopTable,
    out: &mut BytesMut,
) -> Result<Result<(), (DiagCode, String)>, BindError> {
    let slot_end = slot_start.saturating_add(32);
    match field {
        CommandField::Pools => {
            let rel_offset = out.len().saturating_sub(tuple_start);
            if let Some(slot) = out.get_mut(slot_start..slot_end) {
                slot.copy_from_slice(&U256::from(rel_offset).to_be_bytes::<32>());
            }
            match ty {
                DynSolType::Bytes => {
                    let Some(tpl) = packed_path else {
                        return Err(BindError::InvalidBound {
                            field: "per_leg.packed_path",
                        });
                    };
                    let len_slot_start = out.len();
                    out.extend_from_slice(&[0_u8; 32]);
                    let data_start = out.len();
                    if let Err(reason) = encode_packed_token_fee_path_into(
                        tpl,
                        leg,
                        pools,
                        chain,
                        answered,
                        swap_path_pool_ids,
                        pool_hop_cache,
                        out,
                    ) {
                        return Ok(Err((DiagCode::E6001, reason)));
                    }
                    let raw_len = out.len().saturating_sub(data_start);
                    if let Some(slot) = out.get_mut(len_slot_start..data_start) {
                        slot.copy_from_slice(&U256::from(raw_len).to_be_bytes::<32>());
                    }
                    push_abi_pad_to_32(out, raw_len);
                }
                DynSolType::Array(_) => {
                    out.extend_from_slice(&U256::from(pools.len()).to_be_bytes::<32>());
                    for &pool in pools {
                        push_abi_addr(out, pool);
                    }
                }
                _ => {
                    return Err(BindError::InvalidBound {
                        field: "per_leg.pools",
                    });
                }
            }
        }
        CommandField::TokenIn => {
            let addr = asset_address(leg.token_in).unwrap_or(Address::ZERO);
            if let Some(slot) = out.get_mut(slot_start.saturating_add(12)..slot_end) {
                slot.copy_from_slice(addr.as_slice());
            }
        }
        CommandField::Asset => {
            let addr = asset_address(leg.token_out).unwrap_or(Address::ZERO);
            if let Some(slot) = out.get_mut(slot_start.saturating_add(12)..slot_end) {
                slot.copy_from_slice(addr.as_slice());
            }
        }
        CommandField::Amount | CommandField::AmountSpend => {
            if let Some(slot) = out.get_mut(slot_start..slot_end) {
                slot.copy_from_slice(&leg.amount_in.to_be_bytes::<32>());
            }
        }
        CommandField::MinOut | CommandField::MinBalance => {
            if let Some(slot) = out.get_mut(slot_start..slot_end) {
                slot.copy_from_slice(&leg.min_out.to_be_bytes::<32>());
            }
        }
        CommandField::Recipient | CommandField::Owner => {
            if let Some(slot) = out.get_mut(slot_start.saturating_add(12)..slot_end) {
                slot.copy_from_slice(holder.as_slice());
            }
        }
        CommandField::PayerIsUser => {
            if let Some(byte) = out.get_mut(slot_end.saturating_sub(1)) {
                *byte = 1;
            }
        }
    }
    Ok(Ok(()))
}

#[expect(
    clippy::too_many_arguments,
    reason = "single-buffer direct ABI encoder for standard per-leg swap tuples (including fused deadline wrapper)"
)]
fn encode_per_leg_direct(
    per_leg: &PerLegSpec,
    layout: TupleLayout,
    types: &[DynSolType],
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    pools: &[Address],
    holder: Address,
    deadline: u64,
    chain: Chain,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    pool_hop_cache: &mut PoolHopTable,
    out: &mut BytesMut,
) -> Result<Result<Bytes, (DiagCode, String)>, BindError> {
    let has_dynamic = types
        .iter()
        .any(|ty| matches!(ty, DynSolType::Bytes | DynSolType::Array(_)));
    let wrapper_prefix = if per_leg.deadline_wrapper.is_some() {
        164_usize
    } else {
        0_usize
    };
    let outer_offset_word = if layout == TupleLayout::SingleNested && has_dynamic {
        32_usize
    } else {
        0_usize
    };
    let head_bytes = types.len().saturating_mul(32);
    let est_tail = if has_dynamic {
        64_usize.saturating_add(pools.len().saturating_mul(32))
    } else {
        0_usize
    };
    out.clear();
    out.reserve(
        wrapper_prefix
            .saturating_add(4)
            .saturating_add(outer_offset_word)
            .saturating_add(head_bytes)
            .saturating_add(est_tail)
            .saturating_add(32),
    );

    if let Some(wrapper_sel) = per_leg.deadline_wrapper {
        out.extend_from_slice(&wrapper_sel);
        out.extend_from_slice(&U256::from(deadline).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(64_u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(1_u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
        out.extend_from_slice(&[0_u8; 32]); // inner_len backfilled below
    }

    let inner_call_start = out.len();
    out.extend_from_slice(&per_leg.selector);
    if outer_offset_word > 0 {
        out.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
    }

    let tuple_start = out.len();
    out.resize(tuple_start.saturating_add(head_bytes), 0);

    for (idx, (ty, &field)) in types.iter().zip(&per_leg.fields).enumerate() {
        let slot_start = tuple_start.saturating_add(idx.saturating_mul(32));
        if let Err(block_err) = write_direct_per_leg_field(
            ty,
            field,
            tuple_start,
            slot_start,
            packed_path,
            leg,
            pools,
            holder,
            chain,
            answered,
            swap_path_pool_ids,
            pool_hop_cache,
            out,
        )? {
            out.clear();
            return Ok(Err(block_err));
        }
    }

    if per_leg.deadline_wrapper.is_some() {
        let inner_len = out.len().saturating_sub(inner_call_start);
        let len_word_start = inner_call_start.saturating_sub(32);
        if let Some(slot) = out.get_mut(len_word_start..inner_call_start) {
            slot.copy_from_slice(&U256::from(inner_len).to_be_bytes::<32>());
        }
        push_abi_pad_to_32(out, inner_len);
    }

    Ok(Ok(Bytes::from(out.split().freeze())))
}

#[expect(
    clippy::too_many_arguments,
    reason = "encodes one per-leg pool swap call using a pre-parsed group DynSolType"
)]
fn encode_per_leg_pool_calldata(
    per_leg: &PerLegSpec,
    parsed_spec: Option<(TupleLayout, bool)>,
    elem_types: &[DynSolType],
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    pools: &[Address],
    holder: Address,
    deadline: u64,
    chain: Chain,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    pool_hop_cache: &mut PoolHopTable,
    cd_slab: &mut BytesMut,
) -> Result<Result<Bytes, (DiagCode, String)>, BindError> {
    let Some((layout, is_direct)) = parsed_spec else {
        return Ok(Ok(per_leg.deadline_wrapper.map_or_else(
            || Bytes::copy_from_slice(&per_leg.selector),
            |wrapper_sel| wrap_with_deadline(wrapper_sel, deadline, &per_leg.selector),
        )));
    };
    if is_direct {
        return encode_per_leg_direct(
            per_leg,
            layout,
            elem_types,
            packed_path,
            leg,
            pools,
            holder,
            deadline,
            chain,
            answered,
            swap_path_pool_ids,
            pool_hop_cache,
            cd_slab,
        );
    }

    let vals = match encode_per_leg_fields(
        elem_types,
        &per_leg.fields,
        packed_path,
        leg,
        pools,
        holder,
        chain,
        answered,
        swap_path_pool_ids,
        pool_hop_cache,
    )? {
        Ok(v) => v,
        Err(block_err) => return Ok(Err(block_err)),
    };
    let encoded_args = match layout {
        TupleLayout::SingleNested => {
            DynSolValue::Tuple(vec![DynSolValue::Tuple(vals)]).abi_encode_params()
        }
        TupleLayout::Flat => DynSolValue::Tuple(vals).abi_encode_params(),
    };

    let mut inner = Vec::with_capacity(4_usize.saturating_add(encoded_args.len()));
    inner.extend_from_slice(&per_leg.selector);
    inner.extend_from_slice(&encoded_args);
    Ok(Ok(match per_leg.deadline_wrapper {
        Some(wrapper_sel) => wrap_with_deadline(wrapper_sel, deadline, &inner),
        None => Bytes::from(inner),
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "encodes per-leg call fields including declarative packed swap paths"
)]
fn encode_per_leg_fields(
    types: &[DynSolType],
    fields: &[CommandField],
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    pools: &[Address],
    holder: Address,
    chain: Chain,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    pool_hop_cache: &mut PoolHopTable,
) -> Result<Result<Vec<DynSolValue>, (DiagCode, String)>, BindError> {
    if types.len() != fields.len() {
        return Err(BindError::InvalidBound {
            field: "per_leg.fields",
        });
    }
    let mut vals = Vec::with_capacity(fields.len());
    for (ty, &field) in types.iter().zip(fields) {
        let val = match field {
            CommandField::Pools => match ty {
                DynSolType::Bytes => {
                    let Some(tpl) = packed_path else {
                        return Err(BindError::InvalidBound {
                            field: "per_leg.packed_path",
                        });
                    };
                    let mut path = BytesMut::with_capacity(
                        20_usize.saturating_add(pools.len().saturating_mul(23)),
                    );
                    match encode_packed_token_fee_path_into(
                        tpl,
                        leg,
                        pools,
                        chain,
                        answered,
                        swap_path_pool_ids,
                        pool_hop_cache,
                        &mut path,
                    ) {
                        Ok(()) => DynSolValue::Bytes(path.to_vec()),
                        Err(reason) => return Ok(Err((DiagCode::E6001, reason))),
                    }
                }
                DynSolType::Array(_) => {
                    DynSolValue::Array(pools.iter().copied().map(DynSolValue::Address).collect())
                }
                _ => {
                    return Err(BindError::InvalidBound {
                        field: "per_leg.pools",
                    });
                }
            },
            CommandField::TokenIn => {
                let addr = asset_address(leg.token_in).unwrap_or(Address::ZERO);
                DynSolValue::Address(addr)
            }
            CommandField::Asset => {
                let addr = asset_address(leg.token_out).unwrap_or(Address::ZERO);
                DynSolValue::Address(addr)
            }
            CommandField::Amount | CommandField::AmountSpend => {
                DynSolValue::Uint(leg.amount_in, 256)
            }
            CommandField::MinOut | CommandField::MinBalance => DynSolValue::Uint(leg.min_out, 256),
            CommandField::Recipient | CommandField::Owner => DynSolValue::Address(holder),
            CommandField::PayerIsUser => DynSolValue::Bool(true),
        };
        vals.push(val);
    }
    Ok(Ok(vals))
}

/// Appends a packed multi-hop swap path (`token_in[20] || u24_be(fee_0)[3] || token_1[20] || ...
/// || u24_be(fee_{n-1})[3] || token_out[20]`, length `20 + 23 * N`) from pinned per-pool
/// `token0`/`token1`/`fee` view reads into `out`, reusing decoded per-pool hops across legs.
#[expect(
    clippy::too_many_arguments,
    reason = "encodes packed swap path reusing precomputed pool ReadCallIds and hop cache"
)]
fn encode_packed_token_fee_path_into(
    tpl: &PackedPathTemplate,
    leg: &SwapLegSpec,
    pools: &[Address],
    chain: Chain,
    answered: &AnsweredTable,
    swap_path_pool_ids: &PoolIdTable,
    pool_hop_cache: &mut PoolHopTable,
    out: &mut BytesMut,
) -> Result<(), String> {
    if pools.is_empty() {
        return Err(String::from("packed swap path requires at least one pool"));
    }
    let Some(token_in) = asset_address(leg.token_in) else {
        return Err(String::from(
            "packed swap path requires an ERC-20 token_in address",
        ));
    };
    let Some(token_out) = asset_address(leg.token_out) else {
        return Err(String::from(
            "packed swap path requires an ERC-20 token_out address",
        ));
    };

    out.extend_from_slice(token_in.as_slice());
    let mut cur = token_in;

    for &pool_addr in pools {
        let lookup_ids = || {
            swap_path_pool_ids
                .get(&(
                    chain,
                    (
                        pool_addr,
                        tpl.token0_selector,
                        tpl.token1_selector,
                        tpl.fee_selector,
                    ),
                ))
                .copied()
        };
        let entry = pool_hop_cache.entry(pool_addr).or_insert_with(|| {
            let tokens = decode_pool_tokens(chain, pool_addr, tpl, lookup_ids(), answered);
            CachedPoolHop { tokens, fee: None }
        });
        let (token0, token1) = match &entry.tokens {
            Ok(pair) => *pair,
            Err(msg) => return Err(String::from(msg.as_str())),
        };
        let next = if token0 == cur {
            token1
        } else if token1 == cur {
            token0
        } else {
            return Err(format!(
                "pool {pool_addr} tokens ({token0}, {token1}) do not contain hop input {cur}"
            ));
        };
        let fee_res = entry.fee.get_or_insert_with(|| {
            let fee_u24 = decode_pool_u24_read(
                chain,
                pool_addr,
                tpl.fee_selector,
                lookup_ids().map(|ids| ids[2]),
                &tpl.fee_output,
                answered,
            )?;
            let [hi, b1, b2, b3] = fee_u24.to_be_bytes();
            if hi != 0 {
                return Err(format!("pool {pool_addr} fee {fee_u24} exceeds uint24"));
            }
            Ok([b1, b2, b3])
        });
        let fee_be3 = match fee_res {
            Ok(bytes) => *bytes,
            Err(msg) => return Err(String::from(msg.as_str())),
        };
        out.extend_from_slice(&fee_be3);
        out.extend_from_slice(next.as_slice());
        cur = next;
    }

    if cur != token_out {
        return Err(format!(
            "packed swap path terminated at {cur}, expected token_out {token_out}"
        ));
    }
    Ok(())
}

fn decode_pool_tokens(
    chain: Chain,
    pool_addr: Address,
    tpl: &PackedPathTemplate,
    cached_ids: Option<[ReadCallId; 3]>,
    answered: &AnsweredTable,
) -> Result<(Address, Address), String> {
    let [id0, id1] = cached_ids.map_or([None, None], |[a, b, _]| [Some(a), Some(b)]);
    let token0 = decode_pool_address_read(chain, pool_addr, tpl.token0_selector, id0, answered)?;
    let token1 = decode_pool_address_read(chain, pool_addr, tpl.token1_selector, id1, answered)?;
    if token0 == token1 || token0.is_zero() || token1.is_zero() {
        return Err(format!(
            "pool {pool_addr} returned invalid token pair ({token0}, {token1})"
        ));
    }
    Ok((token0, token1))
}

fn decode_canonical_address_word(bytes: &[u8]) -> Option<Address> {
    let word: &[u8; 32] = bytes.try_into().ok()?;
    let (pad, addr_bytes) = word.split_at(12);
    pad.iter()
        .all(|&b| b == 0)
        .then(|| Address::from_slice(addr_bytes))
}

fn decode_canonical_uint_word(bytes: &[u8], bits: u16) -> Option<U256> {
    let word: &[u8; 32] = bytes.try_into().ok()?;
    let byte_len =
        (bits > 0 && bits <= 256 && bits.is_multiple_of(8)).then_some(usize::from(bits >> 3))?;
    word.get(..32_usize.saturating_sub(byte_len))?
        .iter()
        .all(|&b| b == 0)
        .then(|| U256::from_be_bytes(*word))
}

fn decode_pool_address_read(
    chain: Chain,
    pool_addr: Address,
    selector: [u8; 4],
    cached_id: Option<ReadCallId>,
    answered: &AnsweredTable,
) -> Result<Address, String> {
    let id = cached_id.unwrap_or_else(|| {
        ReadCallId::of(
            chain,
            &ReadKind::EthCall {
                target: pool_addr,
                calldata: Bytes::copy_from_slice(&selector),
            },
        )
    });
    let Some(ReadOutcome::Returned(bytes)) = answered.get(&id) else {
        return Err(format!("unavailable token read on pool {pool_addr}"));
    };
    decode_canonical_address_word(bytes.as_ref())
        .ok_or_else(|| format!("invalid ABI address return from pool {pool_addr}"))
}

fn decode_pool_u24_read(
    chain: Chain,
    pool_addr: Address,
    selector: [u8; 4],
    cached_id: Option<ReadCallId>,
    fee_output: &AbiShape,
    answered: &AnsweredTable,
) -> Result<u32, String> {
    let id = cached_id.unwrap_or_else(|| {
        ReadCallId::of(
            chain,
            &ReadKind::EthCall {
                target: pool_addr,
                calldata: Bytes::copy_from_slice(&selector),
            },
        )
    });
    let Some(ReadOutcome::Returned(bytes)) = answered.get(&id) else {
        return Err(format!("unavailable fee read on pool {pool_addr}"));
    };
    let val = if let AbiShape::Scalar(AbiScalar::Uint(bits)) = *fee_output {
        decode_canonical_uint_word(bytes.as_ref(), bits)
            .ok_or_else(|| format!("invalid ABI fee return from pool {pool_addr}"))?
    } else {
        let shape = AbiShape::Tuple(vec![(None, crate::provider::copy_abi_shape(fee_output))]);
        match decode_outputs(bytes.as_ref(), &shape) {
            Ok(AbiValue::Uint(v, _)) => v,
            _ => return Err(format!("invalid ABI fee return from pool {pool_addr}")),
        }
    };
    let fee =
        u32::try_from(val).map_err(|_| format!("pool {pool_addr} fee {val} exceeds uint24"))?;
    if fee > 0x00FF_FFFF {
        return Err(format!("pool {pool_addr} fee {fee} exceeds uint24"));
    }
    Ok(fee)
}

#[expect(
    clippy::too_many_arguments,
    reason = "builds mandatory bounds for a per-leg swap or wrap call"
)]
fn build_per_leg_bounds(
    per_leg: &PerLegSpec,
    bound_paths: PerLegBoundPaths<'_>,
    leg: &SwapLegSpec,
    holder: Address,
    deadline: u64,
    call_idx: u16,
    chain: Chain,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
) -> Result<Vec<DeclaredBound>, BindError> {
    let parse_path = |raw: Option<&str>| -> Result<Option<ArgPath>, BindError> {
        raw.map(|p| {
            ArgPath::new(p).map_err(|_| BindError::InvalidBound {
                field: "per_leg.bound",
            })
        })
        .transpose()
    };

    let mut bounds = Vec::with_capacity(4);
    let max_spent_by = if is_native_asset(leg.token_in) {
        BoundSource::TxValue
    } else if let Some(path) = parse_path(bound_paths.max_spent)? {
        BoundSource::Arg { path }
    } else if let Some(token_addr) = asset_address(leg.token_in)
        && let Some(&approval_call) =
            approval_call_indices.get(&(chain, token_addr, per_leg.target))
    {
        BoundSource::Allowance { approval_call }
    } else {
        BoundSource::None
    };
    bounds.push(DeclaredBound {
        call: call_idx,
        kind: BoundKind::MaxSpent {
            asset: leg.token_in,
            amount: leg.amount_in,
        },
        by: max_spent_by,
    });

    let yield_class = match leg.kind {
        LegKind::WrapNative => YieldClass::ProtocolRate,
        LegKind::Pool { .. } => YieldClass::Market,
    };
    let min_received_by = parse_path(bound_paths.min_received)?
        .map_or(BoundSource::None, |path| BoundSource::Arg { path });
    bounds.push(DeclaredBound {
        call: call_idx,
        kind: BoundKind::MinReceived {
            asset: leg.token_out,
            amount: leg.min_out,
            class: yield_class,
        },
        by: min_received_by,
    });

    if let Some(path) = parse_path(bound_paths.deadline)? {
        bounds.push(DeclaredBound {
            call: call_idx,
            kind: BoundKind::Deadline { unix: deadline },
            by: BoundSource::Arg { path },
        });
    } else if per_leg.deadline_wrapper.is_some() {
        let path = ArgPath::new("deadline").map_err(|_| BindError::InvalidBound {
            field: "per_leg.deadline",
        })?;
        bounds.push(DeclaredBound {
            call: call_idx,
            kind: BoundKind::Deadline { unix: deadline },
            by: BoundSource::Arg { path },
        });
    }

    if matches!(leg.kind, LegKind::Pool { .. }) {
        let recip_by = parse_path(bound_paths.recipient)?
            .map_or(BoundSource::None, |path| BoundSource::Arg { path });
        bounds.push(DeclaredBound {
            call: call_idx,
            kind: BoundKind::Recipient { address: holder },
            by: recip_by,
        });
    }

    Ok(bounds)
}

fn copy_swap_leg(leg: &SwapLegSpec) -> Result<SwapLegSpec, BindError> {
    let kind = match &leg.kind {
        LegKind::Pool { pool_kind, pools } => {
            let mut copied_pools = Vec::with_capacity(pools.len());
            copied_pools.extend_from_slice(pools);
            let slug =
                PoolKindSlug::new(pool_kind.as_str()).map_err(|_| BindError::InvalidBound {
                    field: "swap_leg.pool_kind",
                })?;
            LegKind::Pool {
                pool_kind: slug,
                pools: copied_pools,
            }
        }
        LegKind::WrapNative => LegKind::WrapNative,
    };
    Ok(SwapLegSpec {
        kind,
        token_in: leg.token_in,
        token_out: leg.token_out,
        amount_in: leg.amount_in,
        min_out: leg.min_out,
    })
}

fn copy_checks(checks: &[BalanceCheckSpec]) -> Vec<BalanceCheckSpec> {
    let mut out = Vec::with_capacity(checks.len());
    out.extend_from_slice(checks);
    out
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, address};
    use hpm_execution_ir::model::{ChainObservation, ChainRulesProbe};

    use super::*;

    #[test]
    fn binding_index_matches_last_duplicate_and_preserves_unknown_indices() {
        use hpm_execution_ir::model::{IntentStatus, TransferIntent};

        let make_intent = |index, amount: u64| Intent {
            index: IntentIndex(index),
            kind: IntentKind::Transfer(TransferIntent {
                recipient: String::from("recipient"),
                to: Address::repeat_byte(0x21),
                asset: AssetId::erc20(Chain::Base, Address::repeat_byte(0x22)),
                amount: U256::from(amount),
            }),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        };
        for ids in [
            vec![],
            vec![0, 1, 2],
            vec![1, 0],
            vec![0, 1, 0],
            vec![0, u32::MAX],
        ] {
            let intents: Vec<_> = ids
                .into_iter()
                .enumerate()
                .map(|(pos, id)| make_intent(id, u64::try_from(pos).expect("small fixture")))
                .collect();
            let lookup = IntentLookup::new(&intents);
            let reference: HashMap<_, _> = intents
                .iter()
                .map(|intent| (intent.index, intent))
                .collect();
            for idx in [0, 1, 2, 3, u32::MAX] {
                let index = IntentIndex(idx);
                assert_eq!(lookup.get(index), reference.get(&index).copied());
            }
        }
    }

    #[test]
    fn deadline_wrapper_direct_encoding_matches_dyn_sol_value() {
        let sel = [0x5a, 0xe4, 0x01, 0xdc];
        for inner_len in [0_usize, 1, 4, 31, 32, 33, 64, 196] {
            let inner: Vec<u8> = (0..inner_len)
                .map(|i| u8::try_from(i.checked_rem(251).unwrap_or(0)).expect("u8"))
                .collect();
            let deadline = 1_800_000_000_u64;

            let expected = {
                let encoded = DynSolValue::Tuple(vec![
                    DynSolValue::Uint(U256::from(deadline), 256),
                    DynSolValue::Array(vec![DynSolValue::Bytes(inner.clone())]),
                ])
                .abi_encode_params();
                let mut out = Vec::with_capacity(4_usize.saturating_add(encoded.len()));
                out.extend_from_slice(&sel);
                out.extend_from_slice(&encoded);
                Bytes::from(out)
            };

            let padded = inner.len().div_ceil(32).saturating_mul(32);
            let mut direct = Vec::with_capacity(4_usize.saturating_add(160).saturating_add(padded));
            direct.extend_from_slice(&sel);
            direct.extend_from_slice(&U256::from(deadline).to_be_bytes::<32>());
            direct.extend_from_slice(&U256::from(64_u64).to_be_bytes::<32>());
            direct.extend_from_slice(&U256::from(1_u64).to_be_bytes::<32>());
            direct.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
            direct.extend_from_slice(&U256::from(inner.len()).to_be_bytes::<32>());
            direct.extend_from_slice(&inner);
            let pad = padded.saturating_sub(inner.len());
            if pad > 0 {
                let zeros = [0_u8; 32];
                if let Some(slice) = zeros.get(..pad) {
                    direct.extend_from_slice(slice);
                }
            }
            assert_eq!(Bytes::from(direct), expected, "inner_len={inner_len}");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "parity test builds >16 verified pins across active and stale blocks"
    )]
    fn finish_index_pin_lookup_matches_strongest_verified_code_over_20_pins() {
        let base_block = BlockRef {
            chain: Chain::Base,
            number: 25_000_000,
            hash: B256::repeat_byte(0x42),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_750_000_000,
        };
        let stale_block = BlockRef {
            number: 24_999_999,
            hash: B256::repeat_byte(0x41),
            ..base_block
        };
        let mut obs_code = BTreeMap::new();
        let mut verified_pins = BTreeMap::new();
        let mut addrs = Vec::new();
        for i in 0_u8..24 {
            let addr = Address::from([i; 20]);
            addrs.push(addr);
            verified_pins.insert(
                VerifiedPinKey::new(&base_block, addr, PinRequirement::Observed),
                CodeIdentity::Observed(B256::repeat_byte(i)),
            );
            if i.is_multiple_of(3) {
                verified_pins.insert(
                    VerifiedPinKey::new(
                        &base_block,
                        addr,
                        PinRequirement::Manifest(format!("m_{i}")),
                    ),
                    CodeIdentity::Manifest {
                        id: format!("m_{i}"),
                        codehash: B256::repeat_byte(i),
                        proxy: None,
                    },
                );
            }
            if i.is_multiple_of(5) {
                // Stale block stronger pin must be ignored by both index and range query.
                verified_pins.insert(
                    VerifiedPinKey::new(
                        &stale_block,
                        addr,
                        PinRequirement::Manifest(format!("stale_{i}")),
                    ),
                    CodeIdentity::Manifest {
                        id: format!("stale_{i}"),
                        codehash: B256::repeat_byte(0xff),
                        proxy: None,
                    },
                );
            }
            if i == 7 {
                obs_code.insert(
                    addr,
                    CodeIdentity::Manifest {
                        id: String::from("obs_stronger"),
                        codehash: B256::repeat_byte(0x77),
                        proxy: None,
                    },
                );
            }
        }
        let obs = ObservedState {
            chains: BTreeMap::from([(
                Chain::Base,
                ChainObservation {
                    block: base_block,
                    base_fee_per_gas: 1,
                    priority_fee_per_gas: 1,
                    accounts: BTreeMap::new(),
                    balances: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                    nft_approvals: BTreeMap::new(),
                    code: obs_code,
                    resources: BTreeMap::new(),
                    prices: BTreeMap::new(),
                    nft_custody: BTreeMap::new(),
                    outflows: BTreeMap::new(),
                    chain_rules: ChainRulesProbe::default(),
                },
            )]),
        };
        let set = IntentSet {
            intents: Vec::new(),
            buckets: Vec::new(),
            spend_ceilings: BTreeMap::new(),
        };
        let round = RoundPlan {
            order: Vec::new(),
            swap_groups: Vec::new(),
            bucket_amounts: BTreeMap::new(),
            coupled_increase: BTreeMap::new(),
        };
        let binder = CallBinder {
            obs: &obs,
            intent_map: IntentLookup::new(&set.intents),
            round: &round,
            deadline: 0,
            max_slippage_bps: Bps::ZERO,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
            init_error: None,
            ordered_chains: SmallVec::from_slice(&[Chain::Base]),
            transitions: BTreeMap::new(),
            transitions_by_chain: BTreeMap::new(),
            quote_active_by_chain: BTreeMap::new(),
            awaiting_pin_quotes: BTreeMap::new(),
            swap_groups: Vec::new(),
            swap_group_of_intent: IntentSlotTable::default(),
            answered: AnsweredTable::default(),
            answered_pins: BTreeMap::new(),
            swap_path_pool_ids: PoolIdTable::default(),
            verified_pins,
            failed_pins: BTreeSet::new(),
            pending_pin_reads: BTreeMap::new(),
            evaluated_preconditions: None,
            swap_paths_chain_pos: 0,
            phase: BindPhase::Done,
            in_flight: None,
        };
        let indexed = binder.build_finish_index();
        assert!(
            indexed.strongest_pins.is_some(),
            "expected HashMap pin index above 16 pins"
        );
        let unindexed = FinishIndex {
            transition_approval_chains: None,
            swap_spender_chains: None,
            strongest_pins: None,
        };
        addrs.push(address!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"));
        for addr in addrs {
            assert_eq!(
                binder.lookup_pin_list(Chain::Base, addr, &indexed),
                binder.lookup_pin_list(Chain::Base, addr, &unindexed),
                "indexed vs unindexed pin parity for {addr}"
            );
        }
    }

    #[test]
    fn canonical_word_decoders_match_decode_outputs_strictly() {
        let addr_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Address))]);
        let u24_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Uint(24)))]);
        let u256_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Uint(256)))]);

        let mut clean_addr = [0_u8; 32];
        clean_addr[12..32]
            .copy_from_slice(address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").as_slice());
        let mut dirty_addr = clean_addr;
        dirty_addr[0] = 1;

        let mut clean_u24 = [0_u8; 32];
        clean_u24[30] = 0x0b;
        clean_u24[31] = 0xb8; // 3000
        let mut dirty_u24 = clean_u24;
        dirty_u24[28] = 1; // exceeds 24 bits

        let cases: &[&[u8]] = &[
            &[],
            &[0_u8; 31],
            &[0_u8; 33],
            &clean_addr,
            &dirty_addr,
            &clean_u24,
            &dirty_u24,
            &[0xff_u8; 32],
        ];
        for bytes in cases {
            let ref_addr = match decode_outputs(bytes, &addr_shape) {
                Ok(AbiValue::Address(a)) => Some(a),
                _ => None,
            };
            assert_eq!(decode_canonical_address_word(bytes), ref_addr);

            let ref_u24 = match decode_outputs(bytes, &u24_shape) {
                Ok(AbiValue::Uint(v, _)) => Some(v),
                _ => None,
            };
            assert_eq!(decode_canonical_uint_word(bytes, 24), ref_u24);

            let ref_u256 = match decode_outputs(bytes, &u256_shape) {
                Ok(AbiValue::Uint(v, _)) => Some(v),
                _ => None,
            };
            assert_eq!(decode_canonical_uint_word(bytes, 256), ref_u256);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies direct per-leg ABI encoder parity across nested, flat, dynamic, static, and wrapped layouts"
    )]
    fn direct_per_leg_encoder_matches_dyn_sol_value_byte_for_byte() {
        type DirectConfig<'a> = (&'a str, &'a [CommandField], Option<[u8; 4]>);

        let tok_a = address!("0x1111111111111111111111111111111111111111");
        let tok_b = address!("0x2222222222222222222222222222222222222222");
        let tok_c = address!("0x3333333333333333333333333333333333333333");
        let hop_a = address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let hop_b = address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let holder = address!("0x4444444444444444444444444444444444444444");
        let tpl = PackedPathTemplate {
            token0_selector: [0x0d, 0xfe, 0x16, 0x81],
            token1_selector: [0xd2, 0x12, 0x20, 0xa7],
            fee_selector: [0xdd, 0xca, 0x3f, 0x43],
            fee_output: AbiShape::Scalar(AbiScalar::Uint(24)),
        };

        let mut answered = BTreeMap::new();
        let insert_addr = |map: &mut BTreeMap<ReadCallId, ReadOutcome>,
                           pool: Address,
                           sel: [u8; 4],
                           val: Address| {
            let mut word = [0_u8; 32];
            word[12..32].copy_from_slice(val.as_slice());
            let id = ReadCallId::of(
                Chain::Base,
                &ReadKind::EthCall {
                    target: pool,
                    calldata: Bytes::copy_from_slice(&sel),
                },
            );
            map.insert(id, ReadOutcome::Returned(Bytes::copy_from_slice(&word)));
        };
        let insert_u24 = |map: &mut BTreeMap<ReadCallId, ReadOutcome>,
                          pool: Address,
                          sel: [u8; 4],
                          fee: u32| {
            let id = ReadCallId::of(
                Chain::Base,
                &ReadKind::EthCall {
                    target: pool,
                    calldata: Bytes::copy_from_slice(&sel),
                },
            );
            map.insert(
                id,
                ReadOutcome::Returned(Bytes::copy_from_slice(&U256::from(fee).to_be_bytes::<32>())),
            );
        };
        insert_addr(&mut answered, hop_a, tpl.token0_selector, tok_a);
        insert_addr(&mut answered, hop_a, tpl.token1_selector, tok_b);
        insert_u24(&mut answered, hop_a, tpl.fee_selector, 500);
        insert_addr(&mut answered, hop_b, tpl.token0_selector, tok_b);
        insert_addr(&mut answered, hop_b, tpl.token1_selector, tok_c);
        insert_u24(&mut answered, hop_b, tpl.fee_selector, 3000);

        let pools = vec![hop_a, hop_b];
        let leg = SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: PoolKindSlug::new("uni_v3").expect("slug"),
                pools: pools.clone(),
            },
            token_in: AssetId::erc20(Chain::Base, tok_a),
            token_out: AssetId::erc20(Chain::Base, tok_c),
            amount_in: U256::from(1_234_567_u64),
            min_out: U256::from(987_654_u64),
        };
        let deadline = 1_760_000_000_u64;

        let configs: &[DirectConfig<'_>] = &[
            (
                "((bytes,address,uint256,uint256))",
                &[
                    CommandField::Pools,
                    CommandField::Recipient,
                    CommandField::Amount,
                    CommandField::MinOut,
                ],
                Some([0x5a, 0xe4, 0x01, 0xdc]),
            ),
            (
                "((bytes,address,uint256,uint256))",
                &[
                    CommandField::Pools,
                    CommandField::Recipient,
                    CommandField::Amount,
                    CommandField::MinOut,
                ],
                None,
            ),
            (
                "((address,address,uint256,uint256,address,bool))",
                &[
                    CommandField::TokenIn,
                    CommandField::Asset,
                    CommandField::Amount,
                    CommandField::MinOut,
                    CommandField::Recipient,
                    CommandField::PayerIsUser,
                ],
                None,
            ),
            (
                "(address[],address,uint256,uint256)",
                &[
                    CommandField::Pools,
                    CommandField::Owner,
                    CommandField::AmountSpend,
                    CommandField::MinBalance,
                ],
                Some([0x5a, 0xe4, 0x01, 0xdc]),
            ),
        ];

        for (input, fields, wrapper) in configs {
            let per_leg = PerLegSpec {
                target: address!("0x9999999999999999999999999999999999999999"),
                selector: [0xb8, 0x58, 0x18, 0x3f],
                input: String::from(*input),
                fields: fields.to_vec(),
                deadline_wrapper: *wrapper,
            };
            let parsed = DynSolType::parse(&per_leg.input).expect("parse");
            assert!(matches!(parsed, DynSolType::Tuple(_)));
            let DynSolType::Tuple(outer) = &parsed else {
                return;
            };
            let (layout, elems) = match outer.as_slice() {
                [DynSolType::Tuple(inner)] => (TupleLayout::SingleNested, inner.as_slice()),
                other => (TupleLayout::Flat, other),
            };
            let mut ans_table = AnsweredTable::default();
            for (k, v) in &answered {
                ans_table.insert(*k, copy_read_outcome(v));
            }
            let empty_ids = PoolIdTable::default();
            let mut cache1 = PoolHopTable::default();
            let mut slab = BytesMut::new();
            let direct = encode_per_leg_direct(
                &per_leg,
                layout,
                elems,
                Some(&tpl),
                &leg,
                &pools,
                holder,
                deadline,
                Chain::Base,
                &ans_table,
                &empty_ids,
                &mut cache1,
                &mut slab,
            )
            .expect("bind ok")
            .expect("direct ok");

            let mut cache2 = PoolHopTable::default();
            let vals = encode_per_leg_fields(
                elems,
                &per_leg.fields,
                Some(&tpl),
                &leg,
                &pools,
                holder,
                Chain::Base,
                &ans_table,
                &empty_ids,
                &mut cache2,
            )
            .expect("bind ok")
            .expect("vals ok");
            let encoded_args = match layout {
                TupleLayout::SingleNested => {
                    DynSolValue::Tuple(vec![DynSolValue::Tuple(vals)]).abi_encode_params()
                }
                TupleLayout::Flat => DynSolValue::Tuple(vals).abi_encode_params(),
            };
            let mut ref_inner = Vec::with_capacity(4_usize.saturating_add(encoded_args.len()));
            ref_inner.extend_from_slice(&per_leg.selector);
            ref_inner.extend_from_slice(&encoded_args);
            let expected = wrapper.map_or_else(
                || Bytes::from(ref_inner.clone()),
                |w| wrap_with_deadline(w, deadline, &ref_inner),
            );
            assert_eq!(direct, expected, "parity mismatch for {input} {wrapper:?}");
        }
    }

    #[test]
    fn cached_pool_hop_preserves_hop_mismatch_before_fee_error_precedence() {
        let tok_a = address!("0x1111111111111111111111111111111111111111");
        let tok_b = address!("0x2222222222222222222222222222222222222222");
        let tok_c = address!("0x3333333333333333333333333333333333333333");
        let pool = address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let tpl = PackedPathTemplate {
            token0_selector: [0x0d, 0xfe, 0x16, 0x81],
            token1_selector: [0xd2, 0x12, 0x20, 0xa7],
            fee_selector: [0xdd, 0xca, 0x3f, 0x43],
            fee_output: AbiShape::Scalar(AbiScalar::Uint(24)),
        };
        let mut answered = BTreeMap::new();
        for (sel, addr) in [(tpl.token0_selector, tok_b), (tpl.token1_selector, tok_c)] {
            let mut word = [0_u8; 32];
            word[12..32].copy_from_slice(addr.as_slice());
            let id = ReadCallId::of(
                Chain::Base,
                &ReadKind::EthCall {
                    target: pool,
                    calldata: Bytes::copy_from_slice(&sel),
                },
            );
            answered.insert(id, ReadOutcome::Returned(Bytes::copy_from_slice(&word)));
        }
        // Intentionally omit fee read; hop mismatch (`tok_a` not in `(tok_b, tok_c)`) must fire first.
        let leg = SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: PoolKindSlug::new("uni_v3").expect("slug"),
                pools: vec![pool],
            },
            token_in: AssetId::erc20(Chain::Base, tok_a),
            token_out: AssetId::erc20(Chain::Base, tok_c),
            amount_in: U256::from(1_u64),
            min_out: U256::from(1_u64),
        };
        let mut ans_table = AnsweredTable::default();
        for (k, v) in answered {
            ans_table.insert(k, v);
        }
        let empty_ids = PoolIdTable::default();
        let mut cache = PoolHopTable::default();
        let mut out = BytesMut::new();
        let err = encode_packed_token_fee_path_into(
            &tpl,
            &leg,
            &[pool],
            Chain::Base,
            &ans_table,
            &empty_ids,
            &mut cache,
            &mut out,
        )
        .expect_err("must fail on hop mismatch");
        assert!(
            err.contains("do not contain hop input"),
            "unexpected error precedence: {err}"
        );
    }

    #[test]
    fn decode_quote_call_outcome_fast_matches_decode_call_outcome_on_edge_cases() {
        use alloy_json_abi::StateMutability;
        use hpm_domain::{FileId, SourceSpan};

        use crate::abi_shape::AbiFunction;
        use crate::recipe::RecipeType;

        let span = SourceSpan {
            file_id: FileId(0),
            start: 0,
            end: 0,
        };
        let mk_call = |outputs: AbiShape| TypedExpr {
            ty: RecipeType::Call(Box::new(RecipeType::Nothing)),
            span,
            node: Node::Call {
                function: Arc::new(AbiFunction {
                    name: String::from("q"),
                    selector: [0x11, 0x22, 0x33, 0x44],
                    inputs: AbiShape::Tuple(Vec::new()),
                    outputs,
                    mutability: StateMutability::View,
                }),
                args: Vec::new(),
            },
        };

        let shapes = [
            AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Uint(256)))]),
            AbiShape::Tuple(vec![(
                Some(String::from("fee")),
                AbiShape::Scalar(AbiScalar::Uint(24)),
            )]),
            AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Address))]),
            AbiShape::Scalar(AbiScalar::Uint(256)),
        ];

        let mut clean_u24 = [0_u8; 32];
        clean_u24[31] = 0x2a;
        let mut dirty_u24 = [0_u8; 32];
        dirty_u24[0] = 0x01;
        dirty_u24[31] = 0x2a;
        let mut clean_addr = [0_u8; 32];
        clean_addr[12..32]
            .copy_from_slice(address!("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd").as_slice());
        let mut dirty_addr = clean_addr;
        dirty_addr[0] = 0x01;

        let payloads: [Option<ReadOutcome>; 8] = [
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&clean_u24))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&dirty_u24))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&clean_addr))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&dirty_addr))),
            Some(ReadOutcome::Returned(Bytes::from_static(&[0_u8; 31]))),
            Some(ReadOutcome::Returned(Bytes::from_static(&[0_u8; 64]))),
            Some(ReadOutcome::Reverted(Bytes::new())),
            None,
        ];

        for shape in &shapes {
            let expr = mk_call(crate::provider::copy_abi_shape(shape));
            for outcome in &payloads {
                let fast = decode_quote_call_outcome_fast(outcome.as_ref(), &expr);
                let slow = decode_call_outcome(outcome.as_ref(), &expr);
                assert_eq!(
                    fast, slow,
                    "mismatch for shape={shape:?} outcome={outcome:?}"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end test compiles a real v2 provider, checks template pruning, and runs CallBinder"
    )]
    fn bind_template_prunes_unused_reads_attrs_vars_and_handles_attested_quotes() {
        use alloy_primitives::{b256, keccak256};
        use hpm_domain::{FileId, PolicyId, SourceFile};
        use hpm_execution_ir::model::{ChangeReason, TransitionRequest, WeightMap};
        use hpm_registry::ContractRegistry;
        use sha2::{Digest, Sha256};

        use crate::{
            CompileMode, CompileOptions, CompiledFile, ModuleResolutionPolicy, TransitionResolver,
            compile_any,
        };

        let holder = address!("0x1111111111111111111111111111111111111111");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let weth = address!("0x4200000000000000000000000000000000000006");
        let aave_pool = address!("0xA238Dd80C259a72e81d7e4664a9801593F98d1c5");
        let atoken_0 = address!("0x2222222222222222222222222222222222222221");
        let atoken_1 = address!("0x2222222222222222222222222222222222222222");

        let provider_src = String::from(
            r#"
protocol "test_bind_lazy" {
  display_name            = "Test Bind Lazy"
  version                 = "2.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  yield_kinds             = ["native_yield"]
  requires_fungible_input = true
}

contract "pool_base" {
  chain         = "base"
  address       = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"
  registry_ref  = "aave_v3_pool_base"
  verified_hash = "0xffcb26fbebbe09d9b0d8baef76a1fa218989be6c279b7acf9865d8fb6e0718ce"
}

deployment "pool" {
  base = contract.pool_base
}

interface "vault" {
  abi = "standards/ERC4626"
}

resource "att_pos" {
  identity = "derived"
  chains   = ["base"]
  fungible = true

  schema {
    asset  = { type = "asset", role = "identity" }
    pool   = { type = "pool_key", role = "identity" }
    range  = { type = "tick_range", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "reserve" {
      call = pool::getReserveData(self.asset)
    }
    read "shares" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::balanceOf(self.account)
    }
    read "assets" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::convertToAssets(read.shares)
    }
    present = read.shares > 0
    state {
      amount = read.assets
    }
  }

  import {
    owned = read.shares > 0
  }

  action "create" {
    quote "q0" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::previewDeposit(plan.amount)
    }
    quote "q1" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::previewMint(quote.q0)
    }
    vars {
      dead_var   = read.assets + 1
      live_floor = quote.q1
    }
    consumes      = [{ asset = self.asset, amount = plan.amount }]
    yields        = [{ asset = self.asset, amount = quote.q0, class = "protocol_rate", enforced = "exact_out", rate = "variable" }]
    reversibility = reversible()
    gas_hint      = 220000
    precondition "positive" {
      holds  = vars.live_floor > 0
      reason = "quoted shares must be positive"
    }
    call "mint" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::mint(vars.live_floor, self.account)
      bound "min_received" {
        asset  = self.asset
        amount = quote.q0
        by     = arg("shares")
      }
      bound "recipient" {
        address = self.account
        by      = arg("receiver")
      }
    }
  }
}
"#,
        );
        let pin = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(provider_src.as_bytes()))
        );
        let strategy_src = format!(
            r#"
workspace "bind_lazy" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}

account "holder" {{
  kind    = "eoa"
  address = "{holder}"
  chains  = ["base"]
}}

module "ab" {{
  source  = "test/bind_lazy"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc" {{
  chain    = "base"
  address  = "{usdc}"
  decimals = 6
  symbol   = "USDC"
}}

asset "weth" {{
  chain    = "base"
  address  = "{weth}"
  decimals = 18
  symbol   = "WETH"
}}

risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_bind_lazy"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

position "p0" {{
  type   = ab.att_pos
  chain  = "base"
  asset  = asset.usdc
  pool   = {{ token0 = asset.weth, token1 = asset.usdc, tick_spacing = 100 }}
  range  = {{ lower = -1000, upper = 1000 }}
  amount = units("1000", asset.usdc)
}}

position "p1" {{
  type   = ab.att_pos
  chain  = "base"
  asset  = asset.usdc
  pool   = {{ token0 = asset.weth, token1 = asset.usdc, tick_spacing = 100 }}
  range  = {{ lower = -2000, upper = 2000 }}
  amount = units("2000", asset.usdc)
}}
"#
        );

        let reg = ContractRegistry::load_from_dir(
            &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts"),
        )
        .expect("load contracts registry");
        let mut modules = BTreeMap::new();
        modules.insert(String::from("test/bind_lazy"), provider_src);
        let file = SourceFile::new(FileId(0), "bind_lazy.hcl", &strategy_src).expect("source");
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..CompileOptions::default()
        };
        let outcome = compile_any(&file, Some(&reg), &opts);
        assert!(
            !outcome.diagnostics.has_errors(),
            "compile errors: {:?}",
            outcome.diagnostics.diagnostics
        );
        assert!(
            matches!(outcome.file, Some(CompiledFile::V2(_))),
            "expected V2 strategy"
        );
        let Some(CompiledFile::V2(mut strategy)) = outcome.file else {
            return;
        };

        let wmap = WeightMap::new(vec![(
            address!("0x3333333333333333333333333333333333333333"),
            Bps::new(10_000).expect("bps"),
        )])
        .expect("weights");
        let alloc_key = AttrName::new("allocation").expect("attr");
        for res in strategy.desired.resources.values_mut() {
            res.attrs
                .insert(alloc_key.clone(), AttrValue::Weights(wmap.clone()));
        }

        let block = BlockRef {
            chain: Chain::Base,
            number: 25_000_000,
            hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: 1_750_000_000,
        };
        let reserve_hash = keccak256(b"getReserveData(address)");
        let mut reserve_calldata = Vec::with_capacity(36);
        reserve_calldata.extend_from_slice(reserve_hash.get(..4).expect("selector"));
        reserve_calldata.extend_from_slice(&[0_u8; 12]);
        reserve_calldata.extend_from_slice(usdc.as_slice());
        let reserve_call_id = ReadCallId::of(
            Chain::Base,
            &ReadKind::EthCall {
                target: aave_pool,
                calldata: Bytes::from(reserve_calldata),
            },
        );
        let mut code_map = BTreeMap::new();
        code_map.insert(
            aave_pool,
            CodeIdentity::Manifest {
                id: String::from("aave_v3_pool_base"),
                codehash: b256!(
                    "0xffcb26fbebbe09d9b0d8baef76a1fa218989be6c279b7acf9865d8fb6e0718ce"
                ),
                proxy: None,
            },
        );
        for tok in [atoken_0, atoken_1] {
            code_map.insert(
                tok,
                CodeIdentity::Attested {
                    by: reserve_call_id,
                },
            );
        }

        let mut resources_obs = BTreeMap::new();
        let mut reqs = Vec::new();
        let mut bucket_amounts = BTreeMap::new();
        for (idx, (name, atok)) in [("p0", atoken_0), ("p1", atoken_1)].into_iter().enumerate() {
            let mut reserve_fields = Vec::with_capacity(15);
            for slot in 0..15_usize {
                if slot == 8 {
                    reserve_fields
                        .push((Some(String::from("aTokenAddress")), AbiValue::Address(atok)));
                } else {
                    reserve_fields.push((None, AbiValue::Uint(U256::ZERO, 256)));
                }
            }
            let mut reads_map = BTreeMap::new();
            reads_map.insert(
                String::from("reserve"),
                ReadEntry::Single(Observed::Known(AbiValue::Tuple(reserve_fields))),
            );
            reads_map.insert(
                String::from("shares"),
                ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(100_u64), 256))),
            );
            reads_map.insert(
                String::from("assets"),
                ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(105_u64), 256))),
            );
            let addr = ResourceAddress::new(name, None).expect("addr");
            resources_obs.insert(
                addr.clone(),
                ResourceObservation {
                    present: Observed::Known(true),
                    attrs: BTreeMap::new(),
                    absorbs: None,
                    origin_assets: BTreeMap::new(),
                    discovered: None,
                    valuation: Vec::new(),
                    estimates: Vec::new(),
                    reads: ReadValues::from(reads_map),
                },
            );
            let bid = BucketId(B256::repeat_byte(
                u8::try_from(idx.saturating_add(1)).expect("u8"),
            ));
            bucket_amounts.insert(
                bid,
                U256::from(
                    1_000_u64.saturating_mul(u64::try_from(idx.saturating_add(1)).expect("u64")),
                ),
            );
            reqs.push(TransitionRequest {
                resource: addr,
                transition: TransitionKey::Create,
                reason: ChangeReason::Policy {
                    policy: PolicyId(B256::repeat_byte(7)),
                    leg: Some(0),
                },
                quantity: RequestQuantity::Bucket(bid),
            });
        }

        let obs = ObservedState {
            chains: BTreeMap::from([(
                Chain::Base,
                ChainObservation {
                    block,
                    base_fee_per_gas: 1,
                    priority_fee_per_gas: 1,
                    accounts: BTreeMap::new(),
                    balances: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                    nft_approvals: BTreeMap::new(),
                    code: code_map,
                    resources: resources_obs,
                    prices: BTreeMap::new(),
                    nft_custody: BTreeMap::new(),
                    outflows: BTreeMap::new(),
                    chain_rules: ChainRulesProbe::default(),
                },
            )]),
        };

        let mut resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_800_000_000);
        while let Some(batch) = resolver.next_batch() {
            let results = batch
                .calls
                .iter()
                .map(|call| ReadResult {
                    id: call.id,
                    outcome: ReadOutcome::Returned(Bytes::copy_from_slice(
                        &U256::from(500_u64).to_be_bytes::<32>(),
                    )),
                })
                .collect();
            resolver.ingest(results).expect("resolve ingest");
        }
        let resolved_list = resolver.finish();
        let mut intents = Vec::with_capacity(resolved_list.len());
        let mut order = Vec::with_capacity(resolved_list.len());
        for (i, item) in resolved_list.into_iter().enumerate() {
            let idx = IntentIndex(u32::try_from(i).expect("u32"));
            intents.push(Intent {
                index: idx,
                kind: IntentKind::Transition(Box::new(item.expect("resolved transition"))),
                status: hpm_execution_ir::model::IntentStatus::Executable,
                inputs: Vec::new(),
            });
            order.push(idx);
        }
        let set = IntentSet {
            intents,
            buckets: Vec::new(),
            spend_ceilings: BTreeMap::new(),
        };
        let round = RoundPlan {
            order,
            swap_groups: Vec::new(),
            bucket_amounts,
            coupled_increase: BTreeMap::new(),
        };

        let mut binder = CallBinder::new(&strategy, &obs, &set, &round, 1_800_000_000);
        let t0 = binder.transitions.get(&IntentIndex(0)).expect("t0");
        let t1 = binder.transitions.get(&IntentIndex(1)).expect("t1");
        assert!(Arc::ptr_eq(&t0.template, &t1.template));
        assert!(matches!(
            &t0.template.read_plan,
            BindReadPlan::Selected(metas)
                if metas.len() == 1
                    && metas.first().is_some_and(|m| matches!(
                        m.cache_key,
                        BindReadCacheKeyKind::SingleAttr(_)
                    ))
        ));
        assert_eq!(t0.read_call_ids.len(), 1);
        assert_eq!(t0.read_call_ids.get("reserve"), Some(&reserve_call_id));
        assert_eq!(t1.read_call_ids.get("reserve"), Some(&reserve_call_id));
        assert!(!t0.attrs_map().contains_key("allocation"));
        assert!(!t0.attrs_map().contains_key("pool"));
        assert!(!t0.attrs_map().contains_key("range"));
        assert_eq!(t0.template.needed_var_indices.as_slice(), &[1]);

        let mut waves = 0_usize;
        while let Some(batch) = binder.next_batch() {
            waves = waves.saturating_add(1);
            let results = batch
                .calls
                .iter()
                .map(|call| ReadResult {
                    id: call.id,
                    outcome: ReadOutcome::Returned(Bytes::copy_from_slice(
                        &U256::from(777_u64).to_be_bytes::<32>(),
                    )),
                })
                .collect();
            binder.ingest(results).expect("ingest wave");
        }
        assert_eq!(waves, 2);
        let bound = binder.finish().expect("finish");
        assert_eq!(bound.blocked.len(), 0);
        assert_eq!(bound.calls.len(), 2);
        assert_eq!(bound.calls.first().map(|c| c.target), Some(atoken_0));
        assert_eq!(bound.calls.get(1).map(|c| c.target), Some(atoken_1));

        // Revert wave-1 q0 and verify wave-2 q1 propagates Unavailable without issuing a wave-2 batch.
        let mut binder_rev = CallBinder::new(&strategy, &obs, &set, &round, 1_800_000_000);
        let mut rev_waves = 0_usize;
        while let Some(batch) = binder_rev.next_batch() {
            rev_waves = rev_waves.saturating_add(1);
            let results = batch
                .calls
                .iter()
                .map(|call| ReadResult {
                    id: call.id,
                    outcome: ReadOutcome::Reverted(Bytes::new()),
                })
                .collect();
            binder_rev.ingest(results).expect("ingest reverted wave");
        }
        assert_eq!(rev_waves, 1);
        let bound_rev = binder_rev.finish().expect("finish reverted");
        assert_eq!(bound_rev.calls.len(), 0);
        assert_eq!(bound_rev.blocked.len(), 2);
        assert!(
            bound_rev
                .blocked
                .iter()
                .all(|(_, code, _)| *code == DiagCode::E6001)
        );
    }
}
