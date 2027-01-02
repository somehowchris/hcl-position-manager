//! Sans-IO transition resolver for schema-2.0.0 strategies (design §5.1 "Resolution").
//!
//! [`TransitionResolver`] takes pre-route [`TransitionRequest`]s from `hpm-flow`, runs any
//! action `quote` reads whose inputs are already known at the pinned block, and resolves each
//! transition's `consumes` (preserving bucket references and [`AmountSource`]), `yields`,
//! `approvals`, early `preconditions`, `gate`, `followed_by`, `completion`, `reversibility`,
//! and `gas_hint`.
//!
//! Zero I/O, zero `tokio`, zero `dyn`, zero `unsafe`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::Arc;

use alloy_primitives::{Address, Bytes, U256, keccak256};
use hpm_domain::{
    AssetId, BlockRef, Bps, CanonicalWriter, Chain, DiagCode, MandateV2, MetamorphicPolicy,
    ResourceAddress, UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, AmountSource, ApprovalSpec, AttrKind, AttrName, AttrValue,
    BucketId, ChangeReason, CodeIdentity, DesiredResource, Enforced, FlowAmount, FlowSpec,
    GateOutcome, IdBindingRule, Observed, ObservedAttr, ObservedState, PreconditionOutcome,
    RateKind, ReadBatch, ReadCall, ReadCallId, ReadEntry, ReadKind, ReadOutcome, ReadResult,
    ReadValues, ReceiptRules, RecipeHandle, RequestQuantity, ResolvedTransition,
    ResourceObservation, Reversibility, TransitionKey, TransitionRequest, YieldAsset, YieldClass,
    YieldRule, YieldSpec,
};
use smallvec::SmallVec;

use crate::contracts::ContractSource;
use crate::observe::{
    ActionScopeCtx, BOUND_ID_READ_KEY, ContractMaps, FastBytesBuildHasher, PinRequirement,
    PinStepOutcome, VerifiedPinKey, asset_address, attr_value_to_recipe, cached_contract_maps,
    call_output_shape, copy_attr_name, copy_pin_requirement, copy_resource_address,
    copy_transition_key, copy_type_ref, decode_call_outcome, enqueue_pin_reads_or_record,
    evaluate_pin_step, expr_all_nodes, expr_uses_plan_var, first_read_slot_name, holder_address,
    obs_code_satisfies_requirement, prepare_call_and_pin, prepare_provider_eth_call,
    provider_call_all_nodes, recipe_error_to_unavailable, record_verified_pin,
    unavailable_provider_call_quote_dep,
};

type FastHashMap<K, V> = HashMap<K, V, FastBytesBuildHasher>;
type FastHashSet<K> = HashSet<K, FastBytesBuildHasher>;
use crate::provider::{
    CallNamespace, CompiledProvider, CompiledResource, ProviderAction, ProviderCall, ProviderPin,
    YieldAssetForm, YieldEnforcementMode, copy_event,
};
use crate::recipe::builtins::BuiltinId;
use crate::recipe::eval::ReadMapRef;
use crate::recipe::{
    Coercion, Literal, MAX_COLLECTION, MapKey, Node, PlanValues, PlanVar, RecipeError, RecipeValue,
    Scope, Slot, TypedExpr, eval,
};
use crate::v2::CompiledStrategy;

/// Error returned by [`TransitionResolver`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed transition resolver error taxonomy"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// Strategy does not declare exactly one risk mandate (`E5050`).
    #[error("desired-state strategy must declare exactly one risk_mandate")]
    MissingMandate,
    /// Transition request targets an undeclared desired resource (`E2100`).
    #[error("unknown desired resource `{address}`")]
    UnknownResource {
        /// Requested resource address.
        address: ResourceAddress,
    },
    /// Resource references a provider type absent from the library (`E2100`).
    #[error("unknown resource type `{resource}` from `{module_source}`")]
    UnknownResourceType {
        /// Module source path.
        module_source: String,
        /// Resource name.
        resource: String,
    },
    /// Resource references an undeclared account (`E2102`).
    #[error("resource `{address}` references unknown account `{account}`")]
    MissingAccount {
        /// Resource address.
        address: ResourceAddress,
        /// Missing account label.
        account: String,
    },
    /// Provider resource does not declare the requested action (`E2100`).
    #[error("resource `{address}` declares no `{action:?}` action on {chain}")]
    UnknownAction {
        /// Resource address.
        address: ResourceAddress,
        /// Chain of the resource.
        chain: Chain,
        /// Requested transition key.
        action: TransitionKey,
    },
    /// Observed state lacks either the chain observation or the resource observation (`E6001`).
    #[error("missing observation for `{address}` on {chain}")]
    MissingObservation {
        /// Resource address.
        address: ResourceAddress,
        /// Chain of the resource.
        chain: Chain,
    },
    /// [`TransitionResolver::ingest`] called when no batch was in flight (`E6100`).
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
    /// Conflicting duplicate outcomes for the same [`ReadCallId`] (`E6100`).
    #[error("conflicting duplicate read results for {id}")]
    InconsistentReadResult {
        /// Conflicting read call id.
        id: ReadCallId,
    },
    /// [`TransitionResolver::finish`] called while quote batches remain (`E6001`).
    #[error("transition resolver still has pending quote batches")]
    Incomplete,
    /// Recipe evaluation failed while resolving the transition.
    #[error(transparent)]
    Recipe(#[from] RecipeError),
    /// Evaluated recipe value had an unexpected runtime shape (`E3107`).
    #[error("invalid resolved value for `{field}`")]
    InvalidOutput {
        /// Field name whose evaluated value did not match expected type.
        field: &'static str,
    },
}

impl ResolveError {
    /// Stable diagnostic code for this error.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::MissingMandate => DiagCode::E5050,
            Self::UnknownResource { .. }
            | Self::UnknownResourceType { .. }
            | Self::UnknownAction { .. } => DiagCode::E2100,
            Self::MissingAccount { .. } => DiagCode::E2102,
            Self::MissingObservation { .. } | Self::Incomplete => DiagCode::E6001,
            Self::UnexpectedIngest
            | Self::UnexpectedReadResult { .. }
            | Self::MissingReadResult { .. }
            | Self::InconsistentReadResult { .. } => DiagCode::E6100,
            Self::Recipe(err) => err.diag_code(),
            Self::InvalidOutput { .. } => DiagCode::E3107,
        }
    }
}

/// Sans-IO session resolving [`TransitionRequest`]s against compiled provider actions.
#[derive(Debug)]
pub struct TransitionResolver<'a> {
    obs: &'a ObservedState,
    max_slippage_bps: Bps,
    metamorphic: MetamorphicPolicy,
    mandate_ok: bool,
    ordered_chains: Vec<Chain>,
    /// Active item indices (into `active_items`, in input order) per chain in `ordered_chains`
    /// that still have pre-route runnable quotes pending.
    pending_items_by_chain: Vec<Vec<usize>>,
    /// First index in `ordered_chains` that may still have pending quote work.
    chain_cursor: usize,
    /// Input-order dispatch slots mapping each request to either `active_items` or `failed_items`.
    slots: Vec<RequestSlot>,
    /// Contiguous active requests (zero per-request `Box` heap allocation).
    active_items: Vec<ActiveRequest<'a>>,
    /// Failed requests preserved in input order.
    failed_items: Vec<ResolveError>,
    /// Answers needed by `evaluate_pin_step` (populated only for pin-related `ReadCallId`s).
    answered: BTreeMap<ReadCallId, ReadOutcome>,
    /// O(1) lookup table of all ingested read outcomes (`eth_call` quotes + pin reads).
    answered_fast: FastHashMap<ReadCallId, ReadOutcome>,
    /// `ReadCallId`s requested by any pending pin step so `ingest` mirrors them into `answered`.
    pin_read_ids: FastHashSet<ReadCallId>,
    verified_pins: BTreeMap<VerifiedPinKey, CodeIdentity>,
    failed_pins: BTreeSet<VerifiedPinKey>,
    /// Dense interner of unique `(chain, block_number, target, provider, requirement)` pin states.
    pin_slots: Vec<PinSlot<'a>>,
    /// Hash bucket index into `pin_slots` enabling zero-alloc borrowed pin lookups.
    pin_index: FastHashMap<u64, SmallVec<[usize; 2]>>,
    /// Most-recently-used `pin_slots` index for O(1) repeat hits on shared contract pins.
    last_pin_slot: Option<usize>,
    /// Monotonic wave counter for O(1) per-wave pin enqueue/eval deduplication.
    wave_epoch: u32,
    /// Session cache deduplicating BLAKE3 `ReadCallId` derivation for short (`<= 68`-byte) `eth_call`s.
    short_call_id_cache: FastHashMap<ShortCallKey, ReadCallId>,
    awaiting_pin_quotes: BTreeMap<Chain, Vec<PendingQuoteEntry>>,
    in_flight: Option<InFlightQuoteBatch>,
}

/// Stack-allocated key for caching `eth_call_read_id` on common `<= 68`-byte scalar calls
/// (4-byte selector + up to two 32-byte ABI words), avoiding repeated BLAKE3 hashing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ShortCallKey {
    chain_id: u64,
    target: Address,
    len: u8,
    data: [u8; 68],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolvePinStatus {
    Ready,
    Pending,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinSlotStatus {
    Ready,
    Failed,
    Pending {
        last_enqueued_wave: u32,
        last_eval_wave: u32,
    },
}

#[derive(Debug)]
struct PinSlot<'a> {
    chain: Chain,
    number: u64,
    target: Address,
    provider: &'a CompiledProvider,
    requirement: PinRequirement,
    status: PinSlotStatus,
    pending_reads: Vec<ReadCall>,
}

struct WaveBatchBuf {
    seen: FastHashSet<ReadCallId>,
    calls: Vec<ReadCall>,
}

/// Borrowed or owned pin requirement allowing zero-allocation lookups in [`TransitionResolver::pin_slots`].
enum FastPin<'a> {
    Manifest(&'a str),
    CloneOf {
        impl_address: Address,
        impl_id: &'a str,
    },
    AttestedBy {
        by: ReadCallId,
    },
    B20,
    Observed,
    Owned(PinRequirement),
}

impl FastPin<'_> {
    #[inline]
    fn matches_owned(&self, owned: &PinRequirement) -> bool {
        match (self, owned) {
            (Self::Manifest(a), PinRequirement::Manifest(b)) => *a == b.as_str(),
            (
                Self::CloneOf {
                    impl_address: aa,
                    impl_id: ai,
                },
                PinRequirement::CloneOf {
                    impl_address: ba,
                    impl_id: bi,
                },
            ) => aa == ba && *ai == bi.as_str(),
            (Self::AttestedBy { by: a }, PinRequirement::AttestedBy { by: b }) => a == b,
            (Self::B20, PinRequirement::B20) | (Self::Observed, PinRequirement::Observed) => true,
            (Self::Owned(a), b) => a == b,
            _ => false,
        }
    }

    fn hash_key(&self, chain: Chain, block_number: u64, target: Address) -> u64 {
        let mut h = FastBytesBuildHasher.build_hasher();
        chain.chain_id().0.hash(&mut h);
        block_number.hash(&mut h);
        target.as_slice().hash(&mut h);
        match self {
            Self::Manifest(id) => {
                0_u8.hash(&mut h);
                id.as_bytes().hash(&mut h);
            }
            Self::CloneOf {
                impl_address,
                impl_id,
            } => {
                1_u8.hash(&mut h);
                impl_address.as_slice().hash(&mut h);
                impl_id.as_bytes().hash(&mut h);
            }
            Self::AttestedBy { by } => {
                2_u8.hash(&mut h);
                by.0.as_slice().hash(&mut h);
            }
            Self::B20 => 3_u8.hash(&mut h),
            Self::Observed => 4_u8.hash(&mut h),
            Self::Owned(req) => match req {
                PinRequirement::Manifest(id) => {
                    0_u8.hash(&mut h);
                    id.as_bytes().hash(&mut h);
                }
                PinRequirement::CloneOf {
                    impl_address,
                    impl_id,
                } => {
                    1_u8.hash(&mut h);
                    impl_address.as_slice().hash(&mut h);
                    impl_id.as_bytes().hash(&mut h);
                }
                PinRequirement::AttestedBy { by } => {
                    2_u8.hash(&mut h);
                    by.0.as_slice().hash(&mut h);
                }
                PinRequirement::B20 => 3_u8.hash(&mut h),
                PinRequirement::Observed => 4_u8.hash(&mut h),
            },
        }
        h.finish()
    }

    fn into_owned(self) -> PinRequirement {
        match self {
            Self::Manifest(id) => PinRequirement::Manifest(String::from(id)),
            Self::CloneOf {
                impl_address,
                impl_id,
            } => PinRequirement::CloneOf {
                impl_address,
                impl_id: String::from(impl_id),
            },
            Self::AttestedBy { by } => PinRequirement::AttestedBy { by },
            Self::B20 => PinRequirement::B20,
            Self::Observed => PinRequirement::Observed,
            Self::Owned(req) => req,
        }
    }
}

#[derive(Debug)]
struct InFlightQuoteBatch {
    chain: Chain,
    expected: FastHashSet<ReadCallId>,
    entries: Vec<PendingQuoteEntry>,
}

#[derive(Debug)]
struct PendingQuoteEntry {
    active_idx: usize,
    node_idx: usize,
    quote_idx: usize,
    /// Dense index into `TransitionResolver::pin_slots`, or `None` when the pin was already
    /// proven satisfied during wave scheduling.
    pin_slot: Option<usize>,
    eth_call_id: ReadCallId,
}

#[derive(Clone, Copy, Debug)]
enum RequestSlot {
    Failed,
    Active,
}

#[derive(Debug)]
enum ResolveReadCacheKeyKind {
    Uncacheable,
    Static,
    SingleAttr(AttrName),
}

#[derive(Debug)]
struct NeededResolveReadMeta {
    read_idx: usize,
    cache_key: ResolveReadCacheKeyKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReadCacheAttrKey {
    None,
    Asset(AssetId),
    Address(Address),
}

type ResolveReadIdCacheKey = (*const CompiledResource, usize, Chain, ReadCacheAttrKey);

/// Precomputed immutable quote-DAG template, needed observed-read metadata, transitive variable
/// dependencies, and referenced attribute set shared across all requests invoking the same
/// `ProviderAction` on the same chain with the same bound-`PlanVar` mask.
#[derive(Debug)]
struct ActionResolveTemplate {
    quote_nodes: Vec<QuoteNodeTemplate>,
    initial_ready: Vec<usize>,
    /// Observed reads in `obs_recipe.reads` whose [`ReadCallId`] can be consulted by this action,
    /// tagged with cross-request cacheability metadata.
    needed_reads: SmallVec<[NeededResolveReadMeta; 4]>,
    /// Ascending indices into `observe.vars` (`0..obs_len`) followed by `action.vars` (`obs_len..`)
    /// transitively referenced by expressions evaluated in `resolve_active`.
    needed_var_indices: SmallVec<[usize; 4]>,
    /// Validated `self.<attr>` names referenced by any expression evaluated during resolution.
    needed_attrs: SmallVec<[AttrName; 4]>,
    /// Whether any evaluated expression references `contract.*` or `deployment.*`.
    needs_contract_maps: bool,
    /// Cached `single_quantity_attr(resource)` for `classify_amount_source`.
    single_quantity_attr: Option<AttrName>,
    /// Schema `Quantity` attribute names in declaration order for fast observed-quantity lookup.
    quantity_attrs: SmallVec<[AttrName; 2]>,
    /// Constant reversibility when `action.reversibility` is `reversible()` or `permanent()`.
    static_reversibility: Option<Reversibility>,
}

/// Immutable per-quote static dependency template inside [`ActionResolveTemplate`].
#[derive(Debug)]
struct QuoteNodeTemplate {
    quote_idx: usize,
    /// Whether this quote's AST references any `Slot::Quote(_)` dependency.
    has_quote_deps: bool,
    /// Initial unresolved pre-route quote dependencies (`usize::MAX` if permanently blocked).
    initial_remaining_deps: usize,
    /// Indices into `ActionResolveTemplate::quote_nodes` that depend on this quote.
    dependents: SmallVec<[usize; 2]>,
    /// Pre-resolved `(address, manifest_contract_id)` for static manifest contract calls,
    /// avoiding repeated `provider.namespaces.resolve` lookups per quote and per request.
    static_manifest: Option<(Address, String)>,
}

const QUOTE_PENDING: u8 = 0;
const QUOTE_COMPLETED: u8 = 1;
const QUOTE_AWAITING_PIN: u8 = 2;

#[derive(Debug)]
struct ActiveRequest<'a> {
    request: TransitionRequest,
    chain: Chain,
    block: BlockRef,
    holder: Address,
    desired: &'a DesiredResource,
    provider: &'a CompiledProvider,
    resource: &'a CompiledResource,
    action: &'a ProviderAction,
    res_obs: &'a ResourceObservation,
    attrs: BTreeMap<String, RecipeValue>,
    contract_maps: Arc<ContractMaps>,
    plan: PlanValues,
    resolved_quotes: BTreeMap<String, ReadEntry>,
    has_unavailable_quote: bool,
    template: Arc<ActionResolveTemplate>,
    quote_remaining_deps: SmallVec<[usize; 4]>,
    /// Per-node state bitflags (`QUOTE_PENDING`, `QUOTE_COMPLETED`, `QUOTE_AWAITING_PIN`).
    quote_state: SmallVec<[u8; 4]>,
    /// Indices into `template.quote_nodes` currently ready to schedule (kept ascending on prune).
    ready_quotes: SmallVec<[usize; 4]>,
    /// Set when new nodes are appended to `ready_quotes`, deferring sort to one pass per wave.
    ready_quotes_dirty: bool,
    /// Number of nodes currently marked `QUOTE_AWAITING_PIN` for O(1) wave skipping.
    awaiting_pin_count: usize,
    read_call_ids: BTreeMap<String, ReadCallId>,
}

impl ActiveRequest<'_> {
    /// Marks `node_idx` resolved with `entry`, unlocking any dependent quotes whose dependency
    /// count reaches zero (deferring `ready_quotes` sorting to [`Self::prune_completed_ready_quotes`]).
    fn complete_quote_node(&mut self, node_idx: usize, entry: ReadEntry) {
        let Some(state) = self.quote_state.get_mut(node_idx) else {
            return;
        };
        if (*state & QUOTE_COMPLETED) != 0 {
            return;
        }
        if (*state & QUOTE_AWAITING_PIN) != 0 {
            self.awaiting_pin_count = self.awaiting_pin_count.saturating_sub(1);
        }
        *state = QUOTE_COMPLETED;
        let Some(node) = self.template.quote_nodes.get(node_idx) else {
            return;
        };
        if matches!(entry, ReadEntry::Single(Observed::Unavailable(_))) {
            self.has_unavailable_quote = true;
        }
        let Some(quote_spec) = self.action.quotes.get(node.quote_idx) else {
            return;
        };
        let first_for_name = self
            .resolved_quotes
            .insert(String::from(quote_spec.name.as_str()), entry)
            .is_none();
        if !first_for_name {
            return;
        }
        for &dep_node_idx in &node.dependents {
            if let Some(rem) = self.quote_remaining_deps.get_mut(dep_node_idx)
                && *rem != usize::MAX
                && *rem > 0
            {
                *rem = rem.saturating_sub(1);
                if *rem == 0
                    && self
                        .quote_state
                        .get(dep_node_idx)
                        .is_some_and(|&s| (s & QUOTE_COMPLETED) == 0)
                {
                    self.ready_quotes.push(dep_node_idx);
                    self.ready_quotes_dirty = true;
                }
            }
        }
    }

    #[inline]
    fn mark_awaiting_pin(&mut self, node_idx: usize) {
        if let Some(state) = self.quote_state.get_mut(node_idx)
            && *state == QUOTE_PENDING
        {
            *state = QUOTE_AWAITING_PIN;
            self.awaiting_pin_count = self.awaiting_pin_count.saturating_add(1);
        }
    }

    /// Removes completed entries from `ready_quotes` and restores ascending order once per wave.
    fn prune_completed_ready_quotes(&mut self) {
        let state = &self.quote_state;
        self.ready_quotes.retain(|node_idx| {
            state
                .get(*node_idx)
                .is_some_and(|&s| (s & QUOTE_COMPLETED) == 0)
        });
        if self.ready_quotes_dirty {
            if self.ready_quotes.len() > 1 {
                self.ready_quotes.sort_unstable();
            }
            self.ready_quotes_dirty = false;
        }
    }
}

type TemplateCacheKey = (*const CompiledResource, *const ProviderAction, Chain, u8);

impl<'a> TransitionResolver<'a> {
    /// Builds a new sans-IO transition resolver for `reqs` at the observations' pinned blocks.
    #[must_use]
    pub fn new(
        strategy: &'a CompiledStrategy,
        obs: &'a ObservedState,
        reqs: Vec<TransitionRequest>,
        deadline: u64,
    ) -> Self {
        let mandate = strategy.mandate().ok();
        let max_slippage_bps = mandate.map_or(Bps::ZERO, MandateV2::max_slippage_bps);
        let metamorphic = if mandate.is_some_and(MandateV2::allow_metamorphic) {
            MetamorphicPolicy::AllowExplicitlyWaived
        } else {
            MetamorphicPolicy::RejectSelfDestruct
        };
        let mandate_ok = mandate.is_some();

        let mut slots = Vec::with_capacity(reqs.len());
        let mut active_items = Vec::with_capacity(if mandate_ok { reqs.len() } else { 0 });
        let mut failed_items = Vec::new();
        let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();
        let empty_contract_maps = Arc::new(ContractMaps {
            contracts: BTreeMap::new(),
            deployments: BTreeMap::new(),
        });
        let mut template_cache: FastHashMap<TemplateCacheKey, Arc<ActionResolveTemplate>> =
            FastHashMap::with_hasher(FastBytesBuildHasher);
        let mut read_id_cache: FastHashMap<ResolveReadIdCacheKey, ReadCallId> =
            FastHashMap::with_hasher(FastBytesBuildHasher);
        let mut pending_by_chain_map: BTreeMap<u64, (Chain, Vec<usize>)> = BTreeMap::new();

        for req in reqs {
            if !mandate_ok {
                failed_items.push(ResolveError::MissingMandate);
                slots.push(RequestSlot::Failed);
                continue;
            }
            match build_active_request(
                strategy,
                obs,
                req,
                deadline,
                max_slippage_bps,
                &mut contract_maps_cache,
                &empty_contract_maps,
                &mut template_cache,
                &mut read_id_cache,
            ) {
                Ok(active) => {
                    let active_idx = active_items.len();
                    if !active.ready_quotes.is_empty() {
                        pending_by_chain_map
                            .entry(active.chain.chain_id().0)
                            .or_insert_with(|| (active.chain, Vec::new()))
                            .1
                            .push(active_idx);
                    }
                    active_items.push(active);
                    slots.push(RequestSlot::Active);
                }
                Err(err) => {
                    failed_items.push(err);
                    slots.push(RequestSlot::Failed);
                }
            }
        }

        let mut ordered_chains = Vec::with_capacity(pending_by_chain_map.len());
        let mut pending_items_by_chain = Vec::with_capacity(pending_by_chain_map.len());
        for (_, (chain, chain_items)) in pending_by_chain_map {
            ordered_chains.push(chain);
            pending_items_by_chain.push(chain_items);
        }

        Self {
            obs,
            max_slippage_bps,
            metamorphic,
            mandate_ok,
            ordered_chains,
            pending_items_by_chain,
            chain_cursor: 0,
            slots,
            active_items,
            failed_items,
            answered: BTreeMap::new(),
            answered_fast: FastHashMap::with_hasher(FastBytesBuildHasher),
            pin_read_ids: FastHashSet::with_hasher(FastBytesBuildHasher),
            verified_pins: BTreeMap::new(),
            failed_pins: BTreeSet::new(),
            pin_slots: Vec::new(),
            pin_index: FastHashMap::with_hasher(FastBytesBuildHasher),
            last_pin_slot: None,
            wave_epoch: 0,
            short_call_id_cache: FastHashMap::with_hasher(FastBytesBuildHasher),
            awaiting_pin_quotes: BTreeMap::new(),
            in_flight: None,
        }
    }

    /// Returns the next deduplicated [`ReadBatch`] for pre-route action quotes, or `None` when
    /// no more quotes can be executed pre-route.
    pub fn next_batch(&mut self) -> Option<ReadBatch> {
        if self.in_flight.is_some() || !self.mandate_ok {
            return None;
        }
        while self.chain_cursor < self.ordered_chains.len() {
            let chain_idx = self.chain_cursor;
            if let Some(batch) = self.plan_quote_batch_for_chain_idx(chain_idx) {
                return Some(batch);
            }
            self.chain_cursor = self.chain_cursor.saturating_add(1);
        }
        None
    }

    /// Ingests raw [`ReadResult`]s for the active quote batch.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on unexpected ingest, unknown/missing read ids, or conflicting
    /// duplicate outcomes.
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), ResolveError> {
        let Some(batch) = self.in_flight.take() else {
            return Err(ResolveError::UnexpectedIngest);
        };
        let mut deduped: FastHashMap<ReadCallId, ReadOutcome> =
            FastHashMap::with_capacity_and_hasher(batch.expected.len(), FastBytesBuildHasher);
        for res in results {
            if !batch.expected.contains(&res.id) {
                return Err(ResolveError::UnexpectedReadResult { id: res.id });
            }
            match deduped.get(&res.id) {
                Some(prev) if *prev != res.outcome => {
                    return Err(ResolveError::InconsistentReadResult { id: res.id });
                }
                Some(_) => {}
                None => {
                    deduped.insert(res.id, res.outcome);
                }
            }
        }
        if deduped.len() != batch.expected.len()
            && let Some(&missing) = batch
                .expected
                .iter()
                .filter(|id| !deduped.contains_key(*id))
                .min()
        {
            return Err(ResolveError::MissingReadResult { id: missing });
        }
        for (id, outcome) in deduped {
            if self.pin_read_ids.contains(&id) {
                self.answered.insert(id, outcome);
            } else {
                self.answered_fast.insert(id, outcome);
            }
        }
        self.apply_quote_entries(batch.chain, batch.entries);
        Ok(())
    }

    /// Consumes the resolver and returns one [`Result<ResolvedTransition, ResolveError>`] per
    /// input request, in input order.
    #[must_use]
    pub fn finish(mut self) -> Vec<Result<ResolvedTransition, ResolveError>> {
        if self.in_flight.is_some() || self.next_batch().is_some() {
            return (0..self.slots.len())
                .map(|_| Err(ResolveError::Incomplete))
                .collect();
        }
        let max_slippage_bps = self.max_slippage_bps;
        let mut eip55_cache: Eip55Cache = FastHashMap::with_hasher(FastBytesBuildHasher);
        let mut active_iter = self.active_items.into_iter();
        let mut failed_iter = self.failed_items.into_iter();
        let mut out = Vec::with_capacity(self.slots.len());
        for slot in self.slots {
            match slot {
                RequestSlot::Failed => {
                    if let Some(err) = failed_iter.next() {
                        out.push(Err(err));
                    }
                }
                RequestSlot::Active => {
                    if let Some(active) = active_iter.next() {
                        out.push(resolve_active(active, max_slippage_bps, &mut eip55_cache));
                    }
                }
            }
        }
        out
    }

    #[inline]
    fn find_interned_pin_slot(
        &self,
        block: &BlockRef,
        target: Address,
        provider: &'a CompiledProvider,
        pin: &FastPin<'_>,
        pin_hash: u64,
    ) -> Option<usize> {
        if let Some(last_idx) = self.last_pin_slot
            && let Some(slot) = self.pin_slots.get(last_idx)
            && slot.chain == block.chain
            && slot.number == block.number
            && slot.target == target
            && std::ptr::eq(slot.provider, provider)
            && pin.matches_owned(&slot.requirement)
        {
            return Some(last_idx);
        }
        let bucket = self.pin_index.get(&pin_hash)?;
        bucket.iter().copied().find(|&idx| {
            self.pin_slots.get(idx).is_some_and(|slot| {
                slot.chain == block.chain
                    && slot.number == block.number
                    && slot.target == target
                    && std::ptr::eq(slot.provider, provider)
                    && pin.matches_owned(&slot.requirement)
            })
        })
    }

    fn enqueue_pin_slot_reads(
        &mut self,
        slot_idx: usize,
        wave_epoch: u32,
        batch: &mut WaveBatchBuf,
    ) {
        let Some(slot) = self.pin_slots.get_mut(slot_idx) else {
            return;
        };
        if let PinSlotStatus::Pending {
            last_enqueued_wave, ..
        } = &mut slot.status
        {
            if *last_enqueued_wave == wave_epoch {
                return;
            }
            *last_enqueued_wave = wave_epoch;
            for rc in &slot.pending_reads {
                self.pin_read_ids.insert(rc.id);
                if let Some(prev) = self.answered_fast.remove(&rc.id) {
                    self.answered.insert(rc.id, prev);
                }
                if !self.answered.contains_key(&rc.id) && batch.seen.insert(rc.id) {
                    batch.calls.push(copy_read_call(rc));
                }
            }
        }
    }

    /// Resolves or interns a quote's code-pin requirement during wave scheduling with zero
    /// `String` allocation on repeated pins.
    fn resolve_or_intern_pin_for_wave(
        &mut self,
        block: &BlockRef,
        target: Address,
        provider: &'a CompiledProvider,
        pin: FastPin<'_>,
        wave_epoch: u32,
        batch: &mut WaveBatchBuf,
    ) -> (usize, ResolvePinStatus) {
        let pin_hash = pin.hash_key(block.chain, block.number, target);
        if let Some(slot_idx) = self.find_interned_pin_slot(block, target, provider, &pin, pin_hash)
        {
            self.last_pin_slot = Some(slot_idx);
            let status = match self.pin_slots.get(slot_idx).map(|s| s.status) {
                Some(PinSlotStatus::Ready) => ResolvePinStatus::Ready,
                Some(PinSlotStatus::Failed) | None => ResolvePinStatus::Failed,
                Some(PinSlotStatus::Pending { .. }) => {
                    self.enqueue_pin_slot_reads(slot_idx, wave_epoch, batch);
                    ResolvePinStatus::Pending
                }
            };
            return (slot_idx, status);
        }

        let requirement = pin.into_owned();
        let (slot_status, pending_reads, result_status) =
            if obs_code_satisfies_requirement(self.obs, block, target, &requirement, provider)
                .is_some()
            {
                (PinSlotStatus::Ready, Vec::new(), ResolvePinStatus::Ready)
            } else {
                let mut pin_reads_map: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
                let ok = enqueue_pin_reads_or_record(
                    block,
                    target,
                    &requirement,
                    provider,
                    &self.answered,
                    self.metamorphic,
                    &mut self.verified_pins,
                    None,
                    &mut pin_reads_map,
                );
                if !ok {
                    self.failed_pins.insert(VerifiedPinKey::new(
                        block,
                        target,
                        copy_pin_requirement(&requirement),
                    ));
                    (PinSlotStatus::Failed, Vec::new(), ResolvePinStatus::Failed)
                } else if pin_reads_map.is_empty() {
                    (PinSlotStatus::Ready, Vec::new(), ResolvePinStatus::Ready)
                } else {
                    let reads: Vec<ReadCall> = pin_reads_map.into_values().collect();
                    for rc in &reads {
                        self.pin_read_ids.insert(rc.id);
                        if let Some(prev) = self.answered_fast.remove(&rc.id) {
                            self.answered.insert(rc.id, prev);
                        }
                        if !self.answered.contains_key(&rc.id) && batch.seen.insert(rc.id) {
                            batch.calls.push(copy_read_call(rc));
                        }
                    }
                    (
                        PinSlotStatus::Pending {
                            last_enqueued_wave: wave_epoch,
                            last_eval_wave: 0,
                        },
                        reads,
                        ResolvePinStatus::Pending,
                    )
                }
            };

        let slot_idx = self.pin_slots.len();
        self.pin_slots.push(PinSlot {
            chain: block.chain,
            number: block.number,
            target,
            provider,
            requirement,
            status: slot_status,
            pending_reads,
        });
        self.pin_index.entry(pin_hash).or_default().push(slot_idx);
        self.last_pin_slot = Some(slot_idx);
        (slot_idx, result_status)
    }

    /// Advances an interned `PinSlot` at most once per ingest wave (`O(1)` on all subsequent quotes
    /// sharing the same pin).
    fn check_pin_slot_after_ingest(
        &mut self,
        slot_idx: usize,
        block: &BlockRef,
        eval_epoch: u32,
    ) -> ResolvePinStatus {
        let Some(slot) = self.pin_slots.get(slot_idx) else {
            return ResolvePinStatus::Failed;
        };
        match slot.status {
            PinSlotStatus::Ready => return ResolvePinStatus::Ready,
            PinSlotStatus::Failed => return ResolvePinStatus::Failed,
            PinSlotStatus::Pending { last_eval_wave, .. } if last_eval_wave == eval_epoch => {
                return ResolvePinStatus::Pending;
            }
            PinSlotStatus::Pending { .. } => {}
        }

        let target = slot.target;
        let provider = slot.provider;
        let step = evaluate_pin_step(
            &slot.requirement,
            provider,
            block.chain,
            target,
            &self.answered,
            self.metamorphic,
        );
        let Some(slot_mut) = self.pin_slots.get_mut(slot_idx) else {
            return ResolvePinStatus::Failed;
        };
        match step {
            PinStepOutcome::Failed => {
                self.failed_pins.insert(VerifiedPinKey::new(
                    block,
                    target,
                    copy_pin_requirement(&slot_mut.requirement),
                ));
                slot_mut.status = PinSlotStatus::Failed;
                slot_mut.pending_reads.clear();
                ResolvePinStatus::Failed
            }
            PinStepOutcome::Verified(verified) => {
                record_verified_pin(
                    block,
                    target,
                    &slot_mut.requirement,
                    *verified,
                    &mut self.verified_pins,
                    None,
                );
                slot_mut.status = PinSlotStatus::Ready;
                slot_mut.pending_reads.clear();
                ResolvePinStatus::Ready
            }
            PinStepOutcome::NeedReads(reads) => {
                slot_mut.pending_reads = reads;
                slot_mut.status = PinSlotStatus::Pending {
                    last_enqueued_wave: 0,
                    last_eval_wave: eval_epoch,
                };
                ResolvePinStatus::Pending
            }
        }
    }

    fn requeue_awaiting_pins(
        &mut self,
        chain: Chain,
        wave_epoch: u32,
        batch: &mut WaveBatchBuf,
        entries: &mut Vec<PendingQuoteEntry>,
        resolved_inline: &mut bool,
    ) {
        let Some(awaiting) = self.awaiting_pin_quotes.get_mut(&chain).map(std::mem::take) else {
            return;
        };
        let mut last_failed_item: Option<usize> = None;
        for mut entry in awaiting {
            if let Some(slot_idx) = entry.pin_slot {
                match self.pin_slots.get(slot_idx).map(|s| s.status) {
                    Some(PinSlotStatus::Failed) | None => {
                        if last_failed_item != Some(entry.active_idx) {
                            if let Some(prev_idx) = last_failed_item
                                && let Some(prev) = self.active_items.get_mut(prev_idx)
                            {
                                prev.prune_completed_ready_quotes();
                            }
                            last_failed_item = Some(entry.active_idx);
                        }
                        if let Some(active) = self.active_items.get_mut(entry.active_idx) {
                            active.complete_quote_node(
                                entry.node_idx,
                                ReadEntry::Single(Observed::Unavailable(
                                    UnavailableReason::CodePin,
                                )),
                            );
                        }
                        *resolved_inline = true;
                        continue;
                    }
                    Some(PinSlotStatus::Ready) => entry.pin_slot = None,
                    Some(PinSlotStatus::Pending { .. }) => {
                        self.enqueue_pin_slot_reads(slot_idx, wave_epoch, batch);
                    }
                }
            }
            entries.push(entry);
        }
        if let Some(prev_idx) = last_failed_item
            && let Some(prev) = self.active_items.get_mut(prev_idx)
        {
            prev.prune_completed_ready_quotes();
        }
    }

    fn plan_quote_batch_for_chain_idx(&mut self, chain_idx: usize) -> Option<ReadBatch> {
        let chain = self.ordered_chains.get(chain_idx).copied()?;
        let block = self.obs.block(chain).copied()?;
        loop {
            self.wave_epoch = self.wave_epoch.wrapping_add(1).max(1);
            let wave_epoch = self.wave_epoch;
            let mut batch = WaveBatchBuf {
                seen: FastHashSet::with_hasher(FastBytesBuildHasher),
                calls: Vec::new(),
            };
            let mut entries: Vec<PendingQuoteEntry> = Vec::new();
            let mut resolved_inline = false;

            self.requeue_awaiting_pins(
                chain,
                wave_epoch,
                &mut batch,
                &mut entries,
                &mut resolved_inline,
            );

            let pending_len = self
                .pending_items_by_chain
                .get(chain_idx)
                .map_or(0, Vec::len);
            let mut wave_ready: SmallVec<[usize; 8]> = SmallVec::new();
            for pos in 0..pending_len {
                let Some(&active_idx) = self
                    .pending_items_by_chain
                    .get(chain_idx)
                    .and_then(|v| v.get(pos))
                else {
                    break;
                };
                wave_ready.clear();
                match self.active_items.get(active_idx) {
                    Some(active)
                        if !active.ready_quotes.is_empty()
                            && active.awaiting_pin_count < active.ready_quotes.len() =>
                    {
                        if active.awaiting_pin_count == 0 {
                            wave_ready.extend_from_slice(&active.ready_quotes);
                        } else {
                            for &node_idx in &active.ready_quotes {
                                if active.quote_state.get(node_idx).copied() == Some(QUOTE_PENDING)
                                {
                                    wave_ready.push(node_idx);
                                }
                            }
                        }
                    }
                    _ => continue,
                }
                let mut item_resolved_inline = false;
                for &node_idx in &wave_ready {
                    self.schedule_quote(
                        active_idx,
                        node_idx,
                        chain,
                        wave_epoch,
                        &mut batch,
                        &mut entries,
                        &mut item_resolved_inline,
                    );
                }
                if item_resolved_inline {
                    resolved_inline = true;
                    if let Some(active) = self.active_items.get_mut(active_idx) {
                        active.prune_completed_ready_quotes();
                    }
                }
            }

            // Order-preserving pruning of items that finished all pre-route quotes.
            let active_items = &self.active_items;
            if let Some(pending) = self.pending_items_by_chain.get_mut(chain_idx) {
                pending.retain(|&active_idx| {
                    active_items
                        .get(active_idx)
                        .is_some_and(|active| !active.ready_quotes.is_empty())
                });
            }

            if !batch.calls.is_empty() {
                batch.calls.sort_unstable_by_key(|c| c.id);
                self.in_flight = Some(InFlightQuoteBatch {
                    chain,
                    expected: batch.seen,
                    entries,
                });
                return Some(ReadBatch {
                    chain,
                    block,
                    calls: batch.calls,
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
        reason = "schedules one quote read with session pin interning and zero-alloc stack fast path"
    )]
    fn schedule_quote(
        &mut self,
        active_idx: usize,
        node_idx: usize,
        chain: Chain,
        wave_epoch: u32,
        batch: &mut WaveBatchBuf,
        entries: &mut Vec<PendingQuoteEntry>,
        resolved_inline: &mut bool,
    ) {
        let Some(active) = self.active_items.get_mut(active_idx) else {
            return;
        };
        let template = Arc::clone(&active.template);
        let Some((quote_idx, has_quote_deps, static_manifest)) = template
            .quote_nodes
            .get(node_idx)
            .map(|n| (n.quote_idx, n.has_quote_deps, n.static_manifest.as_ref()))
        else {
            return;
        };
        let Some(quote_spec) = active.action.quotes.get(quote_idx) else {
            return;
        };

        // If any quote dependency is already unavailable, propagate it immediately.
        if has_quote_deps
            && active.has_unavailable_quote
            && let Some(reason) =
                unavailable_quote_dependency(&quote_spec.call, &active.resolved_quotes)
        {
            active.complete_quote_node(node_idx, ReadEntry::Single(Observed::Unavailable(reason)));
            *resolved_inline = true;
            return;
        }

        let block = active.block;
        let provider = active.provider;
        let prep_res = {
            let Some(active_ref) = self.active_items.get(active_idx) else {
                return;
            };
            prepare_resolve_call_and_pin(
                &quote_spec.call,
                active_ref,
                chain,
                self.max_slippage_bps,
                static_manifest.map(|(addr, id)| (*addr, id.as_str())),
                &mut self.short_call_id_cache,
            )
        };
        let (target, eth_call_id, calldata, pin) = match prep_res {
            Ok(prep) => prep,
            Err(reason) => {
                if let Some(active_mut) = self.active_items.get_mut(active_idx) {
                    active_mut.complete_quote_node(
                        node_idx,
                        ReadEntry::Single(Observed::Unavailable(reason)),
                    );
                }
                *resolved_inline = true;
                return;
            }
        };

        let (pin_slot_idx, pin_status) =
            self.resolve_or_intern_pin_for_wave(&block, target, provider, pin, wave_epoch, batch);
        if pin_status == ResolvePinStatus::Failed {
            if let Some(active_mut) = self.active_items.get_mut(active_idx) {
                active_mut.complete_quote_node(
                    node_idx,
                    ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                );
            }
            *resolved_inline = true;
            return;
        }

        if !self.answered_fast.contains_key(&eth_call_id)
            && !self.answered.contains_key(&eth_call_id)
            && batch.seen.insert(eth_call_id)
        {
            batch
                .calls
                .push(calldata.into_read_call(eth_call_id, target));
        }

        entries.push(PendingQuoteEntry {
            active_idx,
            node_idx,
            quote_idx,
            pin_slot: (pin_status != ResolvePinStatus::Ready).then_some(pin_slot_idx),
            eth_call_id,
        });
    }

    fn apply_quote_entries(&mut self, chain: Chain, entries: Vec<PendingQuoteEntry>) {
        self.wave_epoch = self.wave_epoch.wrapping_add(1).max(1);
        let eval_epoch = self.wave_epoch;
        let mut last_touched_item: Option<usize> = None;
        for entry in entries {
            if last_touched_item != Some(entry.active_idx) {
                if let Some(prev_idx) = last_touched_item
                    && let Some(prev) = self.active_items.get_mut(prev_idx)
                {
                    prev.prune_completed_ready_quotes();
                }
                last_touched_item = Some(entry.active_idx);
            }
            let Some((block, quote_call_expr)) =
                self.active_items.get(entry.active_idx).and_then(|active| {
                    active
                        .action
                        .quotes
                        .get(entry.quote_idx)
                        .map(|q| (active.block, &q.call.call))
                })
            else {
                continue;
            };

            if let Some(slot_idx) = entry.pin_slot {
                match self.check_pin_slot_after_ingest(slot_idx, &block, eval_epoch) {
                    ResolvePinStatus::Pending => {
                        if let Some(active) = self.active_items.get_mut(entry.active_idx) {
                            active.mark_awaiting_pin(entry.node_idx);
                        }
                        self.awaiting_pin_quotes
                            .entry(chain)
                            .or_default()
                            .push(entry);
                        continue;
                    }
                    ResolvePinStatus::Failed => {
                        if let Some(active) = self.active_items.get_mut(entry.active_idx) {
                            active.complete_quote_node(
                                entry.node_idx,
                                ReadEntry::Single(Observed::Unavailable(
                                    UnavailableReason::CodePin,
                                )),
                            );
                        }
                        continue;
                    }
                    ResolvePinStatus::Ready => {}
                }
            }

            let outcome = self
                .answered_fast
                .get(&entry.eth_call_id)
                .or_else(|| self.answered.get(&entry.eth_call_id));
            let decoded = decode_quote_call_outcome_fast(outcome, quote_call_expr);
            if let Some(active) = self.active_items.get_mut(entry.active_idx) {
                active.complete_quote_node(entry.node_idx, ReadEntry::Single(decoded));
            }
        }
        if let Some(prev_idx) = last_touched_item
            && let Some(prev) = self.active_items.get_mut(prev_idx)
        {
            prev.prune_completed_ready_quotes();
        }
    }
}

enum PreparedQuoteCall {
    Stack([u8; 132], usize),
    Heap(ReadCall),
}

impl PreparedQuoteCall {
    fn into_read_call(self, id: ReadCallId, target: Address) -> ReadCall {
        match self {
            Self::Stack(buf, len) => ReadCall {
                id,
                kind: ReadKind::EthCall {
                    target,
                    calldata: Bytes::copy_from_slice(buf.get(..len).unwrap_or(&[])),
                },
            },
            Self::Heap(call) => call,
        }
    }
}

fn eth_call_read_id(chain: Chain, target: Address, calldata: &[u8]) -> ReadCallId {
    let mut w = CanonicalWriter::new("hpm.dev/v2/read-call");
    w.write_u64(chain.chain_id().0);
    w.write_u8(0).write_address(target).write_bytes(calldata);
    ReadCallId(w.finalize())
}

fn eth_call_read_id_cached(
    cache: &mut FastHashMap<ShortCallKey, ReadCallId>,
    chain: Chain,
    target: Address,
    calldata: &[u8],
) -> ReadCallId {
    if let Ok(len) = u8::try_from(calldata.len())
        && calldata.len() <= 68
    {
        let mut data = [0_u8; 68];
        if let Some(dst) = data.get_mut(..calldata.len()) {
            dst.copy_from_slice(calldata);
        }
        let key = ShortCallKey {
            chain_id: chain.chain_id().0,
            target,
            len,
            data,
        };
        if let Some(&id) = cache.get(&key) {
            return id;
        }
        let id = eth_call_read_id(chain, target, calldata);
        cache.insert(key, id);
        return id;
    }
    eth_call_read_id(chain, target, calldata)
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

fn encode_simple_call_fast(
    call_expr: &TypedExpr,
    active: &ActiveRequest<'_>,
) -> Option<([u8; 132], usize)> {
    let Node::Call { function, args } = &call_expr.node else {
        return None;
    };
    let AbiShape::Tuple(params) = &function.inputs else {
        return None;
    };
    if params.len() != args.len() || params.len() > 4 {
        return None;
    }
    let mut buf = [0_u8; 132];
    buf.get_mut(..4)?.copy_from_slice(&function.selector);
    for (idx, ((_, shape), arg)) in params.iter().zip(args).enumerate() {
        let start = 4_usize.saturating_add(idx.saturating_mul(32));
        let slot = buf.get_mut(start..start.saturating_add(32))?;
        match shape {
            AbiShape::Scalar(AbiScalar::Uint(bits)) if *bits > 0 && *bits <= 256 => {
                let v = eval_uint_fast(arg, active, &active.resolved_quotes)?;
                if v.bit_len() > usize::from(*bits) {
                    return None;
                }
                slot.copy_from_slice(&v.to_be_bytes::<32>());
            }
            AbiShape::Scalar(AbiScalar::Address) => {
                let addr = eval_address_fast(arg, active, DirectCoerceMode::ExactOnly)?;
                slot.get_mut(12..32)?.copy_from_slice(addr.as_slice());
            }
            AbiShape::Scalar(AbiScalar::Bool) => {
                let Node::Literal(Literal::Bool(b)) = &arg.node else {
                    return None;
                };
                if let Some(byte) = slot.get_mut(31) {
                    *byte = u8::from(*b);
                }
            }
            _ => return None,
        }
    }
    Some((buf, 4_usize.saturating_add(params.len().saturating_mul(32))))
}

fn try_fast_resolve_call_and_pin<'a, 'b>(
    call: &'a ProviderCall,
    active: &ActiveRequest<'a>,
    chain: Chain,
    static_manifest: Option<(Address, &'b str)>,
    call_id_cache: &mut FastHashMap<ShortCallKey, ReadCallId>,
) -> Option<(Address, ReadCallId, PreparedQuoteCall, FastPin<'b>)>
where
    'a: 'b,
{
    if let Some(target_expr) = &call.target {
        let (target, pin) = match &call.pin {
            ProviderPin::AttestedBy(pin_expr) => {
                let Node::Slot(Slot::Read(pin_read)) = &pin_expr.node else {
                    return None;
                };
                let &by = active.read_call_ids.get(pin_read.as_str())?;
                let Some(ReadEntry::Single(Observed::Known(abi_val))) =
                    active.res_obs.reads.get(pin_read.as_str())
                else {
                    return None;
                };
                let addr = match (&target_expr.node, abi_val) {
                    (
                        Node::Field {
                            base,
                            position,
                            name,
                        },
                        AbiValue::Tuple(fields),
                    ) if matches!(&base.node, Node::Slot(Slot::Read(r)) if r == pin_read) => {
                        fields.get(*position).and_then(|(found, val)| {
                            let ok = name.is_none() || found.as_deref() == name.as_deref();
                            match (ok, val) {
                                (true, AbiValue::Address(a)) => Some(*a),
                                _ => None,
                            }
                        })?
                    }
                    (Node::Slot(Slot::Read(r)), AbiValue::Address(a)) if r == pin_read => *a,
                    _ => return None,
                };
                (addr, FastPin::AttestedBy { by })
            }
            ProviderPin::Observed => (
                eval_address_fast(target_expr, active, DirectCoerceMode::ExactOnly)?,
                FastPin::Observed,
            ),
            ProviderPin::B20 => (
                eval_address_fast(target_expr, active, DirectCoerceMode::ExactOnly)?,
                FastPin::B20,
            ),
            ProviderPin::Manifest(id) => (
                eval_address_fast(target_expr, active, DirectCoerceMode::ExactOnly)?,
                FastPin::Manifest(id.as_str()),
            ),
            ProviderPin::CloneOf(impl_id) => {
                let impl_contract = active.provider.namespaces.contract_by_id(impl_id, chain)?;
                (
                    eval_address_fast(target_expr, active, DirectCoerceMode::ExactOnly)?,
                    FastPin::CloneOf {
                        impl_address: impl_contract.address,
                        impl_id: impl_id.as_str(),
                    },
                )
            }
            ProviderPin::ManifestExpr(_) | ProviderPin::CloneOfExpr(_) => return None,
        };
        let (buf, len) = encode_simple_call_fast(&call.call, active)?;
        let id = eth_call_read_id(chain, target, buf.get(..len).unwrap_or(&[]));
        return Some((target, id, PreparedQuoteCall::Stack(buf, len), pin));
    }
    // Static manifest contract call with simple scalar arguments (zero `String` pin alloc).
    let (target, contract_id) = if let Some(cached) = static_manifest {
        cached
    } else {
        let Ok(CallNamespace::Contract(contract)) =
            active
                .provider
                .namespaces
                .resolve(call.namespace.as_str(), chain, call.call.span)
        else {
            return None;
        };
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return None;
        };
        (contract.address, contract_id.as_str())
    };
    let (buf, len) = encode_simple_call_fast(&call.call, active)?;
    let id = eth_call_read_id_cached(call_id_cache, chain, target, buf.get(..len).unwrap_or(&[]));
    Some((
        target,
        id,
        PreparedQuoteCall::Stack(buf, len),
        FastPin::Manifest(contract_id),
    ))
}

fn prepare_resolve_call_and_pin<'a, 'b>(
    call: &'a ProviderCall,
    active: &ActiveRequest<'a>,
    chain: Chain,
    max_slippage_bps: Bps,
    static_manifest: Option<(Address, &'b str)>,
    call_id_cache: &mut FastHashMap<ShortCallKey, ReadCallId>,
) -> Result<(Address, ReadCallId, PreparedQuoteCall, FastPin<'b>), UnavailableReason>
where
    'a: 'b,
{
    if let Some(fast) =
        try_fast_resolve_call_and_pin(call, active, chain, static_manifest, call_id_cache)
    {
        return Ok(fast);
    }

    let quotes_ref = ReadMapRef::Map(&active.resolved_quotes);
    let reads_ref = ReadMapRef::Values(&active.res_obs.reads);
    let ctx = ActionScopeCtx {
        holder: active.holder,
        block: &active.block,
        max_slippage_bps,
        desired: active.desired,
        attrs: &active.attrs,
        contracts: &active.contract_maps.contracts,
        deployments: &active.contract_maps.deployments,
        reads: reads_ref,
        quotes: Some(quotes_ref),
        vars: None,
        plan: active.plan,
    };
    let scope = ctx.to_scope();
    let (target, eth_call, requirement) = prepare_call_and_pin(
        call,
        active.provider,
        chain,
        &scope,
        reads_ref,
        &active.read_call_ids,
    )?;
    let eth_call_id = eth_call.id;
    Ok((
        target,
        eth_call_id,
        PreparedQuoteCall::Heap(eth_call),
        FastPin::Owned(requirement),
    ))
}

fn decode_quote_call_outcome_fast(
    outcome: Option<&ReadOutcome>,
    call_expr: &TypedExpr,
) -> Observed<AbiValue> {
    if let Some(ReadOutcome::Returned(bytes)) = outcome
        && let Ok(word) = <&[u8; 32]>::try_from(bytes.as_ref())
        && let Some(AbiShape::Tuple(fields)) = call_output_shape(call_expr)
        && let [(_, AbiShape::Scalar(scalar))] = fields.as_slice()
    {
        match *scalar {
            AbiScalar::Uint(bits) if bits > 0 && bits <= 256 && bits.is_multiple_of(8) => {
                let pad_len = 32_usize.saturating_sub(usize::from(bits / 8));
                if word
                    .get(..pad_len)
                    .is_some_and(|p| p.iter().all(|&b| b == 0))
                {
                    return Observed::Known(AbiValue::Uint(U256::from_be_bytes(*word), bits));
                }
            }
            AbiScalar::Address => {
                if word.get(..12).is_some_and(|p| p.iter().all(|&b| b == 0))
                    && let Some(raw) = word.get(12..32)
                {
                    return Observed::Known(AbiValue::Address(Address::from_slice(raw)));
                }
            }
            AbiScalar::Bool => {
                if word.get(..31).is_some_and(|p| p.iter().all(|&b| b == 0))
                    && let Some(&last) = word.get(31)
                    && last <= 1
                {
                    return Observed::Known(AbiValue::Bool(last == 1));
                }
            }
            _ => {}
        }
    }
    decode_call_outcome(outcome, call_expr)
}

struct ResolvedRequestTargets<'a> {
    desired: &'a DesiredResource,
    provider: &'a CompiledProvider,
    resource: &'a CompiledResource,
    holder: Address,
    action: &'a ProviderAction,
    block: BlockRef,
    res_obs: &'a ResourceObservation,
}

fn lookup_request_targets<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    request: &TransitionRequest,
) -> Result<ResolvedRequestTargets<'a>, ResolveError> {
    let Some(desired) = strategy.desired.resources.get(&request.resource) else {
        return Err(ResolveError::UnknownResource {
            address: copy_resource_address(&request.resource),
        });
    };
    let Some(provider) = strategy
        .providers
        .provider_for_source(desired.type_ref.module_source.as_str())
    else {
        return Err(ResolveError::UnknownResourceType {
            module_source: String::from(desired.type_ref.module_source.as_str()),
            resource: String::from(desired.type_ref.resource.as_str()),
        });
    };
    let Some(resource) = provider.resources.get(desired.type_ref.resource.as_str()) else {
        return Err(ResolveError::UnknownResourceType {
            module_source: String::from(desired.type_ref.module_source.as_str()),
            resource: String::from(desired.type_ref.resource.as_str()),
        });
    };
    let Some(holder) = holder_address(&strategy.desired, desired.account.as_str()) else {
        return Err(ResolveError::MissingAccount {
            address: copy_resource_address(&request.resource),
            account: String::from(desired.account.as_str()),
        });
    };
    let Some(action) = resource.action(desired.chain, &request.transition) else {
        return Err(ResolveError::UnknownAction {
            address: copy_resource_address(&request.resource),
            chain: desired.chain,
            action: copy_transition_key(&request.transition),
        });
    };
    let Some((chain_obs, res_obs)) = obs
        .chains
        .get(&desired.chain)
        .and_then(|co| co.resources.get(&request.resource).map(|ro| (co, ro)))
    else {
        return Err(ResolveError::MissingObservation {
            address: copy_resource_address(&request.resource),
            chain: desired.chain,
        });
    };
    Ok(ResolvedRequestTargets {
        desired,
        provider,
        resource,
        holder,
        action,
        block: chain_obs.block,
        res_obs,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "initializes one active request reusing session caches without cloning maps"
)]
fn build_active_request<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    request: TransitionRequest,
    deadline: u64,
    max_slippage_bps: Bps,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
    empty_contract_maps: &Arc<ContractMaps>,
    template_cache: &mut FastHashMap<TemplateCacheKey, Arc<ActionResolveTemplate>>,
    read_id_cache: &mut FastHashMap<ResolveReadIdCacheKey, ReadCallId>,
) -> Result<ActiveRequest<'a>, ResolveError> {
    let ResolvedRequestTargets {
        desired,
        provider,
        resource,
        holder,
        action,
        block,
        res_obs,
    } = lookup_request_targets(strategy, obs, &request)?;

    let mut plan = plan_values_from_request(&request.quantity, None, deadline);
    let template = cached_action_template(
        template_cache,
        provider,
        resource,
        desired.chain,
        action,
        plan,
    );
    if !template.quantity_attrs.is_empty() {
        plan.observed = observed_quantity_from_attrs(template.quantity_attrs.as_slice(), res_obs);
    }

    // Convert ONLY schema attributes referenced by expressions actually evaluated for this action,
    // skipping unused composite attributes (`WeightMap`, `PoolKey`, `TickRange`, `Object`).
    let attrs = build_needed_attrs(&desired.attrs, template.needed_attrs.as_slice());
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

    // Lazily compute ReadCallIds ONLY for observed reads referenced by `attested_by` quote pins
    // or `Slot::Read` `consumes.amount` expressions, reusing session-cached IDs across requests.
    let read_call_ids = if template.needed_reads.is_empty() {
        BTreeMap::new()
    } else {
        resolve_read_call_ids_cached(
            resource,
            provider,
            desired,
            holder,
            &block,
            max_slippage_bps,
            &attrs,
            &contract_maps.contracts,
            &contract_maps.deployments,
            &res_obs.reads,
            template.needed_reads.as_slice(),
            read_id_cache,
        )
    };

    let (quote_remaining_deps, quote_state, ready_quotes) = instantiate_quote_state(&template);

    Ok(ActiveRequest {
        request,
        chain: desired.chain,
        block,
        holder,
        desired,
        provider,
        resource,
        action,
        res_obs,
        attrs,
        contract_maps,
        plan,
        resolved_quotes: BTreeMap::new(),
        has_unavailable_quote: false,
        template,
        quote_remaining_deps,
        quote_state,
        ready_quotes,
        ready_quotes_dirty: false,
        awaiting_pin_count: 0,
        read_call_ids,
    })
}

fn observed_quantity_from_attrs(
    quantity_attrs: &[AttrName],
    obs: &ResourceObservation,
) -> Option<U256> {
    for attr_name in quantity_attrs {
        if let Some(Observed::Known(ObservedAttr::Quantity(v))) = obs.attrs.get(attr_name) {
            return Some(*v);
        }
    }
    None
}

fn build_needed_attrs(
    desired_attrs: &BTreeMap<AttrName, AttrValue>,
    needed_attrs: &[AttrName],
) -> BTreeMap<String, RecipeValue> {
    if needed_attrs.is_empty() {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for attr_name in needed_attrs {
        if let Some(val) = desired_attrs.get(attr_name) {
            out.insert(String::from(attr_name.as_str()), attr_value_to_recipe(val));
        }
    }
    out
}

fn cached_action_template(
    template_cache: &mut FastHashMap<TemplateCacheKey, Arc<ActionResolveTemplate>>,
    provider: &CompiledProvider,
    resource: &CompiledResource,
    chain: Chain,
    action: &ProviderAction,
    plan: PlanValues,
) -> Arc<ActionResolveTemplate> {
    let plan_mask = u8::from(plan.amount.is_some())
        | (u8::from(plan.amount0.is_some()) << 1)
        | (u8::from(plan.amount1.is_some()) << 2);
    let template_key: TemplateCacheKey = (
        std::ptr::from_ref(resource),
        std::ptr::from_ref(action),
        chain,
        plan_mask,
    );
    Arc::clone(template_cache.entry(template_key).or_insert_with(|| {
        Arc::new(build_action_resolve_template(
            provider, resource, chain, action, plan,
        ))
    }))
}

type InstantiatedQuoteState = (
    SmallVec<[usize; 4]>,
    SmallVec<[u8; 4]>,
    SmallVec<[usize; 4]>,
);

/// Initializes mutable per-request quote tracking buffers inline without heap allocation for
/// typical (`<= 4`) quote DAGs.
fn instantiate_quote_state(template: &ActionResolveTemplate) -> InstantiatedQuoteState {
    if template.initial_ready.is_empty() {
        return (SmallVec::new(), SmallVec::new(), SmallVec::new());
    }
    let remaining_deps: SmallVec<[usize; 4]> = template
        .quote_nodes
        .iter()
        .map(|n| n.initial_remaining_deps)
        .collect();
    let mut state = SmallVec::with_capacity(template.quote_nodes.len());
    state.resize(template.quote_nodes.len(), QUOTE_PENDING);
    let mut ready = SmallVec::with_capacity(template.initial_ready.len().max(2));
    ready.extend_from_slice(&template.initial_ready);
    (remaining_deps, state, ready)
}

/// Visits every [`TypedExpr`] evaluated directly inside [`resolve_active`] for `action`.
fn visit_resolve_active_exprs<'a, F: FnMut(&'a TypedExpr)>(action: &'a ProviderAction, mut f: F) {
    for flow in &action.consumes {
        f(&flow.asset);
        f(&flow.amount);
    }
    for y in &action.yields {
        f(&y.asset);
        if !matches!(y.enforced, YieldEnforcementMode::None) {
            f(&y.amount);
        }
    }
    for app in &action.approves {
        f(&app.asset);
        f(&app.spender);
        f(&app.amount);
    }
    for pre in &action.preconditions {
        if !pre.uses_bind_stage {
            f(&pre.holds);
            f(&pre.reason);
        }
    }
    for yd in &action.yields_discovered {
        f(&yd.emitters);
        for (_, expr) in &yd.filter {
            f(expr);
        }
    }
    f(&action.reversibility);
}

fn record_node_slot_needs(
    node: &Node,
    needed_attrs: &mut SmallVec<[AttrName; 4]>,
    needs_contract_maps: &mut bool,
) {
    if let Node::Slot(slot) = node {
        match slot {
            Slot::Attr(name) => {
                if let Ok(attr_name) = AttrName::new(name.as_str())
                    && !needed_attrs.contains(&attr_name)
                {
                    needed_attrs.push(attr_name);
                }
            }
            Slot::Contract(_) | Slot::Deployment(_) => {
                *needs_contract_maps = true;
            }
            _ => {}
        }
    }
}

/// Computes the ascending indices into `observe_vars ++ action_vars` transitively referenced by
/// `needed_var_names`, recording any referenced attributes or contract maps along the way.
fn collect_needed_var_indices<'a>(
    observe_vars: &'a [(String, TypedExpr)],
    action_vars: &'a [(String, TypedExpr)],
    needed_var_names: &mut SmallVec<[&'a str; 4]>,
    needed_attrs: &mut SmallVec<[AttrName; 4]>,
    needs_contract_maps: &mut bool,
) -> SmallVec<[usize; 4]> {
    let mut needed_var_indices: SmallVec<[usize; 4]> = SmallVec::new();
    if needed_var_names.is_empty() {
        return needed_var_indices;
    }
    let obs_len = observe_vars.len();
    let total_vars = obs_len.saturating_add(action_vars.len());
    for i in (0..total_vars).rev() {
        let entry = if i < obs_len {
            observe_vars.get(i)
        } else {
            action_vars.get(i.saturating_sub(obs_len))
        };
        let Some((name, expr)) = entry else {
            continue;
        };
        if needed_var_names.contains(&name.as_str()) {
            needed_var_indices.push(i);
            let _ = expr_all_nodes(expr, &mut |node| {
                if let Node::Slot(Slot::Var(dep)) = node
                    && !needed_var_names.contains(&dep.as_str())
                {
                    needed_var_names.push(dep.as_str());
                }
                record_node_slot_needs(node, needed_attrs, needs_contract_maps);
                true
            });
        }
    }
    needed_var_indices.reverse();
    needed_var_indices
}

/// Builds the immutable per-`(action, chain, plan_mask)` quote DAG, needed observed-read index
/// list, transitive needed variable indices, and referenced attribute set once per unique action
/// configuration.
fn build_action_resolve_template(
    provider: &CompiledProvider,
    resource: &CompiledResource,
    chain: Chain,
    action: &ProviderAction,
    plan: PlanValues,
) -> ActionResolveTemplate {
    let (quote_nodes, initial_ready) = build_pre_route_quote_plan(provider, chain, action, plan);
    let active_quote_nodes = if initial_ready.is_empty() {
        &[][..]
    } else {
        quote_nodes.as_slice()
    };
    let needed_names = collect_needed_read_call_ids(action, active_quote_nodes);
    let obs_recipe = resource.observation(chain);
    let mut needed_reads: SmallVec<[NeededResolveReadMeta; 4]> = SmallVec::new();
    if !needed_names.is_empty()
        && let Some(obs_recipe) = obs_recipe
    {
        for (idx, read_spec) in obs_recipe.reads.iter().enumerate() {
            if read_spec.for_each.is_none()
                && let Some(call_spec) = read_spec.call()
                && needed_names.contains(&read_spec.name.as_str())
            {
                needed_reads.push(NeededResolveReadMeta {
                    read_idx: idx,
                    cache_key: single_cacheable_attr_of_call(call_spec),
                });
            }
        }
    }

    let mut needed_var_names: SmallVec<[&str; 4]> = SmallVec::new();
    let mut needed_attrs: SmallVec<[AttrName; 4]> = SmallVec::new();
    let mut needs_contract_maps = false;

    visit_resolve_active_exprs(action, |expr| {
        let _ = expr_all_nodes(expr, &mut |node| {
            if let Node::Slot(Slot::Var(name)) = node
                && !needed_var_names.contains(&name.as_str())
            {
                needed_var_names.push(name.as_str());
            }
            record_node_slot_needs(node, &mut needed_attrs, &mut needs_contract_maps);
            true
        });
    });

    // Backward closure over `observe.vars` ++ `action.vars` (preserving shadowing fallback when an
    // action var fails at runtime and falls back to an earlier observe var of the same name).
    let observe_vars = obs_recipe.map_or(&[][..], |o| o.vars.as_slice());
    let needed_var_indices = collect_needed_var_indices(
        observe_vars,
        action.vars.as_slice(),
        &mut needed_var_names,
        &mut needed_attrs,
        &mut needs_contract_maps,
    );

    for node in active_quote_nodes {
        if let Some(quote_spec) = action.quotes.get(node.quote_idx) {
            let _ = provider_call_all_nodes(&quote_spec.call, &mut |n| {
                record_node_slot_needs(n, &mut needed_attrs, &mut needs_contract_maps);
                true
            });
        }
    }

    if let Some(obs_recipe) = obs_recipe {
        for meta in &needed_reads {
            if let Some(call_spec) = obs_recipe.reads.get(meta.read_idx).and_then(|r| r.call()) {
                let _ = provider_call_all_nodes(call_spec, &mut |n| {
                    record_node_slot_needs(n, &mut needed_attrs, &mut needs_contract_maps);
                    true
                });
            }
        }
    }

    let mut quantity_attrs: SmallVec<[AttrName; 2]> = SmallVec::new();
    for (name, spec) in &resource.header.spec.attrs {
        if matches!(spec.kind, AttrKind::Quantity { .. }) {
            quantity_attrs.push(copy_attr_name(name));
        }
    }
    let single_quantity_attr = if quantity_attrs.len() == 1 {
        quantity_attrs.first().map(copy_attr_name)
    } else {
        None
    };
    let static_reversibility = match &action.reversibility.node {
        Node::Builtin {
            id: BuiltinId::Reversible,
            args,
        } if args.is_empty() => Some(Reversibility::Reversible),
        Node::Builtin {
            id: BuiltinId::Permanent,
            args,
        } if args.is_empty() => Some(Reversibility::Permanent),
        _ => None,
    };

    ActionResolveTemplate {
        quote_nodes,
        initial_ready,
        needed_reads,
        needed_var_indices,
        needed_attrs,
        needs_contract_maps,
        single_quantity_attr,
        quantity_attrs,
        static_reversibility,
    }
}

fn single_cacheable_attr_of_call(call: &ProviderCall) -> ResolveReadCacheKeyKind {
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
            ResolveReadCacheKeyKind::Static,
            ResolveReadCacheKeyKind::SingleAttr,
        )
    } else {
        ResolveReadCacheKeyKind::Uncacheable
    }
}

/// Collects the observed read names whose [`ReadCallId`] can be consulted while resolving `action`.
fn collect_needed_read_call_ids<'a>(
    action: &'a ProviderAction,
    quote_nodes: &[QuoteNodeTemplate],
) -> SmallVec<[&'a str; 4]> {
    let mut needed: SmallVec<[&'a str; 4]> = SmallVec::new();
    for node in quote_nodes {
        if let Some(quote_spec) = action.quotes.get(node.quote_idx)
            && quote_spec.call.target.is_some()
            && let ProviderPin::AttestedBy(expr) = &quote_spec.call.pin
            && let Some(read_name) = first_read_slot_name(expr)
            && !needed.contains(&read_name)
        {
            needed.push(read_name);
        }
    }
    for flow in &action.consumes {
        let mut current = &flow.amount;
        while let Node::Coerce { inner, .. } = &current.node {
            current = inner;
        }
        if let Node::Slot(Slot::Read(name)) = &current.node
            && !needed.contains(&name.as_str())
        {
            needed.push(name.as_str());
        }
    }
    needed
}

#[expect(
    clippy::too_many_arguments,
    reason = "recomputes canonical ReadCallIds from observed reads without mutating ObservedState"
)]
pub(crate) fn recompute_read_call_ids(
    resource: &CompiledResource,
    provider: &CompiledProvider,
    desired: &DesiredResource,
    holder: Address,
    block: &BlockRef,
    max_slippage_bps: Bps,
    attrs: &BTreeMap<String, RecipeValue>,
    contracts: &BTreeMap<String, Address>,
    deployments: &BTreeMap<String, Address>,
    reads: &ReadValues,
) -> BTreeMap<String, ReadCallId> {
    let mut out = BTreeMap::new();
    let Some(obs_recipe) = resource.observation(desired.chain) else {
        return out;
    };
    let reads_ref = ReadMapRef::Values(reads);
    let ctx = ActionScopeCtx {
        holder,
        block,
        max_slippage_bps,
        desired,
        attrs,
        contracts,
        deployments,
        reads: reads_ref,
        quotes: None,
        vars: None,
        plan: PlanValues::default(),
    };
    let scope = ctx.to_scope();
    for read_spec in &obs_recipe.reads {
        if read_spec.for_each.is_some() {
            continue;
        }
        let Some(call_spec) = read_spec.call() else {
            continue;
        };
        if !matches!(
            reads.get(read_spec.name.as_str()),
            Some(ReadEntry::Single(Observed::Known(_)))
        ) {
            continue;
        }
        if let Ok((_, eth_call)) =
            prepare_provider_eth_call(call_spec, provider, desired.chain, &scope, reads_ref, None)
        {
            out.insert(String::from(read_spec.name.as_str()), eth_call.id);
        }
    }
    out
}

fn read_cache_key_for_meta(
    res_ptr: *const CompiledResource,
    desired: &DesiredResource,
    meta: &NeededResolveReadMeta,
) -> Option<ResolveReadIdCacheKey> {
    match &meta.cache_key {
        ResolveReadCacheKeyKind::Uncacheable => None,
        ResolveReadCacheKeyKind::Static => Some((
            res_ptr,
            meta.read_idx,
            desired.chain,
            ReadCacheAttrKey::None,
        )),
        ResolveReadCacheKeyKind::SingleAttr(attr) => desired.attrs.get(attr).and_then(|v| {
            let k = match v {
                AttrValue::Asset(a) => ReadCacheAttrKey::Asset(*a),
                AttrValue::Address(addr) => ReadCacheAttrKey::Address(*addr),
                _ => return None,
            };
            Some((res_ptr, meta.read_idx, desired.chain, k))
        }),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "recomputes canonical ReadCallIds for pre-indexed observed reads with cross-request caching"
)]
fn resolve_read_call_ids_cached(
    resource: &CompiledResource,
    provider: &CompiledProvider,
    desired: &DesiredResource,
    holder: Address,
    block: &BlockRef,
    max_slippage_bps: Bps,
    attrs: &BTreeMap<String, RecipeValue>,
    contracts: &BTreeMap<String, Address>,
    deployments: &BTreeMap<String, Address>,
    reads: &ReadValues,
    metas: &[NeededResolveReadMeta],
    read_id_cache: &mut FastHashMap<ResolveReadIdCacheKey, ReadCallId>,
) -> BTreeMap<String, ReadCallId> {
    let mut out = BTreeMap::new();
    let Some(obs_recipe) = resource.observation(desired.chain) else {
        return out;
    };
    let res_ptr = std::ptr::from_ref(resource);
    let reads_ref = ReadMapRef::Values(reads);
    let mut scope_opt: Option<Scope<'_>> = None;
    let ctx = ActionScopeCtx {
        holder,
        block,
        max_slippage_bps,
        desired,
        attrs,
        contracts,
        deployments,
        reads: reads_ref,
        quotes: None,
        vars: None,
        plan: PlanValues::default(),
    };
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
        let cache_key = read_cache_key_for_meta(res_ptr, desired, meta);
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

const fn plan_values_from_request(
    quantity: &RequestQuantity,
    observed: Option<U256>,
    deadline: u64,
) -> PlanValues {
    let mut plan = PlanValues {
        amount: None,
        amount0: None,
        amount1: None,
        coupled_increase: None,
        observed,
        deadline: Some(deadline),
    };
    match quantity {
        RequestQuantity::None | RequestQuantity::Bucket(_) => {}
        RequestQuantity::Delta(v) | RequestQuantity::Whole(v) | RequestQuantity::Initial(v) => {
            plan.amount = Some(*v);
        }
        RequestQuantity::Pair { amount0, amount1 }
        | RequestQuantity::PairBucket {
            amount0, amount1, ..
        } => {
            plan.amount0 = Some(*amount0);
            plan.amount1 = Some(*amount1);
        }
    }
    plan
}

fn check_quote_call_or_target<'q>(
    expr: &'q TypedExpr,
    plan: PlanValues,
    deps: &mut SmallVec<[&'q str; 2]>,
) -> bool {
    let runnable = expr_all_nodes(expr, &mut |node| match node {
        Node::Slot(Slot::Plan(PlanVar::Amount)) if plan.amount.is_none() => false,
        Node::Slot(Slot::Plan(PlanVar::Amount0)) if plan.amount0.is_none() => false,
        Node::Slot(Slot::Plan(PlanVar::Amount1)) if plan.amount1.is_none() => false,
        Node::Slot(Slot::Quote(dep)) => {
            let dep_name = dep.as_str();
            if !deps.contains(&dep_name) {
                deps.push(dep_name);
            }
            true
        }
        _ => true,
    });
    debug_assert_eq!(
        runnable,
        !((plan.amount.is_none() && expr_uses_plan_var(expr, PlanVar::Amount))
            || (plan.amount0.is_none() && expr_uses_plan_var(expr, PlanVar::Amount0))
            || (plan.amount1.is_none() && expr_uses_plan_var(expr, PlanVar::Amount1))),
        "single-pass unbound PlanVar scan must match expr_uses_plan_var"
    );
    runnable
}

fn resolve_static_manifest_contract(
    provider: &CompiledProvider,
    chain: Chain,
    call: &ProviderCall,
) -> Option<(Address, String)> {
    if call.target.is_some() {
        return None;
    }
    let Ok(CallNamespace::Contract(contract)) =
        provider
            .namespaces
            .resolve(call.namespace.as_str(), chain, call.call.span)
    else {
        return None;
    };
    let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
        return None;
    };
    Some((contract.address, String::from(contract_id.as_str())))
}

fn collect_pin_quote_deps<'q>(pin: &'q ProviderPin, deps: &mut SmallVec<[&'q str; 2]>) {
    let pin_expr: Option<&TypedExpr> = match pin {
        ProviderPin::AttestedBy(expr) => Some(expr),
        ProviderPin::ManifestExpr(expr) | ProviderPin::CloneOfExpr(expr) => Some(expr.as_ref()),
        ProviderPin::Manifest(_)
        | ProviderPin::CloneOf(_)
        | ProviderPin::B20
        | ProviderPin::Observed => None,
    };
    if let Some(expr) = pin_expr {
        let _ = expr_all_nodes(expr, &mut |node| {
            if let Node::Slot(Slot::Quote(dep)) = node
                && !deps.contains(&dep.as_str())
            {
                deps.push(dep.as_str());
            }
            true
        });
    }
}

/// Analyzes `action.quotes` in a single AST pass per quote to filter out quotes requiring unbound
/// plan variables and build an indexed quote dependency graph + initial ready list.
fn build_pre_route_quote_plan(
    provider: &CompiledProvider,
    chain: Chain,
    action: &ProviderAction,
    plan: PlanValues,
) -> (Vec<QuoteNodeTemplate>, Vec<usize>) {
    if action.quotes.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut candidates: Vec<(usize, &str, SmallVec<[&str; 2]>)> =
        Vec::with_capacity(action.quotes.len());
    for (quote_idx, quote_spec) in action.quotes.iter().enumerate() {
        let mut deps: SmallVec<[&str; 2]> = SmallVec::new();
        if !check_quote_call_or_target(&quote_spec.call.call, plan, &mut deps) {
            continue;
        }
        if let Some(target) = &quote_spec.call.target
            && !check_quote_call_or_target(target, plan, &mut deps)
        {
            continue;
        }
        collect_pin_quote_deps(&quote_spec.call.pin, &mut deps);
        candidates.push((quote_idx, quote_spec.name.as_str(), deps));
    }

    if candidates.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let name_index: Option<FastHashMap<&str, SmallVec<[usize; 1]>>> = if candidates.len() > 16 {
        let mut map: FastHashMap<&str, SmallVec<[usize; 1]>> =
            FastHashMap::with_capacity_and_hasher(candidates.len(), FastBytesBuildHasher);
        for (node_idx, (_, name, _)) in candidates.iter().enumerate() {
            map.entry(*name).or_default().push(node_idx);
        }
        Some(map)
    } else {
        None
    };

    let mut nodes: Vec<QuoteNodeTemplate> = candidates
        .iter()
        .map(|(quote_idx, _, deps)| QuoteNodeTemplate {
            quote_idx: *quote_idx,
            has_quote_deps: !deps.is_empty(),
            initial_remaining_deps: 0,
            dependents: SmallVec::new(),
            static_manifest: action
                .quotes
                .get(*quote_idx)
                .and_then(|q| resolve_static_manifest_contract(provider, chain, &q.call)),
        })
        .collect();

    let mut ready_quotes = Vec::new();
    for (node_idx, (_, _, deps)) in candidates.iter().enumerate() {
        if deps.is_empty() {
            ready_quotes.push(node_idx);
            continue;
        }
        let mut blocked = false;
        let mut dep_count: usize = 0;
        for &dep_name in deps {
            let mut matched = false;
            if let Some(map) = name_index.as_ref() {
                if let Some(dep_indices) = map.get(dep_name) {
                    for &dep_idx in dep_indices {
                        if let Some(dep_node) = nodes.get_mut(dep_idx) {
                            dep_node.dependents.push(node_idx);
                        }
                        matched = true;
                    }
                }
            } else {
                for (dep_idx, (_, name, _)) in candidates.iter().enumerate() {
                    if *name == dep_name {
                        if let Some(dep_node) = nodes.get_mut(dep_idx) {
                            dep_node.dependents.push(node_idx);
                        }
                        matched = true;
                    }
                }
            }
            if matched {
                dep_count = dep_count.saturating_add(1);
            } else {
                blocked = true;
                break;
            }
        }
        if let Some(node) = nodes.get_mut(node_idx) {
            node.initial_remaining_deps = if blocked { usize::MAX } else { dep_count };
        }
    }

    (nodes, ready_quotes)
}

fn unavailable_quote_dependency(
    call: &ProviderCall,
    resolved: &BTreeMap<String, ReadEntry>,
) -> Option<UnavailableReason> {
    unavailable_provider_call_quote_dep(call, resolved)
}

type Eip55Cache = FastHashMap<Address, [u8; 42]>;

fn format_eip55_stack(address: Address) -> [u8; 42] {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut lower = [0_u8; 40];
    let raw = address.as_slice();
    for i in 0..20_usize {
        let byte = raw.get(i).copied().unwrap_or(0);
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        let base = i.saturating_mul(2);
        if let Some(slot) = lower.get_mut(base) {
            *slot = HEX_LOWER.get(hi).copied().unwrap_or(b'0');
        }
        if let Some(slot) = lower.get_mut(base.saturating_add(1)) {
            *slot = HEX_LOWER.get(lo).copied().unwrap_or(b'0');
        }
    }
    let hash = keccak256(lower);
    let h_slice = hash.as_slice();
    let mut out = [0_u8; 42];
    if let Some(prefix) = out.get_mut(..2) {
        prefix.copy_from_slice(b"0x");
    }
    for i in 0..20_usize {
        let byte = raw.get(i).copied().unwrap_or(0);
        let h_byte = h_slice.get(i).copied().unwrap_or(0);
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        let hi_tbl = if hi >= 10 && (h_byte >> 4) >= 8 {
            HEX_UPPER
        } else {
            HEX_LOWER
        };
        let lo_tbl = if lo >= 10 && (h_byte & 0x0f) >= 8 {
            HEX_UPPER
        } else {
            HEX_LOWER
        };
        let base = 2_usize.saturating_add(i.saturating_mul(2));
        if let Some(slot) = out.get_mut(base) {
            *slot = hi_tbl.get(hi).copied().unwrap_or(b'0');
        }
        if let Some(slot) = out.get_mut(base.saturating_add(1)) {
            *slot = lo_tbl.get(lo).copied().unwrap_or(b'0');
        }
    }
    out
}

fn eip55_cached<S: BuildHasher>(
    cache: &mut HashMap<Address, [u8; 42], S>,
    address: Address,
) -> &[u8; 42] {
    cache
        .entry(address)
        .or_insert_with(|| format_eip55_stack(address))
}

fn eval_active_vars(
    active: &ActiveRequest<'_>,
    max_slippage_bps: Bps,
    quotes: ReadMapRef<'_>,
) -> BTreeMap<String, RecipeValue> {
    if active.template.needed_var_indices.is_empty() {
        return BTreeMap::new();
    }
    let mut vars_map: BTreeMap<String, RecipeValue> = BTreeMap::new();
    let observe_vars = active
        .resource
        .observation(active.chain)
        .map_or(&[][..], |o| o.vars.as_slice());
    let obs_len = observe_vars.len();
    let reads_ref = ReadMapRef::Values(&active.res_obs.reads);
    for &idx in &active.template.needed_var_indices {
        let entry = if idx < obs_len {
            observe_vars.get(idx)
        } else {
            active.action.vars.get(idx.saturating_sub(obs_len))
        };
        let Some((name, expr)) = entry else {
            continue;
        };
        let ctx = ActionScopeCtx {
            holder: active.holder,
            block: &active.block,
            max_slippage_bps,
            desired: active.desired,
            attrs: &active.attrs,
            contracts: &active.contract_maps.contracts,
            deployments: &active.contract_maps.deployments,
            reads: reads_ref,
            quotes: Some(quotes),
            vars: Some(&vars_map),
            plan: active.plan,
        };
        if let Ok(val) = eval(expr, &ctx.to_scope()) {
            vars_map.insert(String::from(name.as_str()), val);
        }
    }
    vars_map
}

fn resolve_active(
    mut active: ActiveRequest<'_>,
    max_slippage_bps: Bps,
    eip55_cache: &mut Eip55Cache,
) -> Result<ResolvedTransition, ResolveError> {
    let raw_quotes = std::mem::take(&mut active.resolved_quotes);
    let quotes = ReadValues::from(raw_quotes);
    let reads_ref = ReadMapRef::Values(&active.res_obs.reads);
    let quotes_ref = ReadMapRef::Values(&quotes);
    let vars_map = eval_active_vars(&active, max_slippage_bps, quotes_ref);

    let ctx = ActionScopeCtx {
        holder: active.holder,
        block: &active.block,
        max_slippage_bps,
        desired: active.desired,
        attrs: &active.attrs,
        contracts: &active.contract_maps.contracts,
        deployments: &active.contract_maps.deployments,
        reads: reads_ref,
        quotes: Some(quotes_ref),
        vars: (!vars_map.is_empty()).then_some(&vars_map),
        plan: active.plan,
    };
    let mut scope_opt: Option<Scope<'_>> = None;
    let bucket_id = match active.request.quantity {
        RequestQuantity::Bucket(id) | RequestQuantity::PairBucket { bucket: id, .. } => Some(id),
        RequestQuantity::None
        | RequestQuantity::Delta(_)
        | RequestQuantity::Whole(_)
        | RequestQuantity::Initial(_)
        | RequestQuantity::Pair { .. } => None,
    };

    let consumes = resolve_consumes(&active, &ctx, &mut scope_opt, quotes_ref, bucket_id)?;
    let mut yields = resolve_yields(&active, &ctx, &mut scope_opt, quotes_ref, bucket_id)?;
    let approvals = resolve_approvals(&active, &ctx, &mut scope_opt, quotes_ref, bucket_id)?;
    let preconditions = if active.action.preconditions.is_empty() {
        Vec::new()
    } else {
        let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
        resolve_early_preconditions(active.action, scope, reads_ref, quotes_ref)
    };
    let receipt_rules = if active.action.yields_discovered.is_empty() {
        ReceiptRules {
            binds: active.action.binds.as_ref().map(|b| IdBindingRule {
                emitter: b.emitter,
                to: active.holder,
            }),
            yields: Vec::new(),
            outputs: Vec::new(),
        }
    } else {
        let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
        resolve_receipt_rules(&active, scope, eip55_cache)?
    };
    for idx in 0..receipt_rules.yields.len() {
        let rule_idx = u16::try_from(idx).map_err(|_| ResolveError::InvalidOutput {
            field: "yields_discovered",
        })?;
        yields.push(YieldSpec {
            asset: YieldAsset::Discovered { rule: rule_idx },
            class: YieldClass::Discovered,
            enforced: Enforced::None,
            rate: RateKind::Variable,
        });
    }

    let reversibility = if let Some(rev) = active.template.static_reversibility {
        rev
    } else {
        let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
        let RecipeValue::Reversibility(rev) = eval(&active.action.reversibility, scope)? else {
            return Err(ResolveError::InvalidOutput {
                field: "reversibility",
            });
        };
        rev
    };

    let followed_by = active
        .action
        .followed_by
        .iter()
        .map(copy_attr_name)
        .collect();

    let recipe = RecipeHandle {
        resource: copy_type_ref(&active.desired.type_ref),
        action: copy_transition_key(&active.request.transition),
    };

    Ok(ResolvedTransition {
        request: active.request,
        chain: active.chain,
        holder: active.holder,
        consumes,
        yields,
        approvals,
        preconditions,
        gate: GateOutcome::Open,
        followed_by,
        completion: active.action.completion,
        reversibility,
        receipt_rules,
        gas_hint: active.action.gas_hint,
        recipe,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OriginKeyMode {
    Skip,
    TrackTextOverrides,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectCoerceMode {
    ExactOnly,
    AllowAddressToAsset,
}

fn resolve_receipt_rules(
    active: &ActiveRequest<'_>,
    scope: &Scope<'_>,
    eip55_cache: &mut Eip55Cache,
) -> Result<ReceiptRules, ResolveError> {
    let binds = active.action.binds.as_ref().map(|b| IdBindingRule {
        emitter: b.emitter,
        to: active.holder,
    });

    let mut yields = Vec::with_capacity(active.action.yields_discovered.len());
    for yd in &active.action.yields_discovered {
        let origin_mode = match &yd.asset_form {
            YieldAssetForm::LogEmitter | YieldAssetForm::LogField(_) => OriginKeyMode::Skip,
            YieldAssetForm::NativeIf {
                wrapped_map_read, ..
            } if matches!(
                active.res_obs.reads.get(wrapped_map_read.as_str()),
                Some(ReadEntry::Keyed(map)) if !map.is_empty()
            ) =>
            {
                OriginKeyMode::TrackTextOverrides
            }
            YieldAssetForm::ProgramTable { table_read, .. }
                if matches!(
                    active.res_obs.reads.get(table_read.as_str()),
                    Some(ReadEntry::Keyed(table)) if !table.is_empty()
                ) =>
            {
                OriginKeyMode::TrackTextOverrides
            }
            YieldAssetForm::NativeIf { .. } | YieldAssetForm::ProgramTable { .. } => {
                OriginKeyMode::Skip
            }
        };
        let (emitters, text_origin_overrides) =
            resolve_yield_emitters(&yd.emitters, active, scope, origin_mode)?;

        let mut filter = Vec::with_capacity(yd.filter.len());
        for (field_name, expr) in &yd.filter {
            let abi_val = if let Some(fast) = eval_abi_filter_fast(expr, active) {
                fast
            } else {
                let val = eval(expr, scope)?;
                recipe_value_to_abi_filter(&val).ok_or(ResolveError::InvalidOutput {
                    field: "yields_discovered.filter",
                })?
            };
            filter.push((String::from(field_name.as_str()), abi_val));
        }

        let resolved_asset = resolve_yield_asset_form(
            &yd.asset_form,
            active,
            &emitters,
            &text_origin_overrides,
            eip55_cache,
        );

        yields.push(YieldRule {
            source: copy_resource_address(&active.request.resource),
            policy: None,
            event: copy_event(&yd.event),
            emitters,
            filter,
            asset_field: resolved_asset.asset_field,
            amount_field: String::from(yd.amount_field.as_str()),
            native_alias: resolved_asset.native_alias,
            program_assets: resolved_asset.program_assets,
        });
    }

    Ok(ReceiptRules {
        binds,
        yields,
        outputs: Vec::new(),
    })
}

type ResolvedEmitters = (BTreeMap<Address, Address>, HashMap<Address, String>);

struct ResolvedYieldAsset {
    asset_field: Option<String>,
    native_alias: Option<Address>,
    program_assets: BTreeMap<(Address, U256), AssetId>,
}

fn eval_address_fast(
    expr: &TypedExpr,
    active: &ActiveRequest<'_>,
    coerce_mode: DirectCoerceMode,
) -> Option<Address> {
    let inner = match &expr.node {
        Node::Coerce {
            coercion: Coercion::AddressToAsset,
            inner,
        } if coerce_mode == DirectCoerceMode::AllowAddressToAsset => inner.as_ref(),
        Node::Coerce {
            coercion: Coercion::AssetToAddress,
            inner,
        } if coerce_mode == DirectCoerceMode::ExactOnly => {
            if let Node::Slot(Slot::Attr(name)) = &inner.node
                && let Some(RecipeValue::Asset(a)) = active.attrs.get(name.as_str())
            {
                return asset_address(*a);
            }
            return None;
        }
        Node::Coerce { .. } => return None,
        _ => expr,
    };
    match &inner.node {
        Node::Literal(Literal::Address(a)) => Some(*a),
        Node::Slot(Slot::Account) => Some(active.holder),
        Node::Slot(Slot::Attr(name)) => match active.attrs.get(name.as_str()) {
            Some(RecipeValue::Address(a)) => Some(*a),
            _ => None,
        },
        Node::Slot(Slot::Contract(name)) => {
            active.contract_maps.contracts.get(name.as_str()).copied()
        }
        Node::Slot(Slot::Deployment(name)) => {
            active.contract_maps.deployments.get(name.as_str()).copied()
        }
        Node::Slot(Slot::Read(name)) => match active.res_obs.reads.get(name.as_str()) {
            Some(ReadEntry::Single(Observed::Known(AbiValue::Address(a)))) => Some(*a),
            _ => None,
        },
        Node::Field {
            base,
            position,
            name,
        } => {
            let Node::Slot(Slot::Read(r)) = &base.node else {
                return None;
            };
            let Some(ReadEntry::Single(Observed::Known(AbiValue::Tuple(fields)))) =
                active.res_obs.reads.get(r.as_str())
            else {
                return None;
            };
            fields.get(*position).and_then(|(found, val)| {
                let ok = name.is_none() || found.as_deref() == name.as_deref();
                match (ok, val) {
                    (true, AbiValue::Address(a)) => Some(*a),
                    _ => None,
                }
            })
        }
        _ => None,
    }
}

fn eval_asset_fast(expr: &TypedExpr, active: &ActiveRequest<'_>) -> Option<AssetId> {
    match &expr.node {
        Node::Slot(Slot::Attr(name)) => match active.attrs.get(name.as_str()) {
            Some(RecipeValue::Asset(a)) => Some(*a),
            _ => None,
        },
        Node::Coerce {
            coercion: Coercion::AddressToAsset,
            inner,
        } => eval_address_fast(inner, active, DirectCoerceMode::ExactOnly)
            .map(|a| AssetId::erc20(active.chain, a)),
        _ => None,
    }
}

fn eval_uint_fast(
    expr: &TypedExpr,
    active: &ActiveRequest<'_>,
    quotes: &BTreeMap<String, ReadEntry>,
) -> Option<U256> {
    eval_uint_fast_ref(expr, active, ReadMapRef::Map(quotes))
}

fn eval_uint_fast_ref(
    expr: &TypedExpr,
    active: &ActiveRequest<'_>,
    quotes: ReadMapRef<'_>,
) -> Option<U256> {
    match &expr.node {
        Node::Literal(Literal::Uint(v)) => Some(*v),
        Node::Slot(Slot::Plan(PlanVar::Amount)) => active.plan.amount,
        Node::Slot(Slot::Plan(PlanVar::Amount0)) => active.plan.amount0,
        Node::Slot(Slot::Plan(PlanVar::Amount1)) => active.plan.amount1,
        Node::Slot(Slot::Plan(PlanVar::Observed)) => active.plan.observed,
        Node::Slot(Slot::Plan(PlanVar::Deadline)) => active.plan.deadline.map(U256::from),
        Node::Slot(Slot::Attr(n)) => match active.attrs.get(n.as_str()) {
            Some(RecipeValue::Uint(v)) => Some(*v),
            _ => None,
        },
        Node::Slot(Slot::Quote(n)) => match quotes.get(n.as_str()) {
            Some(ReadEntry::Single(Observed::Known(AbiValue::Uint(v, _)))) => Some(*v),
            _ => None,
        },
        Node::Slot(Slot::Read(n)) => match active.res_obs.reads.get(n.as_str()) {
            Some(ReadEntry::Single(Observed::Known(AbiValue::Uint(v, _)))) => Some(*v),
            _ => None,
        },
        Node::Slot(Slot::Id) => match active.res_obs.reads.get(BOUND_ID_READ_KEY) {
            Some(ReadEntry::Single(Observed::Known(AbiValue::Uint(v, _)))) => Some(*v),
            _ => None,
        },
        Node::Field {
            base,
            position,
            name,
        } => {
            let Node::Slot(Slot::Read(r)) = &base.node else {
                return None;
            };
            let Some(ReadEntry::Single(Observed::Known(AbiValue::Tuple(fields)))) =
                active.res_obs.reads.get(r.as_str())
            else {
                return None;
            };
            fields.get(*position).and_then(|(found, val)| {
                let ok = name.is_none() || found.as_deref() == name.as_deref();
                match (ok, val) {
                    (true, AbiValue::Uint(v, _)) => Some(*v),
                    _ => None,
                }
            })
        }
        _ => None,
    }
}

fn eval_abi_filter_fast(expr: &TypedExpr, active: &ActiveRequest<'_>) -> Option<AbiValue> {
    match &expr.node {
        Node::Slot(Slot::Account) => Some(AbiValue::Address(active.holder)),
        Node::Slot(Slot::Contract(name)) => active
            .contract_maps
            .contracts
            .get(name.as_str())
            .copied()
            .map(AbiValue::Address),
        Node::Slot(Slot::Deployment(name)) => active
            .contract_maps
            .deployments
            .get(name.as_str())
            .copied()
            .map(AbiValue::Address),
        Node::Slot(Slot::Id) => match active.res_obs.reads.get(BOUND_ID_READ_KEY) {
            Some(ReadEntry::Single(Observed::Known(AbiValue::Uint(id, _)))) => {
                Some(AbiValue::Uint(*id, 256))
            }
            _ => None,
        },
        Node::Slot(Slot::Read(name)) => match active.res_obs.reads.get(name.as_str()) {
            Some(ReadEntry::Single(Observed::Known(val))) => match val {
                AbiValue::Bool(b) => Some(AbiValue::Bool(*b)),
                AbiValue::Uint(u, _) => Some(AbiValue::Uint(*u, 256)),
                AbiValue::Int(i, _) => Some(AbiValue::Int(*i, 256)),
                AbiValue::Address(a) => Some(AbiValue::Address(*a)),
                AbiValue::FixedBytes(b, n) => Some(AbiValue::FixedBytes(*b, *n)),
                _ => None,
            },
            _ => None,
        },
        Node::Literal(Literal::Address(a)) => Some(AbiValue::Address(*a)),
        Node::Literal(Literal::Bool(b)) => Some(AbiValue::Bool(*b)),
        Node::Literal(Literal::Uint(u)) => Some(AbiValue::Uint(*u, 256)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum DirectForProj<'a> {
    KeyVar,
    ValueVar,
    ValueField {
        position: usize,
        name: Option<&'a str>,
    },
}

fn match_direct_for_proj<'a>(
    expr: &'a TypedExpr,
    key_var: Option<&str>,
    value_var: &str,
    coerce_mode: DirectCoerceMode,
) -> Option<DirectForProj<'a>> {
    let (inner, coerced_to_asset) = match &expr.node {
        Node::Coerce {
            coercion: Coercion::AddressToAsset,
            inner,
        } if coerce_mode == DirectCoerceMode::AllowAddressToAsset => (inner.as_ref(), true),
        Node::Coerce { .. } => return None,
        _ => (expr, false),
    };
    match &inner.node {
        Node::Local(name) if name.as_str() == value_var => Some(DirectForProj::ValueVar),
        Node::Local(name) if !coerced_to_asset && key_var.is_some_and(|kv| name.as_str() == kv) => {
            Some(DirectForProj::KeyVar)
        }
        Node::Field {
            base,
            position,
            name,
        } if matches!(&base.node, Node::Local(n) if n.as_str() == value_var) => {
            Some(DirectForProj::ValueField {
                position: *position,
                name: name.as_deref(),
            })
        }
        _ => None,
    }
}

fn extract_abi_addr(proj: DirectForProj<'_>, abi: &AbiValue) -> Option<Address> {
    match proj {
        DirectForProj::ValueVar => match abi {
            AbiValue::Address(a) => Some(*a),
            _ => None,
        },
        DirectForProj::ValueField { position, name } => {
            let AbiValue::Tuple(fields) = abi else {
                return None;
            };
            let (found_name, val) = fields.get(position)?;
            if name.is_some() && found_name.as_deref() != name {
                return None;
            }
            match val {
                AbiValue::Address(a) => Some(*a),
                _ => None,
            }
        }
        DirectForProj::KeyVar => None,
    }
}

fn try_resolve_synthesized_literal_emitters(
    comp: &crate::recipe::TypedFor,
    key_expr: &TypedExpr,
    active: &ActiveRequest<'_>,
) -> Option<ResolvedEmitters> {
    if comp.key_var.is_some() {
        return None;
    }
    let Node::List(items) = &comp.collection.node else {
        return None;
    };
    if items.len() > MAX_COLLECTION {
        return None;
    }
    let key_ok = matches!(
        &key_expr.node,
        Node::Field { base, position: 0, name }
            if matches!(&base.node, Node::Local(n) if n == &comp.value_var)
                && name.as_deref() == Some("k")
    );
    let val_ok = matches!(
        &comp.value.node,
        Node::Field { base, position: 1, name }
            if matches!(&base.node, Node::Local(n) if n == &comp.value_var)
                && name.as_deref() == Some("v")
    );
    if !key_ok || !val_ok {
        return None;
    }
    let mut emitters: BTreeMap<Address, Address> = BTreeMap::new();
    for item in items {
        let Node::Tuple(fields) = &item.node else {
            return None;
        };
        let [(Some(kn), ke), (Some(vn), ve)] = fields.as_slice() else {
            return None;
        };
        if kn != "k" || vn != "v" {
            return None;
        }
        let emitter_addr = eval_address_fast(ke, active, DirectCoerceMode::ExactOnly)?;
        let origin_addr = eval_address_fast(ve, active, DirectCoerceMode::AllowAddressToAsset)?;
        if emitters.insert(emitter_addr, origin_addr).is_some() {
            return None;
        }
    }
    Some((emitters, HashMap::new()))
}

fn try_resolve_keyed_for_emitters(
    comp: &crate::recipe::TypedFor,
    key_expr: &TypedExpr,
    active: &ActiveRequest<'_>,
    origin_mode: OriginKeyMode,
) -> Option<ResolvedEmitters> {
    let Node::Slot(Slot::Read(read_name)) = &comp.collection.node else {
        return None;
    };
    let ReadEntry::Keyed(entries) = active.res_obs.reads.get(read_name.as_str())? else {
        return None;
    };
    if entries.len() > MAX_COLLECTION {
        return None;
    }
    let key_proj = match_direct_for_proj(
        key_expr,
        comp.key_var.as_deref(),
        comp.value_var.as_str(),
        DirectCoerceMode::ExactOnly,
    )?;
    let val_proj = match_direct_for_proj(
        &comp.value,
        comp.key_var.as_deref(),
        comp.value_var.as_str(),
        DirectCoerceMode::AllowAddressToAsset,
    )?;
    if !entries.values().all(|o| matches!(o, Observed::Known(_))) {
        return None;
    }
    let mut emitters: BTreeMap<Address, Address> = BTreeMap::new();
    let mut text_origin_overrides: HashMap<Address, String> = HashMap::new();
    for (entry_key, obs) in entries {
        let Observed::Known(abi) = obs else {
            return None;
        };
        let emitter_addr = match key_proj {
            DirectForProj::KeyVar => entry_key.parse::<Address>().ok()?,
            DirectForProj::ValueVar | DirectForProj::ValueField { .. } => {
                extract_abi_addr(key_proj, abi)?
            }
        };
        let origin_addr = match val_proj {
            DirectForProj::KeyVar => {
                if origin_mode == OriginKeyMode::TrackTextOverrides {
                    text_origin_overrides.insert(emitter_addr, String::from(entry_key.as_str()));
                }
                entry_key.parse::<Address>().unwrap_or(Address::ZERO)
            }
            DirectForProj::ValueVar | DirectForProj::ValueField { .. } => {
                extract_abi_addr(val_proj, abi)?
            }
        };
        if emitters.insert(emitter_addr, origin_addr).is_some() {
            return None;
        }
    }
    Some((emitters, text_origin_overrides))
}

/// Fast zero-intermediate-map resolution for the three canonical `yields_discovered.emitters`
/// AST forms (synthesized literal pair map, `for` map comprehension over `ReadEntry::Keyed`, and
/// direct `ReadEntry::Keyed`). Returns `None` on any non-matching shape or error so the caller
/// falls back to the general `eval(expr, scope)` path with identical error semantics.
fn try_resolve_yield_emitters_direct(
    expr: &TypedExpr,
    active: &ActiveRequest<'_>,
    origin_mode: OriginKeyMode,
) -> Option<ResolvedEmitters> {
    match &expr.node {
        Node::Slot(Slot::Read(read_name)) => {
            let ReadEntry::Keyed(entries) = active.res_obs.reads.get(read_name.as_str())? else {
                return None;
            };
            if !entries.values().all(|o| matches!(o, Observed::Known(_))) {
                return None;
            }
            let mut emitters: BTreeMap<Address, Address> = BTreeMap::new();
            for (k, obs) in entries {
                let Observed::Known(AbiValue::Address(origin)) = obs else {
                    return None;
                };
                let emitter_addr = k.parse::<Address>().ok()?;
                if emitters.insert(emitter_addr, *origin).is_some() {
                    return None;
                }
            }
            Some((emitters, HashMap::new()))
        }
        Node::For(comp) if comp.filter.is_none() => {
            let key_expr = comp.key.as_ref()?;
            try_resolve_synthesized_literal_emitters(comp, key_expr, active)
                .or_else(|| try_resolve_keyed_for_emitters(comp, key_expr, active, origin_mode))
        }
        _ => None,
    }
}

fn resolve_yield_emitters(
    expr: &TypedExpr,
    active: &ActiveRequest<'_>,
    scope: &Scope<'_>,
    origin_mode: OriginKeyMode,
) -> Result<ResolvedEmitters, ResolveError> {
    if let Some(direct) = try_resolve_yield_emitters_direct(expr, active, origin_mode) {
        return Ok(direct);
    }
    let mut emitters: BTreeMap<Address, Address> = BTreeMap::new();
    let mut text_origin_overrides: HashMap<Address, String> = HashMap::new();
    match eval(expr, scope)? {
        RecipeValue::Map(entries) => {
            for (k, v) in entries {
                let emitter_addr = match k {
                    MapKey::Address(a) => a,
                    MapKey::Text(s) => {
                        s.parse::<Address>()
                            .map_err(|_| ResolveError::InvalidOutput {
                                field: "yields_discovered.emitters",
                            })?
                    }
                    MapKey::Uint(_) => {
                        return Err(ResolveError::InvalidOutput {
                            field: "yields_discovered.emitters",
                        });
                    }
                };
                match v {
                    RecipeValue::Address(a) => {
                        emitters.insert(emitter_addr, a);
                        if !text_origin_overrides.is_empty() {
                            text_origin_overrides.remove(&emitter_addr);
                        }
                    }
                    RecipeValue::Asset(a) => {
                        let addr = asset_address(a).ok_or(ResolveError::InvalidOutput {
                            field: "yields_discovered.emitters",
                        })?;
                        emitters.insert(emitter_addr, addr);
                        if !text_origin_overrides.is_empty() {
                            text_origin_overrides.remove(&emitter_addr);
                        }
                    }
                    RecipeValue::Text(s) => {
                        let addr = s.parse::<Address>().unwrap_or(Address::ZERO);
                        emitters.insert(emitter_addr, addr);
                        if origin_mode == OriginKeyMode::TrackTextOverrides {
                            text_origin_overrides.insert(emitter_addr, s);
                        }
                    }
                    _ => {
                        return Err(ResolveError::InvalidOutput {
                            field: "yields_discovered.emitters",
                        });
                    }
                }
            }
        }
        RecipeValue::Tuple(fields) if fields.is_empty() => {}
        _ => {
            return Err(ResolveError::InvalidOutput {
                field: "yields_discovered.emitters",
            });
        }
    }
    Ok((emitters, text_origin_overrides))
}

fn resolve_yield_asset_form(
    form: &YieldAssetForm,
    active: &ActiveRequest<'_>,
    emitters: &BTreeMap<Address, Address>,
    text_origin_overrides: &HashMap<Address, String>,
    eip55_cache: &mut Eip55Cache,
) -> ResolvedYieldAsset {
    match form {
        YieldAssetForm::LogEmitter => ResolvedYieldAsset {
            asset_field: None,
            native_alias: None,
            program_assets: BTreeMap::new(),
        },
        YieldAssetForm::LogField(field) => ResolvedYieldAsset {
            asset_field: Some(String::from(field.as_str())),
            native_alias: None,
            program_assets: BTreeMap::new(),
        },
        YieldAssetForm::NativeIf {
            field,
            wrapped_map_read,
        } => {
            let mut alias: Option<Address> = None;
            if let Some(ReadEntry::Keyed(map)) = active.res_obs.reads.get(wrapped_map_read.as_str())
                && !map.is_empty()
            {
                for (emitter_addr, origin_addr) in emitters {
                    let hit = text_origin_overrides.get(emitter_addr).map_or_else(
                        || {
                            let buf = eip55_cached(eip55_cache, *origin_addr);
                            let key_str = std::str::from_utf8(buf.as_slice()).unwrap_or("");
                            map.get(key_str)
                        },
                        |text| map.get(text.as_str()),
                    );
                    if let Some(Observed::Known(AbiValue::Address(addr))) = hit {
                        alias = Some(*addr);
                        break;
                    }
                }
                if alias.is_none() {
                    for obs in map.values() {
                        if let Observed::Known(AbiValue::Address(addr)) = obs {
                            alias = Some(*addr);
                            break;
                        }
                    }
                }
            }
            ResolvedYieldAsset {
                asset_field: Some(String::from(field.as_str())),
                native_alias: alias,
                program_assets: BTreeMap::new(),
            }
        }
        YieldAssetForm::ProgramTable {
            table_read,
            program_id_field,
            asset_component,
        } => {
            let programs = if let Some(ReadEntry::Keyed(table)) =
                active.res_obs.reads.get(table_read.as_str())
                && !table.is_empty()
            {
                resolve_program_table_entries_lazy(
                    active.chain,
                    table,
                    emitters,
                    text_origin_overrides,
                    asset_component.as_deref(),
                    eip55_cache,
                )
            } else {
                BTreeMap::new()
            };
            ResolvedYieldAsset {
                asset_field: Some(String::from(program_id_field.as_str())),
                native_alias: None,
                program_assets: programs,
            }
        }
    }
}

/// Seeks each emitter's `"{orig_key}/"` prefix contiguously in the ordered `BTreeMap` table
/// (`O(E log T + M)` with a single reused prefix buffer and cached stack EIP-55 keys).
fn resolve_program_table_entries_lazy(
    chain: Chain,
    table: &BTreeMap<String, Observed<AbiValue>>,
    emitters: &BTreeMap<Address, Address>,
    text_origin_overrides: &HashMap<Address, String>,
    asset_component: Option<&str>,
    eip55_cache: &mut Eip55Cache,
) -> BTreeMap<(Address, U256), AssetId> {
    let mut programs: BTreeMap<(Address, U256), AssetId> = BTreeMap::new();
    let mut prefix_buf = [0_u8; 43];
    if let Some(slot) = prefix_buf.get_mut(42) {
        *slot = b'/';
    }
    let mut text_prefix = String::new();
    for (emitter_addr, origin_addr) in emitters {
        let prefix_str = text_origin_overrides.get(emitter_addr).map_or_else(
            || {
                let buf = eip55_cached(eip55_cache, *origin_addr);
                if let Some(dst) = prefix_buf.get_mut(..42) {
                    dst.copy_from_slice(buf.as_slice());
                }
                std::str::from_utf8(prefix_buf.as_slice()).unwrap_or("")
            },
            |text| {
                text_prefix.clear();
                text_prefix.push_str(text.as_str());
                text_prefix.push('/');
                text_prefix.as_str()
            },
        );
        append_program_table_for_prefix(
            chain,
            table,
            *emitter_addr,
            prefix_str,
            asset_component,
            &mut programs,
        );
    }
    programs
}

/// Seeks each emitter's `"{orig_key}/"` prefix contiguously in the ordered `BTreeMap` table
/// (`O(E log T + M)` with a single reused prefix buffer).
#[cfg(test)]
fn resolve_program_table_entries(
    chain: Chain,
    table: &BTreeMap<String, Observed<AbiValue>>,
    origin_keys: &BTreeMap<Address, String>,
    asset_component: Option<&str>,
) -> BTreeMap<(Address, U256), AssetId> {
    let mut programs: BTreeMap<(Address, U256), AssetId> = BTreeMap::new();
    let mut prefix = String::new();
    for (emitter_addr, orig_key) in origin_keys {
        prefix.clear();
        prefix.push_str(orig_key);
        prefix.push('/');
        append_program_table_for_prefix(
            chain,
            table,
            *emitter_addr,
            prefix.as_str(),
            asset_component,
            &mut programs,
        );
    }
    programs
}

fn append_program_table_for_prefix(
    chain: Chain,
    table: &BTreeMap<String, Observed<AbiValue>>,
    emitter_addr: Address,
    prefix: &str,
    asset_component: Option<&str>,
    programs: &mut BTreeMap<(Address, U256), AssetId>,
) {
    // All UTF-8 keys sharing `prefix` are contiguous starting at `Bound::Included(prefix)`.
    // The first key that fails `strip_prefix` is strictly beyond every matching key.
    for (entry_key, obs) in table.range::<str, _>((
        std::ops::Bound::Included(prefix),
        std::ops::Bound::Unbounded,
    )) {
        let Some(pid_str) = entry_key.strip_prefix(prefix) else {
            break;
        };
        let Some(pid) = parse_u256_decimal_fast(pid_str) else {
            continue;
        };
        let Observed::Known(val) = obs else {
            continue;
        };
        let token_addr = match (asset_component, val) {
            (None, AbiValue::Address(addr)) => Some(*addr),
            (Some(comp), AbiValue::Tuple(fields)) => fields
                .iter()
                .find(|(n, _)| n.as_deref() == Some(comp))
                .and_then(|(_, v)| match v {
                    AbiValue::Address(addr) => Some(*addr),
                    _ => None,
                }),
            _ => None,
        };
        if let Some(token) = token_addr {
            programs.insert((emitter_addr, pid), AssetId::erc20(chain, token));
        }
    }
}

fn parse_u256_decimal_fast(s: &str) -> Option<U256> {
    if !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok().map(U256::from);
    }
    U256::from_str_radix(s, 10).ok()
}

fn recipe_value_to_abi_filter(val: &RecipeValue) -> Option<AbiValue> {
    match val {
        RecipeValue::Bool(b) => Some(AbiValue::Bool(*b)),
        RecipeValue::Uint(u) => Some(AbiValue::Uint(*u, 256)),
        RecipeValue::Int(i) => Some(AbiValue::Int(*i, 256)),
        RecipeValue::Address(a) => Some(AbiValue::Address(*a)),
        RecipeValue::Asset(a) => asset_address(*a).map(AbiValue::Address),
        RecipeValue::FixedBytes(b, n) => Some(AbiValue::FixedBytes(*b, *n)),
        RecipeValue::Bytes(b) => Some(AbiValue::Bytes(Bytes::copy_from_slice(b.as_ref()))),
        RecipeValue::Text(s) => Some(AbiValue::Text(String::from(s.as_str()))),
        _ => None,
    }
}

fn resolve_consumes<'a>(
    active: &ActiveRequest<'_>,
    ctx: &'a ActionScopeCtx<'a>,
    scope_opt: &mut Option<Scope<'a>>,
    quotes: ReadMapRef<'_>,
    bucket_id: Option<BucketId>,
) -> Result<Vec<FlowSpec>, ResolveError> {
    let mut consumes = Vec::with_capacity(active.action.consumes.len());
    for flow in &active.action.consumes {
        let asset = if let Some(fast) = eval_asset_fast(&flow.asset, active) {
            fast
        } else {
            let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
            let RecipeValue::Asset(asset) = eval(&flow.asset, scope)? else {
                return Err(ResolveError::InvalidOutput {
                    field: "consumes.asset",
                });
            };
            asset
        };
        let (amount, source) = if let Some(v) = eval_uint_fast_ref(&flow.amount, active, quotes) {
            let src = classify_amount_source(
                &flow.amount,
                &active.request,
                active.desired,
                active.template.single_quantity_attr.as_ref(),
                &active.read_call_ids,
            );
            (FlowAmount::Exact(v), src)
        } else {
            let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
            match eval(&flow.amount, scope) {
                Ok(RecipeValue::Uint(v)) => {
                    let src = classify_amount_source(
                        &flow.amount,
                        &active.request,
                        active.desired,
                        active.template.single_quantity_attr.as_ref(),
                        &active.read_call_ids,
                    );
                    (FlowAmount::Exact(v), src)
                }
                Ok(_) => {
                    return Err(ResolveError::InvalidOutput {
                        field: "consumes.amount",
                    });
                }
                Err(RecipeError::Unbound { .. }) if bucket_id.is_some() => {
                    let Some(bid) = bucket_id else {
                        return Err(ResolveError::InvalidOutput {
                            field: "consumes.amount",
                        });
                    };
                    (FlowAmount::Bucket(bid), AmountSource::Earmark)
                }
                Err(err) => return Err(ResolveError::Recipe(err)),
            }
        };
        consumes.push(FlowSpec {
            asset,
            amount,
            source,
        });
    }
    Ok(consumes)
}

fn resolve_yields<'a>(
    active: &ActiveRequest<'_>,
    ctx: &'a ActionScopeCtx<'a>,
    scope_opt: &mut Option<Scope<'a>>,
    quotes: ReadMapRef<'_>,
    bucket_id: Option<BucketId>,
) -> Result<Vec<YieldSpec>, ResolveError> {
    let mut yields = Vec::with_capacity(active.action.yields.len());
    for y in &active.action.yields {
        let a = if let Some(fast) = eval_asset_fast(&y.asset, active) {
            fast
        } else {
            let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
            let RecipeValue::Asset(a) = eval(&y.asset, scope)? else {
                return Err(ResolveError::InvalidOutput {
                    field: "yields.asset",
                });
            };
            a
        };
        let enforced = match y.enforced {
            YieldEnforcementMode::None => Enforced::None,
            YieldEnforcementMode::MinOut | YieldEnforcementMode::ExactOut => {
                if let Some(v) = eval_uint_fast_ref(&y.amount, active, quotes) {
                    match y.enforced {
                        YieldEnforcementMode::MinOut => Enforced::MinOut(v),
                        YieldEnforcementMode::ExactOut => Enforced::ExactOut(v),
                        YieldEnforcementMode::None => Enforced::None,
                    }
                } else {
                    let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
                    match eval(&y.amount, scope) {
                        Ok(RecipeValue::Uint(v)) => match y.enforced {
                            YieldEnforcementMode::MinOut => Enforced::MinOut(v),
                            YieldEnforcementMode::ExactOut => Enforced::ExactOut(v),
                            YieldEnforcementMode::None => Enforced::None,
                        },
                        Ok(_) => {
                            return Err(ResolveError::InvalidOutput {
                                field: "yields.amount",
                            });
                        }
                        Err(RecipeError::Unbound { .. }) if bucket_id.is_some() => Enforced::None,
                        Err(err) => return Err(ResolveError::Recipe(err)),
                    }
                }
            }
        };
        yields.push(YieldSpec {
            asset: YieldAsset::Known(a),
            class: y.class,
            enforced,
            rate: y.rate,
        });
    }
    Ok(yields)
}

fn resolve_approvals<'a>(
    active: &ActiveRequest<'_>,
    ctx: &'a ActionScopeCtx<'a>,
    scope_opt: &mut Option<Scope<'a>>,
    quotes: ReadMapRef<'_>,
    bucket_id: Option<BucketId>,
) -> Result<Vec<ApprovalSpec>, ResolveError> {
    let mut approvals = Vec::with_capacity(active.action.approves.len());
    for app in &active.action.approves {
        let token = if let Some(a) = eval_asset_fast(&app.asset, active) {
            asset_address(a).ok_or(ResolveError::Recipe(RecipeError::NativeAsset))?
        } else if let Some(addr) =
            eval_address_fast(&app.asset, active, DirectCoerceMode::ExactOnly)
        {
            addr
        } else {
            let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
            match eval(&app.asset, scope)? {
                RecipeValue::Asset(a) => {
                    asset_address(a).ok_or(ResolveError::Recipe(RecipeError::NativeAsset))?
                }
                RecipeValue::Address(addr) => addr,
                _ => {
                    return Err(ResolveError::InvalidOutput {
                        field: "approve.asset",
                    });
                }
            }
        };
        let spender = if let Some(addr) =
            eval_address_fast(&app.spender, active, DirectCoerceMode::ExactOnly)
        {
            addr
        } else {
            let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
            let RecipeValue::Address(spender) = eval(&app.spender, scope)? else {
                return Err(ResolveError::InvalidOutput {
                    field: "approve.spender",
                });
            };
            spender
        };
        if let Some(amount) = eval_uint_fast_ref(&app.amount, active, quotes) {
            approvals.push(ApprovalSpec {
                token,
                spender,
                standard: app.standard,
                amount,
            });
        } else {
            let scope = scope_opt.get_or_insert_with(|| ctx.to_scope());
            match eval(&app.amount, scope) {
                Ok(RecipeValue::Uint(amount)) => {
                    approvals.push(ApprovalSpec {
                        token,
                        spender,
                        standard: app.standard,
                        amount,
                    });
                }
                Ok(_) => {
                    return Err(ResolveError::InvalidOutput {
                        field: "approve.amount",
                    });
                }
                Err(RecipeError::Unbound { .. }) if bucket_id.is_some() => {}
                Err(err) => return Err(ResolveError::Recipe(err)),
            }
        }
    }
    Ok(approvals)
}

fn resolve_early_preconditions(
    action: &ProviderAction,
    scope: &Scope<'_>,
    reads: ReadMapRef<'_>,
    quotes: ReadMapRef<'_>,
) -> Vec<PreconditionOutcome> {
    let mut preconditions = Vec::new();
    for pre in &action.preconditions {
        if pre.uses_bind_stage {
            continue;
        }
        let holds = if let Node::Slot(Slot::Read(name)) = &pre.holds.node
            && let Some(ReadEntry::Single(Observed::Known(AbiValue::Bool(flag)))) =
                reads.get(name.as_str())
        {
            Observed::Known(*flag)
        } else {
            match eval(&pre.holds, scope) {
                Ok(RecipeValue::Bool(flag)) => Observed::Known(flag),
                Ok(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
                Err(err) => Observed::Unavailable(recipe_error_to_unavailable(
                    &err,
                    reads,
                    Some(quotes),
                    None,
                )),
            }
        };
        let reason = if let Node::Literal(Literal::Text(text)) = &pre.reason.node {
            String::from(text.as_str())
        } else {
            match eval(&pre.reason, scope) {
                Ok(RecipeValue::Text(text)) => text,
                _ => String::from(pre.name.as_str()),
            }
        };
        preconditions.push(PreconditionOutcome {
            name: String::from(pre.name.as_str()),
            key: None,
            holds,
            reason,
        });
    }
    preconditions
}

fn classify_amount_source(
    expr: &TypedExpr,
    request: &TransitionRequest,
    desired: &DesiredResource,
    single_qty_attr: Option<&AttrName>,
    read_call_ids: &BTreeMap<String, ReadCallId>,
) -> AmountSource {
    let mut current = expr;
    while let Node::Coerce { inner, .. } = &current.node {
        current = inner;
    }
    match &current.node {
        Node::Slot(Slot::Initial) => AmountSource::Initial,
        Node::Field { base, .. } if matches!(base.node, Node::Slot(Slot::Initial)) => {
            AmountSource::Initial
        }
        Node::Slot(Slot::Attr(attr)) => AttrName::new(attr.as_str())
            .map_or(AmountSource::Derived, |name| AmountSource::Attribute {
                attr: name,
            }),
        Node::Slot(Slot::Read(name)) => match read_call_ids.get(name.as_str()) {
            Some(&id) => AmountSource::Read { id },
            None => AmountSource::Derived,
        },
        Node::Slot(Slot::Quote(name)) => AmountSource::Quote {
            name: String::from(name.as_str()),
        },
        Node::Slot(Slot::Plan(PlanVar::Amount)) => match (&request.quantity, &request.reason) {
            (RequestQuantity::Initial(_), _) => AmountSource::Initial,
            (RequestQuantity::Bucket(_) | RequestQuantity::PairBucket { .. }, _)
            | (_, ChangeReason::Policy { .. }) => AmountSource::Earmark,
            (_, ChangeReason::Drift { attr } | ChangeReason::Replace { attr }) => {
                AmountSource::Attribute {
                    attr: copy_attr_name(attr),
                }
            }
            (_, ChangeReason::Create) => {
                if desired.initial.is_some() {
                    AmountSource::Initial
                } else if let Some(attr) = single_qty_attr {
                    AmountSource::Attribute {
                        attr: copy_attr_name(attr),
                    }
                } else {
                    AmountSource::Derived
                }
            }
            _ => AmountSource::Derived,
        },
        _ => AmountSource::Derived,
    }
}

#[cfg(test)]
mod program_table_range_seek_tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, U256};
    use hpm_domain::{AssetId, Chain, UnavailableReason};
    use hpm_execution_ir::model::{AbiValue, Observed};

    use super::resolve_program_table_entries;

    /// Full-scan reference matching the original `O(E * T)` implementation.
    fn resolve_program_table_entries_ref(
        chain: Chain,
        table: &BTreeMap<String, Observed<AbiValue>>,
        origin_keys: &BTreeMap<Address, String>,
        asset_component: Option<&str>,
    ) -> BTreeMap<(Address, U256), AssetId> {
        let mut programs: BTreeMap<(Address, U256), AssetId> = BTreeMap::new();
        for (emitter_addr, orig_key) in origin_keys {
            let prefix = format!("{orig_key}/");
            for (entry_key, obs) in table {
                let Some(pid_str) = entry_key.strip_prefix(prefix.as_str()) else {
                    continue;
                };
                let Ok(pid) = U256::from_str_radix(pid_str, 10) else {
                    continue;
                };
                let Observed::Known(val) = obs else {
                    continue;
                };
                let token_addr = match (asset_component, val) {
                    (None, AbiValue::Address(addr)) => Some(*addr),
                    (Some(comp), AbiValue::Tuple(fields)) => fields
                        .iter()
                        .find(|(n, _)| n.as_deref() == Some(comp))
                        .and_then(|(_, v)| match v {
                            AbiValue::Address(addr) => Some(*addr),
                            _ => None,
                        }),
                    _ => None,
                };
                if let Some(token) = token_addr {
                    programs.insert((*emitter_addr, pid), AssetId::erc20(chain, token));
                }
            }
        }
        programs
    }

    fn test_addr(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    #[test]
    fn empty_origin_key_and_ascii_slash_boundaries_match_full_scan() {
        // ASCII order around '/' (0x2F): '.' (0x2E) < '/' (0x2F) < '0' (0x30).
        let mut table: BTreeMap<String, Observed<AbiValue>> = BTreeMap::new();
        table.insert(
            String::new(),
            Observed::Known(AbiValue::Address(test_addr(1))),
        );
        table.insert(
            String::from(".1"),
            Observed::Known(AbiValue::Address(test_addr(2))),
        );
        table.insert(
            String::from("/"),
            Observed::Known(AbiValue::Address(test_addr(3))),
        );
        table.insert(
            String::from("/0"),
            Observed::Known(AbiValue::Address(test_addr(4))),
        );
        table.insert(
            String::from("/not_a_number"),
            Observed::Known(AbiValue::Address(test_addr(5))),
        );
        table.insert(
            String::from("/42"),
            Observed::Known(AbiValue::Address(test_addr(6))),
        );
        table.insert(
            String::from("0"),
            Observed::Known(AbiValue::Address(test_addr(7))),
        );
        // Same ASCII boundaries around "orig/"
        table.insert(
            String::from("orig.1"),
            Observed::Known(AbiValue::Address(test_addr(10))),
        );
        table.insert(
            String::from("orig"),
            Observed::Known(AbiValue::Address(test_addr(11))),
        );
        table.insert(
            String::from("orig/"),
            Observed::Known(AbiValue::Address(test_addr(12))),
        );
        table.insert(
            String::from("orig/7"),
            Observed::Known(AbiValue::Address(test_addr(13))),
        );
        table.insert(
            String::from("orig/abc"),
            Observed::Known(AbiValue::Address(test_addr(14))),
        );
        table.insert(
            String::from("orig/99"),
            Observed::Unavailable(UnavailableReason::ViewCallReverted),
        );
        table.insert(
            String::from("orig/100"),
            Observed::Known(AbiValue::Address(test_addr(15))),
        );
        table.insert(
            String::from("orig0"),
            Observed::Known(AbiValue::Address(test_addr(16))),
        );

        let mut origins = BTreeMap::new();
        origins.insert(test_addr(0xA1), String::new());
        origins.insert(test_addr(0xA2), String::from("orig"));

        let got = resolve_program_table_entries(Chain::Base, &table, &origins, None);
        let want = resolve_program_table_entries_ref(Chain::Base, &table, &origins, None);
        assert_eq!(
            got, want,
            "empty key and ASCII '.'/'/'/'0' boundaries must match full scan"
        );
        assert_eq!(
            got.len(),
            5,
            "expected 5 entries (empty suffix after '/' parses as 0 identically to full scan)"
        );
        assert_eq!(
            got.get(&(test_addr(0xA1), U256::from(0u64))),
            Some(&AssetId::erc20(Chain::Base, test_addr(4))),
            "empty origin key must resolve '/0'"
        );
        assert_eq!(
            got.get(&(test_addr(0xA1), U256::from(42u64))),
            Some(&AssetId::erc20(Chain::Base, test_addr(6))),
            "empty origin key must continue past non-numeric '/not_a_number' to '/42'"
        );
        assert_eq!(
            got.get(&(test_addr(0xA2), U256::from(100u64))),
            Some(&AssetId::erc20(Chain::Base, test_addr(15))),
            "orig key must skip unavailable/non-numeric entries and resolve 'orig/100'"
        );
    }

    #[test]
    fn nested_prefixes_utf8_keys_and_tuple_component_match_full_scan() {
        let tuple_val = |tok: Address| {
            Observed::Known(AbiValue::Tuple(vec![
                (Some(String::from("active")), AbiValue::Bool(true)),
                (Some(String::from("rewardToken")), AbiValue::Address(tok)),
            ]))
        };

        let mut table: BTreeMap<String, Observed<AbiValue>> = BTreeMap::new();
        table.insert(String::from("foo."), tuple_val(test_addr(1)));
        table.insert(String::from("foo/0"), tuple_val(test_addr(2)));
        table.insert(String::from("foo/bar"), tuple_val(test_addr(3)));
        table.insert(String::from("foo/bar/0"), tuple_val(test_addr(4)));
        table.insert(String::from("foo/bar/11"), tuple_val(test_addr(5)));
        table.insert(String::from("foo/999"), tuple_val(test_addr(6)));
        table.insert(String::from("foo0/0"), tuple_val(test_addr(7)));
        // Non-ASCII UTF-8 keys and neighbors
        table.insert(String::from("αβγ."), tuple_val(test_addr(20)));
        table.insert(String::from("αβγ/"), tuple_val(test_addr(21)));
        table.insert(String::from("αβγ/5"), tuple_val(test_addr(22)));
        table.insert(String::from("αβγ/δ/5"), tuple_val(test_addr(23)));
        table.insert(String::from("αβγ0/5"), tuple_val(test_addr(24)));
        table.insert(String::from("🚀/7"), tuple_val(test_addr(25)));
        table.insert(String::from("🚀/8"), tuple_val(test_addr(26)));

        let mut origins = BTreeMap::new();
        origins.insert(test_addr(0xB1), String::from("foo"));
        origins.insert(test_addr(0xB2), String::from("foo/bar"));
        origins.insert(test_addr(0xB3), String::from("αβγ"));
        origins.insert(test_addr(0xB4), String::from("🚀"));
        origins.insert(test_addr(0xB5), String::from("missing"));

        let got = resolve_program_table_entries(Chain::Base, &table, &origins, Some("rewardToken"));
        let want =
            resolve_program_table_entries_ref(Chain::Base, &table, &origins, Some("rewardToken"));
        assert_eq!(
            got, want,
            "nested prefixes, UTF-8 keys, and tuple components must match full scan"
        );
        assert_eq!(
            got.len(),
            8,
            "expected 8 entries (including exact 'αβγ/' -> pid 0 identically to full scan)"
        );
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "unit tests and differential parity assertions for TransitionResolver"
)]
mod resolve_lazy_dag_tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    use std::path::PathBuf;

    use alloy_primitives::{Address, B256, Bytes, U256, address, b256};
    use hpm_domain::{BlockRef, Chain, FileId, ResourceAddress, SourceFile};
    use hpm_execution_ir::model::{
        AbiValue, AmountSource, AttrName, BucketId, ChainObservation, ChainRulesProbe,
        ChangeReason, CodeIdentity, Observed, ObservedState, ReadEntry, ReadKind, ReadOutcome,
        ReadResult, ReadValues, RequestQuantity, ResourceObservation, TransitionKey,
        TransitionRequest,
    };
    use hpm_registry::ContractRegistry;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        CompileMode, CompileOptions, CompiledFile, CompiledStrategy, ModuleResolutionPolicy,
        compile_any,
    };

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const ASSET_ADDR: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const CLEAN_CODE: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn sha_pin(text: &str) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(text.as_bytes())))
    }

    fn block_for(chain: Chain) -> BlockRef {
        BlockRef {
            chain,
            number: 25_000_000,
            hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: 1_750_000_000,
        }
    }

    fn abi_word_u256(v: U256) -> Bytes {
        Bytes::copy_from_slice(&v.to_be_bytes::<32>())
    }

    fn build_multichain_fixture(
        num_vaults_per_chain: usize,
        num_reads_extra: usize,
        quote_chain_depth: usize,
    ) -> (CompiledStrategy, ObservedState, Vec<TransitionRequest>) {
        let reg = ContractRegistry::load_from_dir(&repo_root().join("contracts"))
            .expect("load canonical contracts registry");

        let mut extra_reads = String::new();
        for i in 0..num_reads_extra {
            let _ = write!(
                extra_reads,
                r#"
    read "extra_{i}" {{
      target = self.vault
      pin    = observed()
      call   = vault::convertToAssets(read.shares)
    }}
"#
            );
        }

        let mut chain_quotes = String::new();
        chain_quotes.push_str(
            r#"
    quote "q0" {
      target = self.vault
      pin    = observed()
      call   = vault::previewDeposit(plan.amount)
    }
"#,
        );
        for d in 1..quote_chain_depth {
            let prev = d.saturating_sub(1);
            let _ = write!(
                chain_quotes,
                r#"
    quote "q{d}" {{
      target = self.vault
      pin    = observed()
      call   = vault::previewMint(quote.q{prev})
    }}
"#
            );
        }
        let last_q = quote_chain_depth.saturating_sub(1);

        let provider_src = format!(
            r#"
protocol "test_vault" {{
  display_name            = "Test Multi-Chain Vault"
  version                 = "2.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["mainnet", "optimism", "base", "arbitrum"]
  yield_kinds             = ["native_yield"]
  requires_fungible_input = true
}}

interface "vault" {{
  abi = "standards/ERC4626"
}}

resource "vault_pos" {{
  identity = "derived"
  chains   = ["mainnet", "optimism", "base", "arbitrum"]
  fungible = true

  schema {{
    vault  = {{ type = "address", role = "identity" }}
    asset  = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }}
  }}

  observe {{
    read "shares" {{
      target = self.vault
      pin    = observed()
      call   = vault::balanceOf(self.account)
    }}
    read "attested_target" {{
      target = self.vault
      pin    = observed()
      call   = vault::asset()
    }}
    read "assets" {{
      target = self.vault
      pin    = observed()
      call   = vault::convertToAssets(read.shares)
    }}
{extra_reads}
    present = read.shares > 0
    state {{
      amount = read.assets
    }}
  }}

  import {{
    owned = read.shares > 0
  }}

  action "create" {{
{chain_quotes}
    consumes      = [{{ asset = self.asset, amount = read.assets }}]
    approve       = [{{ asset = self.asset, spender = self.vault, amount = max_in(quote.q{last_q}) }}]
    yields        = [{{ asset = self.vault, amount = quote.q0, class = "protocol_rate", enforced = "exact_out", rate = "variable" }}]
    reversibility = reversible()
    gas_hint      = 220000
    call "mint" {{
      target = self.vault
      pin    = observed()
      call   = vault::mint(quote.q0, self.account)
      bound "max_spent" {{
        asset  = self.asset
        amount = max_in(quote.q{last_q})
        by     = allowance()
      }}
      bound "min_received" {{
        asset  = self.vault
        amount = quote.q0
        by     = arg("shares")
      }}
      bound "recipient" {{
        address = self.account
        by      = arg("receiver")
      }}
    }}
  }}

  action "decrease" {{
    consumes      = [{{ asset = self.asset, amount = plan.amount }}]
    yields        = [{{ asset = self.asset, amount = plan.amount, class = "protocol_rate", enforced = "none", rate = "variable" }}]
    reversibility = reversible()
    gas_hint      = 180000
    call "redeem" {{
      target = self.vault
      pin    = observed()
      call   = vault::redeem(plan.amount, self.account, self.account)
      bound "min_received" {{
        asset  = self.asset
        amount = plan.amount
        by     = arg("shares")
      }}
      bound "recipient" {{
        address = self.account
        by      = arg("receiver")
      }}
    }}
  }}
}}
"#
        );

        let pin = sha_pin(&provider_src);
        let chains = [
            (Chain::EthereumMainnet, "mainnet"),
            (Chain::Optimism, "optimism"),
            (Chain::Base, "base"),
            (Chain::ArbitrumOne, "arbitrum"),
        ];

        let mut strategy_src = format!(
            r#"
workspace "bench_v2" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc_base
  account        = account.treasury
}}

account "treasury" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["mainnet", "optimism", "base", "arbitrum"]
}}

module "tv" {{
  source  = "test/vault"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc_mainnet" {{
  chain    = "mainnet"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

asset "usdc_optimism" {{
  chain    = "optimism"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

asset "usdc_arbitrum" {{
  chain    = "arbitrum"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

risk_mandate "m" {{
  chains            = ["mainnet", "optimism", "base", "arbitrum"]
  protocols         = ["test_vault"]
  max_slippage_bps  = bps(50)
  max_drain_bps     = bps(100)
  allow_metamorphic = false
  mode              = "live"
}}
"#
        );

        let mut obs_chains: BTreeMap<Chain, ChainObservation> = BTreeMap::new();
        let mut reqs: Vec<TransitionRequest> = Vec::new();
        let code_hash = keccak256(CLEAN_CODE);

        for (c_idx, (chain, chain_name)) in chains.iter().enumerate() {
            let mut resources = BTreeMap::new();
            let mut code = BTreeMap::new();
            for v_idx in 0..num_vaults_per_chain {
                let mut vault_bytes = [0u8; 20];
                vault_bytes[0] = 0x50;
                vault_bytes[1] = u8::try_from(c_idx.saturating_add(1)).expect("chain byte");
                let hi = u8::try_from((v_idx >> 8) & 0xff).expect("hi byte");
                let lo = u8::try_from(v_idx & 0xff).expect("lo byte");
                vault_bytes[18] = hi;
                vault_bytes[19] = lo;
                let vault_addr = Address::from(vault_bytes);

                let mut attested_bytes = vault_bytes;
                attested_bytes[0] = 0x60;
                let attested_addr = Address::from(attested_bytes);

                let res_name = format!("v_{chain_name}_{v_idx}");
                let _ = write!(
                    strategy_src,
                    r#"
position "{res_name}" {{
  type   = tv.vault_pos
  chain  = "{chain_name}"
  vault  = "{vault_addr}"
  asset  = asset.usdc_{chain_name}
  amount = units("1000", asset.usdc_{chain_name})
}}
"#
                );

                let mut reads_map: BTreeMap<String, ReadEntry> = BTreeMap::new();
                reads_map.insert(
                    String::from("shares"),
                    ReadEntry::Single(Observed::Known(AbiValue::Uint(
                        U256::from(1_000_000_u64),
                        256,
                    ))),
                );
                reads_map.insert(
                    String::from("attested_target"),
                    ReadEntry::Single(Observed::Known(AbiValue::Address(attested_addr))),
                );
                reads_map.insert(
                    String::from("assets"),
                    ReadEntry::Single(Observed::Known(AbiValue::Uint(
                        U256::from(1_100_000_u64),
                        256,
                    ))),
                );
                for i in 0..num_reads_extra {
                    reads_map.insert(
                        format!("extra_{i}"),
                        ReadEntry::Single(Observed::Known(AbiValue::Uint(
                            U256::from(
                                1_100_000_u64.saturating_add(u64::try_from(i).expect("u64")),
                            ),
                            256,
                        ))),
                    );
                }

                let addr = ResourceAddress::new(res_name.as_str(), None).expect("addr");
                resources.insert(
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
                code.insert(vault_addr, CodeIdentity::Observed(code_hash));
                code.insert(attested_addr, CodeIdentity::Observed(code_hash));

                // Mix of active chained-quote creates, bucket-deferred creates, and quote-free decreases
                if v_idx.checked_rem(5) == Some(0) {
                    reqs.push(TransitionRequest {
                        resource: addr,
                        transition: TransitionKey::Create,
                        reason: ChangeReason::Create,
                        quantity: RequestQuantity::Delta(U256::from(
                            10_000_u64.saturating_add(u64::try_from(v_idx).expect("u64")),
                        )),
                    });
                } else if v_idx.checked_rem(5) == Some(1) {
                    reqs.push(TransitionRequest {
                        resource: addr,
                        transition: TransitionKey::Create,
                        reason: ChangeReason::Policy {
                            policy: hpm_domain::PolicyId(B256::repeat_byte(7)),
                            leg: Some(0),
                        },
                        quantity: RequestQuantity::Bucket(BucketId(B256::repeat_byte(9))),
                    });
                } else {
                    reqs.push(TransitionRequest {
                        resource: addr,
                        transition: TransitionKey::Decrease,
                        reason: ChangeReason::Drift {
                            attr: AttrName::new("amount").expect("attr"),
                        },
                        quantity: RequestQuantity::Delta(U256::from(5_000_u64)),
                    });
                }
            }

            obs_chains.insert(
                *chain,
                ChainObservation {
                    block: block_for(*chain),
                    base_fee_per_gas: 1_000_000_000,
                    priority_fee_per_gas: 100_000_000,
                    accounts: BTreeMap::new(),
                    balances: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                    nft_approvals: BTreeMap::new(),
                    resources,
                    prices: BTreeMap::new(),
                    code,
                    nft_custody: BTreeMap::new(),
                    outflows: BTreeMap::new(),
                    chain_rules: ChainRulesProbe::default(),
                },
            );
        }

        let mut modules = BTreeMap::new();
        modules.insert(String::from("test/vault"), provider_src);
        let file = SourceFile::new(FileId(0), "strategy.hcl", &strategy_src).expect("source");
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..CompileOptions::default()
        };
        let outcome = compile_any(&file, Some(&reg), &opts);
        assert!(
            !outcome.diagnostics.has_errors(),
            "test strategy compile errors: {:?}",
            outcome.diagnostics.diagnostics
        );
        let strategy = match outcome.file {
            Some(CompiledFile::V2(s)) => Some(*s),
            _ => None,
        }
        .expect("expected V2 strategy");

        (strategy, ObservedState { chains: obs_chains }, reqs)
    }

    fn answer_batch(batch: &ReadBatch, revert_every_nth: Option<usize>) -> Vec<ReadResult> {
        let mut results = Vec::with_capacity(batch.calls.len());
        for (idx, call) in batch.calls.iter().enumerate() {
            let outcome = match &call.kind {
                ReadKind::Code { .. } => ReadOutcome::Returned(Bytes::from_static(CLEAN_CODE)),
                ReadKind::EthCall { .. } => {
                    if revert_every_nth.is_some_and(|n| idx.checked_rem(n) == Some(0)) {
                        ReadOutcome::Reverted(Bytes::new())
                    } else {
                        ReadOutcome::Returned(abi_word_u256(U256::from(
                            42_000_u64.saturating_add(u64::try_from(idx).expect("u64")),
                        )))
                    }
                }
                _ => ReadOutcome::Returned(Bytes::new()),
            };
            results.push(ReadResult {
                id: call.id,
                outcome,
            });
        }
        results
    }

    #[test]
    fn lazy_read_call_ids_preserve_attested_by_and_amount_source_read() {
        let (strategy, obs, reqs) = build_multichain_fixture(5, 10, 4);
        let mut resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_750_000_600);

        // Verify lazy filtering:
        // - `create` requests need ONLY `attested_target` (from q0's attested_by) and `assets`
        //   (from consumes.amount = read.assets), NOT `shares` or `extra_0..9`!
        // - bucket-deferred `create` has 0 runnable quotes, so needs ONLY `assets`!
        // - `decrease` requests have 0 quotes and `plan.amount` consumes -> 0 read_call_ids!
        for active in &resolver.active_items {
            match (&active.request.transition, &active.request.quantity) {
                (TransitionKey::Create, RequestQuantity::Delta(_) | RequestQuantity::Bucket(_)) => {
                    let keys: Vec<&str> = active.read_call_ids.keys().map(String::as_str).collect();
                    assert_eq!(keys, vec!["assets"]);
                }
                (TransitionKey::Decrease, _) => {
                    assert!(
                        active.read_call_ids.is_empty(),
                        "decrease should skip all read_call_ids"
                    );
                }
                _ => {}
            }
        }

        let mut chains_seen = Vec::new();
        while let Some(batch) = resolver.next_batch() {
            chains_seen.push(batch.chain);
            let batch_results = answer_batch(&batch, None);
            resolver.ingest(batch_results).expect("ingest");
        }
        // Chains must be processed in ascending chain_id order: 1, 10, 8453, 42161.
        let mut dedup_chains = chains_seen.clone();
        dedup_chains.dedup();
        assert_eq!(
            dedup_chains,
            vec![
                Chain::EthereumMainnet,
                Chain::Optimism,
                Chain::Base,
                Chain::ArbitrumOne,
            ]
        );

        let outcomes = resolver.finish();
        assert_eq!(outcomes.len(), 20);
        for tr in &outcomes {
            let tr = tr.as_ref().expect("resolved transition");
            if matches!(
                (&tr.request.transition, &tr.request.quantity),
                (TransitionKey::Create, RequestQuantity::Delta(_))
            ) {
                assert!(
                    matches!(tr.consumes[0].source, AmountSource::Read { .. }),
                    "AmountSource::Read must be preserved lazily: {:?}",
                    tr.consumes[0].source
                );
                assert_eq!(
                    tr.approvals.len(),
                    1,
                    "chained quote q3 must resolve approval"
                );
            } else if matches!(
                (&tr.request.transition, &tr.request.quantity),
                (TransitionKey::Create, RequestQuantity::Bucket(_))
            ) {
                assert!(
                    matches!(tr.consumes[0].source, AmountSource::Read { .. }),
                    "read.assets evaluates even for bucket-funded create"
                );
                assert!(
                    tr.approvals.is_empty(),
                    "bucket-deferred quote must stay skipped pre-route"
                );
            }
        }
    }

    #[test]
    fn unavailable_chained_quote_propagates_inline_without_extra_batches() {
        let (strategy, obs, reqs) = build_multichain_fixture(5, 6, 4);
        let mut resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_750_000_600);
        let mut batch_count = 0usize;
        while let Some(batch) = resolver.next_batch() {
            batch_count = batch_count.saturating_add(1);
            // Revert every eth_call in wave 1 so q0 becomes Unavailable and q1..q3 propagate inline!
            let batch_results = answer_batch(&batch, Some(1));
            resolver.ingest(batch_results).expect("ingest");
        }
        // Only 1 wave per chain (4 chains total) — q1..q3 MUST resolve inline without emitting
        // follow-up batches!
        assert_eq!(
            batch_count, 4,
            "unavailable q0 must propagate through q1..q3 inline in 1 wave per chain"
        );
        let outcomes = resolver.finish();
        assert_eq!(outcomes.len(), 20);
        for tr in outcomes {
            match tr {
                Ok(t) => {
                    assert!(
                        t.request.transition == TransitionKey::Decrease
                            || matches!(t.request.quantity, RequestQuantity::Bucket(_)),
                        "only decrease or bucket-deferred create succeeds when wave-1 quotes revert"
                    );
                }
                Err(err) => {
                    assert!(
                        matches!(err, ResolveError::Recipe(_)),
                        "unexpected error on unavailable quote propagation: {err:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn attested_by_quote_pin_computes_only_referenced_read_call_id() {
        let reg = ContractRegistry::load_from_dir(&repo_root().join("contracts"))
            .expect("load canonical contracts registry");
        let pool_addr = address!("0xA238Dd80C259a72e81d7e4664a9801593F98d1c5");
        let attested_vault = address!("0x7777777777777777777777777777777777777777");

        let provider_src = r#"
protocol "test_attested" {
  display_name            = "Test Attested Quote"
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

resource "attested_pos" {
  identity = "derived"
  chains   = ["base"]
  fungible = true

  schema {
    asset  = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "reserve" {
      call = pool::getReserveData(self.asset)
    }
    read "unused_balance" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::balanceOf(self.account)
    }
    read "unused_assets" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::convertToAssets(read.unused_balance)
    }
    present = read.unused_balance > 0
    state {
      amount = read.unused_assets
    }
  }

  import {
    owned = read.unused_balance > 0
  }

  action "create" {
    quote "shares" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::previewDeposit(plan.amount)
    }
    consumes      = [{ asset = self.asset, amount = plan.amount }]
    yields        = [{ asset = self.asset, amount = quote.shares, class = "protocol_rate", enforced = "exact_out", rate = "variable" }]
    reversibility = reversible()
    gas_hint      = 220000
    call "mint" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = vault::mint(quote.shares, self.account)
      bound "min_received" {
        asset  = self.asset
        amount = quote.shares
        by     = arg("shares")
      }
      bound "recipient" {
        address = self.account
        by      = arg("receiver")
      }
    }
  }
}
"#;
        let pin = sha_pin(provider_src);
        let strategy_src = format!(
            r#"
workspace "att_v2" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.treasury
}}

account "treasury" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}

module "ta" {{
  source  = "test/attested"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc" {{
  chain    = "base"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

risk_mandate "m" {{
  chains            = ["base"]
  protocols         = ["test_attested"]
  max_slippage_bps  = bps(50)
  max_drain_bps     = bps(100)
  allow_metamorphic = false
  mode              = "live"
}}

position "p0" {{
  type   = ta.attested_pos
  chain  = "base"
  asset  = asset.usdc
  amount = units("100", asset.usdc)
}}
"#
        );
        let mut modules = BTreeMap::new();
        modules.insert(String::from("test/attested"), String::from(provider_src));
        let file = SourceFile::new(FileId(0), "strategy.hcl", &strategy_src).expect("source");
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..CompileOptions::default()
        };
        let outcome = compile_any(&file, Some(&reg), &opts);
        assert!(
            !outcome.diagnostics.has_errors(),
            "attested strategy compile errors: {:?}",
            outcome.diagnostics.diagnostics
        );
        let strategy = match outcome.file {
            Some(CompiledFile::V2(s)) => Some(*s),
            _ => None,
        }
        .expect("expected V2 strategy");

        let mut reserve_fields = Vec::with_capacity(15);
        for slot in 0..15_usize {
            if slot == 8 {
                reserve_fields.push((
                    Some(String::from("aTokenAddress")),
                    AbiValue::Address(attested_vault),
                ));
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
            String::from("unused_balance"),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(100_u64), 256))),
        );
        reads_map.insert(
            String::from("unused_assets"),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(100_u64), 256))),
        );

        let addr = ResourceAddress::new("p0", None).expect("addr");
        let mut resources = BTreeMap::new();
        resources.insert(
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
        let mut code = BTreeMap::new();
        code.insert(pool_addr, CodeIdentity::Observed(keccak256(CLEAN_CODE)));
        let mut chains = BTreeMap::new();
        chains.insert(
            Chain::Base,
            ChainObservation {
                block: block_for(Chain::Base),
                base_fee_per_gas: 1_000_000_000,
                priority_fee_per_gas: 100_000_000,
                accounts: BTreeMap::new(),
                balances: BTreeMap::new(),
                allowances: BTreeMap::new(),
                nft_approvals: BTreeMap::new(),
                resources,
                prices: BTreeMap::new(),
                code,
                nft_custody: BTreeMap::new(),
                outflows: BTreeMap::new(),
                chain_rules: ChainRulesProbe::default(),
            },
        );
        let obs = ObservedState { chains };
        let req = TransitionRequest {
            resource: addr,
            transition: TransitionKey::Create,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::Delta(U256::from(50_000_u64)),
        };
        let mut resolver = TransitionResolver::new(&strategy, &obs, vec![req], 1_750_000_600);
        let active = resolver
            .active_items
            .first()
            .expect("expected active request");
        let keys: Vec<&str> = active.read_call_ids.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["reserve"],
            "only the attested_by witness read (`reserve`) must be recomputed"
        );
        let batch = resolver
            .next_batch()
            .expect("expected pre-route quote batch");
        let results = answer_batch(&batch, None);
        resolver.ingest(results).expect("ingest");
        assert!(resolver.next_batch().is_none());
        let outcomes = resolver.finish();
        assert_eq!(outcomes.len(), 1);
        assert!(
            outcomes[0].is_ok(),
            "attested_by quote must resolve cleanly: {:?}",
            outcomes[0]
        );
    }

    #[test]
    fn shadowed_duplicate_quote_names_unlock_dependents_identically() {
        let (mut strategy, obs, reqs) = build_multichain_fixture(1, 2, 2);
        let base_req = reqs
            .into_iter()
            .find(|r| r.resource.name().starts_with("v_base_"))
            .expect("base create request");

        // Mutate the compiled `create` action on Base to introduce a shadowed duplicate quote name:
        // - quote 0 ("q0"): depends on `quote.nonexistent` (permanently blocked)
        // - quote 1 ("q0"): runnable original `q0` (no quote deps)
        // - quote 2 ("q1"): depends on `quote.q0`
        // A single-slot name map would bind `q1` to blocked quote 0 and stall `q1`; multi-target
        // name resolution with first-resolution guard must unlock `q1` as soon as quote 1 finishes.
        let type_ref = strategy.desired.resources[&base_req.resource]
            .type_ref
            .clone();
        let mut provider = strategy
            .providers
            .provider_for_source(type_ref.module_source.as_str())
            .expect("test provider")
            .clone();
        let action = provider
            .resources
            .get_mut(type_ref.resource.as_str())
            .and_then(|r| r.actions.get_mut(&(Chain::Base, TransitionKey::Create)))
            .expect("base create action");
        let original_q0 = action.quotes[0].clone();
        let original_q1 = action.quotes[1].clone();

        let mut blocked_q0 = original_q1.clone();
        blocked_q0.name = String::from("q0");
        // Point its call arg at a missing quote name `nonexistent` so it is permanently blocked.
        if let Node::Call { ref mut args, .. } = blocked_q0.call.call.node
            && let Some(arg0) = args.first_mut()
        {
            arg0.node = Node::Slot(Slot::Quote(String::from("nonexistent")));
        }

        action.quotes = vec![blocked_q0, original_q0, original_q1];
        strategy.providers =
            crate::provider::ProviderLibrary::from_modules(vec![(String::from("tv"), provider)]);

        let mut resolver = TransitionResolver::new(&strategy, &obs, vec![base_req], 1_750_000_600);
        let mut waves = 0usize;
        while let Some(batch) = resolver.next_batch() {
            waves = waves.saturating_add(1);
            let results = answer_batch(&batch, None);
            resolver.ingest(results).expect("ingest");
        }
        assert_eq!(
            waves, 2,
            "runnable shadowed q0 (wave 1) must unlock dependent q1 (wave 2)"
        );
        let outcomes = resolver.finish();
        assert_eq!(outcomes.len(), 1);
        let transition = outcomes[0]
            .as_ref()
            .expect("dependent quote q1 must resolve after shadowed q0");
        assert_eq!(transition.approvals.len(), 1);
    }

    #[test]
    fn reversed_cross_chain_and_mixed_errors_preserve_exact_order() {
        let (strategy, mut obs, mut reqs) = build_multichain_fixture(1, 3, 2);
        // Submit requests in reverse chain order: Arbitrum, Base, Optimism, Mainnet,
        // interleaved with UnknownResource, UnknownAction, and MissingObservation errors.
        reqs.reverse();
        let unknown_res = TransitionRequest {
            resource: ResourceAddress::new("does_not_exist", None).expect("addr"),
            transition: TransitionKey::Create,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::Delta(U256::from(1_000_u64)),
        };
        let unknown_act = TransitionRequest {
            resource: reqs[0].resource.clone(),
            transition: TransitionKey::Harvest,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::Delta(U256::from(1_000_u64)),
        };
        // Remove Optimism resource observation to trigger MissingObservation.
        let opt_addr = ResourceAddress::new("v_optimism_0", None).expect("addr");
        obs.chains
            .get_mut(&Chain::Optimism)
            .expect("opt chain")
            .resources
            .remove(&opt_addr);

        let mixed_reqs = vec![
            unknown_res,
            reqs[0].clone(), // Arbitrum
            unknown_act,
            reqs[1].clone(), // Base
            reqs[2].clone(), // Optimism (MissingObservation)
            reqs[3].clone(), // Mainnet
        ];

        let mut resolver = TransitionResolver::new(&strategy, &obs, mixed_reqs, 1_750_000_600);
        let mut chains_seen = Vec::new();
        while let Some(batch) = resolver.next_batch() {
            chains_seen.push(batch.chain);
            let results = answer_batch(&batch, None);
            resolver.ingest(results).expect("ingest");
        }
        let mut dedup_chains = chains_seen;
        dedup_chains.dedup();
        assert_eq!(
            dedup_chains,
            vec![Chain::EthereumMainnet, Chain::Base, Chain::ArbitrumOne],
            "batches must execute in ascending chain_id order, skipping failed chains"
        );

        let outcomes = resolver.finish();
        assert_eq!(outcomes.len(), 6);
        assert!(matches!(
            outcomes[0],
            Err(ResolveError::UnknownResource { .. })
        ));
        assert!(outcomes[1].is_ok());
        assert!(matches!(
            outcomes[2],
            Err(ResolveError::UnknownAction { .. })
        ));
        assert!(outcomes[3].is_ok());
        assert!(matches!(
            outcomes[4],
            Err(ResolveError::MissingObservation {
                chain: Chain::Optimism,
                ..
            })
        ));
        assert!(outcomes[5].is_ok());
    }

    #[test]
    fn format_eip55_stack_and_parse_u256_decimal_fast_match_references() {
        let samples = [
            Address::ZERO,
            Address::repeat_byte(0xff),
            Address::repeat_byte(0xab),
            HOLDER,
            ASSET_ADDR,
            address!("0x0123456789abcdef0123456789abcdef01234567"),
            address!("0xfedcba9876543210fedcba9876543210fedcba98"),
            address!("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
            address!("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"),
        ];
        let mut cache = HashMap::new();
        for addr in samples {
            let stack = format_eip55_stack(addr);
            let stack_str = std::str::from_utf8(&stack).expect("valid utf8");
            assert_eq!(stack_str, addr.to_checksum(None));
            let cached = eip55_cached(&mut cache, addr);
            assert_eq!(*cached, stack);
            let cached_again = eip55_cached(&mut cache, addr);
            assert_eq!(*cached_again, stack);
        }

        let u256_max_str = U256::MAX.to_string();
        let num_samples = [
            "",
            "0",
            "1",
            "42",
            "0000000000000000007",
            "9999999999999999999",
            "18446744073709551615",
            "18446744073709551616",
            u256_max_str.as_str(),
            "+1",
            "-1",
            "12a",
            " 5",
            "1_000",
            "99999999999999999999999999999999999999999999999999999999999999999999999999999999",
        ];
        for s in num_samples {
            assert_eq!(
                parse_u256_decimal_fast(s),
                U256::from_str_radix(s, 10).ok(),
                "decimal fast parse mismatch for {s:?}"
            );
        }
    }

    #[test]
    fn lazy_needed_attrs_and_vars_skip_unused_weights_and_preserve_shadow_fallback() {
        let reg = ContractRegistry::load_from_dir(&repo_root().join("contracts"))
            .expect("load canonical contracts registry");
        let provider_src = r#"
protocol "test_lazy_vars" {
  display_name            = "Test Lazy Attrs And Vars"
  version                 = "2.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  yield_kinds             = ["native_yield"]
  requires_fungible_input = false
}

interface "vault" {
  abi = "standards/ERC4626"
}

resource "lazy_pos" {
  identity = "derived"
  chains   = ["base"]
  fungible = true

  schema {
    vault  = { type = "address", role = "identity" }
    asset  = { type = "asset", role = "identity" }
    pool   = { type = "pool_key", role = "identity" }
    range  = { type = "tick_range", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::balanceOf(self.account)
    }
    read "maybe_missing" {
      optional = true
      target   = self.vault
      pin      = observed()
      call     = vault::totalAssets()
    }
    vars {
      dead_obs_var = read.shares + 1
      shared_amt   = read.shares
    }
    present = read.shares > 0
    state {
      amount = read.shares
    }
  }

  import {
    owned = read.shares > 0
  }

  action "harvest" {
    reversibility = reversible()
    gas_hint      = 100000
    call "noop" {
      target = self.vault
      pin    = observed()
      call   = vault::redeem(read.shares, self.account, self.account)
    }
  }

  action "decrease" {
    vars {
      derived_amt = vars.shared_amt + 1
    }
    consumes      = [{ asset = self.asset, amount = vars.derived_amt }]
    reversibility = reversible()
    gas_hint      = 120000
    call "redeem" {
      target = self.vault
      pin    = observed()
      call   = vault::redeem(vars.derived_amt, self.account, self.account)
    }
  }
}
"#;
        let pin = sha_pin(provider_src);
        let vault_addr = address!("0x5555555555555555555555555555555555555555");
        let weth_addr = address!("0x4200000000000000000000000000000000000006");
        let strategy_src = format!(
            r#"
workspace "lazy_vars_w2" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}

account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}

module "lv" {{
  source  = "test/lazy_vars"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc" {{
  chain    = "base"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

asset "weth" {{
  chain    = "base"
  address  = "{weth_addr}"
  decimals = 18
  symbol   = "WETH"
}}

risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_lazy_vars"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

position "p0" {{
  type   = lv.lazy_pos
  chain  = "base"
  vault  = "{vault_addr}"
  asset  = asset.usdc
  pool   = {{ token0 = asset.weth, token1 = asset.usdc, tick_spacing = 100 }}
  range  = {{ lower = -1000, upper = 1000 }}
  amount = units("1000", asset.usdc)
}}
"#
        );
        let mut modules = BTreeMap::new();
        modules.insert(String::from("test/lazy_vars"), String::from(provider_src));
        let file = SourceFile::new(FileId(0), "lazy.hcl", &strategy_src).expect("source");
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
        let mut strategy = match outcome.file {
            Some(CompiledFile::V2(s)) => Some(*s),
            _ => None,
        }
        .expect("expected V2 strategy");

        // Attach a 16-entry WeightMap attribute that neither action references.
        let mut w_entries = Vec::new();
        for i in 0_u8..16_u8 {
            let mut b = [0u8; 20];
            b[0] = 0x33;
            b[19] = i.saturating_add(1);
            w_entries.push((Address::from(b), Bps::new(625).expect("bps")));
        }
        let wmap = hpm_execution_ir::model::WeightMap::new(w_entries).expect("valid weights");
        let pos_addr = ResourceAddress::new("p0", None).expect("addr");
        strategy
            .desired
            .resources
            .get_mut(&pos_addr)
            .expect("p0")
            .attrs
            .insert(
                AttrName::new("allocation").expect("attr"),
                AttrValue::Weights(wmap),
            );

        let mut reads_map = BTreeMap::new();
        reads_map.insert(
            String::from("shares"),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(777_u64), 256))),
        );
        // `maybe_missing` is Unavailable so action.vars `shared_amt` fails and must fall back
        // to observe.vars `shared_amt = read.shares = 777`!
        reads_map.insert(
            String::from("maybe_missing"),
            ReadEntry::Single(Observed::Unavailable(UnavailableReason::ViewCallReverted)),
        );
        let mut resources = BTreeMap::new();
        resources.insert(
            pos_addr.clone(),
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
        let mut chains = BTreeMap::new();
        chains.insert(
            Chain::Base,
            ChainObservation {
                block: block_for(Chain::Base),
                base_fee_per_gas: 1_000_000_000,
                priority_fee_per_gas: 100_000_000,
                accounts: BTreeMap::new(),
                balances: BTreeMap::new(),
                allowances: BTreeMap::new(),
                nft_approvals: BTreeMap::new(),
                resources,
                prices: BTreeMap::new(),
                code: BTreeMap::new(),
                nft_custody: BTreeMap::new(),
                outflows: BTreeMap::new(),
                chain_rules: ChainRulesProbe::default(),
            },
        );
        let obs = ObservedState { chains };

        let reqs = vec![
            TransitionRequest {
                resource: pos_addr.clone(),
                transition: TransitionKey::Harvest,
                reason: ChangeReason::Create,
                quantity: RequestQuantity::None,
            },
            TransitionRequest {
                resource: pos_addr,
                transition: TransitionKey::Decrease,
                reason: ChangeReason::Create,
                quantity: RequestQuantity::None,
            },
        ];

        let resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_750_000_600);
        assert!(
            resolver.active_items[0].attrs.is_empty(),
            "harvest uses 0 attrs and must skip all attr conversions"
        );
        assert!(
            resolver.active_items[0]
                .template
                .needed_var_indices
                .is_empty(),
            "harvest uses 0 vars and must skip observe.vars"
        );
        let dec_attr_keys: Vec<&str> = resolver.active_items[1]
            .attrs
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            dec_attr_keys,
            vec!["asset"],
            "decrease must convert ONLY `asset` and skip `pool`, `range`, `vault`, `allocation`"
        );
        assert_eq!(
            resolver.active_items[1]
                .template
                .needed_var_indices
                .as_slice(),
            &[1_usize, 2_usize],
            "decrease must evaluate observe.vars[1] (`shared_amt`) and action.vars[0] (`derived_amt`), skipping `dead_obs_var`"
        );

        let outcomes = resolver.finish();
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes[0].is_ok());
        let dec = outcomes[1].as_ref().expect("decrease resolved");
        assert_eq!(dec.consumes.len(), 1);
        assert_eq!(
            dec.consumes[0].amount,
            FlowAmount::Exact(U256::from(778_u64)),
            "transitive observe.vars -> action.vars chain must evaluate exactly (777 + 1)"
        );
    }

    #[test]
    fn direct_yield_emitters_and_lazy_eip55_match_eval_across_forms_and_fallbacks() {
        let reg = ContractRegistry::load_from_dir(&repo_root().join("contracts"))
            .expect("load canonical contracts registry");
        let provider_src = r#"
protocol "test_yield_forms" {
  display_name            = "Test Yield Forms"
  version                 = "2.0.0"
  archetype               = "ve_dex"
  chains                  = ["base"]
  yield_kinds             = ["token_emissions", "swap_fees"]
  requires_fungible_input = false
}

interface "erc20" {
  abi = "standards/ERC20"
}

interface "vault" {
  abi = "standards/ERC4626"
}

resource "yf_pos" {
  identity = "derived"
  chains   = ["base"]
  fungible = true

  schema {
    vault  = { type = "address", role = "identity" }
    asset  = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::balanceOf(self.account)
    }
    read "pool_addr" {
      target = self.vault
      pin    = observed()
      call   = vault::asset()
    }
    read "wrapped_map" {
      for_each = [self.vault]
      target   = self.vault
      pin      = observed()
      call     = vault::asset()
    }
    read "program_table" {
      for_each = [self.vault]
      target   = self.vault
      pin      = observed()
      call     = vault::asset()
    }
    present = read.shares > 0
    state {
      amount = read.shares
    }
  }

  import {
    owned = read.shares > 0
  }

  action "harvest" {
    reversibility = reversible()
    gas_hint      = 200000
    call "claim" {
      target = self.vault
      pin    = observed()
      call   = vault::redeem(read.shares, self.account, self.account)
    }
    yields_discovered "lit_emitter" {
      event    = "erc20::Transfer"
      emitters = { (self.vault) = read.pool_addr }
      filter   = { to = self.account }
      asset    = log.emitter
      amount   = log.value
    }
    yields_discovered "for_native_if" {
      event    = "erc20::Transfer"
      emitters = { for k, v in read.wrapped_map : v => k }
      filter   = { to = self.account }
      asset    = native_if(log.from == read.wrapped_map[log.origin], log.from)
      amount   = log.value
    }
    yields_discovered "for_program_table" {
      event    = "erc20::Transfer"
      emitters = { for k, v in read.wrapped_map : v => v }
      filter   = { to = self.account }
      asset    = read.program_table[join_key(log.origin, log.value)]
      amount   = log.value
    }
  }
}
"#;
        let pin = sha_pin(provider_src);
        let vault_addr = address!("0x6666666666666666666666666666666666666666");
        let pool_addr = address!("0x7777777777777777777777777777777777777777");
        let em1 = address!("0x8888888888888888888888888888888888888888");
        let em2 = address!("0x9999999999999999999999999999999999999999");
        let tok1 = address!("0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1");
        let tok2 = address!("0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2");
        let strategy_src = format!(
            r#"
workspace "yf_w2" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}

account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}

module "yf" {{
  source  = "test/yield_forms"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc" {{
  chain    = "base"
  address  = "{ASSET_ADDR}"
  decimals = 6
  symbol   = "USDC"
}}

risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_yield_forms"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

position "p0" {{
  type   = yf.yf_pos
  chain  = "base"
  vault  = "{vault_addr}"
  asset  = asset.usdc
  amount = units("1000", asset.usdc)
}}
"#
        );
        let mut modules = BTreeMap::new();
        modules.insert(String::from("test/yield_forms"), String::from(provider_src));
        let file = SourceFile::new(FileId(0), "yf.hcl", &strategy_src).expect("source");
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
        let strategy = match outcome.file {
            Some(CompiledFile::V2(s)) => Some(*s),
            _ => None,
        }
        .expect("expected V2 strategy");

        // `wrapped_map` has one non-address text key `"custom_origin"` (exercises `Text` origin
        // override in `NativeIf`!) and one address key.
        let mut wrapped_map = BTreeMap::new();
        wrapped_map.insert(
            String::from("custom_origin"),
            Observed::Known(AbiValue::Address(em1)),
        );
        wrapped_map.insert(
            em2.to_checksum(None),
            Observed::Known(AbiValue::Address(em2)),
        );

        let mut program_table = BTreeMap::new();
        program_table.insert(
            format!("{}/3", em1.to_checksum(None)),
            Observed::Known(AbiValue::Address(tok1)),
        );
        program_table.insert(
            format!("{}/9", em2.to_checksum(None)),
            Observed::Known(AbiValue::Address(tok2)),
        );

        let mut reads_map = BTreeMap::new();
        reads_map.insert(
            String::from("shares"),
            ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(100_u64), 256))),
        );
        reads_map.insert(
            String::from("pool_addr"),
            ReadEntry::Single(Observed::Known(AbiValue::Address(pool_addr))),
        );
        reads_map.insert(
            String::from("wrapped_map"),
            ReadEntry::Keyed(wrapped_map.clone()),
        );
        reads_map.insert(
            String::from("program_table"),
            ReadEntry::Keyed(program_table),
        );

        let pos_addr = ResourceAddress::new("p0", None).expect("addr");
        let mut resources = BTreeMap::new();
        resources.insert(
            pos_addr.clone(),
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
        let mut chains = BTreeMap::new();
        chains.insert(
            Chain::Base,
            ChainObservation {
                block: block_for(Chain::Base),
                base_fee_per_gas: 1_000_000_000,
                priority_fee_per_gas: 100_000_000,
                accounts: BTreeMap::new(),
                balances: BTreeMap::new(),
                allowances: BTreeMap::new(),
                nft_approvals: BTreeMap::new(),
                resources,
                prices: BTreeMap::new(),
                code: BTreeMap::new(),
                nft_custody: BTreeMap::new(),
                outflows: BTreeMap::new(),
                chain_rules: ChainRulesProbe::default(),
            },
        );
        let obs = ObservedState { chains };
        let req = TransitionRequest {
            resource: pos_addr.clone(),
            transition: TransitionKey::Harvest,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::None,
        };

        let resolver = TransitionResolver::new(&strategy, &obs, vec![req.clone()], 1_750_000_600);
        let outcomes = resolver.finish();
        let tr = outcomes[0].as_ref().expect("harvest resolved");
        assert_eq!(tr.receipt_rules.yields.len(), 3);
        // Rule 0: synthesized literal map + LogEmitter
        assert_eq!(
            tr.receipt_rules.yields[0].emitters.get(&vault_addr),
            Some(&pool_addr)
        );
        assert_eq!(tr.receipt_rules.yields[0].native_alias, None);
        // Rule 1: for-comprehension with Text origin override (`"custom_origin"`) -> NativeIf hits em1!
        assert_eq!(
            tr.receipt_rules.yields[1].emitters.get(&em1),
            Some(&Address::ZERO)
        );
        assert_eq!(tr.receipt_rules.yields[1].emitters.get(&em2), Some(&em2));
        assert_eq!(tr.receipt_rules.yields[1].native_alias, Some(em1));
        // Rule 2: for-comprehension with Address origin -> ProgramTable resolves both (em1,3) & (em2,9)!
        assert_eq!(
            tr.receipt_rules.yields[2]
                .program_assets
                .get(&(em1, U256::from(3_u64))),
            Some(&AssetId::erc20(Chain::Base, tok1))
        );
        assert_eq!(
            tr.receipt_rules.yields[2]
                .program_assets
                .get(&(em2, U256::from(9_u64))),
            Some(&AssetId::erc20(Chain::Base, tok2))
        );

        // Fallback test 1: duplicate emitter key in `wrapped_map` must fail with RecipeError::DuplicateKey!
        let mut dup_obs = obs.clone();
        let mut dup_map = BTreeMap::new();
        dup_map.insert(String::from("k1"), Observed::Known(AbiValue::Address(em1)));
        dup_map.insert(String::from("k2"), Observed::Known(AbiValue::Address(em1)));
        let res_obs = dup_obs
            .chains
            .get_mut(&Chain::Base)
            .expect("base")
            .resources
            .get_mut(&pos_addr)
            .expect("p0");
        let mut dup_reads: BTreeMap<String, ReadEntry> = res_obs
            .reads
            .iter()
            .map(|(k, v)| (String::from(k), v.clone()))
            .collect();
        dup_reads.insert(String::from("wrapped_map"), ReadEntry::Keyed(dup_map));
        res_obs.reads = ReadValues::from(dup_reads);
        let dup_out =
            TransitionResolver::new(&strategy, &dup_obs, vec![req.clone()], 1_750_000_600).finish();
        assert!(
            matches!(
                dup_out[0],
                Err(ResolveError::Recipe(RecipeError::DuplicateKey { .. }))
            ),
            "duplicate emitter key must fall back to exact RecipeError::DuplicateKey, got {:?}",
            dup_out[0]
        );

        // Fallback test 2: unavailable entry in `wrapped_map` must fail with RecipeError::Unavailable!
        let mut unavail_obs = obs;
        let mut unavail_map = wrapped_map;
        unavail_map.insert(
            String::from("zzz_bad"),
            Observed::Unavailable(UnavailableReason::ViewCallReverted),
        );
        let res_obs2 = unavail_obs
            .chains
            .get_mut(&Chain::Base)
            .expect("base")
            .resources
            .get_mut(&pos_addr)
            .expect("p0");
        let mut unavail_reads: BTreeMap<String, ReadEntry> = res_obs2
            .reads
            .iter()
            .map(|(k, v)| (String::from(k), v.clone()))
            .collect();
        unavail_reads.insert(String::from("wrapped_map"), ReadEntry::Keyed(unavail_map));
        res_obs2.reads = ReadValues::from(unavail_reads);
        let unavail_out =
            TransitionResolver::new(&strategy, &unavail_obs, vec![req], 1_750_000_600).finish();
        assert!(
            matches!(
                unavail_out[0],
                Err(ResolveError::Recipe(RecipeError::Unavailable { .. }))
            ),
            "unavailable keyed read entry must fall back to exact RecipeError::Unavailable, got {:?}",
            unavail_out[0]
        );
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "unit tests assert exact parity and fail-closed quote resolution invariants"
)]
mod quote_fast_path_tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    use std::path::PathBuf;
    use std::sync::Arc;

    use alloy_json_abi::StateMutability;
    use alloy_primitives::{Address, B256, Bytes, U256, address, b256, keccak256};
    use hpm_domain::{
        BlockRef, Chain, FileId, ResourceAddress, SourceFile, SourceSpan, UnavailableReason,
    };
    use hpm_execution_ir::model::{
        AbiScalar, AbiShape, AbiValue, AttrName, ChainObservation, ChainRulesProbe, CodeIdentity,
        Enforced, Observed, ObservedState, ReadCallId, ReadEntry, ReadKind, ReadOutcome,
        ReadResult, ReadValues, RequestQuantity, ResourceObservation, TransitionKey,
        TransitionRequest,
    };
    use hpm_registry::{ContractRegistry, ManifestFile};
    use sha2::{Digest, Sha256};

    use super::{
        ResolveError, TransitionResolver, decode_quote_call_outcome_fast, eth_call_read_id,
    };
    use crate::abi_shape::AbiFunction;
    use crate::observe::decode_call_outcome;
    use crate::recipe::{Node, RecipeError, RecipeType, TypedExpr};
    use crate::{CompileMode, CompileOptions, CompiledFile, ModuleResolutionPolicy, compile_any};

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const AAVE_POOL_BASE: Address = address!("0xA238Dd80C259a72e81d7e4664a9801593F98d1c5");
    const EIP1967_BEACON_SLOT: B256 =
        b256!("0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50");

    fn test_block() -> BlockRef {
        BlockRef {
            chain: Chain::Base,
            number: 25_000_000,
            hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: 1_750_000_000,
        }
    }

    fn sha_pin(src: &str) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(src.as_bytes())))
    }

    #[test]
    fn eth_call_read_id_matches_read_call_id_of() {
        for (chain, target, data) in [
            (Chain::EthereumMainnet, HOLDER, &b""[..]),
            (Chain::Base, USDC_BASE, &[0x70, 0xa0, 0x82, 0x31]),
            (Chain::ArbitrumOne, AAVE_POOL_BASE, &[0xaa_u8; 68]),
        ] {
            let expected = ReadCallId::of(
                chain,
                &ReadKind::EthCall {
                    target,
                    calldata: Bytes::copy_from_slice(data),
                },
            );
            assert_eq!(eth_call_read_id(chain, target, data), expected);
        }
    }

    #[test]
    fn decode_quote_call_outcome_fast_matches_decode_call_outcome_on_edge_cases() {
        let span = SourceSpan {
            file_id: FileId(0),
            start: 0,
            end: 0,
        };
        let make_call_expr = |scalar: AbiScalar| TypedExpr {
            node: Node::Call {
                function: Arc::new(AbiFunction {
                    name: String::from("q"),
                    selector: [0x11, 0x22, 0x33, 0x44],
                    inputs: AbiShape::Tuple(Vec::new()),
                    outputs: AbiShape::Tuple(vec![(None, AbiShape::Scalar(scalar))]),
                    mutability: StateMutability::View,
                }),
                args: Vec::new(),
            },
            ty: RecipeType::Call(Box::new(RecipeType::Nothing)),
            span,
        };

        let mut dirty_u8 = [0_u8; 32];
        dirty_u8[30] = 1;
        dirty_u8[31] = 7;
        let mut valid_u8 = [0_u8; 32];
        valid_u8[31] = 250;
        let mut valid_addr = [0_u8; 32];
        valid_addr[12..32].copy_from_slice(USDC_BASE.as_slice());
        let mut dirty_addr = valid_addr;
        dirty_addr[0] = 1;
        let mut bool_true = [0_u8; 32];
        bool_true[31] = 1;
        let mut bool_bad = [0_u8; 32];
        bool_bad[31] = 2;

        let payloads = [
            None,
            Some(ReadOutcome::Reverted(Bytes::new())),
            Some(ReadOutcome::Returned(Bytes::new())),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&[0_u8; 31]))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&[0_u8; 64]))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&valid_u8))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&dirty_u8))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&valid_addr))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&dirty_addr))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&[0_u8; 32]))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&bool_true))),
            Some(ReadOutcome::Returned(Bytes::copy_from_slice(&bool_bad))),
        ];

        for scalar in [
            AbiScalar::Uint(8),
            AbiScalar::Uint(128),
            AbiScalar::Uint(256),
            AbiScalar::Address,
            AbiScalar::Bool,
        ] {
            let expr = make_call_expr(scalar);
            for outcome in &payloads {
                assert_eq!(
                    decode_quote_call_outcome_fast(outcome.as_ref(), &expr),
                    decode_call_outcome(outcome.as_ref(), &expr),
                    "parity mismatch for scalar={scalar:?} outcome={outcome:?}"
                );
            }
        }
    }

    #[test]
    fn attested_chained_pre_route_quotes_cache_read_ids_and_preserve_exact_parity() {
        let atoken = address!("0x2222222222222222222222222222222222222221");
        let provider_src = String::from(
            r#"
protocol "test_resolve_att" {
  display_name            = "Test Resolve Attested"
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
    present = read.shares > 0
    state {
      amount = read.shares
    }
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
      live_floor = quote.q1
    }
    consumes      = [{ asset = self.asset, amount = plan.amount }]
    yields        = [{ asset = self.asset, amount = quote.q1, class = "protocol_rate", enforced = "exact_out", rate = "variable" }]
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
    }
  }
}
"#,
        );
        let pin = sha_pin(&provider_src);
        let strategy_src = format!(
            r#"
workspace "att_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}
module "ab" {{
  source  = "test/resolve_att"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["test_resolve_att"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}
position "p0" {{
  type   = ab.att_pos
  chain  = "base"
  asset  = asset.usdc
  amount = units("1000", asset.usdc)
}}
position "p1" {{
  type   = ab.att_pos
  chain  = "base"
  asset  = asset.usdc
  amount = units("2000", asset.usdc)
}}
"#
        );

        let reg = ContractRegistry::load_from_dir(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts"),
        )
        .expect("contracts registry");
        let mut modules = BTreeMap::new();
        modules.insert(String::from("test/resolve_att"), provider_src);
        let file = SourceFile::new(FileId(0), "att.hcl", &strategy_src).expect("source");
        let outcome = compile_any(
            &file,
            Some(&reg),
            &CompileOptions {
                mode: CompileMode::Check,
                module_resolution: ModuleResolutionPolicy::RegistryOnly,
                modules,
                ..CompileOptions::default()
            },
        );
        assert!(
            !outcome.diagnostics.has_errors(),
            "{:?}",
            outcome.diagnostics.diagnostics
        );
        assert!(
            matches!(outcome.file, Some(CompiledFile::V2(_))),
            "expected V2 strategy"
        );
        let Some(CompiledFile::V2(strategy)) = outcome.file else {
            return;
        };

        let reserve_sel = keccak256(b"getReserveData(address)");
        let mut reserve_cd = Vec::with_capacity(36);
        reserve_cd.extend_from_slice(&reserve_sel[..4]);
        reserve_cd.extend_from_slice(&[0_u8; 12]);
        reserve_cd.extend_from_slice(USDC_BASE.as_slice());
        let reserve_call_id = eth_call_read_id(Chain::Base, AAVE_POOL_BASE, &reserve_cd);

        let mut code_map = BTreeMap::new();
        code_map.insert(
            AAVE_POOL_BASE,
            CodeIdentity::Manifest {
                id: String::from("aave_v3_pool_base"),
                codehash: b256!(
                    "0xffcb26fbebbe09d9b0d8baef76a1fa218989be6c279b7acf9865d8fb6e0718ce"
                ),
                proxy: None,
            },
        );
        code_map.insert(
            atoken,
            CodeIdentity::Attested {
                by: reserve_call_id,
            },
        );

        let mut resources_obs = BTreeMap::new();
        let mut reqs = Vec::new();
        for (idx, name) in ["p0", "p1"].into_iter().enumerate() {
            let mut fields = Vec::with_capacity(15);
            for slot in 0..15_usize {
                if slot == 8 {
                    fields.push((
                        Some(String::from("aTokenAddress")),
                        AbiValue::Address(atoken),
                    ));
                } else {
                    fields.push((None, AbiValue::Uint(U256::from(slot), 256)));
                }
            }
            let mut reads = BTreeMap::new();
            reads.insert(
                String::from("reserve"),
                ReadEntry::Single(Observed::Known(AbiValue::Tuple(fields))),
            );
            reads.insert(
                String::from("shares"),
                ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(100_u64), 256))),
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
                    reads: ReadValues::from(reads),
                },
            );
            reqs.push(TransitionRequest {
                resource: addr,
                transition: TransitionKey::Create,
                reason: hpm_execution_ir::model::ChangeReason::Create,
                quantity: RequestQuantity::Initial(U256::from(
                    1_000_u64.saturating_add(u64::try_from(idx).unwrap()),
                )),
            });
        }
        let obs = ObservedState {
            chains: BTreeMap::from([(
                Chain::Base,
                ChainObservation {
                    block: test_block(),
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

        // 1. Happy path: 2 waves (q0 distinct amounts -> 2 calls; q1 identical quote.q0 -> 1 deduped call).
        let mut resolver = TransitionResolver::new(&strategy, &obs, reqs.clone(), 1_800_000_000);
        let b1 = resolver.next_batch().expect("wave 1");
        assert_eq!(b1.calls.len(), 2);
        let word_500 = Bytes::copy_from_slice(&U256::from(500_u64).to_be_bytes::<32>());
        resolver
            .ingest(
                b1.calls
                    .iter()
                    .map(|c| ReadResult {
                        id: c.id,
                        outcome: ReadOutcome::Returned(Bytes::clone(&word_500)),
                    })
                    .collect(),
            )
            .expect("ingest wave 1");
        let b2 = resolver.next_batch().expect("wave 2");
        assert_eq!(b2.calls.len(), 1, "identical q1 calls must deduplicate");
        let word_505 = Bytes::copy_from_slice(&U256::from(505_u64).to_be_bytes::<32>());
        resolver
            .ingest(vec![ReadResult {
                id: b2.calls[0].id,
                outcome: ReadOutcome::Returned(word_505),
            }])
            .expect("ingest wave 2");
        assert!(resolver.next_batch().is_none());
        let done = resolver.finish();
        assert_eq!(done.len(), 2);
        for res in &done {
            let tr = res.as_ref().expect("resolved transition");
            assert_eq!(tr.yields.len(), 1);
            assert_eq!(
                tr.yields[0].enforced,
                Enforced::ExactOut(U256::from(505_u64))
            );
        }

        // 2. Revert on q0 for p0 must propagate Unavailable inline to q1 without emitting q1 for p0.
        let mut rev_resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_800_000_000);
        let rb1 = rev_resolver.next_batch().expect("wave 1");
        assert_eq!(rb1.calls.len(), 2);
        rev_resolver
            .ingest(vec![
                ReadResult {
                    id: rb1.calls[0].id,
                    outcome: ReadOutcome::Reverted(Bytes::new()),
                },
                ReadResult {
                    id: rb1.calls[1].id,
                    outcome: ReadOutcome::Returned(Bytes::clone(&word_500)),
                },
            ])
            .expect("ingest revert wave 1");
        let rb2 = rev_resolver.next_batch().expect("wave 2 for surviving p1");
        assert_eq!(rb2.calls.len(), 1);
        rev_resolver
            .ingest(vec![ReadResult {
                id: rb2.calls[0].id,
                outcome: ReadOutcome::Returned(Bytes::copy_from_slice(
                    &U256::from(505_u64).to_be_bytes::<32>(),
                )),
            }])
            .expect("ingest wave 2");
        assert!(rev_resolver.next_batch().is_none());
        let propagated_reverts = rev_resolver
            .active_items
            .iter()
            .filter(|a| {
                matches!(
                    a.resolved_quotes.get("q1"),
                    Some(ReadEntry::Single(Observed::Unavailable(
                        UnavailableReason::ViewCallReverted
                    )))
                )
            })
            .count();
        assert_eq!(propagated_reverts, 1);
        let rev_done = rev_resolver.finish();
        let reverted_count = rev_done
            .iter()
            .filter(|r| {
                matches!(
                    r,
                    Err(ResolveError::Recipe(RecipeError::Unavailable { what }))
                        if what == "quote.q1"
                )
            })
            .count();
        let ok_count = rev_done.iter().filter(|r| r.is_ok()).count();
        assert_eq!((reverted_count, ok_count), (1, 1));
    }

    #[test]
    fn shared_multi_step_beacon_proxy_and_failed_pin_dedup_pre_route_quotes() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let erc20_raw =
            std::fs::read(root.join("contracts/abis/standards/ERC20.json")).expect("erc20 abi");
        let erc20_sha = hex::encode(Sha256::digest(&erc20_raw));
        let erc20_val: serde_json::Value = serde_json::from_slice(&erc20_raw).expect("json");
        let erc20_entries = erc20_val.as_array().expect("array").len();

        let proxy_addr = address!("0x8111111111111111111111111111111111111111");
        let beacon_addr = address!("0x8222222222222222222222222222222222222222");
        let impl_addr = address!("0x8333333333333333333333333333333333333333");
        let proxy_code = Bytes::from_static(&[0x60, 0x11, 0x60, 0x00, 0xf3]);
        let beacon_code = Bytes::from_static(&[0x60, 0x22, 0x60, 0x00, 0xf3]);
        let impl_code = Bytes::from_static(&[0x60, 0x33, 0x60, 0x00, 0xf3]);
        let proxy_hash = keccak256(&proxy_code);
        let beacon_hash = keccak256(&beacon_code);
        let impl_hash = keccak256(&impl_code);

        let manifest_toml = format!(
            r#"schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

[verified_blocks]
"8453" = 64184800

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = {erc20_entries}

[[contracts]]
id = "w44_beacon_proxy_base"
protocol = "test"
version = "1.0.0"
tier = 1
archetype = "LendingPool"
chain_id = 8453
chain_name = "base"
address = "{proxy_addr}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = {erc20_entries}
abi_source = "test-fixture"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967Beacon"
beacon_address = "{beacon_addr}"
beacon_codehash = "{beacon_hash}"
implementation = "{impl_addr}"
implementation_codehash = "{impl_hash}"
verified_at_block = 64184800
verified_rpc = "http://127.0.0.1:8545"
source_repo = "test/beacon"
"#
        );
        let manifest = ManifestFile::from_toml_str(&manifest_toml).expect("manifest");
        let reg =
            ContractRegistry::from_manifest(&root.join("contracts"), &manifest).expect("registry");

        let provider_src = format!(
            r#"protocol "w44_beacon" {{
  version = "1.0.0"
  chains  = ["base"]
}}
contract "vault" {{
  chain         = "base"
  address       = "{proxy_addr}"
  registry_ref  = "w44_beacon_proxy_base"
  verified_hash = "{proxy_hash}"
}}
resource "pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    asset  = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", unit = "shares" }}
  }}
  observe {{
    read "bal" {{
      call = vault::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{ amount = read.bal }}
  }}
  action "increase" {{
    reversibility = reversible()
    quote "preview" {{
      call = vault::balanceOf(self.account)
    }}
    yields = [{{ asset = self.asset, amount = quote.preview, class = "protocol_rate", enforced = "exact_out", rate = "variable" }}]
    call "touch" {{
      call = vault::transfer(self.account, plan.amount)
    }}
  }}
}}
"#
        );
        let provider_pin = sha_pin(&provider_src);
        let mut strategy_src = format!(
            r#"workspace "w44_beacon_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
}}
module "b" {{
  source  = "protocols/w44_beacon/provider.hcl"
  version = "1.0.0"
  sha256  = "{provider_pin}"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["w44_beacon"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
"#
        );
        let n = 6_usize;
        for i in 0..n {
            let _ = writeln!(
                strategy_src,
                "position \"p{i}\" {{\n  type = b.pos\n  chain = \"base\"\n  asset = asset.usdc\n  amount = {}\n}}",
                10_usize.saturating_add(i)
            );
        }
        let mut modules = BTreeMap::new();
        modules.insert(
            String::from("protocols/w44_beacon/provider.hcl"),
            provider_src,
        );
        let file = SourceFile::new(FileId(0), "w44_beacon.hcl", &strategy_src).expect("source");
        let outcome = compile_any(
            &file,
            Some(&reg),
            &CompileOptions {
                mode: CompileMode::Check,
                module_resolution: ModuleResolutionPolicy::RegistryOnly,
                modules,
                ..CompileOptions::default()
            },
        );
        assert!(
            !outcome.diagnostics.has_errors(),
            "{:?}",
            outcome.diagnostics.diagnostics
        );
        assert!(
            matches!(outcome.file, Some(CompiledFile::V2(_))),
            "expected V2"
        );
        let Some(CompiledFile::V2(strategy)) = outcome.file else {
            return;
        };

        let mut resources = BTreeMap::new();
        let mut reqs = Vec::with_capacity(n);
        for i in 0..n {
            let name = format!("p{i}");
            let addr = ResourceAddress::new(&name, None).expect("addr");
            resources.insert(
                addr.clone(),
                ResourceObservation {
                    present: Observed::Known(true),
                    attrs: BTreeMap::new(),
                    absorbs: None,
                    origin_assets: BTreeMap::new(),
                    discovered: None,
                    valuation: Vec::new(),
                    estimates: Vec::new(),
                    reads: ReadValues::default(),
                },
            );
            reqs.push(TransitionRequest {
                resource: addr,
                transition: TransitionKey::Increase,
                reason: hpm_execution_ir::model::ChangeReason::Drift {
                    attr: AttrName::new("amount").expect("attr"),
                },
                quantity: RequestQuantity::Delta(U256::from(
                    10_u64.saturating_add(u64::try_from(i).unwrap()),
                )),
            });
        }
        let obs = ObservedState {
            chains: BTreeMap::from([(
                Chain::Base,
                ChainObservation {
                    block: test_block(),
                    base_fee_per_gas: 1,
                    priority_fee_per_gas: 1,
                    accounts: BTreeMap::new(),
                    balances: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                    nft_approvals: BTreeMap::new(),
                    code: BTreeMap::new(),
                    resources,
                    prices: BTreeMap::new(),
                    nft_custody: BTreeMap::new(),
                    outflows: BTreeMap::new(),
                    chain_rules: ChainRulesProbe::default(),
                },
            )]),
        };

        let mut beacon_word = [0_u8; 32];
        beacon_word[12..32].copy_from_slice(beacon_addr.as_slice());
        let mut impl_word = [0_u8; 32];
        impl_word[12..32].copy_from_slice(impl_addr.as_slice());
        let val_word = U256::from(777_u64).to_be_bytes::<32>();

        // 1. Multi-step beacon verification succeeds across 3 deduplicated batches and satisfies all N positions.
        let mut resolver = TransitionResolver::new(&strategy, &obs, reqs.clone(), 1_800_000_000);
        let mut batches = 0_usize;
        while let Some(batch) = resolver.next_batch() {
            batches = batches.saturating_add(1);
            let results = batch
                .calls
                .iter()
                .map(|c| {
                    let outcome = match &c.kind {
                        ReadKind::Code { address } if *address == proxy_addr => {
                            ReadOutcome::Returned(Bytes::clone(&proxy_code))
                        }
                        ReadKind::Code { address } if *address == beacon_addr => {
                            ReadOutcome::Returned(Bytes::clone(&beacon_code))
                        }
                        ReadKind::Code { address } if *address == impl_addr => {
                            ReadOutcome::Returned(Bytes::clone(&impl_code))
                        }
                        ReadKind::Storage { address, slot }
                            if *address == proxy_addr && *slot == EIP1967_BEACON_SLOT =>
                        {
                            ReadOutcome::Returned(Bytes::copy_from_slice(&beacon_word))
                        }
                        ReadKind::EthCall { target, .. } if *target == beacon_addr => {
                            ReadOutcome::Returned(Bytes::copy_from_slice(&impl_word))
                        }
                        _ => ReadOutcome::Returned(Bytes::copy_from_slice(&val_word)),
                    };
                    ReadResult { id: c.id, outcome }
                })
                .collect();
            resolver.ingest(results).expect("ingest beacon batch");
        }
        assert_eq!(batches, 3);
        let ok_out = resolver.finish();
        assert_eq!(ok_out.len(), n);
        for res in &ok_out {
            let tr = res.as_ref().expect("beacon transition resolved");
            assert_eq!(
                tr.yields[0].enforced,
                Enforced::ExactOut(U256::from(777_u64))
            );
        }

        // 2. Tampered proxy bytecode fails closed with CodePin on all N positions in 1 batch.
        let mut bad_resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_800_000_000);
        let bad_batch = bad_resolver.next_batch().expect("wave 1");
        let bad_code = Bytes::from_static(&[0x60, 0x99, 0x60, 0x00, 0xf3]);
        bad_resolver
            .ingest(
                bad_batch
                    .calls
                    .iter()
                    .map(|c| {
                        let outcome = match &c.kind {
                            ReadKind::Code { address } if *address == proxy_addr => {
                                ReadOutcome::Returned(Bytes::clone(&bad_code))
                            }
                            ReadKind::Storage { address, slot }
                                if *address == proxy_addr && *slot == EIP1967_BEACON_SLOT =>
                            {
                                ReadOutcome::Returned(Bytes::copy_from_slice(&beacon_word))
                            }
                            _ => ReadOutcome::Returned(Bytes::copy_from_slice(&val_word)),
                        };
                        ReadResult { id: c.id, outcome }
                    })
                    .collect(),
            )
            .expect("ingest tampered");
        assert!(
            bad_resolver.next_batch().is_none(),
            "failed pin must terminate immediately without further batches"
        );
        assert_eq!(bad_resolver.failed_pins.len(), 1);
        for active in &bad_resolver.active_items {
            assert_eq!(
                active.resolved_quotes.get("preview"),
                Some(&ReadEntry::Single(Observed::Unavailable(
                    UnavailableReason::CodePin
                )))
            );
        }
        let bad_out = bad_resolver.finish();
        assert_eq!(bad_out.len(), n);
        for res in &bad_out {
            assert!(
                matches!(
                    res,
                    Err(ResolveError::Recipe(RecipeError::Unavailable { what }))
                        if what == "quote.preview"
                ),
                "expected quote.preview CodePin unavailability, got {res:?}"
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "self-contained multi-wave beacon proxy wide-DAG fixture test"
    )]
    #[test]
    fn wide_quote_dag_deferred_sort_and_pin_interner_preserve_exact_semantics() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let erc4626_raw =
            std::fs::read(root.join("contracts/abis/standards/ERC4626.json")).expect("erc4626 abi");
        let erc4626_sha = hex::encode(Sha256::digest(&erc4626_raw));
        let erc4626_val: serde_json::Value = serde_json::from_slice(&erc4626_raw).expect("json");
        let erc4626_entries = erc4626_val.as_array().expect("array").len();

        let proxy_addr = address!("0x9111111111111111111111111111111111111111");
        let beacon_addr = address!("0x9222222222222222222222222222222222222222");
        let impl_addr = address!("0x9333333333333333333333333333333333333333");
        let proxy_code = Bytes::from_static(&[0x60, 0x11, 0x60, 0x00, 0xf3]);
        let beacon_code = Bytes::from_static(&[0x60, 0x22, 0x60, 0x00, 0xf3]);
        let impl_code = Bytes::from_static(&[0x60, 0x33, 0x60, 0x00, 0xf3]);
        let proxy_hash = keccak256(&proxy_code);
        let beacon_hash = keccak256(&beacon_code);
        let impl_hash = keccak256(&impl_code);

        let manifest_toml = format!(
            r#"schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

[verified_blocks]
"8453" = 64184800

[[standards]]
id = "erc4626"
abi_path = "abis/standards/ERC4626.json"
abi_sha256 = "{erc4626_sha}"
abi_entries = {erc4626_entries}

[[contracts]]
id = "w55_beacon_base"
protocol = "test"
version = "1.0.0"
tier = 1
archetype = "LendingPool"
chain_id = 8453
chain_name = "base"
address = "{proxy_addr}"
abi_path = "abis/standards/ERC4626.json"
abi_sha256 = "{erc4626_sha}"
abi_entries = {erc4626_entries}
abi_source = "test-fixture"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967Beacon"
beacon_address = "{beacon_addr}"
beacon_codehash = "{beacon_hash}"
implementation = "{impl_addr}"
implementation_codehash = "{impl_hash}"
verified_at_block = 64184800
verified_rpc = "http://127.0.0.1:8545"
source_repo = "test/w55"
"#
        );
        let manifest = ManifestFile::from_toml_str(&manifest_toml).expect("manifest");
        let reg =
            ContractRegistry::from_manifest(&root.join("contracts"), &manifest).expect("registry");

        let mut quotes = String::new();
        for q in 0..32_usize {
            let _ = writeln!(
                quotes,
                "    quote \"q{q}\" {{\n      call = vault::previewDeposit({})\n    }}\n    quote \"r{q}\" {{\n      call = vault::previewMint(quote.q{q})\n    }}",
                q.saturating_add(1)
            );
        }
        let provider_src = format!(
            r#"protocol "w55_dag" {{
  version = "1.0.0"
  chains  = ["base"]
}}
contract "vault" {{
  chain         = "base"
  address       = "{proxy_addr}"
  registry_ref  = "w55_beacon_base"
  verified_hash = "{proxy_hash}"
}}
resource "pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    asset  = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", unit = "shares" }}
  }}
  observe {{
    read "bal" {{
      call = vault::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{
      amount = read.bal
    }}
  }}
  action "increase" {{
    reversibility = reversible()
{quotes}
    yields = [{{ asset = self.asset, amount = quote.r31, class = "protocol_rate", enforced = "exact_out", rate = "variable" }}]
    call "touch" {{
      call = vault::deposit(plan.amount, self.account)
    }}
  }}
}}
"#
        );
        let pin = sha_pin(&provider_src);
        let strat_src = format!(
            r#"workspace "w55_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
}}
module "b" {{
  source  = "protocols/w55_dag/provider.hcl"
  version = "1.0.0"
  sha256  = "{pin}"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["w55_dag"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p0" {{
  type   = b.pos
  chain  = "base"
  asset  = asset.usdc
  amount = 10
}}
position "p1" {{
  type   = b.pos
  chain  = "base"
  asset  = asset.usdc
  amount = 11
}}
"#
        );
        let mut modules = BTreeMap::new();
        modules.insert(String::from("protocols/w55_dag/provider.hcl"), provider_src);
        let file = SourceFile::new(FileId(0), "w55_dag.hcl", &strat_src).expect("src");
        let outcome = compile_any(
            &file,
            Some(&reg),
            &CompileOptions {
                mode: CompileMode::Check,
                module_resolution: ModuleResolutionPolicy::RegistryOnly,
                modules,
                ..CompileOptions::default()
            },
        );
        assert!(
            !outcome.diagnostics.has_errors(),
            "{:?}",
            outcome.diagnostics.diagnostics
        );
        let Some(CompiledFile::V2(strategy)) = outcome.file else {
            return;
        };
        let mut resources = BTreeMap::new();
        let mut reqs = Vec::new();
        for name in ["p0", "p1"] {
            let addr = ResourceAddress::new(name, None).expect("addr");
            resources.insert(
                addr.clone(),
                ResourceObservation {
                    present: Observed::Known(true),
                    attrs: BTreeMap::new(),
                    absorbs: None,
                    origin_assets: BTreeMap::new(),
                    discovered: None,
                    valuation: Vec::new(),
                    estimates: Vec::new(),
                    reads: ReadValues::default(),
                },
            );
            reqs.push(TransitionRequest {
                resource: addr,
                transition: TransitionKey::Increase,
                reason: hpm_execution_ir::model::ChangeReason::Drift {
                    attr: AttrName::new("amount").expect("attr"),
                },
                quantity: RequestQuantity::Delta(U256::from(10_u64)),
            });
        }
        let obs = ObservedState {
            chains: BTreeMap::from([(
                Chain::Base,
                ChainObservation {
                    block: test_block(),
                    base_fee_per_gas: 1,
                    priority_fee_per_gas: 1,
                    accounts: BTreeMap::new(),
                    balances: BTreeMap::new(),
                    allowances: BTreeMap::new(),
                    nft_approvals: BTreeMap::new(),
                    code: BTreeMap::new(),
                    resources,
                    prices: BTreeMap::new(),
                    nft_custody: BTreeMap::new(),
                    outflows: BTreeMap::new(),
                    chain_rules: ChainRulesProbe::default(),
                },
            )]),
        };

        let mut beacon_word = [0_u8; 32];
        if let Some(dst) = beacon_word.get_mut(12..32) {
            dst.copy_from_slice(beacon_addr.as_slice());
        }
        let mut impl_word = [0_u8; 32];
        if let Some(dst) = impl_word.get_mut(12..32) {
            dst.copy_from_slice(impl_addr.as_slice());
        }
        let val_word = U256::from(555_u64).to_be_bytes::<32>();

        let mut resolver = TransitionResolver::new(&strategy, &obs, reqs, 1_800_000_000);
        let mut batches = 0_usize;
        while let Some(batch) = resolver.next_batch() {
            batches = batches.saturating_add(1);
            let answers = batch
                .calls
                .iter()
                .map(|c| {
                    let outcome = match &c.kind {
                        ReadKind::Code { address } if *address == proxy_addr => {
                            ReadOutcome::Returned(Bytes::clone(&proxy_code))
                        }
                        ReadKind::Code { address } if *address == beacon_addr => {
                            ReadOutcome::Returned(Bytes::clone(&beacon_code))
                        }
                        ReadKind::Code { address } if *address == impl_addr => {
                            ReadOutcome::Returned(Bytes::clone(&impl_code))
                        }
                        ReadKind::Storage { address, slot }
                            if *address == proxy_addr && *slot == EIP1967_BEACON_SLOT =>
                        {
                            ReadOutcome::Returned(Bytes::copy_from_slice(&beacon_word))
                        }
                        ReadKind::EthCall { target, .. } if *target == beacon_addr => {
                            ReadOutcome::Returned(Bytes::copy_from_slice(&impl_word))
                        }
                        _ => ReadOutcome::Returned(Bytes::copy_from_slice(&val_word)),
                    };
                    ReadResult { id: c.id, outcome }
                })
                .collect();
            resolver.ingest(answers).expect("ingest");
        }
        // 3 waves for beacon pin + wave-1 quotes, then 1 wave for unlocked r0..r31 quotes
        assert_eq!(batches, 4);
        assert_eq!(resolver.pin_slots.len(), 1);
        let done = resolver.finish();
        assert_eq!(done.len(), 2);
        for res in &done {
            let tr = res.as_ref().expect("resolved");
            assert_eq!(
                tr.yields.first().map(|y| y.enforced),
                Some(Enforced::ExactOut(U256::from(555_u64)))
            );
        }
    }
}
