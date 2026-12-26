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
use std::sync::Arc;

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_primitives::{Address, Bytes, U256};
use hpm_domain::{
    AssetId, BlockRef, Bps, Chain, DiagCode, MetamorphicPolicy, ResourceAddress, UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, AccountDecl, ApprovalSpec, ArgPath, BalanceCheckSpec, BoundCall,
    BoundKind, BoundSource, BucketId, CodeIdentity, CommandField, DeclaredBound, DesiredResource,
    Intent, IntentIndex, IntentKind, IntentSet, LegKind, Observed, ObservedState, PerLegSpec,
    PoolKindSlug, ReadBackSpec, ReadBatch, ReadCall, ReadCallId, ReadEntry, ReadKind, ReadOutcome,
    ReadResult, RequestQuantity, ResolvedTransition, ResourceObservation, RoundPlan, SwapBatchSpec,
    SwapGroup, SwapIntent, SwapLegSpec, TokenStandard, TransitionKey, VenueKind, YieldClass,
};

use crate::abi_shape::decode_outputs;
use crate::observe::{
    ActionScopeCtx, ContractMaps, ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_SELECTOR, PinRequirement,
    PinStepOutcome, VerifiedPinKey, asset_address, cached_contract_maps, code_identity_rank,
    copy_code_identity, copy_pin_requirement, copy_resource_address, copy_transition_key,
    copy_verified_pin_key, decode_call_outcome, desired_attrs_to_recipe, encode_addr_u256_call,
    enqueue_pin_reads_or_record, evaluate_pin_step, holder_address, is_native_asset,
    lookup_verified_pin, prepare_call_and_pin, primary_observed_quantity, provider_call_all_nodes,
    recipe_error_to_unavailable, record_verified_pin, resolve_call_target_address,
    resolve_pin_requirement, strongest_verified_code, unavailable_provider_call_quote_dep,
    validate_and_dedup_results,
};
use crate::provider::{
    ActionBoundKind, ActionBoundSpec, BoundBySpec, CallNamespace, CompiledProvider, CompiledVenue,
    PackedPathTemplate, ProviderAction, VerifyExpectation, copy_venue_spec,
};
use crate::recipe::eval::ReadMapRef;
use crate::recipe::{Node, PlanValues, RecipeError, RecipeValue, Scope, Slot, eval};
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

/// Sans-IO session binding one planned round into exact [`BoundCall`]s and [`SwapBatchSpec`]s.
#[derive(Debug)]
pub struct CallBinder<'a> {
    obs: &'a ObservedState,
    set: &'a IntentSet,
    round: &'a RoundPlan,
    deadline: u64,
    max_slippage_bps: Bps,
    metamorphic: MetamorphicPolicy,
    init_error: Option<BindError>,
    ordered_chains: Vec<Chain>,
    transitions: BTreeMap<IntentIndex, BoundTransitionState<'a>>,
    swap_groups: Vec<BoundSwapGroupState<'a>>,
    swap_group_of_intent: BTreeMap<IntentIndex, usize>,
    answered: BTreeMap<ReadCallId, ReadOutcome>,
    verified_pins: BTreeMap<VerifiedPinKey, CodeIdentity>,
    failed_pins: BTreeSet<VerifiedPinKey>,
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
        expected: BTreeSet<ReadCallId>,
        entries: Vec<PendingBindQuote>,
    },
    SwapPaths {
        expected: BTreeSet<ReadCallId>,
    },
    WritePins {
        chain: Chain,
        expected: BTreeSet<ReadCallId>,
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

/// Per-intent staging buffers committed atomically only after every call and `verify` binds.
#[derive(Default)]
struct StagedIntent {
    calls: Vec<BoundCall>,
    order: Vec<BoundUnit>,
    coverage: Vec<BoundLegCoverage>,
    approval_indices: Vec<((Chain, Address, Address), u16)>,
}

impl StagedIntent {
    fn commit(
        self,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        approval_call_indices: &mut BTreeMap<(Chain, Address, Address), u16>,
    ) {
        calls.extend(self.calls);
        order.extend(self.order);
        coverage.extend(self.coverage);
        for (key, idx) in self.approval_indices {
            approval_call_indices.insert(key, idx);
        }
    }
}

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
    attrs: BTreeMap<String, RecipeValue>,
    contract_maps: Arc<ContractMaps>,
    plan: PlanValues,
    resolved_quotes: BTreeMap<String, ReadEntry>,
    remaining_quotes: Vec<usize>,
    read_call_ids: BTreeMap<String, ReadCallId>,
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
        let mut swap_groups = Vec::new();
        let mut swap_group_of_intent = BTreeMap::new();
        let mut chain_set = BTreeSet::new();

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

        if init_error.is_none()
            && let Err(err) = init_binder_entries(
                strategy,
                obs,
                set,
                round,
                deadline,
                max_slippage_bps,
                &mut transitions,
                &mut swap_groups,
                &mut swap_group_of_intent,
                &mut chain_set,
            )
        {
            init_error = Some(err);
        }

        let mut ordered_chains: Vec<Chain> = chain_set.into_iter().collect();
        ordered_chains.sort_by_key(|c| c.chain_id().0);

        Self {
            obs,
            set,
            round,
            deadline,
            max_slippage_bps,
            metamorphic,
            init_error,
            ordered_chains,
            transitions,
            swap_groups,
            swap_group_of_intent,
            answered: BTreeMap::new(),
            verified_pins: BTreeMap::new(),
            failed_pins: BTreeSet::new(),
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
                    let chains_len = self.ordered_chains.len();
                    for idx in 0..chains_len {
                        let Some(&chain) = self.ordered_chains.get(idx) else {
                            break;
                        };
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
        let ingested = validate_and_dedup_results(expected, results).map_err(|err| match err {
            crate::observe::ObserveError::UnexpectedReadResult { id } => {
                BindError::UnexpectedReadResult { id }
            }
            crate::observe::ObserveError::MissingReadResult { id } => {
                BindError::MissingReadResult { id }
            }
            crate::observe::ObserveError::InconsistentReadResult { id } => {
                BindError::InconsistentReadResult { id }
            }
            _ => BindError::UnexpectedIngest,
        })?;
        for (id, outcome) in ingested {
            self.answered.insert(id, outcome);
        }
        match batch {
            InFlightBindBatch::Quotes { chain, entries, .. } => {
                self.apply_quote_entries(chain, &entries);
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

        let intent_map: HashMap<IntentIndex, &Intent> =
            self.set.intents.iter().map(|i| (i.index, i)).collect();
        let finish_index = self.build_finish_index();
        let mut parsed_per_leg_inputs: HashMap<&'a str, DynSolType> = HashMap::new();

        let EvaluatedPreconditions {
            vars: evaluated_vars,
            blocked: mut blocked_map,
        } = self.evaluate_late_preconditions();

        let mut calls: Vec<BoundCall> = Vec::new();
        let mut swap_batches: Vec<SwapBatchSpec> = Vec::new();
        let mut order: Vec<BoundUnit> = Vec::new();
        let mut coverage: Vec<BoundLegCoverage> = Vec::new();
        let mut approval_call_indices: BTreeMap<(Chain, Address, Address), u16> = BTreeMap::new();
        let mut emitted_groups: BTreeSet<usize> = BTreeSet::new();

        for &intent_idx in &self.round.order {
            if blocked_map.contains_key(&intent_idx) {
                continue;
            }
            if let Some(&group_idx) = self.swap_group_of_intent.get(&intent_idx) {
                if emitted_groups.insert(group_idx) {
                    self.bind_swap_group(
                        group_idx,
                        &intent_map,
                        &approval_call_indices,
                        &mut parsed_per_leg_inputs,
                        &mut calls,
                        &mut swap_batches,
                        &mut order,
                        &mut coverage,
                        &mut blocked_map,
                    )?;
                }
                continue;
            }
            let Some(&intent) = intent_map.get(&intent_idx) else {
                return Err(BindError::UnknownIntent { index: intent_idx });
            };
            self.bind_single_intent(
                intent,
                &finish_index,
                &evaluated_vars,
                &mut approval_call_indices,
                &mut calls,
                &mut order,
                &mut coverage,
                &mut blocked_map,
            )?;
        }

        // Bind any swap groups whose legs were not listed in `round.order`.
        for group_idx in 0..self.swap_groups.len() {
            if emitted_groups.insert(group_idx) {
                self.bind_swap_group(
                    group_idx,
                    &intent_map,
                    &approval_call_indices,
                    &mut parsed_per_leg_inputs,
                    &mut calls,
                    &mut swap_batches,
                    &mut order,
                    &mut coverage,
                    &mut blocked_map,
                )?;
            }
        }

        let mut blocked = Vec::with_capacity(blocked_map.len());
        for &intent_idx in &self.round.order {
            if let Some((code, reason)) = blocked_map.remove(&intent_idx) {
                blocked.push((intent_idx, code, reason));
            }
        }
        for (intent_idx, (code, reason)) in blocked_map {
            blocked.push((intent_idx, code, reason));
        }

        Ok(BoundRound {
            calls,
            swap_batches,
            order,
            coverage,
            blocked,
        })
    }

    fn evaluate_late_preconditions(&self) -> EvaluatedPreconditions {
        let mut evaluated_vars: BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>> =
            BTreeMap::new();
        let mut blocked_map: BTreeMap<IntentIndex, (DiagCode, String)> = BTreeMap::new();
        let mut blocked_updates: HashMap<(&'a ResourceAddress, &'a str), (DiagCode, String)> =
            HashMap::new();

        for (&intent_idx, state) in &self.transitions {
            let quotes = ReadMapRef::Map(&state.resolved_quotes);
            let reads = ReadMapRef::Values(&state.res_obs.reads);
            let (vars, var_failures) = eval_action_vars(state, self.max_slippage_bps, quotes);
            let ctx = ActionScopeCtx {
                holder: state.holder,
                block: &state.block,
                max_slippage_bps: self.max_slippage_bps,
                desired: state.desired,
                attrs: &state.attrs,
                contracts: &state.contract_maps.contracts,
                deployments: &state.contract_maps.deployments,
                reads,
                quotes: Some(quotes),
                vars: Some(&vars),
                plan: state.plan,
            };
            let scope = ctx.to_scope();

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
            } else {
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
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<(), BindError> {
        let intent_idx = intent.index;
        let base_call_idx = calls.len();
        let mut staged = StagedIntent::default();
        let commit = match &intent.kind {
            IntentKind::Approve(spec) => {
                self.stage_approve_intent(
                    intent_idx,
                    spec,
                    finish_index,
                    base_call_idx,
                    &mut staged,
                )?;
                true
            }
            IntentKind::Revoke(spec) => {
                self.stage_revoke_intent(
                    intent_idx,
                    spec,
                    finish_index,
                    base_call_idx,
                    &mut staged,
                )?;
                true
            }
            IntentKind::Transfer(transfer) => {
                self.bind_transfer_intent(
                    intent,
                    transfer,
                    finish_index,
                    base_call_idx,
                    &mut staged,
                )?;
                true
            }
            IntentKind::StateOnly(_) | IntentKind::Swap(_) => true,
            IntentKind::Transition(_) => {
                let Some(state) = self.transitions.get(&intent_idx) else {
                    return Err(BindError::UnknownIntent { index: intent_idx });
                };
                let empty_vars = BTreeMap::new();
                let vars = evaluated_vars.get(&intent_idx).unwrap_or(&empty_vars);
                let quotes = ReadMapRef::Map(&state.resolved_quotes);
                let reads = ReadMapRef::Values(&state.res_obs.reads);
                let ctx = ActionScopeCtx {
                    holder: state.holder,
                    block: &state.block,
                    max_slippage_bps: self.max_slippage_bps,
                    desired: state.desired,
                    attrs: &state.attrs,
                    contracts: &state.contract_maps.contracts,
                    deployments: &state.contract_maps.deployments,
                    reads,
                    quotes: Some(quotes),
                    vars: Some(vars),
                    plan: state.plan,
                };
                let scope = ctx.to_scope();
                self.bind_transition_calls(
                    intent,
                    state,
                    &scope,
                    quotes,
                    approval_call_indices,
                    base_call_idx,
                    &mut staged,
                    blocked_map,
                )?
            }
        };
        if commit {
            staged.commit(calls, order, coverage, approval_call_indices);
        }
        Ok(())
    }

    fn stage_approve_intent(
        &self,
        intent_idx: IntentIndex,
        spec: &ApprovalSpec,
        finish_index: &FinishIndex<'_>,
        base_call_idx: usize,
        staged: &mut StagedIntent,
    ) -> Result<(), BindError> {
        let call_idx = next_staged_call_index(base_call_idx, staged.calls.len())?;
        let chain = self.infer_approval_chain(spec, finish_index);
        let calldata = encode_addr_u256_call(ERC20_APPROVE_SELECTOR, spec.spender, spec.amount);
        let pins = self.lookup_pin_list(chain, spec.token, finish_index);
        staged
            .approval_indices
            .push(((chain, spec.token, spec.spender), call_idx));
        staged.calls.push(BoundCall {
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
        staged.order.push(BoundUnit::Call(call_idx));
        Ok(())
    }

    fn stage_revoke_intent(
        &self,
        intent_idx: IntentIndex,
        spec: &ApprovalSpec,
        finish_index: &FinishIndex<'_>,
        base_call_idx: usize,
        staged: &mut StagedIntent,
    ) -> Result<(), BindError> {
        let call_idx = next_staged_call_index(base_call_idx, staged.calls.len())?;
        let chain = self.infer_approval_chain(spec, finish_index);
        let (spender_arg, amount_arg) = match spec.standard {
            TokenStandard::Erc20 => (spec.spender, U256::ZERO),
            TokenStandard::Erc721 => (Address::ZERO, spec.amount),
        };
        let calldata = encode_addr_u256_call(ERC20_APPROVE_SELECTOR, spender_arg, amount_arg);
        let pins = self.lookup_pin_list(chain, spec.token, finish_index);
        staged.calls.push(BoundCall {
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
        staged.order.push(BoundUnit::Call(call_idx));
        Ok(())
    }

    fn bind_transfer_intent(
        &self,
        intent: &Intent,
        transfer: &hpm_execution_ir::model::TransferIntent,
        finish_index: &FinishIndex<'_>,
        base_call_idx: usize,
        staged: &mut StagedIntent,
    ) -> Result<(), BindError> {
        let token = asset_address(transfer.asset).ok_or(BindError::NativeTransferReserved)?;
        let call_idx = next_staged_call_index(base_call_idx, staged.calls.len())?;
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
        staged.calls.push(BoundCall {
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
        staged.order.push(BoundUnit::Call(call_idx));
        if !intent.inputs.is_empty() {
            staged.coverage.push(BoundLegCoverage {
                intent: intent.index,
                unit: BoundUnit::Call(call_idx),
                asset: transfer.asset,
                amount: transfer.amount,
            });
        }
        Ok(())
    }

    /// Stages all calls, bounds, pins, verify read-backs, and coverage for one transition intent.
    /// Returns `Ok(true)` iff EVERY call and `verify` bound cleanly; returns `Ok(false)` after
    /// recording the block reason in `blocked_map` so callers discard all staged state atomically.
    #[expect(
        clippy::too_many_arguments,
        reason = "stages all calls, bounds, pins, and verify read-backs for one transition intent atomically"
    )]
    fn bind_transition_calls(
        &self,
        intent: &Intent,
        state: &BoundTransitionState<'_>,
        scope: &Scope<'_>,
        quotes: ReadMapRef<'_>,
        approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
        base_call_idx: usize,
        staged: &mut StagedIntent,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<bool, BindError> {
        let call_count = state.action.calls.len();
        let mut first_call_idx: Option<u16> = None;

        for (pos, call_spec) in state.action.calls.iter().enumerate() {
            let call_idx = next_staged_call_index(base_call_idx, staged.calls.len())?;
            if first_call_idx.is_none() {
                first_call_idx = Some(call_idx);
            }

            let (target, pins) = match resolve_call_target_and_pins(
                &call_spec.call,
                state,
                scope,
                self.obs,
                &self.verified_pins,
            ) {
                Ok(pair) => pair,
                Err(reason) => {
                    blocked_map.insert(state.intent, (DiagCode::E6101, reason));
                    return Ok(false);
                }
            };

            let calldata = match eval_call_calldata(call_spec, state, scope, quotes)? {
                Ok(bytes) => bytes,
                Err((code, reason)) => {
                    blocked_map.insert(state.intent, (code, reason));
                    return Ok(false);
                }
            };

            let value = match &call_spec.value {
                Some(val_expr) => match eval(val_expr, scope)? {
                    RecipeValue::Uint(v) => v,
                    _ => {
                        return Err(BindError::InvalidBound {
                            field: "call.value",
                        });
                    }
                },
                None => U256::ZERO,
            };

            let mut bounds = Vec::with_capacity(call_spec.bounds.len());
            for bspec in &call_spec.bounds {
                bounds.push(eval_declared_bound(
                    call_idx,
                    bspec,
                    state,
                    target,
                    scope,
                    approval_call_indices,
                )?);
            }

            let verify = if pos.saturating_add(1) == call_count {
                match eval_verifies(state, scope, quotes, self.obs, &self.verified_pins)? {
                    Ok(specs) => specs,
                    Err((code, reason)) => {
                        blocked_map.insert(state.intent, (code, reason));
                        return Ok(false);
                    }
                }
            } else {
                Vec::new()
            };

            staged.calls.push(BoundCall {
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
            staged.order.push(BoundUnit::Call(call_idx));
        }

        if let Some(unit_idx) = first_call_idx
            && !intent.inputs.is_empty()
            && let Some(flow) = state.resolved.consumes.first()
            && let Some(amount) = state.plan.amount
        {
            staged.coverage.push(BoundLegCoverage {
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
            let mut entries: Vec<PendingBindQuote> = Vec::new();
            let mut resolved_inline = false;

            let intent_ids: Vec<IntentIndex> = self.transitions.keys().copied().collect();
            for intent_idx in intent_ids {
                let ready = {
                    let Some(state) = self.transitions.get(&intent_idx) else {
                        continue;
                    };
                    if state.chain != chain || state.remaining_quotes.is_empty() {
                        continue;
                    }
                    collect_ready_bind_quotes(state)
                };
                if ready.is_empty() {
                    continue;
                }
                for quote_idx in ready {
                    self.schedule_quote(
                        intent_idx,
                        quote_idx,
                        chain,
                        &mut batch_calls,
                        &mut entries,
                        &mut resolved_inline,
                    );
                }
            }

            if !batch_calls.is_empty() {
                let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
                let calls: Vec<ReadCall> = batch_calls.into_values().collect();
                self.in_flight = Some(InFlightBindBatch::Quotes {
                    chain,
                    expected,
                    entries,
                });
                return Some(ReadBatch {
                    chain,
                    block,
                    calls,
                });
            }

            if !entries.is_empty() {
                self.apply_quote_entries(chain, &entries);
                resolved_inline = true;
            }

            if !resolved_inline {
                return None;
            }
        }
    }

    fn schedule_quote(
        &mut self,
        intent_idx: IntentIndex,
        quote_idx: usize,
        chain: Chain,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        entries: &mut Vec<PendingBindQuote>,
        resolved_inline: &mut bool,
    ) {
        let Some(state) = self.transitions.get_mut(&intent_idx) else {
            return;
        };
        let Some(quote_spec) = state.action.quotes.get(quote_idx) else {
            return;
        };

        // Propagate any already-unavailable quote dependency.
        if let Some(reason) =
            unavailable_provider_call_quote_dep(&quote_spec.call, &state.resolved_quotes)
        {
            state.remaining_quotes.retain(|&idx| idx != quote_idx);
            state.resolved_quotes.insert(
                String::from(quote_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(reason)),
            );
            *resolved_inline = true;
            return;
        }

        let quotes_ref = ReadMapRef::Map(&state.resolved_quotes);
        let reads_ref = ReadMapRef::Values(&state.res_obs.reads);
        let ctx = ActionScopeCtx {
            holder: state.holder,
            block: &state.block,
            max_slippage_bps: self.max_slippage_bps,
            desired: state.desired,
            attrs: &state.attrs,
            contracts: &state.contract_maps.contracts,
            deployments: &state.contract_maps.deployments,
            reads: reads_ref,
            quotes: Some(quotes_ref),
            vars: None,
            plan: state.plan,
        };
        let scope = ctx.to_scope();
        let (target, eth_call, requirement) = match prepare_call_and_pin(
            &quote_spec.call,
            state.provider,
            chain,
            &scope,
            reads_ref,
            &state.read_call_ids,
        ) {
            Ok(triple) => triple,
            Err(reason) => {
                state.remaining_quotes.retain(|&idx| idx != quote_idx);
                state.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
                return;
            }
        };

        let already_pinned = lookup_verified_pin(
            self.obs,
            &self.verified_pins,
            &state.block,
            target,
            &requirement,
            state.provider,
        )
        .is_some();

        if !already_pinned
            && !enqueue_pin_reads_or_record(
                &state.block,
                target,
                &requirement,
                state.provider,
                &self.answered,
                self.metamorphic,
                &mut self.verified_pins,
                None,
                batch_calls,
            )
        {
            state.remaining_quotes.retain(|&idx| idx != quote_idx);
            state.resolved_quotes.insert(
                String::from(quote_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
            );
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

    fn apply_quote_entries(&mut self, chain: Chain, entries: &[PendingBindQuote]) {
        for entry in entries {
            let Some(state) = self.transitions.get_mut(&entry.intent) else {
                continue;
            };
            let Some(quote_spec) = state.action.quotes.get(entry.quote_idx) else {
                continue;
            };

            let already_pinned = lookup_verified_pin(
                self.obs,
                &self.verified_pins,
                &state.block,
                entry.target,
                &entry.requirement,
                state.provider,
            )
            .is_some();

            if !already_pinned {
                match evaluate_pin_step(
                    &entry.requirement,
                    state.provider,
                    chain,
                    entry.target,
                    &self.answered,
                    self.metamorphic,
                ) {
                    PinStepOutcome::NeedReads(_) => continue,
                    PinStepOutcome::Failed => {
                        state.remaining_quotes.retain(|&idx| idx != entry.quote_idx);
                        state.resolved_quotes.insert(
                            String::from(quote_spec.name.as_str()),
                            ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                        );
                        continue;
                    }
                    PinStepOutcome::Verified(verified) => {
                        record_verified_pin(
                            &state.block,
                            entry.target,
                            &entry.requirement,
                            *verified,
                            &mut self.verified_pins,
                            None,
                        );
                    }
                }
            }

            state.remaining_quotes.retain(|&idx| idx != entry.quote_idx);
            let decoded =
                decode_call_outcome(self.answered.get(&entry.eth_call_id), &quote_spec.call.call);
            state.resolved_quotes.insert(
                String::from(quote_spec.name.as_str()),
                ReadEntry::Single(decoded),
            );
        }
    }

    fn plan_write_pin_batch_for_chain(&mut self, chain: Chain) -> Option<ReadBatch> {
        let block = self.obs.block(chain).copied()?;
        let EvaluatedPreconditions {
            vars: evaluated_vars,
            blocked: blocked_map,
        } = self.evaluate_late_preconditions();

        let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
        let mut entries: Vec<PendingWritePin> = Vec::new();
        let mut seen_keys: BTreeSet<VerifiedPinKey> = BTreeSet::new();
        let empty_vars = BTreeMap::new();

        for &intent_idx in &self.round.order {
            if blocked_map.contains_key(&intent_idx) {
                continue;
            }
            let Some(state) = self.transitions.get(&intent_idx) else {
                continue;
            };
            if state.chain != chain {
                continue;
            }
            let vars = evaluated_vars.get(&intent_idx).unwrap_or(&empty_vars);
            let quotes = ReadMapRef::Map(&state.resolved_quotes);
            let reads = ReadMapRef::Values(&state.res_obs.reads);
            let ctx = ActionScopeCtx {
                holder: state.holder,
                block: &state.block,
                max_slippage_bps: self.max_slippage_bps,
                desired: state.desired,
                attrs: &state.attrs,
                contracts: &state.contract_maps.contracts,
                deployments: &state.contract_maps.deployments,
                reads,
                quotes: Some(quotes),
                vars: Some(vars),
                plan: state.plan,
            };
            let scope = ctx.to_scope();
            for call_spec in &state.action.calls {
                schedule_write_pin_check(
                    intent_idx,
                    &call_spec.call,
                    state,
                    &scope,
                    self.obs,
                    &self.answered,
                    self.metamorphic,
                    &mut self.verified_pins,
                    &mut self.failed_pins,
                    &mut seen_keys,
                    &mut batch_calls,
                    &mut entries,
                );
            }
            for ver in &state.action.verifies {
                schedule_write_pin_check(
                    intent_idx,
                    &ver.call,
                    state,
                    &scope,
                    self.obs,
                    &self.answered,
                    self.metamorphic,
                    &mut self.verified_pins,
                    &mut self.failed_pins,
                    &mut seen_keys,
                    &mut batch_calls,
                    &mut entries,
                );
            }
        }

        self.schedule_swap_group_pin_checks(chain, &mut seen_keys, &mut batch_calls, &mut entries);

        if batch_calls.is_empty() {
            return None;
        }
        let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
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
            let key = VerifiedPinKey::new(
                &group.block,
                group.target,
                copy_pin_requirement(&requirement),
            );
            if lookup_verified_pin(
                self.obs,
                &self.verified_pins,
                &group.block,
                group.target,
                &requirement,
                group.provider,
            )
            .is_some()
                || self.failed_pins.contains(&key)
                || !seen_keys.insert(copy_verified_pin_key(&key))
            {
                continue;
            }
            match evaluate_pin_step(
                &requirement,
                group.provider,
                chain,
                group.target,
                &self.answered,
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
                    for rc in pin_reads {
                        if !self.answered.contains_key(&rc.id) {
                            batch_calls.entry(rc.id).or_insert(rc);
                        }
                    }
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
            if lookup_verified_pin(
                self.obs,
                &self.verified_pins,
                &block,
                entry.target,
                &entry.requirement,
                provider,
            )
            .is_some()
                || self.failed_pins.contains(&key)
            {
                continue;
            }
            match evaluate_pin_step(
                &entry.requirement,
                provider,
                chain,
                entry.target,
                &self.answered,
                self.metamorphic,
            ) {
                PinStepOutcome::NeedReads(_) => {}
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
        let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
        let mut chain_block: Option<BlockRef> = None;
        let has_packed_path = self
            .swap_groups
            .iter()
            .any(|g| g.chain == chain && g.venue.per_leg_packed_path.is_some());
        if !has_packed_path {
            return None;
        }
        let intent_index: Option<HashMap<IntentIndex, &Intent>> = (self.set.intents.len() > 16)
            .then(|| self.set.intents.iter().map(|i| (i.index, i)).collect());

        for group in &self.swap_groups {
            if group.chain != chain {
                continue;
            }
            let Some(tpl) = &group.venue.per_leg_packed_path else {
                continue;
            };
            chain_block = Some(group.block);
            for &leg_idx in &group.legs {
                let intent = match &intent_index {
                    Some(map) => map.get(&leg_idx).copied(),
                    None => self.set.intents.iter().find(|i| i.index == leg_idx),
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
                    for sel in [tpl.token0_selector, tpl.token1_selector, tpl.fee_selector] {
                        let call = ReadCall::new(
                            chain,
                            ReadKind::EthCall {
                                target: pool_addr,
                                calldata: Bytes::copy_from_slice(&sel),
                            },
                        );
                        if !self.answered.contains_key(&call.id) {
                            batch_calls.entry(call.id).or_insert(call);
                        }
                    }
                }
            }
        }

        if batch_calls.is_empty() {
            return None;
        }
        let block = chain_block?;
        let expected: BTreeSet<ReadCallId> = batch_calls.keys().copied().collect();
        self.in_flight = Some(InFlightBindBatch::SwapPaths { expected });
        Some(ReadBatch {
            chain,
            block,
            calls: batch_calls.into_values().collect(),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "binds one swap group into SwapBatchSpec or per-leg BoundCalls without cloning tables"
    )]
    fn bind_swap_group(
        &self,
        group_idx: usize,
        intent_map: &HashMap<IntentIndex, &Intent>,
        approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
        parsed_per_leg_inputs: &mut HashMap<&'a str, DynSolType>,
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
                intent_map,
                swap_batches,
                order,
                coverage,
            ),
            VenueKind::PerLeg(per_leg) => bind_per_leg_group(
                group,
                per_leg,
                &verified_pin,
                self.deadline,
                intent_map,
                approval_call_indices,
                &self.answered,
                parsed_per_leg_inputs,
                calls,
                order,
                coverage,
                blocked_map,
            ),
        }
    }

    fn build_finish_index(&self) -> FinishIndex<'_> {
        let index_approvals = self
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

    fn lookup_pin_list(
        &self,
        chain: Chain,
        addr: Address,
        finish_index: &FinishIndex<'_>,
    ) -> Vec<(Address, CodeIdentity)> {
        if let Some(pin_index) = &finish_index.strongest_pins {
            let Some(block) = self.obs.block(chain) else {
                return Vec::new();
            };
            let obs_pin = self
                .obs
                .chains
                .get(&chain)
                .filter(|co| co.block == *block)
                .and_then(|co| co.code.get(&addr));
            let verified_pin = pin_index.get(&(chain, addr)).copied();
            let best = match (obs_pin, verified_pin) {
                (Some(o), Some(v)) => {
                    if code_identity_rank(v) > code_identity_rank(o) {
                        Some(v)
                    } else {
                        Some(o)
                    }
                }
                (Some(o), None) => Some(o),
                (None, Some(v)) => Some(v),
                (None, None) => None,
            };
            return best.map_or_else(Vec::new, |pin| vec![(addr, copy_code_identity(pin))]);
        }
        self.obs
            .block(chain)
            .and_then(|block| strongest_verified_code(self.obs, &self.verified_pins, block, addr))
            .map_or_else(Vec::new, |pin| vec![(addr, pin)])
    }
}

/// Optional O(1) lookup tables built once per large [`CallBinder::finish`] call.
struct FinishIndex<'a> {
    transition_approval_chains: Option<HashMap<(Address, Address), Chain>>,
    swap_spender_chains: Option<HashMap<Address, Chain>>,
    strongest_pins: Option<HashMap<(Chain, Address), &'a CodeIdentity>>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "initializes one transition state reusing the session contract-maps cache"
)]
fn build_bound_transition<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    round: &'a RoundPlan,
    intent: IntentIndex,
    resolved: &'a ResolvedTransition,
    deadline: u64,
    max_slippage_bps: Bps,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
) -> Result<BoundTransitionState<'a>, BindError> {
    let Some(desired) = strategy.desired.resources.get(&resolved.request.resource) else {
        return Err(BindError::UnknownResource {
            address: copy_resource_address(&resolved.request.resource),
        });
    };
    let Some(provider) = strategy
        .providers
        .provider_for_source(desired.type_ref.module_source.as_str())
    else {
        return Err(BindError::UnknownResource {
            address: copy_resource_address(&resolved.request.resource),
        });
    };
    let Some(resource) = strategy.providers.resource(&desired.type_ref) else {
        return Err(BindError::UnknownResource {
            address: copy_resource_address(&resolved.request.resource),
        });
    };
    let Some(action) = resource.action(desired.chain, &resolved.request.transition) else {
        return Err(BindError::UnknownAction {
            address: copy_resource_address(&resolved.request.resource),
            chain: desired.chain,
            action: copy_transition_key(&resolved.request.transition),
        });
    };
    let Some(chain_obs) = obs.chains.get(&desired.chain) else {
        return Err(BindError::MissingObservation {
            address: copy_resource_address(&resolved.request.resource),
            chain: desired.chain,
        });
    };
    let Some(res_obs) = chain_obs.resources.get(&resolved.request.resource) else {
        return Err(BindError::MissingObservation {
            address: copy_resource_address(&resolved.request.resource),
            chain: desired.chain,
        });
    };
    let holder =
        holder_address(&strategy.desired, desired.account.as_str()).unwrap_or(resolved.holder);

    let observed = primary_observed_quantity(resource, res_obs);
    let coupled_increase = round
        .coupled_increase
        .get(&resolved.request.resource)
        .copied();
    let plan = plan_values_post_route(
        &resolved.request.quantity,
        round,
        observed,
        coupled_increase,
        deadline,
    )?;

    let attrs = desired_attrs_to_recipe(&desired.attrs);
    let contract_maps = cached_contract_maps(
        contract_maps_cache,
        desired.type_ref.module_source.as_str(),
        provider,
        desired.chain,
    );
    let read_call_ids = recompute_read_call_ids(
        resource,
        provider,
        desired,
        holder,
        &chain_obs.block,
        max_slippage_bps,
        &attrs,
        &contract_maps.contracts,
        &contract_maps.deployments,
        &res_obs.reads,
    );
    let remaining_quotes = (0..action.quotes.len()).collect();

    Ok(BoundTransitionState {
        intent,
        resolved,
        chain: desired.chain,
        block: chain_obs.block,
        holder,
        desired,
        provider,
        action,
        res_obs,
        attrs,
        contract_maps,
        plan,
        resolved_quotes: BTreeMap::new(),
        remaining_quotes,
        read_call_ids,
    })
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

fn collect_ready_bind_quotes(state: &BoundTransitionState<'_>) -> Vec<usize> {
    let mut ready = Vec::new();
    for &quote_idx in &state.remaining_quotes {
        let Some(quote_spec) = state.action.quotes.get(quote_idx) else {
            continue;
        };
        if provider_call_all_nodes(&quote_spec.call, &mut |node| match node {
            Node::Slot(Slot::Quote(dep)) => state.resolved_quotes.contains_key(dep.as_str()),
            _ => true,
        }) {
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
    let mut vars = BTreeMap::new();
    let mut failures = BTreeMap::new();
    let reads = ReadMapRef::Values(&state.res_obs.reads);
    for (name, expr) in &state.action.vars {
        let ctx = ActionScopeCtx {
            holder: state.holder,
            block: &state.block,
            max_slippage_bps,
            desired: state.desired,
            attrs: &state.attrs,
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
    seen_keys: &mut BTreeSet<VerifiedPinKey>,
    batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
    entries: &mut Vec<PendingWritePin>,
) {
    let Ok(target) = resolve_call_target_address(
        call,
        state.provider,
        state.chain,
        scope,
        ReadMapRef::Values(&state.res_obs.reads),
        None,
    ) else {
        return;
    };
    let Ok(requirement) = resolve_pin_requirement(
        call,
        state.provider,
        state.chain,
        target,
        scope,
        &state.read_call_ids,
    ) else {
        return;
    };
    let key = VerifiedPinKey::new(&state.block, target, copy_pin_requirement(&requirement));
    if lookup_verified_pin(
        obs,
        verified_pins,
        &state.block,
        target,
        &requirement,
        state.provider,
    )
    .is_some()
        || failed_pins.contains(&key)
        || !seen_keys.insert(copy_verified_pin_key(&key))
    {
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
            for rc in pin_reads {
                if !answered.contains_key(&rc.id) {
                    batch_calls.entry(rc.id).or_insert(rc);
                }
            }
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
    let target = match &call.target {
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
            contract.address
        }
        Some(target_expr) => match eval(target_expr, scope) {
            Ok(RecipeValue::Address(addr)) => addr,
            Ok(RecipeValue::Asset(asset)) => asset_address(asset)
                .ok_or_else(|| String::from("native asset cannot be a dynamic call target"))?,
            Ok(_) => {
                return Err(String::from(
                    "dynamic call target did not evaluate to address",
                ));
            }
            Err(err) => return Err(err.to_string()),
        },
    };

    let requirement = resolve_pin_requirement(
        call,
        state.provider,
        state.chain,
        target,
        scope,
        &state.read_call_ids,
    )
    .map_err(|reason| {
        format!(
            "code pin requirement unavailable ({reason:?}) for target {target} on {}",
            state.chain
        )
    })?;

    let pin = lookup_verified_pin(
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
        let impl_pin = lookup_verified_pin(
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

fn eval_declared_bound(
    call_idx: u16,
    bspec: &ActionBoundSpec,
    state: &BoundTransitionState<'_>,
    call_target: Address,
    scope: &Scope<'_>,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
) -> Result<DeclaredBound, BindError> {
    let (kind, spent_token) = eval_bound_kind(&bspec.kind, state, scope)?;

    let by = match &bspec.by {
        BoundBySpec::Arg(path) => BoundSource::Arg {
            path: ArgPath::new(path.as_str()).map_err(|_| BindError::InvalidBound {
                field: "bound.by.arg",
            })?,
        },
        BoundBySpec::TxValue => BoundSource::TxValue,
        BoundBySpec::Allowance => {
            let found = spent_token.and_then(|token| {
                approval_call_indices
                    .get(&(state.chain, token, call_target))
                    .copied()
                    .or_else(|| {
                        approval_call_indices
                            .range(
                                (state.chain, token, Address::ZERO)
                                    ..=(state.chain, token, Address::repeat_byte(0xff)),
                            )
                            .next()
                            .map(|(_, &idx)| idx)
                    })
            });
            found.map_or(BoundSource::None, |approval_call| BoundSource::Allowance {
                approval_call,
            })
        }
    };

    Ok(DeclaredBound {
        call: call_idx,
        kind,
        by,
    })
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

fn eval_verifies(
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
    quotes: ReadMapRef<'_>,
    obs: &ObservedState,
    verified_pins: &BTreeMap<VerifiedPinKey, CodeIdentity>,
) -> Result<Result<Vec<ReadBackSpec>, (DiagCode, String)>, BindError> {
    let reads = ReadMapRef::Values(&state.res_obs.reads);
    let mut specs = Vec::with_capacity(state.action.verifies.len());
    for ver in &state.action.verifies {
        let (target, _) =
            match resolve_call_target_and_pins(&ver.call, state, scope, obs, verified_pins) {
                Ok(pair) => pair,
                Err(reason) => return Ok(Err((DiagCode::E6101, reason))),
            };
        let calldata = match eval(&ver.call.call, scope) {
            Ok(RecipeValue::Call(bytes)) => bytes,
            Ok(_) => {
                return Err(BindError::InvalidBound {
                    field: "verify.call",
                });
            }
            Err(err @ RecipeError::Unavailable { .. }) => {
                let reason = recipe_error_to_unavailable(&err, reads, Some(quotes), None);
                let code = if reason == UnavailableReason::CodePin {
                    DiagCode::E6101
                } else {
                    DiagCode::E6001
                };
                return Ok(Err((
                    code,
                    format!("verify `{}` unavailable ({err})", ver.name),
                )));
            }
            Err(err) => return Err(BindError::Recipe(err)),
        };
        let expect_expr = match &ver.expected {
            VerifyExpectation::Equals(expr) | VerifyExpectation::AtLeast(expr) => expr,
        };
        let expect = match eval(expect_expr, scope) {
            Ok(val) => val.into_abi()?,
            Err(err @ RecipeError::Unavailable { .. }) => {
                let reason = recipe_error_to_unavailable(&err, reads, Some(quotes), None);
                let code = if reason == UnavailableReason::CodePin {
                    DiagCode::E6101
                } else {
                    DiagCode::E6001
                };
                return Ok(Err((
                    code,
                    format!("verify `{}` expectation unavailable ({err})", ver.name),
                )));
            }
            Err(err) => return Err(BindError::Recipe(err)),
        };
        let reason = match eval(&ver.reason, scope)? {
            RecipeValue::Text(text) => text,
            _ => String::from(ver.name.as_str()),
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

fn eval_call_calldata(
    call_spec: &crate::provider::ActionCallSpec,
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
    quotes: ReadMapRef<'_>,
) -> Result<Result<Bytes, (DiagCode, String)>, BindError> {
    match eval(&call_spec.call.call, scope) {
        Ok(RecipeValue::Call(bytes)) => Ok(Ok(bytes)),
        Ok(_) => Err(BindError::InvalidBound {
            field: "call.calldata",
        }),
        Err(err @ RecipeError::Unavailable { .. }) => {
            let reason = recipe_error_to_unavailable(
                &err,
                ReadMapRef::Values(&state.res_obs.reads),
                Some(quotes),
                None,
            );
            let code = if reason == UnavailableReason::CodePin {
                DiagCode::E6101
            } else {
                DiagCode::E6001
            };
            Ok(Err((
                code,
                format!("call `{}` unavailable ({err})", call_spec.name),
            )))
        }
        Err(err) => Err(BindError::Recipe(err)),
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
    set: &'a IntentSet,
    round: &'a RoundPlan,
    deadline: u64,
    max_slippage_bps: Bps,
    transitions: &mut BTreeMap<IntentIndex, BoundTransitionState<'a>>,
    swap_groups: &mut Vec<BoundSwapGroupState<'a>>,
    swap_group_of_intent: &mut BTreeMap<IntentIndex, usize>,
    chain_set: &mut BTreeSet<Chain>,
) -> Result<(), BindError> {
    let intent_map: HashMap<IntentIndex, &Intent> =
        set.intents.iter().map(|i| (i.index, i)).collect();
    let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();

    for group in &round.swap_groups {
        let state = build_bound_swap_group(strategy, obs, &intent_map, group)?;
        let g_idx = swap_groups.len();
        chain_set.insert(state.chain);
        for &leg_idx in &state.legs {
            swap_group_of_intent.insert(leg_idx, g_idx);
        }
        swap_groups.push(state);
    }

    for &intent_idx in &round.order {
        let Some(&intent) = intent_map.get(&intent_idx) else {
            return Err(BindError::UnknownIntent { index: intent_idx });
        };
        match &intent.kind {
            IntentKind::Swap(swap) => {
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    swap_group_of_intent.entry(intent_idx)
                {
                    let synth = SwapGroup {
                        venue: String::from(swap.venue.as_str()),
                        legs: vec![intent_idx],
                        checks: Vec::new(),
                    };
                    let state = build_bound_swap_group(strategy, obs, &intent_map, &synth)?;
                    let g_idx = swap_groups.len();
                    chain_set.insert(state.chain);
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
                    &mut contract_maps_cache,
                )?;
                chain_set.insert(state.chain);
                transitions.insert(intent_idx, state);
            }
            IntentKind::Approve(_)
            | IntentKind::Revoke(_)
            | IntentKind::Transfer(_)
            | IntentKind::StateOnly(_) => {}
        }
    }
    Ok(())
}

fn bind_command_batch_group(
    group: &BoundSwapGroupState<'_>,
    deadline: u64,
    intent_map: &HashMap<IntentIndex, &Intent>,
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
        let Some(&intent) = intent_map.get(&leg_idx) else {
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

#[expect(
    clippy::too_many_arguments,
    reason = "binds per-leg swap calls into BoundRound tables"
)]
fn bind_per_leg_group<'a>(
    group: &BoundSwapGroupState<'a>,
    per_leg: &'a PerLegSpec,
    verified_pin: &CodeIdentity,
    deadline: u64,
    intent_map: &HashMap<IntentIndex, &Intent>,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    parsed_per_leg_inputs: &mut HashMap<&'a str, DynSolType>,
    calls: &mut Vec<BoundCall>,
    order: &mut Vec<BoundUnit>,
    coverage: &mut Vec<BoundLegCoverage>,
    blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
) -> Result<(), BindError> {
    for &leg_idx in &group.legs {
        let Some(&intent) = intent_map.get(&leg_idx) else {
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
            &group.venue.per_leg_bounds,
            group.venue.per_leg_packed_path.as_ref(),
            &swap.leg,
            group.holder,
            deadline,
            call_idx,
            group.chain,
            approval_call_indices,
            answered,
            parsed_per_leg_inputs,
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
    intent_map: &HashMap<IntentIndex, &Intent>,
    group: &SwapGroup,
) -> Result<BoundSwapGroupState<'a>, BindError> {
    let mut swaps: Vec<&SwapIntent> = Vec::with_capacity(group.legs.len());
    for &leg_idx in &group.legs {
        let Some(&intent) = intent_map.get(&leg_idx) else {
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
        swaps.push(swap);
    }

    let chain = swaps
        .first()
        .map(|s| s.leg.token_in.chain)
        .or_else(|| group.checks.first().map(|c| c.asset.chain))
        .or_else(|| obs.chains.keys().next().copied())
        .unwrap_or(Chain::Base);

    for swap in &swaps {
        if swap.leg.token_in.chain != chain || swap.leg.token_out.chain != chain {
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

    for swap in &swaps {
        validate_swap_leg_for_venue(venue, &swap.leg)?;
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
fn encode_per_leg_call<'a>(
    per_leg: &'a PerLegSpec,
    per_leg_bounds: &[(String, ArgPath)],
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    holder: Address,
    deadline: u64,
    call_idx: u16,
    chain: Chain,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    parsed_per_leg_inputs: &mut HashMap<&'a str, DynSolType>,
) -> Result<EncodedPerLegCall, BindError> {
    let value = if is_native_asset(leg.token_in) {
        leg.amount_in
    } else {
        U256::ZERO
    };

    let inner_calldata = match &leg.kind {
        LegKind::WrapNative => Bytes::copy_from_slice(&per_leg.selector),
        LegKind::Pool { pools, .. } => {
            match encode_per_leg_pool_calldata(
                per_leg,
                packed_path,
                leg,
                pools,
                holder,
                chain,
                answered,
                parsed_per_leg_inputs,
            )? {
                Ok(bytes) => bytes,
                Err(block_err) => return Ok(Err(block_err)),
            }
        }
    };

    let calldata = if let Some(wrapper_sel) = per_leg.deadline_wrapper {
        let inner = inner_calldata.as_ref();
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
    } else {
        inner_calldata
    };

    let bounds = build_per_leg_bounds(
        per_leg,
        per_leg_bounds,
        leg,
        holder,
        deadline,
        call_idx,
        chain,
        approval_call_indices,
    )?;

    Ok(Ok((value, calldata, bounds)))
}

#[expect(
    clippy::too_many_arguments,
    reason = "encodes one per-leg pool swap call using a cached DynSolType"
)]
fn encode_per_leg_pool_calldata<'a>(
    per_leg: &'a PerLegSpec,
    packed_path: Option<&PackedPathTemplate>,
    leg: &SwapLegSpec,
    pools: &[Address],
    holder: Address,
    chain: Chain,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
    parsed_per_leg_inputs: &mut HashMap<&'a str, DynSolType>,
) -> Result<Result<Bytes, (DiagCode, String)>, BindError> {
    if per_leg.fields.is_empty() {
        return Ok(Ok(Bytes::copy_from_slice(&per_leg.selector)));
    }
    let parsed = match parsed_per_leg_inputs.entry(per_leg.input.as_str()) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(slot) => {
            let ty = DynSolType::parse(&per_leg.input).map_err(|_| BindError::InvalidBound {
                field: "per_leg.input",
            })?;
            slot.insert(ty)
        }
    };
    let DynSolType::Tuple(outer) = parsed else {
        return Err(BindError::InvalidBound {
            field: "per_leg.input",
        });
    };

    let encoded_args = match outer.as_slice() {
        [DynSolType::Tuple(inner)] => {
            let vals = match encode_per_leg_fields(
                inner,
                &per_leg.fields,
                packed_path,
                leg,
                pools,
                holder,
                chain,
                answered,
            )? {
                Ok(v) => v,
                Err(block_err) => return Ok(Err(block_err)),
            };
            DynSolValue::Tuple(vec![DynSolValue::Tuple(vals)]).abi_encode_params()
        }
        elems => {
            let vals = match encode_per_leg_fields(
                elems,
                &per_leg.fields,
                packed_path,
                leg,
                pools,
                holder,
                chain,
                answered,
            )? {
                Ok(v) => v,
                Err(block_err) => return Ok(Err(block_err)),
            };
            DynSolValue::Tuple(vals).abi_encode_params()
        }
    };

    let mut out = Vec::with_capacity(4_usize.saturating_add(encoded_args.len()));
    out.extend_from_slice(&per_leg.selector);
    out.extend_from_slice(&encoded_args);
    Ok(Ok(Bytes::from(out)))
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
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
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
                    match encode_packed_token_fee_path(tpl, leg, pools, chain, answered) {
                        Ok(path) => DynSolValue::Bytes(path),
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

/// Encodes a packed multi-hop swap path (`token_in[20] || u24_be(fee_0)[3] || token_1[20] || ...
/// || u24_be(fee_{n-1})[3] || token_out[20]`, length `20 + 23 * N`) from pinned per-pool
/// `token0`/`token1`/`fee` view reads. Fails closed if any pool read is unavailable, a fee exceeds
/// `u24::MAX`, or the pool hops do not form a connected path from `token_in` to `token_out`.
fn encode_packed_token_fee_path(
    tpl: &PackedPathTemplate,
    leg: &SwapLegSpec,
    pools: &[Address],
    chain: Chain,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
) -> Result<Vec<u8>, String> {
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

    let expected_len = 20_usize.saturating_add(pools.len().saturating_mul(23));
    let mut path = Vec::with_capacity(expected_len);
    path.extend_from_slice(token_in.as_slice());
    let mut cur = token_in;

    for &pool_addr in pools {
        let token0 = decode_pool_address_read(chain, pool_addr, tpl.token0_selector, answered)?;
        let token1 = decode_pool_address_read(chain, pool_addr, tpl.token1_selector, answered)?;
        if token0 == token1 || token0.is_zero() || token1.is_zero() {
            return Err(format!(
                "pool {pool_addr} returned invalid token pair ({token0}, {token1})"
            ));
        }
        let next = if token0 == cur {
            token1
        } else if token1 == cur {
            token0
        } else {
            return Err(format!(
                "pool {pool_addr} tokens ({token0}, {token1}) do not contain hop input {cur}"
            ));
        };
        let fee_u24 = decode_pool_u24_read(
            chain,
            pool_addr,
            tpl.fee_selector,
            &tpl.fee_output,
            answered,
        )?;
        let [hi, b1, b2, b3] = fee_u24.to_be_bytes();
        if hi != 0 {
            return Err(format!("pool {pool_addr} fee {fee_u24} exceeds uint24"));
        }
        path.extend_from_slice(&[b1, b2, b3]);
        path.extend_from_slice(next.as_slice());
        cur = next;
    }

    if cur != token_out {
        return Err(format!(
            "packed swap path terminated at {cur}, expected token_out {token_out}"
        ));
    }
    Ok(path)
}

fn decode_pool_address_read(
    chain: Chain,
    pool_addr: Address,
    selector: [u8; 4],
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
) -> Result<Address, String> {
    let id = ReadCallId::of(
        chain,
        &ReadKind::EthCall {
            target: pool_addr,
            calldata: Bytes::copy_from_slice(&selector),
        },
    );
    let Some(ReadOutcome::Returned(bytes)) = answered.get(&id) else {
        return Err(format!("unavailable token read on pool {pool_addr}"));
    };
    let shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Address))]);
    match decode_outputs(bytes.as_ref(), &shape) {
        Ok(AbiValue::Address(addr)) => Ok(addr),
        _ => Err(format!("invalid ABI address return from pool {pool_addr}")),
    }
}

fn decode_pool_u24_read(
    chain: Chain,
    pool_addr: Address,
    selector: [u8; 4],
    fee_output: &AbiShape,
    answered: &BTreeMap<ReadCallId, ReadOutcome>,
) -> Result<u32, String> {
    let id = ReadCallId::of(
        chain,
        &ReadKind::EthCall {
            target: pool_addr,
            calldata: Bytes::copy_from_slice(&selector),
        },
    );
    let Some(ReadOutcome::Returned(bytes)) = answered.get(&id) else {
        return Err(format!("unavailable fee read on pool {pool_addr}"));
    };
    let shape = AbiShape::Tuple(vec![(None, crate::provider::copy_abi_shape(fee_output))]);
    match decode_outputs(bytes.as_ref(), &shape) {
        Ok(AbiValue::Uint(v, _)) => {
            let fee =
                u32::try_from(v).map_err(|_| format!("pool {pool_addr} fee {v} exceeds uint24"))?;
            if fee > 0x00FF_FFFF {
                return Err(format!("pool {pool_addr} fee {fee} exceeds uint24"));
            }
            Ok(fee)
        }
        _ => Err(format!("invalid ABI fee return from pool {pool_addr}")),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "builds mandatory bounds for a per-leg swap or wrap call"
)]
fn build_per_leg_bounds(
    per_leg: &PerLegSpec,
    per_leg_bounds: &[(String, ArgPath)],
    leg: &SwapLegSpec,
    holder: Address,
    deadline: u64,
    call_idx: u16,
    chain: Chain,
    approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
) -> Result<Vec<DeclaredBound>, BindError> {
    let find_path = |kind: &str| -> Result<Option<ArgPath>, BindError> {
        per_leg_bounds
            .iter()
            .find(|(k, _)| k == kind)
            .map(|(_, p)| {
                ArgPath::new(p.as_str()).map_err(|_| BindError::InvalidBound {
                    field: "per_leg.bound",
                })
            })
            .transpose()
    };

    let mut bounds = Vec::with_capacity(4);
    let max_spent_by = if is_native_asset(leg.token_in) {
        BoundSource::TxValue
    } else if let Some(path) = find_path("max_spent")? {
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
    let min_received_by =
        find_path("min_received")?.map_or(BoundSource::None, |path| BoundSource::Arg { path });
    bounds.push(DeclaredBound {
        call: call_idx,
        kind: BoundKind::MinReceived {
            asset: leg.token_out,
            amount: leg.min_out,
            class: yield_class,
        },
        by: min_received_by,
    });

    if let Some(path) = find_path("deadline")? {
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
        let recip_by =
            find_path("recipient")?.map_or(BoundSource::None, |path| BoundSource::Arg { path });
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
            set: &set,
            round: &round,
            deadline: 0,
            max_slippage_bps: Bps::ZERO,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
            init_error: None,
            ordered_chains: vec![Chain::Base],
            transitions: BTreeMap::new(),
            swap_groups: Vec::new(),
            swap_group_of_intent: BTreeMap::new(),
            answered: BTreeMap::new(),
            verified_pins,
            failed_pins: BTreeSet::new(),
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
}
