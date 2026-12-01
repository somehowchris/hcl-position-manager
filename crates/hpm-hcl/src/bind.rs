//! Sans-IO call binder for schema-2.0.0 strategies (design §5.1 "Binding").
//!
//! [`CallBinder`] runs post-route with final [`RoundPlan`] amounts: executes action `quote` reads
//! at the pinned block (checking code pins for any unpinned dynamic target), evaluates `vars`
//! and late `precondition`s (reporting failures and their dependent `followed_by` actions in
//! [`BoundRound::blocked`]), encodes each call into exact ABI calldata with declared [`DeclaredBound`]s,
//! verified code `pins`, and post-settlement [`ReadBackSpec`]s.
//!
//! Swap groups return `E1212` until venue execution lands in PR-37. Zero I/O, zero `tokio`,
//! zero `dyn`, zero `unsafe`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, BlockRef, Bps, Chain, ContractId, DiagCode, MetamorphicPolicy, ResourceAddress,
    UnavailableReason,
};
use hpm_execution_ir::model::{
    ApprovalSpec, ArgPath, BoundCall, BoundKind, BoundSource, BucketId, CodeIdentity,
    DeclaredBound, DesiredResource, Intent, IntentIndex, IntentKind, IntentSet, Observed,
    ObservedState, ReadBackSpec, ReadBatch, ReadCall, ReadCallId, ReadEntry, ReadOutcome,
    ReadResult, ReadValues, RequestQuantity, ResolvedTransition, ResourceObservation, RoundPlan,
    SwapBatchSpec, TokenStandard, TransitionKey, YieldClass,
};

use crate::contracts::ContractSource;
use crate::observe::{
    ActionScopeCtx, ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_SELECTOR, asset_address,
    build_contract_maps, collect_provider_call_quote_deps, copy_code_identity, copy_read_map,
    copy_resource_address, copy_transition_key, decode_call_outcome, desired_attrs_to_recipe,
    encode_addr_u256_call, holder_address, is_native_asset, prepare_provider_call,
    primary_observed_quantity, read_entry_unavailable_reason, recipe_error_to_unavailable,
    validate_and_dedup_results, verify_call_pin,
};
use crate::provider::{
    ActionBoundKind, ActionBoundSpec, BoundBySpec, CallNamespace, CompiledProvider, ProviderAction,
    VerifyExpectation,
};
use crate::recipe::{PlanValues, RecipeError, RecipeValue, Scope, eval};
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
    /// Packed swap batches (empty until PR-37).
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
    /// Swap groups and venue swap intents are reserved until PR-37 (`E1212`).
    #[error("swap groups and swap intents are reserved in this release")]
    SwapGroupsReserved,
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
            Self::SwapGroupsReserved | Self::NativeTransferReserved => DiagCode::E1212,
            Self::UnknownIntent { .. }
            | Self::UnexpectedIngest
            | Self::UnexpectedReadResult { .. }
            | Self::MissingReadResult { .. }
            | Self::InconsistentReadResult { .. }
            | Self::CallLimitExceeded => DiagCode::E6100,
            Self::UnknownResource { .. } | Self::UnknownAction { .. } => DiagCode::E2100,
            Self::MissingObservation { .. }
            | Self::MissingBucketAmount { .. }
            | Self::Incomplete => DiagCode::E6001,
            Self::Recipe(err) => err.diag_code(),
            Self::InvalidBound { .. } => DiagCode::E3107,
        }
    }
}

/// Sans-IO session binding one planned round into exact [`BoundCall`]s.
#[derive(Debug)]
pub struct CallBinder<'a> {
    obs: &'a ObservedState,
    set: &'a IntentSet,
    round: &'a RoundPlan,
    max_slippage_bps: Bps,
    metamorphic: MetamorphicPolicy,
    init_error: Option<BindError>,
    ordered_chains: Vec<Chain>,
    transitions: BTreeMap<IntentIndex, BoundTransitionState<'a>>,
    answered: BTreeMap<ReadCallId, ReadOutcome>,
    verified_code: BTreeMap<(Chain, Address), CodeIdentity>,
    in_flight: Option<InFlightBindBatch>,
}

#[derive(Debug)]
struct InFlightBindBatch {
    chain: Chain,
    expected: BTreeSet<ReadCallId>,
    entries: Vec<PendingBindQuote>,
}

#[derive(Debug)]
struct PendingBindQuote {
    intent: IntentIndex,
    quote_idx: usize,
    target: Address,
    eth_call_id: ReadCallId,
    code_call_id: Option<ReadCallId>,
    impl_check: Option<(Address, ContractId, ReadCallId)>,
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
    contracts: BTreeMap<String, Address>,
    deployments: BTreeMap<String, Address>,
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

        if init_error.is_none() && !round.swap_groups.is_empty() {
            init_error = Some(BindError::SwapGroupsReserved);
        }

        if init_error.is_none() {
            let intent_map: BTreeMap<IntentIndex, &Intent> =
                set.intents.iter().map(|i| (i.index, i)).collect();
            for &intent_idx in &round.order {
                let Some(&intent) = intent_map.get(&intent_idx) else {
                    init_error = Some(BindError::UnknownIntent { index: intent_idx });
                    break;
                };
                match &intent.kind {
                    IntentKind::Swap(_) => {
                        init_error = Some(BindError::SwapGroupsReserved);
                        break;
                    }
                    IntentKind::Transfer(t) if is_native_asset(t.asset) => {
                        init_error = Some(BindError::NativeTransferReserved);
                        break;
                    }
                    IntentKind::Transition(resolved) => {
                        match build_bound_transition(
                            strategy,
                            obs,
                            round,
                            intent_idx,
                            resolved,
                            deadline,
                            max_slippage_bps,
                        ) {
                            Ok(state) => {
                                chain_set.insert(state.chain);
                                transitions.insert(intent_idx, state);
                            }
                            Err(err) => {
                                init_error = Some(err);
                                break;
                            }
                        }
                    }
                    IntentKind::Approve(_)
                    | IntentKind::Revoke(_)
                    | IntentKind::Transfer(_)
                    | IntentKind::StateOnly(_) => {}
                }
            }
        }

        let mut ordered_chains: Vec<Chain> = chain_set.into_iter().collect();
        ordered_chains.sort_by_key(|c| c.chain_id().0);

        Self {
            obs,
            set,
            round,
            max_slippage_bps,
            metamorphic,
            init_error,
            ordered_chains,
            transitions,
            answered: BTreeMap::new(),
            verified_code: BTreeMap::new(),
            in_flight: None,
        }
    }

    /// Returns the next deduplicated [`ReadBatch`] for post-route action quotes, or `None` when
    /// binding is ready to finish (or an initialization error occurred).
    pub fn next_batch(&mut self) -> Option<ReadBatch> {
        if self.init_error.is_some() || self.in_flight.is_some() {
            return None;
        }
        let chains_len = self.ordered_chains.len();
        for idx in 0..chains_len {
            let Some(&chain) = self.ordered_chains.get(idx) else {
                break;
            };
            if let Some(batch) = self.plan_quote_batch_for_chain(chain) {
                return Some(batch);
            }
        }
        None
    }

    /// Ingests raw [`ReadResult`]s for the active quote batch.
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
        let ingested =
            validate_and_dedup_results(&batch.expected, results).map_err(|err| match err {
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
        self.apply_quote_entries(batch.chain, &batch.entries);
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

        let intent_map: BTreeMap<IntentIndex, &Intent> =
            self.set.intents.iter().map(|i| (i.index, i)).collect();

        let EvaluatedPreconditions {
            vars: evaluated_vars,
            blocked: mut blocked_map,
        } = self.evaluate_late_preconditions();

        let mut calls: Vec<BoundCall> = Vec::new();
        let mut order: Vec<BoundUnit> = Vec::new();
        let mut coverage: Vec<BoundLegCoverage> = Vec::new();
        let mut approval_call_indices: BTreeMap<(Chain, Address, Address), u16> = BTreeMap::new();

        for &intent_idx in &self.round.order {
            if blocked_map.contains_key(&intent_idx) {
                continue;
            }
            let Some(&intent) = intent_map.get(&intent_idx) else {
                return Err(BindError::UnknownIntent { index: intent_idx });
            };
            self.bind_single_intent(
                intent,
                &evaluated_vars,
                &mut approval_call_indices,
                &mut calls,
                &mut order,
                &mut coverage,
                &mut blocked_map,
            )?;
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
            swap_batches: Vec::new(),
            order,
            coverage,
            blocked,
        })
    }

    fn evaluate_late_preconditions(&self) -> EvaluatedPreconditions {
        let mut evaluated_vars: BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>> =
            BTreeMap::new();
        let mut blocked_map: BTreeMap<IntentIndex, (DiagCode, String)> = BTreeMap::new();
        let mut blocked_updates: BTreeMap<(ResourceAddress, String), (DiagCode, String)> =
            BTreeMap::new();

        for (&intent_idx, state) in &self.transitions {
            let quotes = ReadValues::from(copy_read_map(&state.resolved_quotes));
            let (vars, var_failures) = eval_action_vars(state, self.max_slippage_bps, &quotes);
            let ctx = ActionScopeCtx {
                holder: state.holder,
                block: &state.block,
                max_slippage_bps: self.max_slippage_bps,
                desired: state.desired,
                attrs: &state.attrs,
                contracts: &state.contracts,
                deployments: &state.deployments,
                reads: &state.res_obs.reads,
                quotes: Some(&quotes),
                vars: Some(&vars),
                plan: state.plan,
            };
            let scope = ctx.to_scope();

            if let Some((code, reason)) =
                check_action_preconditions(state, &scope, &quotes, &var_failures)
            {
                if let TransitionKey::Update(attr) = &state.resolved.request.transition {
                    blocked_updates.insert(
                        (
                            copy_resource_address(&state.resolved.request.resource),
                            String::from(attr.as_str()),
                        ),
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
                    let key = (
                        copy_resource_address(&state.resolved.request.resource),
                        String::from(attr.as_str()),
                    );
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
        reason = "dispatches binding for one round intent without cloning binder tables"
    )]
    fn bind_single_intent(
        &self,
        intent: &Intent,
        evaluated_vars: &BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>>,
        approval_call_indices: &mut BTreeMap<(Chain, Address, Address), u16>,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<(), BindError> {
        let intent_idx = intent.index;
        match &intent.kind {
            IntentKind::Approve(spec) => {
                let call_idx = next_call_index(calls)?;
                let chain = self.infer_approval_chain(spec);
                let calldata =
                    encode_addr_u256_call(ERC20_APPROVE_SELECTOR, spec.spender, spec.amount);
                let pins = self.lookup_pin_list(chain, spec.token);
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
            IntentKind::Revoke(spec) => {
                let call_idx = next_call_index(calls)?;
                let chain = self.infer_approval_chain(spec);
                let (spender_arg, amount_arg) = match spec.standard {
                    TokenStandard::Erc20 => (spec.spender, U256::ZERO),
                    TokenStandard::Erc721 => (Address::ZERO, spec.amount),
                };
                let calldata =
                    encode_addr_u256_call(ERC20_APPROVE_SELECTOR, spender_arg, amount_arg);
                let pins = self.lookup_pin_list(chain, spec.token);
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
            IntentKind::Transfer(transfer) => {
                self.bind_transfer_intent(intent, transfer, calls, order, coverage)
            }
            IntentKind::StateOnly(_) => Ok(()),
            IntentKind::Swap(_) => Err(BindError::SwapGroupsReserved),
            IntentKind::Transition(_) => {
                let Some(state) = self.transitions.get(&intent_idx) else {
                    return Err(BindError::UnknownIntent { index: intent_idx });
                };
                let empty_vars = BTreeMap::new();
                let vars = evaluated_vars.get(&intent_idx).unwrap_or(&empty_vars);
                let quotes = ReadValues::from(copy_read_map(&state.resolved_quotes));
                let ctx = ActionScopeCtx {
                    holder: state.holder,
                    block: &state.block,
                    max_slippage_bps: self.max_slippage_bps,
                    desired: state.desired,
                    attrs: &state.attrs,
                    contracts: &state.contracts,
                    deployments: &state.deployments,
                    reads: &state.res_obs.reads,
                    quotes: Some(&quotes),
                    vars: Some(vars),
                    plan: state.plan,
                };
                let scope = ctx.to_scope();
                self.bind_transition_calls(
                    intent,
                    state,
                    &scope,
                    approval_call_indices,
                    calls,
                    order,
                    coverage,
                    blocked_map,
                )
            }
        }
    }

    fn bind_transfer_intent(
        &self,
        intent: &Intent,
        transfer: &hpm_execution_ir::model::TransferIntent,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
    ) -> Result<(), BindError> {
        let token = asset_address(transfer.asset).ok_or(BindError::NativeTransferReserved)?;
        let call_idx = next_call_index(calls)?;
        let chain = transfer.asset.chain;
        let calldata = encode_addr_u256_call(ERC20_TRANSFER_SELECTOR, transfer.to, transfer.amount);
        let pins = self.lookup_pin_list(chain, token);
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

    #[expect(
        clippy::too_many_arguments,
        reason = "encodes all calls, bounds, pins, and verify read-backs for one transition intent"
    )]
    fn bind_transition_calls(
        &self,
        intent: &Intent,
        state: &BoundTransitionState<'_>,
        scope: &Scope<'_>,
        approval_call_indices: &BTreeMap<(Chain, Address, Address), u16>,
        calls: &mut Vec<BoundCall>,
        order: &mut Vec<BoundUnit>,
        coverage: &mut Vec<BoundLegCoverage>,
        blocked_map: &mut BTreeMap<IntentIndex, (DiagCode, String)>,
    ) -> Result<(), BindError> {
        let call_count = state.action.calls.len();
        let mut first_call_idx: Option<u16> = None;

        for (pos, call_spec) in state.action.calls.iter().enumerate() {
            let call_idx = next_call_index(calls)?;
            if first_call_idx.is_none() {
                first_call_idx = Some(call_idx);
            }

            let (target, pins) = match resolve_call_target_and_pins(
                &call_spec.call,
                state.provider,
                state.chain,
                scope,
                self.obs,
                &self.verified_code,
            ) {
                Ok(pair) => pair,
                Err(reason) => {
                    blocked_map.insert(state.intent, (DiagCode::E6101, reason));
                    return Ok(());
                }
            };

            let calldata = match eval_call_calldata(call_spec, state, scope)? {
                Ok(bytes) => bytes,
                Err((code, reason)) => {
                    blocked_map.insert(state.intent, (code, reason));
                    return Ok(());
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
                eval_verifies(state, scope)?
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

        Ok(())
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
                self.in_flight = Some(InFlightBindBatch {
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
        state.remaining_quotes.retain(|&idx| idx != quote_idx);

        // Propagate any already-unavailable quote dependency.
        let mut deps = BTreeSet::new();
        collect_provider_call_quote_deps(&quote_spec.call, &mut deps);
        for dep in deps {
            if let Some(entry) = state.resolved_quotes.get(dep)
                && let Some(reason) = read_entry_unavailable_reason(entry)
            {
                state.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
                return;
            }
        }

        let quotes_val = ReadValues::from(copy_read_map(&state.resolved_quotes));
        let ctx = ActionScopeCtx {
            holder: state.holder,
            block: &state.block,
            max_slippage_bps: self.max_slippage_bps,
            desired: state.desired,
            attrs: &state.attrs,
            contracts: &state.contracts,
            deployments: &state.deployments,
            reads: &state.res_obs.reads,
            quotes: Some(&quotes_val),
            vars: None,
            plan: state.plan,
        };
        let scope = ctx.to_scope();
        match prepare_provider_call(
            &quote_spec.call,
            state.provider,
            chain,
            &scope,
            &state.res_obs.reads,
            None,
        ) {
            Err(reason) => {
                state.resolved_quotes.insert(
                    String::from(quote_spec.name.as_str()),
                    ReadEntry::Single(Observed::Unavailable(reason)),
                );
                *resolved_inline = true;
            }
            Ok(prep) => {
                let already_pinned = self
                    .obs
                    .chains
                    .get(&chain)
                    .is_some_and(|co| co.code.contains_key(&prep.target))
                    || self.verified_code.contains_key(&(chain, prep.target));

                if !self.answered.contains_key(&prep.eth_call.id) {
                    batch_calls.entry(prep.eth_call.id).or_insert(prep.eth_call);
                }
                let code_call_id = if !already_pinned && let Some(code_call) = prep.code_call {
                    let id = code_call.id;
                    if !self.answered.contains_key(&id) {
                        batch_calls.entry(id).or_insert(code_call);
                    }
                    Some(id)
                } else {
                    None
                };
                let impl_check = if !already_pinned
                    && let Some((impl_addr, impl_id, impl_code_call)) = prep.impl_code_call
                {
                    let id = impl_code_call.id;
                    if !self.answered.contains_key(&id) {
                        batch_calls.entry(id).or_insert(impl_code_call);
                    }
                    Some((impl_addr, impl_id, id))
                } else {
                    None
                };

                entries.push(PendingBindQuote {
                    intent: intent_idx,
                    quote_idx,
                    target: prep.target,
                    eth_call_id: prep.eth_call_id,
                    code_call_id,
                    impl_check,
                });
            }
        }
    }

    fn apply_quote_entries(&mut self, chain: Chain, entries: &[PendingBindQuote]) {
        for entry in entries {
            let Some(state) = self.transitions.get_mut(&entry.intent) else {
                continue;
            };
            let Some(quote_spec) = state.action.quotes.get(entry.quote_idx) else {
                continue;
            };

            let already_pinned = self
                .obs
                .chains
                .get(&chain)
                .is_some_and(|co| co.code.contains_key(&entry.target))
                || self.verified_code.contains_key(&(chain, entry.target));

            if !already_pinned {
                let quotes_val = ReadValues::from(copy_read_map(&state.resolved_quotes));
                let ctx = ActionScopeCtx {
                    holder: state.holder,
                    block: &state.block,
                    max_slippage_bps: self.max_slippage_bps,
                    desired: state.desired,
                    attrs: &state.attrs,
                    contracts: &state.contracts,
                    deployments: &state.deployments,
                    reads: &state.res_obs.reads,
                    quotes: Some(&quotes_val),
                    vars: None,
                    plan: state.plan,
                };
                let scope = ctx.to_scope();
                let ok = verify_call_pin(
                    &quote_spec.call,
                    state.provider,
                    chain,
                    entry.target,
                    entry.code_call_id,
                    entry.impl_check.as_ref(),
                    &self.answered,
                    &scope,
                    &state.read_call_ids,
                    self.metamorphic,
                    &mut self.verified_code,
                );
                if !ok {
                    state.resolved_quotes.insert(
                        String::from(quote_spec.name.as_str()),
                        ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                    );
                    continue;
                }
            }

            let decoded =
                decode_call_outcome(self.answered.get(&entry.eth_call_id), &quote_spec.call.call);
            state.resolved_quotes.insert(
                String::from(quote_spec.name.as_str()),
                ReadEntry::Single(decoded),
            );
        }
    }

    fn infer_approval_chain(&self, spec: &ApprovalSpec) -> Chain {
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

    fn lookup_pin_list(&self, chain: Chain, addr: Address) -> Vec<(Address, CodeIdentity)> {
        self.obs
            .chains
            .get(&chain)
            .and_then(|co| co.code.get(&addr))
            .or_else(|| self.verified_code.get(&(chain, addr)))
            .map_or_else(Vec::new, |pin| vec![(addr, copy_code_identity(pin))])
    }
}

fn build_bound_transition<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    round: &'a RoundPlan,
    intent: IntentIndex,
    resolved: &'a ResolvedTransition,
    deadline: u64,
    max_slippage_bps: Bps,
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
    let (contracts, deployments) = build_contract_maps(provider, desired.chain);
    let read_call_ids = recompute_read_call_ids(
        resource,
        provider,
        desired,
        holder,
        &chain_obs.block,
        max_slippage_bps,
        &attrs,
        &contracts,
        &deployments,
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
        contracts,
        deployments,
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
        let mut deps = BTreeSet::new();
        collect_provider_call_quote_deps(&quote_spec.call, &mut deps);
        if deps
            .iter()
            .all(|dep| state.resolved_quotes.contains_key(*dep))
        {
            ready.push(quote_idx);
        }
    }
    ready
}

fn eval_action_vars(
    state: &BoundTransitionState<'_>,
    max_slippage_bps: Bps,
    quotes: &ReadValues,
) -> (
    BTreeMap<String, RecipeValue>,
    BTreeMap<String, UnavailableReason>,
) {
    let mut vars = BTreeMap::new();
    let mut failures = BTreeMap::new();
    for (name, expr) in &state.action.vars {
        let ctx = ActionScopeCtx {
            holder: state.holder,
            block: &state.block,
            max_slippage_bps,
            desired: state.desired,
            attrs: &state.attrs,
            contracts: &state.contracts,
            deployments: &state.deployments,
            reads: &state.res_obs.reads,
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
                let reason = recipe_error_to_unavailable(
                    &err,
                    &state.res_obs.reads,
                    Some(quotes),
                    Some(&failures),
                );
                failures.insert(String::from(name.as_str()), reason);
            }
        }
    }
    (vars, failures)
}

fn resolve_call_target_and_pins(
    call: &crate::provider::ProviderCall,
    provider: &CompiledProvider,
    chain: Chain,
    scope: &Scope<'_>,
    obs: &ObservedState,
    verified_code: &BTreeMap<(Chain, Address), CodeIdentity>,
) -> Result<(Address, Vec<(Address, CodeIdentity)>), String> {
    match &call.target {
        None => {
            let resolved = provider
                .namespaces
                .resolve(call.namespace.as_str(), chain, call.call.span)
                .map_err(|d| d.message)?;
            let CallNamespace::Contract(contract) = resolved else {
                return Err(format!(
                    "namespace `{}` has no static target",
                    call.namespace
                ));
            };
            let mut pins = Vec::new();
            if let ContractSource::VerifiedHash {
                contract_id,
                expected_codehash,
                ..
            } = &contract.source
            {
                pins.push((
                    contract.address,
                    CodeIdentity::Manifest {
                        id: String::from(contract_id.as_str()),
                        codehash: *expected_codehash,
                    },
                ));
            }
            Ok((contract.address, pins))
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
            let pin = obs
                .chains
                .get(&chain)
                .and_then(|co| co.code.get(&target))
                .or_else(|| verified_code.get(&(chain, target)))
                .ok_or_else(|| {
                    format!("missing verified code pin for target {target} on {chain}")
                })?;
            let mut pins = vec![(target, copy_code_identity(pin))];
            if let CodeIdentity::Clone { implementation } = pin
                && let Some(impl_pin) = obs
                    .chains
                    .get(&chain)
                    .and_then(|co| co.code.get(implementation))
                    .or_else(|| verified_code.get(&(chain, *implementation)))
            {
                pins.push((*implementation, copy_code_identity(impl_pin)));
            }
            Ok((target, pins))
        }
    }
}

struct EvaluatedPreconditions {
    vars: BTreeMap<IntentIndex, BTreeMap<String, RecipeValue>>,
    blocked: BTreeMap<IntentIndex, (DiagCode, String)>,
}

fn check_action_preconditions(
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
    quotes: &ReadValues,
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
                    &state.res_obs.reads,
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
                            .iter()
                            .find(|((c, t, _), _)| *c == state.chain && *t == token)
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
) -> Result<Vec<ReadBackSpec>, BindError> {
    let mut specs = Vec::with_capacity(state.action.verifies.len());
    for ver in &state.action.verifies {
        let target = if let Some(expr) = &ver.call.target {
            match eval(expr, scope)? {
                RecipeValue::Address(a) => a,
                RecipeValue::Asset(a) => {
                    asset_address(a).ok_or(BindError::Recipe(RecipeError::NativeAsset))?
                }
                _ => {
                    return Err(BindError::InvalidBound {
                        field: "verify.target",
                    });
                }
            }
        } else {
            let resolved = state
                .provider
                .namespaces
                .resolve(ver.call.namespace.as_str(), state.chain, ver.call.call.span)
                .map_err(|_| BindError::InvalidBound {
                    field: "verify.target",
                })?;
            match resolved {
                CallNamespace::Contract(c) => c.address,
                CallNamespace::Interface { .. } => {
                    return Err(BindError::InvalidBound {
                        field: "verify.target",
                    });
                }
            }
        };
        let RecipeValue::Call(calldata) = eval(&ver.call.call, scope)? else {
            return Err(BindError::InvalidBound {
                field: "verify.call",
            });
        };
        let expect_expr = match &ver.expected {
            VerifyExpectation::Equals(expr) | VerifyExpectation::AtLeast(expr) => expr,
        };
        let expect = eval(expect_expr, scope)?.into_abi()?;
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
    Ok(specs)
}

fn eval_call_calldata(
    call_spec: &crate::provider::ActionCallSpec,
    state: &BoundTransitionState<'_>,
    scope: &Scope<'_>,
) -> Result<Result<alloy_primitives::Bytes, (DiagCode, String)>, BindError> {
    match eval(&call_spec.call.call, scope) {
        Ok(RecipeValue::Call(bytes)) => Ok(Ok(bytes)),
        Ok(_) => Err(BindError::InvalidBound {
            field: "call.calldata",
        }),
        Err(RecipeError::Unavailable { what }) => {
            let is_code_pin = what
                .strip_prefix("quote.")
                .and_then(|q| state.resolved_quotes.get(q))
                .and_then(read_entry_unavailable_reason)
                == Some(UnavailableReason::CodePin);
            let code = if is_code_pin {
                DiagCode::E6101
            } else {
                DiagCode::E6001
            };
            Ok(Err((
                code,
                format!("call `{}` unavailable ({what})", call_spec.name),
            )))
        }
        Err(err) => Err(BindError::Recipe(err)),
    }
}

fn next_call_index(calls: &[BoundCall]) -> Result<u16, BindError> {
    u16::try_from(calls.len()).map_err(|_| BindError::CallLimitExceeded)
}
