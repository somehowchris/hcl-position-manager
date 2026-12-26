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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, BlockRef, Bps, Chain, DiagCode, MandateV2, MetamorphicPolicy, ResourceAddress,
    UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiValue, AmountSource, ApprovalSpec, AttrKind, AttrName, BucketId, ChangeReason, CodeIdentity,
    DesiredResource, Enforced, FlowAmount, FlowSpec, GateOutcome, IdBindingRule, Observed,
    ObservedState, PreconditionOutcome, RateKind, ReadBatch, ReadCall, ReadCallId, ReadEntry,
    ReadOutcome, ReadResult, ReadValues, ReceiptRules, RecipeHandle, RequestQuantity,
    ResolvedTransition, ResourceObservation, TransitionKey, TransitionRequest, YieldAsset,
    YieldClass, YieldRule, YieldSpec,
};

use crate::observe::{
    ActionScopeCtx, ContractMaps, PinRequirement, PinStepOutcome, VerifiedPinKey, asset_address,
    cached_contract_maps, copy_attr_name, copy_resource_address, copy_transition_key,
    copy_type_ref, decode_call_outcome, desired_attrs_to_recipe, enqueue_pin_reads_or_record,
    evaluate_pin_step, expr_uses_plan_var, holder_address, lookup_verified_pin,
    prepare_call_and_pin, prepare_provider_eth_call, primary_observed_quantity,
    provider_call_all_nodes, recipe_error_to_unavailable, record_verified_pin,
    unavailable_provider_call_quote_dep, validate_and_dedup_results,
};
use crate::provider::{
    CompiledProvider, CompiledResource, ProviderAction, YieldAssetForm, YieldEnforcementMode,
    copy_event,
};
use crate::recipe::eval::ReadMapRef;
use crate::recipe::{
    MapKey, Node, PlanValues, PlanVar, RecipeError, RecipeValue, Scope, Slot, TypedExpr, eval,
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
    items: Vec<RequestItem<'a>>,
    answered: BTreeMap<ReadCallId, ReadOutcome>,
    verified_pins: BTreeMap<VerifiedPinKey, CodeIdentity>,
    in_flight: Option<InFlightQuoteBatch>,
}

#[derive(Debug)]
struct InFlightQuoteBatch {
    chain: Chain,
    expected: BTreeSet<ReadCallId>,
    entries: Vec<PendingQuoteEntry>,
}

#[derive(Debug)]
struct PendingQuoteEntry {
    item_idx: usize,
    quote_idx: usize,
    target: Address,
    requirement: PinRequirement,
    eth_call_id: ReadCallId,
}

#[derive(Debug)]
enum RequestItem<'a> {
    Failed(ResolveError),
    Active(Box<ActiveRequest<'a>>),
}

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
    remaining_quotes: Vec<usize>,
    read_call_ids: BTreeMap<String, ReadCallId>,
}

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

        let mut chain_set = BTreeSet::new();
        let mut items = Vec::with_capacity(reqs.len());
        let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();

        for req in reqs {
            if !mandate_ok {
                items.push(RequestItem::Failed(ResolveError::MissingMandate));
                continue;
            }
            match build_active_request(strategy, obs, req, deadline, &mut contract_maps_cache) {
                Ok(active) => {
                    chain_set.insert(active.chain);
                    items.push(RequestItem::Active(Box::new(active)));
                }
                Err(err) => items.push(RequestItem::Failed(err)),
            }
        }

        let mut ordered_chains: Vec<Chain> = chain_set.into_iter().collect();
        ordered_chains.sort_by_key(|c| c.chain_id().0);

        Self {
            obs,
            max_slippage_bps,
            metamorphic,
            mandate_ok,
            ordered_chains,
            items,
            answered: BTreeMap::new(),
            verified_pins: BTreeMap::new(),
            in_flight: None,
        }
    }

    /// Returns the next deduplicated [`ReadBatch`] for pre-route action quotes, or `None` when
    /// no more quotes can be executed pre-route.
    pub fn next_batch(&mut self) -> Option<ReadBatch> {
        if self.in_flight.is_some() || !self.mandate_ok {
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
    /// Returns [`ResolveError`] on unexpected ingest, unknown/missing read ids, or conflicting
    /// duplicate outcomes.
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), ResolveError> {
        let Some(batch) = self.in_flight.take() else {
            return Err(ResolveError::UnexpectedIngest);
        };
        let ingested =
            validate_and_dedup_results(&batch.expected, results).map_err(|err| match err {
                crate::observe::ObserveError::UnexpectedReadResult { id } => {
                    ResolveError::UnexpectedReadResult { id }
                }
                crate::observe::ObserveError::MissingReadResult { id } => {
                    ResolveError::MissingReadResult { id }
                }
                crate::observe::ObserveError::InconsistentReadResult { id } => {
                    ResolveError::InconsistentReadResult { id }
                }
                _ => ResolveError::UnexpectedIngest,
            })?;
        for (id, outcome) in ingested {
            self.answered.insert(id, outcome);
        }
        self.apply_quote_entries(batch.chain, &batch.entries);
        Ok(())
    }

    /// Consumes the resolver and returns one [`Result<ResolvedTransition, ResolveError>`] per
    /// input request, in input order.
    #[must_use]
    pub fn finish(mut self) -> Vec<Result<ResolvedTransition, ResolveError>> {
        if self.in_flight.is_some() || self.next_batch().is_some() {
            return (0..self.items.len())
                .map(|_| Err(ResolveError::Incomplete))
                .collect();
        }
        let max_slippage_bps = self.max_slippage_bps;
        self.items
            .into_iter()
            .map(|item| match item {
                RequestItem::Failed(err) => Err(err),
                RequestItem::Active(active) => resolve_active(*active, max_slippage_bps),
            })
            .collect()
    }

    fn plan_quote_batch_for_chain(&mut self, chain: Chain) -> Option<ReadBatch> {
        let block = self.obs.block(chain).copied()?;
        loop {
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            let mut entries: Vec<PendingQuoteEntry> = Vec::new();
            let mut resolved_inline = false;

            for item_idx in 0..self.items.len() {
                let Some(RequestItem::Active(active)) = self.items.get(item_idx) else {
                    continue;
                };
                if active.chain != chain || active.remaining_quotes.is_empty() {
                    continue;
                }
                let ready = collect_ready_pre_route_quotes(active);
                if ready.is_empty() {
                    continue;
                }
                for quote_idx in ready {
                    self.schedule_quote(
                        item_idx,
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
                self.in_flight = Some(InFlightQuoteBatch {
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
        item_idx: usize,
        quote_idx: usize,
        chain: Chain,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        entries: &mut Vec<PendingQuoteEntry>,
        resolved_inline: &mut bool,
    ) {
        let Some(RequestItem::Active(active)) = self.items.get_mut(item_idx) else {
            return;
        };
        let Some(quote_spec) = active.action.quotes.get(quote_idx) else {
            return;
        };

        // If any quote dependency is already unavailable, propagate it immediately.
        if let Some(reason) =
            unavailable_quote_dependency(&quote_spec.call, &active.resolved_quotes)
        {
            active.remaining_quotes.retain(|&idx| idx != quote_idx);
            active.resolved_quotes.insert(
                String::from(quote_spec.name.as_str()),
                ReadEntry::Single(Observed::Unavailable(reason)),
            );
            *resolved_inline = true;
            return;
        }

        let quotes_ref = ReadMapRef::Map(&active.resolved_quotes);
        let reads_ref = ReadMapRef::Values(&active.res_obs.reads);
        let ctx = ActionScopeCtx {
            holder: active.holder,
            block: &active.block,
            max_slippage_bps: self.max_slippage_bps,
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
        let (target, eth_call, requirement) = match prepare_call_and_pin(
            &quote_spec.call,
            active.provider,
            chain,
            &scope,
            reads_ref,
            &active.read_call_ids,
        ) {
            Ok(triple) => triple,
            Err(reason) => {
                active.remaining_quotes.retain(|&idx| idx != quote_idx);
                active.resolved_quotes.insert(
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
            &active.block,
            target,
            &requirement,
            active.provider,
        )
        .is_some();

        if !already_pinned
            && !enqueue_pin_reads_or_record(
                &active.block,
                target,
                &requirement,
                active.provider,
                &self.answered,
                self.metamorphic,
                &mut self.verified_pins,
                None,
                batch_calls,
            )
        {
            active.remaining_quotes.retain(|&idx| idx != quote_idx);
            active.resolved_quotes.insert(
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

        entries.push(PendingQuoteEntry {
            item_idx,
            quote_idx,
            target,
            requirement,
            eth_call_id,
        });
    }

    fn apply_quote_entries(&mut self, chain: Chain, entries: &[PendingQuoteEntry]) {
        for entry in entries {
            let Some(RequestItem::Active(active)) = self.items.get_mut(entry.item_idx) else {
                continue;
            };
            let Some(quote_spec) = active.action.quotes.get(entry.quote_idx) else {
                continue;
            };

            let already_pinned = lookup_verified_pin(
                self.obs,
                &self.verified_pins,
                &active.block,
                entry.target,
                &entry.requirement,
                active.provider,
            )
            .is_some();

            if !already_pinned {
                match evaluate_pin_step(
                    &entry.requirement,
                    active.provider,
                    chain,
                    entry.target,
                    &self.answered,
                    self.metamorphic,
                ) {
                    PinStepOutcome::NeedReads(_) => continue,
                    PinStepOutcome::Failed => {
                        active
                            .remaining_quotes
                            .retain(|&idx| idx != entry.quote_idx);
                        active.resolved_quotes.insert(
                            String::from(quote_spec.name.as_str()),
                            ReadEntry::Single(Observed::Unavailable(UnavailableReason::CodePin)),
                        );
                        continue;
                    }
                    PinStepOutcome::Verified(verified) => {
                        record_verified_pin(
                            &active.block,
                            entry.target,
                            &entry.requirement,
                            *verified,
                            &mut self.verified_pins,
                            None,
                        );
                    }
                }
            }

            active
                .remaining_quotes
                .retain(|&idx| idx != entry.quote_idx);
            let decoded =
                decode_call_outcome(self.answered.get(&entry.eth_call_id), &quote_spec.call.call);
            active.resolved_quotes.insert(
                String::from(quote_spec.name.as_str()),
                ReadEntry::Single(decoded),
            );
        }
    }
}

fn build_active_request<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    request: TransitionRequest,
    deadline: u64,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
) -> Result<ActiveRequest<'a>, ResolveError> {
    let Some(desired) = strategy.desired.resources.get(&request.resource) else {
        return Err(ResolveError::UnknownResource {
            address: request.resource,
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
    let Some(resource) = strategy.providers.resource(&desired.type_ref) else {
        return Err(ResolveError::UnknownResourceType {
            module_source: String::from(desired.type_ref.module_source.as_str()),
            resource: String::from(desired.type_ref.resource.as_str()),
        });
    };
    let Some(holder) = holder_address(&strategy.desired, desired.account.as_str()) else {
        return Err(ResolveError::MissingAccount {
            address: request.resource,
            account: String::from(desired.account.as_str()),
        });
    };
    let Some(action) = resource.action(desired.chain, &request.transition) else {
        return Err(ResolveError::UnknownAction {
            address: request.resource,
            chain: desired.chain,
            action: request.transition,
        });
    };
    let Some(chain_obs) = obs.chains.get(&desired.chain) else {
        return Err(ResolveError::MissingObservation {
            address: request.resource,
            chain: desired.chain,
        });
    };
    let Some(res_obs) = chain_obs.resources.get(&request.resource) else {
        return Err(ResolveError::MissingObservation {
            address: request.resource,
            chain: desired.chain,
        });
    };

    let attrs = desired_attrs_to_recipe(&desired.attrs);
    let contract_maps = cached_contract_maps(
        contract_maps_cache,
        desired.type_ref.module_source.as_str(),
        provider,
        desired.chain,
    );
    let observed = primary_observed_quantity(resource, res_obs);
    let plan = plan_values_from_request(&request.quantity, observed, deadline);

    // Pre-compute ReadCallIds for observed reads (used for AmountSource::Read & attested_by).
    let read_call_ids = recompute_read_call_ids(
        resource,
        provider,
        desired,
        holder,
        &chain_obs.block,
        strategy
            .mandate()
            .map_or(Bps::ZERO, MandateV2::max_slippage_bps),
        &attrs,
        &contract_maps.contracts,
        &contract_maps.deployments,
        &res_obs.reads,
    );

    let remaining_quotes = (0..action.quotes.len()).collect();

    Ok(ActiveRequest {
        request,
        chain: desired.chain,
        block: chain_obs.block,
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
        remaining_quotes,
        read_call_ids,
    })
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

fn collect_ready_pre_route_quotes(active: &ActiveRequest<'_>) -> Vec<usize> {
    let mut ready = Vec::new();
    for &quote_idx in &active.remaining_quotes {
        let Some(quote_spec) = active.action.quotes.get(quote_idx) else {
            continue;
        };
        // Skip quotes whose plan variable is unavailable pre-route (e.g. bucket-funded increase).
        let needs_unbound = |var: PlanVar| {
            expr_uses_plan_var(&quote_spec.call.call, var)
                || quote_spec
                    .call
                    .target
                    .as_ref()
                    .is_some_and(|t| expr_uses_plan_var(t, var))
        };
        if (active.plan.amount.is_none() && needs_unbound(PlanVar::Amount))
            || (active.plan.amount0.is_none() && needs_unbound(PlanVar::Amount0))
            || (active.plan.amount1.is_none() && needs_unbound(PlanVar::Amount1))
        {
            continue;
        }
        if provider_call_all_nodes(&quote_spec.call, &mut |node| match node {
            Node::Slot(Slot::Quote(dep)) => active.resolved_quotes.contains_key(dep.as_str()),
            _ => true,
        }) {
            ready.push(quote_idx);
        }
    }
    ready
}

fn unavailable_quote_dependency(
    call: &crate::provider::ProviderCall,
    resolved: &BTreeMap<String, ReadEntry>,
) -> Option<UnavailableReason> {
    unavailable_provider_call_quote_dep(call, resolved)
}

fn eval_active_vars(
    active: &ActiveRequest<'_>,
    max_slippage_bps: Bps,
    quotes: ReadMapRef<'_>,
) -> BTreeMap<String, RecipeValue> {
    let mut vars_map: BTreeMap<String, RecipeValue> = BTreeMap::new();
    let observe_vars = active
        .resource
        .observation(active.chain)
        .map_or(&[][..], |o| o.vars.as_slice());
    let reads_ref = ReadMapRef::Values(&active.res_obs.reads);
    for (name, expr) in observe_vars.iter().chain(active.action.vars.iter()) {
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
) -> Result<ResolvedTransition, ResolveError> {
    let quotes = ReadValues::from(std::mem::take(&mut active.resolved_quotes));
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
        vars: Some(&vars_map),
        plan: active.plan,
    };
    let scope = ctx.to_scope();
    let bucket_id = match active.request.quantity {
        RequestQuantity::Bucket(id) | RequestQuantity::PairBucket { bucket: id, .. } => Some(id),
        RequestQuantity::None
        | RequestQuantity::Delta(_)
        | RequestQuantity::Whole(_)
        | RequestQuantity::Initial(_)
        | RequestQuantity::Pair { .. } => None,
    };

    let consumes = resolve_consumes(&active, &scope, bucket_id)?;
    let mut yields = resolve_yields(active.action, &scope, bucket_id)?;
    let approvals = resolve_approvals(active.action, &scope, bucket_id)?;
    let preconditions = resolve_early_preconditions(active.action, &scope, reads_ref, quotes_ref);
    let receipt_rules = resolve_receipt_rules(&active, &scope)?;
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

    let RecipeValue::Reversibility(reversibility) = eval(&active.action.reversibility, &scope)?
    else {
        return Err(ResolveError::InvalidOutput {
            field: "reversibility",
        });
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

fn resolve_receipt_rules(
    active: &ActiveRequest<'_>,
    scope: &Scope<'_>,
) -> Result<ReceiptRules, ResolveError> {
    let binds = active.action.binds.as_ref().map(|b| IdBindingRule {
        emitter: b.emitter,
        to: active.holder,
    });

    let mut yields = Vec::with_capacity(active.action.yields_discovered.len());
    for yd in &active.action.yields_discovered {
        let (emitters, origin_keys) = resolve_yield_emitters(&yd.emitters, scope)?;

        let mut filter = Vec::with_capacity(yd.filter.len());
        for (field_name, expr) in &yd.filter {
            let val = eval(expr, scope)?;
            let abi_val = recipe_value_to_abi_filter(&val).ok_or(ResolveError::InvalidOutput {
                field: "yields_discovered.filter",
            })?;
            filter.push((String::from(field_name.as_str()), abi_val));
        }

        let resolved_asset = resolve_yield_asset_form(&yd.asset_form, active, &origin_keys);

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

type ResolvedEmitters = (BTreeMap<Address, Address>, BTreeMap<Address, String>);

struct ResolvedYieldAsset {
    asset_field: Option<String>,
    native_alias: Option<Address>,
    program_assets: BTreeMap<(Address, U256), AssetId>,
}

fn resolve_yield_emitters(
    expr: &TypedExpr,
    scope: &Scope<'_>,
) -> Result<ResolvedEmitters, ResolveError> {
    let mut emitters: BTreeMap<Address, Address> = BTreeMap::new();
    let mut origin_keys: BTreeMap<Address, String> = BTreeMap::new();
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
                let (origin_addr, origin_str) = match v {
                    RecipeValue::Address(a) => (a, a.to_checksum(None)),
                    RecipeValue::Asset(a) => {
                        let addr = asset_address(a).ok_or(ResolveError::InvalidOutput {
                            field: "yields_discovered.emitters",
                        })?;
                        (addr, addr.to_checksum(None))
                    }
                    RecipeValue::Text(s) => {
                        let addr = s.parse::<Address>().unwrap_or(Address::ZERO);
                        (addr, s)
                    }
                    _ => {
                        return Err(ResolveError::InvalidOutput {
                            field: "yields_discovered.emitters",
                        });
                    }
                };
                emitters.insert(emitter_addr, origin_addr);
                origin_keys.insert(emitter_addr, origin_str);
            }
        }
        RecipeValue::Tuple(fields) if fields.is_empty() => {}
        _ => {
            return Err(ResolveError::InvalidOutput {
                field: "yields_discovered.emitters",
            });
        }
    }
    Ok((emitters, origin_keys))
}

fn resolve_yield_asset_form(
    form: &YieldAssetForm,
    active: &ActiveRequest<'_>,
    origin_keys: &BTreeMap<Address, String>,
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
            {
                for orig_key in origin_keys.values() {
                    if let Some(Observed::Known(AbiValue::Address(addr))) =
                        map.get(orig_key.as_str())
                    {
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
            {
                resolve_program_table_entries(
                    active.chain,
                    table,
                    origin_keys,
                    asset_component.as_deref(),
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
/// (`O(E log T + M)` with a single reused prefix buffer).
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
        // All UTF-8 keys sharing `prefix` are contiguous starting at `Bound::Included(prefix)`.
        // The first key that fails `strip_prefix` is strictly beyond every matching key.
        for (entry_key, obs) in table.range::<str, _>((
            std::ops::Bound::Included(prefix.as_str()),
            std::ops::Bound::Unbounded,
        )) {
            let Some(pid_str) = entry_key.strip_prefix(prefix.as_str()) else {
                break;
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

fn recipe_value_to_abi_filter(val: &RecipeValue) -> Option<AbiValue> {
    match val {
        RecipeValue::Bool(b) => Some(AbiValue::Bool(*b)),
        RecipeValue::Uint(u) => Some(AbiValue::Uint(*u, 256)),
        RecipeValue::Int(i) => Some(AbiValue::Int(*i, 256)),
        RecipeValue::Address(a) => Some(AbiValue::Address(*a)),
        RecipeValue::Asset(a) => asset_address(*a).map(AbiValue::Address),
        RecipeValue::FixedBytes(b, n) => Some(AbiValue::FixedBytes(*b, *n)),
        RecipeValue::Bytes(b) => Some(AbiValue::Bytes(alloy_primitives::Bytes::copy_from_slice(
            b.as_ref(),
        ))),
        RecipeValue::Text(s) => Some(AbiValue::Text(String::from(s.as_str()))),
        _ => None,
    }
}

fn resolve_consumes(
    active: &ActiveRequest<'_>,
    scope: &Scope<'_>,
    bucket_id: Option<BucketId>,
) -> Result<Vec<FlowSpec>, ResolveError> {
    let mut consumes = Vec::with_capacity(active.action.consumes.len());
    for flow in &active.action.consumes {
        let RecipeValue::Asset(asset) = eval(&flow.asset, scope)? else {
            return Err(ResolveError::InvalidOutput {
                field: "consumes.asset",
            });
        };
        let (amount, source) = match eval(&flow.amount, scope) {
            Ok(RecipeValue::Uint(v)) => {
                let src = classify_amount_source(
                    &flow.amount,
                    &active.request,
                    active.desired,
                    active.resource,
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
        };
        consumes.push(FlowSpec {
            asset,
            amount,
            source,
        });
    }
    Ok(consumes)
}

fn resolve_yields(
    action: &ProviderAction,
    scope: &Scope<'_>,
    bucket_id: Option<BucketId>,
) -> Result<Vec<YieldSpec>, ResolveError> {
    let mut yields = Vec::with_capacity(action.yields.len());
    for y in &action.yields {
        let RecipeValue::Asset(a) = eval(&y.asset, scope)? else {
            return Err(ResolveError::InvalidOutput {
                field: "yields.asset",
            });
        };
        let enforced = match y.enforced {
            YieldEnforcementMode::None => Enforced::None,
            YieldEnforcementMode::MinOut | YieldEnforcementMode::ExactOut => {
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

fn resolve_approvals(
    action: &ProviderAction,
    scope: &Scope<'_>,
    bucket_id: Option<BucketId>,
) -> Result<Vec<ApprovalSpec>, ResolveError> {
    let mut approvals = Vec::with_capacity(action.approves.len());
    for app in &action.approves {
        let token = match eval(&app.asset, scope)? {
            RecipeValue::Asset(a) => {
                asset_address(a).ok_or(ResolveError::Recipe(RecipeError::NativeAsset))?
            }
            RecipeValue::Address(addr) => addr,
            _ => {
                return Err(ResolveError::InvalidOutput {
                    field: "approve.asset",
                });
            }
        };
        let RecipeValue::Address(spender) = eval(&app.spender, scope)? else {
            return Err(ResolveError::InvalidOutput {
                field: "approve.spender",
            });
        };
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
        let holds = match eval(&pre.holds, scope) {
            Ok(RecipeValue::Bool(flag)) => Observed::Known(flag),
            Ok(_) => Observed::Unavailable(UnavailableReason::ViewCallReverted),
            Err(err) => {
                Observed::Unavailable(recipe_error_to_unavailable(&err, reads, Some(quotes), None))
            }
        };
        let reason = match eval(&pre.reason, scope) {
            Ok(RecipeValue::Text(text)) => text,
            _ => String::from(pre.name.as_str()),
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
    resource: &CompiledResource,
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
                } else if let Some(attr) = single_quantity_attr(resource) {
                    AmountSource::Attribute { attr }
                } else {
                    AmountSource::Derived
                }
            }
            _ => AmountSource::Derived,
        },
        _ => AmountSource::Derived,
    }
}

fn single_quantity_attr(resource: &CompiledResource) -> Option<AttrName> {
    let mut found: Option<&AttrName> = None;
    for (name, spec) in &resource.header.spec.attrs {
        if matches!(spec.kind, AttrKind::Quantity { .. }) {
            if found.is_some() {
                return None;
            }
            found = Some(name);
        }
    }
    found.map(copy_attr_name)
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
