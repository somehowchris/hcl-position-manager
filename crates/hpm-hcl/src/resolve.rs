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
use smallvec::SmallVec;

use crate::observe::{
    ActionScopeCtx, ContractMaps, PinRequirement, PinStepOutcome, VerifiedPinKey, asset_address,
    cached_contract_maps, copy_attr_name, copy_resource_address, copy_transition_key,
    copy_type_ref, decode_call_outcome, desired_attrs_to_recipe, enqueue_pin_reads_or_record,
    evaluate_pin_step, expr_all_nodes, expr_uses_plan_var, first_read_slot_name, holder_address,
    lookup_verified_pin, prepare_call_and_pin, prepare_provider_eth_call,
    primary_observed_quantity, recipe_error_to_unavailable, record_verified_pin,
    unavailable_provider_call_quote_dep, validate_and_dedup_results,
};
use crate::provider::{
    CompiledProvider, CompiledResource, ProviderAction, ProviderPin, YieldAssetForm,
    YieldEnforcementMode, copy_event,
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
    /// Active item indices (in input order) per chain in `ordered_chains` that still have
    /// pre-route runnable quotes pending.
    pending_items_by_chain: Vec<Vec<usize>>,
    /// First index in `ordered_chains` that may still have pending quote work.
    chain_cursor: usize,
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
    node_idx: usize,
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

/// Precomputed immutable quote-DAG template and needed observed-read indices shared across all
/// requests invoking the same `ProviderAction` on the same chain with the same bound-`PlanVar`
/// mask.
#[derive(Debug)]
struct ActionResolveTemplate {
    quote_nodes: Vec<QuoteNodeTemplate>,
    initial_ready: Vec<usize>,
    /// Indices into `obs_recipe.reads` whose [`ReadCallId`] can be consulted by this action.
    needed_read_indices: SmallVec<[usize; 4]>,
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
    has_unavailable_quote: bool,
    quote_template: Option<Arc<ActionResolveTemplate>>,
    quote_remaining_deps: Vec<usize>,
    quote_completed: Vec<bool>,
    /// Indices into `quote_template.quote_nodes` currently ready to schedule (ascending order).
    ready_quotes: Vec<usize>,
    read_call_ids: BTreeMap<String, ReadCallId>,
}

impl ActiveRequest<'_> {
    /// Marks `node_idx` resolved with `entry`, unlocking any dependent quotes whose dependency
    /// count reaches zero.
    fn complete_quote_node(&mut self, node_idx: usize, entry: ReadEntry) {
        let Some(completed) = self.quote_completed.get_mut(node_idx) else {
            return;
        };
        if *completed {
            return;
        }
        *completed = true;
        let Some(template) = &self.quote_template else {
            return;
        };
        let Some(node) = template.quote_nodes.get(node_idx) else {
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
        let mut unlocked = false;
        for &dep_node_idx in &node.dependents {
            if let Some(rem) = self.quote_remaining_deps.get_mut(dep_node_idx)
                && *rem != usize::MAX
                && *rem > 0
            {
                *rem = rem.saturating_sub(1);
                if *rem == 0
                    && self
                        .quote_completed
                        .get(dep_node_idx)
                        .is_some_and(|done| !*done)
                {
                    self.ready_quotes.push(dep_node_idx);
                    unlocked = true;
                }
            }
        }
        if unlocked && self.ready_quotes.len() > 1 {
            self.ready_quotes.sort_unstable();
        }
    }

    /// Removes completed entries from `ready_quotes` while preserving ascending order.
    fn prune_completed_ready_quotes(&mut self) {
        let completed = &self.quote_completed;
        self.ready_quotes
            .retain(|&node_idx| completed.get(node_idx).is_some_and(|done| !*done));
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

        let mut items = Vec::with_capacity(reqs.len());
        let mut contract_maps_cache: HashMap<(&'a str, Chain), Arc<ContractMaps>> = HashMap::new();
        let mut template_cache: HashMap<TemplateCacheKey, Arc<ActionResolveTemplate>> =
            HashMap::new();
        let mut pending_by_chain_map: BTreeMap<u64, (Chain, Vec<usize>)> = BTreeMap::new();

        for req in reqs {
            if !mandate_ok {
                items.push(RequestItem::Failed(ResolveError::MissingMandate));
                continue;
            }
            match build_active_request(
                strategy,
                obs,
                req,
                deadline,
                max_slippage_bps,
                &mut contract_maps_cache,
                &mut template_cache,
            ) {
                Ok(active) => {
                    let item_idx = items.len();
                    if !active.ready_quotes.is_empty() {
                        pending_by_chain_map
                            .entry(active.chain.chain_id().0)
                            .or_insert_with(|| (active.chain, Vec::new()))
                            .1
                            .push(item_idx);
                    }
                    items.push(RequestItem::Active(Box::new(active)));
                }
                Err(err) => items.push(RequestItem::Failed(err)),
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

    fn plan_quote_batch_for_chain_idx(&mut self, chain_idx: usize) -> Option<ReadBatch> {
        let chain = self.ordered_chains.get(chain_idx).copied()?;
        let block = self.obs.block(chain).copied()?;
        loop {
            let mut batch_calls: BTreeMap<ReadCallId, ReadCall> = BTreeMap::new();
            let mut entries: Vec<PendingQuoteEntry> = Vec::new();
            let mut resolved_inline = false;

            let pending_len = self
                .pending_items_by_chain
                .get(chain_idx)
                .map_or(0, Vec::len);
            for pos in 0..pending_len {
                let Some(&item_idx) = self
                    .pending_items_by_chain
                    .get(chain_idx)
                    .and_then(|v| v.get(pos))
                else {
                    break;
                };
                let wave_ready: SmallVec<[usize; 4]> = match self.items.get(item_idx) {
                    Some(RequestItem::Active(active)) if !active.ready_quotes.is_empty() => {
                        active.ready_quotes.iter().copied().collect()
                    }
                    _ => continue,
                };
                let mut item_resolved_inline = false;
                for node_idx in wave_ready {
                    self.schedule_quote(
                        item_idx,
                        node_idx,
                        chain,
                        &mut batch_calls,
                        &mut entries,
                        &mut item_resolved_inline,
                    );
                }
                if item_resolved_inline {
                    resolved_inline = true;
                    if let Some(RequestItem::Active(active)) = self.items.get_mut(item_idx) {
                        active.prune_completed_ready_quotes();
                    }
                }
            }

            // Order-preserving pruning of items that finished all pre-route quotes.
            let items = &self.items;
            if let Some(pending) = self.pending_items_by_chain.get_mut(chain_idx) {
                pending.retain(|&item_idx| {
                    matches!(
                        items.get(item_idx),
                        Some(RequestItem::Active(active)) if !active.ready_quotes.is_empty()
                    )
                });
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
        node_idx: usize,
        chain: Chain,
        batch_calls: &mut BTreeMap<ReadCallId, ReadCall>,
        entries: &mut Vec<PendingQuoteEntry>,
        resolved_inline: &mut bool,
    ) {
        let Some(RequestItem::Active(active)) = self.items.get_mut(item_idx) else {
            return;
        };
        let Some((quote_idx, has_quote_deps)) = active
            .quote_template
            .as_ref()
            .and_then(|t| t.quote_nodes.get(node_idx))
            .map(|n| (n.quote_idx, n.has_quote_deps))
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
                active.complete_quote_node(
                    node_idx,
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
            active.complete_quote_node(
                node_idx,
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
            node_idx,
            quote_idx,
            target,
            requirement,
            eth_call_id,
        });
    }

    fn apply_quote_entries(&mut self, chain: Chain, entries: &[PendingQuoteEntry]) {
        let mut last_touched_item: Option<usize> = None;
        for entry in entries {
            if last_touched_item != Some(entry.item_idx) {
                if let Some(prev_idx) = last_touched_item
                    && let Some(RequestItem::Active(prev)) = self.items.get_mut(prev_idx)
                {
                    prev.prune_completed_ready_quotes();
                }
                last_touched_item = Some(entry.item_idx);
            }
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
                        active.complete_quote_node(
                            entry.node_idx,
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

            let decoded =
                decode_call_outcome(self.answered.get(&entry.eth_call_id), &quote_spec.call.call);
            active.complete_quote_node(entry.node_idx, ReadEntry::Single(decoded));
        }
        if let Some(prev_idx) = last_touched_item
            && let Some(RequestItem::Active(prev)) = self.items.get_mut(prev_idx)
        {
            prev.prune_completed_ready_quotes();
        }
    }
}

fn build_active_request<'a>(
    strategy: &'a CompiledStrategy,
    obs: &'a ObservedState,
    request: TransitionRequest,
    deadline: u64,
    max_slippage_bps: Bps,
    contract_maps_cache: &mut HashMap<(&'a str, Chain), Arc<ContractMaps>>,
    template_cache: &mut HashMap<TemplateCacheKey, Arc<ActionResolveTemplate>>,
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

    let template = cached_action_template(template_cache, resource, desired.chain, action, plan);

    // Lazily compute ReadCallIds ONLY for observed reads referenced by `attested_by` quote pins
    // or `Slot::Read` `consumes.amount` expressions (avoiding unused ABI encoding & BLAKE3 hashing).
    let read_call_ids = if template.needed_read_indices.is_empty() {
        BTreeMap::new()
    } else {
        recompute_read_call_ids_by_indices(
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
            template.needed_read_indices.as_slice(),
        )
    };

    let (quote_template, quote_remaining_deps, quote_completed, ready_quotes) =
        instantiate_quote_state(template);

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
        has_unavailable_quote: false,
        quote_template,
        quote_remaining_deps,
        quote_completed,
        ready_quotes,
        read_call_ids,
    })
}

fn cached_action_template(
    template_cache: &mut HashMap<TemplateCacheKey, Arc<ActionResolveTemplate>>,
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
    Arc::clone(
        template_cache.entry(template_key).or_insert_with(|| {
            Arc::new(build_action_resolve_template(resource, chain, action, plan))
        }),
    )
}

type InstantiatedQuoteState = (
    Option<Arc<ActionResolveTemplate>>,
    Vec<usize>,
    Vec<bool>,
    Vec<usize>,
);

/// Initializes mutable per-request quote tracking buffers only when pre-route quotes are ready.
fn instantiate_quote_state(template: Arc<ActionResolveTemplate>) -> InstantiatedQuoteState {
    if template.initial_ready.is_empty() {
        return (None, Vec::new(), Vec::new(), Vec::new());
    }
    let remaining_deps: Vec<usize> = template
        .quote_nodes
        .iter()
        .map(|n| n.initial_remaining_deps)
        .collect();
    let completed = vec![false; template.quote_nodes.len()];
    let mut ready = Vec::with_capacity(template.initial_ready.len().max(2));
    ready.extend_from_slice(&template.initial_ready);
    (Some(template), remaining_deps, completed, ready)
}

/// Builds the immutable per-`(action, chain, plan_mask)` quote DAG and needed observed-read index
/// list once per unique action configuration.
fn build_action_resolve_template(
    resource: &CompiledResource,
    chain: Chain,
    action: &ProviderAction,
    plan: PlanValues,
) -> ActionResolveTemplate {
    let (quote_nodes, initial_ready) = build_pre_route_quote_plan(action, plan);
    let needed_names = collect_needed_read_call_ids(action, &quote_nodes);
    let mut needed_read_indices: SmallVec<[usize; 4]> = SmallVec::new();
    if !needed_names.is_empty()
        && let Some(obs_recipe) = resource.observation(chain)
    {
        for (idx, read_spec) in obs_recipe.reads.iter().enumerate() {
            if read_spec.for_each.is_none()
                && read_spec.call().is_some()
                && needed_names.contains(&read_spec.name.as_str())
            {
                needed_read_indices.push(idx);
            }
        }
    }
    ActionResolveTemplate {
        quote_nodes,
        initial_ready,
        needed_read_indices,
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

#[expect(
    clippy::too_many_arguments,
    reason = "recomputes canonical ReadCallIds for pre-indexed observed reads without scanning unused reads"
)]
fn recompute_read_call_ids_by_indices(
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
    indices: &[usize],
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
    for &idx in indices {
        let Some(read_spec) = obs_recipe.reads.get(idx) else {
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

/// Analyzes `action.quotes` in a single AST pass per quote to filter out quotes requiring unbound
/// plan variables and build an indexed quote dependency graph + initial ready list.
fn build_pre_route_quote_plan(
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
        let pin_expr: Option<&TypedExpr> = match &quote_spec.call.pin {
            ProviderPin::AttestedBy(expr) => Some(expr),
            ProviderPin::ManifestExpr(expr) | ProviderPin::CloneOfExpr(expr) => Some(expr.as_ref()),
            ProviderPin::Manifest(_)
            | ProviderPin::CloneOf(_)
            | ProviderPin::B20
            | ProviderPin::Observed => None,
        };
        if let Some(expr) = pin_expr {
            let _ = expr_all_nodes(expr, &mut |node| {
                if let Node::Slot(Slot::Quote(dep)) = node {
                    let dep_name = dep.as_str();
                    if !deps.contains(&dep_name) {
                        deps.push(dep_name);
                    }
                }
                true
            });
        }
        candidates.push((quote_idx, quote_spec.name.as_str(), deps));
    }

    if candidates.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let name_index: Option<HashMap<&str, SmallVec<[usize; 1]>>> = if candidates.len() > 16 {
        let mut map: HashMap<&str, SmallVec<[usize; 1]>> = HashMap::with_capacity(candidates.len());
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

    use alloy_primitives::{Address, B256, Bytes, U256, address, b256, keccak256};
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
        for item in &resolver.items {
            let RequestItem::Active(active) = item else {
                continue;
            };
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
        let active = match resolver.items.first() {
            Some(RequestItem::Active(a)) => Some(a),
            _ => None,
        }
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
}
