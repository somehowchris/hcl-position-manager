//! Pinned routing and measured selection of concrete executable finalists.

use alloy_primitives::{I256, keccak256};
use bytes::Bytes as PinnedBytes;
use hpm_domain::RawCalldataPolicy;
use hpm_execution_ir::model::RouteQueryId;
use hpm_flow::{RouteFillConfig, RouteFillPricing};
use hpm_indexer::{PairDiscoveryRequest, discover_pools_for_pair};
use hpm_lowering::{
    AtomicityRequirement, PostConditionGuardPolicy, SafeErc20ReturnPolicy, SwapBatchLeg,
    SwapBatchPlan, SwapVmConfig, lower_ordered_swap_batches, lower_swap_batch_to_holder,
    lower_swap_batch_to_makina, lower_swap_batch_to_multicall, lower_swap_batch_to_weiroll,
};
use hpm_routing::{
    CandidateValidation, CandidateValidationOutcome, CandidateValidationStatus, CowNettingRecord,
    ExecutionBackendKind, FinalistLimit, GasPricingMode, HolderFunding, PortfolioFinalist,
    RevmVerificationState, RoutePlan, RoutedTrade, RoutingDaModel, RoutingResultV2, SwapDemandKind,
    SwapRouter, convert_wei_fee_to_token_units_ceil, rank_candidate_validations, run_cow_netting,
};
use hpm_rpc::{PinnedGasQuote, RollupDaModel};

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::{Future, poll_fn};
use std::ops::Range;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::Poll;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, AssetKind, Chain, ExecutionId, ExecutionTarget, ProtocolId, TokenDeltaDto,
};
use hpm_flow::FlowPlanOutput;
use hpm_hcl::CompiledProgram;
use hpm_indexer::{
    DEFAULT_ACTIVE_BIN_WINDOW, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, IndexerError, LazyPageCache,
    PoolDiscoveryReport, PoolFeeCapKey, PoolSeed, compute_univ4_pool_id,
    hydrate_candidate_pages_for_snapshot,
};
use hpm_lowering::{
    AMBIENT_CROC_SWAP_SELECTOR, AMBIENT_CROC_USER_CMD_SELECTOR, BANCOR_V3_TRADE_BY_SOURCE_SELECTOR,
    CARBON_TRADE_BY_SOURCE_SELECTOR, EKUBO_CORE_SWAP_SELECTOR, LoweringPolicy, LoweringRequest,
    SealedBundle, SwapVenueEncoding, WOOFI_ROUTER_SWAP_SELECTOR,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BinFlavor, ClmmFlavor, PancakeInfinityPoolKey, PmmFlavor, PoolId,
    PoolKindTag, PoolSnapshot, ShiftedFlavor,
};
use hpm_registry::ContractRegistry;
use hpm_routing::{ConvexRouter, RouteCandidate, RouteRequest, RoutingResult, SwapLeg};
use hpm_rpc::{ErpcClient, SnapshotHeader};
use hpm_sim::{
    DecodeEventsMode, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
    SimulationOutput, SimulationRequest, Simulator, TrackedBalanceQuery,
};

use super::{
    HpmRuntime, LowerAndSimulateOutput, SimulationContextInput, bind_single_simulation_to_plan,
    erc20_asset_addr,
};
use crate::RuntimeError;

/// Pinned state, routing demands, and execution context for a shortlist.
#[derive(Debug)]
pub struct RouteValidationRequest<'a> {
    /// Pool state used by the analytical router.
    pub snapshot: Arc<PoolSnapshot>,
    /// Routing demands and search constraints. Gas inputs come from the pinned quote.
    pub route: RouteRequest,
    /// Maximum number of candidates to simulate. The default is five.
    pub limit: FinalistLimit,
    /// Execution and rollup DA pricing at the pool snapshot.
    pub gas_quote: PinnedGasQuote,
    /// Common lowering metadata. Each candidate supplies its own calls.
    pub lowering: &'a LoweringRequest,
    /// Number of ordinary bundle calls ordered before the routed swaps.
    pub swap_insertion_index: usize,
    /// Wallet that supplies the input and receives the output.
    pub holder: Address,
    /// Required execution settings for a private executor or VM.
    pub vm: Option<SwapVmConfig>,
    /// Shared immutable state backend with one overlay per candidate.
    pub backend: SimBackendDb,
    /// Common REVM configuration.
    pub simulation: &'a SimulationContextInput,
    /// Optional live RPC for pair discovery and lazy page hydration.
    pub rpc: Option<&'a ErpcClient>,
    /// Optional shared page cache. Defaults to the runtime's cache.
    pub page_cache: Option<&'a LazyPageCache>,
}

/// The analytical shortlist, terminal diagnostics, and winning artifact.
#[derive(Debug)]
pub struct RouteValidationOutput {
    /// Analytical ranking before REVM measurement.
    pub routing: RoutingResultV2,
    /// The pinned snapshot, including any discoveries and hydrated pages used by the router.
    pub snapshot: Arc<PoolSnapshot>,
    /// One terminal result for every analytical finalist.
    pub validations: Vec<CandidateValidation>,
    /// Pinned internal matches completed before AMM routing.
    pub cow_netting: Vec<CowNettingRecord>,
    /// Measured winner and the simulation of its exact sealed bytes.
    pub winner: Option<LowerAndSimulateOutput>,
}

impl RouteValidationOutput {
    /// Adapts a measured single-pair shortlist for the existing CLI route display and quote parity.
    #[must_use]
    pub fn legacy_route(&self) -> Option<RoutingResult> {
        let winner = self.winner.as_ref()?;
        let mut finalists = self
            .routing
            .finalists
            .iter()
            .zip(&self.validations)
            .filter_map(|(finalist, validation)| {
                let trade = single_trade(finalist)?;
                let verified = if validation.status == CandidateValidationStatus::Verified {
                    RevmVerificationState::Verified {
                        observed_net_out: validation
                            .observed_out?
                            .saturating_sub(validation.total_fee_in_score_units),
                        observed_gas_used: validation.gas_used?,
                        observed_net_value_base: U256::ZERO,
                    }
                } else {
                    RevmVerificationState::Rejected {
                        diag_code: hpm_domain::DiagCode::E5010,
                    }
                };
                Some(RouteCandidate {
                    rank: finalist.rank,
                    plan: RoutePlan {
                        source: SwapRouter::LocalConvex,
                        snapshot_block_hash: self.routing.snapshot_block_hash,
                        legs: trade.legs.clone(),
                        cow_netting: self.cow_netting.clone(),
                        position_allocations: trade.allocations.clone(),
                        net_in_by_token: std::iter::once((trade.token_in, trade.amount_in))
                            .collect(),
                        net_out_by_token: std::iter::once((trade.token_out, trade.amount_out))
                            .collect(),
                        expected_gas_units: validation.gas_used.unwrap_or(trade.expected_gas_units),
                        gas_cost_base: trade.gas_cost_base,
                        gas_cost_out_token: trade.gas_cost_out_token,
                        net_output_after_gas: match verified {
                            RevmVerificationState::Verified {
                                observed_net_out, ..
                            } => observed_net_out,
                            _ => trade.amount_out.saturating_sub(trade.gas_cost_out_token),
                        },
                        price_impact_bps: trade.price_impact_bps,
                        telemetry: trade.telemetry,
                    },
                    revm_verified: verified,
                })
            })
            .collect::<Vec<_>>();
        let winning_rank = self
            .validations
            .iter()
            .find(|v| {
                v.status == CandidateValidationStatus::Verified
                    && v.execution_id == Some(winner.sealed.execution_id)
            })?
            .analytical_rank;
        finalists.sort_by_key(|candidate| (candidate.rank != winning_rank, candidate.rank));
        let best = finalists.first()?.plan.clone();
        Some(RoutingResult {
            best,
            finalists: finalists.into_iter().collect(),
        })
    }

    /// Attaches the measured winner to the owning flow plan and returns its exact artifact.
    ///
    /// # Errors
    ///
    /// Returns all terminal validation diagnostics if no finalist passed.
    pub fn into_winner(
        self,
        plan: &mut FlowPlanOutput,
        now_unix_secs: u64,
    ) -> Result<LowerAndSimulateOutput, RuntimeError> {
        let winner = self.winner.ok_or_else(|| {
            RuntimeError::InvalidRequest(Cow::Owned(format!(
                "no passing route finalist: {:?}",
                self.validations
            )))
        })?;
        let _ = bind_single_simulation_to_plan(
            plan,
            &winner.sealed,
            &winner.simulation,
            None,
            now_unix_secs,
        );
        Ok(winner)
    }

    /// Feeds the winning route's costs into flow materialization for a single route query.
    ///
    /// # Errors
    ///
    /// Returns an error if the winning trade or its pricing is unavailable.
    pub fn price_route_fill(
        &self,
        snapshot: &PoolSnapshot,
        query: RouteQueryId,
        config: &mut RouteFillConfig,
        base_currency: AssetId,
    ) -> Result<(), RuntimeError> {
        let winner = self
            .winner
            .as_ref()
            .ok_or_else(|| invalid("no measured route winner"))?;
        let measured = self
            .validations
            .iter()
            .find(|v| {
                v.execution_id == Some(winner.sealed.execution_id)
                    && v.status == CandidateValidationStatus::Verified
            })
            .ok_or_else(|| invalid("winning route observations are missing"))?;
        let trade = self
            .routing
            .finalists
            .iter()
            .find(|f| f.candidate_id == measured.candidate_id)
            .and_then(single_trade)
            .ok_or_else(|| invalid("priced flow query requires a single winning trade"))?;
        let fee = native_fee(&winner.simulation.report.gas_breakdown.total_native_fee_wei)?;
        let _ = config.route_pricing.insert(
            query,
            RouteFillPricing {
                leg_gas_units: distribute_leg_gas(
                    &trade.legs,
                    winner.simulation.report.gas_breakdown.tx_gas_used,
                ),
                total_gas_units: winner.simulation.report.gas_breakdown.tx_gas_used,
                total_fee_in_output_units: fee_in_asset(snapshot, fee, trade.token_out)?,
                total_fee_in_base_units: fee_in_asset(snapshot, fee, base_currency)?,
            },
        );
        Ok(())
    }
}

/// Bounded warm-router pool for [`HpmRuntime::validate_top_n_routes`], preserving cached
/// `GraphRoutingIndex`, `VenueRoutingIndex`, and `RoutingScratchpad` across validation calls
/// without holding a mutex across `.await` points or leaking policy overrides into `self.router`.
const MAX_WARM_VALIDATION_ROUTERS: usize = 4;

fn validation_router_pool() -> &'static parking_lot::Mutex<Vec<ConvexRouter>> {
    static POOL: OnceLock<parking_lot::Mutex<Vec<ConvexRouter>>> = OnceLock::new();
    POOL.get_or_init(|| parking_lot::Mutex::new(Vec::with_capacity(MAX_WARM_VALIDATION_ROUTERS)))
}

struct PooledValidationRouter {
    router: Option<ConvexRouter>,
}

impl PooledValidationRouter {
    fn checkout(
        backend: ExecutionBackendKind,
        holder_funding: HolderFunding,
        da: RoutingDaModel,
    ) -> Self {
        let mut router = validation_router_pool().lock().pop().unwrap_or_default();
        router.set_execution_backend(backend);
        router.set_holder_funding(holder_funding);
        router.set_gas_pricing(GasPricingMode::Priced, da);
        router.set_require_executable_venue(true);
        Self {
            router: Some(router),
        }
    }

    fn as_mut(&mut self) -> Result<&mut ConvexRouter, RuntimeError> {
        self.router
            .as_mut()
            .ok_or_else(|| invalid("validation router checkout unavailable"))
    }
}

impl Drop for PooledValidationRouter {
    fn drop(&mut self) {
        if let Some(router) = self.router.take() {
            let mut pool = validation_router_pool().lock();
            if pool.len() < MAX_WARM_VALIDATION_ROUTERS {
                pool.push(router);
            }
        }
    }
}

impl HpmRuntime {
    /// Routes at one pinned block and simulates the entire shortlist with a shared read cache.
    ///
    /// # Errors
    ///
    /// Returns an error on inconsistent block pins, RPC failures or invalid routing inputs.
    /// Individual candidate failures are returned in the output.
    pub async fn validate_top_n_routes(
        &self,
        mut req: RouteValidationRequest<'_>,
    ) -> Result<RouteValidationOutput, RuntimeError> {
        validate_pins(&req)?;
        let (da, l1_fee) = routing_da(req.gas_quote.da_model);
        req.route.gas_price_wei = req.gas_quote.effective_gas_price_wei;
        req.route.l1_base_fee_wei = l1_fee;
        req.route.top_m_candidates = req.limit.get();
        let kind = execution_backend(req.lowering.target, req.holder, req.lowering.executor);
        let holder_funding = if req.holder == req.lowering.executor {
            HolderFunding::ExecutorInventory
        } else {
            HolderFunding::PullFromHolder
        };
        if let Some(rpc) = req.rpc {
            self.discover_route_pairs(&mut req.snapshot, rpc, &req.simulation.header, &req.route)
                .await?;
            let pools = {
                let mut router = PooledValidationRouter::checkout(kind, holder_funding, da);
                router
                    .as_mut()?
                    .candidate_pools_for_hydration(&req.snapshot, &req.route)?
            };
            if snapshot_needs_candidate_hydration(
                &req.snapshot,
                &pools,
                DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
                DEFAULT_ACTIVE_BIN_WINDOW,
            ) {
                hydrate_candidate_pages_for_snapshot(
                    rpc,
                    Arc::make_mut(&mut req.snapshot),
                    &pools,
                    req.page_cache.unwrap_or(&self.lazy_route_pages),
                    DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
                    DEFAULT_ACTIVE_BIN_WINDOW,
                )
                .await?;
            }
        }
        let cow_netting = apply_strategy_netting(&req.snapshot, &mut req.route)?;
        if req.route.demands.is_empty() {
            return Ok(RouteValidationOutput {
                routing: RoutingResultV2 {
                    trades: Vec::new(),
                    finalists: Vec::new(),
                    snapshot_block_hash: req.gas_quote.block_hash,
                },
                snapshot: req.snapshot,
                validations: Vec::new(),
                cow_netting,
                winner: None,
            });
        }
        let routing = {
            let mut router = PooledValidationRouter::checkout(kind, holder_funding, da);
            router.as_mut()?.route_v2(&req.snapshot, &req.route)?
        };
        let mut output = self.validate_route_finalists(req, routing)?;
        output.cow_netting = cow_netting;
        Ok(output)
    }

    /// Lowers and measures an analytical shortlist at its pinned state.
    ///
    /// # Errors
    ///
    /// Returns an error if the shortlist or the pinned state is inconsistent or the shared
    /// database fails the final canonicality check.
    #[expect(
        clippy::too_many_lines,
        reason = "retains every terminal validation and moves the winning artifact without cloning"
    )]
    pub fn validate_route_finalists(
        &self,
        req: RouteValidationRequest<'_>,
        routing: RoutingResultV2,
    ) -> Result<RouteValidationOutput, RuntimeError> {
        validate_pins(&req)?;
        if routing.snapshot_block_hash != req.gas_quote.block_hash
            || routing.finalists.len() > usize::from(req.limit.get())
        {
            return Err(invalid("finalists do not match the pinned routing request"));
        }
        let mut validations = Vec::with_capacity(routing.finalists.len());
        let mut lowered = Vec::with_capacity(routing.finalists.len());
        let unfilled = routing
            .trades
            .iter()
            .any(|trade| matches!(trade, hpm_routing::TradeOutcome::Unroutable { .. }));
        let mut caches = RouteBatchCaches::default();
        let batch_base = if unfilled || routing.finalists.is_empty() {
            None
        } else {
            Some(self.prepare_route_batch_base(&req, &mut caches))
        };
        for finalist in &routing.finalists {
            let mut validation = terminal_record(finalist);
            if unfilled {
                validation.failure_detail =
                    Some(String::from("candidate does not settle all routed demands"));
                validations.push(validation);
                continue;
            }
            if finalist.trades.is_empty() {
                validation.failure_detail =
                    Some(invalid("candidate has no routed trades").to_string());
                validations.push(validation);
                continue;
            }
            let lowered_result = match batch_base.as_ref() {
                Some(Ok(base)) => self.lower_route_candidate(&req, base, &mut caches, finalist),
                Some(Err(error)) => Err(RuntimeError::VenueResolution(error.to_string())),
                None => Err(invalid("batch lowering base was not prepared")),
            };
            match lowered_result {
                Ok(candidate) => {
                    validation.execution_id = Some(candidate.sealed.execution_id);
                    lowered.push((validations.len(), candidate));
                }
                Err(error) => validation.failure_detail = Some(error.to_string()),
            }
            validations.push(validation);
        }
        let RouteValidationRequest {
            backend,
            snapshot,
            gas_quote,
            holder,
            route,
            ..
        } = req;
        let jobs = lowered.iter().map(|(_, job)| {
            (
                &job.sealed.bundle,
                &job.simulation,
                job.balance_range.as_ref(),
            )
        });
        let outputs = Simulator::new(backend)
            .with_pinned_gas_quote(gas_quote)
            .with_decode_events_mode(DecodeEventsMode::Deferred)
            .simulate_candidates_with_tx_balance_ranges(jobs)?;
        let mut artifacts = Vec::with_capacity(lowered.len());
        for ((index, job), output) in lowered.into_iter().zip(outputs) {
            let Some(result) = validations.get_mut(index) else {
                return Err(invalid("simulation result has no corresponding finalist"));
            };
            match output {
                Ok(simulation) => {
                    let status = measure_candidate(
                        result,
                        &job.finalist.trades,
                        &snapshot,
                        &route,
                        &job.simulation.asset_prices,
                        holder,
                        &simulation,
                    );
                    if let Err((code, detail)) = status {
                        result.status = code;
                        result.failure_detail = Some(detail);
                    } else {
                        result.status = CandidateValidationStatus::Verified;
                        artifacts.push((result.candidate_id, job.sealed, simulation));
                    }
                }
                Err(error) => {
                    result.status = CandidateValidationStatus::SimulationError;
                    result.failure_detail = Some(error.to_string());
                }
            }
        }

        let ids = routing
            .finalists
            .iter()
            .map(|f| f.candidate_id)
            .collect::<Vec<_>>();
        let winner = if ids.is_empty() {
            None
        } else {
            let kind = if route
                .demands
                .iter()
                .all(|d| matches!(d.kind, SwapDemandKind::CoverDeficit { .. }))
            {
                SwapDemandKind::CoverDeficit {
                    amount_out: U256::ZERO,
                }
            } else {
                SwapDemandKind::SpendBucket
            };
            match rank_candidate_validations(kind, &ids, &mut validations)? {
                CandidateValidationOutcome::Winner { winner, .. } => artifacts
                    .into_iter()
                    .find(|(id, _, _)| *id == winner.candidate_id)
                    .map(|(_, sealed, mut simulation)| {
                        simulation.decode_deferred_events(Some(self.registry()));
                        LowerAndSimulateOutput {
                            sealed,
                            simulation,
                            accounting_dual_valuation: None,
                            nav_summary: None,
                            approval_eligible: false,
                        }
                    }),
                _ => None,
            }
        };
        Ok(RouteValidationOutput {
            routing,
            snapshot,
            validations,
            cow_netting: Vec::new(),
            winner,
        })
    }

    fn prepare_route_batch_base(
        &self,
        req: &RouteValidationRequest<'_>,
        caches: &mut RouteBatchCaches,
    ) -> Result<RouteBatchBase, RuntimeError> {
        let chain = req.lowering.chain;
        let enforcement = req
            .simulation
            .registry_enforcement
            .unwrap_or(self.config.registry_enforcement);
        let execution = execution_backend(req.lowering.target, req.holder, req.lowering.executor);
        let mut policy = self.config.lowering_policy.clone();
        policy.erc20_return_policy = SafeErc20ReturnPolicy::RecordManifestForPostVerification;

        let max_fee_per_gas = req
            .gas_quote
            .base_fee_wei
            .saturating_mul(2)
            .saturating_add(req.gas_quote.priority_fee_wei);
        let max_priority_fee_per_gas = req.gas_quote.priority_fee_wei;

        let mut base_pins = Vec::new();
        let mut base_pinned_addrs = HashSet::new();
        let mut base_allowed_recipients = Vec::with_capacity(6);
        push_unique_addr(&mut base_allowed_recipients, req.holder);
        push_unique_addr(&mut base_allowed_recipients, req.lowering.executor);

        let vm = if execution == ExecutionBackendKind::DirectHolderSequence {
            policy.raw_calldata = RawCalldataPolicy::Allowed;
            policy.post_condition_guard_policy = PostConditionGuardPolicy::AllowUnguardedSequential;
            None
        } else {
            let vm = req
                .vm
                .ok_or_else(|| invalid("atomic route requires a verified guard and executor"))?;
            let mut vm_targets = Vec::with_capacity(4);
            for target in [
                Some(req.lowering.executor),
                Some(req.lowering.target_address),
                Some(vm.guard),
                vm.delta_math,
            ]
            .into_iter()
            .flatten()
            {
                push_unique_addr(&mut vm_targets, target);
            }
            for target in vm_targets {
                let hash = verify_route_target_cached(
                    self.registry(),
                    req,
                    target,
                    enforcement,
                    &mut caches.pin_cache,
                )?;
                if base_pinned_addrs.insert(target) {
                    base_pins.push((target, hash));
                }
                push_unique_addr(&mut base_allowed_recipients, target);
            }
            Some(vm)
        };

        let mut ordinary_targets_needing_leg_pin = Vec::new();
        for target in req
            .lowering
            .calls
            .iter()
            .map(|call| call.target)
            .collect::<BTreeSet<_>>()
        {
            let in_manifest = self
                .registry()
                .get_by_address(chain.chain_id(), target)
                .is_some();
            let pre_pinned = req.lowering.verified_codehashes.contains_key(&target)
                || base_pinned_addrs.contains(&target);
            if enforcement == RegistryEnforcement::RequireManifestForCertification
                && !in_manifest
                && !pre_pinned
            {
                ordinary_targets_needing_leg_pin.push(target);
                continue;
            }
            let hash = verify_route_target_cached(
                self.registry(),
                req,
                target,
                enforcement,
                &mut caches.pin_cache,
            )?;
            if base_pinned_addrs.insert(target) {
                base_pins.push((target, hash));
            }
        }

        let tracked_balances: HashSet<TrackedBalanceQuery> =
            req.simulation.tracked_balances.iter().copied().collect();

        Ok(RouteBatchBase {
            policy,
            execution,
            vm,
            enforcement,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            base_pins,
            base_allowed_recipients,
            ordinary_targets_needing_leg_pin,
            tracked_balances,
        })
    }

    fn lower_route_candidate<'a>(
        &self,
        req: &RouteValidationRequest<'_>,
        base: &RouteBatchBase,
        caches: &mut RouteBatchCaches,
        finalist: &'a PortfolioFinalist,
    ) -> Result<PreparedCandidate<'a, '_>, RuntimeError> {
        let mut lowering = req.lowering.clone();
        let mut context = req.simulation.clone();
        let chain = lowering.chain;

        for &(target, hash) in &base.base_pins {
            let _ = lowering.verified_codehashes.insert(target, hash);
        }
        for &recipient in &base.base_allowed_recipients {
            let _ = context.allowed_recipients.insert(recipient);
        }
        let _ = context.managed_accounts.insert(req.holder);
        lowering.max_fee_per_gas = base.max_fee_per_gas;
        lowering.max_priority_fee_per_gas = base.max_priority_fee_per_gas;
        if base.execution == ExecutionBackendKind::DirectHolderSequence {
            lowering.target = ExecutionTarget::RawCalldata;
            lowering.target_address = req.holder;
            lowering.atomicity = AtomicityRequirement::SequentialAllowed;
            context.postcondition_enforcement =
                Some(PostConditionEnforcement::AllowUnguardedDryRun);
        }

        let mut finalist_state = FinalistLoweringState {
            lowering: &mut lowering,
            context: &mut context,
            added_tracked_balances: HashSet::new(),
        };
        let leg_groups = finalist
            .trades
            .iter()
            .map(|trade| self.prepare_route_legs(req, base, caches, &mut finalist_state, trade))
            .collect::<Result<Vec<_>, _>>()?;

        for &target in &base.ordinary_targets_needing_leg_pin {
            if !lowering.verified_codehashes.contains_key(&target) {
                return Err(RuntimeError::VenueResolution(format!(
                    "ordinary call target {target} is neither in the verified contract manifest nor pre-pinned under RequireManifestForCertification"
                )));
            }
        }

        let zero_resets = BTreeSet::new();
        let plans: Vec<_> = finalist
            .trades
            .iter()
            .zip(&leg_groups)
            .map(|(trade, legs)| SwapBatchPlan {
                chain,
                holder: req.holder,
                executor: lowering.executor,
                token_in: trade.token_in,
                token_out: trade.token_out,
                total_amount_in: trade.amount_in,
                deadline: lowering.expires_at_unix_secs,
                legs,
                zero_reset_tokens: &zero_resets,
            })
            .collect();

        let ordinary_calls = lowering.calls.len();
        let sealed = if let ([plan], 0) = (plans.as_slice(), ordinary_calls) {
            match (base.execution, base.vm) {
                (ExecutionBackendKind::DirectHolderSequence, _) => {
                    lower_swap_batch_to_holder(plan, lowering, &base.policy)?
                }
                (ExecutionBackendKind::PrivateExecutorMulticall, Some(vm)) => {
                    lower_swap_batch_to_multicall(plan, vm.guard, lowering, &base.policy)?
                }
                (ExecutionBackendKind::WeirollVm, Some(vm)) => {
                    lower_swap_batch_to_weiroll(plan, vm, lowering, &base.policy)?
                }
                (ExecutionBackendKind::MakinaMachine, Some(vm)) => {
                    lower_swap_batch_to_makina(plan, vm, lowering, &base.policy)?
                }
                _ => return Err(invalid("unsupported route execution backend")),
            }
        } else {
            lower_ordered_swap_batches(
                &plans,
                base.vm,
                lowering,
                req.swap_insertion_index,
                &base.policy,
            )?
        };
        let balance_range = (base.execution == ExecutionBackendKind::DirectHolderSequence
            && ordinary_calls != 0)
            .then(|| {
                let suffix = ordinary_calls.saturating_sub(req.swap_insertion_index);
                req.swap_insertion_index..sealed.bundle.transactions.len().saturating_sub(suffix)
            });
        let simulation = self.build_simulation_request(context, sealed.execution_id);
        Ok(PreparedCandidate {
            sealed,
            simulation,
            finalist,
            balance_range,
        })
    }

    fn prepare_route_legs(
        &self,
        req: &RouteValidationRequest<'_>,
        base: &RouteBatchBase,
        caches: &mut RouteBatchCaches,
        state: &mut FinalistLoweringState<'_>,
        trade: &RoutedTrade,
    ) -> Result<Vec<SwapBatchLeg>, RuntimeError> {
        let chain = state.lowering.chain;
        let executor = state.lowering.executor;
        let same_holder_executor = req.holder == executor;
        let mut legs = Vec::with_capacity(trade.legs.len());
        for leg in &trade.legs {
            let venue_key = VenueCacheKey {
                pool_id: leg.pool_id,
                pool_address: leg.pool_address,
                protocol_tag: leg.protocol_tag,
                protocol_id: leg.protocol_id,
                token_in: leg.token_in,
                token_out: leg.token_out,
            };
            let venue = if let Some(&cached) = caches.venue_cache.get(&venue_key) {
                cached
            } else {
                let resolved =
                    self.resolve_swap_leg_venue_with(leg, &req.snapshot, chain, |_, _, _| None)?;
                let _ = caches.venue_cache.insert(venue_key, resolved);
                resolved
            };
            let venue_target = venue.target(leg.pool_address);
            let spender = venue.approval_spender(leg.pool_address);
            let unique_targets = [
                Some(leg.pool_address),
                (venue_target != leg.pool_address).then_some(venue_target),
                (spender != leg.pool_address && spender != venue_target).then_some(spender),
            ];
            for target in unique_targets.into_iter().flatten() {
                if target.is_zero() {
                    continue;
                }
                let _ = state.context.allowed_recipients.insert(target);
                let hash = verify_route_target_cached(
                    self.registry(),
                    req,
                    target,
                    base.enforcement,
                    &mut caches.pin_cache,
                )?;
                let _ = state.lowering.verified_codehashes.insert(target, hash);
            }
            let _ = state.context.allowed_spenders.insert(spender);
            for asset in [leg.token_in, leg.token_out] {
                if let AssetKind::Erc20(token) = asset.kind {
                    let hash = verify_route_target_cached(
                        self.registry(),
                        req,
                        token,
                        base.enforcement,
                        &mut caches.pin_cache,
                    )?;
                    let _ = state.lowering.verified_codehashes.insert(token, hash);
                    let holder_query = TrackedBalanceQuery {
                        account: req.holder,
                        token,
                    };
                    if !base.tracked_balances.contains(&holder_query)
                        && state.added_tracked_balances.insert(holder_query)
                    {
                        state.context.tracked_balances.push(holder_query);
                    }
                    if !same_holder_executor {
                        let executor_query = TrackedBalanceQuery {
                            account: executor,
                            token,
                        };
                        if !base.tracked_balances.contains(&executor_query)
                            && state.added_tracked_balances.insert(executor_query)
                        {
                            state.context.tracked_balances.push(executor_query);
                        }
                    }
                }
            }
            legs.push(SwapBatchLeg {
                pool_address: leg.pool_address,
                token_in: leg.token_in,
                token_out: leg.token_out,
                amount_in: leg.amount_in,
                min_amount_out: leg.min_amount_out,
                venue,
            });
        }
        Ok(legs)
    }

    async fn discover_route_pairs(
        &self,
        snapshot: &mut Arc<PoolSnapshot>,
        rpc: &ErpcClient,
        header: &SnapshotHeader,
        route: &RouteRequest,
    ) -> Result<(), RuntimeError> {
        let mut seen = BTreeSet::new();
        let mut pairs = Vec::new();
        for demand in &route.demands {
            if let (Some(src), Some(dst)) = (
                erc20_asset_addr(demand.token_in),
                erc20_asset_addr(demand.token_out),
            ) && seen.insert((src.min(dst), src.max(dst)))
            {
                pairs.push((src, dst));
            }
        }
        if pairs.is_empty() {
            return Ok(());
        }
        let reports = if let &[(src, dst)] = pairs.as_slice() {
            let request = PairDiscoveryRequest::new(header.chain, src, dst);
            let report = Box::pin(discover_pools_for_pair(
                rpc,
                header,
                self.registry(),
                self.indexer_store(),
                &request,
            ))
            .await?;
            vec![report]
        } else {
            let futures = hpm_indexer::pool_discovery::route_pair_discoveries(
                rpc,
                header,
                self.registry(),
                self.indexer_store(),
                pairs,
            );
            try_join_all_pinned(futures).await?
        };
        if let Some(merged_report) = merge_pair_discovery_reports(snapshot, header, reports)? {
            Box::pin(hpm_indexer::hydrate_discovered_route_pools(
                rpc,
                header,
                self.registry(),
                self.indexer_store(),
                Arc::make_mut(snapshot),
                merged_report,
            ))
            .await?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct VenueCacheKey {
    pool_id: PoolId,
    pool_address: Address,
    protocol_tag: PoolKindTag,
    protocol_id: ProtocolId,
    token_in: AssetId,
    token_out: AssetId,
}

enum PinCheckOutcome {
    Verified(B256),
    Failed(Arc<str>),
}

#[derive(Default)]
struct RouteBatchCaches {
    venue_cache: HashMap<VenueCacheKey, SwapVenueEncoding>,
    pin_cache: HashMap<Address, PinCheckOutcome>,
}

struct RouteBatchBase {
    policy: LoweringPolicy,
    execution: ExecutionBackendKind,
    vm: Option<SwapVmConfig>,
    enforcement: RegistryEnforcement,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    base_pins: Vec<(Address, B256)>,
    base_allowed_recipients: Vec<Address>,
    ordinary_targets_needing_leg_pin: Vec<Address>,
    tracked_balances: HashSet<TrackedBalanceQuery>,
}

struct FinalistLoweringState<'a> {
    lowering: &'a mut LoweringRequest,
    context: &'a mut SimulationContextInput,
    added_tracked_balances: HashSet<TrackedBalanceQuery>,
}

fn push_unique_addr(list: &mut Vec<Address>, addr: Address) {
    if !list.contains(&addr) {
        list.push(addr);
    }
}

/// Maximum concurrent pair-discovery futures polled simultaneously by [`try_join_all_pinned`].
const MAX_CONCURRENT_PAIR_DISCOVERIES: usize = 8;

async fn try_join_all_pinned<F, T, E>(futures: impl IntoIterator<Item = F>) -> Result<Vec<T>, E>
where
    F: Future<Output = Result<T, E>>,
{
    let mut queued = futures.into_iter().enumerate();
    let (lower_hint, _) = queued.size_hint();
    let mut active: Vec<(usize, Pin<Box<F>>)> =
        Vec::with_capacity(MAX_CONCURRENT_PAIR_DISCOVERIES.min(lower_hint.max(1)));
    let mut results: Vec<Option<T>> = Vec::with_capacity(lower_hint);

    while active.len() < MAX_CONCURRENT_PAIR_DISCOVERIES {
        let Some((idx, fut)) = queued.next() else {
            break;
        };
        if results.len() <= idx {
            results.resize_with(idx.saturating_add(1), || None);
        }
        active.push((idx, Box::pin(fut)));
    }

    poll_fn(|cx| {
        let mut cursor = 0;
        while cursor < active.len() {
            let poll_res = match active.get_mut(cursor) {
                Some((_, fut)) => fut.as_mut().poll(cx),
                None => break,
            };
            match poll_res {
                Poll::Pending => {
                    cursor = cursor.saturating_add(1);
                }
                Poll::Ready(Ok(value)) => {
                    let (idx, _) = active.swap_remove(cursor);
                    if let Some(slot) = results.get_mut(idx) {
                        *slot = Some(value);
                    }
                    if let Some((next_idx, next_fut)) = queued.next() {
                        if results.len() <= next_idx {
                            results.resize_with(next_idx.saturating_add(1), || None);
                        }
                        active.push((next_idx, Box::pin(next_fut)));
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        if active.is_empty() {
            let collected = results.iter_mut().filter_map(Option::take).collect();
            Poll::Ready(Ok(collected))
        } else {
            Poll::Pending
        }
    })
    .await
}

pub(super) fn snapshot_needs_candidate_hydration(
    snapshot: &PoolSnapshot,
    candidate_pool_ids: &[PoolId],
    tick_window_words: u16,
    bin_window: u16,
) -> bool {
    for &pid in candidate_pool_ids {
        let Some(loc) = snapshot.csr.locator(pid) else {
            continue;
        };
        let Ok(row) = usize::try_from(loc.row_index) else {
            continue;
        };
        match loc.protocol_tag {
            PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4 => {
                if tick_window_words == 0 {
                    continue;
                }
                let table = match loc.protocol_tag {
                    PoolKindTag::UniV3 => &snapshot.uni_v3,
                    PoolKindTag::AeroCl => &snapshot.aero_cl,
                    _ => &snapshot.uni_v4.clmm,
                };
                let flavor = table.flavor_at(row);
                if flavor == Some(ClmmFlavor::AmbientL)
                    || (flavor == Some(ClmmFlavor::EkuboQ128) && !snapshot.needs_route_pages(pid))
                {
                    continue;
                }
                let already_hydrated = table
                    .hydrated_word_bounds
                    .get(row)
                    .and_then(|coverage| coverage.bounds())
                    .zip(table.tick.get(row).zip(table.tick_spacing.get(row)))
                    .is_some_and(|((first, last), (&tick, &spacing))| {
                        if spacing <= 0 {
                            return false;
                        }
                        let word = tick.div_euclid(spacing) >> 8;
                        let window = i32::from(tick_window_words);
                        first <= word.saturating_sub(window) && last >= word.saturating_add(window)
                    });
                if already_hydrated {
                    continue;
                }
                if table.tick_spacing.get(row).is_some_and(|&ts| ts > 0) {
                    return true;
                }
            }
            PoolKindTag::DiscreteBin if bin_window > 0 && snapshot.needs_route_pages(pid) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

const SEED_INDEX_MIN_QUERIES: usize = 8;
const SEED_INDEX_MIN_COLUMN_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedLookupMode {
    Linear,
    LazyHash,
}

struct LazyColumnSet<K: Eq + std::hash::Hash + Copy> {
    set: Option<HashSet<K>>,
}

impl<K: Eq + std::hash::Hash + Copy> Default for LazyColumnSet<K> {
    fn default() -> Self {
        Self { set: None }
    }
}

impl<K: Eq + std::hash::Hash + Copy> LazyColumnSet<K> {
    #[cfg(test)]
    fn clear(&mut self) {
        self.set = None;
    }

    fn contains_slice(&mut self, mode: SeedLookupMode, col: &[K], needle: K) -> bool {
        if mode == SeedLookupMode::Linear || col.len() < SEED_INDEX_MIN_COLUMN_LEN {
            return col.contains(&needle);
        }
        let set = self.set.get_or_insert_with(|| {
            let mut s = HashSet::with_capacity(col.len());
            for &item in col {
                s.insert(item);
            }
            s
        });
        set.contains(&needle)
    }
}

/// Lazy per-column membership index shared across pair-discovery reports in
/// [`HpmRuntime::discover_route_pairs`] to eliminate repeated `O(R * M)` column scans and
/// repeated `UniV4` `PoolKey` hashing while remaining zero-allocation on tiny snapshots.
struct SnapshotSeedIndex {
    mode: SeedLookupMode,
    uni_v2: LazyColumnSet<AddressBytes>,
    aero_v2: LazyColumnSet<AddressBytes>,
    uni_v3: LazyColumnSet<AddressBytes>,
    uni_v3_pool_key_id: LazyColumnSet<B256Bytes>,
    aero_cl: LazyColumnSet<AddressBytes>,
    uni_v4_ids: Option<HashSet<B256>>,
    curve_ng: LazyColumnSet<AddressBytes>,
    balancer: LazyColumnSet<AddressBytes>,
    pendle: LazyColumnSet<AddressBytes>,
    erc4626: LazyColumnSet<AddressBytes>,
    convex_booster: Option<HashSet<(AddressBytes, u32)>>,
    curve_crypto: LazyColumnSet<AddressBytes>,
    gyro: LazyColumnSet<AddressBytes>,
    discrete_bin: LazyColumnSet<AddressBytes>,
    discrete_bin_pool_key_id: LazyColumnSet<B256Bytes>,
    proactive_pmm: LazyColumnSet<AddressBytes>,
    shifted_cp: LazyColumnSet<AddressBytes>,
}

impl SnapshotSeedIndex {
    fn with_query_hint(query_count: usize) -> Self {
        let mode = if query_count >= SEED_INDEX_MIN_QUERIES {
            SeedLookupMode::LazyHash
        } else {
            SeedLookupMode::Linear
        };
        Self::with_mode(mode)
    }

    fn with_mode(mode: SeedLookupMode) -> Self {
        Self {
            mode,
            uni_v2: LazyColumnSet::default(),
            aero_v2: LazyColumnSet::default(),
            uni_v3: LazyColumnSet::default(),
            uni_v3_pool_key_id: LazyColumnSet::default(),
            aero_cl: LazyColumnSet::default(),
            uni_v4_ids: None,
            curve_ng: LazyColumnSet::default(),
            balancer: LazyColumnSet::default(),
            pendle: LazyColumnSet::default(),
            erc4626: LazyColumnSet::default(),
            convex_booster: None,
            curve_crypto: LazyColumnSet::default(),
            gyro: LazyColumnSet::default(),
            discrete_bin: LazyColumnSet::default(),
            discrete_bin_pool_key_id: LazyColumnSet::default(),
            proactive_pmm: LazyColumnSet::default(),
            shifted_cp: LazyColumnSet::default(),
        }
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.uni_v2.clear();
        self.aero_v2.clear();
        self.uni_v3.clear();
        self.uni_v3_pool_key_id.clear();
        self.aero_cl.clear();
        self.uni_v4_ids = None;
        self.curve_ng.clear();
        self.balancer.clear();
        self.pendle.clear();
        self.erc4626.clear();
        self.convex_booster = None;
        self.curve_crypto.clear();
        self.gyro.clear();
        self.discrete_bin.clear();
        self.discrete_bin_pool_key_id.clear();
        self.proactive_pmm.clear();
        self.shifted_cp.clear();
    }

    fn contains_convex_booster(
        &mut self,
        working: &PoolSnapshot,
        booster: Address,
        pid: u32,
    ) -> bool {
        let addrs = &working.erc4626.vault_addresses;
        let pids = &working.erc4626.booster_pid;
        let pair_len = addrs.len().min(pids.len());
        let needle = (AddressBytes::from(booster), pid);
        if self.mode == SeedLookupMode::Linear || pair_len < SEED_INDEX_MIN_COLUMN_LEN {
            return addrs
                .iter()
                .zip(pids)
                .any(|(&address, &id)| address == needle.0 && id == needle.1);
        }
        let set = self.convex_booster.get_or_insert_with(|| {
            let mut s = HashSet::with_capacity(pair_len);
            for (&address, &id) in addrs.iter().zip(pids) {
                s.insert((address, id));
            }
            s
        });
        set.contains(&needle)
    }

    fn contains_univ4(
        &mut self,
        working: &PoolSnapshot,
        target: B256,
    ) -> Result<bool, IndexerError> {
        let keys = &working.uni_v4.pool_keys;
        if self.mode == SeedLookupMode::Linear || keys.len() < SEED_INDEX_MIN_COLUMN_LEN {
            for key in keys {
                if compute_univ4_pool_id(key)? == target {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if let Some(ids) = self.uni_v4_ids.as_ref() {
            return Ok(ids.contains(&target));
        }
        let mut ids = HashSet::with_capacity(keys.len());
        for key in keys {
            ids.insert(compute_univ4_pool_id(key)?);
        }
        let found = ids.contains(&target);
        self.uni_v4_ids = Some(ids);
        Ok(found)
    }

    fn is_seed_indexed(
        &mut self,
        working: &PoolSnapshot,
        seed: &PoolSeed,
    ) -> Result<bool, IndexerError> {
        let m = self.mode;
        let found = match seed {
            PoolSeed::ConvexBooster { booster, pid, .. } => {
                self.contains_convex_booster(working, *booster, *pid)
            }
            PoolSeed::WooFi { .. } => false,
            PoolSeed::Ambient { .. }
            | PoolSeed::Ekubo { .. }
            | PoolSeed::PancakeInfinityCl { .. }
            | PoolSeed::PancakeInfinityBin { .. } => {
                if let PoolFeeCapKey::UniV4PoolId(id) = seed.fee_cap_key()? {
                    let k = B256Bytes::from(id);
                    if matches!(seed, PoolSeed::PancakeInfinityBin { .. }) {
                        self.discrete_bin_pool_key_id.contains_slice(
                            m,
                            &working.discrete_bin.pool_key_id,
                            k,
                        )
                    } else {
                        self.uni_v3_pool_key_id
                            .contains_slice(m, &working.uni_v3.pool_key_id, k)
                    }
                } else {
                    false
                }
            }
            PoolSeed::UniV2 { address, .. } => {
                self.uni_v2
                    .contains_slice(m, &working.uni_v2.addresses, (*address).into())
            }
            PoolSeed::AeroV2 { address, .. } => {
                self.aero_v2
                    .contains_slice(m, &working.aero_v2.addresses, (*address).into())
            }
            PoolSeed::UniV3 { address, .. } => {
                self.uni_v3
                    .contains_slice(m, &working.uni_v3.addresses, (*address).into())
            }
            PoolSeed::AeroCl { address, .. } => {
                self.aero_cl
                    .contains_slice(m, &working.aero_cl.addresses, (*address).into())
            }
            PoolSeed::UniV4 { pool_key, .. } => {
                let target = compute_univ4_pool_id(pool_key)?;
                self.contains_univ4(working, target)?
            }
            PoolSeed::CurveNg { address, .. } => {
                self.curve_ng
                    .contains_slice(m, &working.curve_ng.addresses, (*address).into())
            }
            PoolSeed::Balancer { address, .. } | PoolSeed::CowBPool { address, .. } => self
                .balancer
                .contains_slice(m, &working.balancer.addresses, (*address).into()),
            PoolSeed::Pendle { market, .. } => {
                self.pendle
                    .contains_slice(m, &working.pendle.addresses, (*market).into())
            }
            PoolSeed::Erc4626 { vault, .. } => {
                self.erc4626
                    .contains_slice(m, &working.erc4626.vault_addresses, (*vault).into())
            }
            PoolSeed::CurveCrypto { address, .. } => self.curve_crypto.contains_slice(
                m,
                &working.curve_crypto.addresses,
                (*address).into(),
            ),
            PoolSeed::GyroElliptic { address, .. } => {
                self.gyro
                    .contains_slice(m, &working.gyro.addresses, (*address).into())
            }
            PoolSeed::DiscreteBin { address, .. } => self.discrete_bin.contains_slice(
                m,
                &working.discrete_bin.addresses,
                (*address).into(),
            ),
            PoolSeed::ProactivePmm { address, .. } => self.proactive_pmm.contains_slice(
                m,
                &working.proactive_pmm.addresses,
                (*address).into(),
            ),
            PoolSeed::ShiftedCp { address, .. } => {
                self.shifted_cp
                    .contains_slice(m, &working.shifted_cp.addresses, (*address).into())
            }
        };
        Ok(found)
    }
}

#[cfg(test)]
fn report_has_unindexed_pools_with_index(
    snapshot: &PoolSnapshot,
    report: &PoolDiscoveryReport,
    seed_index: &mut SnapshotSeedIndex,
) -> Result<bool, RuntimeError> {
    if report.pools.is_empty() {
        return Ok(false);
    }
    for seed in &report.pools {
        if !seed_index.is_seed_indexed(snapshot, seed)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
fn report_has_unindexed_pools(
    snapshot: &PoolSnapshot,
    report: &PoolDiscoveryReport,
) -> Result<bool, RuntimeError> {
    let mut seed_index = SnapshotSeedIndex::with_query_hint(report.pools.len());
    report_has_unindexed_pools_with_index(snapshot, report, &mut seed_index)
}

/// Merges and deduplicates unindexed pool seeds, tokens, fee caps, venue metadata, and scan
/// counters across all pair discovery reports so `discover_route_pairs` executes ONE hydration
/// pass and ONE `PoolGraphCsr::build` rebuild instead of `M` sequential passes, using
/// [`SnapshotSeedIndex`] for lazy `O(1)` membership filtering across large snapshots.
fn merge_pair_discovery_reports(
    snapshot: &PoolSnapshot,
    header: &SnapshotHeader,
    reports: Vec<PoolDiscoveryReport>,
) -> Result<Option<PoolDiscoveryReport>, RuntimeError> {
    let expected_chain = header.chain;
    let expected_block = header.block_number;
    if snapshot.header.chain_id != expected_chain.chain_id().0
        || snapshot.header.block_number != expected_block
        || snapshot.header.block_hash.to_b256() != header.block_hash
    {
        return Err(RuntimeError::Indexer(IndexerError::InvalidInput(
            Cow::Borrowed("pair discovery and snapshot must be pinned to the same block"),
        )));
    }
    for report in &reports {
        if report.chain != expected_chain || report.scanned_to_block != expected_block {
            return Err(RuntimeError::Indexer(IndexerError::InvalidInput(
                Cow::Borrowed("pair discovery and snapshot must be pinned to the same block"),
            )));
        }
    }

    let total_seeds: usize = reports.iter().map(|r| r.pools.len()).sum();
    let mut seed_index = SnapshotSeedIndex::with_query_hint(total_seeds);
    let mut seen_pools: HashSet<(PoolKindTag, PoolFeeCapKey)> = HashSet::new();
    let mut seen_tokens: HashSet<Address> = HashSet::new();

    let mut merged_pools: Vec<PoolSeed> = Vec::new();
    let mut merged_tokens: Vec<hpm_indexer::TokenSeed> = Vec::new();
    let mut merged_fee_caps: BTreeMap<Address, u32> = BTreeMap::new();
    let mut merged_venue_meta: BTreeMap<Address, hpm_pool_state::PoolVenueMeta> = BTreeMap::new();
    let mut factories_scanned: usize = 0;
    let mut factories_resumed: usize = 0;
    let mut cached_pools_loaded: usize = 0;
    let mut newly_discovered_pools: usize = 0;

    for report in reports {
        factories_scanned = factories_scanned.saturating_add(report.factories_scanned);
        factories_resumed = factories_resumed.saturating_add(report.factories_resumed);
        cached_pools_loaded = cached_pools_loaded.saturating_add(report.cached_pools_loaded);
        newly_discovered_pools =
            newly_discovered_pools.saturating_add(report.newly_discovered_pools);

        let mut report_had_unindexed = false;
        for seed in report.pools {
            if seed_index.is_seed_indexed(snapshot, &seed)? {
                continue;
            }
            report_had_unindexed = true;
            let dedup_key = (seed.kind_tag(), seed.fee_cap_key()?);
            if seen_pools.insert(dedup_key) {
                merged_pools.push(seed);
            }
        }

        if report_had_unindexed {
            for token in report.tokens {
                if seen_tokens.insert(token.address) {
                    merged_tokens.push(token);
                }
            }
            for (addr, cap) in report.fee_caps {
                let _ = merged_fee_caps.entry(addr).or_insert(cap);
            }
            for (addr, meta) in report.venue_meta {
                let _ = merged_venue_meta.entry(addr).or_insert(meta);
            }
        }
    }

    if merged_pools.is_empty() {
        return Ok(None);
    }

    Ok(Some(PoolDiscoveryReport {
        chain: header.chain,
        scanned_to_block: header.block_number,
        factories_scanned,
        factories_resumed,
        cached_pools_loaded,
        newly_discovered_pools,
        tokens: merged_tokens,
        pools: merged_pools,
        fee_caps: merged_fee_caps,
        venue_meta: merged_venue_meta,
    }))
}

struct PreparedCandidate<'a, 'r> {
    sealed: SealedBundle,
    simulation: SimulationRequest<'r>,
    finalist: &'a PortfolioFinalist,
    balance_range: Option<Range<usize>>,
}

const fn invalid(message: &'static str) -> RuntimeError {
    RuntimeError::InvalidRequest(Cow::Borrowed(message))
}

#[expect(
    clippy::suspicious_operation_groupings,
    reason = "binds RPC base fee to the header's differently named field"
)]
fn validate_pins(req: &RouteValidationRequest<'_>) -> Result<(), RuntimeError> {
    if req.swap_insertion_index > req.lowering.calls.len() {
        return Err(invalid("routed swaps fall outside the ordered call list"));
    }
    let header = req.simulation.header;
    let quote = req.gas_quote;
    let pool = &req.snapshot.header;
    if quote.chain != header.chain
        || quote.block_number != header.block_number
        || quote.block_hash != header.block_hash
        || quote.base_fee_wei != header.base_fee_per_gas
        || pool.chain_id != header.chain.chain_id().0
        || pool.block_number != header.block_number
        || pool.block_hash.to_b256() != header.block_hash
        || req.lowering.chain != header.chain
        || req.lowering.block_ref != header.to_block_ref()
        || req.route.snapshot_block != header.to_block_ref()
        || req.backend.pinned_header().is_none_or(|pin| *pin != header)
        || !matches!(
            (quote.chain, quote.da_model),
            (Chain::EthereumMainnet, RollupDaModel::None)
                | (Chain::Optimism | Chain::Base, RollupDaModel::OpStack { .. })
                | (Chain::ArbitrumOne, RollupDaModel::ArbitrumNitro { .. })
        )
    {
        return Err(invalid(
            "route, snapshot, gas quote, lowering and simulation require the same block pin",
        ));
    }
    Ok(())
}

fn execution_backend(
    target: ExecutionTarget,
    holder: Address,
    executor: Address,
) -> ExecutionBackendKind {
    match target {
        ExecutionTarget::RawCalldata => ExecutionBackendKind::DirectHolderSequence,
        ExecutionTarget::Multicall3 if holder == executor => {
            ExecutionBackendKind::DirectHolderSequence
        }
        ExecutionTarget::Multicall3 => ExecutionBackendKind::PrivateExecutorMulticall,
        ExecutionTarget::Weiroll => ExecutionBackendKind::WeirollVm,
        ExecutionTarget::Makina { .. } => ExecutionBackendKind::MakinaMachine,
    }
}

const fn routing_da(model: RollupDaModel) -> (RoutingDaModel, Option<u128>) {
    match model {
        RollupDaModel::None => (RoutingDaModel::None, None),
        RollupDaModel::OpStack {
            l1_base_fee_wei,
            blob_base_fee_wei,
            base_fee_scalar,
            blob_fee_scalar,
            is_fjord,
            operator_fee_scalar,
            operator_fee_constant,
        } => (
            RoutingDaModel::OpStack {
                l1_base_fee_wei,
                blob_base_fee_wei,
                base_fee_scalar,
                blob_fee_scalar,
                is_fjord,
                operator_fee_scalar,
                operator_fee_constant,
            },
            Some(l1_base_fee_wei),
        ),
        RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei,
            per_l1_calldata_byte_wei,
            l2_base_fee_wei,
            ..
        } => (
            RoutingDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei,
                per_l1_calldata_byte_wei,
                l2_base_fee_wei,
            },
            Some(l1_base_fee_estimate_wei),
        ),
    }
}

fn single_trade(finalist: &PortfolioFinalist) -> Option<&RoutedTrade> {
    let [trade] = finalist.trades.as_slice() else {
        return None;
    };
    Some(trade)
}

fn verify_route_target_cached(
    registry: &ContractRegistry,
    req: &RouteValidationRequest<'_>,
    target: Address,
    enforcement: RegistryEnforcement,
    pin_cache: &mut HashMap<Address, PinCheckOutcome>,
) -> Result<B256, RuntimeError> {
    if let Some(cached) = pin_cache.get(&target) {
        return match cached {
            PinCheckOutcome::Verified(hash) => Ok(*hash),
            PinCheckOutcome::Failed(message) => {
                Err(RuntimeError::VenueResolution(String::from(&**message)))
            }
        };
    }
    let Some(hash) = req.backend.runtime_codehash(target)? else {
        let message = format!("route target {target} has no deployed code at the pinned block");
        let _ = pin_cache.insert(target, PinCheckOutcome::Failed(Arc::from(message.as_str())));
        return Err(RuntimeError::VenueResolution(message));
    };
    if enforcement == RegistryEnforcement::RequireManifestForCertification
        && let Some(entry) = registry.get_by_address(req.lowering.chain.chain_id(), target)
        && entry.codehash != hash
    {
        let message = format!(
            "route target {target} ('{}') live codehash {hash:#x} disagrees with manifest codehash {:#x}",
            entry.id, entry.codehash
        );
        let _ = pin_cache.insert(target, PinCheckOutcome::Failed(Arc::from(message.as_str())));
        return Err(RuntimeError::VenueResolution(message));
    }
    if req
        .lowering
        .verified_codehashes
        .get(&target)
        .is_some_and(|&expected| expected != hash)
    {
        let message = format!("route target {target} disagrees with its code pin");
        let _ = pin_cache.insert(target, PinCheckOutcome::Failed(Arc::from(message.as_str())));
        return Err(RuntimeError::VenueResolution(message));
    }
    let _ = pin_cache.insert(target, PinCheckOutcome::Verified(hash));
    Ok(hash)
}

fn terminal_record(finalist: &PortfolioFinalist) -> CandidateValidation {
    let trade = single_trade(finalist);
    CandidateValidation {
        candidate_id: finalist.candidate_id,
        analytical_rank: finalist.rank,
        execution_id: None,
        status: CandidateValidationStatus::LoweringRefused,
        quoted_in: trade.map_or(U256::ZERO, |t| t.amount_in),
        quoted_out: trade.map_or(U256::ZERO, |t| t.amount_out),
        observed_in: None,
        observed_out: None,
        gas_used: None,
        execution_fee_wei: U256::ZERO,
        da_fee_wei: U256::ZERO,
        operator_fee_wei: U256::ZERO,
        total_fee_in_score_units: U256::ZERO,
        signed_score: I256::ZERO,
        failure_detail: None,
    }
}

fn native_fee(raw: &str) -> Result<U256, RuntimeError> {
    U256::from_str_radix(raw, 10).map_err(|_| invalid("invalid measured gas fee"))
}

fn fee_in_asset(snapshot: &PoolSnapshot, fee: U256, asset: AssetId) -> Result<U256, RuntimeError> {
    fee_in_asset_with(snapshot, fee, asset, |wei, token| {
        convert_wei_fee_to_token_units_ceil(snapshot, wei, token)
    })
}

fn fee_in_asset_with(
    snapshot: &PoolSnapshot,
    fee: U256,
    asset: AssetId,
    convert: impl FnOnce(U256, hpm_pool_state::TokenId) -> Result<U256, hpm_routing::RoutingError>,
) -> Result<U256, RuntimeError> {
    let Some(addr) = erc20_asset_addr(asset) else {
        return Ok(fee);
    };
    let token = snapshot
        .token_id(addr)
        .ok_or_else(|| invalid("fee score asset is missing from the pinned snapshot"))?;
    Ok(convert(fee, token)?)
}

type CandidateFailure = (CandidateValidationStatus, String);

fn measure_candidate(
    result: &mut CandidateValidation,
    trades: &[Arc<RoutedTrade>],
    snapshot: &PoolSnapshot,
    route: &RouteRequest,
    prices: &BTreeMap<AssetId, hpm_sim::AssetBasePrice>,
    holder: Address,
    simulation: &SimulationOutput,
) -> Result<(), CandidateFailure> {
    use CandidateValidationStatus::{Reverted, SimulationError};
    let report = &simulation.report;
    let gas = &report.gas_breakdown;
    result.gas_used = Some(gas.tx_gas_used);
    result.execution_fee_wei =
        native_fee(&gas.execution_fee_wei).map_err(|e| (SimulationError, e.to_string()))?;
    result.da_fee_wei =
        native_fee(&gas.l1_data_fee_wei).map_err(|e| (SimulationError, e.to_string()))?;
    result.operator_fee_wei =
        native_fee(&gas.operator_fee_wei).map_err(|e| (SimulationError, e.to_string()))?;
    if !report.success {
        return Err((
            Reverted,
            report.revert_reason.as_ref().map_or_else(
                || String::from("candidate failed in REVM"),
                |revert| revert.reason.clone(),
            ),
        ));
    }
    let route_deltas = simulation
        .tx_range_token_deltas
        .as_deref()
        .unwrap_or(&report.token_deltas);
    let delta_index = HolderDeltaIndex::for_holder(route_deltas, holder);
    let score_asset = if let [trade] = trades {
        measure_single_trade(result, trade, route, &delta_index)?
    } else {
        measure_portfolio(result, trades, route, prices, &delta_index)?;
        route.base_currency
    };
    verify_pool_frames(
        snapshot,
        trades.iter().flat_map(|trade| &trade.legs),
        &simulation.call_frames,
    )?;
    if report
        .certificate
        .as_ref()
        .is_none_or(|cert| result.execution_id != Some(ExecutionId(cert.execution_id)))
    {
        return Err((
            SimulationError,
            report
                .risk_alerts
                .iter()
                .find(|alert| alert.blocks_approval)
                .map_or_else(
                    || {
                        String::from(
                            "candidate lacks a valid simulation certificate for its execution ID",
                        )
                    },
                    |alert| alert.summary.clone(),
                ),
        ));
    }
    result.total_fee_in_score_units = native_fee(&gas.total_native_fee_wei)
        .and_then(|fee| fee_in_asset(snapshot, fee, score_asset))
        .map_err(|e| (SimulationError, e.to_string()))?;
    Ok(())
}

fn measure_single_trade(
    result: &mut CandidateValidation,
    trade: &RoutedTrade,
    route: &RouteRequest,
    deltas: &HolderDeltaIndex<'_>,
) -> Result<AssetId, CandidateFailure> {
    use CandidateValidationStatus::{FloorMissed, SimulationError};
    let observed_in = deltas.balance_magnitude(trade.token_in, BalanceDirection::Debit)?;
    let observed_out = deltas.balance_magnitude(trade.token_out, BalanceDirection::Credit)?;
    result.observed_in = Some(observed_in);
    result.observed_out = Some(observed_out);

    let score_asset = match trade.kind {
        SwapDemandKind::SpendBucket => {
            if observed_in != trade.amount_in {
                return Err((
                    FloorMissed,
                    format!(
                        "spent {observed_in} instead of exact input {}",
                        trade.amount_in
                    ),
                ));
            }
            trade.token_out
        }
        SwapDemandKind::CoverDeficit { amount_out } => {
            let ceiling = route
                .demands
                .iter()
                .filter(|demand| {
                    demand.token_in == trade.token_in && demand.token_out == trade.token_out
                })
                .try_fold(U256::ZERO, |sum, demand| sum.checked_add(demand.amount_in))
                .ok_or_else(|| {
                    (
                        SimulationError,
                        String::from("exact-output input ceiling overflow"),
                    )
                })?;
            if observed_in > ceiling || observed_out < amount_out {
                return Err((
                    FloorMissed,
                    format!(
                        "observed input {observed_in} and output {observed_out} violate ceiling {ceiling} or target {amount_out}"
                    ),
                ));
            }
            trade.token_in
        }
    };
    if observed_out < trade.min_amount_out {
        return Err((
            FloorMissed,
            format!(
                "observed output {observed_out} is below {}",
                trade.min_amount_out
            ),
        ));
    }
    Ok(score_asset)
}

#[derive(Default)]
struct SpendBounds {
    exact_input: U256,
    ceiling: U256,
}

fn measure_portfolio(
    result: &mut CandidateValidation,
    trades: &[Arc<RoutedTrade>],
    route: &RouteRequest,
    prices: &BTreeMap<AssetId, hpm_sim::AssetBasePrice>,
    deltas: &HolderDeltaIndex<'_>,
) -> Result<(), CandidateFailure> {
    use CandidateValidationStatus::{FloorMissed, SimulationError};
    let mut inputs = BTreeMap::<AssetId, SpendBounds>::new();
    let mut outputs = BTreeMap::<AssetId, U256>::new();
    let mut exact_out_targets = BTreeMap::<AssetId, U256>::new();
    for trade in trades {
        let input = inputs.entry(trade.token_in).or_default();
        input.ceiling = measured_add(input.ceiling, trade.amount_in)?;
        let minimum = match trade.kind {
            SwapDemandKind::SpendBucket => {
                input.exact_input = measured_add(input.exact_input, trade.amount_in)?;
                trade.min_amount_out
            }
            SwapDemandKind::CoverDeficit { amount_out } => {
                let bought = exact_out_targets.entry(trade.token_out).or_default();
                *bought = measured_add(*bought, amount_out)?;
                trade.min_amount_out.max(amount_out)
            }
        };
        let floor = outputs.entry(trade.token_out).or_default();
        *floor = measured_add(*floor, minimum)?;
    }
    let mut observed_spend = U256::ZERO;
    let mut released_budget = U256::ZERO;
    let mut requested_budget = BTreeMap::<AssetId, U256>::new();
    for demand in &route.demands {
        let ceiling = requested_budget.entry(demand.token_in).or_default();
        *ceiling = measured_add(*ceiling, demand.amount_in)?;
    }
    for (asset, bounds) in inputs {
        if outputs.contains_key(&asset) {
            return Err((
                SimulationError,
                format!("cannot attribute overlapping input and output balances for {asset}"),
            ));
        }
        let measured = deltas.balance_magnitude(asset, BalanceDirection::Debit)?;
        let ceiling = requested_budget.get(&asset).copied().unwrap_or_default();
        if measured < bounds.exact_input || measured > bounds.ceiling || measured > ceiling {
            return Err((
                FloorMissed,
                format!("observed portfolio spend {measured} violates {asset} bounds"),
            ));
        }
        observed_spend = measured_add(
            observed_spend,
            priced_amount(prices, route, asset, measured)?,
        )?;
        if !bounds.exact_input.is_zero() && bounds.ceiling == bounds.exact_input {
            continue;
        }
        released_budget = measured_add(
            released_budget,
            priced_amount(prices, route, asset, ceiling.saturating_sub(measured))?,
        )?;
    }
    let mut observed_output = U256::ZERO;
    let mut discretionary_output = U256::ZERO;
    for (asset, floor) in outputs {
        let measured = deltas.balance_magnitude(asset, BalanceDirection::Credit)?;
        if measured < floor {
            return Err((
                FloorMissed,
                format!("observed portfolio output {measured} is below {asset} floor {floor}"),
            ));
        }
        let required = exact_out_targets.get(&asset).copied().unwrap_or_default();
        observed_output = measured_add(
            observed_output,
            priced_amount(prices, route, asset, measured)?,
        )?;
        discretionary_output = measured_add(
            discretionary_output,
            priced_amount(prices, route, asset, measured.saturating_sub(required))?,
        )?;
    }
    result.observed_in = Some(observed_spend);
    result.observed_out = Some(
        if route
            .demands
            .iter()
            .any(|d| d.kind == SwapDemandKind::SpendBucket)
        {
            measured_add(discretionary_output, released_budget)?
        } else {
            observed_output
        },
    );
    Ok(())
}

fn measured_add(lhs: U256, rhs: U256) -> Result<U256, CandidateFailure> {
    lhs.checked_add(rhs).ok_or_else(|| {
        (
            CandidateValidationStatus::SimulationError,
            String::from("measured portfolio total overflow"),
        )
    })
}

fn priced_amount(
    prices: &BTreeMap<AssetId, hpm_sim::AssetBasePrice>,
    route: &RouteRequest,
    asset: AssetId,
    amount: U256,
) -> Result<U256, CandidateFailure> {
    if asset == route.base_currency || amount.is_zero() {
        return Ok(amount);
    }
    prices
        .get(&asset)
        .ok_or_else(|| {
            (
                CandidateValidationStatus::SimulationError,
                format!("{asset} lacks a pinned portfolio price"),
            )
        })?
        .convert(amount, hpm_kernel::Rounding::Down)
        .map_err(|e| (CandidateValidationStatus::SimulationError, e.to_string()))
}

#[derive(Clone, Copy)]
enum BalanceDirection {
    Debit,
    Credit,
}

struct HolderDeltaIndex<'a> {
    by_asset: HashMap<AssetId, &'a str>,
}

impl<'a> HolderDeltaIndex<'a> {
    fn for_holder(deltas: &'a [TokenDeltaDto], holder: Address) -> Self {
        let mut by_asset = HashMap::new();
        for delta in deltas {
            if delta.account == holder {
                let _ = by_asset
                    .entry(delta.asset)
                    .or_insert(delta.delta_raw_signed.as_str());
            }
        }
        Self { by_asset }
    }

    fn balance_magnitude(
        &self,
        asset: AssetId,
        direction: BalanceDirection,
    ) -> Result<U256, CandidateFailure> {
        let raw = self.by_asset.get(&asset).copied().unwrap_or("0");
        let (negative, magnitude) = raw.strip_prefix('-').map_or((false, raw), |s| (true, s));
        let amount = U256::from_str_radix(magnitude, 10).map_err(|_| {
            (
                CandidateValidationStatus::SimulationError,
                String::from("invalid observed balance delta"),
            )
        })?;
        Ok(
            if matches!(direction, BalanceDirection::Debit) == negative {
                amount
            } else {
                U256::ZERO
            },
        )
    }
}

fn verify_pool_frames<'a>(
    snapshot: &PoolSnapshot,
    legs: impl IntoIterator<Item = &'a SwapLeg>,
    frames: &[hpm_sim::CallFrame],
) -> Result<(), CandidateFailure> {
    let mut frames_by_target: HashMap<Address, Vec<usize>> = HashMap::new();
    for (index, frame) in frames.iter().enumerate() {
        if frame.committed
            && frame.succeeded
            && matches!(
                frame.kind,
                hpm_sim::CallFrameKind::Call | hpm_sim::CallFrameKind::DelegateCall
            )
        {
            frames_by_target
                .entry(frame.target)
                .or_default()
                .push(index);
        }
    }
    let mut used = vec![false; frames.len()];
    for leg in legs {
        let matcher = SingletonFrameMatcher::prepare(snapshot, leg);
        let found = if matches!(matcher, SingletonFrameMatcher::Invalid) {
            None
        } else {
            frames_by_target.get(&leg.pool_address).and_then(|indices| {
                indices.iter().copied().find(|&index| {
                    !used.get(index).copied().unwrap_or(true)
                        && frames
                            .get(index)
                            .is_some_and(|frame| matcher.matches(&frame.input))
                })
            })
        };
        let Some(index) = found else {
            return Err((
                CandidateValidationStatus::SimulationError,
                format!(
                    "no committed swap frame for pool {:?} at {}",
                    leg.pool_id, leg.pool_address,
                ),
            ));
        };
        if let Some(slot) = used.get_mut(index) {
            *slot = true;
        }
    }
    Ok(())
}

fn word_address(word: &[u8]) -> Option<Address> {
    let (prefix, addr) = word.split_at_checked(12)?;
    (addr.len() == 20 && prefix.iter().all(|&b| b == 0)).then(|| Address::from_slice(addr))
}

fn word_bool(word: &[u8]) -> Option<bool> {
    let (prefix, last) = word.split_at_checked(31)?;
    let (&flag, rest) = last.split_first()?;
    if !rest.is_empty() || prefix.iter().any(|&b| b != 0) {
        return None;
    }
    match flag {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn infinity_key_matches(key: &PancakeInfinityPoolKey, raw: &[u8]) -> bool {
    raw.len() == 192
        && raw.get(0..32).and_then(word_address) == Some(key.currency0.to_address())
        && raw.get(32..64).and_then(word_address) == Some(key.currency1.to_address())
        && raw.get(64..96).and_then(word_address) == Some(key.hooks.to_address())
        && raw.get(96..128).and_then(word_address) == Some(key.pool_manager.to_address())
        && raw
            .get(128..160)
            .is_some_and(|w| U256::from_be_slice(w) == U256::from(key.fee))
        && raw.get(160..192) == Some(key.parameters.0.as_slice())
}

fn ambient_words_match(
    words: &[u8],
    expected_pool_idx: u128,
    in_addr: Address,
    out_addr: Address,
) -> bool {
    let Some(base) = words.get(0..32).and_then(word_address) else {
        return false;
    };
    let Some(quote) = words.get(32..64).and_then(word_address) else {
        return false;
    };
    let Some(pool_idx_raw) = words.get(64..96) else {
        return false;
    };
    let Some(is_buy) = words.get(96..128).and_then(word_bool) else {
        return false;
    };
    U256::from_be_slice(pool_idx_raw) == U256::from(expected_pool_idx)
        && ((is_buy && base == in_addr && quote == out_addr)
            || (!is_buy && base == out_addr && quote == in_addr))
}

fn ekubo_config_bytes(fee: u64, tick_spacing: u32, extension: Address) -> B256 {
    let mut config = B256::ZERO;
    if let Some(slot) = config.0.get_mut(..20) {
        slot.copy_from_slice(extension.as_slice());
    }
    if let Some(slot) = config.0.get_mut(20..28) {
        slot.copy_from_slice(&fee.to_be_bytes());
    }
    if let Some(slot) = config.0.get_mut(28..32) {
        slot.copy_from_slice(&tick_spacing.to_be_bytes());
    }
    config
}

enum SingletonFrameMatcher<'a> {
    Invalid,
    AnyFrame,
    UniV4 {
        expected_pool_id: B256,
        zero_for_one: bool,
    },
    InfinityCl {
        key: &'a PancakeInfinityPoolKey,
        zero_for_one: bool,
    },
    Ambient {
        pool_idx: u128,
        in_addr: Address,
        out_addr: Address,
    },
    Ekubo {
        token0: Address,
        token1: Address,
        expected_config: B256,
        is_token1: bool,
    },
    InfinityBin {
        key: &'a PancakeInfinityPoolKey,
        swap_for_y: bool,
    },
    WooFi {
        in_addr: Address,
        out_addr: Address,
    },
    BancorV3 {
        in_addr: Address,
        out_addr: Address,
    },
    Carbon {
        expected_strategy: U256,
        in_addr: Address,
        out_addr: Address,
    },
}

impl<'a> SingletonFrameMatcher<'a> {
    #[expect(
        clippy::too_many_lines,
        reason = "precomputes pool key hash and direction once per leg for all 8 singleton venue families"
    )]
    fn prepare(snapshot: &'a PoolSnapshot, leg: &SwapLeg) -> Self {
        let Some(row) = snapshot
            .csr
            .locator(leg.pool_id)
            .and_then(|loc| usize::try_from(loc.row_index).ok())
        else {
            return Self::Invalid;
        };
        let (Some(in_addr), Some(out_addr)) = (
            erc20_asset_addr(leg.token_in),
            erc20_asset_addr(leg.token_out),
        ) else {
            return Self::AnyFrame;
        };

        match leg.protocol_tag {
            PoolKindTag::UniV4 => {
                let Some(key) = snapshot.uni_v4.pool_keys.get(row) else {
                    return Self::Invalid;
                };
                if snapshot.uni_v4.singleton_variant_at(row)
                    != Some(hpm_pool_state::SingletonVariant::UniV4)
                {
                    return Self::Invalid;
                }
                let zero_for_one =
                    in_addr == key.currency0.to_address() && out_addr == key.currency1.to_address();
                let one_for_zero =
                    in_addr == key.currency1.to_address() && out_addr == key.currency0.to_address();
                if !zero_for_one && !one_for_zero {
                    return Self::Invalid;
                }
                let Ok(expected_pool_id) = compute_univ4_pool_id(key) else {
                    return Self::Invalid;
                };
                Self::UniV4 {
                    expected_pool_id,
                    zero_for_one,
                }
            }
            PoolKindTag::UniV3 => {
                if let Some(Some(key)) = snapshot.uni_v3.pancake_infinity_key.get(row) {
                    let zero_for_one = in_addr == key.currency0.to_address()
                        && out_addr == key.currency1.to_address();
                    let one_for_zero = in_addr == key.currency1.to_address()
                        && out_addr == key.currency0.to_address();
                    if !zero_for_one && !one_for_zero {
                        return Self::Invalid;
                    }
                    return Self::InfinityCl { key, zero_for_one };
                }
                match snapshot.uni_v3.flavor_at(row) {
                    Some(ClmmFlavor::AmbientL) => {
                        let Some(pool_idx) = snapshot.uni_v3.ambient_pool_idx.get(row).copied()
                        else {
                            return Self::Invalid;
                        };
                        Self::Ambient {
                            pool_idx,
                            in_addr,
                            out_addr,
                        }
                    }
                    Some(ClmmFlavor::EkuboQ128) => {
                        let Some(fee) = snapshot.uni_v3.ekubo_fee_q64_at(row) else {
                            return Self::Invalid;
                        };
                        let Some(spacing) = snapshot.uni_v3.tick_spacing_ext_at(row) else {
                            return Self::Invalid;
                        };
                        let Some(ext) = snapshot.uni_v3.ekubo_extension.get(row) else {
                            return Self::Invalid;
                        };
                        let (token0, token1) = (in_addr.min(out_addr), in_addr.max(out_addr));
                        Self::Ekubo {
                            token0,
                            token1,
                            expected_config: ekubo_config_bytes(fee, spacing, ext.to_address()),
                            is_token1: in_addr == token1,
                        }
                    }
                    _ => Self::AnyFrame,
                }
            }
            PoolKindTag::DiscreteBin => {
                if snapshot.discrete_bin.flavor.get(row).copied()
                    == Some(BinFlavor::PancakeInfinityBin)
                {
                    let Some(Some(key)) = snapshot.discrete_bin.pancake_infinity_key.get(row)
                    else {
                        return Self::Invalid;
                    };
                    let swap_for_y = in_addr == key.currency0.to_address()
                        && out_addr == key.currency1.to_address();
                    let swap_for_x = in_addr == key.currency1.to_address()
                        && out_addr == key.currency0.to_address();
                    if !swap_for_y && !swap_for_x {
                        return Self::Invalid;
                    }
                    return Self::InfinityBin { key, swap_for_y };
                }
                Self::AnyFrame
            }
            PoolKindTag::ProactivePmm => {
                if snapshot.proactive_pmm.flavor.get(row).copied() == Some(PmmFlavor::WooFiSpmm) {
                    return Self::WooFi { in_addr, out_addr };
                }
                Self::AnyFrame
            }
            PoolKindTag::ShiftedCp => match snapshot.shifted_cp.flavor.get(row).copied() {
                Some(ShiftedFlavor::BancorV3) => Self::BancorV3 { in_addr, out_addr },
                Some(ShiftedFlavor::CarbonAsym) => {
                    let Some(expected_strategy) = snapshot
                        .shifted_cp
                        .carbon_strategy_id
                        .get(row)
                        .map(|id| id.to_u256())
                        .filter(|id| !id.is_zero())
                    else {
                        return Self::Invalid;
                    };
                    Self::Carbon {
                        expected_strategy,
                        in_addr,
                        out_addr,
                    }
                }
                _ => Self::AnyFrame,
            },
            _ => Self::AnyFrame,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "selector-first frame verification across all 8 singleton venue families"
    )]
    fn matches(&self, input: &[u8]) -> bool {
        const UNIV4_SWAP: [u8; 4] = [0xf3, 0xcd, 0x91, 0x4c];
        const INFINITY_CL_SWAP: [u8; 4] = [0xcd, 0x0c, 0xc1, 0xce];
        const INFINITY_BIN_SWAP: [u8; 4] = [0x5c, 0x61, 0x74, 0xa6];
        const EKUBO_CORE_RAW_SWAP: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

        match *self {
            Self::Invalid => false,
            Self::AnyFrame => true,
            Self::UniV4 {
                expected_pool_id,
                zero_for_one,
            } => {
                input.starts_with(&UNIV4_SWAP)
                    && input
                        .get(164..196)
                        .is_some_and(|data| word_bool(data) == Some(zero_for_one))
                    && input
                        .get(4..164)
                        .is_some_and(|data| keccak256(data) == expected_pool_id)
            }
            Self::InfinityCl { key, zero_for_one } => {
                input.starts_with(&INFINITY_CL_SWAP)
                    && input
                        .get(196..228)
                        .is_some_and(|data| word_bool(data) == Some(zero_for_one))
                    && input
                        .get(4..196)
                        .is_some_and(|raw| infinity_key_matches(key, raw))
            }
            Self::Ambient {
                pool_idx,
                in_addr,
                out_addr,
            } => {
                if input.starts_with(&AMBIENT_CROC_SWAP_SELECTOR) {
                    return input.get(4..132).is_some_and(|words| {
                        ambient_words_match(words, pool_idx, in_addr, out_addr)
                    });
                }
                if input.starts_with(&AMBIENT_CROC_USER_CMD_SELECTOR) {
                    let Some(params) = input.get(4..) else {
                        return false;
                    };
                    let callpath_ok = params
                        .get(0..32)
                        .is_some_and(|w| U256::from_be_slice(w) == U256::from(1u16));
                    let cmd_offset = params
                        .get(32..64)
                        .and_then(|w| usize::try_from(U256::from_be_slice(w)).ok());
                    let cmd_len = cmd_offset
                        .and_then(|off| params.get(off..off.saturating_add(32)))
                        .and_then(|w| usize::try_from(U256::from_be_slice(w)).ok());
                    let cmd_words = cmd_offset.zip(cmd_len).and_then(|(off, len)| {
                        let start = off.checked_add(32)?;
                        let end = start.checked_add(len)?;
                        params.get(start..end)
                    });
                    return callpath_ok
                        && cmd_words.is_some_and(|words| {
                            ambient_words_match(words, pool_idx, in_addr, out_addr)
                        });
                }
                false
            }
            Self::Ekubo {
                token0,
                token1,
                expected_config,
                is_token1,
            } => {
                let direction_range = if input.starts_with(&EKUBO_CORE_RAW_SWAP) {
                    132..164
                } else if input.starts_with(&EKUBO_CORE_SWAP_SELECTOR) {
                    100..132
                } else {
                    return false;
                };
                input.get(4..36).and_then(word_address) == Some(token0)
                    && input.get(36..68).and_then(word_address) == Some(token1)
                    && input.get(68..100) == Some(expected_config.as_slice())
                    && input.get(direction_range).and_then(word_bool) == Some(is_token1)
            }
            Self::InfinityBin { key, swap_for_y } => {
                input.starts_with(&INFINITY_BIN_SWAP)
                    && input
                        .get(196..228)
                        .is_some_and(|data| word_bool(data) == Some(swap_for_y))
                    && input
                        .get(4..196)
                        .is_some_and(|raw| infinity_key_matches(key, raw))
            }
            Self::WooFi { in_addr, out_addr } => {
                input.starts_with(&WOOFI_ROUTER_SWAP_SELECTOR)
                    && input.get(4..36).and_then(word_address) == Some(in_addr)
                    && input.get(36..68).and_then(word_address) == Some(out_addr)
            }
            Self::BancorV3 { in_addr, out_addr } => {
                input.starts_with(&BANCOR_V3_TRADE_BY_SOURCE_SELECTOR)
                    && input.get(4..36).and_then(word_address) == Some(in_addr)
                    && input.get(36..68).and_then(word_address) == Some(out_addr)
            }
            Self::Carbon {
                expected_strategy,
                in_addr,
                out_addr,
            } => {
                if !input.starts_with(&CARBON_TRADE_BY_SOURCE_SELECTOR)
                    || input.get(4..36).and_then(word_address) != Some(in_addr)
                    || input.get(36..68).and_then(word_address) != Some(out_addr)
                {
                    return false;
                }
                let Some(params) = input.get(4..) else {
                    return false;
                };
                let Some(actions_off) = params
                    .get(64..96)
                    .and_then(|w| usize::try_from(U256::from_be_slice(w)).ok())
                else {
                    return false;
                };
                let Some(count) = params
                    .get(actions_off..actions_off.saturating_add(32))
                    .and_then(|w| usize::try_from(U256::from_be_slice(w)).ok())
                else {
                    return false;
                };
                let Some(base) = actions_off.checked_add(32) else {
                    return false;
                };
                (0..count).any(|idx| {
                    idx.checked_mul(64)
                        .and_then(|rel| base.checked_add(rel))
                        .and_then(|start| params.get(start..start.checked_add(32)?))
                        .is_some_and(|w| U256::from_be_slice(w) == expected_strategy)
                })
            }
        }
    }
}

/// Live route configuration shared by the CLI and HTTP API.
#[derive(Debug)]
pub struct LiveRouteRequest<'a> {
    /// Strategy used to extract swap demands when no explicit request was supplied.
    pub program: &'a CompiledProgram,
    /// Bundle whose routed members must be executed together.
    pub bundle: Option<&'a hpm_domain::AtomicBundle>,
    /// Explicit route request, such as an interactive CLI quote.
    pub route: Option<RouteRequest>,
    /// Snapshot override. A live request can discover pools when the store has no matching pin.
    pub snapshot: Option<Arc<PoolSnapshot>>,
    /// Live RPC connection at the simulation header.
    pub rpc: &'a ErpcClient,
    /// Shared pinned execution state.
    pub backend: SimBackendDb,
    /// Common lowering metadata.
    pub lowering: &'a LoweringRequest,
    /// Beneficiary supplying funds and receiving the output.
    pub holder: Address,
    /// Verified guard and optional math contract for an atomic executor.
    pub vm: Option<SwapVmConfig>,
    /// Common pinned REVM context.
    pub simulation: &'a SimulationContextInput,
    /// Maximum shortlist size.
    pub limit: FinalistLimit,
}

impl HpmRuntime {
    /// Extracts a strategy's residual swaps, attaches pinned pricing and runs measured routing.
    ///
    /// # Errors
    ///
    /// Returns an error if a required route input, RPC pin or execution context is unavailable.
    pub async fn validate_live_routes(
        &self,
        req: LiveRouteRequest<'_>,
    ) -> Result<RouteValidationOutput, RuntimeError> {
        let header = &req.simulation.header;
        let snapshot = if let Some(snapshot) = req
            .snapshot
            .or_else(|| {
                self.indexer_store()
                    .and_then(|store| store.active_snapshot(header.chain))
            })
            .filter(|s| s.header.block_hash.to_b256() == header.block_hash)
        {
            snapshot
        } else {
            Arc::new(PoolSnapshot::new(
                hpm_pool_state::PoolSnapshotHeader::from_block_ref(header.to_block_ref()),
                Vec::new(),
                hpm_pool_state::PoolGraphCsr::build(0, &[], Vec::new())
                    .map_err(|e| RuntimeError::InvalidRequest(Cow::Owned(e.to_string())))?,
                hpm_pool_state::PoolBitmaps::default(),
            ))
        };
        let (gas_quote, route) = match (req.route, req.bundle) {
            (Some(mut route), _) => {
                let gas_quote = req.rpc.fetch_pinned_gas_quote(header).await?;
                route.snapshot_block = header.to_block_ref();
                (gas_quote, route)
            }
            (None, Some(bundle)) => {
                // `fetch_pinned_gas_quote` and `compiled_bundle_route_request` both perform
                // independent read-only RPCs pinned to `header`; overlap them while
                // short-circuiting immediately on gas-quote failure and preserving gas-quote
                // error precedence.
                Box::pin(try_join2_primary(
                    req.rpc.fetch_pinned_gas_quote(header),
                    compiled_bundle_route_request(
                        req.program,
                        bundle,
                        req.holder,
                        req.rpc,
                        req.simulation,
                    ),
                ))
                .await?
            }
            (None, None) => {
                let _ = req.rpc.fetch_pinned_gas_quote(header).await?;
                return Err(invalid("strategy routing requires a concrete bundle"));
            }
        };
        self.validate_top_n_routes(RouteValidationRequest {
            snapshot,
            route,
            limit: req.limit,
            gas_quote,
            lowering: req.lowering,
            swap_insertion_index: swap_insertion_index(req.program, req.bundle)?,
            holder: req.holder,
            vm: req.vm,
            backend: req.backend,
            simulation: req.simulation,
            rpc: Some(req.rpc),
            page_cache: None,
        })
        .await
    }
}

/// Finds swap members of an existing flow bundle.
///
/// Bundle indices refer to the original SSA vertices. Optimized vertices without a matching
/// SSA action are left for the caller to reject or lower explicitly.
pub fn compiled_bundle_swaps<'a>(
    program: &'a CompiledProgram,
    bundle: &hpm_domain::AtomicBundle,
) -> impl Iterator<Item = &'a hpm_execution_ir::IrNode> {
    bundle
        .node_indices
        .iter()
        .filter_map(|idx| program.ir.graph.get_node(hpm_execution_ir::NodeId(idx.0)))
        .filter(|node| matches!(node.op, hpm_execution_ir::IrOp::Swap { .. }))
}

/// Returns the number of ordered calls before the contiguous routed members.
///
/// # Errors
///
/// Returns an error when ordinary calls divide the routed members or a member has no translation.
fn swap_insertion_index(
    program: &CompiledProgram,
    bundle: Option<&hpm_domain::AtomicBundle>,
) -> Result<usize, RuntimeError> {
    let Some(bundle) = bundle else {
        return Ok(0);
    };
    let mut prefix = 0usize;
    let mut in_swap_range = false;
    let mut ended_swap_range = false;
    for idx in &bundle.node_indices {
        let node = program
            .ir
            .graph
            .get_node(hpm_execution_ir::NodeId(idx.0))
            .ok_or_else(|| invalid("bundle member has no compiled node"))?;
        if matches!(node.op, hpm_execution_ir::IrOp::Swap { .. }) {
            if ended_swap_range {
                return Err(invalid(
                    "cannot net swaps across an intervening contract call",
                ));
            }
            in_swap_range = true;
        } else if in_swap_range {
            ended_swap_range = true;
        } else {
            prefix = prefix.saturating_add(1);
        }
    }
    Ok(prefix)
}

fn apply_strategy_netting(
    snapshot: &PoolSnapshot,
    request: &mut RouteRequest,
) -> Result<Vec<CowNettingRecord>, RuntimeError> {
    if request.netting == hpm_routing::NettingMode::FlowOnly {
        return Ok(Vec::new());
    }
    let netting = run_cow_netting(snapshot, &request.demands, request.netting)?;
    for ((demand, spent), received) in request
        .demands
        .iter_mut()
        .zip(netting.cow_netted_in)
        .zip(netting.cow_received_out)
    {
        demand.amount_in = demand.amount_in.saturating_sub(spent);
        demand.min_amount_out = demand.min_amount_out.saturating_sub(received);
    }
    request.demands.retain(|demand| !demand.amount_in.is_zero());
    request.netting = hpm_routing::NettingMode::FlowOnly;
    request.budget = hpm_routing::SolveBudget::DETERMINISTIC;
    Ok(netting.records)
}

enum BundleSwapSizing {
    ExactInput,
    ExactOutput,
}

struct ParsedBundleSwap {
    asset_in: AssetId,
    asset_out: AssetId,
    amount: U256,
    floor: U256,
    sizing: BundleSwapSizing,
}

struct ParsedBundleSwaps {
    swaps: Vec<ParsedBundleSwap>,
    exact_out_inputs: Vec<(AssetId, Address)>,
    slippage: u16,
}

fn parse_compiled_bundle_swaps(
    program: &CompiledProgram,
    bundle: &hpm_domain::AtomicBundle,
    holder: Address,
    sim: &SimulationContextInput,
) -> Result<ParsedBundleSwaps, RuntimeError> {
    use hpm_execution_ir::{IrOp, IrType};

    let mut swaps: Vec<ParsedBundleSwap> = Vec::new();
    let mut slippage = u16::try_from(sim.mandate.max_slippage_bps.raw()).unwrap_or(u16::MAX);
    let mut exact_out_inputs: Vec<(AssetId, Address)> = Vec::new();
    let mut seen_exact_out_inputs: BTreeSet<AssetId> = BTreeSet::new();

    for node in compiled_bundle_swaps(program, bundle) {
        let IrOp::Swap {
            asset_in,
            asset_out,
            max_slippage_bps,
            min_amount_out,
        } = node.op
        else {
            return Err(invalid("invalid swap bundle member"));
        };
        if node.chain != sim.header.chain
            || node
                .custody
                .as_ref()
                .is_some_and(|custody| !custody.owner.is_zero() && custody.owner != holder)
        {
            return Err(invalid(
                "routed bundle members must share one pinned chain and custody account",
            ));
        }
        let value = node
            .inputs
            .first()
            .and_then(|&id| program.ir.graph.get_value(id))
            .ok_or_else(|| invalid("swap has no concrete amount"))?;
        let Some(IrOp::ConstLiteral { canonical_bytes }) = program
            .ir
            .graph
            .get_node(value.producer)
            .map(|source| &source.op)
        else {
            return Err(invalid(
                "routed swap amounts must be known at the pinned block",
            ));
        };
        let Some(raw) = canonical_bytes
            .len()
            .checked_sub(32)
            .and_then(|start| canonical_bytes.get(start..))
            .filter(|_| canonical_bytes.first() == Some(&11))
        else {
            return Err(invalid("invalid canonical swap quantity"));
        };
        let amount = U256::from_be_slice(raw);
        slippage = slippage.min(u16::try_from(max_slippage_bps).unwrap_or(u16::MAX));
        let floor = min_amount_out.unwrap_or(U256::ZERO);
        let sizing = match value.ty {
            IrType::Quantity { asset } if asset == asset_in => BundleSwapSizing::ExactInput,
            IrType::Quantity { asset } if asset == asset_out => {
                let token = erc20_asset_addr(asset_in)
                    .ok_or_else(|| invalid("routed swap funding requires ERC-20"))?;
                if seen_exact_out_inputs.insert(asset_in) {
                    exact_out_inputs.push((asset_in, token));
                }
                BundleSwapSizing::ExactOutput
            }
            _ => return Err(invalid("swap amount disagrees with its asset unit")),
        };
        swaps.push(ParsedBundleSwap {
            asset_in,
            asset_out,
            amount,
            floor,
            sizing,
        });
    }

    if swaps.is_empty() {
        return Err(invalid("bundle contains no routed swaps"));
    }

    Ok(ParsedBundleSwaps {
        swaps,
        exact_out_inputs,
        slippage,
    })
}

/// Extracts typed exact-input and exact-output demands from the actual compiled bundle.
///
/// # Errors
///
/// Returns an error on unbound quantities, mixed custody, or failure to observe an exact-output
/// funding budget at the pinned block.
pub async fn compiled_bundle_route_request(
    program: &CompiledProgram,
    bundle: &hpm_domain::AtomicBundle,
    holder: Address,
    rpc: &ErpcClient,
    sim: &SimulationContextInput,
) -> Result<RouteRequest, RuntimeError> {
    use hpm_routing::TokenDemand;

    let parsed = parse_compiled_bundle_swaps(program, bundle, holder, sim)?;
    let input_ceilings =
        pinned_token_balances_batch(rpc, &sim.header, &parsed.exact_out_inputs, holder).await?;
    let custody_domain = keccak256(holder).0;

    let mut demands = Vec::with_capacity(parsed.swaps.len());
    for swap in parsed.swaps {
        let mut demand = match swap.sizing {
            BundleSwapSizing::ExactInput => {
                TokenDemand::simple(swap.asset_in, swap.asset_out, swap.amount, swap.floor)
            }
            BundleSwapSizing::ExactOutput => {
                let budget = input_ceilings
                    .get(&swap.asset_in)
                    .copied()
                    .ok_or_else(|| invalid("invalid pinned ERC-20 balance"))?;
                TokenDemand::cover_deficit(
                    swap.asset_in,
                    swap.asset_out,
                    budget,
                    swap.amount,
                    swap.floor,
                )
            }
        };
        demand.custody_domain = custody_domain;
        demands.push(demand);
    }

    let mut demand_iter = demands.into_iter();
    let first = demand_iter
        .next()
        .ok_or_else(|| invalid("bundle contains no routed swaps"))?;
    let mut request = RouteRequest::single_swap(
        sim.header.to_block_ref(),
        first,
        sim.base_currency
            .unwrap_or_else(|| AssetId::native(bundle.chain)),
        0,
    );
    request.netting = hpm_routing::NettingMode::RouterCow;
    request.demands.extend(demand_iter);
    request.max_slippage_bps = parsed.slippage;
    request.budget = hpm_routing::SolveBudget::DETERMINISTIC;
    Ok(request)
}

fn encode_erc20_balance_of(holder: Address) -> PinnedBytes {
    let mut data = [0u8; 36];
    data[0] = 0x70;
    data[1] = 0xa0;
    data[2] = 0x82;
    data[3] = 0x31;
    data[16..36].copy_from_slice(holder.as_slice());
    PinnedBytes::copy_from_slice(&data)
}

async fn pinned_token_balance_with_calldata(
    rpc: &ErpcClient,
    header: &SnapshotHeader,
    token: Address,
    calldata: PinnedBytes,
) -> Result<U256, RuntimeError> {
    let raw = rpc.eth_call_pinned(header, token, calldata).await?;
    if raw.len() != 32 {
        return Err(invalid("invalid pinned ERC-20 balance"));
    }
    Ok(U256::from_be_slice(&raw))
}

/// Polls two fallible futures concurrently while preserving strict left-hand error precedence:
/// - If `primary` resolves to `Err(e)`, short-circuits immediately and drops `secondary`.
/// - If `secondary` resolves first (with `Ok` or `Err`), waits for `primary` so `primary`'s
///   error always takes precedence over `secondary`'s error.
async fn try_join2_primary<F1, F2, T1, T2, E1, E2>(
    primary: F1,
    secondary: F2,
) -> Result<(T1, T2), E2>
where
    F1: Future<Output = Result<T1, E1>>,
    F2: Future<Output = Result<T2, E2>>,
    E2: From<E1>,
{
    let mut primary = std::pin::pin!(primary);
    let mut secondary = std::pin::pin!(secondary);
    let mut primary_ok: Option<T1> = None;
    let mut secondary_res: Option<Result<T2, E2>> = None;
    poll_fn(|cx| {
        if primary_ok.is_none()
            && let Poll::Ready(res1) = primary.as_mut().poll(cx)
        {
            match res1 {
                Ok(v1) => primary_ok = Some(v1),
                Err(err) => return Poll::Ready(Err(E2::from(err))),
            }
        }
        if secondary_res.is_none()
            && let Poll::Ready(res2) = secondary.as_mut().poll(cx)
        {
            secondary_res = Some(res2);
        }
        if primary_ok.is_some()
            && secondary_res.is_some()
            && let (Some(v1), Some(res2)) = (primary_ok.take(), secondary_res.take())
        {
            return Poll::Ready(res2.map(|v2| (v1, v2)));
        }
        Poll::Pending
    })
    .await
}

/// Maximum concurrent pinned ERC-20 `balanceOf` fallback RPCs polled in flight.
const MAX_CONCURRENT_BALANCE_FALLBACKS: usize = 16;

/// Polls fallible futures concurrently up to `max_concurrency`, preserving strict
/// lowest-index error semantics and halting new launches once an earlier failure arrives.
async fn try_join_ordered_bounded<F, T, E>(
    max_concurrency: usize,
    futures: impl IntoIterator<Item = F>,
) -> Result<Vec<T>, E>
where
    F: Future<Output = Result<T, E>>,
{
    let limit = max_concurrency.max(1);
    let mut queued = futures.into_iter().enumerate();
    let (lower_hint, _) = queued.size_hint();
    let mut active: Vec<(usize, Pin<Box<F>>)> = Vec::with_capacity(limit.min(lower_hint.max(1)));
    let mut results: Vec<Option<T>> = Vec::with_capacity(lower_hint);
    let mut first_error: Option<(usize, E)> = None;

    while active.len() < limit {
        let Some((idx, fut)) = queued.next() else {
            break;
        };
        if results.len() <= idx {
            results.resize_with(idx.saturating_add(1), || None);
        }
        active.push((idx, Box::pin(fut)));
    }

    poll_fn(|cx| {
        let mut cursor = 0;
        while cursor < active.len() {
            let poll_res = match active.get_mut(cursor) {
                Some((_, fut)) => fut.as_mut().poll(cx),
                None => break,
            };
            match poll_res {
                Poll::Pending => {
                    cursor = cursor.saturating_add(1);
                }
                Poll::Ready(Ok(value)) => {
                    let (idx, _) = active.swap_remove(cursor);
                    if first_error.is_none() {
                        if let Some(slot) = results.get_mut(idx) {
                            *slot = Some(value);
                        }
                        if let Some((next_idx, next_fut)) = queued.next() {
                            if results.len() <= next_idx {
                                results.resize_with(next_idx.saturating_add(1), || None);
                            }
                            active.push((next_idx, Box::pin(next_fut)));
                        }
                    }
                }
                Poll::Ready(Err(err)) => {
                    let (idx, _) = active.swap_remove(cursor);
                    if first_error
                        .as_ref()
                        .is_none_or(|(best_idx, _)| idx < *best_idx)
                    {
                        first_error = Some((idx, err));
                    }
                    if let Some((best_idx, _)) = first_error.as_ref() {
                        let cutoff = *best_idx;
                        // Drop any in-flight futures strictly after `cutoff` immediately; only
                        // earlier indices can supersede `first_error`. Retain preserves relative
                        // order so unpolled entries at `>= cursor` are never swapped behind
                        // `cursor`.
                        let mut removed_before_cursor = 0usize;
                        let mut pos = 0usize;
                        active.retain(|(aid, _)| {
                            let keep = *aid < cutoff;
                            if !keep && pos < cursor {
                                removed_before_cursor = removed_before_cursor.saturating_add(1);
                            }
                            pos = pos.saturating_add(1);
                            keep
                        });
                        cursor = cursor.saturating_sub(removed_before_cursor);
                    }
                }
            }
        }

        if active.is_empty() {
            if let Some((_, err)) = first_error.take() {
                Poll::Ready(Err(err))
            } else {
                let collected = results.iter_mut().filter_map(Option::take).collect();
                Poll::Ready(Ok(collected))
            }
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn pinned_token_balances_concurrent_fallback(
    rpc: &ErpcClient,
    header: &SnapshotHeader,
    tokens: &[(AssetId, Address)],
    calldata: &PinnedBytes,
    balances: &mut BTreeMap<AssetId, U256>,
) -> Result<(), RuntimeError> {
    let fetched = try_join_ordered_bounded(
        MAX_CONCURRENT_BALANCE_FALLBACKS,
        tokens.iter().map(|&(asset, token)| {
            let calldata = bytes::Bytes::clone(calldata);
            async move {
                let bal = pinned_token_balance_with_calldata(rpc, header, token, calldata).await?;
                Ok::<(AssetId, U256), RuntimeError>((asset, bal))
            }
        }),
    )
    .await?;
    for (asset, bal) in fetched {
        let _ = balances.insert(asset, bal);
    }
    Ok(())
}

async fn pinned_token_balances_batch(
    rpc: &ErpcClient,
    header: &SnapshotHeader,
    tokens: &[(AssetId, Address)],
    holder: Address,
) -> Result<BTreeMap<AssetId, U256>, RuntimeError> {
    let mut balances = BTreeMap::new();
    if tokens.is_empty() {
        return Ok(balances);
    }
    let calldata = encode_erc20_balance_of(holder);
    if let &[(asset, token)] = tokens {
        let bal = pinned_token_balance_with_calldata(rpc, header, token, calldata).await?;
        let _ = balances.insert(asset, bal);
        return Ok(balances);
    }

    let reqs: Vec<hpm_rpc::MulticallRequest> = tokens
        .iter()
        .map(|&(_, token)| {
            hpm_rpc::MulticallRequest::allow_failure(token, bytes::Bytes::clone(&calldata))
        })
        .collect();

    match rpc.multicall3_pinned(header, &reqs).await {
        Ok(results) if results.len() == tokens.len() => {
            // Preserve exact first-failing-index error semantics: any failed subcall before
            // the first invalid-length successful subcall is checked concurrently first.
            let mut failed_fallbacks: Vec<(AssetId, Address)> = Vec::new();
            let mut decode_err = false;
            for (&(asset, token), res) in tokens.iter().zip(results) {
                if res.succeeded {
                    if res.return_data.len() != 32 {
                        decode_err = true;
                        break;
                    }
                    let _ = balances.insert(asset, U256::from_be_slice(&res.return_data));
                } else {
                    failed_fallbacks.push((asset, token));
                }
            }
            if !failed_fallbacks.is_empty() {
                pinned_token_balances_concurrent_fallback(
                    rpc,
                    header,
                    &failed_fallbacks,
                    &calldata,
                    &mut balances,
                )
                .await?;
            }
            if decode_err {
                return Err(invalid("invalid pinned ERC-20 balance"));
            }
            Ok(balances)
        }
        Ok(_) => {
            pinned_token_balances_concurrent_fallback(
                rpc,
                header,
                tokens,
                &calldata,
                &mut balances,
            )
            .await?;
            Ok(balances)
        }
        Err(err)
            if matches!(
                err,
                hpm_rpc::RpcError::ReorgDetected { .. } | hpm_rpc::RpcError::UnconfiguredChain(_)
            ) =>
        {
            Err(RuntimeError::Rpc(err))
        }
        Err(_) => {
            // Graceful fallback when a chain/fork lacks canonical Multicall3 deployment.
            pinned_token_balances_concurrent_fallback(
                rpc,
                header,
                tokens,
                &calldata,
                &mut balances,
            )
            .await?;
            Ok(balances)
        }
    }
}

/// Residual routing inputs from the desired-state flow planner.
#[derive(Debug)]
pub struct DesiredRouteValidationRequest<'a> {
    /// Common pinned routing and REVM state. The residual queries supply the demands.
    pub validation: RouteValidationRequest<'a>,
    /// Flow queries after custody-scoped inventory netting.
    pub queries: &'a [hpm_execution_ir::model::RouteQuery],
    /// Reserved maximum spend per exact-output query, in the query's input asset.
    pub input_ceilings: &'a BTreeMap<RouteQueryId, U256>,
    /// Fill configuration that receives the winning execution and fee pricing.
    pub fill: &'a mut RouteFillConfig,
}

impl HpmRuntime {
    /// Routes and prices the residual queries emitted for a schema 2.0 strategy.
    ///
    /// # Errors
    ///
    /// Returns an error on inconsistent custody, a missing input ceiling, or invalid
    /// pinned state or pricing. Candidate refusals remain in the returned diagnostics.
    pub async fn validate_desired_state_routes(
        &self,
        req: DesiredRouteValidationRequest<'_>,
    ) -> Result<RouteValidationOutput, RuntimeError> {
        use hpm_execution_ir::model::RouteQueryKind;
        use hpm_routing::TokenDemand;

        let DesiredRouteValidationRequest {
            mut validation,
            queries,
            input_ceilings,
            fill,
        } = req;
        let mut demands = Vec::with_capacity(queries.len());
        for query in queries {
            if query.holder.chain != validation.lowering.chain
                || query.holder.holder != validation.holder
            {
                return Err(invalid(
                    "desired-state queries require a single pinned holder",
                ));
            }
            let demand = match query.kind {
                RouteQueryKind::SpendBucket {
                    asset_in,
                    asset_out,
                    amount_in,
                    ..
                } => TokenDemand::simple(asset_in, asset_out, amount_in, U256::ZERO),
                RouteQueryKind::CoverDeficit {
                    asset_in,
                    asset_out,
                    amount_out,
                } => {
                    let ceiling = input_ceilings
                        .get(&query.id)
                        .copied()
                        .filter(|value| !value.is_zero())
                        .ok_or_else(|| {
                            invalid("exact-output query requires a reserved input ceiling")
                        })?;
                    TokenDemand::cover_deficit(asset_in, asset_out, ceiling, amount_out, U256::ZERO)
                }
            };
            demands.push(demand);
        }
        validation.route.demands = demands.into_iter().collect();
        validation.route.netting = hpm_routing::NettingMode::FlowOnly;
        validation.route.budget = hpm_routing::SolveBudget::DETERMINISTIC;
        let base = validation.route.base_currency;
        let output = self.validate_top_n_routes(validation).await?;
        output.price_desired_queries(queries, fill, base)?;
        Ok(output)
    }
}

impl RouteValidationOutput {
    fn price_desired_queries(
        &self,
        queries: &[hpm_execution_ir::model::RouteQuery],
        fill: &mut RouteFillConfig,
        base: AssetId,
    ) -> Result<(), RuntimeError> {
        let Some(winner) = &self.winner else {
            return Ok(());
        };
        if let [query] = queries {
            return self.price_route_fill(&self.snapshot, query.id, fill, base);
        }
        let selected = self
            .validations
            .iter()
            .find(|v| {
                v.status == CandidateValidationStatus::Verified
                    && v.execution_id == Some(winner.sealed.execution_id)
            })
            .ok_or_else(|| invalid("winner has no measured validation record"))?;
        let finalist = self
            .routing
            .finalists
            .iter()
            .find(|f| f.candidate_id == selected.candidate_id)
            .ok_or_else(|| invalid("winner has no routed trades"))?;
        let gas = &winner.simulation.report.gas_breakdown;
        let fee = native_fee(&gas.total_native_fee_wei)?;
        // Trades can sell different inputs into the same token. Share price resolution
        // only within this winner, still converting each trade's exact prorated wei.
        let mut convert = hpm_routing::gas::wei_fee_converter(&self.snapshot);
        let base_fee = fee_in_asset_with(&self.snapshot, fee, base, &mut convert)?;
        let total = finalist
            .trades
            .iter()
            .map(|trade| trade.expected_gas_units.max(1))
            .fold(0, u64::saturating_add);
        let mut gas_remaining = gas.tx_gas_used;
        let mut wei_remaining = fee;
        let mut base_remaining = base_fee;
        for (position, trade) in finalist.trades.iter().enumerate() {
            let last = position.saturating_add(1) == finalist.trades.len();
            let weight = U256::from(trade.expected_gas_units.max(1));
            let divisor = U256::from(total);
            let gas_share = if last {
                gas_remaining
            } else {
                u64::try_from(prorate(U256::from(gas.tx_gas_used), weight, divisor)?)
                    .map_err(|_| invalid("allocated execution gas overflows"))?
            };
            let wei_share = if last {
                wei_remaining
            } else {
                prorate(fee, weight, divisor)?
            };
            let base_share = if last {
                base_remaining
            } else {
                prorate(base_fee, weight, divisor)?
            };
            gas_remaining = gas_remaining.saturating_sub(gas_share);
            wei_remaining = wei_remaining.saturating_sub(wei_share);
            base_remaining = base_remaining.saturating_sub(base_share);
            price_trade_queries(
                queries,
                fill,
                trade,
                gas_share,
                base_share,
                fee_in_asset_with(&self.snapshot, wei_share, trade.token_out, &mut convert)?,
            )?;
        }
        Ok(())
    }
}

fn price_trade_queries(
    queries: &[hpm_execution_ir::model::RouteQuery],
    fill: &mut RouteFillConfig,
    trade: &RoutedTrade,
    gas: u64,
    fee_base: U256,
    fee_out: U256,
) -> Result<(), RuntimeError> {
    let mut remaining_gas = gas;
    let mut remaining_base = fee_base;
    let mut remaining_out = fee_out;
    for (position, allocation) in trade.allocations.iter().enumerate() {
        let query = queries
            .get(allocation.demand_index)
            .ok_or_else(|| invalid("routed allocation has no flow query"))?;
        let last = position.saturating_add(1) == trade.allocations.len();
        let share = allocation.external_routed_in;
        let gas_share = if last {
            remaining_gas
        } else {
            u64::try_from(prorate(U256::from(gas), share, trade.amount_in)?)
                .map_err(|_| invalid("allocated execution gas overflows"))?
        };
        let base = if last {
            remaining_base
        } else {
            prorate(fee_base, share, trade.amount_in)?
        };
        let out = if last {
            remaining_out
        } else {
            prorate(fee_out, share, trade.amount_in)?
        };
        remaining_gas = remaining_gas.saturating_sub(gas_share);
        remaining_base = remaining_base.saturating_sub(base);
        remaining_out = remaining_out.saturating_sub(out);
        let _ = fill.route_pricing.insert(
            query.id,
            RouteFillPricing {
                leg_gas_units: distribute_leg_gas(&trade.legs, gas_share),
                total_gas_units: gas_share,
                total_fee_in_output_units: out,
                total_fee_in_base_units: base,
            },
        );
    }
    Ok(())
}

fn prorate(value: U256, share: U256, total: U256) -> Result<U256, RuntimeError> {
    let result = hpm_kernel::checked_mul_div_u256(
        *value.as_limbs(),
        *share.as_limbs(),
        *total.as_limbs(),
        hpm_kernel::Rounding::Down,
    )
    .map_err(|_| invalid("allocated route costs overflow"))?;
    Ok(U256::from_limbs(result))
}

fn distribute_leg_gas(legs: &[SwapLeg], gas: u64) -> Vec<u64> {
    let total = legs
        .iter()
        .map(|leg| u128::from(leg.estimated_gas.max(1)))
        .fold(0, u128::saturating_add)
        .max(1);
    legs.iter()
        .map(|leg| {
            let share = u128::from(gas).saturating_mul(u128::from(leg.estimated_gas.max(1)));
            u64::try_from(share.checked_div(total).unwrap_or_default()).unwrap_or(u64::MAX)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, Bytes, U256};
    use hpm_domain::{AssetId, Chain, ProtocolId};
    use hpm_pool_state::{
        PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot,
        PoolSnapshotHeader, UniV4PoolKey,
    };
    use hpm_routing::SwapLeg;
    use hpm_sim::{CallFrame, CallFrameKind};

    use super::verify_pool_frames;

    #[test]
    fn pooled_validation_router_reuses_bounded_pool_and_matches_fresh_router_across_policies() {
        use super::{ExecutionBackendKind, HolderFunding, RoutingDaModel};

        let pool_before = super::validation_router_pool().lock().len();
        assert!(pool_before <= super::MAX_WARM_VALIDATION_ROUTERS);

        // Concurrent checkouts beyond pool capacity cleanly cap retained routers on drop.
        let mut held = Vec::new();
        for i in 0..(super::MAX_WARM_VALIDATION_ROUTERS + 2) {
            let backend = if i % 2 == 0 {
                ExecutionBackendKind::DirectHolderSequence
            } else {
                ExecutionBackendKind::PrivateExecutorMulticall
            };
            let funding = if i % 2 == 0 {
                HolderFunding::ExecutorInventory
            } else {
                HolderFunding::PullFromHolder
            };
            let da = if i % 2 == 0 {
                RoutingDaModel::None
            } else {
                RoutingDaModel::OpStack {
                    l1_base_fee_wei: 1_000_000_000,
                    blob_base_fee_wei: 1,
                    base_fee_scalar: 1_368,
                    blob_fee_scalar: 810_949,
                    is_fjord: true,
                    operator_fee_scalar: 0,
                    operator_fee_constant: 0,
                }
            };
            held.push(super::PooledValidationRouter::checkout(
                backend, funding, da,
            ));
        }
        drop(held);
        let pool_after = super::validation_router_pool().lock().len();
        assert_eq!(
            pool_after,
            super::MAX_WARM_VALIDATION_ROUTERS,
            "pool must retain at most MAX_WARM_VALIDATION_ROUTERS routers"
        );

        // Re-checking out a warm router overwrites all policy fields cleanly.
        let mut warm = super::PooledValidationRouter::checkout(
            ExecutionBackendKind::DirectHolderSequence,
            HolderFunding::ExecutorInventory,
            RoutingDaModel::None,
        );
        assert!(warm.as_mut().is_ok());
        drop(warm);
        assert_eq!(
            super::validation_router_pool().lock().len(),
            super::MAX_WARM_VALIDATION_ROUTERS
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "builds two exact PoolKeys and their REVM frames"
    )]
    fn one_manager_frame_cannot_attest_another_key_or_direction() {
        let chain = Chain::Base;
        let manager = Address::repeat_byte(0xd1);
        let a = Address::repeat_byte(0xd2);
        let b = Address::repeat_byte(0xd3);
        let capacity = PoolGraphCsr::build(
            0,
            &[&[], &[]],
            [0, 1]
                .map(|row_index| PoolLocator {
                    protocol_tag: PoolKindTag::UniV4,
                    flags: PoolFlags::new(PoolFlags::ACTIVE),
                    row_index,
                })
                .to_vec(),
        )
        .expect("two pool rows");
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: chain.chain_id().0,
                block_number: 1,
                block_hash: B256::ZERO.into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1,
            },
            Vec::new(),
            capacity,
            PoolBitmaps::default(),
        );
        let key = |fee| UniV4PoolKey {
            currency0: a.into(),
            currency1: b.into(),
            fee,
            tick_spacing: 10,
            hooks: Address::ZERO.into(),
        };
        snapshot.uni_v4.pool_keys = vec![key(100), key(300)];
        snapshot.uni_v4.clmm.pool_ids = vec![PoolId(0), PoolId(1)];
        let leg = |pool_id| SwapLeg {
            pool_id: PoolId(pool_id),
            pool_address: manager,
            protocol_tag: PoolKindTag::UniV4,
            protocol_id: ProtocolId::UniswapV4,
            token_in: AssetId::erc20(chain, a),
            token_out: AssetId::erc20(chain, b),
            amount_in: U256::ONE,
            expected_amount_out: U256::ONE,
            min_amount_out: U256::ONE,
            estimated_gas: 100_000,
            crossed_ticks: 0,
            split_index: 0,
        };
        let make_frame = |fee: u32, zero_for_one: bool| {
            let mut input = Vec::from([0xf3, 0xcd, 0x91, 0x4c]);
            for word in [
                U256::from_be_slice(a.as_slice()),
                U256::from_be_slice(b.as_slice()),
                U256::from(fee),
                U256::from(10),
                U256::ZERO,
                U256::from(u8::from(zero_for_one)),
            ] {
                input.extend(word.to_be_bytes::<32>());
            }
            CallFrame {
                depth: 2,
                kind: CallFrameKind::Call,
                caller: Address::repeat_byte(0xd4),
                target: manager,
                bytecode_address: manager,
                codehash: B256::repeat_byte(0xd5),
                value: U256::ZERO,
                gas_limit: 100_000,
                gas_used: 50_000,
                input: Bytes::from(input),
                output: Bytes::new(),
                succeeded: true,
                committed: true,
            }
        };
        let legs = [leg(0), leg(1)];
        assert!(
            verify_pool_frames(
                &snapshot,
                &legs,
                &[make_frame(100, true), make_frame(100, true)]
            )
            .is_err(),
            "two frames for the first key cannot also prove the second key"
        );
        assert!(
            verify_pool_frames(
                &snapshot,
                &legs,
                &[make_frame(100, true), make_frame(300, false)]
            )
            .is_err(),
            "the second pool key still requires the ordered swap direction"
        );
        assert!(
            verify_pool_frames(
                &snapshot,
                &legs,
                &[make_frame(100, true), make_frame(300, true)]
            )
            .is_ok(),
            "one committed frame per exact key and direction is sufficient"
        );
        let mut wrong_selector = make_frame(100, true);
        wrong_selector.input = Bytes::from(vec![0xde, 0xad, 0xbe, 0xef]);
        let mut reverted = make_frame(300, true);
        reverted.succeeded = false;
        assert!(
            verify_pool_frames(
                &snapshot,
                &legs,
                &[
                    wrong_selector,
                    reverted,
                    make_frame(100, true),
                    make_frame(300, true),
                ]
            )
            .is_ok(),
            "decoy wrong-selector and failed frames must be skipped cleanly"
        );
    }

    #[test]
    fn report_has_unindexed_pools_skips_already_indexed_seeds() {
        use std::collections::BTreeMap;

        use hpm_indexer::{PoolDiscoveryReport, PoolSeed};
        use hpm_pool_state::AddressBytes;

        let chain = Chain::Base;
        let pool_addr = Address::repeat_byte(0x42);
        let other_addr = Address::repeat_byte(0x43);
        let token0 = Address::repeat_byte(0x11);
        let token1 = Address::repeat_byte(0x22);
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: chain.chain_id().0,
                block_number: 100,
                block_hash: B256::repeat_byte(0xaa).into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_700_000_000,
            },
            Vec::new(),
            PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr"),
            PoolBitmaps::default(),
        );
        snapshot
            .uni_v2
            .addresses
            .push(AddressBytes::from(pool_addr));

        let cached_report = PoolDiscoveryReport {
            chain,
            scanned_to_block: 100,
            factories_scanned: 1,
            factories_resumed: 1,
            cached_pools_loaded: 1,
            newly_discovered_pools: 0,
            tokens: Vec::new(),
            pools: vec![PoolSeed::UniV2 {
                address: pool_addr,
                token0,
                token1,
                fee_bps: 30,
                gas_overhead: 110_000,
                expected_codehash: None,
            }],
            fee_caps: BTreeMap::new(),
            venue_meta: BTreeMap::new(),
        };
        assert!(
            !super::report_has_unindexed_pools(&snapshot, &cached_report)
                .expect("check cached report"),
            "already-indexed pools must not trigger Arc::make_mut snapshot cloning"
        );

        let new_report = PoolDiscoveryReport {
            pools: vec![PoolSeed::UniV2 {
                address: other_addr,
                token0,
                token1,
                fee_bps: 30,
                gas_overhead: 110_000,
                expected_codehash: None,
            }],
            ..cached_report
        };
        assert!(
            super::report_has_unindexed_pools(&snapshot, &new_report).expect("check new report"),
            "unindexed pools must trigger hydration"
        );
    }

    #[test]
    fn snapshot_needs_candidate_hydration_checks_coverage_window() {
        use hpm_pool_state::TickWordCoverage;

        let csr = PoolGraphCsr::build(
            0,
            &[&[]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: PoolFlags::new(PoolFlags::ACTIVE),
                row_index: 0,
            }],
        )
        .expect("single pool");
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: Chain::Base.chain_id().0,
                block_number: 1,
                block_hash: B256::ZERO.into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1,
            },
            Vec::new(),
            csr,
            PoolBitmaps::default(),
        );
        snapshot.uni_v3.tick.push(0);
        snapshot.uni_v3.tick_spacing.push(10);
        snapshot
            .uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::None);
        assert!(
            super::snapshot_needs_candidate_hydration(&snapshot, &[PoolId(0)], 2, 2),
            "unhydrated CLMM pool must require hydration"
        );

        if let Some(slot) = snapshot.uni_v3.hydrated_word_bounds.first_mut() {
            *slot = TickWordCoverage::inclusive(-2, 2);
        }
        assert!(
            !super::snapshot_needs_candidate_hydration(&snapshot, &[PoolId(0)], 2, 2),
            "CLMM pool already covering requested tick window must skip Arc::make_mut"
        );
    }

    #[tokio::test]
    async fn try_join_all_pinned_preserves_deterministic_order() {
        let futs = [3_u32, 1, 2].into_iter().map(|idx| async move {
            for _ in 0..idx {
                tokio::task::yield_now().await;
            }
            Ok::<u32, &'static str>(idx.saturating_mul(10))
        });
        let out = super::try_join_all_pinned(futs)
            .await
            .expect("concurrent futures");
        assert_eq!(out, vec![30, 10, 20], "results must keep input order");
    }

    fn synthetic_test_addr(tag: u8, i: u32) -> Address {
        let mut b = [0u8; 20];
        b[0] = tag;
        if let Some(dst) = b.get_mut(16..20) {
            dst.copy_from_slice(&i.to_be_bytes());
        }
        Address::new(b)
    }

    fn make_test_discovery_report(
        chain: Chain,
        pools: Vec<hpm_indexer::PoolSeed>,
    ) -> hpm_indexer::PoolDiscoveryReport {
        hpm_indexer::PoolDiscoveryReport {
            chain,
            scanned_to_block: 200,
            factories_scanned: 1,
            factories_resumed: 1,
            cached_pools_loaded: pools.len(),
            newly_discovered_pools: 0,
            tokens: Vec::new(),
            pools,
            fee_caps: std::collections::BTreeMap::new(),
            venue_meta: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn shared_seed_index_reuses_lazy_hash_across_reports_and_invalidates_on_clear() {
        use hpm_indexer::PoolSeed;
        use hpm_pool_state::{AddressBytes, HookPolicy, UniV4PoolKey};

        let chain = Chain::Base;
        let token0 = Address::repeat_byte(0x11);
        let token1 = Address::repeat_byte(0x22);
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: chain.chain_id().0,
                block_number: 200,
                block_hash: B256::repeat_byte(0xbb).into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_700_000_000,
            },
            Vec::new(),
            PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr"),
            PoolBitmaps::default(),
        );
        let make_v4_key = |i: u32| UniV4PoolKey {
            currency0: AddressBytes::from(token0),
            currency1: AddressBytes::from(token1),
            fee: 3_000,
            tick_spacing: i32::try_from(i).expect("i32"),
            hooks: AddressBytes::from(Address::ZERO),
        };
        for i in 0..40_u32 {
            snapshot
                .uni_v2
                .addresses
                .push(AddressBytes::from(synthetic_test_addr(1, i)));
            snapshot.uni_v4.pool_keys.push(make_v4_key(i));
        }

        let make_pair_seeds = |v2_addr: Address, v4_key: UniV4PoolKey| {
            vec![
                PoolSeed::UniV2 {
                    address: v2_addr,
                    token0,
                    token1,
                    fee_bps: 30,
                    gas_overhead: 110_000,
                    expected_codehash: None,
                },
                PoolSeed::UniV4 {
                    state_view: synthetic_test_addr(5, 0),
                    pool_manager: synthetic_test_addr(5, 1),
                    pool_key: v4_key,
                    hook_policy: HookPolicy::Hookless,
                    tick_window_words: 0,
                    expected_codehash: None,
                },
            ]
        };

        let indexed_report_a = make_test_discovery_report(
            chain,
            make_pair_seeds(synthetic_test_addr(1, 0), make_v4_key(39)),
        );
        let new_v2 = synthetic_test_addr(1, 999);
        let new_v4_key = make_v4_key(999);
        let unindexed_report_b =
            make_test_discovery_report(chain, make_pair_seeds(new_v2, new_v4_key));

        let mut shared_idx = super::SnapshotSeedIndex::with_query_hint(16);
        assert!(
            !super::report_has_unindexed_pools_with_index(
                &snapshot,
                &indexed_report_a,
                &mut shared_idx
            )
            .expect("indexed report A")
        );
        assert!(shared_idx.uni_v2.set.is_some());
        assert!(shared_idx.uni_v4_ids.is_some());
        assert!(
            super::report_has_unindexed_pools_with_index(
                &snapshot,
                &unindexed_report_b,
                &mut shared_idx
            )
            .expect("unindexed report B")
        );

        snapshot.uni_v2.addresses.push(AddressBytes::from(new_v2));
        snapshot.uni_v4.pool_keys.push(new_v4_key);
        shared_idx.clear();
        assert!(shared_idx.uni_v2.set.is_none());
        assert!(shared_idx.uni_v4_ids.is_none());
        assert!(
            !super::report_has_unindexed_pools_with_index(
                &snapshot,
                &unindexed_report_b,
                &mut shared_idx
            )
            .expect("report B indexed after clear")
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies multi-report dedup, indexed filtering, first-wins metadata, and block-pin fail-closed checks"
    )]
    fn merge_pair_discovery_reports_deduplicates_pools_tokens_and_checks_block_pin() {
        use std::collections::BTreeMap;

        use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
        use hpm_indexer::{HubTokenClass, PoolDiscoveryReport, PoolSeed, TokenSeed};
        use hpm_pool_state::{AddressBytes, CustodyKind, PoolVenueMeta, TokenFlags};
        use hpm_rpc::SnapshotHeader;

        let chain = Chain::Base;
        let header = SnapshotHeader {
            chain,
            block_number: 100,
            block_hash: B256::repeat_byte(0xaa),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_700_000_000,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::ZERO),
        };
        let indexed_pool = Address::repeat_byte(0x41);
        let shared_pool = Address::repeat_byte(0x42);
        let unique_pool = Address::repeat_byte(0x43);
        let token0 = Address::repeat_byte(0x11);
        let token1 = Address::repeat_byte(0x22);
        let token2 = Address::repeat_byte(0x33);

        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: chain.chain_id().0,
                block_number: header.block_number,
                block_hash: header.block_hash.into(),
                parent_hash: header.parent_hash.into(),
                state_root: header.state_root.into(),
                timestamp: header.timestamp,
            },
            Vec::new(),
            PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr"),
            PoolBitmaps::default(),
        );
        snapshot
            .uni_v2
            .addresses
            .push(AddressBytes::from(indexed_pool));

        let mk_token = |address| TokenSeed {
            address,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        };
        let mk_meta = |base_gas_units| PoolVenueMeta {
            protocol_id: ProtocolId::UniswapV2,
            version: ProtocolVersion::V2,
            wire_abi: SwapWireAbi::UniV2,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0x99)),
            base_gas_units,
            per_step_gas_units: 0,
            singleton_group: 0,
        };

        let report_a = PoolDiscoveryReport {
            chain,
            scanned_to_block: 100,
            factories_scanned: 2,
            factories_resumed: 1,
            cached_pools_loaded: 1,
            newly_discovered_pools: 1,
            tokens: vec![mk_token(token0), mk_token(token1)],
            pools: vec![
                PoolSeed::UniV2 {
                    address: indexed_pool,
                    token0,
                    token1,
                    fee_bps: 30,
                    gas_overhead: 110_000,
                    expected_codehash: None,
                },
                PoolSeed::UniV2 {
                    address: shared_pool,
                    token0,
                    token1,
                    fee_bps: 30,
                    gas_overhead: 110_000,
                    expected_codehash: None,
                },
            ],
            fee_caps: BTreeMap::from([(shared_pool, 3000)]),
            venue_meta: BTreeMap::from([(shared_pool, mk_meta(110_000))]),
        };
        let report_b = PoolDiscoveryReport {
            chain,
            scanned_to_block: 100,
            factories_scanned: 3,
            factories_resumed: 0,
            cached_pools_loaded: 0,
            newly_discovered_pools: 2,
            tokens: vec![mk_token(token1), mk_token(token2)],
            pools: vec![
                PoolSeed::UniV2 {
                    address: shared_pool,
                    token0,
                    token1,
                    fee_bps: 30,
                    gas_overhead: 110_000,
                    expected_codehash: None,
                },
                PoolSeed::UniV2 {
                    address: unique_pool,
                    token0: token1,
                    token1: token2,
                    fee_bps: 25,
                    gas_overhead: 110_000,
                    expected_codehash: None,
                },
            ],
            fee_caps: BTreeMap::from([(shared_pool, 9999), (unique_pool, 2500)]),
            venue_meta: BTreeMap::from([
                (shared_pool, mk_meta(222_000)),
                (unique_pool, mk_meta(115_000)),
            ]),
        };

        // 1. All-indexed reports short-circuit cleanly to `Ok(None)`.
        let all_indexed = PoolDiscoveryReport {
            pools: vec![PoolSeed::UniV2 {
                address: indexed_pool,
                token0,
                token1,
                fee_bps: 30,
                gas_overhead: 110_000,
                expected_codehash: None,
            }],
            ..report_a.clone()
        };
        assert!(
            super::merge_pair_discovery_reports(&snapshot, &header, vec![all_indexed])
                .expect("all indexed")
                .is_none(),
            "already-indexed reports must not trigger hydration"
        );

        // 2. Block-pin mismatch on any report fails closed.
        let mismatched = PoolDiscoveryReport {
            scanned_to_block: 101,
            ..report_b.clone()
        };
        assert!(
            super::merge_pair_discovery_reports(
                &snapshot,
                &header,
                vec![report_a.clone(), mismatched]
            )
            .is_err(),
            "block-pin mismatch must fail closed"
        );

        // 3. Merging merges unique pools, deduplicates cross-report overlaps, keeps first-wins
        //    metadata, and accumulates scan counters.
        let merged =
            super::merge_pair_discovery_reports(&snapshot, &header, vec![report_a, report_b])
                .expect("merge reports")
                .expect("some merged report");
        assert_eq!(
            merged.pools.len(),
            2,
            "must deduplicate indexed and shared pools"
        );
        assert_eq!(merged.tokens.len(), 3, "must deduplicate shared token1");
        assert_eq!(merged.factories_scanned, 5);
        assert_eq!(merged.factories_resumed, 1);
        assert_eq!(merged.cached_pools_loaded, 1);
        assert_eq!(merged.newly_discovered_pools, 3);
        assert_eq!(merged.fee_caps.get(&shared_pool), Some(&3000));
        assert_eq!(merged.fee_caps.get(&unique_pool), Some(&2500));
        assert_eq!(
            merged
                .venue_meta
                .get(&shared_pool)
                .map(|m| m.base_gas_units),
            Some(110_000)
        );
        assert_eq!(
            merged
                .venue_meta
                .get(&unique_pool)
                .map(|m| m.base_gas_units),
            Some(115_000)
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "spawns local mock RPC testing Multicall3 batching, single-subcall revert fallback, and undeployed Multicall3 fallback"
    )]
    async fn pinned_token_balances_batch_batches_via_multicall3_and_falls_back() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use alloy_sol_types::{SolCall as _, sol};
        use hpm_rpc::{
            ErpcClient, ErpcConfig, ErpcEndpointPolicy, MULTICALL3_ADDRESS, PathValidationMode,
            SnapshotHeader,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        sol! {
            struct Call3 {
                address target;
                bool allowFailure;
                bytes callData;
            }
            struct Result3 {
                bool success;
                bytes returnData;
            }
            function aggregate3(Call3[] calldata calls) external payable returns (Result3[] memory returnData);
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum MockMulticallMode {
            Enabled,
            Disabled,
        }

        async fn spawn_mock(
            multicall_mode: MockMulticallMode,
            fail_subcall_for: Option<Address>,
            calls: Arc<AtomicUsize>,
        ) -> (String, oneshot::Sender<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("local_addr").port();
            let (tx, mut rx) = oneshot::channel::<()>();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accepted = listener.accept() => {
                            let Ok((mut stream, _)) = accepted else { break; };
                            let calls_c = Arc::clone(&calls);
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 64 * 1024];
                                let Ok(n) = stream.read(&mut buf).await else { return; };
                                let raw = buf.get(..n).unwrap_or(&[]);
                                let body = raw
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                                    .and_then(|pos| raw.get(pos.saturating_add(4)..))
                                    .unwrap_or(&[]);
                                let _ = calls_c.fetch_add(1, Ordering::Relaxed);
                                let req: serde_json::Value =
                                    serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                                let id = req.get("id").and_then(serde_json::Value::as_u64).unwrap_or(1);
                                let call_obj = req
                                    .get("params")
                                    .and_then(serde_json::Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(serde_json::Value::as_object);
                                let target = call_obj
                                    .and_then(|o| o.get("to"))
                                    .and_then(serde_json::Value::as_str)
                                    .and_then(|s| s.parse::<Address>().ok())
                                    .unwrap_or(Address::ZERO);
                                let data_hex = call_obj
                                    .and_then(|o| o.get("data").or_else(|| o.get("input")))
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("0x");
                                let calldata =
                                    hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();

                                let result_hex = if target == MULTICALL3_ADDRESS {
                                    if multicall_mode == MockMulticallMode::Enabled {
                                        let decoded = aggregate3Call::abi_decode(&calldata)
                                            .expect("decode aggregate3");
                                        let res: Vec<Result3> = decoded
                                            .calls
                                            .into_iter()
                                            .map(|c| {
                                                if Some(c.target) == fail_subcall_for {
                                                    Result3 {
                                                        success: false,
                                                        returnData: Vec::new().into(),
                                                    }
                                                } else {
                                                    let b = c.target.as_slice().last().copied().unwrap_or(0);
                                                    let word = U256::from(u64::from(b).saturating_mul(777))
                                                        .to_be_bytes::<32>();
                                                    Result3 {
                                                        success: true,
                                                        returnData: word.to_vec().into(),
                                                    }
                                                }
                                            })
                                            .collect();
                                        let out = aggregate3Call::abi_encode_returns(&res);
                                        format!("0x{}", hex::encode(out))
                                    } else {
                                        String::from("0x")
                                    }
                                } else {
                                    let b = target.as_slice().last().copied().unwrap_or(0);
                                    let word = U256::from(u64::from(b).saturating_mul(777))
                                        .to_be_bytes::<32>();
                                    format!("0x{}", hex::encode(word))
                                };
                                let resp_body = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": result_hex,
                                })
                                .to_string();
                                let wire = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                    resp_body.len()
                                );
                                let _ = stream.write_all(wire.as_bytes()).await;
                            });
                        }
                    }
                }
            });
            (format!("http://127.0.0.1:{port}"), tx)
        }

        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: 1_760_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x42)),
        };
        let holder = Address::repeat_byte(0x11);
        let tokens: Vec<(AssetId, Address)> = (1u8..=6u8)
            .map(|i| {
                let mut raw = [0u8; 20];
                raw[0] = 0x20;
                raw[19] = i;
                let addr = Address::new(raw);
                (AssetId::erc20(Chain::EthereumMainnet, addr), addr)
            })
            .collect();

        // 1. Batched Multicall3 path: 1 HTTP RPC for 6 tokens.
        let calls_mc = Arc::new(AtomicUsize::new(0));
        let (url_mc, stop_mc) =
            spawn_mock(MockMulticallMode::Enabled, None, Arc::clone(&calls_mc)).await;
        let erpc_mc = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(
                    Chain::EthereumMainnet,
                    url::Url::parse(&url_mc).expect("url"),
                )]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("cfg"),
        )
        .expect("erpc");
        let got_mc = super::pinned_token_balances_batch(&erpc_mc, &header, &tokens, holder)
            .await
            .expect("multicall3 batch");
        let _ = stop_mc.send(());
        assert_eq!(
            calls_mc.load(Ordering::Relaxed),
            1,
            "6 tokens must use 1 Multicall3 RPC"
        );
        for &(asset, addr) in &tokens {
            let last = addr.as_slice().last().copied().unwrap_or(0);
            let expected = U256::from(u64::from(last).saturating_mul(777));
            assert_eq!(got_mc.get(&asset), Some(&expected));
        }

        // 2. Subcall revert inside Multicall3 falls back for just that token (1 + 1 = 2 RPCs).
        let fail_tok = tokens.get(2).map(|&(_, addr)| addr);
        let calls_sub = Arc::new(AtomicUsize::new(0));
        let (url_sub, stop_sub) =
            spawn_mock(MockMulticallMode::Enabled, fail_tok, Arc::clone(&calls_sub)).await;
        let erpc_sub = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(
                    Chain::EthereumMainnet,
                    url::Url::parse(&url_sub).expect("url"),
                )]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("cfg"),
        )
        .expect("erpc");
        let got_sub = super::pinned_token_balances_batch(&erpc_sub, &header, &tokens, holder)
            .await
            .expect("subcall fallback");
        let _ = stop_sub.send(());
        assert_eq!(calls_sub.load(Ordering::Relaxed), 2);
        assert_eq!(got_sub, got_mc);

        // 3. Undeployed Multicall3 falls back gracefully to individual eth_call_pinned (1 + 6 = 7 RPCs).
        let calls_fb = Arc::new(AtomicUsize::new(0));
        let (url_fb, stop_fb) =
            spawn_mock(MockMulticallMode::Disabled, None, Arc::clone(&calls_fb)).await;
        let erpc_fb = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(
                    Chain::EthereumMainnet,
                    url::Url::parse(&url_fb).expect("url"),
                )]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("cfg"),
        )
        .expect("erpc");
        let got_fb = super::pinned_token_balances_batch(&erpc_fb, &header, &tokens, holder)
            .await
            .expect("undeployed multicall3 fallback");
        let _ = stop_fb.send(());
        assert_eq!(calls_fb.load(Ordering::Relaxed), 7);
        assert_eq!(got_fb, got_mc);
    }

    #[tokio::test]
    async fn try_join_ordered_bounded_enforces_concurrency_cap_and_first_index_error_order() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        // 1. Verify cap enforcement + ordered results on 24 futures with cap = 6.
        let ok_res: Result<Vec<usize>, usize> = super::try_join_ordered_bounded(
            6,
            (0..24usize).map(|idx| {
                let in_flight = Arc::clone(&in_flight);
                let max_in_flight = Arc::clone(&max_in_flight);
                async move {
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                    max_in_flight.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(if idx % 2 == 0 { 6 } else { 2 }))
                        .await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok(idx.saturating_mul(10))
                }
            }),
        )
        .await;
        let expected: Vec<usize> = (0..24usize).map(|idx| idx.saturating_mul(10)).collect();
        assert_eq!(ok_res, Ok(expected));
        let peak = max_in_flight.load(Ordering::SeqCst);
        assert!(
            (2..=6).contains(&peak),
            "expected peak concurrency in 2..=6, got {peak}"
        );

        // 2. Verify lowest-index error wins even when a higher index fails sooner.
        let err_res: Result<Vec<usize>, usize> = super::try_join_ordered_bounded(
            8,
            (0..8usize).map(|idx| async move {
                match idx {
                    2 => {
                        tokio::time::sleep(Duration::from_millis(12)).await;
                        Err(200)
                    }
                    5 => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        Err(500)
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        Ok(idx)
                    }
                }
            }),
        )
        .await;
        assert_eq!(err_res, Err(200));
    }

    #[tokio::test]
    async fn try_join2_primary_short_circuits_on_gas_quote_error_and_preserves_precedence() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        struct DropGuard(Arc<AtomicBool>);
        impl Drop for DropGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        // 1. Immediate gas-quote error short-circuits without awaiting a permanently pending route
        //    future and drops it immediately without even polling it.
        let dropped = Arc::new(AtomicBool::new(false));
        let route_polled = Arc::new(AtomicBool::new(false));
        let guard = DropGuard(Arc::clone(&dropped));
        let route_fut = {
            let route_polled = Arc::clone(&route_polled);
            async move {
                let _guard = guard;
                route_polled.store(true, Ordering::Release);
                std::future::pending::<Result<usize, &'static str>>().await
            }
        };
        let immediate = tokio::time::timeout(
            Duration::from_secs(1),
            super::try_join2_primary(async { Err::<usize, _>("gas_err") }, route_fut),
        )
        .await;
        assert_eq!(immediate, Ok(Err("gas_err")));
        assert!(
            dropped.load(Ordering::Acquire),
            "pending route future must be dropped immediately on gas_quote failure"
        );
        assert!(
            !route_polled.load(Ordering::Acquire),
            "route future should not even start when gas_quote fails immediately"
        );

        // 2. Gas-quote failing after yielding once cancels an already-polled pending route future.
        let dropped_in_flight = Arc::new(AtomicBool::new(false));
        let in_flight_polled = Arc::new(AtomicBool::new(false));
        let in_flight_guard = DropGuard(Arc::clone(&dropped_in_flight));
        let in_flight_route = {
            let in_flight_polled = Arc::clone(&in_flight_polled);
            async move {
                let _guard = in_flight_guard;
                in_flight_polled.store(true, Ordering::Release);
                std::future::pending::<Result<usize, &'static str>>().await
            }
        };
        let delayed_gas_err = async {
            tokio::task::yield_now().await;
            Err::<usize, _>("gas_err_delayed")
        };
        let delayed = tokio::time::timeout(
            Duration::from_secs(1),
            super::try_join2_primary(delayed_gas_err, in_flight_route),
        )
        .await;
        assert_eq!(delayed, Ok(Err("gas_err_delayed")));
        assert!(
            in_flight_polled.load(Ordering::Acquire),
            "route future must overlap concurrently while gas_quote is in flight"
        );
        assert!(
            dropped_in_flight.load(Ordering::Acquire),
            "in-flight route future must be dropped when gas_quote fails"
        );

        // 3. Route failing first still waits for gas_quote so gas_quote error precedence holds.
        let both_fail = super::try_join2_primary(
            async {
                tokio::task::yield_now().await;
                Err::<usize, _>("gas_err_wins")
            },
            async { Err::<usize, _>("route_err_loses") },
        )
        .await;
        assert_eq!(both_fail, Err("gas_err_wins"));

        // 4. Route failing first propagates when gas_quote succeeds.
        let route_only_fail = super::try_join2_primary(
            async {
                tokio::task::yield_now().await;
                Ok::<usize, &'static str>(42)
            },
            async { Err::<usize, _>("route_err") },
        )
        .await;
        assert_eq!(route_only_fail, Err("route_err"));

        // 5. Route succeeding first still yields gas_quote error when gas_quote fails.
        let gas_only_fail = super::try_join2_primary(
            async {
                tokio::task::yield_now().await;
                Err::<usize, _>("gas_err")
            },
            async { Ok::<usize, &'static str>(99) },
        )
        .await;
        assert_eq!(gas_only_fail, Err("gas_err"));

        // 6. Both succeeding returns both outputs.
        let both_ok = super::try_join2_primary(async { Ok::<usize, &'static str>(42) }, async {
            Ok::<usize, &'static str>(99)
        })
        .await;
        assert_eq!(both_ok, Ok((42, 99)));
    }

    #[derive(Clone, Copy)]
    enum JoinTestScript {
        OkAt(u8),
        ErrAt(u8),
        ForeverPending,
    }

    struct SteppedJoinFuture {
        idx: usize,
        script: JoinTestScript,
        step: std::rc::Rc<std::cell::Cell<u8>>,
        active_now: std::rc::Rc<std::cell::Cell<usize>>,
        peak_active: std::rc::Rc<std::cell::Cell<usize>>,
        started: bool,
    }

    impl Drop for SteppedJoinFuture {
        fn drop(&mut self) {
            if self.started {
                self.active_now.set(self.active_now.get().saturating_sub(1));
            }
        }
    }

    impl Future for SteppedJoinFuture {
        type Output = Result<usize, usize>;

        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            if !self.started {
                self.started = true;
                let now = self.active_now.get().saturating_add(1);
                self.active_now.set(now);
                if now > self.peak_active.get() {
                    self.peak_active.set(now);
                }
            }
            let cur = self.step.get();
            match self.script {
                JoinTestScript::OkAt(ready) if cur >= ready => {
                    std::task::Poll::Ready(Ok(self.idx.saturating_mul(10)))
                }
                JoinTestScript::ErrAt(ready) if cur >= ready => {
                    std::task::Poll::Ready(Err(self.idx))
                }
                JoinTestScript::OkAt(_)
                | JoinTestScript::ErrAt(_)
                | JoinTestScript::ForeverPending => std::task::Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn try_join_ordered_bounded_seven_item_pruning_repro_resolves_immediately() {
        use std::task::{Context, Poll, Waker};
        use std::time::Duration;

        let make_wave = || {
            let step = std::rc::Rc::new(std::cell::Cell::new(0u8));
            let active_now = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let peak_active = std::rc::Rc::new(std::cell::Cell::new(0usize));
            [
                JoinTestScript::OkAt(0),
                JoinTestScript::OkAt(0),
                JoinTestScript::OkAt(0),
                JoinTestScript::OkAt(0),
                JoinTestScript::ErrAt(0),
                JoinTestScript::ForeverPending,
                JoinTestScript::ForeverPending,
            ]
            .into_iter()
            .enumerate()
            .map(move |(idx, script)| SteppedJoinFuture {
                idx,
                script,
                step: std::rc::Rc::clone(&step),
                active_now: std::rc::Rc::clone(&active_now),
                peak_active: std::rc::Rc::clone(&peak_active),
                started: false,
            })
        };

        let mut single_poll_fut = Box::pin(super::try_join_ordered_bounded(
            super::MAX_CONCURRENT_BALANCE_FALLBACKS,
            make_wave(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            single_poll_fut.as_mut().poll(&mut cx),
            Poll::Ready(Err(4)),
            "7-item cancellation wave must poll moved survivors and resolve Err(4) in one poll"
        );

        let timed = tokio::time::timeout(
            Duration::from_secs(1),
            super::try_join_ordered_bounded(super::MAX_CONCURRENT_BALANCE_FALLBACKS, make_wave()),
        )
        .await;
        assert_eq!(timed, Ok(Err(4)));
    }

    #[test]
    fn try_join_ordered_bounded_randomized_permutations_preserve_order_and_never_stall() {
        use std::cell::Cell;
        use std::rc::Rc;
        use std::task::{Context, Poll, Waker};

        let mut rng = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next_u64 = || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let mut cx = Context::from_waker(Waker::noop());
        for case in 0..400usize {
            let len = usize::try_from(next_u64() % 20)
                .unwrap_or(0)
                .saturating_add(1);
            let concurrency = usize::try_from(next_u64() % 16)
                .unwrap_or(0)
                .saturating_add(1);
            let mut scripts = Vec::with_capacity(len);
            let mut earliest_err: Option<usize> = None;

            for idx in 0..len {
                let roll = next_u64() % 100;
                let ready_step = u8::try_from(next_u64() % 4).unwrap_or(0);
                let script = if earliest_err.is_some() && roll < 35 {
                    JoinTestScript::ForeverPending
                } else if roll < 65 {
                    JoinTestScript::OkAt(ready_step)
                } else {
                    if earliest_err.is_none() {
                        earliest_err = Some(idx);
                    }
                    JoinTestScript::ErrAt(ready_step)
                };
                scripts.push(script);
            }

            let expected: Result<Vec<usize>, usize> = earliest_err.map_or_else(
                || Ok((0..len).map(|idx| idx.saturating_mul(10)).collect()),
                Err,
            );
            let prefix_len = earliest_err.map_or(scripts.len(), |idx| idx.saturating_add(1));
            let required_step = scripts
                .iter()
                .take(prefix_len)
                .filter_map(|s| match *s {
                    JoinTestScript::OkAt(r) | JoinTestScript::ErrAt(r) => Some(r),
                    JoinTestScript::ForeverPending => None,
                })
                .max()
                .unwrap_or(0);

            let step = Rc::new(Cell::new(0u8));
            let active_now = Rc::new(Cell::new(0usize));
            let peak_active = Rc::new(Cell::new(0usize));
            let futs = scripts
                .iter()
                .copied()
                .enumerate()
                .map(|(idx, script)| SteppedJoinFuture {
                    idx,
                    script,
                    step: Rc::clone(&step),
                    active_now: Rc::clone(&active_now),
                    peak_active: Rc::clone(&peak_active),
                    started: false,
                });

            let mut join_fut = Box::pin(super::try_join_ordered_bounded(concurrency, futs));
            let mut result = None;
            for cur_step in 0..=4u8 {
                step.set(cur_step);
                if let Poll::Ready(res) = join_fut.as_mut().poll(&mut cx) {
                    result = Some((cur_step, res));
                    break;
                }
                assert!(
                    cur_step < required_step,
                    "case {case} (len={len}, concurrency={concurrency}): stalled at step {cur_step} >= required_step {required_step}"
                );
            }

            assert_eq!(
                result,
                Some((required_step, expected)),
                "case {case} (len={len}, concurrency={concurrency}) resolved unexpectedly"
            );
            assert!(
                peak_active.get() <= concurrency,
                "case {case}: peak concurrency {} exceeded limit {concurrency}",
                peak_active.get()
            );
            drop(join_fut);
            assert_eq!(active_now.get(), 0, "case {case}: leaked active futures");
        }
    }
}
