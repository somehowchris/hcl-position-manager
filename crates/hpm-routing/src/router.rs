//! End-to-end 5-Stage Pure Deterministic Convex Multi-Hop Swap Optimizer (`SPEC-06 §5`).
//!
//! [`ConvexRouter::route`] serves schema 1.x requests; [`ConvexRouter::route_v2`] serves
//! desired-state requests and returns one outcome per residual trade (design §5.5).
//!
//! How much optional search a solve does is set by the request's
//! [`SolveBudget`]: under `SolveBudget::Iterations` the router reads its
//! [`SolveClock`] for telemetry only, so equal inputs give equal plans on every machine
//! (design §5.5).

use std::sync::{Arc, OnceLock};

use alloy_primitives::{U256, U512};
use hpm_domain::{AssetId, Chain};
use hpm_pool_state::{
    BalancerFlavor, HookPolicy, PoolFlags, PoolId, PoolKindTag, PoolSnapshot, ShiftedFlavor,
    SolidlyCurveKind, WrapperMode,
};
use hpm_protocols::math::PoolOverlay;
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::convex::{
    ContinuousSplitCandidate, DualFallback, Stage3PathModelCache, path_supports_readonly_eval,
    quote_path_readonly_u256_with_cache, solve_clarabel_conic_with_cache,
    solve_dual_decomposition_with_fallback,
};
use crate::cover_splits::{CoverTarget, EXACT_GRID_CEILING, pool_disjoint, search_cover_splits};
use crate::cow::{
    CowNettingOutcome, NetExternalTrade, allocate_proceeds_to_demands, allocate_trade_proceeds,
    flow_only_residuals, resolve_asset_token_id, run_cow_netting,
};
use crate::error::RoutingError;
use crate::exact_out::{CoverOutcome, ExactOutSolution, search_least_cover};
use crate::gas::{
    BudgetGate, EvaluatedActiveSet, ExecutionBackendKind, GasContext, GasPricingMode,
    HolderFunding, PortfolioGasPools, ResolvedGasPricer, RoutingDaModel, STAGE3_INFEASIBLE,
    apply_leg_gas_and_da_bytes, certify_single_path_optimality, cmp_leg_order,
    compute_concave_gross_upper_bound, compute_discontinuous_gas_cost_for_legs,
    compute_min_two_leg_gas_out_token, evaluate_active_set_with_pricer_and_cache,
    evaluate_single_path_incumbents, finalize_single_path_incumbents, min_single_path_fee_wei,
    price_execution_layout, same_leg_signature, same_topology,
    search_active_sets_with_precomputed_singles, validate_request_gas_pricing,
};
use crate::num::u256_mul_div_floor;
use crate::replay::{
    PoolStateOverlay, PreparedHopQuoteCache, ProbeOutput, ShapeProbe, SnapshotView, SplitShape,
    allocate_monotone_into, enforce_reference_floors, replay_split_at_guaranteed_inputs,
    tie_first_index, widen,
};
use crate::subgraph::{
    CandidatePath, CandidateSubgraph, CurveBasePoolIndex, DirectScreenContext, GraphRoutingIndex,
    MAX_CANDIDATE_PATHS, RoutingScratchpad, Stage1PrefixCache, TradeSubgraphRequest,
    extract_candidate_subgraph_for_trade_with_cache, extract_hydration_subgraph,
    normalized_pool_score_in_view, validate_path_endpoints,
};
use crate::types::{
    ConvexBackendUsed, FinalistLimit, NettingMode, PortfolioFinalist, RevmVerificationState,
    RouteCandidate, RoutePlan, RouteRequest, RoutedTrade, RoutingResult, RoutingResultV2,
    SolveBudget, SolveClock, SolverTelemetry, SwapDemandKind, SwapLeg, SwapRouter, TradeOutcome,
    route_candidate_id,
};

/// Pure deterministic RPC-free convex CFMM multi-hop router (`SPEC-06`).
///
/// Reuses a pre-allocated [`RoutingScratchpad`] (`bumpalo::Bump`) across solves to eliminate
/// allocator contention on hot routing loops (`ADR-024`). Its [`SolveClock`] feeds telemetry and
/// [`SolveBudget::WallClock`] deadlines; it defaults to the process monotonic clock.
#[derive(Debug)]
pub struct ConvexRouter {
    scratch: RoutingScratchpad,
    portfolio_workers: Vec<Option<PortfolioWorker>>,
    clock: SolveClock,
    policy: ExecutionPolicy,
}

#[derive(Clone, Copy, Debug)]
struct ExecutionPolicy {
    backend: ExecutionBackendKind,
    pricing: Option<(GasPricingMode, RoutingDaModel)>,
    require_executable_venue: bool,
    holder_funding: Option<HolderFunding>,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            backend: ExecutionBackendKind::PrivateExecutorMulticall,
            pricing: None,
            require_executable_venue: false,
            holder_funding: None,
        }
    }
}

impl ExecutionPolicy {
    const fn gas(self, request: &RouteRequest, token: hpm_pool_state::TokenId) -> GasContext {
        let ctx = GasContext::new(
            request.gas_price_wei,
            request.l1_base_fee_wei,
            request.base_currency,
            token,
        )
        .with_backend(self.backend);
        let ctx = if let Some(funding) = self.holder_funding {
            ctx.with_holder_funding(funding)
        } else {
            ctx
        };
        match self.pricing {
            Some((mode, model)) => ctx.with_pricing(mode, model),
            None => ctx,
        }
    }
}

impl Default for ConvexRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ConvexRouter {
    /// Constructs a new [`ConvexRouter`] with a default 64 KiB `bumpalo` scratchpad.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(SolveClock::default())
    }

    /// Constructs a [`ConvexRouter`] with an explicit scratchpad byte capacity.
    #[must_use]
    pub fn with_scratchpad_bytes(bytes: usize) -> Self {
        Self {
            scratch: RoutingScratchpad::with_capacity(bytes),
            portfolio_workers: Vec::new(),
            clock: SolveClock::default(),
            policy: ExecutionPolicy::default(),
        }
    }

    /// Constructs a router reading `clock` for telemetry and wall-clock deadlines.
    #[must_use]
    pub fn with_clock(clock: SolveClock) -> Self {
        Self {
            scratch: RoutingScratchpad::new(),
            portfolio_workers: Vec::new(),
            clock,
            policy: ExecutionPolicy::default(),
        }
    }

    /// Configures transaction batching for subsequent solves. Direct holder sequences
    /// pass false because each leg pays a new transaction's cold gas.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "matches GasContext::atomic_tx_batching"
    )]
    pub const fn set_atomic_tx_batching(&mut self, atomic_tx_batching: bool) {
        self.policy.backend = if atomic_tx_batching {
            ExecutionBackendKind::PrivateExecutorMulticall
        } else {
            ExecutionBackendKind::DirectHolderSequence
        };
    }

    /// Configures how subsequent candidates are funded and dispatched.
    pub const fn set_execution_backend(&mut self, backend: ExecutionBackendKind) {
        self.policy.backend = backend;
    }

    /// Supplies rollup pricing for subsequent requests. Execution price comes from the request.
    pub const fn set_gas_pricing(&mut self, mode: GasPricingMode, da_model: RoutingDaModel) {
        self.policy.pricing = Some((mode, da_model));
    }

    /// Overrides whether an atomic backend pulls input from a distinct holder.
    pub const fn set_holder_funding(&mut self, funding: HolderFunding) {
        self.policy.holder_funding = Some(funding);
    }

    /// Restricts candidate pools to verified executable venue provenance when enabled.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "enables or disables a single provenance filter"
    )]
    pub const fn set_require_executable_venue(&mut self, require: bool) {
        self.policy.require_executable_venue = require;
    }

    /// Screens the residual trade paths for pools with missing tick or bin pages.
    ///
    /// After editing CSR locators in place, call [`PoolSnapshot::bump_venue_meta_revision`]
    /// before reusing this router. Page coverage is read from the snapshot on every call.
    ///
    /// # Errors
    ///
    /// Returns a routing error if the request is inconsistent with the snapshot.
    pub fn candidate_pools_for_hydration(
        &mut self,
        snapshot: &PoolSnapshot,
        request: &RouteRequest,
    ) -> Result<Vec<PoolId>, RoutingError> {
        validate_request(snapshot, request)?;
        // A single sale can often rule out missing pages from just its two
        // endpoint rows. Defer any netting error until the usual global probe
        // has established that hydration matters. Keep large portfolios lazy.
        let net = || run_cow_netting(snapshot, &request.demands, request.netting);
        let single = (request.demands.len() == 1).then(net);
        if let Some(Ok(cow)) = &single
            && cow
                .external_trades
                .iter()
                .all(|trade| endpoints_cover_route_pages(snapshot, trade, request.max_hops))
        {
            return Ok(Vec::new());
        }
        let mut eligible = self.scratch.filter_eligible_pools_for_request(
            snapshot,
            request.exclude_protocols,
            request.exclude_protocol_ids,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        if request
            .filter_flags
            .contains(hpm_pool_state::SubgraphFilterFlags::REQUIRE_ACTIVE)
            && snapshot
                .uni_v3
                .flavor
                .contains(&hpm_pool_state::ClmmFlavor::EkuboQ128)
        {
            let pending = self.scratch.filter_eligible_pools_for_request(
                snapshot,
                request.exclude_protocols,
                request.exclude_protocol_ids,
                request
                    .filter_flags
                    .without(hpm_pool_state::SubgraphFilterFlags::REQUIRE_ACTIVE),
                request.allowed_pools.as_ref(),
            );
            let candidates = self.scratch.route_page_candidates(snapshot, &pending);
            eligible.extend(candidates.iter().filter(|&id| {
                let pool = PoolId(id);
                snapshot.csr.locator(pool).is_some_and(|loc| {
                    loc.protocol_tag == PoolKindTag::UniV3
                        && usize::try_from(loc.row_index).is_ok_and(|row| {
                            snapshot.uni_v3.flavor_at(row)
                                == Some(hpm_pool_state::ClmmFlavor::EkuboQ128)
                        })
                        && snapshot.needs_route_pages(pool)
                })
            }));
        }
        if self.policy.require_executable_venue {
            self.scratch
                .retain_executable_venues(snapshot, &mut eligible);
        }
        if !self
            .scratch
            .route_page_candidates(snapshot, &eligible)
            .iter()
            .any(|id| snapshot.needs_route_pages(PoolId(id)))
        {
            return Ok(Vec::new());
        }
        let cow = single.unwrap_or_else(net)?;
        let mut missing = RoaringBitmap::new();
        for trade in &cow.external_trades {
            let subgraph = extract_hydration_subgraph(
                snapshot,
                &eligible,
                trade.token_in_id,
                trade.token_out_id,
                request.max_hops,
                request.path_families,
                &mut self.scratch,
            )?;
            missing.extend(
                subgraph
                    .pools
                    .into_iter()
                    .filter(|&pool| snapshot.needs_route_pages(pool))
                    .map(|pool| pool.0),
            );
        }
        Ok(missing.into_iter().map(PoolId).collect())
    }

    /// Runs the complete 5-stage deterministic pipeline over an immutable pinned [`PoolSnapshot`]:
    /// - **Stage 0**: Internal `CoW` portfolio netting (`FC-06`, `hpm-kernel::verify_netting_rewrite`)
    /// - **Stage 1**: Roaring bitmap + CSR bounded-$K$-hop subgraph pruning (`bumpalo` arena)
    /// - **Stage 2**: Continuous convex relaxation (`clarabel` CSC conic + KKT / Frank-Wolfe / Dual Decomposition)
    /// - **Stage 3**: Discontinuous fixed-gas active-set pruning (drops unprofitable dust splits)
    /// - **Stage 4**: Exact `U256` sequential replay against mutable pool overlay (zero double-quoting)
    /// - **Stage 5**: Deterministic Top-$M$ finalist ranking ready for local REVM verification
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError`] (`DiagCode::E6010` when infeasible, `E3020` on request/pin mismatch).
    pub fn route(
        &mut self,
        snapshot: &PoolSnapshot,
        request: &RouteRequest,
    ) -> Result<RoutingResult, RoutingError> {
        let Self {
            scratch,
            portfolio_workers,
            clock,
            policy,
        } = self;
        let gate = BudgetGate::new(request.budget, clock);
        let total_start = gate.now_us();
        validate_request(snapshot, request)?;
        let has_exact_out = request
            .demands
            .iter()
            .any(|demand| demand.kind != SwapDemandKind::SpendBucket);

        let chain = Chain::from_chain_id(snapshot.header.chain_id)
            .map_err(|_| RoutingError::InvalidSnapshot("unsupported snapshot chain_id"))?;

        // === Stage 0: Internal Portfolio CoW Netting ===
        let cow = run_cow_netting(
            snapshot,
            &request.demands,
            if has_exact_out {
                NettingMode::FlowOnly
            } else {
                request.netting
            },
        )?;
        let cow_pairs = u32::try_from(cow.records.len()).unwrap_or(u32::MAX);

        // Fast exit: 100% of opposing demands settled internally at zero AMM fee!
        if cow.external_trades.is_empty() {
            return build_cow_only_result(snapshot, request, &cow, cow_pairs, &gate, total_start);
        }

        // === Stage 1: Roaring Bitmap Eligible Pool Intersection (< 5 µs) ===
        let s1_t0 = gate.now_us();
        let mut eligible = scratch.filter_eligible_pools_for_request(
            snapshot,
            request.exclude_protocols,
            request.exclude_protocol_ids,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        if policy.require_executable_venue {
            scratch.retain_executable_venues(snapshot, &mut eligible);
        }
        let bitmap_us = gate.elapsed_us(s1_t0);
        let ctx = SolveCtx {
            gate: &gate,
            chain,
            request,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(snapshot),
            policy: *policy,
        };
        let progress = Progress {
            bitmap_us,
            cow_pairs,
            total_start,
        };

        // Single net external trade (common case: returns full Top-M finalist ranking!).
        if !has_exact_out
            && cow.external_trades.len() == 1
            && let Some(trade) = cow.external_trades.first()
        {
            return Self::route_single_net_trade(scratch, &ctx, snapshot, &cow, trade, progress);
        }

        // Multiple distinct net external trade pairs: solve each pair and execute ALL chosen legs
        // through ONE shared mutable PoolStateOverlay so shared hub pools NEVER double-quote!
        Self::route_multi_net_trades(
            scratch,
            portfolio_workers,
            &ctx,
            snapshot,
            &cow,
            if has_exact_out {
                PortfolioFloors::ReferenceAll
            } else {
                PortfolioFloors::Cow(&cow)
            },
            progress,
        )
    }

    /// Routes a desired-state request (design §5.5): one [`TradeOutcome`] per residual trade.
    ///
    /// The request must use [`NettingMode::FlowOnly`] and [`SolveBudget::Iterations`]: the flow
    /// pass has netted, so spend buckets of one pair are merged and their proceeds split pro
    /// rata, nothing else is netted, and equal inputs give equal outcomes on every machine.
    /// Trades are solved in snapshot-token order on one working copy of the snapshot, so a pool
    /// shared by two trades is never quoted twice from stale state. A trade without an admissible
    /// route, or whose floors fall below a contributor's scaled reference floor, comes back
    /// [`TradeOutcome::Unroutable`] with its reason while the other trades still route. A merged
    /// trade routes or carries over as a whole: its contributors trade one pair at one price, so
    /// one contributor's price-deviation breach carries every contributor over with that reason.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError`] only for faults of the request or the snapshot as a whole
    /// ([`RoutingError::is_trade_local`] is `false`), for example a pin mismatch (`E3020`).
    pub fn route_v2(
        &mut self,
        snapshot: &PoolSnapshot,
        request: &RouteRequest,
    ) -> Result<RoutingResultV2, RoutingError> {
        let Self {
            scratch,
            portfolio_workers,
            clock,
            policy,
        } = self;
        let gate = BudgetGate::new(request.budget, clock);
        let total_start = gate.now_us();
        validate_request(snapshot, request)?;
        validate_v2_request(request)?;
        // Every trade values its gas in the base currency: an unpriced base fails the request
        // once, before any trade, whether or not a trade remains to route.
        validate_request_gas_pricing(snapshot, policy.gas(request, hpm_pool_state::TokenId(0)))?;
        let chain = Chain::from_chain_id(snapshot.header.chain_id)
            .map_err(|_| RoutingError::InvalidSnapshot("unsupported snapshot chain_id"))?;

        let residuals = flow_only_residuals(snapshot, &request.demands)?;
        let s1_t0 = gate.now_us();
        // Every path needs a pool at both ends. Only an empty row in the full CSR proves
        // isolation. An unavailable row or a pool missing from a screening index does not.
        let isolated = |token| matches!(snapshot.pools_for_token(token), Some([]));
        let mut eligible = RoaringBitmap::new();
        if residuals
            .trades
            .iter()
            .any(|trade| !isolated(trade.token_in_id) && !isolated(trade.token_out_id))
        {
            eligible = scratch.filter_eligible_pools_for_request(
                snapshot,
                request.exclude_protocols,
                request.exclude_protocol_ids,
                request.filter_flags,
                request.allowed_pools.as_ref(),
            );
            if policy.require_executable_venue {
                scratch.retain_executable_venues(snapshot, &mut eligible);
            }
        }
        let ctx = SolveCtx {
            gate: &gate,
            chain,
            request,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(snapshot),
            policy: *policy,
        };
        let progress = Progress {
            bitmap_us: gate.elapsed_us(s1_t0),
            cow_pairs: 0,
            total_start,
        };

        let block_hash = snapshot.header.block_hash.to_b256();
        let (mut trades, finalists) = if eligible.is_empty() {
            let mut trades = Vec::with_capacity(residuals.trades.len());
            for trade in &residuals.trades {
                validate_path_endpoints(snapshot, trade.token_in_id, trade.token_out_id)?;
                trades.push(unroutable_trade(
                    trade,
                    no_eligible_paths(trade, request.max_hops),
                )?);
            }
            (trades, Vec::new())
        } else {
            let mut portfolio = search_portfolio(
                scratch,
                portfolio_workers,
                &ctx,
                snapshot,
                &residuals.trades,
                progress,
                PortfolioFloors::Reference,
            )?;
            let finalists = portfolio.finalists(block_hash);
            (portfolio.take_best_outcomes(&residuals.trades)?, finalists)
        };
        for &demand_index in &residuals.absent {
            trades.push(TradeOutcome::Unroutable {
                contributors: contributor_indices(core::iter::once(demand_index))?,
                reason: RoutingError::TokenAbsent { demand_index },
            });
        }

        Ok(RoutingResultV2 {
            trades,
            finalists,
            snapshot_block_hash: block_hash,
        })
    }

    fn route_single_net_trade(
        scratch: &mut RoutingScratchpad,
        ctx: &SolveCtx<'_, '_>,
        snapshot: &PoolSnapshot,
        cow: &CowNettingOutcome,
        trade: &NetExternalTrade,
        progress: Progress,
    ) -> Result<RoutingResult, RoutingError> {
        let request = ctx.request;
        let view = SnapshotView::base(snapshot);
        let mut pricer = ctx.gas_pools.pricer();
        let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
        let paths = trade_paths_with_pricer(
            scratch,
            ctx,
            view,
            trade,
            Some(&mut pricer),
            Some(&mut hop_cache),
            None,
        )?;
        let cert_floor = single_net_trade_cert_floor(request, cow, trade);
        let found = search_trade_with_pricer(
            scratch,
            ctx,
            view,
            trade,
            &paths.subgraph,
            trade.amount_in,
            &mut pricer,
            &mut hop_cache,
            cert_floor,
        )?
        .nonempty()?;

        // Compute best spot reference output for integer price_impact_bps telemetry.
        let best_spot_out = best_spot_reference_output_with_cache(
            view,
            &paths.subgraph.paths,
            trade.amount_in,
            &mut hop_cache,
        );
        let total_us = ctx.gate.elapsed_us(progress.total_start);

        // Stage 5: Assemble Top-M finalists enforcing per-position post-slippage `min_amount_out`
        // bounds strictly against each candidate's emitted enforceable terminal leg floors!
        let mut finalists: SmallVec<[RouteCandidate; 4]> = SmallVec::new();
        let mut top_insufficient_err: Option<RoutingError> = None;
        for eval in found.ranked {
            let allocations = match allocate_proceeds_to_demands(
                &request.demands,
                cow,
                &[eval.replay.total_amount_out],
                &[eval.replay.total_min_amount_out],
            ) {
                Ok(allocs) => allocs,
                Err(err @ RoutingError::InsufficientOutput { .. }) => {
                    if top_insufficient_err.is_none() {
                        top_insufficient_err = Some(err);
                    }
                    continue;
                }
                Err(_) => continue,
            };

            if finalists
                .iter()
                .any(|candidate| same_topology(&candidate.plan.legs, &eval.replay.legs))
            {
                continue;
            }

            let mut net_in = SmallVec::new();
            net_in.push((trade.token_in, eval.replay.total_amount_in));
            let mut net_out = SmallVec::new();
            net_out.push((trade.token_out, eval.replay.total_amount_out));

            let impact_bps = compute_price_impact_bps(best_spot_out, eval.replay.total_amount_out);
            let plan = RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: snapshot.header.block_hash.to_b256(),
                legs: eval.replay.legs,
                cow_netting: cow.records.clone(),
                position_allocations: allocations,
                net_in_by_token: net_in,
                net_out_by_token: net_out,
                expected_gas_units: eval.total_gas_units,
                gas_cost_base: eval.gas_cost_base,
                gas_cost_out_token: eval.gas_cost_out_token,
                net_output_after_gas: eval.net_output_after_gas,
                price_impact_bps: impact_bps,
                telemetry: paths.telemetry(found.stats, progress, total_us, eval.backend),
            };
            let rank = u8::try_from(finalists.len().saturating_add(1)).unwrap_or(u8::MAX);
            finalists.push(RouteCandidate {
                rank,
                plan,
                revm_verified: RevmVerificationState::PendingSimulation,
            });
            if finalists.len() >= usize::from(request.top_m_candidates) {
                break;
            }
        }

        complete_route_result(finalists, || {
            top_insufficient_err.unwrap_or_else(|| {
                RoutingError::Infeasible(
                    "no candidate route met per-position min_amount_out bounds".to_owned(),
                )
            })
        })
    }

    fn route_multi_net_trades(
        scratch: &mut RoutingScratchpad,
        portfolio_workers: &mut Vec<Option<PortfolioWorker>>,
        ctx: &SolveCtx<'_, '_>,
        snapshot: &PoolSnapshot,
        cow: &CowNettingOutcome,
        floors: PortfolioFloors<'_>,
        progress: Progress,
    ) -> Result<RoutingResult, RoutingError> {
        let portfolio = search_portfolio(
            scratch,
            portfolio_workers,
            ctx,
            snapshot,
            &cow.external_trades,
            progress,
            floors,
        )?;
        let mut finalists: SmallVec<[RouteCandidate; 4]> = SmallVec::new();
        for prefix in &portfolio.prefixes {
            let trades: Vec<_> = portfolio.routes(prefix).collect();
            if trades.len() != cow.external_trades.len() {
                break;
            }
            let plan = build_portfolio_plan(ctx, snapshot, cow, &trades, floors)?;
            finalists.push(RouteCandidate {
                rank: u8::try_from(finalists.len().saturating_add(1)).unwrap_or(FinalistLimit::MAX),
                plan,
                revm_verified: RevmVerificationState::PendingSimulation,
            });
        }
        complete_route_result(finalists, || {
            RoutingError::Infeasible("no complete executable portfolio".to_owned())
        })
    }
}

fn complete_route_result(
    finalists: SmallVec<[RouteCandidate; 4]>,
    unavailable: impl FnOnce() -> RoutingError,
) -> Result<RoutingResult, RoutingError> {
    let best = finalists.first().ok_or_else(unavailable)?.plan.clone();
    Ok(RoutingResult { best, finalists })
}

#[derive(Clone, Copy)]
enum PortfolioFloors<'a> {
    Reference,
    ReferenceAll,
    Cow(&'a CowNettingOutcome),
}

enum PortfolioStep {
    Routed(Arc<RoutedTrade>),
    Unroutable(RoutingError),
}

#[derive(Default)]
struct PortfolioPrefix {
    steps: SmallVec<[usize; 8]>,
    routed: usize,
    rank_sum: usize,
}

struct PortfolioSearch {
    prefixes: Vec<PortfolioPrefix>,
    steps: Vec<Option<PortfolioStep>>,
}

impl PortfolioSearch {
    fn routes(&self, prefix: &PortfolioPrefix) -> impl Iterator<Item = &Arc<RoutedTrade>> {
        self.route_steps(prefix).map(|(_, trade)| trade)
    }

    fn route_steps(
        &self,
        prefix: &PortfolioPrefix,
    ) -> impl Iterator<Item = (usize, &Arc<RoutedTrade>)> {
        prefix
            .steps
            .iter()
            .filter_map(|&index| match self.steps.get(index)?.as_ref()? {
                PortfolioStep::Routed(trade) => Some((index, trade)),
                PortfolioStep::Unroutable(_) => None,
            })
    }

    fn extend(
        &mut self,
        prefix: &PortfolioPrefix,
        step: PortfolioStep,
        rank: usize,
    ) -> PortfolioPrefix {
        let mut steps: SmallVec<[usize; 8]> = prefix.steps.iter().copied().collect();
        steps.push(self.steps.len());
        let routed = prefix
            .routed
            .saturating_add(usize::from(matches!(step, PortfolioStep::Routed(_))));
        self.steps.push(Some(step));
        PortfolioPrefix {
            steps,
            routed,
            rank_sum: prefix.rank_sum.saturating_add(rank),
        }
    }

    fn finalists(&self, block_hash: alloy_primitives::B256) -> Vec<PortfolioFinalist> {
        let max_routed = self.prefixes.first().map_or(0, |prefix| prefix.routed);
        self.prefixes
            .iter()
            .filter(|prefix| prefix.routed == max_routed && max_routed > 0)
            .enumerate()
            .map(|(index, prefix)| {
                let trades: Vec<_> = self.routes(prefix).map(Arc::clone).collect();
                PortfolioFinalist {
                    rank: u8::try_from(index.saturating_add(1)).unwrap_or(FinalistLimit::MAX),
                    candidate_id: route_candidate_id(
                        block_hash,
                        trades.iter().flat_map(|trade| trade.legs.iter()),
                    ),
                    trades,
                }
            })
            .collect()
    }

    fn take_best_outcomes(
        &mut self,
        trades: &[NetExternalTrade],
    ) -> Result<Vec<TradeOutcome>, RoutingError> {
        let Some(best) = self.prefixes.first() else {
            return Ok(Vec::new());
        };
        trades
            .iter()
            .zip(&best.steps)
            .map(
                |(trade, &index)| match self.steps.get_mut(index).and_then(Option::take) {
                    Some(PortfolioStep::Routed(routed)) => {
                        Ok(TradeOutcome::Routed(Box::new(routed.as_ref().clone())))
                    }
                    Some(PortfolioStep::Unroutable(reason)) => unroutable_trade(trade, reason),
                    None => Err(RoutingError::InvariantViolated(
                        "portfolio result is missing a trade",
                    )),
                },
            )
            .collect()
    }
}

fn unroutable_trade(
    trade: &NetExternalTrade,
    reason: RoutingError,
) -> Result<TradeOutcome, RoutingError> {
    Ok(TradeOutcome::Unroutable {
        contributors: contributor_indices(trade.contributors.iter().map(|&(idx, _)| idx))?,
        reason,
    })
}

#[derive(Debug)]
struct PortfolioWorker {
    scratch: RoutingScratchpad,
}

impl PortfolioWorker {
    fn new() -> Self {
        Self {
            scratch: RoutingScratchpad::new(),
        }
    }
}

fn build_prefix_overlay<'a>(
    snapshot: &'a PoolSnapshot,
    priors: &[(usize, &Arc<RoutedTrade>)],
) -> Result<PoolOverlay<'a>, RoutingError> {
    let mut overlay = PoolOverlay::new(snapshot);
    for &(_, prior) in priors {
        commit_legs_to_overlay(&mut overlay, &prior.legs)?;
    }
    Ok(overlay)
}

/// Plain Curve swaps update one pool. Keep rebuilding prefixes for metapools,
/// which can write a linked base pool too, and for unknown or missing metadata.
fn is_plain_curve_pool(snapshot: &PoolSnapshot, pool: PoolId) -> bool {
    use hpm_pool_state::CurveStableFlavor;

    let flavor = snapshot
        .csr
        .locator(pool)
        .filter(|loc| loc.protocol_tag == PoolKindTag::CurveNg)
        .and_then(|loc| usize::try_from(loc.row_index).ok())
        .and_then(|row| snapshot.curve_ng.flavor_at(row));
    matches!(
        flavor,
        Some(CurveStableFlavor::StableNg | CurveStableFlavor::V1Plain)
    )
}

/// Extend a single, unbranched prefix. Each leg here updates only its own pool.
/// Keep first-touch order, replacing a repeated pool's score after the entire trade commits.
fn advance_prefix_overlay(
    overlay: &mut PoolOverlay<'_>,
    scores: &mut SmallVec<[(PoolId, u64); 16]>,
    prior: &RoutedTrade,
) -> Result<(), RoutingError> {
    commit_legs_to_overlay(overlay, &prior.legs)?;
    let view = SnapshotView::with_overlay(overlay);
    for leg in &prior.legs {
        let pid = leg.pool_id;
        let score = normalized_pool_score_in_view(view, pid);
        if let Some((_, previous)) = scores.iter_mut().find(|(id, _)| *id == pid) {
            *previous = score;
        } else {
            scores.push((pid, score));
        }
    }
    debug_assert_eq!(
        scores.len(),
        overlay.touched_pool_count(),
        "each pool touched by the prefix needs a live depth score"
    );
    Ok(())
}

fn collect_prefix_mutated_pools(
    snapshot: &PoolSnapshot,
    curve_base_index: &CurveBasePoolIndex,
    prior_lists: &[PrefixStepList<'_>],
) -> SmallVec<[PoolId; 64]> {
    let mut mutated: SmallVec<[PoolId; 64]> = SmallVec::new();
    for priors in prior_lists {
        for &(_, prior) in priors {
            for leg in &prior.legs {
                if !mutated.contains(&leg.pool_id) {
                    mutated.push(leg.pool_id);
                }
            }
        }
    }
    curve_base_index.expand_mutated(snapshot, &mut mutated);
    mutated
}

#[derive(Clone, Copy)]
struct ThreadSolveParams<'a> {
    budget: SolveBudget,
    deadline_us: u64,
    mono_clock: crate::types::MonotonicClock,
    chain: Chain,
    request: &'a RouteRequest,
    eligible: &'a RoaringBitmap,
    gas_pools: &'a PortfolioGasPools<'a>,
    policy: ExecutionPolicy,
    base_graph: Option<&'a Arc<GraphRoutingIndex>>,
    prefix_cache: Option<&'a Stage1PrefixCache>,
}

/// Returns the bounded total worker count (including the calling thread) for parallel
/// portfolio prefix evaluation (`<= min(prefix_count, parallelism)`, at least 1).
/// Extra OS threads spawned via `Builder::spawn_scoped` is `worker_count - 1`.
const fn portfolio_worker_count(prefix_count: usize, parallelism: usize) -> usize {
    let bounded = if prefix_count < parallelism {
        prefix_count
    } else {
        parallelism
    };
    if bounded == 0 { 1 } else { bounded }
}

#[derive(Clone, Copy)]
enum PortfolioSpawnPolicy {
    OsScoped,
    #[cfg(test)]
    ForceSpawnFailure,
}

type PrefixStepList<'a> = SmallVec<[(usize, &'a Arc<RoutedTrade>); 8]>;

#[expect(
    clippy::too_many_arguments,
    reason = "bounded scoped-thread portfolio chunk evaluator with fallible spawn and serial fallback"
)]
fn evaluate_portfolio_prefixes(
    snapshot: &PoolSnapshot,
    workers: &mut Vec<Option<PortfolioWorker>>,
    prior_lists: &[PrefixStepList<'_>],
    shared_params: ThreadSolveParams<'_>,
    trade: &NetExternalTrade,
    progress: Progress,
    floors: PortfolioFloors<'_>,
    parallelism: usize,
    spawn_policy: PortfolioSpawnPolicy,
) -> Vec<Option<Result<Vec<RoutedTrade>, RoutingError>>> {
    let count = prior_lists.len();
    let worker_count = portfolio_worker_count(count, parallelism);
    let chunk_size = count.div_ceil(worker_count).max(1);
    let actual_workers = count.div_ceil(chunk_size);
    while workers.len() < actual_workers {
        workers.push(None);
    }

    let mut outcomes: Vec<Option<Result<Vec<RoutedTrade>, RoutingError>>> =
        (0..count).map(|_| None).collect();

    std::thread::scope(|s| {
        let mut iter = workers
            .iter_mut()
            .take(actual_workers)
            .zip(prior_lists.chunks(chunk_size))
            .zip(outcomes.chunks_mut(chunk_size));
        let first = iter.next();
        for ((worker_slot, priors_chunk), out_chunk) in iter {
            let run_chunk = move || {
                let worker = worker_slot.get_or_insert_with(PortfolioWorker::new);
                for (priors, out_slot) in priors_chunk.iter().zip(out_chunk.iter_mut()) {
                    *out_slot = Some(run_prefix_worker(
                        snapshot,
                        worker,
                        priors,
                        shared_params,
                        trade,
                        progress,
                        floors,
                    ));
                }
            };
            let spawn_res = match spawn_policy {
                PortfolioSpawnPolicy::OsScoped => {
                    std::thread::Builder::new().spawn_scoped(s, run_chunk)
                }
                #[cfg(test)]
                PortfolioSpawnPolicy::ForceSpawnFailure => {
                    drop(run_chunk);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "simulated thread spawn failure",
                    ))
                }
            };
            // On OS thread spawn failure, leave `out_chunk` as `None`; serial fallback below
            // evaluates every remaining prefix deterministically without panicking.
            let _ = spawn_res;
        }
        if let Some(((worker_slot, priors_chunk), out_chunk)) = first {
            let worker = worker_slot.get_or_insert_with(PortfolioWorker::new);
            for (priors, out_slot) in priors_chunk.iter().zip(out_chunk.iter_mut()) {
                *out_slot = Some(run_prefix_worker(
                    snapshot,
                    worker,
                    priors,
                    shared_params,
                    trade,
                    progress,
                    floors,
                ));
            }
        }
    });

    // Serial fallback for any chunk whose OS thread spawn failed.
    if outcomes.iter().any(Option::is_none)
        && let Some(worker_slot) = workers.first_mut()
    {
        let worker = worker_slot.get_or_insert_with(PortfolioWorker::new);
        for (priors, out_slot) in prior_lists.iter().zip(outcomes.iter_mut()) {
            if out_slot.is_none() {
                *out_slot = Some(run_prefix_worker(
                    snapshot,
                    worker,
                    priors,
                    shared_params,
                    trade,
                    progress,
                    floors,
                ));
            }
        }
    }

    outcomes
}

static AVAILABLE_PARALLELISM: OnceLock<usize> = OnceLock::new();

fn cached_available_parallelism() -> usize {
    *AVAILABLE_PARALLELISM.get_or_init(|| {
        std::thread::available_parallelism().map_or(1, core::num::NonZeroUsize::get)
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "beam search orchestrator with zero-clone sparse overlay, Stage-1 prefix cache, and deterministic scoped parallelism"
)]
fn search_portfolio(
    scratch: &mut RoutingScratchpad,
    workers: &mut Vec<Option<PortfolioWorker>>,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trades: &[NetExternalTrade],
    progress: Progress,
    floors: PortfolioFloors<'_>,
) -> Result<PortfolioSearch, RoutingError> {
    let mut search = PortfolioSearch {
        prefixes: vec![PortfolioPrefix::default()],
        steps: Vec::new(),
    };
    let limit = usize::from(ctx.request.top_m_candidates);
    let parallelism = cached_available_parallelism();
    let mono_parts =
        if matches!(ctx.request.budget, SolveBudget::Iterations { .. }) && parallelism >= 2 {
            ctx.gate.monotonic_parts()
        } else {
            None
        };
    let base_graph = (trades.len() >= 2).then(|| scratch.ensure_graph_index(snapshot));
    let curve_base_index = CurveBasePoolIndex::build(snapshot);
    let mut overlay = PoolOverlay::new(snapshot);
    let mut scores = SmallVec::new();
    let mut reuse_prefix = true;

    for trade in trades {
        let mut next = Vec::new();
        let mut rejected = None;
        let prefixes = core::mem::take(&mut search.prefixes);

        let prefix_cache = if prefixes.len() >= 2 {
            // Once histories diverge, rebuild each independently even if the beam narrows.
            reuse_prefix = false;
            let prior_lists: Vec<PrefixStepList<'_>> = prefixes
                .iter()
                .map(|prefix| search.route_steps(prefix).collect())
                .collect();
            let mutated_union =
                collect_prefix_mutated_pools(snapshot, &curve_base_index, &prior_lists);
            let mut base_pricer = ctx.gas_pools.pricer();
            let screen = DirectScreenContext {
                amount_in: trade.amount_in,
                gas: gas_context(ctx, trade),
            };
            Stage1PrefixCache::build(
                snapshot,
                ctx.eligible,
                TradeSubgraphRequest {
                    src: trade.token_in_id,
                    dst: trade.token_out_id,
                    max_hops: ctx.request.max_hops,
                    families: ctx.request.path_families,
                    screen: Some(screen),
                },
                &mutated_union,
                Some(&curve_base_index),
                Some(&mut base_pricer),
                scratch,
            )
        } else {
            None
        };

        if prefixes.len() >= 2
            && let Some((budget, deadline_us, mono_clock)) = mono_parts
        {
            let shared_params = ThreadSolveParams {
                budget,
                deadline_us,
                mono_clock,
                chain: ctx.chain,
                request: ctx.request,
                eligible: ctx.eligible,
                gas_pools: ctx.gas_pools,
                policy: ctx.policy,
                base_graph: base_graph.as_ref(),
                prefix_cache: prefix_cache.as_ref(),
            };
            let outcomes = {
                let prior_lists: Vec<PrefixStepList<'_>> = prefixes
                    .iter()
                    .map(|prefix| search.route_steps(prefix).collect())
                    .collect();
                evaluate_portfolio_prefixes(
                    snapshot,
                    workers,
                    &prior_lists,
                    shared_params,
                    trade,
                    progress,
                    floors,
                    parallelism,
                    PortfolioSpawnPolicy::OsScoped,
                )
            };

            // Merge results in exact deterministic prefix index order!
            for (prefix, outcome) in prefixes.into_iter().zip(outcomes) {
                let res = outcome.unwrap_or(Err(RoutingError::InvariantViolated(
                    "parallel portfolio worker missing outcome",
                )));
                match res {
                    Ok(finalists) => {
                        for (rank, routed) in finalists.into_iter().enumerate() {
                            next.push(search.extend(
                                &prefix,
                                PortfolioStep::Routed(Arc::new(routed)),
                                rank,
                            ));
                        }
                    }
                    Err(reason) if reason.is_trade_local() => {
                        if matches!(floors, PortfolioFloors::Reference) {
                            next.push(search.extend(
                                &prefix,
                                PortfolioStep::Unroutable(reason),
                                limit,
                            ));
                        } else {
                            rejected.get_or_insert(reason);
                        }
                    }
                    Err(fatal) => return Err(fatal),
                }
            }
        } else {
            for prefix in prefixes {
                // Commit only the immediately preceding step. A local failure leaves the
                // prefix unchanged, and the final trade never needs a commit.
                if reuse_prefix
                    && let Some(PortfolioStep::Routed(prior)) = prefix
                        .steps
                        .last()
                        .and_then(|&idx| search.steps.get(idx))
                        .and_then(Option::as_ref)
                {
                    if prior.legs.iter().any(|leg| {
                        leg.protocol_tag == PoolKindTag::CurveNg
                            && !is_plain_curve_pool(snapshot, leg.pool_id)
                    }) {
                        reuse_prefix = false;
                    } else {
                        advance_prefix_overlay(&mut overlay, &mut scores, prior)?;
                    }
                }
                if !reuse_prefix {
                    let prior_steps: PrefixStepList<'_> = search.route_steps(&prefix).collect();
                    overlay = build_prefix_overlay(snapshot, &prior_steps)?;
                    scores.clear();
                    let view = SnapshotView::with_overlay(&overlay);
                    overlay.for_each_touched_pool(|pid| {
                        if !scores.iter().any(|&(existing, _)| existing == pid) {
                            scores.push((pid, normalized_pool_score_in_view(view, pid)));
                        }
                    });
                }
                if let Some(graph) = base_graph.as_ref()
                    && !scores.is_empty()
                {
                    scratch.set_shared_graph_overlay(snapshot, Arc::clone(graph), &scores);
                }
                let res = route_trade_finalists(
                    scratch,
                    ctx,
                    SnapshotView::with_overlay(&overlay),
                    trade,
                    progress,
                    floors,
                    prefix_cache.as_ref(),
                );
                scratch.clear_shared_graph_overlay();
                match res {
                    Ok(finalists) => {
                        for (rank, routed) in finalists.into_iter().enumerate() {
                            next.push(search.extend(
                                &prefix,
                                PortfolioStep::Routed(Arc::new(routed)),
                                rank,
                            ));
                        }
                    }
                    Err(reason) if reason.is_trade_local() => {
                        if matches!(floors, PortfolioFloors::Reference) {
                            next.push(search.extend(
                                &prefix,
                                PortfolioStep::Unroutable(reason),
                                limit,
                            ));
                        } else {
                            rejected.get_or_insert(reason);
                        }
                    }
                    Err(fatal) => return Err(fatal),
                }
            }
        }
        if next.is_empty() {
            return Err(rejected.unwrap_or_else(|| {
                RoutingError::Infeasible("no executable portfolio prefix".to_owned())
            }));
        }
        next.sort_by_key(|prefix| (core::cmp::Reverse(prefix.routed), prefix.rank_sum));
        next.truncate(limit);
        search.prefixes = next;
    }
    Ok(search)
}

fn run_prefix_worker(
    snapshot: &PoolSnapshot,
    worker: &mut PortfolioWorker,
    priors: &[(usize, &Arc<RoutedTrade>)],
    params: ThreadSolveParams<'_>,
    trade: &NetExternalTrade,
    progress: Progress,
    floors: PortfolioFloors<'_>,
) -> Result<Vec<RoutedTrade>, RoutingError> {
    let overlay = build_prefix_overlay(snapshot, priors)?;
    let view = SnapshotView::with_overlay(&overlay);
    if let Some(graph) = params.base_graph {
        let mut mutated: SmallVec<[(PoolId, u64); 16]> = SmallVec::new();
        overlay.for_each_touched_pool(|pid| {
            if !mutated.iter().any(|&(existing, _)| existing == pid) {
                mutated.push((pid, normalized_pool_score_in_view(view, pid)));
            }
        });
        worker
            .scratch
            .set_shared_graph_overlay(snapshot, Arc::clone(graph), &mutated);
    }
    let thread_clock = SolveClock::Monotonic(params.mono_clock);
    let thread_gate = BudgetGate::from_parts(params.budget, params.deadline_us, &thread_clock);
    let thread_ctx = SolveCtx {
        gate: &thread_gate,
        chain: params.chain,
        request: params.request,
        eligible: params.eligible,
        gas_pools: params.gas_pools,
        policy: params.policy,
    };
    let res = route_trade_finalists(
        &mut worker.scratch,
        &thread_ctx,
        view,
        trade,
        progress,
        floors,
        params.prefix_cache,
    );
    worker.scratch.clear_shared_graph_overlay();
    res
}

fn build_portfolio_plan(
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    cow: &CowNettingOutcome,
    trades: &[&Arc<RoutedTrade>],
    floors: PortfolioFloors<'_>,
) -> Result<RoutePlan, RoutingError> {
    let mut legs: Vec<SwapLeg> = Vec::new();
    let mut net_in = SmallVec::new();
    let mut net_out = SmallVec::new();
    let mut split_offset = 0_u8;
    for trade in trades {
        let mut highest_split = split_offset;
        for mut leg in trade.legs.iter().cloned() {
            leg.split_index =
                leg.split_index
                    .checked_add(split_offset)
                    .ok_or(RoutingError::InvalidRequest(
                        "portfolio exceeds the supported split count",
                    ))?;
            highest_split = highest_split.max(leg.split_index);
            legs.push(leg);
        }
        split_offset = highest_split.saturating_add(1);
        accumulate_token_amount(&mut net_in, trade.token_in, trade.amount_in)?;
        accumulate_token_amount(&mut net_out, trade.token_out, trade.amount_out)?;
    }
    let allocations = if matches!(floors, PortfolioFloors::ReferenceAll) {
        trades
            .iter()
            .flat_map(|trade| trade.allocations.iter().cloned())
            .collect()
    } else {
        let outputs: Vec<_> = trades.iter().map(|trade| trade.amount_out).collect();
        let floors: Vec<_> = trades.iter().map(|trade| trade.min_amount_out).collect();
        allocate_proceeds_to_demands(&ctx.request.demands, cow, &outputs, &floors)?
    };
    let primary = cow
        .external_trades
        .first()
        .ok_or(RoutingError::InvariantViolated(
            "portfolio has no primary trade",
        ))?;
    let gas_ctx = gas_context(ctx, primary);
    let (expected_gas_units, gas_cost_base, full_gas_out) =
        compute_discontinuous_gas_cost_for_legs(snapshot, gas_ctx, &legs)?;
    let _ = apply_leg_gas_and_da_bytes(snapshot, &mut legs, gas_ctx.atomic_tx_batching.into());
    let gas_cost_out_token = if net_out.len() == 1 {
        full_gas_out
    } else {
        trades
            .iter()
            .filter(|trade| trade.token_out == primary.token_out)
            .fold(U256::ZERO, |sum, trade| {
                sum.saturating_add(trade.gas_cost_out_token)
            })
    };
    let primary_gross = net_out.first().map_or(U256::ZERO, |&(_, amount)| amount);
    let telemetry = trades
        .first()
        .map_or_else(SolverTelemetry::default, |trade| trade.telemetry);
    Ok(RoutePlan {
        source: SwapRouter::LocalConvex,
        snapshot_block_hash: snapshot.header.block_hash.to_b256(),
        legs,
        cow_netting: cow.records.clone(),
        position_allocations: allocations,
        net_in_by_token: net_in,
        net_out_by_token: net_out,
        expected_gas_units,
        gas_cost_base,
        gas_cost_out_token,
        net_output_after_gas: primary_gross.saturating_sub(gas_cost_out_token),
        price_impact_bps: 0,
        telemetry,
    })
}

/// Borrowed inputs shared by every trade of one solve.
struct SolveCtx<'a, 'c> {
    gate: &'a BudgetGate<'c>,
    chain: Chain,
    request: &'a RouteRequest,
    eligible: &'a RoaringBitmap,
    gas_pools: &'a PortfolioGasPools<'a>,
    policy: ExecutionPolicy,
}

/// Telemetry carried from the request-level stages into each trade's plan.
#[derive(Clone, Copy)]
struct Progress {
    bitmap_us: u64,
    cow_pairs: u32,
    total_start: u64,
}

/// Stage-1 candidate paths of one residual trade; they do not depend on the trade's size.
struct TradePaths {
    subgraph: CandidateSubgraph,
    stage1_us: u64,
}

impl TradePaths {
    /// Telemetry of a trade routed over these paths by searches that ran up `stats`.
    fn telemetry(
        &self,
        stats: SearchStats,
        progress: Progress,
        total_us: u64,
        backend: ConvexBackendUsed,
    ) -> SolverTelemetry {
        SolverTelemetry {
            candidate_pools_scanned: self.subgraph.pools_scanned,
            candidate_pools_selected: u32::try_from(self.subgraph.pools.len()).unwrap_or(u32::MAX),
            candidate_paths_enumerated: u32::try_from(self.subgraph.paths.len())
                .unwrap_or(u32::MAX),
            conic_iterations: stats.conic_iterations,
            dual_decomp_iterations: stats.dual_iterations,
            active_set_evaluations: stats.evaluations,
            pruned_dust_splits: stats.pruned_dust_splits,
            cow_netted_pairs: progress.cow_pairs,
            stage1_prune_us: progress.bitmap_us.saturating_add(self.stage1_us),
            stage2_convex_us: stats.stage2_us,
            stage3_gas_prune_us: stats.stage3_us,
            stage4_replay_us: stats.replay_us,
            total_solve_us: total_us,
            solver_backend: Some(backend),
        }
    }
}

/// Counters and timings of Stage 2 to 4 work on one trade, summed over its searches.
#[derive(Clone, Copy, Default)]
struct SearchStats {
    conic_iterations: u32,
    dual_iterations: u32,
    evaluations: u32,
    pruned_dust_splits: u32,
    stage2_us: u64,
    stage3_us: u64,
    replay_us: u64,
}

impl SearchStats {
    const fn merged(self, other: Self) -> Self {
        Self {
            conic_iterations: self.conic_iterations.saturating_add(other.conic_iterations),
            dual_iterations: self.dual_iterations.saturating_add(other.dual_iterations),
            evaluations: self.evaluations.saturating_add(other.evaluations),
            pruned_dust_splits: self
                .pruned_dust_splits
                .saturating_add(other.pruned_dust_splits),
            stage2_us: self.stage2_us.saturating_add(other.stage2_us),
            stage3_us: self.stage3_us.saturating_add(other.stage3_us),
            replay_us: self.replay_us.saturating_add(other.replay_us),
        }
    }

    const fn with_replay_us(self, replay_us: u64) -> Self {
        Self {
            replay_us: self.replay_us.saturating_add(replay_us),
            ..self
        }
    }
}

/// Ranked candidates of one trade, best first, and the work spent finding them.
struct TradeSearch {
    ranked: SmallVec<[EvaluatedActiveSet; 8]>,
    stats: SearchStats,
}

impl TradeSearch {
    /// This search, or Stage 3's `Infeasible` when it found no candidate.
    fn nonempty(self) -> Result<Self, RoutingError> {
        if self.ranked.is_empty() {
            Err(RoutingError::Infeasible(STAGE3_INFEASIBLE.to_owned()))
        } else {
            Ok(self)
        }
    }
}

/// Stage 1 for `trade`: its candidate paths, or `Infeasible` when it has none.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "thin wrapper retained for unit test parity")
)]
fn trade_paths(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
) -> Result<TradePaths, RoutingError> {
    let mut pricer = ctx.gas_pools.pricer();
    trade_paths_with_pricer(
        scratch,
        ctx,
        SnapshotView::base(snapshot),
        trade,
        Some(&mut pricer),
        None,
        None,
    )
}

fn trade_paths_with_pricer<'s>(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'s>,
    trade: &NetExternalTrade,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    prefix_cache: Option<&Stage1PrefixCache>,
) -> Result<TradePaths, RoutingError> {
    let request = ctx.request;
    let s1_t0 = ctx.gate.now_us();
    let screen = DirectScreenContext {
        amount_in: trade.amount_in,
        gas: gas_context(ctx, trade),
    };
    let subgraph = extract_candidate_subgraph_for_trade_with_cache(
        view,
        ctx.eligible,
        TradeSubgraphRequest {
            src: trade.token_in_id,
            dst: trade.token_out_id,
            max_hops: request.max_hops,
            families: request.path_families,
            screen: Some(screen),
        },
        scratch,
        pricer,
        hop_cache,
        prefix_cache,
    )?;
    let stage1_us = ctx.gate.elapsed_us(s1_t0);
    if subgraph.paths.is_empty() {
        return Err(no_eligible_paths(trade, request.max_hops));
    }
    Ok(TradePaths {
        subgraph,
        stage1_us,
    })
}

fn no_eligible_paths(trade: &NetExternalTrade, max_hops: u8) -> RoutingError {
    RoutingError::Infeasible(format!(
        "no eligible paths between {:?} and {:?} within {max_hops} hops",
        trade.token_in, trade.token_out
    ))
}

/// Runs Stages 2 and 3 for `amount_in` of `trade` over `subgraph` on `snapshot`, returning up
/// to `max(top_m_candidates, 4)` ranked candidates (none when every candidate fails, with the
/// work counted all the same). The conic and dual-decomposition seeds run only while the budget
/// gate admits them.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "thin wrapper retained for unit test parity")
)]
fn search_trade(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
) -> Result<TradeSearch, RoutingError> {
    let view = SnapshotView::base(snapshot);
    let mut pricer = ctx.gas_pools.pricer();
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    search_trade_with_pricer(
        scratch,
        ctx,
        view,
        trade,
        subgraph,
        amount_in,
        &mut pricer,
        &mut hop_cache,
        None,
    )
}

/// Returns the exact enforceable output floor required for a single-path incumbent to pass
/// `route_single_net_trade` when certifying single-path optimality, or `None` (fail-closed) when
/// multi-contributor `CoW` floors cannot be represented by a single threshold.
fn single_net_trade_cert_floor(
    request: &RouteRequest,
    cow: &CowNettingOutcome,
    trade: &NetExternalTrade,
) -> Option<U256> {
    if request
        .demands
        .iter()
        .all(|demand| demand.min_amount_out.is_zero())
    {
        return Some(U256::ZERO);
    }
    if cow.records.is_empty()
        && let [(demand_index, _)] = trade.contributors.as_slice()
    {
        return request
            .demands
            .get(*demand_index)
            .map(|demand| demand.min_amount_out);
    }
    None
}

/// Returns the exact enforceable output floor required for a single-path incumbent to pass
/// `finish_trade_finalists`, or `None` (fail-closed) for multi-contributor non-zero floors.
fn portfolio_trade_cert_floor(
    request: &RouteRequest,
    trade: &NetExternalTrade,
    floors: PortfolioFloors<'_>,
) -> Option<U256> {
    let all_zero = trade.contributors.iter().all(|&(idx, _)| {
        request
            .demands
            .get(idx)
            .is_some_and(|demand| demand.min_amount_out.is_zero())
    });
    if all_zero {
        return Some(U256::ZERO);
    }
    if matches!(
        floors,
        PortfolioFloors::Reference | PortfolioFloors::ReferenceAll
    ) && let [(demand_index, _)] = trade.contributors.as_slice()
    {
        return request
            .demands
            .get(*demand_index)
            .map(|demand| demand.min_amount_out);
    }
    None
}

/// Returns `true` iff every pool AND every intermediate token (`!= src && != dst`) appears in at
/// most one candidate path and every pool in `subgraph.pools` belongs to one of those paths.
///
/// Under this exact graph-theoretic condition the candidate subgraph is a parallel union of
/// independent chains from `src` to `dst`, so no cross-path flow between intermediate tokens can
/// exist and Stage-2 [`ConvexBackendUsed::BracketedKkt`] over the true AMM curves is already the
/// exact global optimum of the continuous relaxation (KKT sufficiency for separable concave
/// maximization over the simplex).
fn subgraph_is_internally_vertex_disjoint(subgraph: &CandidateSubgraph) -> bool {
    let mut seen_pools: SmallVec<[PoolId; crate::subgraph::MAX_CANDIDATE_POOLS]> = SmallVec::new();
    let mut seen_intermediates: SmallVec<[hpm_pool_state::TokenId; 32]> = SmallVec::new();

    for path in &subgraph.paths {
        for (hop_idx, hop) in path.hops.iter().enumerate() {
            if seen_pools.contains(&hop.pool_id) {
                return false;
            }
            seen_pools.push(hop.pool_id);
            if hop_idx > 0 {
                let mid = hop.token_in;
                if mid == subgraph.src || mid == subgraph.dst || seen_intermediates.contains(&mid) {
                    return false;
                }
                seen_intermediates.push(mid);
            }
        }
    }

    subgraph.pools.iter().all(|pid| seen_pools.contains(pid))
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "trade Stage-2/3 orchestrator sharing per-trade pricer, prepared hop cache, and concavity optimality certificate"
)]
fn search_trade_with_pricer<'s>(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'s>,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
    single_path_cert_floor: Option<U256>,
) -> Result<TradeSearch, RoutingError> {
    let gate = ctx.gate;
    let request = ctx.request;
    let gas_ctx = gas_context(ctx, trade);

    // Evaluate k = 1 single-path incumbents first (always required in Stage 3 anyway, so zero
    // extra work when Stage 2 runs). When exact concavity + minimum 2-leg zero-tick gas prove
    // that no multi-leg split can displace the top-M single-path incumbents, skip Stage 2 and
    // multi-split Stage 3 immediately!
    let s3_singles_t0 = gate.now_us();
    let singles = evaluate_single_path_incumbents(
        view,
        pricer,
        hop_cache,
        ctx.chain,
        subgraph,
        amount_in,
        request.max_slippage_bps,
        gas_ctx,
        gate,
    )?;
    let singles_stage3_overhead_us = gate
        .elapsed_us(s3_singles_t0)
        .saturating_sub(singles.replay_us);

    if request.max_splits >= 2
        && subgraph.paths.len() >= 2
        && subgraph
            .paths
            .iter()
            .all(|p| p.hops.iter().all(|h| !view.has_override(h.pool_id)))
        && let Some(min_floor) = single_path_cert_floor
        && let Some(u_gross) = compute_concave_gross_upper_bound(
            view.snapshot(),
            &subgraph.paths,
            amount_in,
            request.max_splits,
        )
        && let Some(g_min_2) = compute_min_two_leg_gas_out_token(
            view.snapshot(),
            pricer,
            ctx.chain,
            gas_ctx,
            &subgraph.paths,
        )
        && certify_single_path_optimality(
            &singles,
            usize::from(request.top_m_candidates),
            min_floor,
            u_gross,
            g_min_2,
        )
    {
        let cert_t0 = gate.now_us();
        let search = finalize_single_path_incumbents(singles, u8::MAX)?;
        let stats = SearchStats {
            conic_iterations: 0,
            dual_iterations: 0,
            evaluations: search.evaluations,
            pruned_dust_splits: search.pruned_dust_splits,
            stage2_us: 0,
            stage3_us: singles_stage3_overhead_us.saturating_add(gate.elapsed_us(cert_t0)),
            replay_us: search.replay_us,
        };
        return Ok(TradeSearch {
            ranked: search.ranked_candidates,
            stats,
        });
    }

    // Stage 2: Continuous Convex Relaxation (Fast KKT/FW warm-start + Clarabel CSC Conic + Dual Decomp).
    let s2_t0 = gate.now_us();
    let mut seeds: SmallVec<[ContinuousSplitCandidate; 4]> = SmallVec::new();
    let mut stats = SearchStats::default();
    let mut model_cache = Stage3PathModelCache::with_slippage(amount_in, request.max_slippage_bps);
    for &(sub_idx, _, eval_idx) in &singles.single_path_scores {
        if let (Some(p), Some(ev)) = (subgraph.paths.get(sub_idx), singles.evaluated.get(eval_idx))
        {
            let _ = model_cache.seed_full_out(p, ev.replay.total_amount_out);
        }
    }
    let mut fast_ran_fw = false;
    let mut fast_kkt_globally_optimal = false;
    if request.max_splits >= 2 && subgraph.paths.len() >= 2 {
        let path_refs: SmallVec<[&CandidatePath; MAX_CANDIDATE_PATHS]> =
            subgraph.paths.iter().collect();
        if let Ok(fast) = model_cache.solve_fast_split_candidate(view, &path_refs, hop_cache) {
            fast_ran_fw = fast.backend == ConvexBackendUsed::DualDecompositionFrankWolfe;
            fast_kkt_globally_optimal = fast.backend == ConvexBackendUsed::BracketedKkt
                && model_cache.all_paths_exact_analytical(&path_refs)
                && subgraph_is_internally_vertex_disjoint(subgraph);
            stats.dual_iterations = stats.dual_iterations.saturating_add(fast.iterations);
            seeds.push(fast);
        }
        if !fast_kkt_globally_optimal
            && gate.admits_conic_seed()
            && let Ok(conic) = solve_clarabel_conic_with_cache(
                view,
                subgraph,
                amount_in,
                gate.budget(),
                scratch,
                hop_cache,
            )
        {
            stats.conic_iterations = stats.conic_iterations.saturating_add(conic.iterations);
            seeds.push(conic);
        }
        if !fast_kkt_globally_optimal && gate.admits_dual_seed() {
            let fallback = if fast_ran_fw {
                DualFallback::SkipDuplicateFrankWolfe
            } else {
                DualFallback::AllowFrankWolfe
            };
            if let Ok(dual) = solve_dual_decomposition_with_fallback(
                view,
                subgraph,
                amount_in,
                gate.budget().dual_iterations(),
                fallback,
                hop_cache,
            ) {
                stats.dual_iterations = stats.dual_iterations.saturating_add(dual.iterations);
                seeds.push(dual);
            }
        }
    }
    stats.stage2_us = gate.elapsed_us(s2_t0);

    // Stage 3 & 4: Discontinuous fixed-gas active-set pruning + exact U256 sequential replay
    // (reusing the pre-evaluated k = 1 single-path incumbents with zero duplicate replays).
    let s3_t0 = gate.now_us();
    let singles_replay_us = singles.replay_us;
    let search = search_active_sets_with_precomputed_singles(
        view,
        pricer,
        &mut model_cache,
        hop_cache,
        ctx.chain,
        subgraph,
        &seeds,
        amount_in,
        request.max_splits,
        request.max_slippage_bps,
        u8::MAX,
        gas_ctx,
        gate,
        singles,
    )?;
    let stage3_extra_replay = search.replay_us.saturating_sub(singles_replay_us);
    stats.stage3_us = singles_stage3_overhead_us
        .saturating_add(gate.elapsed_us(s3_t0).saturating_sub(stage3_extra_replay));
    stats.evaluations = search.evaluations;
    stats.pruned_dust_splits = search.pruned_dust_splits;
    stats.replay_us = search.replay_us;

    Ok(TradeSearch {
        ranked: search.ranked_candidates,
        stats,
    })
}

/// Routes one residual trade of [`ConvexRouter::route_v2`] on `view`: an exact-input trade
/// spends its whole input, an exact-output trade the least input that covers its target. The
/// best-ranked candidate whose floors reach every contributor's reference floor wins.
fn route_trade_finalists(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'_>,
    trade: &NetExternalTrade,
    progress: Progress,
    floors: PortfolioFloors<'_>,
    prefix_cache: Option<&Stage1PrefixCache>,
) -> Result<Vec<RoutedTrade>, RoutingError> {
    let mut pricer = ctx.gas_pools.pricer();
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    let paths = trade_paths_with_pricer(
        scratch,
        ctx,
        view,
        trade,
        Some(&mut pricer),
        Some(&mut hop_cache),
        prefix_cache,
    )?;
    let found = match trade.kind {
        SwapDemandKind::SpendBucket => search_trade_with_pricer(
            scratch,
            ctx,
            view,
            trade,
            &paths.subgraph,
            trade.amount_in,
            &mut pricer,
            &mut hop_cache,
            portfolio_trade_cert_floor(ctx.request, trade, floors),
        )?
        .nonempty()?,
        SwapDemandKind::CoverDeficit { amount_out } => cover_candidates(
            scratch,
            ctx,
            view,
            trade,
            &paths.subgraph,
            amount_out,
            &mut pricer,
            &mut hop_cache,
        )?,
    };
    finish_trade_finalists(
        ctx,
        view,
        trade,
        &paths,
        found,
        progress,
        floors,
        &mut hop_cache,
    )
}

/// Candidates of an exact-output trade, each evaluated at its least input that covers
/// `amount_out`, cheapest first (design §5.5).
///
/// 0. Gas must be priced in the output token before any probe; probes price no gas.
/// 1. Every candidate path alone is searched for its least enforceable covering input, each search starting
///    at the least cover found so far. A path that cannot cover reports its capacity (the most it
///    absorbs below the ceiling) and what that buys.
/// 2. The fill splits over the capped paths ([`fill_split_shapes`]) are searched, whether or not
///    a path covers alone: a cheaper or floor-passing cover may need them either way.
/// 3. Only when nothing covers yet, Stages 2 and 3 run at the ceiling and every split shape they
///    propose is searched.
/// 4. Stages 2 and 3 then run at the least covering input found, so the splits (and their gas)
///    suit the trade's real size; each new shape's search starts at that input. When that round
///    lowers the least covering input by more than 1 bp, one more round runs at the new input
///    ([`MAX_SCALE_ROUNDS`]).
/// 5. Each covering shape is evaluated at its solved input. If it misses the price floor,
///    its follow-up search also tries larger inputs within the ceiling.
/// 6. A bounded allocation grid can supply a cover that the proportional shapes missed.
///    Replay its candidate, then rank concrete routes by input and gas.
///
/// Shapes are compared in canonical form ([`canonical_shape`]), so no allocation is searched
/// twice. Single paths are mandatory work; split shapes are optional work that the budget gate
/// admits. A shape whose replay fails with an error that is not about size (a malformed pool) is
/// dropped, as Stage 3 drops it. Telemetry sums every Stage-2/3 search and counts each final
/// evaluation; probes and evaluations are Stage-4 time.
#[expect(
    clippy::too_many_arguments,
    reason = "exact-output cover orchestrator sharing per-trade pricer and prepared hop cache"
)]
fn cover_candidates<'s>(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'s>,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    amount_out: U256,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<TradeSearch, RoutingError> {
    let gate = ctx.gate;
    let request = ctx.request;
    let ceiling = trade.amount_in;
    if amount_out.is_zero() || ceiling.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "exact-output target and spend ceiling must be non-zero",
        ));
    }
    pricer.preflight(gas_context(ctx, trade))?;

    let target = cover_target(ctx, trade, amount_out)?;
    let mut memo = CoverMemo::new(view, amount_out, ceiling);
    memo.slippage_bps = target.slippage_bps;
    let mut stats = SearchStats::default();
    let splits_allowed = allows_splits(request, subgraph);
    let (capacities, split_shapes) = search_cover_shapes(
        scratch, ctx, trade, subgraph, target, &mut memo, &mut stats, pricer, hop_cache,
    )?;

    // 5. Verify cover and price floor at the concrete input.
    let eval_t0 = gate.now_us();
    let mut evaluated = evaluate_covering(
        ctx, view, trade, &memo, target, &mut stats, pricer, hop_cache,
    )?;
    let mut complete = !splits_allowed;
    let has_capped_path = capacities.iter().any(|capacity| {
        !capacity.max_out.is_zero() && capacity.max_in < ceiling.min(U256::from(u128::MAX))
    });
    if splits_allowed
        && gate.admits_evaluation(split_shapes)
        && ((has_capped_path && ceiling <= U256::from(EXACT_GRID_CEILING))
            || evaluated.candidates.is_empty())
    {
        let mut path_caps: SmallVec<[Option<U256>; MAX_CANDIDATE_PATHS]> =
            core::iter::repeat_n(None, subgraph.paths.len()).collect();
        for capacity in &capacities {
            if let Some(cap) = path_caps.get_mut(capacity.index) {
                *cap = Some(capacity.max_in);
            }
        }
        let pricing = cover_pricing(ctx, trade);
        let grid = search_cover_splits(
            view,
            &subgraph.paths,
            &path_caps,
            target,
            request.max_splits,
            request.top_m_candidates,
            |paths, amounts| pricing.cost_with_pricer(view, pricer, paths, amounts),
        )?;
        evaluated.max_out = evaluated.max_out.max(grid.max_out);
        complete = grid.complete;
        if let Some(reason) = grid.price_breach {
            evaluated.rejection.get_or_insert(reason);
        }
        for (shape, amount_in) in grid.covers {
            stats.evaluations = stats.evaluations.saturating_add(1);
            let replay = evaluate_shape_at(
                ctx,
                view,
                trade,
                &shape,
                ConvexBackendUsed::CapacitySplit,
                amount_in,
                pricer,
                hop_cache,
            );
            if !evaluated.accept_repair(replay, target, amount_in)? {
                complete = false;
            }
        }
    }
    if evaluated.candidates.is_empty() {
        let max_out = evaluated.max_out;
        return Err(if evaluated.floor_incomplete || !complete {
            RoutingError::CoverSearchIncomplete {
                amount_out,
                max_out,
            }
        } else {
            evaluated
                .rejection
                .unwrap_or(RoutingError::CoverUnreachable {
                    amount_out,
                    max_out,
                })
        });
    }
    stats = stats.with_replay_us(gate.elapsed_us(eval_t0));

    Ok(TradeSearch {
        ranked: SmallVec::from_vec(rank_by_input_cost_with_pricer(
            evaluated.candidates,
            pricer,
            trade.token_in_id,
        )?),
        stats,
    })
}

fn cover_target(
    ctx: &SolveCtx<'_, '_>,
    trade: &NetExternalTrade,
    amount_out: U256,
) -> Result<CoverTarget, RoutingError> {
    let request = ctx.request;
    // CoverDeficit demands are kept separate by the residual pass.
    let [(demand_index, _)] = trade.contributors.as_slice() else {
        return Err(RoutingError::InvariantViolated(
            "exact-output trade needs one contributor",
        ));
    };
    let demand = request
        .demands
        .get(*demand_index)
        .ok_or(RoutingError::InvariantViolated(
            "exact-output contributor is missing",
        ))?;
    Ok(CoverTarget {
        demand_index: *demand_index,
        output: amount_out,
        ceiling: trade.amount_in,
        reference_floor: demand.min_amount_out,
        slippage_bps: request.max_slippage_bps,
    })
}

fn allows_splits(request: &RouteRequest, subgraph: &CandidateSubgraph) -> bool {
    request.max_splits >= 2 && subgraph.paths.len() >= 2
}

/// Discovers proportional shapes at the ceiling and at the inferred cover size.
#[expect(
    clippy::too_many_arguments,
    reason = "exact-output cover shape search sharing per-trade pricer and prepared hop cache"
)]
fn search_cover_shapes<'s>(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    target_spec: CoverTarget,
    memo: &mut CoverMemo<'s>,
    stats: &mut SearchStats,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<(SmallVec<[PathCapacity; MAX_CANDIDATE_PATHS]>, u32), RoutingError> {
    let (view, amount_out, ceiling) = (memo.view, memo.target, memo.ceiling);
    let gate = ctx.gate;
    let request = ctx.request;
    let splits_allowed = allows_splits(request, subgraph);
    let mut split_shapes = 0u32;

    // 1. Every path alone (shortest-hop first with exact 1-probe unreachable fast-exit and
    //    2-probe dominance/tie proof on strictly monotone pool kinds).
    let probe_t0 = gate.now_us();
    let capacities = memo.search_single_paths_bounded(
        &subgraph.paths,
        target_spec,
        cover_pricing(ctx, trade),
        usize::from(request.top_m_candidates),
        pricer,
        hop_cache,
    );

    // 2. Fill splits over the capped paths.
    if splits_allowed && gate.admits_evaluation(split_shapes) {
        let fills = fill_split_shapes_with_pricer(
            view,
            &subgraph.paths,
            &capacities,
            amount_out,
            ceiling,
            request.max_splits,
            Some((cover_pricing(ctx, trade), pricer)),
            hop_cache,
        );
        for fill in fills {
            if !gate.admits_evaluation(split_shapes) {
                break;
            }
            split_shapes = split_shapes.saturating_add(1);
            memo.search_with_known_point(
                fill.shape,
                ConvexBackendUsed::CapacitySplit,
                fill.full_at.min(ceiling),
                Some(fill.full_at.min(ceiling)),
                hop_cache,
            );
        }
    }
    *stats = stats.with_replay_us(gate.elapsed_us(probe_t0));

    // 3. Stage 3 at the ceiling, when nothing covers yet.
    if memo.least_cover().is_none() && splits_allowed {
        let at_ceiling = search_trade_with_pricer(
            scratch, ctx, view, trade, subgraph, ceiling, pricer, hop_cache, None,
        )?;
        *stats = stats.merged(at_ceiling.stats);
        let probe_t0 = gate.now_us();
        memo.search_stage3(
            at_ceiling.ranked,
            ceiling,
            None,
            gate,
            &mut split_shapes,
            hop_cache,
        );
        *stats = stats.with_replay_us(gate.elapsed_us(probe_t0));
    }

    // 4. Splits sized for the least covering input, once more if that lowered it by over 1 bp.
    if splits_allowed && let Some(mut scale) = memo.least_cover() {
        for _ in 0..MAX_SCALE_ROUNDS {
            let at_scale = search_trade_with_pricer(
                scratch, ctx, view, trade, subgraph, scale, pricer, hop_cache, None,
            )?;
            *stats = stats.merged(at_scale.stats);
            let probe_t0 = gate.now_us();
            memo.search_stage3(
                at_scale.ranked,
                scale,
                Some(scale),
                gate,
                &mut split_shapes,
                hop_cache,
            );
            *stats = stats.with_replay_us(gate.elapsed_us(probe_t0));
            match memo.least_cover() {
                Some(lowered) if lowered_by_over_one_bp(scale, lowered) => scale = lowered,
                _ => break,
            }
        }
    }

    Ok((capacities, split_shapes))
}

const fn evaluated_probe(eval: &EvaluatedActiveSet) -> ProbeOutput {
    ProbeOutput {
        amount: eval.replay.total_amount_out,
        floor: eval.replay.total_min_amount_out,
    }
}

#[derive(Default)]
struct CoverEvaluations {
    candidates: Vec<EvaluatedActiveSet>,
    rejection: Option<RoutingError>,
    floor_incomplete: bool,
    max_out: U256,
}

impl CoverEvaluations {
    fn optional_replay(
        &mut self,
        replay: Result<EvaluatedActiveSet, RoutingError>,
    ) -> Result<Option<EvaluatedActiveSet>, RoutingError> {
        match replay {
            Ok(eval) => Ok(Some(eval)),
            Err(error) if error.is_trade_local() => {
                self.rejection.get_or_insert(error);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn accept_repair(
        &mut self,
        replay: Result<EvaluatedActiveSet, RoutingError>,
        target: CoverTarget,
        input: U256,
    ) -> Result<bool, RoutingError> {
        let Some(eval) = self.optional_replay(replay)? else {
            return Ok(false);
        };
        if !target.admits(input, evaluated_probe(&eval)) {
            return Err(RoutingError::InvariantViolated(
                "cover repair and exact replay diverged",
            ));
        }
        self.candidates.push(eval);
        Ok(true)
    }
}

/// Replays each shape's first gross cover. A shape rejected on price gets a bounded search for
/// the first larger input that also meets the reference floor.
#[expect(
    clippy::too_many_arguments,
    reason = "exact-output cover verification sharing per-trade pricer and prepared hop cache"
)]
fn evaluate_covering<'s>(
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'s>,
    trade: &NetExternalTrade,
    memo: &CoverMemo<'s>,
    target: CoverTarget,
    stats: &mut SearchStats,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<CoverEvaluations, RoutingError> {
    let mut evaluated = CoverEvaluations {
        candidates: Vec::with_capacity(memo.searched.len()),
        max_out: memo.max_out(),
        ..CoverEvaluations::default()
    };
    for (searched, solution) in memo.covered() {
        evaluated.max_out = evaluated.max_out.max(solution.amount_out);
        stats.evaluations = stats.evaluations.saturating_add(1);
        let replay = evaluate_shape_at(
            ctx,
            view,
            trade,
            &searched.shape,
            searched.backend,
            solution.amount_in,
            pricer,
            hop_cache,
        );
        let Some(eval) = evaluated.optional_replay(replay)? else {
            continue;
        };
        if eval.replay.total_min_amount_out != solution.amount_out {
            return Err(RoutingError::InvariantViolated(
                "an exact-output probe and the replay of its shape diverged",
            ));
        }
        let Some(breach) = target.price_breach(solution.amount_in, evaluated_probe(&eval)) else {
            evaluated.candidates.push(eval);
            continue;
        };
        evaluated.rejection.get_or_insert(breach);
        match next_floor_cover(
            view,
            &searched.shape,
            target,
            solution.amount_in,
            &mut evaluated.max_out,
            hop_cache,
        )? {
            FloorSearch::Found(input) => {
                stats.evaluations = stats.evaluations.saturating_add(1);
                let replay = evaluate_shape_at(
                    ctx,
                    view,
                    trade,
                    &searched.shape,
                    searched.backend,
                    input,
                    pricer,
                    hop_cache,
                );
                if !evaluated.accept_repair(replay, target, input)? {
                    evaluated.floor_incomplete = true;
                }
            }
            FloorSearch::Exhausted => {}
            FloorSearch::Incomplete => evaluated.floor_incomplete = true,
        }
    }
    Ok(evaluated)
}

enum FloorSearch<T> {
    Found(T),
    Exhausted,
    Incomplete,
}

struct FloorProbes<'a> {
    remaining: u32,
    max_out: &'a mut U256,
}

impl FloorProbes<'_> {
    fn quote(
        &mut self,
        probe: &mut ShapeProbe<'_, '_, '_>,
        input: U256,
        slippage_bps: u16,
    ) -> Result<ProbeOutput, RoutingError> {
        self.remaining = self.remaining.saturating_sub(1);
        let output = probe.quote(input, slippage_bps)?;
        *self.max_out = (*self.max_out).max(output.amount);
        Ok(output)
    }
}

/// A rounded reference check can alternate between passing and failing. Test the next input,
/// then advance past any plateau below that input's reference floor. Only the search for a fixed
/// output threshold uses bisection, under the same monotonic replay assumptions as gross cover.
fn next_floor_cover<'s>(
    view: SnapshotView<'s>,
    shape: &SplitShape,
    target: CoverTarget,
    gross_cover: U256,
    max_out: &mut U256,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<FloorSearch<U256>, RoutingError> {
    let mut probe =
        ShapeProbe::new_with_cache(view, shape, hop_cache).with_hop_slippage(target.slippage_bps);
    let ceiling = target.ceiling.min(U256::from(u128::MAX));
    let one = U256::from(1u64);
    let mut input = gross_cover;
    let mut probes = FloorProbes {
        remaining: crate::MAX_BISECTION_ITERATIONS,
        max_out,
    };
    while input < ceiling {
        if probes.remaining == 0 {
            return Ok(FloorSearch::Incomplete);
        }
        input = input.saturating_add(one);
        let output = match probes.quote(&mut probe, input, target.slippage_bps) {
            Ok(output) => output,
            Err(error) if error.is_trade_local() => continue,
            Err(error) => return Err(error),
        };
        if target.admits(input, output) {
            return Ok(FloorSearch::Found(input));
        }
        let fixed_floor = target.floor_at(input).ok_or(RoutingError::MathOverflow)?;
        match next_cover_at_fixed_floor(
            &mut probe,
            target,
            input,
            ceiling,
            fixed_floor,
            &mut probes,
        )? {
            FloorSearch::Found((next, output)) if target.admits(next, output) => {
                return Ok(FloorSearch::Found(next));
            }
            FloorSearch::Found((next, _)) => input = next,
            FloorSearch::Exhausted => return Ok(FloorSearch::Exhausted),
            FloorSearch::Incomplete => return Ok(FloorSearch::Incomplete),
        }
    }
    Ok(FloorSearch::Exhausted)
}

/// First larger input whose output reaches both fixed thresholds. A later input's required
/// reference floor cannot fall below `fixed_floor`, so skipped inputs cannot be admissible
/// when terminal outputs are monotone and rejections are upward-closed.
fn next_cover_at_fixed_floor(
    probe: &mut ShapeProbe<'_, '_, '_>,
    target: CoverTarget,
    mut short: U256,
    ceiling: U256,
    fixed_floor: U256,
    probes: &mut FloorProbes<'_>,
) -> Result<FloorSearch<(U256, ProbeOutput)>, RoutingError> {
    let one = U256::from(1u64);
    let mut end = ceiling.saturating_add(one);
    let mut cover = None;
    while end.saturating_sub(short) > one {
        if probes.remaining == 0 {
            return Ok(FloorSearch::Incomplete);
        }
        let input = short.saturating_add(end.saturating_sub(short).wrapping_shr(1));
        match probes.quote(probe, input, target.slippage_bps) {
            Ok(output) if output.amount >= target.output && output.floor >= fixed_floor => {
                cover = Some((input, output));
                end = input;
            }
            Ok(_) => short = input,
            Err(error) if error.is_trade_local() => {
                cover = None;
                end = input;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(cover.map_or(FloorSearch::Exhausted, FloorSearch::Found))
}

/// Stage-2/3 rounds an exact-output trade runs at its least covering input (design §5.5): a
/// second round runs only when the first lowered that input by more than 1 bp.
const MAX_SCALE_ROUNDS: usize = 2;

/// Whether `lowered` is more than 1 bp below `scale`.
fn lowered_by_over_one_bp(scale: U256, lowered: U256) -> bool {
    widen(lowered).saturating_mul(U512::from(10_000u64))
        < widen(scale).saturating_mul(U512::from(9_999u64))
}

/// Capacity of a candidate path that cannot cover an exact-output target alone.
#[derive(Clone, Copy, Debug)]
struct PathCapacity {
    /// Index of the path in the trade's subgraph.
    index: usize,
    /// Largest input the path replays below the ceiling.
    max_in: U256,
    /// What that input buys.
    max_out: U256,
}

/// A shape an exact-output trade has searched, and what the search found.
#[derive(Debug)]
struct SearchedShape {
    shape: SplitShape,
    backend: ConvexBackendUsed,
    /// `None` when a fault that is not about size (a malformed pool) dropped the shape.
    outcome: Option<CoverOutcome>,
}

/// The shapes one exact-output trade has searched, each once in canonical form, in search order.
#[derive(Debug)]
struct CoverMemo<'s> {
    view: SnapshotView<'s>,
    target: U256,
    ceiling: U256,
    searched: Vec<SearchedShape>,
    slippage_bps: u16,
}

impl<'s> CoverMemo<'s> {
    const fn new(view: SnapshotView<'s>, target: U256, ceiling: U256) -> Self {
        Self {
            view,
            target,
            ceiling,
            searched: Vec::new(),
            slippage_bps: 0,
        }
    }

    /// Searches the canonical form of `shape` (legs that get nothing at `at` dropped, see
    /// [`canonical_shape`]) for its least covering input, starting at `hint`, unless that form
    /// was searched before; returns what the search found (`None`: dropped, or no leg left).
    fn search(
        &mut self,
        shape: SplitShape,
        backend: ConvexBackendUsed,
        hint: Option<U256>,
        at: Option<U256>,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<CoverOutcome> {
        let shape = canonical_shape(shape, at)?;
        if let Some(known) = self.searched.iter().find(|known| known.shape == shape) {
            return known.outcome;
        }
        let outcome = {
            let mut probe = ShapeProbe::new_with_cache(self.view, &shape, hop_cache)
                .with_hop_slippage(self.slippage_bps);
            search_least_cover(self.target, self.ceiling, hint, |amount_in| {
                probe
                    .quote(amount_in, self.slippage_bps)
                    .map(|out| out.floor)
            })
            .ok()
        };
        self.searched.push(SearchedShape {
            shape,
            backend,
            outcome,
        });
        outcome
    }

    /// Searches `shape` using an exact 2-probe proof around `known_at` when every leg is
    /// strictly monotone and pool-disjoint (e.g. a `FillSplit` at `full_at` or a Stage-3 split at
    /// `scale`), falling back cleanly to full `search_least_cover` otherwise.
    fn search_with_known_point(
        &mut self,
        shape: SplitShape,
        backend: ConvexBackendUsed,
        known_at: U256,
        hint: Option<U256>,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<CoverOutcome> {
        let shape = canonical_shape(shape, None)?;
        if let Some(known) = self.searched.iter().find(|known| known.shape == shape) {
            return known.outcome;
        }
        let outcome = self.search_canonical_with_known_point(&shape, known_at, hint, hop_cache);
        self.searched.push(SearchedShape {
            shape,
            backend,
            outcome,
        });
        outcome
    }

    fn search_canonical_with_known_point(
        &self,
        shape: &SplitShape,
        known_at: U256,
        hint: Option<U256>,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<CoverOutcome> {
        let cap = self.ceiling.min(U256::from(u128::MAX));
        let one = U256::from(1u64);
        let mut probe = ShapeProbe::new_with_cache(self.view, shape, hop_cache)
            .with_hop_slippage(self.slippage_bps);
        if known_at >= one && known_at <= cap && shape_is_monotone_disjoint(self.view, shape) {
            match probe.quote(known_at, self.slippage_bps) {
                Ok(out_k) if out_k.floor >= self.target => {
                    if known_at == one {
                        return Some(CoverOutcome::Covered(ExactOutSolution {
                            amount_in: one,
                            amount_out: out_k.floor,
                            iterations: 0,
                        }));
                    }
                    let prev = known_at.saturating_sub(one);
                    match probe.quote(prev, self.slippage_bps) {
                        Ok(out_p) if out_p.floor < self.target => {
                            return Some(CoverOutcome::Covered(ExactOutSolution {
                                amount_in: known_at,
                                amount_out: out_k.floor,
                                iterations: 1,
                            }));
                        }
                        Ok(out_p) => {
                            let est = crate::num::u256_mul_div_ceil(prev, self.target, out_p.floor)
                                .unwrap_or(prev)
                                .clamp(one, prev);
                            return search_least_cover(self.target, prev, Some(est), |amount_in| {
                                probe
                                    .quote(amount_in, self.slippage_bps)
                                    .map(|out| out.floor)
                            })
                            .ok();
                        }
                        Err(err) if err.is_trade_local() => {}
                        Err(_) => return None,
                    }
                }
                Ok(out_k) if known_at == cap => {
                    return Some(CoverOutcome::Unreachable {
                        max_feasible_in: cap,
                        max_out: out_k.floor,
                    });
                }
                Ok(_) => {}
                Err(err) if err.is_trade_local() => {}
                Err(_) => return None,
            }
        }
        search_least_cover(self.target, self.ceiling, hint, |amount_in| {
            probe
                .quote(amount_in, self.slippage_bps)
                .map(|out| out.floor)
        })
        .ok()
    }

    /// Searches every path alone, each search starting at the least cover found so far, and
    /// returns the capacity of every path that cannot cover.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "thin unpruned wrapper retained for unit test parity"
        )
    )]
    fn search_single_paths(
        &mut self,
        paths: &[CandidatePath],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> SmallVec<[PathCapacity; MAX_CANDIDATE_PATHS]> {
        let mut capacities = SmallVec::new();
        for (index, path) in paths.iter().enumerate() {
            let hint = self.least_cover();
            let outcome = self.search(
                single_path_shape(path),
                ConvexBackendUsed::SinglePathIncumbent,
                hint,
                None,
                hop_cache,
            );
            if let Some(CoverOutcome::Unreachable {
                max_feasible_in,
                max_out,
            }) = outcome
            {
                capacities.push(PathCapacity {
                    index,
                    max_in: max_feasible_in,
                    max_out,
                });
            }
        }
        capacities
    }

    /// Searches every single path shortest-hop first with exact 1-probe unreachable fast-exit and
    /// 2-probe dominance/tie proof on strictly monotone pool kinds (explicitly excluding
    /// non-monotone kinds such as `CurveNg`, `CurveCrypto`, `Balancer(Stable/StableSurge/CowBPool)`,
    /// and sub-1.0-token `AeroV2(Stable)`). Re-sorts returned `capacities` by original path index
    /// so downstream `fill_split_shapes_with_pricer` receives bit-identical order.
    #[expect(
        clippy::too_many_lines,
        reason = "exact 1-probe unreachable and 2-probe dominance/tie classification over monotone single paths"
    )]
    fn search_single_paths_bounded(
        &mut self,
        paths: &[CandidatePath],
        target_spec: CoverTarget,
        pricing: CoverPricing<'_>,
        top_m: usize,
        pricer: &mut ResolvedGasPricer<'_>,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> SmallVec<[PathCapacity; MAX_CANDIDATE_PATHS]> {
        let mut order: SmallVec<[(usize, usize); MAX_CANDIDATE_PATHS]> = paths
            .iter()
            .enumerate()
            .map(|(idx, p)| (p.hops.len(), idx))
            .collect();
        order.sort_unstable();

        let cap = self.ceiling.min(U256::from(u128::MAX));
        let one = U256::from(1u64);
        let mut capacities: SmallVec<[PathCapacity; MAX_CANDIDATE_PATHS]> = SmallVec::new();
        let mut capped_first_hops: SmallVec<[(crate::subgraph::PathHop, U256); 16]> =
            SmallVec::new();
        let mut first_hop_memo = FirstHopProbeMemo::new();
        let mut tracker = SinglePathCoverTracker::new(self.least_cover(), top_m);

        for (_, orig_idx) in order {
            let Some(path) = paths.get(orig_idx) else {
                continue;
            };
            if let Some(known) = self.searched.iter().find(|known| {
                known.shape.paths.len() == 1
                    && known
                        .shape
                        .paths
                        .first()
                        .is_some_and(|p| p.hops == path.hops)
            }) {
                if let Some(CoverOutcome::Unreachable {
                    max_feasible_in,
                    max_out,
                }) = known.outcome
                {
                    if path.hops.len() == 1
                        && max_feasible_in < cap
                        && monotone_path_safe(self.view, path)
                        && let Some(&first_hop) = path.hops.first()
                    {
                        capped_first_hops.push((first_hop, max_feasible_in));
                    }
                    capacities.push(PathCapacity {
                        index: orig_idx,
                        max_in: max_feasible_in,
                        max_out,
                    });
                }
                continue;
            }

            // Fail closed to full unpruned `search_least_cover` for any non-monotone pool kind.
            if !monotone_path_safe(self.view, path) {
                let Some(shape) = canonical_shape(single_path_shape(path), None) else {
                    continue;
                };
                let outcome = run_single_path_full_search(
                    self.view,
                    &shape,
                    self.target,
                    self.ceiling,
                    tracker.least_in,
                    self.slippage_bps,
                    hop_cache,
                );
                self.searched.push(SearchedShape {
                    shape,
                    backend: ConvexBackendUsed::SinglePathIncumbent,
                    outcome,
                });
                match outcome {
                    Some(CoverOutcome::Covered(solution)) => {
                        tracker.record(
                            self.view,
                            target_spec,
                            pricing,
                            path,
                            solution,
                            pricer,
                            hop_cache,
                        );
                    }
                    Some(CoverOutcome::Unreachable {
                        max_feasible_in,
                        max_out,
                    }) => {
                        capacities.push(PathCapacity {
                            index: orig_idx,
                            max_in: max_feasible_in,
                            max_out,
                        });
                    }
                    None => {}
                }
                continue;
            }

            // Exact 1-hop capped-prefix ceiling propagation: because `order` visits 1-hop paths
            // before multi-hop paths and `monotone_path_safe` has upward-closed rejections, any
            // multi-hop path starting with an already-capped first hop `h0` rejects for every
            // input `> m0` and has effective ceiling `path_cap = min(cap, m0)`.
            let path_cap = if path.hops.len() > 1
                && let Some(&first_hop) = path.hops.first()
                && let Some(&(_, first_cap)) =
                    capped_first_hops.iter().find(|&&(h, _)| h == first_hop)
            {
                cap.min(first_cap)
            } else {
                cap
            };
            if path_cap.is_zero() {
                if let Some(shape) = canonical_shape(single_path_shape(path), None) {
                    let outcome = CoverOutcome::Unreachable {
                        max_feasible_in: U256::ZERO,
                        max_out: U256::ZERO,
                    };
                    self.searched.push(SearchedShape {
                        shape,
                        backend: ConvexBackendUsed::SinglePathIncumbent,
                        outcome: Some(outcome),
                    });
                }
                capacities.push(PathCapacity {
                    index: orig_idx,
                    max_in: U256::ZERO,
                    max_out: U256::ZERO,
                });
                continue;
            }

            if let Some(worst_cost) = tracker.worst_cost() {
                let g_min = pricing.fee_floor_for_single_path(self.view.snapshot(), pricer, path);
                let cost_bound = worst_cost.saturating_sub(g_min);
                // Taking `.max(least_in)` guarantees that any path with `amount_in <= least_in`
                // is never skipped, keeping `memo.least_cover()` (Stage 4 scale) bit-identical!
                let bound = tracker
                    .least_in
                    .map_or(cost_bound, |lc| cost_bound.max(lc))
                    .min(path_cap)
                    .max(one);

                let probe_bound = probe_readonly_single_path(
                    path,
                    bound,
                    self.slippage_bps,
                    hop_cache,
                    &mut first_hop_memo,
                );
                match probe_bound {
                    SingleProbeResult::Fatal => {
                        if let Some(shape) = canonical_shape(single_path_shape(path), None) {
                            self.searched.push(SearchedShape {
                                shape,
                                backend: ConvexBackendUsed::SinglePathIncumbent,
                                outcome: None,
                            });
                        }
                    }
                    SingleProbeResult::Feasible(out_b) if out_b.floor < self.target => {
                        if bound == path_cap {
                            let outcome = CoverOutcome::Unreachable {
                                max_feasible_in: path_cap,
                                max_out: out_b.floor,
                            };
                            if let Some(shape) = canonical_shape(single_path_shape(path), None) {
                                self.searched.push(SearchedShape {
                                    shape,
                                    backend: ConvexBackendUsed::SinglePathIncumbent,
                                    outcome: Some(outcome),
                                });
                            }
                            capacities.push(PathCapacity {
                                index: orig_idx,
                                max_in: path_cap,
                                max_out: out_b.floor,
                            });
                        } else {
                            // Strictly dominated (`x >= bound + 1 => cost > worst_cost` AND
                            // `x > least_in`). One probe at `path_cap` classifies uncapped-cover
                            // (skip!) vs unreachable (`capacities`) vs capped (full search).
                            match probe_readonly_single_path(
                                path,
                                path_cap,
                                self.slippage_bps,
                                hop_cache,
                                &mut first_hop_memo,
                            ) {
                                SingleProbeResult::Feasible(out_c)
                                    if out_c.floor >= self.target =>
                                {
                                    // Uncapped dominated cover: skip cleanly without bisection!
                                }
                                SingleProbeResult::Feasible(out_c) => {
                                    let outcome = CoverOutcome::Unreachable {
                                        max_feasible_in: path_cap,
                                        max_out: out_c.floor,
                                    };
                                    if let Some(shape) =
                                        canonical_shape(single_path_shape(path), None)
                                    {
                                        self.searched.push(SearchedShape {
                                            shape,
                                            backend: ConvexBackendUsed::SinglePathIncumbent,
                                            outcome: Some(outcome),
                                        });
                                    }
                                    capacities.push(PathCapacity {
                                        index: orig_idx,
                                        max_in: path_cap,
                                        max_out: out_c.floor,
                                    });
                                }
                                SingleProbeResult::Rejected => {
                                    let Some(shape) =
                                        canonical_shape(single_path_shape(path), None)
                                    else {
                                        continue;
                                    };
                                    // Capped below `path_cap`: recover exact `max_in` in `1..=path_cap`.
                                    let outcome = run_single_path_full_search(
                                        self.view,
                                        &shape,
                                        self.target,
                                        path_cap,
                                        Some(bound),
                                        self.slippage_bps,
                                        hop_cache,
                                    );
                                    self.searched.push(SearchedShape {
                                        shape,
                                        backend: ConvexBackendUsed::SinglePathIncumbent,
                                        outcome,
                                    });
                                    match outcome {
                                        Some(CoverOutcome::Covered(solution)) => {
                                            tracker.record(
                                                self.view,
                                                target_spec,
                                                pricing,
                                                path,
                                                solution,
                                                pricer,
                                                hop_cache,
                                            );
                                        }
                                        Some(CoverOutcome::Unreachable {
                                            max_feasible_in,
                                            max_out,
                                        }) => {
                                            if path.hops.len() == 1
                                                && max_feasible_in < cap
                                                && let Some(&first_hop) = path.hops.first()
                                            {
                                                capped_first_hops
                                                    .push((first_hop, max_feasible_in));
                                            }
                                            capacities.push(PathCapacity {
                                                index: orig_idx,
                                                max_in: max_feasible_in,
                                                max_out,
                                            });
                                        }
                                        None => {}
                                    }
                                }
                                SingleProbeResult::Fatal => {
                                    if let Some(shape) =
                                        canonical_shape(single_path_shape(path), None)
                                    {
                                        self.searched.push(SearchedShape {
                                            shape,
                                            backend: ConvexBackendUsed::SinglePathIncumbent,
                                            outcome: None,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    SingleProbeResult::Feasible(out_b) => {
                        let Some(shape) = canonical_shape(single_path_shape(path), None) else {
                            continue;
                        };
                        // `bound` covers! Check `bound - 1` for an exact 2-probe tie proof.
                        if bound == one {
                            let solution = ExactOutSolution {
                                amount_in: one,
                                amount_out: out_b.floor,
                                iterations: 0,
                            };
                            self.searched.push(SearchedShape {
                                shape,
                                backend: ConvexBackendUsed::SinglePathIncumbent,
                                outcome: Some(CoverOutcome::Covered(solution)),
                            });
                            tracker.record(
                                self.view,
                                target_spec,
                                pricing,
                                path,
                                solution,
                                pricer,
                                hop_cache,
                            );
                        } else {
                            let prev = bound.saturating_sub(one);
                            match probe_readonly_single_path(
                                path,
                                prev,
                                self.slippage_bps,
                                hop_cache,
                                &mut first_hop_memo,
                            ) {
                                SingleProbeResult::Feasible(out_prev)
                                    if out_prev.floor < self.target =>
                                {
                                    // Mathematically proven exact 1-wei least cover in 2 probes!
                                    let solution = ExactOutSolution {
                                        amount_in: bound,
                                        amount_out: out_b.floor,
                                        iterations: 1,
                                    };
                                    self.searched.push(SearchedShape {
                                        shape,
                                        backend: ConvexBackendUsed::SinglePathIncumbent,
                                        outcome: Some(CoverOutcome::Covered(solution)),
                                    });
                                    tracker.record(
                                        self.view,
                                        target_spec,
                                        pricing,
                                        path,
                                        solution,
                                        pricer,
                                        hop_cache,
                                    );
                                }
                                SingleProbeResult::Feasible(_) => {
                                    // Strictly beats `bound`: bisect tightly inside `1..=prev`.
                                    let outcome = run_single_path_full_search(
                                        self.view,
                                        &shape,
                                        self.target,
                                        prev,
                                        tracker.least_in.map(|lc| lc.min(prev)),
                                        self.slippage_bps,
                                        hop_cache,
                                    );
                                    self.searched.push(SearchedShape {
                                        shape,
                                        backend: ConvexBackendUsed::SinglePathIncumbent,
                                        outcome,
                                    });
                                    if let Some(CoverOutcome::Covered(solution)) = outcome {
                                        tracker.record(
                                            self.view,
                                            target_spec,
                                            pricing,
                                            path,
                                            solution,
                                            pricer,
                                            hop_cache,
                                        );
                                    }
                                }
                                SingleProbeResult::Rejected => {
                                    let outcome = run_single_path_full_search(
                                        self.view,
                                        &shape,
                                        self.target,
                                        self.ceiling,
                                        tracker.least_in,
                                        self.slippage_bps,
                                        hop_cache,
                                    );
                                    self.searched.push(SearchedShape {
                                        shape,
                                        backend: ConvexBackendUsed::SinglePathIncumbent,
                                        outcome,
                                    });
                                    match outcome {
                                        Some(CoverOutcome::Covered(solution)) => {
                                            tracker.record(
                                                self.view,
                                                target_spec,
                                                pricing,
                                                path,
                                                solution,
                                                pricer,
                                                hop_cache,
                                            );
                                        }
                                        Some(CoverOutcome::Unreachable {
                                            max_feasible_in,
                                            max_out,
                                        }) => {
                                            capacities.push(PathCapacity {
                                                index: orig_idx,
                                                max_in: max_feasible_in,
                                                max_out,
                                            });
                                        }
                                        None => {}
                                    }
                                }
                                SingleProbeResult::Fatal => {
                                    self.searched.push(SearchedShape {
                                        shape,
                                        backend: ConvexBackendUsed::SinglePathIncumbent,
                                        outcome: None,
                                    });
                                }
                            }
                        }
                    }
                    SingleProbeResult::Rejected => {
                        let Some(shape) = canonical_shape(single_path_shape(path), None) else {
                            continue;
                        };
                        let outcome = run_single_path_full_search(
                            self.view,
                            &shape,
                            self.target,
                            path_cap,
                            tracker.least_in.map(|lc| lc.min(path_cap)),
                            self.slippage_bps,
                            hop_cache,
                        );
                        self.searched.push(SearchedShape {
                            shape,
                            backend: ConvexBackendUsed::SinglePathIncumbent,
                            outcome,
                        });
                        match outcome {
                            Some(CoverOutcome::Covered(solution)) => {
                                tracker.record(
                                    self.view,
                                    target_spec,
                                    pricing,
                                    path,
                                    solution,
                                    pricer,
                                    hop_cache,
                                );
                            }
                            Some(CoverOutcome::Unreachable {
                                max_feasible_in,
                                max_out,
                            }) => {
                                if path.hops.len() == 1
                                    && max_feasible_in < cap
                                    && let Some(&first_hop) = path.hops.first()
                                {
                                    capped_first_hops.push((first_hop, max_feasible_in));
                                }
                                capacities.push(PathCapacity {
                                    index: orig_idx,
                                    max_in: max_feasible_in,
                                    max_out,
                                });
                            }
                            None => {}
                        }
                    }
                }
            } else {
                // Fewer than `top_m` admissible single-path covers so far: 1 probe at `path_cap`
                // short-circuits unreachable monotone paths in 1 probe instead of `cap_bits`!
                match probe_readonly_single_path(
                    path,
                    path_cap,
                    self.slippage_bps,
                    hop_cache,
                    &mut first_hop_memo,
                ) {
                    SingleProbeResult::Feasible(out_c) if out_c.floor < self.target => {
                        let outcome = CoverOutcome::Unreachable {
                            max_feasible_in: path_cap,
                            max_out: out_c.floor,
                        };
                        if let Some(shape) = canonical_shape(single_path_shape(path), None) {
                            self.searched.push(SearchedShape {
                                shape,
                                backend: ConvexBackendUsed::SinglePathIncumbent,
                                outcome: Some(outcome),
                            });
                        }
                        capacities.push(PathCapacity {
                            index: orig_idx,
                            max_in: path_cap,
                            max_out: out_c.floor,
                        });
                    }
                    SingleProbeResult::Feasible(_) | SingleProbeResult::Rejected => {
                        let Some(shape) = canonical_shape(single_path_shape(path), None) else {
                            continue;
                        };
                        let outcome = run_single_path_full_search(
                            self.view,
                            &shape,
                            self.target,
                            path_cap,
                            tracker.least_in.map(|lc| lc.min(path_cap)),
                            self.slippage_bps,
                            hop_cache,
                        );
                        self.searched.push(SearchedShape {
                            shape,
                            backend: ConvexBackendUsed::SinglePathIncumbent,
                            outcome,
                        });
                        match outcome {
                            Some(CoverOutcome::Covered(solution)) => {
                                tracker.record(
                                    self.view,
                                    target_spec,
                                    pricing,
                                    path,
                                    solution,
                                    pricer,
                                    hop_cache,
                                );
                            }
                            Some(CoverOutcome::Unreachable {
                                max_feasible_in,
                                max_out,
                            }) => {
                                if path.hops.len() == 1
                                    && max_feasible_in < cap
                                    && let Some(&first_hop) = path.hops.first()
                                {
                                    capped_first_hops.push((first_hop, max_feasible_in));
                                }
                                capacities.push(PathCapacity {
                                    index: orig_idx,
                                    max_in: max_feasible_in,
                                    max_out,
                                });
                            }
                            None => {}
                        }
                    }
                    SingleProbeResult::Fatal => {
                        if let Some(shape) = canonical_shape(single_path_shape(path), None) {
                            self.searched.push(SearchedShape {
                                shape,
                                backend: ConvexBackendUsed::SinglePathIncumbent,
                                outcome: None,
                            });
                        }
                    }
                }
            }
        }

        // Re-sort by original subgraph path index so downstream `fill_split_shapes_with_pricer`
        // receives bit-identical deterministic ordering.
        capacities.sort_unstable_by_key(|c| c.index);
        capacities
    }

    /// Searches the split shapes of a Stage-3 ranking made at `at`, starting at `hint`, while
    /// the gate admits them; shapes already searched cost nothing.
    fn search_stage3(
        &mut self,
        ranked: impl IntoIterator<Item = EvaluatedActiveSet>,
        at: U256,
        hint: Option<U256>,
        gate: &BudgetGate<'_>,
        split_shapes: &mut u32,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) {
        for eval in ranked {
            let Some(shape) = canonical_shape(eval.shape, Some(at)) else {
                continue;
            };
            if shape.paths.len() < 2 || self.searched.iter().any(|known| known.shape == shape) {
                continue;
            }
            if !gate.admits_evaluation(*split_shapes) {
                break;
            }
            *split_shapes = split_shapes.saturating_add(1);
            let outcome = self.search_canonical_with_known_point(&shape, at, hint, hop_cache);
            self.searched.push(SearchedShape {
                shape,
                backend: eval.backend,
                outcome,
            });
        }
    }

    /// Every covering shape with its solution, in search order.
    fn covered(&self) -> impl Iterator<Item = (&SearchedShape, ExactOutSolution)> {
        self.searched
            .iter()
            .filter_map(|searched| match searched.outcome {
                Some(CoverOutcome::Covered(solution)) => Some((searched, solution)),
                _ => None,
            })
    }

    /// Least covering input found so far.
    fn least_cover(&self) -> Option<U256> {
        self.covered().map(|(_, solution)| solution.amount_in).min()
    }

    /// Largest output any searched shape bought without covering.
    fn max_out(&self) -> U256 {
        self.searched
            .iter()
            .filter_map(|searched| match searched.outcome {
                Some(CoverOutcome::Unreachable { max_out, .. }) => Some(max_out),
                _ => None,
            })
            .max()
            .unwrap_or(U256::ZERO)
    }
}

/// The canonical form of `shape`, under which two shapes that allocate every input alike compare
/// equal; `None` when no leg is left.
///
/// Zero-weight legs are dropped, and so, when `at` is given, are the legs that get nothing at
/// that input (a Stage-3 dust leg, which would leave the probe short at every smaller input).
/// The remaining weights are divided by their greatest common divisor: highest-averages
/// allocation is unchanged when every weight is scaled alike, so one leg gets weight 1 and
/// `[100, 100]` equals `[5·10⁸, 5·10⁸]`.
fn canonical_shape(shape: SplitShape, at: Option<U256>) -> Option<SplitShape> {
    let mut amounts: SmallVec<[U256; 8]> = SmallVec::new();
    let tie_first = tie_first_index(&shape.paths);
    let allocated = at.is_some_and(|at| {
        allocate_monotone_into(at, &shape.weights, tie_first, &mut amounts).is_ok()
    });
    let funded = |index: usize| amounts.get(index).is_some_and(|a| !a.is_zero());
    // Removing the tie leader can reorder ties between two surviving paths.
    let preserve_tie = allocated
        && !funded(tie_first)
        && amounts
            .iter()
            .filter(|amount| !amount.is_zero())
            .take(2)
            .count()
            == 2;
    let (paths, weights): (SmallVec<[CandidatePath; 8]>, SmallVec<[u128; 8]>) = shape
        .paths
        .into_iter()
        .zip(shape.weights)
        .enumerate()
        .filter(|&(index, (_, weight))| weight > 0 && (!allocated || preserve_tie || funded(index)))
        .map(|(_, leg)| leg)
        .unzip();
    let divisor = weights.iter().fold(0u128, |acc, &w| gcd(acc, w));
    if divisor == 0 {
        return None;
    }
    let weights = weights
        .iter()
        .map(|&w| w.checked_div(divisor))
        .collect::<Option<SmallVec<[u128; 8]>>>()?;
    Some(SplitShape { paths, weights })
}

/// Greatest common divisor of `a` and `b` (`gcd(a, 0) = a`).
const fn gcd(mut a: u128, mut b: u128) -> u128 {
    while let Some(rest) = a.checked_rem(b) {
        a = b;
        b = rest;
    }
    a
}

/// A fill split of an exact-output trade and the input at which every capped leg is full.
#[derive(Debug)]
struct FillSplit {
    shape: SplitShape,
    /// The summed weights: highest-averages allocation of this input gives every leg exactly its
    /// weight. The search starts there.
    full_at: U256,
}

/// The fill splits of an exact-output trade over its capped paths (design §5.5).
///
/// A path is *capped* when it cannot cover alone and absorbs less than the ceiling (a vault cap,
/// a hydrated tick window). Each capped leg is weighted by its exact capacity, so highest-averages
/// allocation of the summed weights fills every leg exactly. Legs are taken greedily while they
/// share no pool with those already taken, up to `max_splits`:
///
/// - **Cheapest capped legs**, taken by what they buy per unit of input (most first, then by what
///   they buy, then by index) until together they buy the target: searched alone when that takes
///   at least two legs.
/// - **Largest capped legs**, taken by what they buy, when the cheapest ones run out of legs
///   before they buy the target: searched alone when they buy it.
/// - **Cheapest capped legs plus a remainder**: the cheapest legs that buy less than the target
///   (at most `max_splits − 1` of them), joined by the pool-disjoint path that buys the rest alone
///   for least, weighted by that input ([`with_remainder`]). At the summed weights the capped
///   legs are full and the remainder leg buys the rest, so the shape covers there; its search
///   then looks for less. When some of those capped legs buy less per unit of input than the
///   remainder leg did, the shape is built once more without them.
///
/// An uncapped path only ever joins as the remainder: weighted by the ceiling, it would starve
/// the capped legs.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "thin wrapper retained for unit test parity")
)]
fn fill_split_shapes(
    snapshot: &PoolSnapshot,
    paths: &[CandidatePath],
    capacities: &[PathCapacity],
    target: U256,
    ceiling: U256,
    max_splits: u8,
    pricing: Option<CoverPricing<'_>>,
) -> SmallVec<[FillSplit; 4]> {
    let view = SnapshotView::base(snapshot);
    let mut pricer = pricing.map(|p| ResolvedGasPricer::new(p.snapshot));
    let combined = pricing.zip(pricer.as_mut());
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    fill_split_shapes_with_pricer(
        view,
        paths,
        capacities,
        target,
        ceiling,
        max_splits,
        combined,
        &mut hop_cache,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "fill split search sharing per-trade pricer and prepared hop cache"
)]
fn fill_split_shapes_with_pricer<'s>(
    view: SnapshotView<'s>,
    paths: &[CandidatePath],
    capacities: &[PathCapacity],
    target: U256,
    ceiling: U256,
    max_splits: u8,
    mut pricing: Option<(CoverPricing<'_>, &mut ResolvedGasPricer<'_>)>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> SmallVec<[FillSplit; 4]> {
    let range = ceiling.min(U256::from(u128::MAX));
    let mut capped: SmallVec<[CappedLeg<'_>; MAX_CANDIDATE_PATHS]> = capacities
        .iter()
        .filter(|cap| !cap.max_out.is_zero() && cap.max_in < range)
        .filter_map(|&cap| {
            Some(CappedLeg {
                path: paths.get(cap.index)?,
                cap,
                weight: u128::try_from(cap.max_in).ok().filter(|&w| w > 0)?,
            })
        })
        .collect();
    let mut fills = SmallVec::new();

    capped.sort_by(|a, b| {
        let (rate_a, rate_b) = (
            widen(a.cap.max_out).saturating_mul(widen(b.cap.max_in)),
            widen(b.cap.max_out).saturating_mul(widen(a.cap.max_in)),
        );
        rate_b
            .cmp(&rate_a)
            .then(b.cap.max_out.cmp(&a.cap.max_out))
            .then(a.cap.index.cmp(&b.cap.index))
    });
    let cheapest = take_disjoint(&capped, max_splits, target);
    let cheapest_buys = bought(&cheapest) >= target;
    if cheapest_buys && cheapest.len() >= 2 {
        fills.push(capped_only(&cheapest));
    }
    if !cheapest_buys && cheapest.len() >= usize::from(max_splits) {
        capped.sort_by(|a, b| {
            b.cap
                .max_out
                .cmp(&a.cap.max_out)
                .then(a.cap.index.cmp(&b.cap.index))
        });
        let largest = take_disjoint(&capped, max_splits, target);
        if largest.len() >= 2 && bought(&largest) >= target {
            fills.push(capped_only(&largest));
        }
    }

    let mut head = cheapest;
    head.truncate(usize::from(max_splits).saturating_sub(1));
    while bought(&head) >= target {
        head.pop();
    }
    let (fill, rest, least) = loop {
        let pricing_ref = pricing.as_mut().map(|(c, p)| (*c, &mut **p));
        if let Some(fill) =
            with_remainder(view, paths, &head, target, range, pricing_ref, hop_cache)
        {
            break fill;
        }
        if head.pop().is_none() {
            return fills;
        }
    };
    fills.push(fill);
    // Capped legs that buy less per unit than the remainder leg did are better left to it.
    let worth = |leg: &CappedLeg<'_>| {
        widen(leg.cap.max_out).saturating_mul(widen(least))
            > widen(rest).saturating_mul(widen(leg.cap.max_in))
    };
    let kept = head.iter().take_while(|leg| worth(leg)).count();
    if kept > 0 && kept < head.len() {
        head.truncate(kept);
        let pricing_ref = pricing.as_mut().map(|(c, p)| (*c, &mut **p));
        if let Some((fill, ..)) =
            with_remainder(view, paths, &head, target, range, pricing_ref, hop_cache)
        {
            fills.push(fill);
        }
    }
    fills
}

/// `head` filled to its capacities, joined by the pool-disjoint path that buys the rest of
/// `target` alone for least below `range` (each candidate's search starting at the least found
/// so far), weighted by that input; with the rest and that input. `None` when `head` is empty,
/// spends the range, or no path buys the rest.
#[expect(
    clippy::too_many_lines,
    reason = "exact 1-probe unreachable and 2-probe dominance/tie classification over monotone remainder paths"
)]
fn with_remainder<'s>(
    view: SnapshotView<'s>,
    paths: &[CandidatePath],
    head: &[CappedLeg<'_>],
    target: U256,
    range: U256,
    mut pricing: Option<(CoverPricing<'_>, &mut ResolvedGasPricer<'_>)>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<(FillSplit, U256, U256)> {
    let spent = head
        .iter()
        .fold(U256::ZERO, |acc, leg| acc.saturating_add(leg.cap.max_in));
    if head.is_empty() || spent >= range {
        return None;
    }
    let (rest, budget) = (
        target.saturating_sub(bought(head)),
        range.saturating_sub(spent),
    );
    let slippage = pricing
        .as_ref()
        .map_or(0, |(params, _)| params.slippage_bps);
    let one = U256::from(1u64);

    // Scan pool-disjoint remainder candidates shortest-hop-first to establish a tight `cheapest`
    // incumbent immediately, while preserving exact `(cost, input, orig_idx)` tie-breaking.
    let mut order: SmallVec<[(usize, usize); MAX_CANDIDATE_PATHS]> = paths
        .iter()
        .enumerate()
        .filter(|(_, p)| head.iter().all(|leg| pool_disjoint(leg.path, p)))
        .map(|(idx, p)| (p.hops.len(), idx))
        .collect();
    order.sort_unstable();

    let mut best: Option<(usize, &CandidatePath, U256, U256)> = None;
    let mut first_hop_memo = FirstHopProbeMemo::new();
    for (_, orig_idx) in order {
        let Some(path) = paths.get(orig_idx) else {
            continue;
        };
        let input = if !monotone_path_safe(view, path) {
            let alone = single_path_shape(path);
            let hint = best.map(|(_, _, least, _)| least);
            let Some(CoverOutcome::Covered(solution)) =
                run_single_path_full_search(view, &alone, rest, budget, hint, slippage, hop_cache)
            else {
                continue;
            };
            solution.amount_in
        } else if let Some((best_idx, _, least, cheapest)) = best {
            // Sound input upper bound: since `cost = spent + input + fee_tokens` with
            // `fee_tokens >= 0`, any `input > cheapest - spent` has `cost > cheapest` strictly.
            // Without pricing (`fee_tokens == 0`), a higher `orig_idx` also needs `input < least`.
            let raw_bound = if pricing.is_none() && orig_idx > best_idx {
                least.saturating_sub(one)
            } else {
                cheapest.saturating_sub(spent)
            };
            let bound = raw_bound.min(budget);
            if bound.is_zero() {
                continue;
            }
            match probe_readonly_single_path(path, bound, slippage, hop_cache, &mut first_hop_memo)
            {
                SingleProbeResult::Fatal => continue,
                SingleProbeResult::Feasible(out_b) if out_b.floor < rest => {
                    // Strictly dominated (`input >= bound + 1 => cost > cheapest` or `> budget`).
                    continue;
                }
                SingleProbeResult::Feasible(_) => {
                    if bound == one {
                        one
                    } else {
                        let prev = bound.saturating_sub(one);
                        match probe_readonly_single_path(
                            path,
                            prev,
                            slippage,
                            hop_cache,
                            &mut first_hop_memo,
                        ) {
                            SingleProbeResult::Feasible(out_p) if out_p.floor < rest => bound,
                            SingleProbeResult::Feasible(_) => {
                                let alone = single_path_shape(path);
                                let Some(CoverOutcome::Covered(solution)) =
                                    run_single_path_full_search(
                                        view,
                                        &alone,
                                        rest,
                                        prev,
                                        Some(least.min(prev)),
                                        slippage,
                                        hop_cache,
                                    )
                                else {
                                    continue;
                                };
                                solution.amount_in
                            }
                            SingleProbeResult::Rejected => {
                                let alone = single_path_shape(path);
                                let Some(CoverOutcome::Covered(solution)) =
                                    run_single_path_full_search(
                                        view,
                                        &alone,
                                        rest,
                                        budget,
                                        Some(least),
                                        slippage,
                                        hop_cache,
                                    )
                                else {
                                    continue;
                                };
                                solution.amount_in
                            }
                            SingleProbeResult::Fatal => continue,
                        }
                    }
                }
                SingleProbeResult::Rejected => {
                    // Upward-closed rejection: no input `>= bound` can succeed either.
                    if bound <= one {
                        continue;
                    }
                    let prev = bound.saturating_sub(one);
                    let alone = single_path_shape(path);
                    let Some(CoverOutcome::Covered(solution)) = run_single_path_full_search(
                        view,
                        &alone,
                        rest,
                        prev,
                        Some(least.min(prev)),
                        slippage,
                        hop_cache,
                    ) else {
                        continue;
                    };
                    solution.amount_in
                }
            }
        } else {
            // No remainder incumbent yet: 1 probe at `budget` eliminates unreachable monotone paths.
            match probe_readonly_single_path(path, budget, slippage, hop_cache, &mut first_hop_memo)
            {
                SingleProbeResult::Fatal => continue,
                SingleProbeResult::Feasible(out_c) if out_c.floor < rest => continue,
                SingleProbeResult::Feasible(_) | SingleProbeResult::Rejected => {
                    let alone = single_path_shape(path);
                    let Some(CoverOutcome::Covered(solution)) = run_single_path_full_search(
                        view, &alone, rest, budget, None, slippage, hop_cache,
                    ) else {
                        continue;
                    };
                    solution.amount_in
                }
            }
        };

        let cost = if let Some((params, pricer)) = pricing.as_mut() {
            let paths: SmallVec<[&CandidatePath; 8]> = head
                .iter()
                .map(|leg| leg.path)
                .chain(core::iter::once(path))
                .collect();
            let amounts: SmallVec<[U256; 8]> = head
                .iter()
                .map(|leg| leg.cap.max_in)
                .chain(core::iter::once(input))
                .collect();
            let Ok(cost) = params.cost_with_pricer(view, pricer, &paths, &amounts) else {
                continue;
            };
            cost
        } else {
            spent.saturating_add(input)
        };
        if best.is_none_or(|(best_idx, _, least, cheapest)| {
            (cost, input, orig_idx) < (cheapest, least, best_idx)
        }) {
            best = Some((orig_idx, path, input, cost));
        }
    }
    let (_, remainder, least, _) = best?;
    let remainder_weight = u128::try_from(least).ok()?;
    let fill = FillSplit {
        shape: SplitShape {
            paths: head
                .iter()
                .map(|leg| leg.path)
                .chain(core::iter::once(remainder))
                .cloned()
                .collect(),
            weights: head
                .iter()
                .map(|leg| leg.weight)
                .chain(core::iter::once(remainder_weight))
                .collect(),
        },
        full_at: spent.saturating_add(least),
    };
    Some((fill, rest, least))
}

/// A capped path of an exact-output trade and its exact capacity weight.
#[derive(Clone, Copy, Debug)]
struct CappedLeg<'p> {
    path: &'p CandidatePath,
    cap: PathCapacity,
    weight: u128,
}

/// Legs of `ordered` taken in order while they share no pool with those already taken, until
/// `max_splits` are taken or together they buy `target`.
fn take_disjoint<'p>(
    ordered: &[CappedLeg<'p>],
    max_splits: u8,
    target: U256,
) -> SmallVec<[CappedLeg<'p>; 6]> {
    let mut kept: SmallVec<[CappedLeg<'p>; 6]> = SmallVec::new();
    for &leg in ordered {
        if kept.len() >= usize::from(max_splits) || bought(&kept) >= target {
            break;
        }
        if kept.iter().all(|taken| pool_disjoint(taken.path, leg.path)) {
            kept.push(leg);
        }
    }
    kept
}

/// What `legs` buy together at their capacities.
fn bought(legs: &[CappedLeg<'_>]) -> U256 {
    legs.iter()
        .fold(U256::ZERO, |acc, leg| acc.saturating_add(leg.cap.max_out))
}

/// The split over `legs` alone, weighted by their capacities, full at their sum.
fn capped_only(legs: &[CappedLeg<'_>]) -> FillSplit {
    FillSplit {
        shape: SplitShape {
            paths: legs.iter().map(|leg| leg.path.clone()).collect(),
            weights: legs.iter().map(|leg| leg.weight).collect(),
        },
        full_at: legs
            .iter()
            .fold(U256::ZERO, |acc, leg| acc.saturating_add(leg.cap.max_in)),
    }
}

/// Ranks exact-output candidates by paid input plus fees at the pinned native-to-input rate.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "thin wrapper retained for unit test parity")
)]
fn rank_by_input_cost(
    candidates: Vec<EvaluatedActiveSet>,
    snapshot: &PoolSnapshot,
    input_token: hpm_pool_state::TokenId,
) -> Result<Vec<EvaluatedActiveSet>, RoutingError> {
    let mut pricer = ResolvedGasPricer::new(snapshot);
    rank_by_input_cost_with_pricer(candidates, &mut pricer, input_token)
}

fn rank_by_input_cost_with_pricer(
    candidates: Vec<EvaluatedActiveSet>,
    pricer: &mut ResolvedGasPricer<'_>,
    input_token: hpm_pool_state::TokenId,
) -> Result<Vec<EvaluatedActiveSet>, RoutingError> {
    let costed = candidates
        .into_iter()
        .map(|candidate| {
            let cost = exact_out_cost_with_pricer(
                pricer,
                input_token,
                candidate.replay.total_amount_in,
                candidate.total_fee_wei,
            )?;
            Ok((cost, candidate))
        })
        .collect::<Result<Vec<_>, RoutingError>>()?;
    Ok(rank_costed(costed))
}

#[derive(Clone, Copy)]
struct CoverPricing<'a> {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used by test wrapper fill_split_shapes")
    )]
    snapshot: &'a PoolSnapshot,
    chain: Chain,
    token_in: hpm_pool_state::TokenId,
    gas: GasContext,
    slippage_bps: u16,
}

struct SinglePathCoverTracker {
    best_costs: SmallVec<[U256; 8]>,
    least_in: Option<U256>,
    top_m: usize,
}

impl SinglePathCoverTracker {
    fn new(least_in: Option<U256>, top_m: usize) -> Self {
        Self {
            best_costs: SmallVec::new(),
            least_in,
            top_m,
        }
    }

    fn worst_cost(&self) -> Option<U256> {
        if self.top_m == 0 || self.best_costs.len() < self.top_m {
            return None;
        }
        self.best_costs.get(self.top_m.saturating_sub(1)).copied()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "records admissible single-path exact-output covers into the bounded top-M cost tracker"
    )]
    fn record<'s>(
        &mut self,
        view: SnapshotView<'s>,
        target_spec: CoverTarget,
        pricing: CoverPricing<'_>,
        path: &CandidatePath,
        solution: ExactOutSolution,
        pricer: &mut ResolvedGasPricer<'_>,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) {
        self.least_in = Some(
            self.least_in
                .map_or(solution.amount_in, |prev| prev.min(solution.amount_in)),
        );
        if self.top_m == 0 {
            return;
        }
        let probe_out = ProbeOutput {
            amount: solution.amount_out,
            floor: solution.amount_out,
        };
        if !target_spec.admits(solution.amount_in, probe_out) {
            return;
        }
        if let Ok(cost) = pricing.cost_for_single_path_with_cache(
            view,
            pricer,
            hop_cache,
            path,
            solution.amount_in,
        ) {
            self.best_costs.push(cost);
            self.best_costs.sort_unstable();
            self.best_costs.truncate(self.top_m);
        }
    }
}

#[derive(Clone, Copy)]
enum SingleProbeResult {
    Feasible(ProbeOutput),
    Rejected,
    Fatal,
}

#[derive(Clone, Copy)]
enum FirstHopOutcome {
    Out(U256),
    Rejected,
    Fatal,
}

/// Zero-heap stack memo caching exact first-hop `(PathHop, amount_in)` swap quotes across
/// multi-hop candidate paths probed at the same `bound` or `cap`.
struct FirstHopProbeMemo {
    entries: SmallVec<[(crate::subgraph::PathHop, U256, FirstHopOutcome); 32]>,
}

impl FirstHopProbeMemo {
    fn new() -> Self {
        Self {
            entries: SmallVec::new(),
        }
    }

    fn quote_first_hop(
        &mut self,
        hop: crate::subgraph::PathHop,
        amount_in: U256,
        hop_cache: &mut PreparedHopQuoteCache<'_>,
    ) -> FirstHopOutcome {
        if let Some(&(_, _, outcome)) = self
            .entries
            .iter()
            .find(|&&(h, amt, _)| h == hop && amt == amount_in)
        {
            return outcome;
        }
        let outcome =
            match hop_cache.quote_swap(hop.pool_id, hop.token_in, hop.token_out, amount_in) {
                Ok(q) => FirstHopOutcome::Out(q.amount_out),
                Err(err) => {
                    let re = RoutingError::from_protocol_error(hop.pool_id, err);
                    if re.is_trade_local() {
                        FirstHopOutcome::Rejected
                    } else {
                        FirstHopOutcome::Fatal
                    }
                }
            };
        if self.entries.len() < 32 {
            self.entries.push((hop, amount_in, outcome));
        }
        outcome
    }
}

/// Direct zero-clone readonly probe for a single `monotone_path_safe` candidate path, matching
/// `ShapeProbe::quote` bit-for-bit without cloning `CandidatePath` or allocating `SplitShape`.
fn probe_readonly_single_path(
    path: &CandidatePath,
    amount_in: U256,
    slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'_>,
    first_hop_memo: &mut FirstHopProbeMemo,
) -> SingleProbeResult {
    if path.hops.is_empty() || amount_in.is_zero() {
        return SingleProbeResult::Rejected;
    }
    let mut amount = amount_in;
    let hop_count = path.hops.len();
    for (idx, &hop) in path.hops.iter().enumerate() {
        if amount.is_zero() {
            return SingleProbeResult::Feasible(ProbeOutput::default());
        }
        let out = if idx == 0 && hop_count > 1 {
            match first_hop_memo.quote_first_hop(hop, amount, hop_cache) {
                FirstHopOutcome::Out(o) => o,
                FirstHopOutcome::Rejected => return SingleProbeResult::Rejected,
                FirstHopOutcome::Fatal => return SingleProbeResult::Fatal,
            }
        } else {
            match hop_cache.quote_swap(hop.pool_id, hop.token_in, hop.token_out, amount) {
                Ok(q) => q.amount_out,
                Err(err) => {
                    let re = RoutingError::from_protocol_error(hop.pool_id, err);
                    return if re.is_trade_local() {
                        SingleProbeResult::Rejected
                    } else {
                        SingleProbeResult::Fatal
                    };
                }
            }
        };
        amount = if idx.saturating_add(1) < hop_count {
            match crate::replay::apply_slippage_floor(out, slippage_bps) {
                Ok(v) => v,
                Err(err) if err.is_trade_local() => return SingleProbeResult::Rejected,
                Err(_) => return SingleProbeResult::Fatal,
            }
        } else {
            out
        };
    }
    if amount.is_zero() {
        return SingleProbeResult::Feasible(ProbeOutput::default());
    }
    let floor = if slippage_bps == 0 {
        amount
    } else {
        match crate::replay::apply_slippage_floor(amount, slippage_bps) {
            Ok(v) => v,
            Err(err) if err.is_trade_local() => return SingleProbeResult::Rejected,
            Err(_) => return SingleProbeResult::Fatal,
        }
    };
    SingleProbeResult::Feasible(ProbeOutput { amount, floor })
}

/// Returns `true` iff every leg of `shape` is `monotone_path_safe` and all legs are pairwise
/// pool-disjoint (guaranteeing monotone non-decreasing total output under highest-averages splits).
fn shape_is_monotone_disjoint(view: SnapshotView<'_>, shape: &SplitShape) -> bool {
    if shape.paths.is_empty() {
        return false;
    }
    for (idx, path) in shape.paths.iter().enumerate() {
        if !monotone_path_safe(view, path) {
            return false;
        }
        for other in shape.paths.get(idx.saturating_add(1)..).unwrap_or(&[]) {
            if !pool_disjoint(path, other) {
                return false;
            }
        }
    }
    true
}

fn run_single_path_full_search<'s>(
    view: SnapshotView<'s>,
    shape: &SplitShape,
    target: U256,
    ceiling: U256,
    hint: Option<U256>,
    slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<CoverOutcome> {
    let mut probe =
        ShapeProbe::new_with_cache(view, shape, hop_cache).with_hop_slippage(slippage_bps);
    search_least_cover(target, ceiling, hint, |amount_in| {
        probe.quote(amount_in, slippage_bps).map(|out| out.floor)
    })
    .ok()
}

/// Returns `true` iff every hop along `path` belongs to a strictly monotone exact-input replay
/// pool kind with upward-closed rejections (explicitly excluding `CurveNg`, `CurveCrypto`,
/// `Balancer(Stable | StableSurge | CowBPool)`, sub-1.0-token `AeroV2(Stable)`, `Pendle`,
/// `GyroElliptic`, `DiscreteBin`, `ProactivePmm`, and `ShiftedCp(FluidDex | CarbonAsym)`).
fn monotone_path_safe(view: SnapshotView<'_>, path: &CandidatePath) -> bool {
    let snapshot = view.snapshot();
    if path.hops.is_empty() || !path_supports_readonly_eval(snapshot, &path.hops) {
        return false;
    }
    for &hop in &path.hops {
        let Some(loc) = snapshot.csr.locator(hop.pool_id) else {
            return false;
        };
        if loc.flags.contains(PoolFlags::PAUSED) {
            return false;
        }
        let Ok(row) = usize::try_from(loc.row_index) else {
            return false;
        };
        let safe = match loc.protocol_tag {
            PoolKindTag::UniV2 | PoolKindTag::UniV3 | PoolKindTag::AeroCl => true,
            PoolKindTag::UniV4 => snapshot
                .uni_v4
                .hook_policy
                .get(row)
                .is_some_and(|&policy| policy == HookPolicy::Hookless),
            PoolKindTag::AeroV2 => match snapshot.aero_v2.curve_kind.get(row).copied() {
                Some(SolidlyCurveKind::Volatile) => true,
                Some(SolidlyCurveKind::Stable) => {
                    // Require normalized reserves >= 1.0 token (`r >= dec_scale`) to stay strictly
                    // outside the sub-1.0 WAD precision regime documented in `exact_out.rs`.
                    let reserves = view.aero_v2_reserves(hop.pool_id, row);
                    let d0 = snapshot.aero_v2.dec0_scale.get(row).map(|v| v.to_u256());
                    let d1 = snapshot.aero_v2.dec1_scale.get(row).map(|v| v.to_u256());
                    matches!(
                        (reserves, d0, d1),
                        (Some((r0, r1)), Some(d0), Some(d1))
                            if !d0.is_zero() && !d1.is_zero() && r0 >= d0 && r1 >= d1
                    )
                }
                None => false,
            },
            PoolKindTag::Balancer => matches!(
                snapshot.balancer.flavor_at(row),
                Some(BalancerFlavor::Weighted | BalancerFlavor::ReClamm)
            ),
            PoolKindTag::Erc4626 => matches!(
                snapshot.erc4626.mode_at(row),
                Some(
                    WrapperMode::Standard4626
                        | WrapperMode::OneWayMintOnly
                        | WrapperMode::LinearRate
                )
            ),
            PoolKindTag::ShiftedCp => matches!(
                snapshot.shifted_cp.flavor.get(row).copied(),
                Some(
                    ShiftedFlavor::KyberDmm
                        | ShiftedFlavor::SmardexFictitious
                        | ShiftedFlavor::BancorV3
                )
            ),
            PoolKindTag::CurveNg
            | PoolKindTag::CurveCrypto
            | PoolKindTag::Pendle
            | PoolKindTag::GyroElliptic
            | PoolKindTag::DiscreteBin
            | PoolKindTag::ProactivePmm => false,
        };
        if !safe {
            return false;
        }
    }
    true
}

impl CoverPricing<'_> {
    fn cost_with_pricer(
        self,
        view: SnapshotView<'_>,
        pricer: &mut ResolvedGasPricer<'_>,
        paths: &[&CandidatePath],
        amounts: &[U256],
    ) -> Result<U256, RoutingError> {
        let replay =
            replay_split_at_guaranteed_inputs(view, self.chain, paths, amounts, self.slippage_bps)?;
        let (_, fee) = price_execution_layout(view.snapshot(), self.gas, &replay.legs)?;
        exact_out_cost_with_pricer(pricer, self.token_in, replay.total_amount_in, fee)
    }

    fn cost_for_single_path_with_cache<'s>(
        self,
        view: SnapshotView<'s>,
        pricer: &mut ResolvedGasPricer<'_>,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
        path: &CandidatePath,
        amount_in: U256,
    ) -> Result<U256, RoutingError> {
        let working = view.snapshot();
        let has_step_gas_pool = path.hops.iter().any(|hop| {
            working.csr.locator(hop.pool_id).is_none_or(|loc| {
                matches!(
                    loc.protocol_tag,
                    PoolKindTag::UniV3
                        | PoolKindTag::AeroCl
                        | PoolKindTag::UniV4
                        | PoolKindTag::DiscreteBin
                )
            })
        });
        if !has_step_gas_pool
            && let Some(fee_wei) = min_single_path_fee_wei(working, self.chain, self.gas, path)
        {
            return exact_out_cost_with_pricer(pricer, self.token_in, amount_in, fee_wei);
        }
        let replay = crate::replay::replay_weighted_split_at_guaranteed_inputs_with_cache(
            view,
            self.chain,
            &[path],
            &[1u64],
            amount_in,
            self.slippage_bps,
            hop_cache,
        )?;
        let (_, fee_wei) = price_execution_layout(working, self.gas, &replay.legs)?;
        exact_out_cost_with_pricer(pricer, self.token_in, replay.total_amount_in, fee_wei)
    }

    fn fee_floor_for_single_path(
        self,
        working: &PoolSnapshot,
        pricer: &mut ResolvedGasPricer<'_>,
        path: &CandidatePath,
    ) -> U256 {
        min_single_path_fee_wei(working, self.chain, self.gas, path)
            .and_then(|fee_wei| {
                pricer
                    .convert_wei_to_token_units_ceil(fee_wei, self.token_in)
                    .ok()
            })
            .unwrap_or(U256::ZERO)
    }
}

const fn cover_pricing<'a>(ctx: &SolveCtx<'a, '_>, trade: &NetExternalTrade) -> CoverPricing<'a> {
    CoverPricing {
        snapshot: ctx.gas_pools.snapshot(),
        chain: ctx.chain,
        token_in: trade.token_in_id,
        gas: gas_context(ctx, trade),
        slippage_bps: ctx.request.max_slippage_bps,
    }
}

fn exact_out_cost_with_pricer(
    pricer: &mut ResolvedGasPricer<'_>,
    token_in: hpm_pool_state::TokenId,
    input: U256,
    fee: U256,
) -> Result<U256, RoutingError> {
    let fee = pricer.convert_wei_to_token_units_ceil(fee, token_in)?;
    input.checked_add(fee).ok_or(RoutingError::MathOverflow)
}

fn rank_costed(mut costed: Vec<(U256, EvaluatedActiveSet)>) -> Vec<EvaluatedActiveSet> {
    costed.sort_by(|(cost_a, a), (cost_b, b)| {
        cost_a
            .cmp(cost_b)
            .then_with(|| {
                b.replay
                    .total_min_amount_out
                    .cmp(&a.replay.total_min_amount_out)
            })
            .then_with(|| a.total_gas_units.cmp(&b.total_gas_units))
            .then_with(|| a.replay.legs.len().cmp(&b.replay.legs.len()))
            .then_with(|| cmp_leg_order(a, b))
    });
    let mut ranked = Vec::with_capacity(costed.len());
    for (_, candidate) in costed {
        if !ranked
            .iter()
            .any(|known| same_leg_signature(known, &candidate))
        {
            ranked.push(candidate);
        }
    }
    ranked
}

fn single_path_shape(path: &CandidatePath) -> SplitShape {
    SplitShape {
        paths: core::iter::once(path.clone()).collect(),
        weights: core::iter::once(1).collect(),
    }
}

/// Every hop in a one- or two-hop path touches an endpoint. At three
/// hops, the middle pool would need two distinct intermediate tokens.
/// Check the raw rows, including inactive pools and multi-token markets,
/// so a filter change or an unhydrated Ekubo header cannot hide an edge.
fn endpoints_cover_route_pages(
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    max_hops: u8,
) -> bool {
    let (src, dst) = (trade.token_in_id, trade.token_out_id);
    if max_hops > 3 || validate_path_endpoints(snapshot, src, dst).is_err() {
        return false;
    }
    let mut intermediate = None;
    for endpoint in [src, dst] {
        let Some(row) = snapshot.pools_for_token(endpoint) else {
            return false;
        };
        // Bound speculative work on highly connected tokens.
        if row.len() > MAX_CANDIDATE_PATHS {
            return false;
        }
        for &pool in row {
            if snapshot.needs_route_pages(pool) {
                return false;
            }
            if max_hops == 3 {
                let Some(tokens) = snapshot.csr.tokens_for_pool(pool) else {
                    return false;
                };
                for &token in tokens {
                    if token != src && token != dst && *intermediate.get_or_insert(token) != token {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn validate_request(snapshot: &PoolSnapshot, request: &RouteRequest) -> Result<(), RoutingError> {
    if request.chain_id.0 != snapshot.header.chain_id {
        return Err(RoutingError::SnapshotMismatch {
            request_chain: request.chain_id.0,
            snapshot_chain: snapshot.header.chain_id,
        });
    }
    if request.snapshot_block.hash != snapshot.header.block_hash.to_b256() {
        return Err(RoutingError::InvalidRequest(
            "request snapshot_block.hash does not match pinned PoolSnapshot header",
        ));
    }
    if request.demands.is_empty() {
        return Err(RoutingError::InvalidRequest("demands list is empty"));
    }
    if request.max_hops == 0 || request.max_hops > RouteRequest::HARD_MAX_HOPS {
        return Err(RoutingError::InvalidRequest(
            "max_hops must be within 1..=4",
        ));
    }
    if request.max_splits == 0 || request.max_splits > RouteRequest::HARD_MAX_SPLITS {
        return Err(RoutingError::InvalidRequest(
            "max_splits must be within 1..=6",
        ));
    }
    if request.max_slippage_bps > 10_000 {
        return Err(RoutingError::InvalidRequest(
            "max_slippage_bps cannot exceed 10_000",
        ));
    }
    FinalistLimit::new(request.top_m_candidates)?;
    for demand in &request.demands {
        if demand.token_in.chain.chain_id() != request.chain_id
            || demand.token_out.chain.chain_id() != request.chain_id
        {
            return Err(RoutingError::InvalidRequest(
                "demand token chain_id does not match request chain_id",
            ));
        }
    }
    Ok(())
}

/// Takes the first of `found`'s candidates whose floors reach every contributor's reference
/// floor (`enforce_reference_floors`), or reports the first breach.
#[expect(
    clippy::too_many_arguments,
    reason = "finalist assembly sharing per-trade prepared hop quote cache"
)]
fn finish_trade_finalists<'s>(
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'s>,
    trade: &NetExternalTrade,
    paths: &TradePaths,
    found: TradeSearch,
    progress: Progress,
    floors: PortfolioFloors<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<Vec<RoutedTrade>, RoutingError> {
    let TradeSearch { ranked, stats } = found;
    let total_us = ctx.gate.elapsed_us(progress.total_start);
    let mut first_breach: Option<RoutingError> = None;
    let mut finalists: Vec<RoutedTrade> = Vec::new();
    let mut cached_spot: Option<(U256, U256)> = None;
    for eval in ranked {
        let allocations = allocate_trade_proceeds(
            &ctx.request.demands,
            trade,
            eval.replay.total_amount_in,
            eval.replay.total_amount_out,
            eval.replay.total_min_amount_out,
        )?;
        let floor_result = match floors {
            PortfolioFloors::Reference | PortfolioFloors::ReferenceAll => {
                enforce_reference_floors(&allocations)
            }
            PortfolioFloors::Cow(cow) => enforce_cow_trade_floors(ctx.request, cow, &allocations),
        };
        if let Err(breach) = floor_result {
            first_breach.get_or_insert(breach);
            continue;
        }
        if finalists
            .iter()
            .any(|known| same_topology(&known.legs, &eval.replay.legs))
        {
            continue;
        }
        let best_spot_out = match cached_spot {
            Some((cached_in, cached_out)) if cached_in == eval.replay.total_amount_in => cached_out,
            _ => {
                let computed = best_spot_reference_output_with_cache(
                    view,
                    &paths.subgraph.paths,
                    eval.replay.total_amount_in,
                    hop_cache,
                );
                cached_spot = Some((eval.replay.total_amount_in, computed));
                computed
            }
        };
        finalists.push(RoutedTrade {
            kind: trade.kind,
            token_in: trade.token_in,
            token_out: trade.token_out,
            amount_in: eval.replay.total_amount_in,
            amount_out: eval.replay.total_amount_out,
            min_amount_out: eval.replay.total_min_amount_out,
            price_impact_bps: compute_price_impact_bps(best_spot_out, eval.replay.total_amount_out),
            legs: eval.replay.legs,
            allocations,
            expected_gas_units: eval.total_gas_units,
            gas_cost_base: eval.gas_cost_base,
            gas_cost_out_token: eval.gas_cost_out_token,
            telemetry: paths.telemetry(stats, progress, total_us, eval.backend),
        });
        if finalists.len() >= usize::from(ctx.request.top_m_candidates) {
            break;
        }
    }
    if finalists.is_empty() {
        return Err(first_breach.unwrap_or_else(|| {
            RoutingError::Infeasible("no candidate route for the residual trade".to_owned())
        }));
    }
    Ok(finalists)
}

fn enforce_cow_trade_floors(
    request: &RouteRequest,
    cow: &CowNettingOutcome,
    allocations: &[crate::PositionAllocation],
) -> Result<(), RoutingError> {
    for allocation in allocations {
        let index = allocation.demand_index;
        let min_required = request
            .demands
            .get(index)
            .ok_or(RoutingError::InvariantViolated(
                "portfolio contributor is missing",
            ))?
            .min_amount_out;
        let internal = cow.cow_received_out.get(index).copied().unwrap_or_default();
        let enforceable_out = internal
            .checked_add(allocation.enforceable_min_amount_out)
            .ok_or(RoutingError::MathOverflow)?;
        if enforceable_out < min_required {
            return Err(RoutingError::InsufficientOutput {
                demand_index: index,
                enforceable_out,
                min_required,
            });
        }
    }
    Ok(())
}

/// Evaluates `shape`, gas included, at `amount_in`.
#[expect(
    clippy::too_many_arguments,
    reason = "shape evaluator sharing per-trade pricer and prepared hop cache"
)]
fn evaluate_shape_at<'s>(
    ctx: &SolveCtx<'_, '_>,
    view: SnapshotView<'s>,
    trade: &NetExternalTrade,
    shape: &SplitShape,
    backend: ConvexBackendUsed,
    amount_in: U256,
    pricer: &mut ResolvedGasPricer<'_>,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let paths: SmallVec<[&CandidatePath; 8]> = shape.paths.iter().collect();
    evaluate_active_set_with_pricer_and_cache(
        view,
        pricer,
        hop_cache,
        ctx.chain,
        &paths,
        &shape.weights,
        amount_in,
        ctx.request.max_slippage_bps,
        gas_context(ctx, trade),
        backend,
    )
}

/// Gas pricing of `trade`'s legs, valued in its output token.
const fn gas_context(ctx: &SolveCtx<'_, '_>, trade: &NetExternalTrade) -> GasContext {
    ctx.policy.gas(ctx.request, trade.token_out_id)
}

/// Checks that `route_v2` accepts the request: flow-only netting, an iteration budget, and
/// demand indices that fit the `u16` contributor lists of [`TradeOutcome::Unroutable`].
fn validate_v2_request(request: &RouteRequest) -> Result<(), RoutingError> {
    if request.netting != NettingMode::FlowOnly {
        return Err(RoutingError::InvalidRequest(
            "route_v2 requires NettingMode::FlowOnly: netting happens once, in the flow pass",
        ));
    }
    match request.budget {
        SolveBudget::Iterations { .. } => {}
        SolveBudget::WallClock { .. } => {
            return Err(RoutingError::InvalidRequest(
                "route_v2 requires SolveBudget::Iterations: desired-state routes must be reproducible",
            ));
        }
    }
    if u16::try_from(request.demands.len()).is_err() {
        return Err(RoutingError::InvalidRequest(
            "route_v2 accepts at most 65_535 demands",
        ));
    }
    Ok(())
}

/// Applies `legs` in execution order to a sparse [`PoolOverlay`] without cloning the full
/// [`PoolSnapshot`].
///
/// The legs were just replayed on the same state, so any failure here is a divergence between
/// replay and commit, a fault of the whole request that names the leg's pool.
fn commit_legs_to_overlay(
    overlay: &mut PoolOverlay<'_>,
    legs: &[SwapLeg],
) -> Result<(), RoutingError> {
    let snapshot = overlay.snapshot();
    for leg in legs {
        let diverged = RoutingError::CommitDiverged {
            pool_id: leg.pool_id,
        };
        let tid_in = resolve_asset_token_id(snapshot, leg.token_in)?;
        let tid_out = resolve_asset_token_id(snapshot, leg.token_out)?;
        let applied = overlay
            .apply_swap(leg.pool_id, tid_in, tid_out, leg.amount_in)
            .map_err(|_| diverged)?;
        if applied.amount_out != leg.expected_amount_out {
            return Err(RoutingError::CommitDiverged {
                pool_id: leg.pool_id,
            });
        }
    }
    Ok(())
}

/// Demand indices as the `u16` contributor list of [`TradeOutcome::Unroutable`].
fn contributor_indices(
    indices: impl Iterator<Item = usize>,
) -> Result<SmallVec<[u16; 4]>, RoutingError> {
    indices
        .map(|idx| {
            u16::try_from(idx).map_err(|_| RoutingError::InvalidRequest("demand index exceeds u16"))
        })
        .collect()
}

fn build_cow_only_result(
    snapshot: &PoolSnapshot,
    request: &RouteRequest,
    cow: &CowNettingOutcome,
    cow_pairs: u32,
    gate: &BudgetGate<'_>,
    total_start: u64,
) -> Result<RoutingResult, RoutingError> {
    let allocations = allocate_proceeds_to_demands(&request.demands, cow, &[], &[])?;
    let total_cow_out = allocations
        .first()
        .map_or(U256::ZERO, |a| a.allocated_amount_out);

    let telemetry = SolverTelemetry {
        cow_netted_pairs: cow_pairs,
        total_solve_us: gate.elapsed_us(total_start),
        solver_backend: Some(ConvexBackendUsed::CowOnlyZeroExternal),
        ..SolverTelemetry::default()
    };

    let plan = RoutePlan {
        source: SwapRouter::LocalConvex,
        snapshot_block_hash: snapshot.header.block_hash.to_b256(),
        legs: Vec::new(),
        cow_netting: cow.records.clone(),
        position_allocations: allocations,
        net_in_by_token: SmallVec::new(),
        net_out_by_token: SmallVec::new(),
        expected_gas_units: 0,
        gas_cost_base: U256::ZERO,
        gas_cost_out_token: U256::ZERO,
        net_output_after_gas: total_cow_out,
        price_impact_bps: 0,
        telemetry,
    };

    let mut finalists = SmallVec::new();
    finalists.push(RouteCandidate {
        rank: 1,
        plan: plan.clone(),
        revm_verified: RevmVerificationState::PendingSimulation,
    });
    Ok(RoutingResult {
        best: plan,
        finalists,
    })
}

/// Estimates ideal zero-slippage output by probing `1 / 10_000` of `amount_in` across candidate paths.
fn best_spot_reference_output_with_cache<'s>(
    view: SnapshotView<'s>,
    paths: &[CandidatePath],
    amount_in: U256,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> U256 {
    let probe = amount_in
        .checked_div(U256::from(10_000u64))
        .unwrap_or(U256::ZERO)
        .max(U256::from(1u64));
    let mut best_scaled = U256::ZERO;
    let mut overlay: Option<PoolStateOverlay<'_>> = None;
    for path in paths.iter().take(8) {
        let out_opt = if path_supports_readonly_eval(view.snapshot(), &path.hops) {
            quote_path_readonly_u256_with_cache(&path.hops, probe, hop_cache)
        } else {
            let ov = overlay.get_or_insert_with(|| PoolStateOverlay::from_view(view));
            ov.reset();
            let mut cur = probe;
            let mut ok = true;
            for &hop in &path.hops {
                if let Ok(res) = ov.execute_hop(hop, cur) {
                    cur = res.amount_out;
                } else {
                    ok = false;
                    break;
                }
            }
            ok.then_some(cur)
        };
        if let Some(cur) = out_opt
            && let Ok(scaled) = u256_mul_div_floor(cur, amount_in, probe)
            && scaled > best_scaled
        {
            best_scaled = scaled;
        }
    }
    best_scaled
}

fn compute_price_impact_bps(spot_ref_out: U256, realized_out: U256) -> u32 {
    if spot_ref_out.is_zero() || realized_out >= spot_ref_out {
        return 0;
    }
    let loss = spot_ref_out.saturating_sub(realized_out);
    let bps = u256_mul_div_floor(loss, U256::from(10_000u32), spot_ref_out).unwrap_or(U256::ZERO);
    u32::try_from(bps).unwrap_or(10_000)
}

fn accumulate_token_amount(
    vec: &mut SmallVec<[(AssetId, U256); 4]>,
    asset: AssetId,
    amount: U256,
) -> Result<(), RoutingError> {
    if let Some((_, existing)) = vec.iter_mut().find(|(a, _)| *a == asset) {
        *existing = existing
            .checked_add(amount)
            .ok_or(RoutingError::MathOverflow)?;
    } else {
        vec.push((asset, amount));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256};
    use hpm_domain::BlockRef;
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
        PoolLocator, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta, U256Bytes,
        VaultPauseState,
    };

    use super::*;
    use crate::replay::SplitReplayOutcome;
    use crate::subgraph::filter_eligible_pools;
    use crate::types::{ProtocolMask, TokenDemand};

    fn header_only_ekubo(pool: PoolId) -> hpm_pool_state::ClmmSoA {
        hpm_pool_state::ClmmSoA {
            pool_ids: vec![pool],
            addresses: vec![Address::repeat_byte(0xf1).into()],
            sqrt_price_x96: vec![U256Bytes::from(U256::ONE.wrapping_shl(128))],
            tick: vec![0],
            liquidity: vec![1_000_000_000_000_000_000],
            fee_ppm: vec![0],
            tick_spacing: vec![100],
            tick_page_range: vec![hpm_pool_state::RangeU32::default()],
            hydrated_word_bounds: vec![hpm_pool_state::TickWordCoverage::None],
            flavor: vec![hpm_pool_state::ClmmFlavor::EkuboQ128],
            ekubo_fee_q64: vec![Some(0)],
            ekubo_extension: vec![AddressBytes::default()],
            ..hpm_pool_state::ClmmSoA::default()
        }
    }

    #[test]
    fn hydration_checks_for_a_missing_bridge_between_distinct_intermediates() {
        let (src, dst, a, b) = (TokenId(0), TokenId(1), TokenId(2), TokenId(3));
        let mut router = ConvexRouter::new();
        for exit in [a, b] {
            let (template, block, [asset_in, asset_out]) = two_pools(EVEN_POOLS).unwrap();
            let mut tokens = template.tokens;
            tokens.push(TokenMeta {
                address: Address::repeat_byte(0xb2).into(),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            });
            let mut locators = template.csr.pool_locator;
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                row_index: 0,
                flags: PoolFlags::new(PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE),
            });
            let csr =
                PoolGraphCsr::build(4, &[&[src, a], &[exit, dst], &[a, b]], locators).unwrap();
            let mut bitmaps = PoolBitmaps::from_csr(&csr);
            bitmaps.liquid_tier_pools.insert_range(0..3);
            let mut snapshot = PoolSnapshot::new(template.header, tokens, csr, bitmaps);
            snapshot.uni_v2 = template.uni_v2;
            snapshot.uni_v3 = header_only_ekubo(PoolId(2));
            snapshot.validate_invariants().unwrap();
            let mut request = RouteRequest::single_swap(
                block,
                TokenDemand::simple(asset_in, asset_out, U256::from(100), U256::ONE),
                asset_out,
                0,
            );
            let net = run_cow_netting(&snapshot, &request.demands, request.netting).unwrap();
            let trade = net.external_trades.first().unwrap();
            for hops in 1..=4 {
                request.max_hops = hops;
                assert_eq!(
                    endpoints_cover_route_pages(&snapshot, trade, hops),
                    hops <= 2 || (hops == 3 && exit == a),
                );
                let expected = if exit == b && hops >= 3 {
                    vec![PoolId(2)]
                } else {
                    Vec::new()
                };
                assert_eq!(
                    router
                        .candidate_pools_for_hydration(&snapshot, &request)
                        .unwrap(),
                    expected,
                );
            }
        }
    }

    #[test]
    fn header_only_ekubo_is_a_candidate_for_hydration_before_routing() {
        let (template, block, [asset_in, asset_out]) = two_pools(EVEN_POOLS).unwrap();
        let pool = PoolId(0);
        let csr = PoolGraphCsr::build(
            3,
            &[&[TokenId(0), TokenId(1)]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                row_index: 0,
                flags: PoolFlags::new(PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE),
            }],
        )
        .unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert(pool.0);
        let mut snapshot = PoolSnapshot::new(template.header, template.tokens, csr, bitmaps);
        snapshot.uni_v3 = header_only_ekubo(pool);
        let mut request = RouteRequest::single_swap(
            block,
            TokenDemand::simple(asset_in, asset_out, U256::from(100), U256::ONE),
            asset_out,
            0,
        );
        let mut router = ConvexRouter::new();
        assert_eq!(
            router
                .candidate_pools_for_hydration(&snapshot, &request)
                .unwrap(),
            [pool]
        );
        assert!(
            filter_eligible_pools(&snapshot, ProtocolMask::NONE, request.filter_flags, None)
                .is_empty()
        );
        request.exclude_protocols = ProtocolMask::NONE.with(PoolKindTag::UniV3);
        assert_eq!(
            router
                .candidate_pools_for_hydration(&snapshot, &request)
                .unwrap(),
            Vec::<PoolId>::new(),
        );
    }

    #[test]
    fn hydration_preserves_connectors_and_request_error_order() {
        use hpm_pool_state::TickWordCoverage;

        let (mut snapshot, block, [src, dst]) = two_pools(EVEN_POOLS).unwrap();
        let mut request = RouteRequest::single_swap(
            block,
            TokenDemand::simple(src, dst, U256::from(100), U256::ONE),
            dst,
            0,
        );
        let mut router = ConvexRouter::new();
        let mut probe = |snapshot: &PoolSnapshot, request: &RouteRequest| {
            router.candidate_pools_for_hydration(snapshot, request)
        };
        request.max_hops = 0;
        assert!(matches!(
            probe(&snapshot, &request),
            Err(RoutingError::InvalidRequest(
                "max_hops must be within 1..=4"
            ))
        ));
        request.max_hops = 2;
        assert_eq!(probe(&snapshot, &request).unwrap(), Vec::<PoolId>::new());

        // The only path to pool 2 is through one of the two non-paged V2 pools.
        let mut locators = snapshot.csr.pool_locator.clone();
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            row_index: 0,
            flags: PoolFlags::new(PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE),
        });
        let connector = [TokenId(0), TokenId(2)];
        snapshot.csr = PoolGraphCsr::build(
            3,
            &[&connector, &connector, &[TokenId(2), TokenId(1)]],
            locators,
        )
        .unwrap();
        snapshot.bitmaps = PoolBitmaps::from_csr(&snapshot.csr);
        snapshot.bitmaps.liquid_tier_pools.insert_range(0..3);
        snapshot.uni_v3 = header_only_ekubo(PoolId(2));
        snapshot.bump_venue_meta_revision();
        snapshot.validate_invariants().unwrap();
        assert_eq!(probe(&snapshot, &request).unwrap(), [PoolId(2)]);
        request.exclude_protocols = ProtocolMask::NONE.with(PoolKindTag::UniV2);
        assert_eq!(probe(&snapshot, &request).unwrap(), Vec::<PoolId>::new());
        request.exclude_protocols = ProtocolMask::NONE;
        request.demands.first_mut().unwrap().token_out =
            AssetId::erc20(Chain::Base, Address::repeat_byte(0xf2));
        assert!(matches!(
            probe(&snapshot, &request),
            Err(RoutingError::InvalidRequest(
                "token not present in snapshot"
            ))
        ));
        request.allowed_pools = Some(RoaringBitmap::from_iter([0, 1]));
        assert_eq!(probe(&snapshot, &request).unwrap(), Vec::<PoolId>::new());
        request.allowed_pools = None;
        request.exclude_protocol_ids =
            hpm_domain::ProtocolIdMask::from_protocol(hpm_domain::ProtocolId::UniswapV3);
        assert_eq!(probe(&snapshot, &request).unwrap(), Vec::<PoolId>::new());
        request.exclude_protocol_ids = hpm_domain::ProtocolIdMask::NONE;
        snapshot
            .uni_v3
            .hydrated_word_bounds
            .fill(TickWordCoverage::inclusive(-1, 1));
        snapshot.bump_state_revision();
        assert_eq!(probe(&snapshot, &request).unwrap(), Vec::<PoolId>::new());
    }

    #[test]
    fn hydration_probe_matches_full_scan_with_stale_partitions_and_sparse_ids() {
        use hpm_pool_state::{ClmmFlavor, RangeU32, TickWordCoverage};

        let (mut snapshot, _, _) = two_pools(EVEN_POOLS).unwrap();
        let mut scratch = RoutingScratchpad::new();
        // Deliberately leave the original V2 protocol bitmaps and SoA IDs in place.
        // The old probe used only the locators, including when a row was absent.
        snapshot.csr.pool_locator = PoolKindTag::ALL
            .into_iter()
            .map(|protocol_tag| PoolLocator {
                protocol_tag,
                row_index: 0,
                flags: PoolFlags::default(),
            })
            .collect();
        snapshot
            .discrete_bin
            .bin_page_range
            .push(RangeU32::default());
        let mut dense = RoaringBitmap::from_iter(0..u32::try_from(PoolKindTag::COUNT).unwrap());
        dense.insert(u32::MAX);
        let sparse = RoaringBitmap::from_iter(
            [PoolKindTag::UniV3, PoolKindTag::DiscreteBin]
                .map(|kind| u32::try_from(kind.index()).unwrap()),
        );
        let filtered = &dense - &sparse;
        let mut check = |snapshot: &PoolSnapshot| {
            for eligible in [&dense, &filtered, &sparse] {
                let candidates = scratch.route_page_candidates(snapshot, eligible);
                let missing = |&id: &u32| snapshot.needs_route_pages(PoolId(id));
                assert!(
                    candidates
                        .iter()
                        .filter(missing)
                        .eq(eligible.iter().filter(missing))
                );
            }
        };
        check(&snapshot);
        snapshot.uni_v3.flavor.push(ClmmFlavor::AmbientL);
        snapshot
            .aero_cl
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-2, 2));
        snapshot
            .discrete_bin
            .bin_page_range
            .first_mut()
            .unwrap()
            .len = 1;
        snapshot.bump_state_revision();
        check(&snapshot);
        snapshot
            .csr
            .pool_locator
            .swap(0, PoolKindTag::UniV4.index());
        snapshot.bump_venue_meta_revision();
        check(&snapshot);
    }

    /// The pools of [`two_pools`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PairKind {
        /// 1:1 vaults taking at most 100 per deposit.
        CappedVaults,
        /// 30 bp constant-product pools holding these reserves of token 0 and token 1.
        ConstantProduct([(u128, u128); 2]),
    }

    /// 30 bp constant-product pools with 1,000 of each token.
    const EVEN_POOLS: PairKind = PairKind::ConstantProduct([(1_000, 1_000); 2]);

    /// Two pools of `kind` from token 0 into token 1.
    fn two_pools(kind: PairKind) -> Option<(PoolSnapshot, BlockRef, [AssetId; 2])> {
        let vaults = kind == PairKind::CappedVaults;
        let reserves = match kind {
            PairKind::CappedVaults => [(0, 0); 2],
            PairKind::ConstantProduct(reserves) => reserves,
        };
        let block = BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x21),
            parent_hash: B256::repeat_byte(0x20),
            state_root: B256::repeat_byte(0x1F),
            timestamp: 1_795_000_000,
        };
        let token = |addr: Address, custody_kind| TokenMeta {
            address: AddressBytes::from(addr),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        };
        let (asset, share) = (Address::repeat_byte(0xB0), Address::repeat_byte(0xB1));
        let tokens = vec![
            token(asset, CustodyKind::FungibleErc20),
            token(
                share,
                if vaults {
                    CustodyKind::VaultShare
                } else {
                    CustodyKind::FungibleErc20
                },
            ),
            token(Address::ZERO, CustodyKind::Native),
        ];
        let pair = [TokenId(0), TokenId(1)];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let protocol_tag = if vaults {
            PoolKindTag::Erc4626
        } else {
            PoolKindTag::UniV2
        };
        let locators = (0u32..2)
            .map(|row_index| PoolLocator {
                protocol_tag,
                flags,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(3, &[&pair, &pair], locators).ok()?;
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..2);
        let header = PoolSnapshotHeader::from_block_ref(block);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        let raw = |value: u64| U256Bytes::from(U256::from(value));
        for ((pid, tag), (reserve0, reserve1)) in
            [(0u32, 0xC0u8), (1, 0xC1)].into_iter().zip(reserves)
        {
            let address = AddressBytes::from(Address::repeat_byte(tag));
            if vaults {
                let vault = &mut snap.erc4626;
                vault.pool_ids.push(PoolId(pid));
                vault.vault_addresses.push(address);
                vault.asset_token.push(TokenId(0));
                vault.share_token.push(TokenId(1));
                vault.total_assets.push(raw(1_000_000));
                vault.total_supply.push(raw(1_000_000));
                vault.max_deposit.push(raw(100));
                vault.max_redeem.push(raw(1_000_000));
                vault.entry_fee_bps.push(0);
                vault.exit_fee_bps.push(0);
                vault.pause_state.push(VaultPauseState::Active);
            } else {
                let v2 = &mut snap.uni_v2;
                v2.pool_ids.push(PoolId(pid));
                v2.addresses.push(address);
                v2.reserve0.push(reserve0);
                v2.reserve1.push(reserve1);
                v2.fee_bps.push(30);
                v2.gas_overhead.push(95_000);
            }
        }
        let assets = [asset, share].map(|addr| AssetId::erc20(Chain::Base, addr));
        Some((snap, block, assets))
    }

    /// A flow-only, deterministic exact-output request for `target` of token 1 from at most
    /// `ceiling` of token 0, without gas or slippage.
    fn cover(
        block: BlockRef,
        [asset, share]: [AssetId; 2],
        ceiling: u64,
        target: u64,
    ) -> RouteRequest {
        let demand = TokenDemand::cover_deficit(
            asset,
            share,
            U256::from(ceiling),
            U256::from(target),
            U256::ZERO,
        );
        let mut request = RouteRequest::single_swap(block, demand, share, 0);
        request.netting = NettingMode::FlowOnly;
        request.budget = SolveBudget::DETERMINISTIC;
        request.max_slippage_bps = 0;
        request
    }

    #[test]
    fn exact_out_ceiling_search_keeps_its_counters_when_it_finds_nothing() {
        // GPT review P2-4: nothing replays the 1,000 ceiling through two vaults capped at 100,
        // so Stage 3 finds no candidate there, but it reports the work it spent.
        let (snap, block, assets) = two_pools(PairKind::CappedVaults).expect("vaults");
        let request = cover(block, assets, 1_000, 150);
        let clock = SolveClock::default();
        let gate = BudgetGate::new(request.budget, &clock);
        let eligible = filter_eligible_pools(
            &snap,
            request.exclude_protocols,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &request,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: ExecutionPolicy::default(),
        };
        let residuals = flow_only_residuals(&snap, &request.demands).expect("residuals");
        let trade = residuals.trades.first().expect("one trade");
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).expect("paths");
        let at_ceiling = search_trade(
            &mut scratch,
            &ctx,
            &snap,
            trade,
            &paths.subgraph,
            trade.amount_in,
        )
        .expect("ceiling search");
        assert!(
            at_ceiling.ranked.is_empty() && at_ceiling.stats.evaluations > 0,
            "the ceiling search fails but keeps its counters"
        );
        // The capped vaults still cover 150 together, through the fill split.
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        assert!(
            matches!(result.trades.as_slice(), [TradeOutcome::Routed(trade)]
                if trade.amount_in == U256::from(150u64) && trade.legs.len() == 2),
            "{result:?}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies exact-out telemetry sum across ceiling search, scale search, and shape evaluations"
    )]
    fn exact_out_telemetry_sums_the_ceiling_search_the_scale_search_and_each_evaluation() {
        // GPT review P2-4: neither pool covers 600 alone below the 1,000 ceiling and neither is
        // capped, so Stage 3 runs at the ceiling and again at the least covering input.
        // Telemetry counts both searches and one evaluation per covering shape.
        let (snap, block, assets) = two_pools(EVEN_POOLS).expect("pools");
        let request = cover(block, assets, 1_000, 600);
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let routed = match result.trades.as_slice() {
            [TradeOutcome::Routed(trade)] => Some(trade),
            _ => None,
        }
        .expect("one routed trade");
        assert_eq!(routed.legs.len(), 2, "both pools: {routed:?}");

        // The same searches, run on their own.
        let clock = SolveClock::default();
        let gate = BudgetGate::new(request.budget, &clock);
        let eligible = filter_eligible_pools(
            &snap,
            request.exclude_protocols,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &request,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: ExecutionPolicy::default(),
        };
        let residuals = flow_only_residuals(&snap, &request.demands).expect("residuals");
        let trade = residuals.trades.first().expect("one trade");
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).expect("paths");
        let (ceiling, target) = (trade.amount_in, U256::from(600u64));
        let mut memo = CoverMemo::new(SnapshotView::base(&snap), target, ceiling);
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        for path in &paths.subgraph.paths {
            memo.search(
                single_path_shape(path),
                ConvexBackendUsed::SinglePathIncumbent,
                None,
                None,
                &mut hop_cache,
            );
        }
        assert_eq!(memo.least_cover(), None, "no single path covers");
        let mut split_shapes = 0u32;
        let at_ceiling = search_trade(&mut scratch, &ctx, &snap, trade, &paths.subgraph, ceiling)
            .expect("ceiling search");
        let ceiling_stats = at_ceiling.stats;
        memo.search_stage3(
            at_ceiling.ranked,
            ceiling,
            None,
            &gate,
            &mut split_shapes,
            &mut hop_cache,
        );
        let mut scale = memo.least_cover().expect("a split covers");
        let mut scale_stats = SearchStats::default();
        let mut rounds = 0;
        for _ in 0..MAX_SCALE_ROUNDS {
            let at_scale = search_trade(&mut scratch, &ctx, &snap, trade, &paths.subgraph, scale)
                .expect("scale search");
            scale_stats = scale_stats.merged(at_scale.stats);
            rounds += 1;
            memo.search_stage3(
                at_scale.ranked,
                scale,
                Some(scale),
                &gate,
                &mut split_shapes,
                &mut hop_cache,
            );
            match memo.least_cover() {
                Some(lowered) if lowered_by_over_one_bp(scale, lowered) => scale = lowered,
                _ => break,
            }
        }
        let finals = u32::try_from(memo.covered().count()).expect("small");

        let telemetry = routed.telemetry;
        assert_eq!(
            telemetry.active_set_evaluations,
            ceiling_stats.evaluations + scale_stats.evaluations + finals,
            "ceiling {} + {rounds} scale rounds {} + {finals} final evaluations",
            ceiling_stats.evaluations,
            scale_stats.evaluations
        );
        assert_eq!(
            telemetry.conic_iterations,
            ceiling_stats.conic_iterations + scale_stats.conic_iterations,
            "conic iterations of both searches"
        );
        assert_eq!(
            telemetry.dual_decomp_iterations,
            ceiling_stats.dual_iterations + scale_stats.dual_iterations,
            "dual iterations of both searches"
        );
        assert_eq!(
            telemetry.pruned_dust_splits,
            ceiling_stats.pruned_dust_splits + scale_stats.pruned_dust_splits,
            "pruned splits of both searches"
        );
    }

    /// Routes `target` from at most `ceiling` through two constant-product pools holding
    /// `reserves`, where no path is capped and one covers alone, and checks that the scale
    /// search ran exactly `rounds` (each the least cover before and after it) and that the trade
    /// spends the last least cover, with telemetry summing exactly those searches.
    fn assert_scale_rounds(
        reserves: [(u128, u128); 2],
        ceiling: u64,
        target: u64,
        rounds: &[(u64, u64)],
    ) {
        let (snap, block, assets) = two_pools(PairKind::ConstantProduct(reserves)).expect("pools");
        let request = cover(block, assets, ceiling, target);
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let routed = match result.trades.as_slice() {
            [TradeOutcome::Routed(trade)] => Some(trade),
            _ => None,
        }
        .expect("one routed trade");
        let spent = rounds.last().map(|&(_, lowered)| U256::from(lowered));
        assert_eq!(Some(routed.amount_in), spent, "{routed:?}");

        // The same searches, run on their own.
        let clock = SolveClock::default();
        let gate = BudgetGate::new(request.budget, &clock);
        let eligible = filter_eligible_pools(
            &snap,
            request.exclude_protocols,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &request,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: ExecutionPolicy::default(),
        };
        let residuals = flow_only_residuals(&snap, &request.demands).expect("residuals");
        let trade = residuals.trades.first().expect("one trade");
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).expect("paths");
        let (ceiling, target) = (trade.amount_in, U256::from(target));
        let mut memo = CoverMemo::new(SnapshotView::base(&snap), target, ceiling);
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        let capacities = memo.search_single_paths(&paths.subgraph.paths, &mut hop_cache);
        let fills = fill_split_shapes(
            &snap,
            &paths.subgraph.paths,
            &capacities,
            target,
            ceiling,
            request.max_splits,
            None,
        );
        assert!(fills.is_empty(), "no capped path: {fills:?}");
        let mut split_shapes = 0u32;
        let mut stats = SearchStats::default();
        for &(scale, lowered) in rounds {
            let (scale, lowered) = (U256::from(scale), U256::from(lowered));
            assert_eq!(
                memo.least_cover(),
                Some(scale),
                "least cover before the round"
            );
            let at_scale = search_trade(&mut scratch, &ctx, &snap, trade, &paths.subgraph, scale)
                .expect("scale search");
            stats = stats.merged(at_scale.stats);
            memo.search_stage3(
                at_scale.ranked,
                scale,
                Some(scale),
                &gate,
                &mut split_shapes,
                &mut hop_cache,
            );
            assert_eq!(memo.least_cover(), Some(lowered), "round at {scale}");
        }
        let finals = u32::try_from(memo.covered().count()).expect("small");

        let telemetry = routed.telemetry;
        assert_eq!(
            telemetry.active_set_evaluations,
            stats.evaluations.saturating_add(finals),
            "{} scale rounds {} + {finals} final evaluations",
            rounds.len(),
            stats.evaluations
        );
        assert_eq!(
            telemetry.conic_iterations, stats.conic_iterations,
            "conic iterations of the rounds"
        );
        assert_eq!(
            telemetry.dual_decomp_iterations, stats.dual_iterations,
            "dual iterations of the rounds"
        );
        assert_eq!(
            telemetry.pruned_dust_splits, stats.pruned_dust_splits,
            "pruned splits of the rounds"
        );
    }

    #[test]
    fn exact_out_scale_search_runs_a_second_round_and_no_third() {
        // Rev 6: pool 1 covers 394 alone for 241; pool 0 never does, and neither is capped, so
        // no fill split exists and Stage 3 does not run at the ceiling. Stage 2/3 sized at 241
        // find a split that covers for 172, more than 1 bp less, so they run again at 172 and
        // find 170, the brute-force optimum (one round stops at 172). That round lowered the
        // input by over 1 bp too, but the rounds stop at two.
        let rounds = [(241, 172), (172, 170)];
        assert!(lowered_by_over_one_bp(
            U256::from(172u64),
            U256::from(170u64)
        ));
        assert_scale_rounds([(68, 433), (1_801, 3_357)], 248, 394, &rounds);
    }

    #[test]
    fn exact_out_scale_search_stops_when_the_input_fell_by_at_most_one_bp() {
        // Rev 6: the deep pool covers 10⁷ alone for 10,131,405; Stage 2/3 sized there move part
        // of the trade to the shallow pool and cover for 10,131,303, about 0.1 bp less, so no
        // second round runs.
        let rounds = [(10_131_405, 10_131_303)];
        assert!(!lowered_by_over_one_bp(
            U256::from(10_131_405u64),
            U256::from(10_131_303u64)
        ));
        assert_scale_rounds(
            [(1_000_000_000, 1_000_000_000), (1_000_000, 1_000_000)],
            20_000_000,
            10_000_000,
            &rounds,
        );
    }

    #[test]
    fn exact_out_scale_rounds_continue_only_when_the_input_fell_by_over_one_bp() {
        let fell = |scale: u64, lowered: u64| {
            lowered_by_over_one_bp(U256::from(scale), U256::from(lowered))
        };
        assert!(!fell(10_000, 10_000), "unchanged");
        assert!(!fell(10_000, 9_999), "exactly 1 bp");
        assert!(fell(10_000, 9_998), "2 bp");
        assert!(!fell(20_001, 19_999), "just under 1 bp");
        assert!(fell(172, 170), "over 100 bp");
        let top = U256::MAX;
        assert!(
            !lowered_by_over_one_bp(top, top.saturating_sub(U256::from(1u64))),
            "one unit at the top of the range, without overflow"
        );
        assert!(
            lowered_by_over_one_bp(top, top.checked_div(U256::from(2u64)).expect("non-zero")),
            "half at the top of the range, without overflow"
        );
    }

    /// A one-leg candidate through `pool` that spends `amount_in` for `amount_out`, with an
    /// enforceable floor of `min_out` and gas worth `gas_out` of the output token.
    fn candidate(
        pool: u32,
        amount_in: u64,
        amount_out: u64,
        min_out: u64,
        gas_out: u64,
    ) -> EvaluatedActiveSet {
        let asset = |tag| AssetId::erc20(Chain::Base, Address::repeat_byte(tag));
        let leg = SwapLeg {
            pool_id: PoolId(pool),
            pool_address: Address::repeat_byte(0x50),
            protocol_tag: PoolKindTag::UniV2,
            protocol_id: crate::types::default_protocol_id(PoolKindTag::UniV2),
            token_in: asset(0xB0),
            token_out: asset(0xB1),
            amount_in: U256::from(amount_in),
            expected_amount_out: U256::from(amount_out),
            min_amount_out: U256::from(min_out),
            estimated_gas: 95_000,
            crossed_ticks: 0,
            split_index: 0,
        };
        EvaluatedActiveSet {
            shape: SplitShape {
                paths: SmallVec::new(),
                weights: SmallVec::new(),
            },
            replay: SplitReplayOutcome {
                legs: vec![leg],
                total_amount_in: U256::from(amount_in),
                total_amount_out: U256::from(amount_out),
                total_min_amount_out: U256::from(min_out),
                total_legs_gas: 95_000,
                total_crossed_ticks: 0,
            },
            total_gas_units: 116_000,
            gas_cost_base: U256::from(gas_out),
            gas_cost_out_token: U256::from(gas_out),
            total_fee_wei: U256::from(gas_out),
            net_output_after_gas: U256::from(amount_out.saturating_sub(gas_out)),
            backend: ConvexBackendUsed::SinglePathIncumbent,
        }
    }

    #[test]
    fn direct_split_pays_one_intrinsic_per_swap_and_distinct_approval() {
        let (snapshot, _, _) = two_pools(EVEN_POOLS).expect("snapshot");
        let make_leg = |pool, address, split_index| {
            let mut leg = candidate(pool, 100, 90, 89, 0).replay.legs.remove(0);
            leg.pool_address = Address::repeat_byte(address);
            leg.split_index = split_index;
            leg
        };
        let shared = [make_leg(0, 1, 0), make_leg(1, 1, 1), make_leg(2, 1, 2)];
        let distinct = [make_leg(0, 1, 0), make_leg(1, 2, 1), make_leg(2, 3, 2)];
        let ctx = GasContext::new(0, None, AssetId::native(Chain::Base), TokenId(1))
            .with_backend(ExecutionBackendKind::DirectHolderSequence);
        let gas = |legs: &[SwapLeg]| {
            compute_discontinuous_gas_cost_for_legs(&snapshot, ctx, legs)
                .expect("gas")
                .0
        };
        assert_eq!(
            gas(&distinct),
            gas(&shared).saturating_add(2 * (21_000 + 25_000))
        );
    }

    #[test]
    fn top_five_discards_duplicate_topologies_at_different_sizes() {
        let ranked = rank_costed(vec![
            (U256::from(1), candidate(0, 50, 100, 99, 0)),
            (U256::from(2), candidate(0, 60, 100, 99, 0)),
            (U256::from(3), candidate(1, 70, 100, 99, 0)),
            (U256::from(4), candidate(2, 80, 100, 99, 0)),
            (U256::from(5), candidate(3, 90, 100, 99, 0)),
            (U256::from(6), candidate(4, 100, 100, 99, 0)),
            (U256::from(7), candidate(5, 110, 100, 99, 0)),
        ]);
        let top = ranked
            .get(..usize::from(FinalistLimit::DEFAULT.get()))
            .expect("five");
        assert_eq!(ranked_pools(top), [0, 1, 2, 3, 4]);
        assert_eq!(
            top.first().expect("incumbent").replay.total_amount_in,
            U256::from(50)
        );
    }

    /// Pools of `ranked`, best first.
    fn ranked_pools(ranked: &[EvaluatedActiveSet]) -> Vec<u32> {
        ranked
            .iter()
            .filter_map(|c| c.replay.legs.first().map(|leg| leg.pool_id.0))
            .collect()
    }

    #[test]
    fn exact_out_ranking_adds_gas_to_the_input_spent() {
        let (mut snap, _, _) = two_pools(PairKind::CappedVaults).expect("snapshot");
        let native = snap.tokens.first_mut().expect("input");
        native.custody_kind = CustodyKind::Native;
        let ranked = rank_by_input_cost(
            vec![
                candidate(1, 100, 100, 100, 10),
                candidate(2, 105, 100, 100, 0),
            ],
            &snap,
            TokenId(0),
        )
        .expect("priced");
        assert_eq!(ranked_pools(&ranked), [2, 1]);
    }

    #[test]
    fn exact_out_ranking_breaks_cost_ties_by_the_higher_enforceable_floor() {
        let ranked = rank_costed(vec![
            (U256::from(100), candidate(1, 100, 100, 90, 0)),
            (U256::from(100), candidate(2, 100, 100, 95, 0)),
        ]);
        assert_eq!(ranked_pools(&ranked), [2, 1]);
    }

    #[test]
    fn fill_splits_keep_their_legs_pool_disjoint() {
        // Rust review 6: paths 0 and 1 run through the same pool. The capped legs take path 0
        // and, skipping path 1, path 2; the remainder leg after path 0 may not be path 1 either,
        // although it buys the rest as cheaply as path 2.
        let (snap, ..) = two_pools(EVEN_POOLS).expect("pools");
        let path = |pool: u32| CandidatePath {
            hops: core::iter::once(crate::subgraph::PathHop {
                pool_id: PoolId(pool),
                token_in: TokenId(0),
                token_out: TokenId(1),
            })
            .collect(),
            heuristic_score: 0,
        };
        let paths = [path(0), path(0), path(1)];
        let capacity = |index, max_out: u64| PathCapacity {
            index,
            max_in: U256::from(100u64),
            max_out: U256::from(max_out),
        };
        let capacities = [capacity(0, 90), capacity(1, 80), capacity(2, 70)];
        let fills = fill_split_shapes(
            &snap,
            &paths,
            &capacities,
            U256::from(150u64),
            U256::from(1_000u64),
            2,
            None,
        );
        let pools: Vec<Vec<u32>> = fills
            .iter()
            .map(|fill| {
                fill.shape
                    .paths
                    .iter()
                    .flat_map(|p| p.hops.iter().map(|hop| hop.pool_id.0))
                    .collect()
            })
            .collect();
        assert_eq!(pools, [vec![0, 1], vec![0, 1]], "{fills:?}");
        assert_eq!(
            fills.first().map(|fill| fill.full_at),
            Some(U256::from(200u64)),
            "capped legs full at their summed capacities"
        );
    }

    #[test]
    fn exact_out_memo_searches_each_allocation_once() {
        // Rev 6, canonical shapes: weights [100, 100] and [5·10⁸, 5·10⁸] allocate every input
        // alike, so the second is not searched again. At 100, weights [10⁹ − 1, 1] give the
        // second leg nothing (a Stage-3 dust leg), so at that size the split is the first path
        // alone, which the single-path search has already searched.
        let (snap, ..) = two_pools(EVEN_POOLS).expect("pools");
        let path = |pool: u32| CandidatePath {
            hops: core::iter::once(crate::subgraph::PathHop {
                pool_id: PoolId(pool),
                token_in: TokenId(0),
                token_out: TokenId(1),
            })
            .collect(),
            heuristic_score: 0,
        };
        let split = |weights: [u128; 2]| SplitShape {
            paths: [path(0), path(1)].into_iter().collect(),
            weights: weights.into_iter().collect(),
        };
        let mut memo = CoverMemo::new(
            SnapshotView::base(&snap),
            U256::from(50u64),
            U256::from(1_000u64),
        );
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        memo.search(
            single_path_shape(&path(0)),
            ConvexBackendUsed::SinglePathIncumbent,
            None,
            None,
            &mut hop_cache,
        );
        memo.search(
            split([100, 100]),
            ConvexBackendUsed::CapacitySplit,
            None,
            None,
            &mut hop_cache,
        );
        memo.search(
            split([500_000_000, 500_000_000]),
            ConvexBackendUsed::CapacitySplit,
            None,
            None,
            &mut hop_cache,
        );
        assert_eq!(memo.searched.len(), 2, "scaled weights are one allocation");
        memo.search(
            split([999_999_999, 1]),
            ConvexBackendUsed::CapacitySplit,
            None,
            Some(U256::from(100u64)),
            &mut hop_cache,
        );
        assert_eq!(memo.searched.len(), 2, "an unfunded leg is dropped");
        assert_eq!(
            canonical_shape(split([999_999_999, 1]), Some(U256::from(100u64))),
            Some(single_path_shape(&path(0))),
            "the dust split at 100 is path 0 alone"
        );
        assert_eq!(
            canonical_shape(split([999_999_999, 1]), None).map(|shape| shape.weights),
            Some([999_999_999, 1].into_iter().collect()),
            "without a size, both legs stay"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "builds multi-venue snapshot to verify bit-exact PoolStateUndoLog rollback and parallel/serial portfolio parity"
    )]
    fn undo_log_rollback_and_parallel_portfolio_match_serial_bit_for_bit() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(0x33),
            parent_hash: B256::repeat_byte(0x32),
            state_root: B256::repeat_byte(0x31),
            timestamp: 1_795_000_000,
        };
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;
        let addr = |b: u8| Address::repeat_byte(b);
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x11)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000 * eth,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x12)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: eth,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x13)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: eth,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000 * eth,
            },
        ];
        let pairs: [&[TokenId]; 6] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(2)],
            &[TokenId(2), TokenId(1)],
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 1,
            },
        ];
        let csr = PoolGraphCsr::build(4, &pairs, locators).expect("csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..6);
        let mut orig = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );

        orig.uni_v2
            .pool_ids
            .extend_from_slice(&[PoolId(0), PoolId(4)]);
        orig.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(addr(0x20)),
            AddressBytes::from(addr(0x24)),
        ]);
        orig.uni_v2
            .reserve0
            .extend_from_slice(&[500 * eth, 600 * eth]);
        orig.uni_v2
            .reserve1
            .extend_from_slice(&[1_500_000 * usdc, 1_800_000 * usdc]);
        orig.uni_v2.fee_bps.extend_from_slice(&[30, 25]);
        orig.uni_v2
            .gas_overhead
            .extend_from_slice(&[95_000, 95_000]);

        orig.aero_v2
            .pool_ids
            .extend_from_slice(&[PoolId(1), PoolId(5)]);
        orig.aero_v2.addresses.extend_from_slice(&[
            AddressBytes::from(addr(0x21)),
            AddressBytes::from(addr(0x25)),
        ]);
        orig.aero_v2
            .curve_kind
            .extend_from_slice(&[SolidlyCurveKind::Volatile, SolidlyCurveKind::Stable]);
        orig.aero_v2.reserve0.extend_from_slice(&[
            U256Bytes::from(U256::from(400 * eth)),
            U256Bytes::from(U256::from(5_000_000 * usdc)),
        ]);
        orig.aero_v2.reserve1.extend_from_slice(&[
            U256Bytes::from(U256::from(1_200_000 * usdc)),
            U256Bytes::from(U256::from(5_000_000 * usdc)),
        ]);
        orig.aero_v2.dec0_scale.extend_from_slice(&[
            U256Bytes::from(U256::from(eth)),
            U256Bytes::from(U256::from(usdc)),
        ]);
        orig.aero_v2.dec1_scale.extend_from_slice(&[
            U256Bytes::from(U256::from(usdc)),
            U256Bytes::from(U256::from(usdc)),
        ]);
        orig.aero_v2.fee_ppm.extend_from_slice(&[2_000, 400]);

        orig.balancer.pool_ids.push(PoolId(2));
        orig.balancer.addresses.push(AddressBytes::from(addr(0x22)));
        orig.balancer
            .token_range
            .push(hpm_pool_state::RangeU32 { start: 0, len: 2 });
        orig.balancer.balances.extend_from_slice(&[
            U256Bytes::from(U256::from(350 * eth)),
            U256Bytes::from(U256::from(1_050_000 * usdc)),
        ]);
        orig.balancer.weights_wad.extend_from_slice(&[
            U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
            U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
        ]);
        orig.balancer.scaling_factors.extend_from_slice(&[
            U256Bytes::from(U256::from(eth)),
            U256Bytes::from(U256::from(1_000_000_000_000u128 * eth)),
        ]);
        orig.balancer.swap_fee_wad.push(1_500_000_000_000_000);
        orig.balancer.amplification.push(0);

        let active_tick = -196_255;
        let sqrt_p = crate::clmm_sqrt_ratio_at_tick(active_tick).expect("sqrt_p");
        let tick_entries = [
            (-202_260, 40_000_000_000_000_000_000i128),
            (-199_260, 20_000_000_000_000_000_000i128),
            (-193_260, -20_000_000_000_000_000_000i128),
            (-190_260, -40_000_000_000_000_000_000i128),
        ];
        let range = orig.uni_v3.ticks.push_page(&tick_entries).expect("ticks");
        orig.uni_v3.pool_ids.push(PoolId(3));
        orig.uni_v3.addresses.push(AddressBytes::from(addr(0x23)));
        orig.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        orig.uni_v3.tick.push(active_tick);
        orig.uni_v3.liquidity.push(60_000_000_000_000_000_000);
        orig.uni_v3.fee_ppm.push(500);
        orig.uni_v3.tick_spacing.push(10);
        orig.uni_v3.tick_page_range.push(range);
        orig.uni_v3
            .hydrated_word_bounds
            .push(hpm_pool_state::TickWordCoverage::inclusive(-80, -73));
        orig.validate_invariants().expect("valid");

        // 1. Verify PoolOverlay matches cloned-snapshot apply_pool_swap across UniV2, AeroV2
        //    (Volatile & Stable), Balancer, and UniV3 bit-for-bit without mutating `orig`.
        let mut working = orig.clone();
        let mut overlay = PoolOverlay::new(&orig);
        let probes = [
            (PoolId(0), TokenId(0), TokenId(1), U256::from(10 * eth)),
            (PoolId(1), TokenId(0), TokenId(1), U256::from(10 * eth)),
            (PoolId(2), TokenId(0), TokenId(1), U256::from(10 * eth)),
            (PoolId(3), TokenId(0), TokenId(1), U256::from(10 * eth)),
            (PoolId(4), TokenId(0), TokenId(2), U256::from(10 * eth)),
            (PoolId(5), TokenId(2), TokenId(1), U256::from(10_000 * usdc)),
            // Second swap on Pool 0 verifies repeated touches accumulate identically.
            (PoolId(0), TokenId(0), TokenId(1), U256::from(5 * eth)),
        ];
        for (pid, tin, tout, amt) in probes {
            let q_snap = hpm_protocols::math::apply_pool_swap(&mut working, pid, tin, tout, amt)
                .expect("snap swap");
            let q_ov = overlay
                .apply_swap(pid, tin, tout, amt)
                .expect("overlay swap");
            assert_eq!(q_snap, q_ov);
        }
        let view = SnapshotView::with_overlay(&overlay);
        for (pid, tin, tout, amt) in [
            (PoolId(0), TokenId(0), TokenId(1), U256::from(3 * eth)),
            (PoolId(1), TokenId(0), TokenId(1), U256::from(3 * eth)),
            (PoolId(2), TokenId(0), TokenId(1), U256::from(3 * eth)),
            (PoolId(3), TokenId(0), TokenId(1), U256::from(3 * eth)),
            (PoolId(4), TokenId(0), TokenId(2), U256::from(3 * eth)),
            (PoolId(5), TokenId(2), TokenId(1), U256::from(3_000 * usdc)),
        ] {
            let q_snap =
                hpm_protocols::math::quote_pool_swap_for_execution(&working, pid, tin, tout, amt)
                    .expect("post snap quote");
            let q_view = view
                .quote_swap_for_execution(pid, tin, tout, amt)
                .expect("post view quote");
            assert_eq!(q_snap, q_view);
            assert_eq!(
                crate::subgraph::normalized_pool_score(&working, pid),
                normalized_pool_score_in_view(view, pid)
            );
        }
        overlay.reset();
        assert!(overlay.is_empty());

        // 2. Verify parallel scoped search_portfolio (MonotonicClock) matches serial (SteppedClock) bit-for-bit.
        let weth = AssetId::erc20(Chain::Base, addr(0x11));
        let usdc_asset = AssetId::erc20(Chain::Base, addr(0x12));
        let usdt_asset = AssetId::erc20(Chain::Base, addr(0x13));
        let mut req = RouteRequest::single_swap(
            block,
            TokenDemand::simple(weth, usdc_asset, U256::from(80 * eth), U256::ZERO),
            usdc_asset,
            50_000_000,
        );
        req.netting = NettingMode::FlowOnly;
        req.budget = SolveBudget::DETERMINISTIC;
        req.demands.push(TokenDemand::simple(
            weth,
            usdt_asset,
            U256::from(60 * eth),
            U256::ZERO,
        ));
        req.demands.push(TokenDemand::cover_deficit(
            usdt_asset,
            usdc_asset,
            U256::from(200_000 * usdc),
            U256::from(50_000 * usdc),
            U256::ZERO,
        ));

        let mut serial_router =
            ConvexRouter::with_clock(SolveClock::Stepped(crate::types::SteppedClock::new(10)));
        let mut parallel_router = ConvexRouter::new();
        let serial_res = serial_router.route_v2(&orig, &req).expect("serial route");
        let parallel_res = parallel_router
            .route_v2(&orig, &req)
            .expect("parallel route");
        assert_eq!(serial_res.trades.len(), parallel_res.trades.len());
        assert_eq!(serial_res.finalists.len(), parallel_res.finalists.len());
        for (a, b) in serial_res.trades.iter().zip(parallel_res.trades.iter()) {
            match (a, b) {
                (TradeOutcome::Routed(ta), TradeOutcome::Routed(tb)) => {
                    assert_eq!(ta.amount_in, tb.amount_in);
                    assert_eq!(ta.amount_out, tb.amount_out);
                    assert_eq!(ta.min_amount_out, tb.min_amount_out);
                    assert_eq!(ta.legs, tb.legs);
                    assert_eq!(ta.expected_gas_units, tb.expected_gas_units);
                    assert_eq!(ta.gas_cost_base, tb.gas_cost_base);
                }
                _ => assert_eq!(format!("{a:?}"), format!("{b:?}")),
            }
        }
        for (fa, fb) in serial_res
            .finalists
            .iter()
            .zip(parallel_res.finalists.iter())
        {
            assert_eq!(fa.rank, fb.rank);
            assert_eq!(fa.candidate_id, fb.candidate_id);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained 3-pool cyclic CurveNg fixture for undo-log capture bounds"
    )]
    fn undo_log_record_pool_handles_cyclic_curve_base_pool_links_without_overflow() {
        // Regression test (A-03): two CurveNg rows with cyclic `base_pool_id` (0 -> 1 -> 0) and a
        // third row (2 -> 0) must never recurse infinitely or overflow the stack in `record_pool`.
        use alloy_primitives::Address;
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
            PoolSnapshotHeader, RangeU32, TokenFlags, TokenMeta, U256Bytes,
        };

        let addr = |b: u8| Address::repeat_byte(b);
        let block = BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x31),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x01)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x02)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pair = [TokenId(0), TokenId(1)];
        let csr = PoolGraphCsr::build(
            2,
            &[pair.as_slice(), pair.as_slice(), pair.as_slice()],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags,
                    row_index: 2,
                },
            ],
        )
        .expect("csr");
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut orig = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        for row in 0u32..3u32 {
            orig.curve_ng.pool_ids.push(PoolId(row));
            orig.curve_ng
                .addresses
                .push(AddressBytes::from(addr(u8::try_from(0x20 + row).unwrap())));
            orig.curve_ng.coin_range.push(RangeU32 {
                start: row * 2,
                len: 2,
            });
            orig.curve_ng.initial_a.push(100);
            orig.curve_ng.future_a.push(100);
            orig.curve_ng.initial_a_time.push(0);
            orig.curve_ng.future_a_time.push(0);
            orig.curve_ng.fee.push(4_000_000);
            orig.curve_ng.offpeg_fee_multiplier.push(0);
            orig.curve_ng.admin_fee.push(0);
            orig.curve_ng
                .balances
                .push(U256Bytes::from(U256::from(100u64 + u64::from(row))));
            orig.curve_ng
                .balances
                .push(U256Bytes::from(U256::from(200u64 + u64::from(row))));
            orig.curve_ng
                .stored_rates
                .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
            orig.curve_ng
                .stored_rates
                .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
        }
        // Cyclic link 0 -> 1 -> 0, plus 2 -> 0 (2-hop chain into cycle).
        orig.curve_ng.base_pool_id = vec![1, 0, 0];

        let make_trade_for = |pool_id: PoolId| {
            let a0 = AssetId::erc20(Chain::Base, addr(0x01));
            let a1 = AssetId::erc20(Chain::Base, addr(0x02));
            Arc::new(RoutedTrade {
                kind: SwapDemandKind::SpendBucket,
                token_in: a0,
                token_out: a1,
                amount_in: U256::from(10u64),
                amount_out: U256::from(10u64),
                min_amount_out: U256::from(10u64),
                price_impact_bps: 0,
                legs: vec![SwapLeg {
                    pool_id,
                    pool_address: addr(0x20),
                    protocol_tag: PoolKindTag::CurveNg,
                    protocol_id: crate::types::default_protocol_id(PoolKindTag::CurveNg),
                    token_in: a0,
                    token_out: a1,
                    amount_in: U256::from(10u64),
                    expected_amount_out: U256::from(10u64),
                    min_amount_out: U256::from(10u64),
                    estimated_gas: 100_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                allocations: Vec::new(),
                expected_gas_units: 100_000,
                gas_cost_base: U256::ZERO,
                gas_cost_out_token: U256::ZERO,
                telemetry: SolverTelemetry::default(),
            })
        };
        let base_index = CurveBasePoolIndex::build(&orig);
        let t0 = make_trade_for(PoolId(0));
        let mut p0: PrefixStepList<'_> = SmallVec::new();
        p0.push((0, &t0));
        let mutated0 = collect_prefix_mutated_pools(&orig, &base_index, &[p0]);
        assert_eq!(
            mutated0.as_slice(),
            &[PoolId(0), PoolId(1), PoolId(2)],
            "collecting PoolId(0) must close over base and dependent metapools without cycling"
        );

        let t2 = make_trade_for(PoolId(2));
        let mut p2: PrefixStepList<'_> = SmallVec::new();
        p2.push((0, &t2));
        let mutated2 = collect_prefix_mutated_pools(&orig, &base_index, &[p2]);
        assert_eq!(
            mutated2.as_slice(),
            &[PoolId(2), PoolId(0), PoolId(1)],
            "collecting PoolId(2) must close over cyclic CurveNg links cleanly without overflowing"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained UniV2 + capped CLMM fixture proving sampled KKT keeps alternative solvers"
    )]
    fn sampled_kkt_keeps_alternative_solvers_for_capped_clmm_with_zero_spot_probe() {
        // Regression test (A-05): vertex-disjoint 2-path subgraph with:
        // - Pool 0 (UniV2): uncapped fallback at lower rate
        // - Pool 1 (UniV3 CLMM): higher rate, small spot probe (amount_in / 10_000) rounds to 0,
        //   succeeds at intermediate size, and rejects full amount_in due to hydrated tick window.
        // Because Pool 1 is NOT an exact analytical CP curve, BracketedKkt must NOT skip
        // alternative Stage-2 solvers (Clarabel conic / dual decomposition).
        use alloy_primitives::Address;
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
            PoolSnapshotHeader, TickWordCoverage, TokenFlags, TokenMeta, U256Bytes,
        };

        let addr = |b: u8| Address::repeat_byte(b);
        let block = BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x35),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x41)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x42)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pair = [TokenId(0), TokenId(1)];
        let csr = PoolGraphCsr::build(
            2,
            &[pair.as_slice(), pair.as_slice()],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV3,
                    flags,
                    row_index: 0,
                },
            ],
        )
        .expect("csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert(0);
        bitmaps.liquid_tier_pools.insert(1);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );

        // Pool 0: UniV2 with spot rate ~4e-13 (worse than CLMM ~6.9e-13).
        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2.addresses.push(AddressBytes::from(addr(0x50)));
        snap.uni_v2.reserve0.push(50_000_000_000_000_000u128);
        snap.uni_v2.reserve1.push(20_000u128);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(110_000);

        // Pool 1: UniV3 CLMM at tick -280_000 (price ~6.9e-13), narrow hydrated window so
        // eps_in = 1e12 buys 0, intermediate 3e15 succeeds, and full 1e16 rejects!
        let active_tick = -280_000i32;
        let sqrt_p = crate::clmm_sqrt_ratio_at_tick(active_tick).expect("sqrt_p");
        let tick_spacing = 10i32;
        // Word for tick -280_000 with spacing 10: compressed = -28_000, word = -28_000 >> 8 = -110.
        // Hydrate words -111..=-109 covering roughly [-284_160, -276_490]; place a tick cliff
        // dropping all liquidity at -282_000 so swap runs out of active liquidity / hits cap!
        let tick_entries = [
            (-282_000i32, 30_000_000_000i128),
            (-278_000i32, -30_000_000_000i128),
        ];
        let range = snap.uni_v3.ticks.push_page(&tick_entries).expect("ticks");
        snap.uni_v3.pool_ids.push(PoolId(1));
        snap.uni_v3.addresses.push(AddressBytes::from(addr(0x51)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(30_000_000_000u128);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(tick_spacing);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-110, -109));
        snap.validate_invariants().expect("valid snapshot");

        let amount_in = U256::from(10_000_000_000_000_000u64); // 1e16
        let eps_in = amount_in / U256::from(10_000u64); // 1e12
        let mid_in = U256::from(2_000_000_000_000_000u64); // 2e15

        // Verify exact test preconditions on the CLMM pool:
        let spot_out =
            hpm_protocols::math::quote_pool_swap(&snap, PoolId(1), TokenId(0), TokenId(1), eps_in)
                .expect("small probe executes");
        assert_eq!(
            spot_out.amount_out,
            U256::ZERO,
            "small spot probe on CLMM must round down to 0"
        );
        let mid_out =
            hpm_protocols::math::quote_pool_swap(&snap, PoolId(1), TokenId(0), TokenId(1), mid_in)
                .expect("intermediate size on CLMM must succeed");
        assert!(
            !mid_out.amount_out.is_zero(),
            "intermediate size on CLMM must produce positive output"
        );
        assert!(
            hpm_protocols::math::quote_pool_swap(
                &snap,
                PoolId(1),
                TokenId(0),
                TokenId(1),
                amount_in
            )
            .is_err(),
            "full trade on capped CLMM must reject"
        );

        let v2_only = hpm_protocols::math::quote_pool_swap(
            &snap,
            PoolId(0),
            TokenId(0),
            TokenId(1),
            amount_in,
        )
        .expect("UniV2 alone succeeds");

        let asset_in = AssetId::erc20(Chain::Base, addr(0x41));
        let asset_out = AssetId::erc20(Chain::Base, addr(0x42));
        let mut req = RouteRequest::single_swap(
            block,
            TokenDemand::simple(asset_in, asset_out, amount_in, U256::ZERO),
            asset_out,
            0,
        );
        req.netting = NettingMode::FlowOnly;
        req.max_splits = 2;
        req.budget = SolveBudget::DETERMINISTIC;

        let mut router = ConvexRouter::new();
        let res = router.route_v2(&snap, &req).expect("route succeeds");
        let trade_out = match res.trades.first() {
            Some(TradeOutcome::Routed(t)) => t,
            other => {
                assert!(
                    matches!(other, Some(TradeOutcome::Routed(_))),
                    "expected routed trade, got {other:?}"
                );
                return;
            }
        };
        assert!(
            trade_out.amount_out > v2_only.amount_out,
            "router must keep alternative solvers enabled and beat UniV2-only ({}) using capped CLMM (got {})",
            v2_only.amount_out,
            trade_out.amount_out
        );
        assert!(
            trade_out.legs.iter().any(|leg| leg.pool_id == PoolId(1)),
            "winning route must include the capped CLMM PoolId(1)"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained portfolio worker-bound and spawn-failure fallback parity test"
    )]
    fn portfolio_worker_count_bounds_workers_and_spawn_failure_falls_back_to_serial() {
        use alloy_primitives::Address;
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
            PoolSnapshotHeader, TokenFlags, TokenMeta,
        };

        // Regression test (A-09): worker count is bounded by available parallelism and prefix
        // count, and OS thread spawn failure falls back cleanly to serial evaluation without
        // panicking while matching serial execution bit-for-bit.
        assert_eq!(portfolio_worker_count(64, 4), 4, "capped to parallelism");
        assert_eq!(portfolio_worker_count(2, 8), 2, "capped to prefix count");
        assert_eq!(portfolio_worker_count(10, 1), 1, "single-core stays serial");
        assert_eq!(portfolio_worker_count(0, 4), 1, "at least one worker");
        assert_eq!(portfolio_worker_count(8, 0), 1, "zero parallelism yields 1");

        let addr = |b: u8| Address::repeat_byte(b);
        let block = BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x39),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x61)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x62)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pair = [TokenId(0), TokenId(1)];
        let csr = PoolGraphCsr::build(
            2,
            &[pair.as_slice(), pair.as_slice()],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 1,
                },
            ],
        )
        .expect("csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert(0);
        bitmaps.liquid_tier_pools.insert(1);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        for (pid, (r0, r1)) in [
            (
                0u32,
                (
                    10_000_000_000_000_000_000u128,
                    10_000_000_000_000_000_000u128,
                ),
            ),
            (
                1u32,
                (8_000_000_000_000_000_000u128, 8_200_000_000_000_000_000u128),
            ),
        ] {
            snap.uni_v2.pool_ids.push(PoolId(pid));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(addr(u8::try_from(0x70 + pid).unwrap())));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(110_000);
        }

        let eligible = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            hpm_pool_state::SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let a0 = AssetId::erc20(Chain::Base, addr(0x61));
        let a1 = AssetId::erc20(Chain::Base, addr(0x62));
        let mut req = RouteRequest::single_swap(
            block,
            TokenDemand::simple(a0, a1, U256::from(100_000_000_000_000_000u64), U256::ZERO),
            a1,
            0,
        );
        req.budget = SolveBudget::DETERMINISTIC;
        let trade = NetExternalTrade {
            token_in: a0,
            token_out: a1,
            token_in_id: TokenId(0),
            token_out_id: TokenId(1),
            amount_in: U256::from(100_000_000_000_000_000u64),
            kind: SwapDemandKind::SpendBucket,
            contributors: SmallVec::new(),
        };
        let shared_params = ThreadSolveParams {
            budget: SolveBudget::DETERMINISTIC,
            deadline_us: u64::MAX,
            mono_clock: crate::types::MonotonicClock::new(),
            chain: Chain::Base,
            request: &req,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: ExecutionPolicy::default(),
            base_graph: None,
            prefix_cache: None,
        };
        let progress = Progress {
            bitmap_us: 0,
            cow_pairs: 0,
            total_start: 0,
        };

        // Six independent empty-prior prefixes to evaluate across bounded worker counts.
        let prior_lists: Vec<PrefixStepList<'_>> = (0..6).map(|_| SmallVec::new()).collect();

        let mut serial_workers = Vec::new();
        let serial_outcomes = evaluate_portfolio_prefixes(
            &snap,
            &mut serial_workers,
            &prior_lists,
            shared_params,
            &trade,
            progress,
            PortfolioFloors::Reference,
            1,
            PortfolioSpawnPolicy::OsScoped,
        );
        assert_eq!(
            serial_workers.len(),
            1,
            "parallelism=1 creates only 1 worker"
        );

        let mut bounded_workers = Vec::new();
        let bounded_outcomes = evaluate_portfolio_prefixes(
            &snap,
            &mut bounded_workers,
            &prior_lists,
            shared_params,
            &trade,
            progress,
            PortfolioFloors::Reference,
            2,
            PortfolioSpawnPolicy::OsScoped,
        );
        assert_eq!(
            bounded_workers.len(),
            2,
            "6 prefixes with parallelism=2 must allocate at most 2 workers"
        );

        let mut fallback_workers = Vec::new();
        let fallback_outcomes = evaluate_portfolio_prefixes(
            &snap,
            &mut fallback_workers,
            &prior_lists,
            shared_params,
            &trade,
            progress,
            PortfolioFloors::Reference,
            4,
            PortfolioSpawnPolicy::ForceSpawnFailure,
        );
        assert!(
            fallback_workers.len() <= 4,
            "forced spawn failure must keep worker count bounded <= 4"
        );

        for idx in 0..prior_lists.len() {
            let s = serial_outcomes
                .get(idx)
                .and_then(Option::as_ref)
                .expect("serial outcome")
                .as_ref()
                .expect("ok");
            let b = bounded_outcomes
                .get(idx)
                .and_then(Option::as_ref)
                .expect("bounded outcome")
                .as_ref()
                .expect("ok");
            let f = fallback_outcomes
                .get(idx)
                .and_then(Option::as_ref)
                .expect("fallback outcome")
                .as_ref()
                .expect("ok");
            assert_eq!(
                s.len(),
                b.len(),
                "bounded parallel finalist count matches serial"
            );
            assert_eq!(
                s.len(),
                f.len(),
                "spawn-failure fallback finalist count matches serial"
            );
            for ((sa, ba), fa) in s.iter().zip(b.iter()).zip(f.iter()) {
                assert_eq!(
                    sa.amount_out, ba.amount_out,
                    "bounded parallel output parity"
                );
                assert_eq!(sa.legs, ba.legs, "bounded parallel legs parity");
                assert_eq!(
                    sa.amount_out, fa.amount_out,
                    "spawn-failure fallback output parity"
                );
                assert_eq!(sa.legs, fa.legs, "spawn-failure fallback legs parity");
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies zero-clone prefix overlay accumulation, shared-pool state parity, and failed commit rejection"
    )]
    fn undo_log_prefix_checkpoints_restore_shared_pool_and_rollback_failed_commit() {
        let (base_snap, _block, assets) = two_pools(PairKind::ConstantProduct([
            (10_000_000, 10_000_000),
            (5_000_000, 5_000_000),
        ]))
        .expect("two pools");
        let [token_in, token_out] = assets;
        let dx0 = U256::from(100_000u64);
        let dx1 = U256::from(50_000u64);

        let mut ref_after_0 = base_snap.clone();
        let q0 = hpm_protocols::math::apply_pool_swap(
            &mut ref_after_0,
            PoolId(0),
            TokenId(0),
            TokenId(1),
            dx0,
        )
        .expect("frame 0 swap");
        let mut ref_after_1 = ref_after_0.clone();
        let q1 = hpm_protocols::math::apply_pool_swap(
            &mut ref_after_1,
            PoolId(0),
            TokenId(0),
            TokenId(1),
            dx1,
        )
        .expect("frame 1 swap");

        let make_leg = |amt_in: U256, exp_out: U256| SwapLeg {
            pool_id: PoolId(0),
            pool_address: Address::repeat_byte(0xAA),
            protocol_tag: PoolKindTag::UniV2,
            protocol_id: hpm_domain::ProtocolId::UniswapV2,
            token_in,
            token_out,
            amount_in: amt_in,
            expected_amount_out: exp_out,
            min_amount_out: exp_out,
            estimated_gas: 90_000,
            crossed_ticks: 0,
            split_index: 0,
        };
        let trade_ok = Arc::new(RoutedTrade {
            kind: SwapDemandKind::SpendBucket,
            token_in,
            token_out,
            amount_in: dx0,
            amount_out: q0.amount_out,
            min_amount_out: q0.amount_out,
            price_impact_bps: 0,
            legs: vec![make_leg(dx0, q0.amount_out)],
            allocations: Vec::new(),
            expected_gas_units: 90_000,
            gas_cost_base: U256::ZERO,
            gas_cost_out_token: U256::ZERO,
            telemetry: SolverTelemetry::default(),
        });
        let trade_ok_2 = Arc::new(RoutedTrade {
            kind: SwapDemandKind::SpendBucket,
            token_in,
            token_out,
            amount_in: dx1,
            amount_out: q1.amount_out,
            min_amount_out: q1.amount_out,
            price_impact_bps: 0,
            legs: vec![make_leg(dx1, q1.amount_out)],
            allocations: Vec::new(),
            expected_gas_units: 90_000,
            gas_cost_base: U256::ZERO,
            gas_cost_out_token: U256::ZERO,
            telemetry: SolverTelemetry::default(),
        });
        let trade_bad = Arc::new(RoutedTrade {
            kind: SwapDemandKind::SpendBucket,
            token_in,
            token_out,
            amount_in: dx1,
            amount_out: q1.amount_out.saturating_add(U256::from(1u64)),
            min_amount_out: q1.amount_out,
            price_impact_bps: 0,
            // Deliberately wrong expected_amount_out triggers CommitDiverged after mutating PoolId(0).
            legs: vec![
                make_leg(dx1, q1.amount_out),
                make_leg(dx1, U256::from(999_999_999u64)),
            ],
            allocations: Vec::new(),
            expected_gas_units: 180_000,
            gas_cost_base: U256::ZERO,
            gas_cost_out_token: U256::ZERO,
            telemetry: SolverTelemetry::default(),
        });

        let ov0 = build_prefix_overlay(&base_snap, &[(10, &trade_ok)]).expect("step 10 commits");
        assert_eq!(
            ov0.quote_swap_for_execution(PoolId(0), TokenId(0), TokenId(1), dx1)
                .expect("ov0 quote"),
            hpm_protocols::math::quote_pool_swap_for_execution(
                &ref_after_0,
                PoolId(0),
                TokenId(0),
                TokenId(1),
                dx1
            )
            .expect("ref0 quote")
        );

        let ov1 = build_prefix_overlay(&base_snap, &[(10, &trade_ok), (11, &trade_ok_2)])
            .expect("step 10+11 commits");
        assert_eq!(
            ov1.quote_swap_for_execution(PoolId(0), TokenId(0), TokenId(1), dx1)
                .expect("ov1 quote"),
            hpm_protocols::math::quote_pool_swap_for_execution(
                &ref_after_1,
                PoolId(0),
                TokenId(0),
                TokenId(1),
                dx1
            )
            .expect("ref1 quote")
        );

        let err = build_prefix_overlay(&base_snap, &[(10, &trade_ok), (11, &trade_bad)]);
        assert!(matches!(err, Err(RoutingError::CommitDiverged { .. })));

        let mut running = PoolOverlay::new(&base_snap);
        let mut scores = SmallVec::new();
        for (trade, rebuilt) in [(&trade_ok, &ov0), (&trade_ok_2, &ov1)] {
            advance_prefix_overlay(&mut running, &mut scores, trade).expect("advance");
            let expected =
                normalized_pool_score_in_view(SnapshotView::with_overlay(rebuilt), PoolId(0));
            assert_eq!(scores.as_slice(), &[(PoolId(0), expected)]);
        }
        let mut failed = PoolOverlay::new(&base_snap);
        let mut failed_scores = SmallVec::new();
        advance_prefix_overlay(&mut failed, &mut failed_scores, &trade_ok).expect("first step");
        assert!(matches!(
            advance_prefix_overlay(&mut failed, &mut failed_scores, &trade_bad),
            Err(RoutingError::CommitDiverged { pool_id: PoolId(0) })
        ));

        let empty_ov = build_prefix_overlay(&base_snap, &[]).expect("empty prefix");
        assert!(empty_ov.is_empty());
        assert!(SnapshotView::with_overlay(&empty_ov).overlay().is_none());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential equivalence test proving zero-clone overlay + Stage1PrefixCache beam search matches cloned-PoolSnapshot reference bit-for-bit on a 1,000-pool multi-venue coupled portfolio"
    )]
    fn zero_clone_overlay_beam_search_matches_cloned_snapshot_reference_bit_for_bit() {
        use alloy_primitives::I256;
        use hpm_pool_state::{
            CurveStableFlavor, GyroFlavor, I256Bytes, NO_LINKED_POOL, RangeU32, SolidlyCurveKind,
            TickWordCoverage,
        };
        use hpm_protocols::math::{
            apply_pool_swap, fixed::WAD, gyro::derive_eclp_params, pendle::IMPLIED_RATE_TIME,
        };

        let make_addr = |id: u32| -> Address {
            let mut b = [0u8; 20];
            b[0] = 0xAA;
            b[16..20].copy_from_slice(&id.to_le_bytes());
            Address::new(b)
        };

        let num_pools = 1_000u32;
        let num_tokens = 128u32;
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|i| {
                let (decimals, price_hint, custody) = match i {
                    0 => (18u8, 3_000 * eth, CustodyKind::FungibleErc20),
                    1 | 2 => (6u8, eth, CustodyKind::FungibleErc20),
                    6 => (18u8, 3_000 * eth, CustodyKind::Native),
                    _ => (18u8, 10 * eth, CustodyKind::FungibleErc20),
                };
                let addr = if i == 6 {
                    Address::ZERO
                } else {
                    make_addr(i + 1)
                };
                TokenMeta {
                    address: AddressBytes::from(addr),
                    decimals,
                    flags: TokenFlags::NONE,
                    custody_kind: custody,
                    base_price_hint_e18: price_hint,
                }
            })
            .collect();

        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(usize::try_from(num_pools).unwrap());
        let mut locators: Vec<PoolLocator> =
            Vec::with_capacity(usize::try_from(num_pools).unwrap());

        // Multi-venue core pools (UniV2, AeroV2 Volatile/Stable, Balancer, UniV3, CurveNg, Pendle, GyroE)
        let core: [([TokenId; 2], PoolKindTag, u32); 9] = [
            ([TokenId(0), TokenId(1)], PoolKindTag::UniV2, 0),
            ([TokenId(0), TokenId(1)], PoolKindTag::AeroV2, 0),
            ([TokenId(0), TokenId(1)], PoolKindTag::Balancer, 0),
            ([TokenId(0), TokenId(1)], PoolKindTag::UniV3, 0),
            ([TokenId(0), TokenId(2)], PoolKindTag::UniV2, 1),
            ([TokenId(2), TokenId(1)], PoolKindTag::AeroV2, 1),
            ([TokenId(2), TokenId(1)], PoolKindTag::CurveNg, 0),
            ([TokenId(2), TokenId(1)], PoolKindTag::Pendle, 0),
            ([TokenId(2), TokenId(1)], PoolKindTag::GyroElliptic, 0),
        ];
        for (pair, tag, row_index) in core {
            pairs.push(pair);
            locators.push(PoolLocator {
                protocol_tag: tag,
                flags,
                row_index,
            });
        }
        for (next_v2_row, p) in (2u32..).zip(9..num_pools) {
            let hub = TokenId(p % 3);
            let tail = TokenId(7 + (p % (num_tokens - 7)));
            pairs.push([hub, tail]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: next_v2_row,
            });
        }

        let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &slices, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..num_pools);
        bitmaps.touching_hubs.insert_range(0..num_pools);

        let now = 1_795_100_000u64;
        let block_ref = BlockRef {
            chain: Chain::Base,
            number: 63_500_000,
            hash: B256::repeat_byte(0x42),
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x40),
            timestamp: now,
        };
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block_ref),
            tokens,
            csr,
            bitmaps,
        );

        // UniV2 rows 0, 1, and 2..
        for &(pid_u32, r0, r1, fee) in &[
            (0u32, 500 * eth, 1_500_000 * usdc, 30u16),
            (4u32, 600 * eth, 1_800_000 * usdc, 25u16),
        ] {
            snap.uni_v2.pool_ids.push(PoolId(pid_u32));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(make_addr(10_000 + pid_u32)));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(fee);
            snap.uni_v2.gas_overhead.push(95_000);
        }
        for p in 9..num_pools {
            let [hub, tail] = pairs.get(usize::try_from(p).unwrap()).copied().unwrap();
            let r_for = |tid: TokenId| -> u128 {
                let meta = snap.token_meta(tid).unwrap();
                let scale = U256::from(10u64).pow(U256::from(meta.decimals));
                u128::try_from(
                    U256::from(200_000u64) * scale * U256::from(eth)
                        / U256::from(meta.base_price_hint_e18),
                )
                .unwrap()
            };
            let r0 = r_for(hub);
            let r1 = r_for(tail);
            snap.uni_v2.pool_ids.push(PoolId(p));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(make_addr(10_000 + p)));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        // AeroV2 rows 0 (Volatile) & 1 (Stable)
        snap.aero_v2.pool_ids.push(PoolId(1));
        snap.aero_v2
            .addresses
            .push(AddressBytes::from(make_addr(10_001)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(400 * eth)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(1_200_000 * usdc)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(eth)));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(usdc)));
        snap.aero_v2.fee_ppm.push(2_000);

        snap.aero_v2.pool_ids.push(PoolId(5));
        snap.aero_v2
            .addresses
            .push(AddressBytes::from(make_addr(10_005)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(5_000_000 * usdc)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(5_000_000 * usdc)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(usdc)));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(usdc)));
        snap.aero_v2.fee_ppm.push(400);

        // Balancer row 0
        snap.balancer.pool_ids.push(PoolId(2));
        snap.balancer
            .addresses
            .push(AddressBytes::from(make_addr(10_002)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 2 });
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(350 * eth)));
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(1_050_000 * usdc)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(U256::from(eth)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(U256::from(1_000_000_000_000u128 * eth)));
        snap.balancer.swap_fee_wad.push(1_500_000_000_000_000);
        snap.balancer.amplification.push(0);

        // UniV3 row 0
        let active_tick = -196_255;
        let sqrt_p = crate::clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let range = snap
            .uni_v3
            .ticks
            .push_page(&[
                (-202_260, 40_000_000_000_000_000_000i128),
                (-199_260, 20_000_000_000_000_000_000i128),
                (-193_260, -20_000_000_000_000_000_000i128),
                (-190_260, -40_000_000_000_000_000_000i128),
            ])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(3));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(make_addr(10_003)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(60_000_000_000_000_000_000);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-80, -73));

        // CurveNg row 0 (USDT/USDC 6-dec)
        let rate_6 = U256::from(1_000_000_000_000u128) * WAD;
        snap.curve_ng.pool_ids.push(PoolId(6));
        snap.curve_ng
            .addresses
            .push(AddressBytes::from(make_addr(10_006)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(4_000_000 * usdc)));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(4_000_000 * usdc)));
        snap.curve_ng.stored_rates.push(U256Bytes::from(rate_6));
        snap.curve_ng.stored_rates.push(U256Bytes::from(rate_6));
        snap.curve_ng.initial_a.push(20_000);
        snap.curve_ng.future_a.push(20_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
        snap.curve_ng.admin_fee.push(5_000_000_000);
        snap.curve_ng.flavor.push(CurveStableFlavor::StableNg);
        snap.curve_ng.a_precision.push(100);
        snap.curve_ng
            .base_virtual_price
            .push(U256Bytes::from(U256::ZERO));
        snap.curve_ng.base_pool_id.push(NO_LINKED_POOL);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(U256::ZERO));

        // Pendle row 0 (USDT/USDC)
        let p_depth = 3_000_000i128 * 1_000_000i128;
        snap.pendle.pool_ids.push(PoolId(7));
        snap.pendle
            .addresses
            .push(AddressBytes::from(make_addr(10_007)));
        snap.pendle.total_pt.push(p_depth);
        snap.pendle.total_sy.push(p_depth);
        snap.pendle.total_lp.push(p_depth);
        snap.pendle.expiry.push(now + IMPLIED_RATE_TIME / 2);
        snap.pendle.scalar_root.push(50_000_000_000_000_000_000);
        snap.pendle.initial_anchor.push(1_050_000_000_000_000_000);
        snap.pendle.ln_fee_rate_root.push(10_000_000_000_000_000);
        snap.pendle
            .last_ln_implied_rate
            .push(80_000_000_000_000_000);
        snap.pendle.py_index_stored.push(U256Bytes::from(WAD));
        snap.pendle.reserve_fee_percent.push(80);

        // GyroE row 0 (USDT/USDC)
        let eclp = derive_eclp_params(
            I256::try_from(707_106_781_186_547_524i128).unwrap(),
            I256::try_from(707_106_781_186_547_524i128).unwrap(),
            I256::try_from(950_000_000_000_000_000i128).unwrap(),
            I256::try_from(1_050_000_000_000_000_000i128).unwrap(),
            I256::try_from(2_000_000_000_000_000_000i128).unwrap(),
        )
        .unwrap();
        snap.gyro.pool_ids.push(PoolId(8));
        snap.gyro
            .addresses
            .push(AddressBytes::from(make_addr(10_008)));
        snap.gyro.flavor.push(GyroFlavor::GyroE);
        snap.gyro.token_range.push(RangeU32 { start: 0, len: 2 });
        snap.gyro
            .balances
            .push(U256Bytes::from(U256::from(3_000_000 * usdc)));
        snap.gyro
            .balances
            .push(U256Bytes::from(U256::from(3_000_000 * usdc)));
        snap.gyro.scaling_factors.push(U256Bytes::from(rate_6));
        snap.gyro.scaling_factors.push(U256Bytes::from(rate_6));
        snap.gyro.swap_fee_wad.push(1_000_000_000_000_000);
        snap.gyro.c.push(I256Bytes::from(eclp.c));
        snap.gyro.s.push(I256Bytes::from(eclp.s));
        snap.gyro.alpha.push(I256Bytes::from(eclp.alpha));
        snap.gyro.beta.push(I256Bytes::from(eclp.beta));
        snap.gyro.lambda.push(I256Bytes::from(eclp.lambda));
        snap.gyro
            .tau_alpha_x
            .push(I256Bytes::from(eclp.tau_alpha_x));
        snap.gyro
            .tau_alpha_y
            .push(I256Bytes::from(eclp.tau_alpha_y));
        snap.gyro.tau_beta_x.push(I256Bytes::from(eclp.tau_beta_x));
        snap.gyro.tau_beta_y.push(I256Bytes::from(eclp.tau_beta_y));
        snap.gyro.u.push(I256Bytes::from(eclp.u));
        snap.gyro.v.push(I256Bytes::from(eclp.v));
        snap.gyro.w.push(I256Bytes::from(eclp.w));
        snap.gyro.z.push(I256Bytes::from(eclp.z));
        snap.gyro.d_sq.push(I256Bytes::from(eclp.d_sq));

        let weth_asset = AssetId::erc20(Chain::Base, make_addr(1));
        let usdc_asset = AssetId::erc20(Chain::Base, make_addr(2));
        let usdt_asset = AssetId::erc20(Chain::Base, make_addr(3));

        let mut req = RouteRequest::single_swap(
            block_ref,
            TokenDemand::simple(weth_asset, usdc_asset, U256::from(80 * eth), U256::ZERO),
            usdc_asset,
            50_000_000,
        );
        req.netting = NettingMode::FlowOnly;
        req.budget = SolveBudget::DETERMINISTIC;
        req.demands.push(TokenDemand::simple(
            weth_asset,
            usdt_asset,
            U256::from(60 * eth),
            U256::ZERO,
        ));
        req.demands.push(TokenDemand::cover_deficit(
            usdt_asset,
            usdc_asset,
            U256::from(200_000 * usdc),
            U256::from(50_000 * usdc),
            U256::ZERO,
        ));

        // 1. Run production zero-clone overlay + Stage1PrefixCache beam search.
        let mut router = ConvexRouter::new();
        let opt_res = router.route_v2(&snap, &req).expect("route_v2");

        // 2. Run explicit cloned-PoolSnapshot + uncached Stage-1 reference beam search.
        let residuals = flow_only_residuals(&snap, &req.demands).expect("residuals");
        let eligible = crate::subgraph::filter_eligible_pools_for_request(
            &snap,
            req.exclude_protocols,
            req.exclude_protocol_ids,
            req.filter_flags,
            req.allowed_pools.as_ref(),
        );
        let clock = SolveClock::default();
        let gate = BudgetGate::new(req.budget, &clock);
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &req,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: router.policy,
        };
        let progress = Progress {
            bitmap_us: 0,
            cow_pairs: 0,
            total_start: 0,
        };
        let mut ref_scratch = RoutingScratchpad::new();
        let limit = usize::from(req.top_m_candidates);
        let mut ref_prefixes: Vec<(PoolSnapshot, Vec<Arc<RoutedTrade>>, usize, usize)> =
            vec![(snap.clone(), Vec::new(), 0, 0)];
        for trade in &residuals.trades {
            let mut next = Vec::new();
            for (prefix_snap, prior_trades, routed_count, rank_sum) in ref_prefixes {
                let finalists = route_trade_finalists(
                    &mut ref_scratch,
                    &ctx,
                    SnapshotView::base(&prefix_snap),
                    trade,
                    progress,
                    PortfolioFloors::Reference,
                    None,
                )
                .expect("ref finalists");
                for (rank, routed) in finalists.into_iter().enumerate() {
                    let mut child_snap = prefix_snap.clone();
                    for leg in &routed.legs {
                        let tin_addr = match leg.token_in.kind {
                            hpm_domain::AssetKind::Native => Address::ZERO,
                            hpm_domain::AssetKind::Erc20(a) => a,
                        };
                        let tout_addr = match leg.token_out.kind {
                            hpm_domain::AssetKind::Native => Address::ZERO,
                            hpm_domain::AssetKind::Erc20(a) => a,
                        };
                        let tin = child_snap.token_id(tin_addr).expect("tin");
                        let tout = child_snap.token_id(tout_addr).expect("tout");
                        let q =
                            apply_pool_swap(&mut child_snap, leg.pool_id, tin, tout, leg.amount_in)
                                .expect("ref apply");
                        assert_eq!(q.amount_out, leg.expected_amount_out);
                    }
                    let mut trades = prior_trades.clone();
                    trades.push(Arc::new(routed));
                    next.push((child_snap, trades, routed_count + 1, rank_sum + rank));
                }
            }
            next.sort_by_key(|(_, _, rc, rs)| (core::cmp::Reverse(*rc), *rs));
            next.truncate(limit);
            ref_prefixes = next;
        }

        // Verify winning portfolio matches bit-for-bit across all 3 coupled trades!
        let ref_best = &ref_prefixes.first().expect("winning ref prefix").1;
        assert_eq!(opt_res.trades.len(), ref_best.len());
        for (idx, (opt_outcome, ref_trade)) in
            opt_res.trades.iter().zip(ref_best.iter()).enumerate()
        {
            let TradeOutcome::Routed(opt_trade) = opt_outcome else {
                assert!(
                    matches!(opt_outcome, TradeOutcome::Routed(_)),
                    "trade {idx} must be Routed"
                );
                continue;
            };
            assert_eq!(opt_trade.amount_in, ref_trade.amount_in, "trade {idx} in");
            assert_eq!(
                opt_trade.amount_out, ref_trade.amount_out,
                "trade {idx} out"
            );
            assert_eq!(
                opt_trade.min_amount_out, ref_trade.min_amount_out,
                "trade {idx} min_out"
            );
            assert_eq!(
                opt_trade.gas_cost_out_token, ref_trade.gas_cost_out_token,
                "trade {idx} gas"
            );
            assert_eq!(opt_trade.legs, ref_trade.legs, "trade {idx} legs");
        }
        assert_eq!(opt_res.finalists.len(), ref_prefixes.len());
    }

    #[test]
    fn cached_available_parallelism_matches_std_and_is_positive() {
        let expected = std::thread::available_parallelism().map_or(1, core::num::NonZeroUsize::get);
        let first = cached_available_parallelism();
        let second = cached_available_parallelism();
        assert!(first >= 1);
        assert_eq!(first, expected);
        assert_eq!(second, first);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test comparing search_single_paths_bounded vs unpruned search across unreachable, tied, capped, and CurveNg pools"
    )]
    fn search_single_paths_bounded_matches_unpruned_across_unreachable_ties_caps_and_non_monotone()
    {
        use hpm_pool_state::{RangeU32, SolidlyCurveKind, TickWordCoverage};

        const WAD: u128 = 1_000_000_000_000_000_000;
        const USDC: u128 = 1_000_000;
        let block = BlockRef {
            chain: Chain::Base,
            number: 63_500_000,
            hash: B256::repeat_byte(0x77),
            parent_hash: B256::repeat_byte(0x76),
            state_root: B256::repeat_byte(0x75),
            timestamp: 1_795_100_000,
        };
        let addr = |b: u8| Address::repeat_byte(b);
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x81)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000u128 * WAD,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x82)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x83)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000u128 * WAD,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        // 8 pools:
        // 0, 1, 2: identical UniV2 WETH/USDC (exact 3-way ties!)
        // 3: deep expensive UniV2 WETH/USDC (dominated uncapped cover!)
        // 4: tiny UniV2 WETH/USDC (unreachable uncapped!)
        // 5: capped UniV3 WETH/USDC (narrow tick window -> capped below ceiling!)
        // 6: UniV2 WETH/USDT (hop 1 of 2-hop CurveNg path)
        // 7: CurveNg USDT/USDC with dynamic offpeg fee (non-monotone -> must fail closed!)
        let pairs: [&[TokenId]; 8] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(2)],
            &[TokenId(2), TokenId(1)],
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 2,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 3,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 4,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 5,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 0,
            },
        ];
        let csr = PoolGraphCsr::build(4, &pairs, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..8);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );

        let v2_rows: [(u32, u128, u128, u16); 6] = [
            (0, 500 * WAD, 1_500_000 * USDC, 30),
            (1, 500 * WAD, 1_500_000 * USDC, 30),
            (2, 500 * WAD, 1_500_000 * USDC, 30),
            (3, 500 * WAD, 1_200_000 * USDC, 50), // dominated cover
            (4, 10 * WAD, 5_000 * USDC, 30),      // unreachable for 30,000 USDC
            (6, 500 * WAD, 1_500_000 * USDC, 25), // WETH/USDT
        ];
        for (pid, r0, r1, fee) in v2_rows {
            snap.uni_v2.pool_ids.push(PoolId(pid));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(addr(0xA0 + u8::try_from(pid).unwrap())));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(fee);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        // Pool 5: narrow tick-window UniV3 (capped well below 100 WETH ceiling)
        let active_tick = -196_255;
        let sqrt_p = crate::math::clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let r_v3 = snap
            .uni_v3
            .ticks
            .push_page(&[
                (-196_300, 1_000_000_000_000_000i128),
                (-196_200, -1_000_000_000_000_000i128),
            ])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(5));
        snap.uni_v3.addresses.push(AddressBytes::from(addr(0xA5)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(1_000_000_000_000_000u128);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(r_v3);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-80, -73));

        // Pool 7: CurveNg USDT/USDC with dynamic offpeg fee multiplier
        let usdc_scale = U256::from(1_000_000_000_000u128) * U256::from(WAD);
        snap.curve_ng.pool_ids.push(PoolId(7));
        snap.curve_ng.addresses.push(AddressBytes::from(addr(0xA7)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(4_000_000 * USDC)));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(4_000_000 * USDC)));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.initial_a.push(20_000);
        snap.curve_ng.future_a.push(20_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(1_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
        snap.curve_ng.admin_fee.push(5_000_000_000);

        let weth_asset = AssetId::erc20(Chain::Base, addr(0x81));
        let usdc_asset = AssetId::erc20(Chain::Base, addr(0x82));
        let ceiling = U256::from(100 * WAD);
        let target_out = U256::from(30_000 * USDC);
        let mut req = RouteRequest::single_swap(
            block,
            TokenDemand::cover_deficit(weth_asset, usdc_asset, ceiling, target_out, U256::ZERO),
            usdc_asset,
            50_000_000,
        );
        req.netting = NettingMode::FlowOnly;
        req.budget = SolveBudget::DETERMINISTIC;
        req.top_m_candidates = 2;

        let clock = SolveClock::default();
        let gate = BudgetGate::new(req.budget, &clock);
        let eligible = filter_eligible_pools(
            &snap,
            req.exclude_protocols,
            req.filter_flags,
            req.allowed_pools.as_ref(),
        );
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &req,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: ExecutionPolicy::default(),
        };
        let residuals = flow_only_residuals(&snap, &req.demands).unwrap();
        let trade = residuals.trades.first().unwrap();
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).unwrap();

        // CurveNg 2-hop path must be rejected by `monotone_path_safe` (fail-closed!).
        let curve_path = paths
            .subgraph
            .paths
            .iter()
            .find(|p| p.hops.iter().any(|h| h.pool_id == PoolId(7)))
            .expect("2-hop CurveNg path must exist");
        assert!(
            !monotone_path_safe(SnapshotView::base(&snap), curve_path),
            "CurveNg path must fail closed in monotone_path_safe"
        );
        let v2_path = paths
            .subgraph
            .paths
            .iter()
            .find(|p| p.hops.len() == 1 && p.hops.first().is_some_and(|h| h.pool_id == PoolId(0)))
            .expect("UniV2 path");
        assert!(monotone_path_safe(SnapshotView::base(&snap), v2_path));

        // Differential comparison: bounded vs unpruned `search_single_paths`!
        {
            let target_spec = cover_target(&ctx, trade, target_out).unwrap();
            let mut pricer_bounded = ResolvedGasPricer::new(&snap);
            let mut cache_bounded = PreparedHopQuoteCache::new(&snap);
            let mut memo_bounded = CoverMemo::new(SnapshotView::base(&snap), target_out, ceiling);
            memo_bounded.slippage_bps = target_spec.slippage_bps;
            let caps_bounded = memo_bounded.search_single_paths_bounded(
                &paths.subgraph.paths,
                target_spec,
                cover_pricing(&ctx, trade),
                usize::from(req.top_m_candidates),
                &mut pricer_bounded,
                &mut cache_bounded,
            );

            let mut pricer_ref = ResolvedGasPricer::new(&snap);
            let mut cache_ref = PreparedHopQuoteCache::new(&snap);
            let mut memo_ref = CoverMemo::new(SnapshotView::base(&snap), target_out, ceiling);
            memo_ref.slippage_bps = target_spec.slippage_bps;
            let caps_ref = memo_ref.search_single_paths(&paths.subgraph.paths, &mut cache_ref);

            // 1. Exact `least_cover` parity (0-wei delta!).
            assert_eq!(memo_bounded.least_cover(), memo_ref.least_cover());
            // 2. Exact `capacities` parity & original-index ordering (both unreachable Pool 4 and capped Pool 5!).
            assert_eq!(caps_bounded.len(), caps_ref.len());
            for (cb, cr) in caps_bounded.iter().zip(caps_ref.iter()) {
                assert_eq!(cb.index, cr.index, "capacity index order must match");
                assert_eq!(cb.max_in, cr.max_in, "capacity max_in must match");
                assert_eq!(cb.max_out, cr.max_out, "capacity max_out must match");
            }
            // 3. Exact top-M ranked single-path finalist parity (0-wei + exact `candidate_id`s!).
            let mut stats_b = SearchStats::default();
            let eval_b = evaluate_covering(
                &ctx,
                SnapshotView::base(&snap),
                trade,
                &memo_bounded,
                target_spec,
                &mut stats_b,
                &mut pricer_bounded,
                &mut cache_bounded,
            )
            .unwrap();
            let ranked_b = rank_by_input_cost_with_pricer(
                eval_b.candidates,
                &mut pricer_bounded,
                trade.token_in_id,
            )
            .unwrap();

            let mut stats_r = SearchStats::default();
            let eval_r = evaluate_covering(
                &ctx,
                SnapshotView::base(&snap),
                trade,
                &memo_ref,
                target_spec,
                &mut stats_r,
                &mut pricer_ref,
                &mut cache_ref,
            )
            .unwrap();
            let ranked_r = rank_by_input_cost_with_pricer(
                eval_r.candidates,
                &mut pricer_ref,
                trade.token_in_id,
            )
            .unwrap();

            let top_m = usize::from(req.top_m_candidates);
            assert!(ranked_b.len() >= top_m && ranked_r.len() >= top_m);
            for (k, (b, r)) in ranked_b.iter().zip(ranked_r.iter()).take(top_m).enumerate() {
                assert_eq!(b.replay.total_amount_in, r.replay.total_amount_in);
                assert_eq!(b.replay.total_amount_out, r.replay.total_amount_out);
                assert_eq!(b.total_gas_units, r.total_gas_units);
                assert_eq!(
                    route_candidate_id(block.hash, b.replay.legs.iter()),
                    route_candidate_id(block.hash, r.replay.legs.iter()),
                    "finalist rank {k} candidate_id must be bit-exact"
                );
            }
        }

        // Also check sub-1.0-token AeroV2(Stable) fails closed in `monotone_path_safe`.
        let mut tiny_stable_snap = snap;
        tiny_stable_snap.aero_v2.pool_ids.push(PoolId(0));
        tiny_stable_snap
            .aero_v2
            .addresses
            .push(AddressBytes::from(addr(0xB0)));
        tiny_stable_snap
            .aero_v2
            .curve_kind
            .push(SolidlyCurveKind::Stable);
        tiny_stable_snap
            .aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(100u64)));
        tiny_stable_snap
            .aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(100u64)));
        tiny_stable_snap
            .aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(WAD)));
        tiny_stable_snap
            .aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(WAD)));
        tiny_stable_snap.aero_v2.fee_ppm.push(400);
        if let Some(slot) = tiny_stable_snap.csr.pool_locator.first_mut() {
            *slot = PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 0,
            };
        }
        assert!(
            !monotone_path_safe(SnapshotView::base(&tiny_stable_snap), v2_path),
            "sub-1.0-token AeroV2(Stable) must fail closed in monotone_path_safe"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies retail exact-in concavity certificate fires with exact finalist parity and does NOT false-positive on Mainnet 30 gwei $25k mixed UniV2+UniV3"
    )]
    fn concavity_single_path_certificate_fires_on_retail_and_rejects_mainnet_25k_mixed_split() {
        use hpm_pool_state::{RangeU32, SolidlyCurveKind, TickWordCoverage, UniV4PoolKey};

        const WAD: u128 = 1_000_000_000_000_000_000;
        const USDC: u128 = 1_000_000;
        const BASE_GAS: u128 = 50_000_000;
        const BASE_L1_DA: u128 = 2_000_000_000;
        const MAINNET_30_GWEI: u128 = 30_000_000_000;

        let block = BlockRef {
            chain: Chain::Base,
            number: 63_500_000,
            hash: B256::repeat_byte(0x42),
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x40),
            timestamp: 1_795_100_000,
        };
        let addr = |b: u8| Address::repeat_byte(b);
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x11)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000u128 * WAD,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x12)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x13)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000u128 * WAD,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pairs: [&[TokenId]; 8] = [
            &[TokenId(0), TokenId(1)], // 0: AeroCl 4 bps
            &[TokenId(0), TokenId(1)], // 1: UniV3 5 bps
            &[TokenId(0), TokenId(1)], // 2: UniV4 5 bps
            &[TokenId(0), TokenId(1)], // 3: Balancer Weighted 15 bps
            &[TokenId(0), TokenId(1)], // 4: AeroV2 Volatile 20 bps
            &[TokenId(0), TokenId(1)], // 5: UniV2 30 bps
            &[TokenId(1), TokenId(2)], // 6: CurveNg USDC/USDT 1 bps
            &[TokenId(0), TokenId(2)], // 7: UniV3 WETH/USDT 5 bps
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::AeroCl,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV4,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 1,
            },
        ];
        let csr = PoolGraphCsr::build(4, &pairs, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..8);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );

        let active_tick = -196_255;
        let sqrt_p = crate::math::clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let word_bounds = TickWordCoverage::inclusive(-90, -65);
        let cl_ticks = [
            (-206_260, 40_000_000_000_000_000i128),
            (-199_260, 80_000_000_000_000_000i128),
            (-196_560, 160_000_000_000_000_000i128),
            (-195_960, -160_000_000_000_000_000i128),
            (-193_260, -80_000_000_000_000_000i128),
            (-186_260, -40_000_000_000_000_000i128),
        ];

        // Pool 0: AeroCl
        let r = snap.aero_cl.ticks.push_page(&cl_ticks).unwrap();
        snap.aero_cl.pool_ids.push(PoolId(0));
        snap.aero_cl.addresses.push(AddressBytes::from(addr(0x20)));
        snap.aero_cl.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.aero_cl.tick.push(active_tick);
        snap.aero_cl.liquidity.push(280_000_000_000_000_000u128);
        snap.aero_cl.fee_ppm.push(400);
        snap.aero_cl.tick_spacing.push(10);
        snap.aero_cl.tick_page_range.push(r);
        snap.aero_cl.hydrated_word_bounds.push(word_bounds);

        // Pool 1 & Pool 7: UniV3
        for (pid, liq, b) in [
            (1u32, 320_000_000_000_000_000u128, 0x21u8),
            (7u32, 260_000_000_000_000_000u128, 0x27u8),
        ] {
            let r = snap.uni_v3.ticks.push_page(&cl_ticks).unwrap();
            snap.uni_v3.pool_ids.push(PoolId(pid));
            snap.uni_v3.addresses.push(AddressBytes::from(addr(b)));
            snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
            snap.uni_v3.tick.push(active_tick);
            snap.uni_v3.liquidity.push(liq);
            snap.uni_v3.fee_ppm.push(500);
            snap.uni_v3.tick_spacing.push(10);
            snap.uni_v3.tick_page_range.push(r);
            snap.uni_v3.hydrated_word_bounds.push(word_bounds);
        }

        // Pool 2: UniV4
        let r = snap.uni_v4.clmm.ticks.push_page(&cl_ticks).unwrap();
        snap.uni_v4.pool_keys.push(UniV4PoolKey {
            currency0: AddressBytes::from(addr(0x11)),
            currency1: AddressBytes::from(addr(0x12)),
            fee: 500,
            tick_spacing: 10,
            hooks: AddressBytes::from(Address::ZERO),
        });
        snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
        snap.uni_v4.clmm.pool_ids.push(PoolId(2));
        snap.uni_v4
            .clmm
            .addresses
            .push(AddressBytes::from(addr(0x22)));
        snap.uni_v4
            .clmm
            .sqrt_price_x96
            .push(U256Bytes::from(sqrt_p));
        snap.uni_v4.clmm.tick.push(active_tick);
        snap.uni_v4.clmm.liquidity.push(240_000_000_000_000_000u128);
        snap.uni_v4.clmm.fee_ppm.push(500);
        snap.uni_v4.clmm.tick_spacing.push(10);
        snap.uni_v4.clmm.tick_page_range.push(r);
        snap.uni_v4.clmm.hydrated_word_bounds.push(word_bounds);

        // Pool 3: Balancer Weighted
        let usdc_scale = U256::from(1_000_000_000_000u128) * U256::from(WAD);
        snap.balancer.pool_ids.push(PoolId(3));
        snap.balancer.addresses.push(AddressBytes::from(addr(0x23)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 2 });
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(500 * WAD)));
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(1_500_000 * USDC)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(U256::from(WAD)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(usdc_scale));
        snap.balancer.swap_fee_wad.push(1_500_000_000_000_000u64);
        snap.balancer.amplification.push(0);

        // Pool 4: AeroV2 Volatile
        snap.aero_v2.pool_ids.push(PoolId(4));
        snap.aero_v2.addresses.push(AddressBytes::from(addr(0x24)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(550 * WAD)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(1_650_000 * USDC)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(WAD)));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(USDC)));
        snap.aero_v2.fee_ppm.push(2_000);

        // Pool 5: UniV2
        snap.uni_v2.pool_ids.push(PoolId(5));
        snap.uni_v2.addresses.push(AddressBytes::from(addr(0x25)));
        snap.uni_v2.reserve0.push(600 * WAD);
        snap.uni_v2.reserve1.push(1_800_000 * USDC);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);

        // Pool 6: CurveNg 2-coin USDC/USDT
        snap.curve_ng.pool_ids.push(PoolId(6));
        snap.curve_ng.addresses.push(AddressBytes::from(addr(0x26)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(6_000_000 * USDC)));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(6_000_000 * USDC)));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.initial_a.push(20_000);
        snap.curve_ng.future_a.push(20_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(1_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
        snap.curve_ng.admin_fee.push(5_000_000_000);

        let weth = AssetId::erc20(Chain::Base, addr(0x11));
        let usdc = AssetId::erc20(Chain::Base, addr(0x12));
        let make_req = |usd: u64, gp: u128, l1: Option<u128>, top_m: u8| {
            let mut req = RouteRequest::single_swap(
                block,
                TokenDemand::simple(usdc, weth, U256::from(u128::from(usd) * USDC), U256::ZERO),
                usdc,
                gp,
            );
            req.l1_base_fee_wei = l1;
            req.max_splits = 6;
            req.max_hops = 3;
            req.max_slippage_bps = 100;
            req.top_m_candidates = top_m;
            req.budget = SolveBudget::DETERMINISTIC;
            req
        };

        // Positive cases: certificate MUST fire (`conic == 0 && dual == 0`) AND match uncertified
        // full search bit-for-bit across all `top_m` finalists!
        let mut router = ConvexRouter::new();
        for (label, usd, gp, l1, top_m) in [
            ("base_500_m1", 500u64, BASE_GAS, Some(BASE_L1_DA), 1u8),
            ("l1_500_m4", 500, MAINNET_30_GWEI, None, 4),
            ("l1_1000_m4", 1_000, MAINNET_30_GWEI, None, 4),
            ("l1_2500_m4", 2_500, MAINNET_30_GWEI, None, 4),
            ("l1_5000_m3", 5_000, MAINNET_30_GWEI, None, 3),
        ] {
            let req = make_req(usd, gp, l1, top_m);
            let certified = router.route(&snap, &req).expect("certified route");
            assert_eq!(
                certified.best.telemetry.conic_iterations, 0,
                "{label}: Stage-2 Clarabel must be skipped"
            );
            assert_eq!(
                certified.best.telemetry.dual_decomp_iterations, 0,
                "{label}: Stage-2 Dual/FW must be skipped"
            );

            // Compare directly against uncertified `search_trade` (which passes cert_floor = None).
            let clock = SolveClock::default();
            let gate = BudgetGate::new(req.budget, &clock);
            let eligible = filter_eligible_pools(
                &snap,
                req.exclude_protocols,
                req.filter_flags,
                req.allowed_pools.as_ref(),
            );
            let ctx = SolveCtx {
                gate: &gate,
                chain: Chain::Base,
                request: &req,
                eligible: &eligible,
                gas_pools: &PortfolioGasPools::new(&snap),
                policy: ExecutionPolicy::default(),
            };
            let cow = run_cow_netting(&snap, &req.demands, req.netting).unwrap();
            let trade = cow.external_trades.first().unwrap();
            let mut scratch = RoutingScratchpad::new();
            let paths = trade_paths(&mut scratch, &ctx, &snap, trade).unwrap();
            let uncert = search_trade(
                &mut scratch,
                &ctx,
                &snap,
                trade,
                &paths.subgraph,
                trade.amount_in,
            )
            .unwrap();

            assert_eq!(certified.finalists.len(), usize::from(top_m));
            let mut uncert_dedup: Vec<&EvaluatedActiveSet> = Vec::new();
            for cand in &uncert.ranked {
                if !uncert_dedup
                    .iter()
                    .any(|prev| same_topology(&prev.replay.legs, &cand.replay.legs))
                {
                    uncert_dedup.push(cand);
                    if uncert_dedup.len() >= usize::from(top_m) {
                        break;
                    }
                }
            }
            for (rank_idx, (c, u)) in certified
                .finalists
                .iter()
                .zip(uncert_dedup.iter())
                .enumerate()
            {
                assert_eq!(
                    c.plan.net_output_after_gas, u.net_output_after_gas,
                    "{label} rank {rank_idx} net_output_after_gas parity"
                );
                assert_eq!(
                    c.plan.expected_gas_units, u.total_gas_units,
                    "{label} rank {rank_idx} gas parity"
                );
                assert_eq!(
                    c.plan.legs, u.replay.legs,
                    "{label} rank {rank_idx} legs parity"
                );
            }
        }

        // Negative counterexample: Mainnet 30 gwei $25,000 mixed UniV2 + UniV3 + AeroCl!
        // Certificate MUST NOT fire falsely: a 2-leg split strictly beats every single venue.
        let large_req = make_req(25_000, MAINNET_30_GWEI, None, 4);
        let large_route = router.route(&snap, &large_req).expect("25k route");
        assert!(
            large_route.best.telemetry.conic_iterations > 0
                || large_route.best.telemetry.dual_decomp_iterations > 0,
            "Mainnet 30 gwei $25k must NOT trigger single-path certificate"
        );
        assert!(
            large_route.best.legs.len() >= 2,
            "Mainnet 30 gwei $25k must discover the winning multi-leg split (got {} leg)",
            large_route.best.legs.len()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end portfolio beam search regression test where Trade 1 mutates a Curve base pool and Trade 2 routes through a linked Curve metapool"
    )]
    fn beam_search_invalidates_linked_curve_metapool_cache_when_trade1_mutates_base_pool() {
        use hpm_pool_state::{CurveStableFlavor, NO_LINKED_POOL, RangeU32};
        use hpm_protocols::math::{apply_pool_swap, fixed::WAD};

        let make_addr = |id: u32| -> Address {
            let mut b = [0u8; 20];
            b[0] = 0xBB;
            b[16..20].copy_from_slice(&id.to_le_bytes());
            Address::new(b)
        };
        let wad = 1_000_000_000_000_000_000u128;
        // Tokens ordered so `flow_only_residuals` strictly executes Trade 1 (0 -> 1) BEFORE
        // Trade 2 (2 -> 0):
        //   0 = base_a, 1 = base_b, 2 = meta_coin, 3 = Native ETH (gas pricing)
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(make_addr(1)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: wad,
            },
            TokenMeta {
                address: AddressBytes::from(make_addr(2)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: wad,
            },
            TokenMeta {
                address: AddressBytes::from(make_addr(3)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: wad,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000 * wad,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);

        // Pool 0: Curve base pool (base_a=0, base_b=1)
        // Pool 1: Alt UniV2 (base_a=0, base_b=1) so Trade 1 produces >= 2 beam prefixes!
        // Pool 2: Linked Curve metapool (meta_coin=2, base_a=0, base_b=1, base_pool_id = 0)
        // Pools 3..18: 16 competing direct UniV2s (meta_coin=2, base_a=0) deeper than Pool 2!
        let mut pairs: Vec<Vec<TokenId>> = vec![
            vec![TokenId(0), TokenId(1)],
            vec![TokenId(0), TokenId(1)],
            vec![TokenId(2), TokenId(0), TokenId(1)],
        ];
        let mut locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 1,
            },
        ];
        for (v2_row, idx) in (1u32..).zip(0u32..16u32) {
            let _ = idx;
            pairs.push(vec![TokenId(2), TokenId(0)]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: v2_row,
            });
        }
        let slices: Vec<&[TokenId]> = pairs.iter().map(Vec::as_slice).collect();
        let num_pools = u32::try_from(pairs.len()).unwrap();
        let csr = PoolGraphCsr::build(4, &slices, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..num_pools);
        bitmaps.touching_hubs.insert_range(0..num_pools);

        let block_ref = BlockRef {
            chain: Chain::Base,
            number: 63_500_000,
            hash: B256::repeat_byte(0x72),
            parent_hash: B256::repeat_byte(0x71),
            state_root: B256::repeat_byte(0x70),
            timestamp: 1_795_100_000,
        };
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block_ref),
            tokens,
            csr,
            bitmaps,
        );

        let depth = U256::from(1_000_000u64) * WAD;
        // Row 0: Curve base pool (PoolId(0), base_a=0 / base_b=1) initially skewed light-base_a /
        // heavy-base_b so metapool PoolId(2)'s meta_coin->base_a rate starts WORSE than all 16
        // UniV2s (pruned from both Top-16 depth and Top-12 rate on the base snapshot!). Trade 1
        // sells base_a->base_b into PoolId(0), replenishing base_a and flipping PoolId(2) to the
        // #1 best rate for Trade 2!
        snap.curve_ng.pool_ids.push(PoolId(0));
        snap.curve_ng
            .addresses
            .push(AddressBytes::from(make_addr(20_000)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(150_000u64) * WAD));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(1_850_000u64) * WAD));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.initial_a.push(10_000);
        snap.curve_ng.future_a.push(10_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(0);
        snap.curve_ng.admin_fee.push(0);
        snap.curve_ng.flavor.push(CurveStableFlavor::StableNg);
        snap.curve_ng.a_precision.push(100);
        snap.curve_ng
            .base_virtual_price
            .push(U256Bytes::from(U256::ZERO));
        snap.curve_ng.base_pool_id.push(NO_LINKED_POOL);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(depth + depth));

        // Row 1: Curve metapool (PoolId(2)) linked to base pool 0 (depth smaller than all 16 UniV2s!)
        let meta_depth = U256::from(500_000u64) * WAD;
        snap.curve_ng.pool_ids.push(PoolId(2));
        snap.curve_ng
            .addresses
            .push(AddressBytes::from(make_addr(20_002)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 2, len: 2 });
        snap.curve_ng.balances.push(U256Bytes::from(meta_depth));
        snap.curve_ng.balances.push(U256Bytes::from(meta_depth));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.initial_a.push(10_000);
        snap.curve_ng.future_a.push(10_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(0);
        snap.curve_ng.admin_fee.push(0);
        snap.curve_ng.flavor.push(CurveStableFlavor::MetaPool);
        snap.curve_ng.a_precision.push(100);
        snap.curve_ng.base_virtual_price.push(U256Bytes::from(WAD));
        snap.curve_ng.base_pool_id.push(0);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(U256::ZERO));

        // The base itself can extend a prefix, but an underlying swap can write both pools.
        assert!(is_plain_curve_pool(&snap, PoolId(0)));
        assert!(!is_plain_curve_pool(&snap, PoolId(2)));

        // Pool 1: Alt UniV2 (base_a -> base_b) so Trade 1 produces >= 2 beam prefixes
        snap.uni_v2.pool_ids.push(PoolId(1));
        snap.uni_v2
            .addresses
            .push(AddressBytes::from(make_addr(20_001)));
        snap.uni_v2.reserve0.push(1_000_000 * wad);
        snap.uni_v2.reserve1.push(1_000_000 * wad);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);

        // Pools 3..18: 16 competing UniV2s (meta_coin -> base_a) with deeper reserves than PoolId(2)
        // and ~0.95 rate (better than PoolId(2) before Trade 1, worse than PoolId(2) after Trade 1!)
        for idx in 0u32..16u32 {
            let pid = PoolId(3 + idx);
            let r0 = (2_000_000 + u128::from(idx) * 100_000) * wad;
            let r1 = (1_900_000 + u128::from(idx) * 95_000) * wad;
            snap.uni_v2.pool_ids.push(pid);
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(make_addr(20_000 + pid.0)));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        let base_a = AssetId::erc20(Chain::Base, make_addr(1));
        let base_b = AssetId::erc20(Chain::Base, make_addr(2));
        let meta_coin = AssetId::erc20(Chain::Base, make_addr(3));

        // Trade 1 (0 -> 1): sells base_a -> base_b through base pool 0 (replenishing base_a);
        // Trade 2 (2 -> 0): routes meta_coin -> base_a competing between metapool 2 and 16 UniV2s!
        let mut req = RouteRequest::single_swap(
            block_ref,
            TokenDemand::simple(base_a, base_b, U256::from(1_200_000 * wad), U256::ZERO),
            base_a,
            50_000_000,
        );
        req.netting = NettingMode::FlowOnly;
        req.budget = SolveBudget::DETERMINISTIC;
        req.demands.push(TokenDemand::simple(
            meta_coin,
            base_a,
            U256::from(100_000 * wad),
            U256::ZERO,
        ));

        let mut router = ConvexRouter::new();
        let opt_res = router.route_v2(&snap, &req).expect("route_v2");
        assert!(
            opt_res.finalists.len() >= 2,
            "Trade 1 must produce >= 2 beam prefixes so Stage1PrefixCache runs on Trade 2"
        );

        // Compare against explicit cloned-PoolSnapshot + uncached Stage-1 reference beam search.
        let residuals = flow_only_residuals(&snap, &req.demands).expect("residuals");
        let eligible = crate::subgraph::filter_eligible_pools_for_request(
            &snap,
            req.exclude_protocols,
            req.exclude_protocol_ids,
            req.filter_flags,
            req.allowed_pools.as_ref(),
        );
        let clock = SolveClock::default();
        let gate = BudgetGate::new(req.budget, &clock);
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &req,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: router.policy,
        };
        let progress = Progress {
            bitmap_us: 0,
            cow_pairs: 0,
            total_start: 0,
        };
        let mut ref_scratch = RoutingScratchpad::new();
        let limit = usize::from(req.top_m_candidates);
        let mut ref_prefixes: Vec<(PoolSnapshot, Vec<Arc<RoutedTrade>>, usize, usize)> =
            vec![(snap.clone(), Vec::new(), 0, 0)];
        for trade in &residuals.trades {
            let mut next = Vec::new();
            for (prefix_snap, prior_trades, routed_count, rank_sum) in ref_prefixes {
                let finalists = route_trade_finalists(
                    &mut ref_scratch,
                    &ctx,
                    SnapshotView::base(&prefix_snap),
                    trade,
                    progress,
                    PortfolioFloors::Reference,
                    None,
                )
                .expect("ref finalists");
                for (rank, routed) in finalists.into_iter().enumerate() {
                    let mut child_snap = prefix_snap.clone();
                    for leg in &routed.legs {
                        let tin_addr = match leg.token_in.kind {
                            hpm_domain::AssetKind::Native => Address::ZERO,
                            hpm_domain::AssetKind::Erc20(a) => a,
                        };
                        let tout_addr = match leg.token_out.kind {
                            hpm_domain::AssetKind::Native => Address::ZERO,
                            hpm_domain::AssetKind::Erc20(a) => a,
                        };
                        let tin = child_snap.token_id(tin_addr).expect("tin");
                        let tout = child_snap.token_id(tout_addr).expect("tout");
                        let q =
                            apply_pool_swap(&mut child_snap, leg.pool_id, tin, tout, leg.amount_in)
                                .expect("ref apply");
                        assert_eq!(q.amount_out, leg.expected_amount_out);
                    }
                    let mut trades = prior_trades.clone();
                    trades.push(Arc::new(routed));
                    next.push((child_snap, trades, routed_count + 1, rank_sum + rank));
                }
            }
            next.sort_by_key(|(_, _, rc, rs)| (core::cmp::Reverse(*rc), *rs));
            next.truncate(limit);
            ref_prefixes = next;
        }

        let ref_best = &ref_prefixes.first().expect("winning ref prefix").1;
        assert_eq!(opt_res.trades.len(), ref_best.len());
        for (idx, (opt_outcome, ref_trade)) in
            opt_res.trades.iter().zip(ref_best.iter()).enumerate()
        {
            let TradeOutcome::Routed(opt_trade) = opt_outcome else {
                assert!(
                    matches!(opt_outcome, TradeOutcome::Routed(_)),
                    "trade {idx} must be Routed"
                );
                continue;
            };
            assert_eq!(opt_trade.amount_in, ref_trade.amount_in, "trade {idx} in");
            assert_eq!(
                opt_trade.amount_out, ref_trade.amount_out,
                "trade {idx} out"
            );
            assert_eq!(
                opt_trade.min_amount_out, ref_trade.min_amount_out,
                "trade {idx} min_out"
            );
            assert_eq!(
                opt_trade.gas_cost_out_token, ref_trade.gas_cost_out_token,
                "trade {idx} gas"
            );
            assert_eq!(opt_trade.legs, ref_trade.legs, "trade {idx} legs");
        }
        if let Some(TradeOutcome::Routed(trade2)) = opt_res.trades.get(1) {
            assert!(
                trade2.legs.iter().any(|leg| leg.pool_id == PoolId(2)),
                "Trade 2 must route through linked metapool PoolId(2) after Trade 1 replenishes base PoolId(0): legs={:?}",
                trade2.legs
            );
        }
        assert_eq!(opt_res.finalists.len(), ref_prefixes.len());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity oracle for bounded with_remainder, first-hop memo, tie-breaking, non-monotone fallback, and search_with_known_point"
    )]
    fn with_remainder_bounded_dominance_tie_break_and_known_point_fill_match_unpruned() {
        use hpm_pool_state::{RangeU32, TickWordCoverage};

        const WAD: u128 = 1_000_000_000_000_000_000;
        const USDC: u128 = 1_000_000;
        let block = BlockRef {
            chain: Chain::Base,
            number: 63_500_001,
            hash: B256::repeat_byte(0x78),
            parent_hash: B256::repeat_byte(0x77),
            state_root: B256::repeat_byte(0x76),
            timestamp: 1_795_100_012,
        };
        let addr = |b: u8| Address::repeat_byte(b);
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(addr(0x91)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000u128 * WAD,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x92)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD,
            },
            TokenMeta {
                address: AddressBytes::from(addr(0x93)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: WAD,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000u128 * WAD,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);

        // Pool 0: capped UniV3 WETH/USDC (head leg)
        // Pool 1 & Pool 2: identical UniV2 WETH/USDC (exact tie-break verification!)
        // Pool 3: thin unreachable UniV2 WETH/USDC
        // Pool 4: UniV2 WETH/USDT (shared first hop for 2-hop dominated tails)
        // Pool 5 & Pool 6: UniV2 USDT/USDC (dominated 2-hop second hops)
        // Pool 7: CurveNg USDT/USDC (non-monotone fail-closed path)
        let pairs: [&[TokenId]; 8] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(2)],
            &[TokenId(2), TokenId(1)],
            &[TokenId(2), TokenId(1)],
            &[TokenId(2), TokenId(1)],
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 2,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 3,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 4,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 5,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: 0,
            },
        ];
        let csr = PoolGraphCsr::build(4, &pairs, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..8);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );

        let v2_rows: [(u32, u128, u128, u16); 6] = [
            // Pools 1 & 2 identical reserves & fees (test orig_idx tie-breaking!)
            (1, 500 * WAD, 1_500_000 * USDC, 30),
            (2, 500 * WAD, 1_500_000 * USDC, 30),
            // Pool 3: thin unreachable
            (3, 2 * WAD, 6_000 * USDC, 30),
            // Pool 4 + Pools 5, 6: dominated 2-hop tails sharing first hop Pool 4
            (4, 250 * WAD, 750_000 * USDC, 30),
            (5, 500_000 * USDC, 495_000 * USDC, 30),
            (6, 400_000 * USDC, 392_000 * USDC, 30),
        ];
        for (pid, r0, r1, fee) in v2_rows {
            snap.uni_v2.pool_ids.push(PoolId(pid));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(addr(0xB0 + u8::try_from(pid).unwrap())));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(fee);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        // Pool 0: capped UniV3 around ~3k USDC/WETH with narrow hydrated window
        let active_tick = -196_255i32;
        let sqrt_p = crate::math::clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let r_v3 = snap
            .uni_v3
            .ticks
            .push_page(&[
                (-196_300, 1_000_000_000_000_000i128),
                (-196_200, -1_000_000_000_000_000i128),
            ])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(0));
        snap.uni_v3.addresses.push(AddressBytes::from(addr(0xB0)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(1_000_000_000_000_000u128);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(r_v3);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-80, -73));

        // Pool 7: CurveNg USDT/USDC
        let usdc_scale = U256::from(1_000_000_000_000u128) * U256::from(WAD);
        snap.curve_ng.pool_ids.push(PoolId(7));
        snap.curve_ng.addresses.push(AddressBytes::from(addr(0xB7)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(3_000_000 * USDC)));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(3_000_000 * USDC)));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.stored_rates.push(U256Bytes::from(usdc_scale));
        snap.curve_ng.initial_a.push(20_000);
        snap.curve_ng.future_a.push(20_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(1_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
        snap.curve_ng.admin_fee.push(5_000_000_000);

        let weth = AssetId::erc20(Chain::Base, addr(0x91));
        let stable_out = AssetId::erc20(Chain::Base, addr(0x92));
        let ceiling = U256::from(200 * WAD);
        let target_out = U256::from(120_000 * USDC);
        let mut req = RouteRequest::single_swap(
            block,
            TokenDemand::cover_deficit(weth, stable_out, ceiling, target_out, U256::ZERO),
            stable_out,
            50_000_000,
        );
        req.netting = NettingMode::FlowOnly;
        req.budget = SolveBudget::DETERMINISTIC;

        let clock = SolveClock::default();
        let gate = BudgetGate::new(req.budget, &clock);
        let eligible = filter_eligible_pools(
            &snap,
            req.exclude_protocols,
            req.filter_flags,
            req.allowed_pools.as_ref(),
        );
        let ctx = SolveCtx {
            gate: &gate,
            chain: Chain::Base,
            request: &req,
            eligible: &eligible,
            gas_pools: &PortfolioGasPools::new(&snap),
            policy: ExecutionPolicy::default(),
        };
        let residuals = flow_only_residuals(&snap, &req.demands).unwrap();
        let trade = residuals.trades.first().unwrap();
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).unwrap();
        let view = SnapshotView::base(&snap);

        // Reference unpruned linear scan for both `pricing = None` and `pricing = Some(...)`.
        for use_pricing in [false, true] {
            let slippage = if use_pricing {
                cover_pricing(&ctx, trade).slippage_bps
            } else {
                0
            };
            let mut hop_cache = PreparedHopQuoteCache::new(&snap);
            let mut memo = CoverMemo::new(view, target_out, ceiling);
            memo.slippage_bps = slippage;
            let caps = memo.search_single_paths(&paths.subgraph.paths, &mut hop_cache);
            let v3_cap = caps
                .iter()
                .find(|c| {
                    paths.subgraph.paths.get(c.index).is_some_and(|p| {
                        p.hops.len() == 1 && p.hops.first().is_some_and(|h| h.pool_id == PoolId(0))
                    })
                })
                .copied()
                .expect("capped UniV3 pool 0 must be in capacities");
            assert!(v3_cap.max_in < ceiling && v3_cap.max_out < target_out);

            let head = [CappedLeg {
                path: paths
                    .subgraph
                    .paths
                    .get(v3_cap.index)
                    .expect("v3 cap index in bounds"),
                cap: v3_cap,
                weight: u128::try_from(v3_cap.max_in).unwrap(),
            }];

            let mut pricer_opt = ResolvedGasPricer::new(&snap);
            let mut cache_opt = PreparedHopQuoteCache::new(&snap);
            let pricing_opt = use_pricing.then(|| (cover_pricing(&ctx, trade), &mut pricer_opt));
            let opt = with_remainder(
                view,
                &paths.subgraph.paths,
                &head,
                target_out,
                ceiling,
                pricing_opt,
                &mut cache_opt,
            )
            .expect("opt remainder");

            let spent = v3_cap.max_in;
            let rest = target_out.saturating_sub(v3_cap.max_out);
            let budget = ceiling.saturating_sub(spent);
            let mut pricer_ref = ResolvedGasPricer::new(&snap);
            let mut cache_ref = PreparedHopQuoteCache::new(&snap);
            let mut best_ref: Option<(&CandidatePath, U256, U256)> = None;
            for path in &paths.subgraph.paths {
                if !head.iter().all(|leg| pool_disjoint(leg.path, path)) {
                    continue;
                }
                let alone = single_path_shape(path);
                let mut probe = ShapeProbe::new_with_cache(view, &alone, &mut cache_ref)
                    .with_hop_slippage(slippage);
                let Ok(CoverOutcome::Covered(sol)) =
                    search_least_cover(rest, budget, None, |amt| {
                        probe.quote(amt, slippage).map(|o| o.floor)
                    })
                else {
                    continue;
                };
                let cost = if use_pricing {
                    let ps = [head[0].path, path];
                    let amts = [head[0].cap.max_in, sol.amount_in];
                    cover_pricing(&ctx, trade)
                        .cost_with_pricer(view, &mut pricer_ref, &ps, &amts)
                        .unwrap()
                } else {
                    spent.saturating_add(sol.amount_in)
                };
                if best_ref
                    .is_none_or(|(_, least, cheapest)| (cost, sol.amount_in) < (cheapest, least))
                {
                    best_ref = Some((path, sol.amount_in, cost));
                }
            }
            let (ref_path, ref_least, _) = best_ref.expect("ref remainder");
            assert_eq!(
                opt.0.shape.paths.last(),
                Some(ref_path),
                "use_pricing={use_pricing}"
            );
            assert_eq!(
                opt.2, ref_least,
                "least input parity use_pricing={use_pricing}"
            );
            assert_eq!(
                opt.0.full_at,
                spent.saturating_add(ref_least),
                "full_at parity use_pricing={use_pricing}"
            );

            // Also verify `search_with_known_point` matches unpruned `search` bit-for-bit
            // both at the exact `full_at` fast-path and when `known_at` misses (fallback)!
            for known_at in [
                opt.0.full_at.min(ceiling),
                opt.0.full_at.saturating_sub(U256::from(10_000u64)),
            ] {
                let mut m_fast = CoverMemo::new(view, target_out, ceiling);
                m_fast.slippage_bps = slippage;
                let mut m_plain = CoverMemo::new(view, target_out, ceiling);
                m_plain.slippage_bps = slippage;
                let fast_out = m_fast.search_with_known_point(
                    opt.0.shape.clone(),
                    ConvexBackendUsed::CapacitySplit,
                    known_at,
                    Some(opt.0.full_at.min(ceiling)),
                    &mut cache_opt,
                );
                let plain_out = m_plain.search(
                    opt.0.shape.clone(),
                    ConvexBackendUsed::CapacitySplit,
                    Some(opt.0.full_at.min(ceiling)),
                    None,
                    &mut cache_ref,
                );
                assert!(
                    matches!(
                        (fast_out, plain_out),
                        (
                            Some(CoverOutcome::Covered(_)),
                            Some(CoverOutcome::Covered(_))
                        )
                    ),
                    "expected identical Covered outcomes: {fast_out:?} vs {plain_out:?}"
                );
                if let (Some(CoverOutcome::Covered(a)), Some(CoverOutcome::Covered(b))) =
                    (fast_out, plain_out)
                {
                    assert_eq!(a.amount_in, b.amount_in);
                    assert_eq!(a.amount_out, b.amount_out);
                }
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs two distinct snapshots to prove persistent portfolio workers are stateless across requests"
    )]
    fn persistent_portfolio_workers_are_stateless_across_distinct_snapshots() {
        const WAD: u128 = 1_000_000_000_000_000_000;
        const USDC: u128 = 1_000_000;
        let make_snap = |block_num: u64, hash_byte: u8, reserve_scale: u128| {
            let block = BlockRef {
                chain: Chain::Base,
                number: block_num,
                hash: B256::repeat_byte(hash_byte),
                parent_hash: B256::repeat_byte(hash_byte.saturating_sub(1)),
                state_root: B256::repeat_byte(hash_byte.wrapping_add(1)),
                timestamp: 1_760_000_200 + block_num,
            };
            let addr = |b: u8| Address::repeat_byte(b);
            let tokens = vec![
                TokenMeta {
                    address: AddressBytes::from(addr(0xC1)),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_000u128 * WAD,
                },
                TokenMeta {
                    address: AddressBytes::from(addr(0xC2)),
                    decimals: 6,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: WAD,
                },
                TokenMeta {
                    address: AddressBytes::from(addr(0xC3)),
                    decimals: 6,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: WAD,
                },
                TokenMeta {
                    address: AddressBytes::from(Address::ZERO),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::Native,
                    base_price_hint_e18: 3_000u128 * WAD,
                },
            ];
            let flags = PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            );
            let pairs: [&[TokenId]; 6] = [
                &[TokenId(0), TokenId(1)],
                &[TokenId(0), TokenId(1)],
                &[TokenId(0), TokenId(2)],
                &[TokenId(0), TokenId(2)],
                &[TokenId(2), TokenId(1)],
                &[TokenId(2), TokenId(1)],
            ];
            let locators: Vec<PoolLocator> = (0u32..6)
                .map(|row_index| PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index,
                })
                .collect();
            let csr = PoolGraphCsr::build(4, &pairs, locators).unwrap();
            let mut bitmaps = PoolBitmaps::from_csr(&csr);
            bitmaps.liquid_tier_pools.insert_range(0..6);
            let mut snap = PoolSnapshot::new(
                PoolSnapshotHeader::from_block_ref(block),
                tokens,
                csr,
                bitmaps,
            );
            let specs = [
                (
                    0u32,
                    300 * WAD * reserve_scale,
                    900_000 * USDC * reserve_scale,
                    30u16,
                ),
                (
                    1u32,
                    220 * WAD * reserve_scale,
                    658_000 * USDC * reserve_scale,
                    25u16,
                ),
                (
                    2u32,
                    280 * WAD * reserve_scale,
                    840_000 * USDC * reserve_scale,
                    30u16,
                ),
                (
                    3u32,
                    210 * WAD * reserve_scale,
                    628_000 * USDC * reserve_scale,
                    25u16,
                ),
                (
                    4u32,
                    900_000 * USDC * reserve_scale,
                    900_000 * USDC * reserve_scale,
                    10u16,
                ),
                (
                    5u32,
                    700_000 * USDC * reserve_scale,
                    699_000 * USDC * reserve_scale,
                    15u16,
                ),
            ];
            for (pid, r0, r1, fee) in specs {
                snap.uni_v2.pool_ids.push(PoolId(pid));
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(addr(0xD0 + u8::try_from(pid).unwrap())));
                snap.uni_v2.reserve0.push(r0);
                snap.uni_v2.reserve1.push(r1);
                snap.uni_v2.fee_bps.push(fee);
                snap.uni_v2.gas_overhead.push(95_000);
            }
            let weth = AssetId::erc20(Chain::Base, addr(0xC1));
            let stable_a = AssetId::erc20(Chain::Base, addr(0xC2));
            let stable_b = AssetId::erc20(Chain::Base, addr(0xC3));
            let mut req = RouteRequest::single_swap(
                block,
                TokenDemand::simple(weth, stable_a, U256::from(20 * WAD), U256::ZERO),
                stable_a,
                50_000_000,
            );
            req.netting = NettingMode::FlowOnly;
            req.budget = SolveBudget::DETERMINISTIC;
            req.demands.push(TokenDemand::simple(
                weth,
                stable_b,
                U256::from(15 * WAD),
                U256::ZERO,
            ));
            req.demands.push(TokenDemand::cover_deficit(
                stable_b,
                stable_a,
                U256::from(100_000 * USDC),
                U256::from(25_000 * USDC),
                U256::ZERO,
            ));
            (snap, req)
        };

        let (snap_a, req_a) = make_snap(100, 0xA1, 1);
        let (snap_b, req_b) = make_snap(101, 0xB2, 2);

        let mut reused = ConvexRouter::new();
        for (snap, req) in [
            (&snap_a, &req_a),
            (&snap_b, &req_b),
            (&snap_a, &req_a),
            (&snap_b, &req_b),
        ] {
            let mut fresh = ConvexRouter::new();
            let got = reused.route_v2(snap, req).expect("reused route_v2");
            let want = fresh.route_v2(snap, req).expect("fresh route_v2");
            assert_eq!(got.trades.len(), want.trades.len());
            assert_eq!(got.finalists.len(), want.finalists.len());
            for (g, w) in got.trades.iter().zip(want.trades.iter()) {
                assert!(
                    matches!((g, w), (TradeOutcome::Routed(_), TradeOutcome::Routed(_))),
                    "expected identical Routed trades"
                );
                if let (TradeOutcome::Routed(gr), TradeOutcome::Routed(wr)) = (g, w) {
                    assert_eq!(gr.amount_in, wr.amount_in);
                    assert_eq!(gr.amount_out, wr.amount_out);
                    assert_eq!(gr.min_amount_out, wr.min_amount_out);
                    assert_eq!(gr.gas_cost_out_token, wr.gas_cost_out_token);
                    assert_eq!(gr.legs, wr.legs);
                }
            }
        }
        assert!(
            !reused.portfolio_workers.is_empty(),
            "reused router should retain portfolio worker scratchpads across calls"
        );
    }
}
