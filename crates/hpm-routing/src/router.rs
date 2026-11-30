//! End-to-end 5-Stage Pure Deterministic Convex Multi-Hop Swap Optimizer (`SPEC-06 §5`).
//!
//! [`ConvexRouter::route`] serves schema 1.x requests; [`ConvexRouter::route_v2`] serves
//! desired-state requests and returns one outcome per residual trade (design §5.5).
//!
//! How much optional search a solve does is set by the request's
//! [`SolveBudget`]: under `SolveBudget::Iterations` the router reads its
//! [`SolveClock`] for telemetry only, so equal inputs give equal plans on every machine
//! (design §5.5).

use alloy_primitives::{U256, U512};
use hpm_domain::{AssetId, Chain};
use hpm_pool_state::PoolSnapshot;
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::convex::{
    ContinuousSplitCandidate, solve_clarabel_conic, solve_dual_decomposition,
    solve_fast_convex_split,
};
use crate::cover_splits::{CoverTarget, EXACT_GRID_CEILING, pool_disjoint, search_cover_splits};
use crate::cow::{
    CowNettingOutcome, NetExternalTrade, allocate_proceeds_to_demands, allocate_trade_proceeds,
    flow_only_residuals, resolve_asset_token_id, run_cow_netting,
};
use crate::error::RoutingError;
use crate::exact_out::{CoverOutcome, ExactOutSolution, search_least_cover};
use crate::gas::{
    BudgetGate, EvaluatedActiveSet, GasContext, STAGE3_INFEASIBLE, cmp_leg_order,
    compute_discontinuous_gas_cost, evaluate_active_set, preflight_gas_pricing, same_leg_signature,
    search_active_sets, select_active_sets_with_fixed_gas, validate_request_gas_pricing,
};
use crate::num::{u256_mul_div_ceil, u256_mul_div_floor};
use crate::replay::{
    PoolStateOverlay, ProbeOutput, ShapeProbe, SplitShape, allocate_monotone_into,
    enforce_reference_floors, tie_first_index, widen,
};
use crate::subgraph::{
    CandidatePath, CandidateSubgraph, RoutingScratchpad, extract_candidate_subgraph,
    filter_eligible_pools,
};
use crate::types::{
    ConvexBackendUsed, NettingMode, RevmVerificationState, RouteCandidate, RoutePlan, RouteRequest,
    RoutedTrade, RoutingResult, RoutingResultV2, SolveBudget, SolveClock, SolverTelemetry,
    SwapDemandKind, SwapLeg, SwapRouter, TradeOutcome,
};

/// Pure deterministic RPC-free convex CFMM multi-hop router (`SPEC-06`).
///
/// Reuses a pre-allocated [`RoutingScratchpad`] (`bumpalo::Bump`) across solves to eliminate
/// allocator contention on hot routing loops (`ADR-024`). Its [`SolveClock`] feeds telemetry and
/// [`SolveBudget::WallClock`] deadlines; it defaults to the process monotonic clock.
#[derive(Debug)]
pub struct ConvexRouter {
    scratch: RoutingScratchpad,
    clock: SolveClock,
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
            clock: SolveClock::default(),
        }
    }

    /// Constructs a router reading `clock` for telemetry and wall-clock deadlines.
    #[must_use]
    pub fn with_clock(clock: SolveClock) -> Self {
        Self {
            scratch: RoutingScratchpad::new(),
            clock,
        }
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
        let Self { scratch, clock } = self;
        let gate = BudgetGate::new(request.budget, clock);
        let total_start = gate.now_us();
        validate_request(snapshot, request)?;
        if request
            .demands
            .iter()
            .any(|demand| demand.kind != SwapDemandKind::SpendBucket)
        {
            return Err(RoutingError::InvalidRequest(
                "exact-output demands are routed by route_v2",
            ));
        }

        let chain = Chain::from_chain_id(snapshot.header.chain_id)
            .map_err(|_| RoutingError::InvalidSnapshot("unsupported snapshot chain_id"))?;

        // === Stage 0: Internal Portfolio CoW Netting ===
        let cow = run_cow_netting(snapshot, &request.demands, request.netting)?;
        let cow_pairs = u32::try_from(cow.records.len()).unwrap_or(u32::MAX);

        // Fast exit: 100% of opposing demands settled internally at zero AMM fee!
        if cow.external_trades.is_empty() {
            return build_cow_only_result(snapshot, request, &cow, cow_pairs, &gate, total_start);
        }

        // === Stage 1: Roaring Bitmap Eligible Pool Intersection (< 5 µs) ===
        let s1_t0 = gate.now_us();
        let eligible = filter_eligible_pools(
            snapshot,
            request.exclude_protocols,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        let bitmap_us = gate.elapsed_us(s1_t0);
        let ctx = SolveCtx {
            gate: &gate,
            chain,
            request,
            eligible: &eligible,
        };
        let progress = Progress {
            bitmap_us,
            cow_pairs,
            total_start,
        };

        // Single net external trade (common case: returns full Top-M finalist ranking!).
        if cow.external_trades.len() == 1
            && let Some(trade) = cow.external_trades.first()
        {
            return Self::route_single_net_trade(scratch, &ctx, snapshot, &cow, trade, progress);
        }

        // Multiple distinct net external trade pairs: solve each pair and execute ALL chosen legs
        // through ONE shared mutable PoolStateOverlay so shared hub pools NEVER double-quote!
        Self::route_multi_net_trades(scratch, &ctx, snapshot, &cow, progress)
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
        let Self { scratch, clock } = self;
        let gate = BudgetGate::new(request.budget, clock);
        let total_start = gate.now_us();
        validate_request(snapshot, request)?;
        validate_v2_request(request)?;
        // Every trade values its gas in the base currency: an unpriced base fails the request
        // once, before any trade, whether or not a trade remains to route.
        validate_request_gas_pricing(
            snapshot,
            request.gas_price_wei,
            request.l1_base_fee_wei,
            request.base_currency,
        )?;
        let chain = Chain::from_chain_id(snapshot.header.chain_id)
            .map_err(|_| RoutingError::InvalidSnapshot("unsupported snapshot chain_id"))?;

        let residuals = flow_only_residuals(snapshot, &request.demands)?;
        let s1_t0 = gate.now_us();
        let eligible = filter_eligible_pools(
            snapshot,
            request.exclude_protocols,
            request.filter_flags,
            request.allowed_pools.as_ref(),
        );
        let ctx = SolveCtx {
            gate: &gate,
            chain,
            request,
            eligible: &eligible,
        };
        let progress = Progress {
            bitmap_us: gate.elapsed_us(s1_t0),
            cow_pairs: 0,
            total_start,
        };

        // Copy-on-write working snapshot (not `CoW` netting): cloned once, when a routed trade's
        // legs are committed for the trades after it.
        let mut working_snapshot = std::borrow::Cow::Borrowed(snapshot);
        let mut trades = Vec::with_capacity(
            residuals
                .trades
                .len()
                .saturating_add(residuals.absent.len()),
        );
        let last = residuals.trades.len().saturating_sub(1);
        for (position, trade) in residuals.trades.iter().enumerate() {
            match route_v2_trade(scratch, &ctx, &working_snapshot, trade, progress) {
                Ok(routed) => {
                    if position < last {
                        commit_legs(working_snapshot.to_mut(), &routed.legs)?;
                    }
                    trades.push(TradeOutcome::Routed(Box::new(routed)));
                }
                Err(reason) if reason.is_trade_local() => {
                    trades.push(TradeOutcome::Unroutable {
                        contributors: contributor_indices(
                            trade.contributors.iter().map(|&(idx, _)| idx),
                        )?,
                        reason,
                    });
                }
                Err(fatal) => return Err(fatal),
            }
        }
        for &demand_index in &residuals.absent {
            trades.push(TradeOutcome::Unroutable {
                contributors: contributor_indices(core::iter::once(demand_index))?,
                reason: RoutingError::TokenAbsent { demand_index },
            });
        }

        Ok(RoutingResultV2 {
            trades,
            snapshot_block_hash: snapshot.header.block_hash.to_b256(),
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
        let paths = trade_paths(scratch, ctx, snapshot, trade)?;
        let found = search_trade(
            scratch,
            ctx,
            snapshot,
            trade,
            &paths.subgraph,
            trade.amount_in,
        )?
        .nonempty()?;

        // Compute best spot reference output for integer price_impact_bps telemetry.
        let best_spot_out =
            best_spot_reference_output(snapshot, &paths.subgraph.paths, trade.amount_in);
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
            if finalists.len() >= usize::from(request.top_m_candidates.clamp(1, 4)) {
                break;
            }
        }

        let best = finalists
            .first()
            .ok_or_else(|| {
                top_insufficient_err.unwrap_or_else(|| {
                    RoutingError::Infeasible(
                        "no candidate route met per-position min_amount_out bounds".to_owned(),
                    )
                })
            })?
            .plan
            .clone();

        Ok(RoutingResult { best, finalists })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "internal multi-pair portfolio orchestrator sharing one mutable overlay across residual trades"
    )]
    fn route_multi_net_trades(
        scratch: &mut RoutingScratchpad,
        ctx: &SolveCtx<'_, '_>,
        snapshot: &PoolSnapshot,
        cow: &CowNettingOutcome,
        progress: Progress,
    ) -> Result<RoutingResult, RoutingError> {
        let SolveCtx {
            gate,
            chain,
            request,
            eligible,
        } = *ctx;
        // Clone working snapshot ONLY on the multi-pair portfolio path so every subsequent
        // trade's Stage 1/2/3/4 sees exact post-trade pool reserves, ticks, and vault caps!
        let mut working_snapshot = snapshot.clone();
        let mut all_legs: Vec<SwapLeg> = Vec::new();
        let mut net_in: SmallVec<[(AssetId, U256); 4]> = SmallVec::new();
        let mut net_out: SmallVec<[(AssetId, U256); 4]> = SmallVec::new();
        let mut ext_outputs: Vec<U256> = Vec::with_capacity(cow.external_trades.len());
        let mut ext_min_outputs: Vec<U256> = Vec::with_capacity(cow.external_trades.len());

        let mut total_scanned: u32 = 0;
        let mut total_selected: u32 = 0;
        let mut total_paths: u32 = 0;
        let mut total_conic_iters: u32 = 0;
        let mut total_dual_iters: u32 = 0;
        let mut total_evals: u32 = 0;
        let mut total_pruned: u32 = 0;
        let mut stage1_us: u64 = progress.bitmap_us;
        let mut stage2_us: u64 = 0;
        let mut stage3_us: u64 = 0;
        let mut stage4_us: u64 = 0;
        let mut total_legs_gas: u64 = 0;
        let mut primary_legs_count: usize = 0;
        let mut primary_legs_gas: u64 = 0;
        let mut winning_backend = ConvexBackendUsed::ClarabelConic;
        let mut global_split_idx: u8 = 0;

        let primary_out_tid = cow
            .external_trades
            .first()
            .map_or(hpm_pool_state::TokenId(0), |t| t.token_out_id);

        for trade in &cow.external_trades {
            let s1_t0 = gate.now_us();
            let subgraph = extract_candidate_subgraph(
                &working_snapshot,
                eligible,
                trade.token_in_id,
                trade.token_out_id,
                request.max_hops,
                request.path_families,
                scratch,
            )?;
            stage1_us = stage1_us.saturating_add(gate.elapsed_us(s1_t0));
            total_scanned = total_scanned.saturating_add(subgraph.pools_scanned);
            total_selected =
                total_selected.saturating_add(u32::try_from(subgraph.pools.len()).unwrap_or(0));
            total_paths =
                total_paths.saturating_add(u32::try_from(subgraph.paths.len()).unwrap_or(0));

            if subgraph.paths.is_empty() {
                return Err(RoutingError::Infeasible(format!(
                    "no eligible paths for residual trade {:?} -> {:?}",
                    trade.token_in, trade.token_out
                )));
            }

            let s2_t0 = gate.now_us();
            let mut seeds: SmallVec<[ContinuousSplitCandidate; 3]> = SmallVec::new();
            if request.max_splits >= 2 && subgraph.paths.len() >= 2 {
                let refs: SmallVec<[&CandidatePath; 24]> = subgraph.paths.iter().collect();
                if let Ok(fast) = solve_fast_convex_split(&working_snapshot, &refs, trade.amount_in)
                {
                    total_dual_iters = total_dual_iters.saturating_add(fast.iterations);
                    seeds.push(fast);
                }
                if gate.admits_conic_seed()
                    && let Ok(conic) = solve_clarabel_conic(
                        &working_snapshot,
                        &subgraph,
                        trade.amount_in,
                        gate.budget(),
                        scratch,
                    )
                {
                    total_conic_iters = total_conic_iters.saturating_add(conic.iterations);
                    seeds.push(conic);
                }
            }
            stage2_us = stage2_us.saturating_add(gate.elapsed_us(s2_t0));

            let s3_t0 = gate.now_us();
            let gas_ctx = GasContext {
                gas_price_wei: request.gas_price_wei,
                l1_base_fee_wei: request.l1_base_fee_wei,
                base_currency: request.base_currency,
                output_token_id: trade.token_out_id,
            };
            let search = select_active_sets_with_fixed_gas(
                &working_snapshot,
                chain,
                &subgraph,
                &seeds,
                trade.amount_in,
                request.max_splits,
                request.max_slippage_bps,
                1,
                gas_ctx,
                gate,
            )?;
            stage3_us =
                stage3_us.saturating_add(gate.elapsed_us(s3_t0).saturating_sub(search.replay_us));
            total_evals = total_evals.saturating_add(search.evaluations);
            total_pruned = total_pruned.saturating_add(search.pruned_dust_splits);

            let chosen: &EvaluatedActiveSet =
                search.ranked_candidates.first().ok_or_else(|| {
                    RoutingError::Infeasible(
                        "no feasible active set for multi-trade leg".to_owned(),
                    )
                })?;
            winning_backend = chosen.backend;

            // Commit every chosen leg directly onto `working_snapshot` in exact sequential order
            // so all subsequent trades' Stage 1/2/3/4 observe true post-trade pool state!
            let s4_t0 = gate.now_us();
            let mut split_map: SmallVec<[(u8, u8); 6]> = SmallVec::new();
            let mut trade_legs_count: usize = 0;
            let mut trade_legs_gas: u64 = 0;
            let mut trade_realized_min_out = U256::ZERO;
            for leg in &chosen.replay.legs {
                let tid_in = resolve_asset_token_id(&working_snapshot, leg.token_in)?;
                let tid_out = resolve_asset_token_id(&working_snapshot, leg.token_out)?;
                let applied = hpm_protocols::math::apply_pool_swap(
                    &mut working_snapshot,
                    leg.pool_id,
                    tid_in,
                    tid_out,
                    leg.amount_in,
                )
                .map_err(|err| RoutingError::from_protocol_error(leg.pool_id, err))?;

                if applied.amount_out != leg.expected_amount_out {
                    return Err(RoutingError::InvalidSnapshot(
                        "multi-trade commit replay diverged from Stage-4 overlay output",
                    ));
                }

                let mapped_split = if let Some(&(_, g_idx)) =
                    split_map.iter().find(|(s, _)| *s == leg.split_index)
                {
                    g_idx
                } else {
                    let g_idx = global_split_idx;
                    global_split_idx = global_split_idx.saturating_add(1);
                    split_map.push((leg.split_index, g_idx));
                    g_idx
                };

                let mut committed_leg = leg.clone();
                committed_leg.expected_amount_out = applied.amount_out;
                committed_leg.min_amount_out = crate::replay::apply_slippage_floor(
                    applied.amount_out,
                    request.max_slippage_bps,
                )?;
                committed_leg.estimated_gas = applied.estimated_gas;
                committed_leg.crossed_ticks = applied.crossed_ticks;
                committed_leg.split_index = mapped_split;

                if committed_leg.token_out == trade.token_out {
                    trade_realized_min_out = trade_realized_min_out
                        .checked_add(committed_leg.min_amount_out)
                        .ok_or(RoutingError::MathOverflow)?;
                }

                trade_legs_gas = trade_legs_gas.saturating_add(applied.estimated_gas);
                trade_legs_count = trade_legs_count.saturating_add(1);
                all_legs.push(committed_leg);
            }
            if trade_realized_min_out != chosen.replay.total_min_amount_out {
                return Err(RoutingError::InvalidSnapshot(
                    "multi-trade commit terminal leg floor diverged from Stage-4 replay",
                ));
            }
            let trade_realized_out = chosen.replay.total_amount_out;
            total_legs_gas = total_legs_gas.saturating_add(trade_legs_gas);
            if trade.token_out_id == primary_out_tid {
                primary_legs_count = primary_legs_count.saturating_add(trade_legs_count);
                primary_legs_gas = primary_legs_gas.saturating_add(trade_legs_gas);
            }
            stage4_us = stage4_us.saturating_add(gate.elapsed_us(s4_t0));

            ext_outputs.push(trade_realized_out);
            ext_min_outputs.push(trade_realized_min_out);
            accumulate_token_amount(&mut net_in, trade.token_in, trade.amount_in)?;
            accumulate_token_amount(&mut net_out, trade.token_out, trade_realized_out)?;
        }

        let allocations =
            allocate_proceeds_to_demands(&request.demands, cow, &ext_outputs, &ext_min_outputs)?;
        let portfolio_gas_ctx = GasContext {
            gas_price_wei: request.gas_price_wei,
            l1_base_fee_wei: request.l1_base_fee_wei,
            base_currency: request.base_currency,
            output_token_id: primary_out_tid,
        };
        let (expected_gas_units, gas_cost_base, total_gas_in_primary_out) =
            compute_discontinuous_gas_cost(
                snapshot,
                portfolio_gas_ctx,
                all_legs.len(),
                total_legs_gas,
            )?;

        // Dimensional attribution: if all residual trades share one output token, deduct total
        // portfolio gas from their combined output; if trades have distinct output tokens, deduct
        // ONLY the gas attributable to `primary_out_tid`'s own legs (never subtracting unrelated
        // trades' gas from `ext_outputs[0]`)!
        let (gas_cost_out_token, primary_gross_out) = if net_out.len() == 1 {
            let total_primary = net_out.first().map_or(U256::ZERO, |&(_, amt)| amt);
            (total_gas_in_primary_out, total_primary)
        } else {
            let (_, _, primary_only_gas_out) = compute_discontinuous_gas_cost(
                snapshot,
                portfolio_gas_ctx,
                primary_legs_count,
                primary_legs_gas,
            )?;
            let primary_sum = net_out.first().map_or(U256::ZERO, |&(_, amt)| amt);
            (primary_only_gas_out, primary_sum)
        };
        let net_output_after_gas = primary_gross_out.saturating_sub(gas_cost_out_token);

        let telemetry = SolverTelemetry {
            candidate_pools_scanned: total_scanned,
            candidate_pools_selected: total_selected,
            candidate_paths_enumerated: total_paths,
            conic_iterations: total_conic_iters,
            dual_decomp_iterations: total_dual_iters,
            active_set_evaluations: total_evals,
            pruned_dust_splits: total_pruned,
            cow_netted_pairs: progress.cow_pairs,
            stage1_prune_us: stage1_us,
            stage2_convex_us: stage2_us,
            stage3_gas_prune_us: stage3_us,
            stage4_replay_us: stage4_us,
            total_solve_us: gate.elapsed_us(progress.total_start),
            solver_backend: Some(winning_backend),
        };

        let plan = RoutePlan {
            source: SwapRouter::LocalConvex,
            snapshot_block_hash: snapshot.header.block_hash.to_b256(),
            legs: all_legs,
            cow_netting: cow.records.clone(),
            position_allocations: allocations,
            net_in_by_token: net_in,
            net_out_by_token: net_out,
            expected_gas_units,
            gas_cost_base,
            gas_cost_out_token,
            net_output_after_gas,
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
}

/// Borrowed inputs shared by every trade of one solve.
struct SolveCtx<'a, 'c> {
    gate: &'a BudgetGate<'c>,
    chain: Chain,
    request: &'a RouteRequest,
    eligible: &'a RoaringBitmap,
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
fn trade_paths(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
) -> Result<TradePaths, RoutingError> {
    let request = ctx.request;
    let s1_t0 = ctx.gate.now_us();
    let subgraph = extract_candidate_subgraph(
        snapshot,
        ctx.eligible,
        trade.token_in_id,
        trade.token_out_id,
        request.max_hops,
        request.path_families,
        scratch,
    )?;
    let stage1_us = ctx.gate.elapsed_us(s1_t0);
    if subgraph.paths.is_empty() {
        return Err(RoutingError::Infeasible(format!(
            "no eligible paths between {:?} and {:?} within {} hops",
            trade.token_in, trade.token_out, request.max_hops
        )));
    }
    Ok(TradePaths {
        subgraph,
        stage1_us,
    })
}

/// Runs Stages 2 and 3 for `amount_in` of `trade` over `subgraph` on `snapshot`, returning up
/// to `max(top_m_candidates, 4)` ranked candidates (none when every candidate fails, with the
/// work counted all the same). The conic and dual-decomposition seeds run only while the budget
/// gate admits them.
fn search_trade(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
) -> Result<TradeSearch, RoutingError> {
    let gate = ctx.gate;
    let request = ctx.request;

    // Stage 2: Continuous Convex Relaxation (Fast KKT/FW warm-start + Clarabel CSC Conic + Dual Decomp).
    let s2_t0 = gate.now_us();
    let mut seeds: SmallVec<[ContinuousSplitCandidate; 4]> = SmallVec::new();
    let mut stats = SearchStats::default();
    if request.max_splits >= 2 && subgraph.paths.len() >= 2 {
        let path_refs: SmallVec<[&CandidatePath; 24]> = subgraph.paths.iter().collect();
        if let Ok(fast) = solve_fast_convex_split(snapshot, &path_refs, amount_in) {
            stats.dual_iterations = stats.dual_iterations.saturating_add(fast.iterations);
            seeds.push(fast);
        }
        if gate.admits_conic_seed()
            && let Ok(conic) =
                solve_clarabel_conic(snapshot, subgraph, amount_in, gate.budget(), scratch)
        {
            stats.conic_iterations = stats.conic_iterations.saturating_add(conic.iterations);
            seeds.push(conic);
        }
        if gate.admits_dual_seed()
            && let Ok(dual) = solve_dual_decomposition(
                snapshot,
                subgraph,
                amount_in,
                gate.budget().dual_iterations(),
            )
        {
            stats.dual_iterations = stats.dual_iterations.saturating_add(dual.iterations);
            seeds.push(dual);
        }
    }
    stats.stage2_us = gate.elapsed_us(s2_t0);

    // Stage 3 & 4: Discontinuous fixed-gas active-set pruning + exact U256 sequential replay.
    let s3_t0 = gate.now_us();
    let search = search_active_sets(
        snapshot,
        ctx.chain,
        subgraph,
        &seeds,
        amount_in,
        request.max_splits,
        request.max_slippage_bps,
        request.top_m_candidates.max(4),
        gas_context(request, trade),
        gate,
    )?;
    stats.stage3_us = gate.elapsed_us(s3_t0).saturating_sub(search.replay_us);
    stats.evaluations = search.evaluations;
    stats.pruned_dust_splits = search.pruned_dust_splits;
    stats.replay_us = search.replay_us;

    Ok(TradeSearch {
        ranked: search.ranked_candidates,
        stats,
    })
}

/// Routes one residual trade of [`ConvexRouter::route_v2`] on `snapshot`: an exact-input trade
/// spends its whole input, an exact-output trade the least input that covers its target. The
/// best-ranked candidate whose floors reach every contributor's reference floor wins.
fn route_v2_trade(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    progress: Progress,
) -> Result<RoutedTrade, RoutingError> {
    let paths = trade_paths(scratch, ctx, snapshot, trade)?;
    let found = match trade.kind {
        SwapDemandKind::SpendBucket => search_trade(
            scratch,
            ctx,
            snapshot,
            trade,
            &paths.subgraph,
            trade.amount_in,
        )?
        .nonempty()?,
        SwapDemandKind::CoverDeficit { amount_out } => {
            cover_candidates(scratch, ctx, snapshot, trade, &paths.subgraph, amount_out)?
        }
    };
    finish_v2_trade(ctx, snapshot, trade, &paths, found, progress)
}

/// Candidates of an exact-output trade, each evaluated at its least input that covers
/// `amount_out`, cheapest first (design §5.5).
///
/// 0. Gas must be priced in the output token before any probe; probes price no gas.
/// 1. Every candidate path alone is searched for its least covering input, each search starting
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
fn cover_candidates(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    amount_out: U256,
) -> Result<TradeSearch, RoutingError> {
    let gate = ctx.gate;
    let request = ctx.request;
    let ceiling = trade.amount_in;
    if amount_out.is_zero() || ceiling.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "exact-output target and spend ceiling must be non-zero",
        ));
    }
    preflight_gas_pricing(snapshot, gas_context(request, trade))?;

    let target = cover_target(request, trade, amount_out)?;
    let mut memo = CoverMemo::new(snapshot, amount_out, ceiling);
    let mut stats = SearchStats::default();
    let splits_allowed = allows_splits(request, subgraph);
    let (capacities, split_shapes) =
        search_cover_shapes(scratch, ctx, trade, subgraph, &mut memo, &mut stats)?;

    // 5. Verify cover and price floor at the concrete input.
    let eval_t0 = gate.now_us();
    let mut evaluated = evaluate_covering(ctx, snapshot, trade, &memo, target, &mut stats)?;
    let mut complete = !splits_allowed;
    let has_capped_path = capacities.iter().any(|capacity| {
        !capacity.max_out.is_zero() && capacity.max_in < ceiling.min(U256::from(u128::MAX))
    });
    if splits_allowed
        && gate.admits_evaluation(split_shapes)
        && ((has_capped_path && ceiling <= U256::from(EXACT_GRID_CEILING))
            || evaluated.candidates.is_empty())
    {
        let mut path_caps: SmallVec<[Option<U256>; 24]> =
            core::iter::repeat_n(None, subgraph.paths.len()).collect();
        for capacity in &capacities {
            if let Some(cap) = path_caps.get_mut(capacity.index) {
                *cap = Some(capacity.max_in);
            }
        }
        let grid = search_cover_splits(
            snapshot,
            &subgraph.paths,
            &path_caps,
            target,
            request.max_splits,
        );
        evaluated.max_out = evaluated.max_out.max(grid.max_out);
        complete = grid.complete;
        if let Some(reason) = grid.price_breach {
            evaluated.rejection.get_or_insert(reason);
        }
        if let Some((shape, amount_in)) = grid.cover {
            stats.evaluations = stats.evaluations.saturating_add(1);
            let replay = evaluate_shape_at(
                ctx,
                snapshot,
                trade,
                &shape,
                ConvexBackendUsed::CapacitySplit,
                amount_in,
            );
            if !evaluated.accept_repair(replay, target, amount_in)? {
                // The grid proposes only one allocation. A local failure of its full replay
                // leaves any alternatives that the grid did not propose unverified.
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
        ranked: SmallVec::from_vec(rank_by_input_cost(evaluated.candidates)),
        stats,
    })
}

fn cover_target(
    request: &RouteRequest,
    trade: &NetExternalTrade,
    amount_out: U256,
) -> Result<CoverTarget, RoutingError> {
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
fn search_cover_shapes(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    memo: &mut CoverMemo<'_>,
    stats: &mut SearchStats,
) -> Result<(SmallVec<[PathCapacity; 24]>, u32), RoutingError> {
    let (snapshot, amount_out, ceiling) = (memo.snapshot, memo.target, memo.ceiling);
    let gate = ctx.gate;
    let request = ctx.request;
    let splits_allowed = allows_splits(request, subgraph);
    let mut split_shapes = 0u32;

    // 1. Every path alone.
    let probe_t0 = gate.now_us();
    let capacities = memo.search_single_paths(&subgraph.paths);

    // 2. Fill splits over the capped paths.
    if splits_allowed && gate.admits_evaluation(split_shapes) {
        let fills = fill_split_shapes(
            snapshot,
            &subgraph.paths,
            &capacities,
            amount_out,
            ceiling,
            request.max_splits,
        );
        for fill in fills {
            if !gate.admits_evaluation(split_shapes) {
                break;
            }
            split_shapes = split_shapes.saturating_add(1);
            memo.search(
                fill.shape,
                ConvexBackendUsed::CapacitySplit,
                Some(fill.full_at.min(ceiling)),
                None,
            );
        }
    }
    *stats = stats.with_replay_us(gate.elapsed_us(probe_t0));

    // 3. Stage 3 at the ceiling, when nothing covers yet.
    if memo.least_cover().is_none() && splits_allowed {
        let at_ceiling = search_trade(scratch, ctx, snapshot, trade, subgraph, ceiling)?;
        *stats = stats.merged(at_ceiling.stats);
        let probe_t0 = gate.now_us();
        memo.search_stage3(at_ceiling.ranked, ceiling, None, gate, &mut split_shapes);
        *stats = stats.with_replay_us(gate.elapsed_us(probe_t0));
    }

    // 4. Splits sized for the least covering input, once more if that lowered it by over 1 bp.
    if splits_allowed && let Some(mut scale) = memo.least_cover() {
        for _ in 0..MAX_SCALE_ROUNDS {
            let at_scale = search_trade(scratch, ctx, snapshot, trade, subgraph, scale)?;
            *stats = stats.merged(at_scale.stats);
            let probe_t0 = gate.now_us();
            memo.search_stage3(at_scale.ranked, scale, Some(scale), gate, &mut split_shapes);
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
fn evaluate_covering(
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    memo: &CoverMemo<'_>,
    target: CoverTarget,
    stats: &mut SearchStats,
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
            snapshot,
            trade,
            &searched.shape,
            searched.backend,
            solution.amount_in,
        );
        let Some(eval) = evaluated.optional_replay(replay)? else {
            continue;
        };
        if eval.replay.total_amount_out != solution.amount_out {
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
            snapshot,
            &searched.shape,
            target,
            solution.amount_in,
            &mut evaluated.max_out,
        )? {
            FloorSearch::Found(input) => {
                stats.evaluations = stats.evaluations.saturating_add(1);
                let replay = evaluate_shape_at(
                    ctx,
                    snapshot,
                    trade,
                    &searched.shape,
                    searched.backend,
                    input,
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
        probe: &mut ShapeProbe<'_, '_>,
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
fn next_floor_cover(
    snapshot: &PoolSnapshot,
    shape: &SplitShape,
    target: CoverTarget,
    gross_cover: U256,
    max_out: &mut U256,
) -> Result<FloorSearch<U256>, RoutingError> {
    let mut probe = ShapeProbe::new(snapshot, shape);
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
    probe: &mut ShapeProbe<'_, '_>,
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
    snapshot: &'s PoolSnapshot,
    target: U256,
    ceiling: U256,
    searched: Vec<SearchedShape>,
}

impl<'s> CoverMemo<'s> {
    const fn new(snapshot: &'s PoolSnapshot, target: U256, ceiling: U256) -> Self {
        Self {
            snapshot,
            target,
            ceiling,
            searched: Vec::new(),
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
    ) -> Option<CoverOutcome> {
        let shape = canonical_shape(shape, at)?;
        if let Some(known) = self.searched.iter().find(|known| known.shape == shape) {
            return known.outcome;
        }
        let outcome = {
            let mut probe = ShapeProbe::new(self.snapshot, &shape);
            search_least_cover(self.target, self.ceiling, hint, |amount_in| {
                probe.total_out(amount_in)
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

    /// Searches every path alone, each search starting at the least cover found so far, and
    /// returns the capacity of every path that cannot cover.
    fn search_single_paths(&mut self, paths: &[CandidatePath]) -> SmallVec<[PathCapacity; 24]> {
        let mut capacities = SmallVec::new();
        for (index, path) in paths.iter().enumerate() {
            let hint = self.least_cover();
            let outcome = self.search(
                single_path_shape(path),
                ConvexBackendUsed::SinglePathIncumbent,
                hint,
                None,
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

    /// Searches the split shapes of a Stage-3 ranking made at `at`, starting at `hint`, while
    /// the gate admits them; shapes already searched cost nothing.
    fn search_stage3(
        &mut self,
        ranked: impl IntoIterator<Item = EvaluatedActiveSet>,
        at: U256,
        hint: Option<U256>,
        gate: &BudgetGate<'_>,
        split_shapes: &mut u32,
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
            self.search(shape, eval.backend, hint, None);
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
fn fill_split_shapes(
    snapshot: &PoolSnapshot,
    paths: &[CandidatePath],
    capacities: &[PathCapacity],
    target: U256,
    ceiling: U256,
    max_splits: u8,
) -> SmallVec<[FillSplit; 4]> {
    let range = ceiling.min(U256::from(u128::MAX));
    let mut capped: SmallVec<[CappedLeg<'_>; 24]> = capacities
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
        if let Some(fill) = with_remainder(snapshot, paths, &head, target, range) {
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
        if let Some((fill, ..)) = with_remainder(snapshot, paths, &head, target, range) {
            fills.push(fill);
        }
    }
    fills
}

/// `head` filled to its capacities, joined by the pool-disjoint path that buys the rest of
/// `target` alone for least below `range` (each candidate's search starting at the least found
/// so far), weighted by that input; with the rest and that input. `None` when `head` is empty,
/// spends the range, or no path buys the rest.
fn with_remainder(
    snapshot: &PoolSnapshot,
    paths: &[CandidatePath],
    head: &[CappedLeg<'_>],
    target: U256,
    range: U256,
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
    let mut best: Option<(&CandidatePath, U256)> = None;
    for path in paths {
        if !head.iter().all(|leg| pool_disjoint(leg.path, path)) {
            continue;
        }
        let alone = single_path_shape(path);
        let mut probe = ShapeProbe::new(snapshot, &alone);
        let hint = best.map(|(_, least)| least);
        if let Ok(CoverOutcome::Covered(solution)) =
            search_least_cover(rest, budget, hint, |amount_in| probe.total_out(amount_in))
            && best.is_none_or(|(_, least)| solution.amount_in < least)
        {
            best = Some((path, solution.amount_in));
        }
    }
    let (remainder, least) = best?;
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

/// Orders exact-output candidates cheapest first and drops repeated leg lists (design §5.5).
///
/// A candidate costs its input plus its gas, converted into the input token at the rate of the
/// candidate that spends least (ties: fewer legs, then leg order), so no price of the input
/// token is needed. Equal costs prefer the higher enforceable floor, then less gas, fewer legs
/// and leg order: a total order, so the ranking is deterministic.
fn rank_by_input_cost(candidates: Vec<EvaluatedActiveSet>) -> Vec<EvaluatedActiveSet> {
    let rate = candidates
        .iter()
        .min_by(|a, b| {
            a.replay
                .total_amount_in
                .cmp(&b.replay.total_amount_in)
                .then_with(|| a.replay.legs.len().cmp(&b.replay.legs.len()))
                .then_with(|| cmp_leg_order(a, b))
        })
        .map(|least| (least.replay.total_amount_in, least.replay.total_amount_out));
    let mut costed: Vec<(U256, EvaluatedActiveSet)> = candidates
        .into_iter()
        .map(|candidate| (input_cost(&candidate, rate), candidate))
        .collect();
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
    let mut ranked: Vec<EvaluatedActiveSet> = Vec::with_capacity(costed.len());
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

/// Input plus gas of `candidate`, the gas converted at `rate = (input, output)` and rounded up
/// (saturating, so an unpriceable cost ranks last).
fn input_cost(candidate: &EvaluatedActiveSet, rate: Option<(U256, U256)>) -> U256 {
    let gas_in = match rate {
        Some((rate_in, rate_out)) if !candidate.gas_cost_out_token.is_zero() => {
            u256_mul_div_ceil(candidate.gas_cost_out_token, rate_in, rate_out).unwrap_or(U256::MAX)
        }
        _ => U256::ZERO,
    };
    candidate.replay.total_amount_in.saturating_add(gas_in)
}

/// The whole input along `path`, in canonical form (weight 1).
fn single_path_shape(path: &CandidatePath) -> SplitShape {
    SplitShape {
        paths: core::iter::once(path.clone()).collect(),
        weights: core::iter::once(1).collect(),
    }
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
    if request.top_m_candidates == 0 {
        return Err(RoutingError::InvalidRequest(
            "top_m_candidates must be >= 1",
        ));
    }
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
fn finish_v2_trade(
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    paths: &TradePaths,
    found: TradeSearch,
    progress: Progress,
) -> Result<RoutedTrade, RoutingError> {
    let TradeSearch { ranked, stats } = found;
    let total_us = ctx.gate.elapsed_us(progress.total_start);
    let mut first_breach: Option<RoutingError> = None;
    for eval in ranked {
        let allocations = allocate_trade_proceeds(
            &ctx.request.demands,
            trade,
            eval.replay.total_amount_in,
            eval.replay.total_amount_out,
            eval.replay.total_min_amount_out,
        )?;
        if let Err(breach) = enforce_reference_floors(&allocations) {
            first_breach.get_or_insert(breach);
            continue;
        }
        let best_spot_out = best_spot_reference_output(
            snapshot,
            &paths.subgraph.paths,
            eval.replay.total_amount_in,
        );
        return Ok(RoutedTrade {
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
    }
    Err(first_breach.unwrap_or_else(|| {
        RoutingError::Infeasible("no candidate route for the residual trade".to_owned())
    }))
}

/// Evaluates `shape`, gas included, at `amount_in`.
fn evaluate_shape_at(
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    shape: &SplitShape,
    backend: ConvexBackendUsed,
    amount_in: U256,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let paths: SmallVec<[&CandidatePath; 8]> = shape.paths.iter().collect();
    evaluate_active_set(
        snapshot,
        ctx.chain,
        &paths,
        &shape.weights,
        amount_in,
        ctx.request.max_slippage_bps,
        gas_context(ctx.request, trade),
        backend,
    )
}

/// Gas pricing of `trade`'s legs, valued in its output token.
const fn gas_context(request: &RouteRequest, trade: &NetExternalTrade) -> GasContext {
    GasContext {
        gas_price_wei: request.gas_price_wei,
        l1_base_fee_wei: request.l1_base_fee_wei,
        base_currency: request.base_currency,
        output_token_id: trade.token_out_id,
    }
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

/// Applies `legs` in execution order to `working`, so later trades see post-trade pool state.
///
/// The legs were just replayed on the same state, so any failure here is a divergence between
/// replay and commit, a fault of the whole request that names the leg's pool.
fn commit_legs(working: &mut PoolSnapshot, legs: &[SwapLeg]) -> Result<(), RoutingError> {
    for leg in legs {
        let diverged = RoutingError::CommitDiverged {
            pool_id: leg.pool_id,
        };
        let tid_in = resolve_asset_token_id(working, leg.token_in)?;
        let tid_out = resolve_asset_token_id(working, leg.token_out)?;
        let applied = hpm_protocols::math::apply_pool_swap(
            working,
            leg.pool_id,
            tid_in,
            tid_out,
            leg.amount_in,
        )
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
fn best_spot_reference_output(
    snapshot: &PoolSnapshot,
    paths: &[CandidatePath],
    amount_in: U256,
) -> U256 {
    let probe = amount_in
        .checked_div(U256::from(10_000u64))
        .unwrap_or(U256::ZERO)
        .max(U256::from(1u64));
    let mut best_scaled = U256::ZERO;
    for path in paths.iter().take(8) {
        let mut overlay = PoolStateOverlay::new(snapshot);
        let mut cur = probe;
        let mut ok = true;
        for &hop in &path.hops {
            if let Ok(res) = overlay.execute_hop(hop, cur) {
                cur = res.amount_out;
            } else {
                ok = false;
                break;
            }
        }
        if ok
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
    use crate::types::TokenDemand;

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
        };
        let residuals = flow_only_residuals(&snap, &request.demands).expect("residuals");
        let trade = residuals.trades.first().expect("one trade");
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).expect("paths");
        let (ceiling, target) = (trade.amount_in, U256::from(600u64));
        let mut memo = CoverMemo::new(&snap, target, ceiling);
        for path in &paths.subgraph.paths {
            memo.search(
                single_path_shape(path),
                ConvexBackendUsed::SinglePathIncumbent,
                None,
                None,
            );
        }
        assert_eq!(memo.least_cover(), None, "no single path covers");
        let mut split_shapes = 0u32;
        let at_ceiling = search_trade(&mut scratch, &ctx, &snap, trade, &paths.subgraph, ceiling)
            .expect("ceiling search");
        let ceiling_stats = at_ceiling.stats;
        memo.search_stage3(at_ceiling.ranked, ceiling, None, &gate, &mut split_shapes);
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
        };
        let residuals = flow_only_residuals(&snap, &request.demands).expect("residuals");
        let trade = residuals.trades.first().expect("one trade");
        let mut scratch = RoutingScratchpad::new();
        let paths = trade_paths(&mut scratch, &ctx, &snap, trade).expect("paths");
        let (ceiling, target) = (trade.amount_in, U256::from(target));
        let mut memo = CoverMemo::new(&snap, target, ceiling);
        let capacities = memo.search_single_paths(&paths.subgraph.paths);
        let fills = fill_split_shapes(
            &snap,
            &paths.subgraph.paths,
            &capacities,
            target,
            ceiling,
            request.max_splits,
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
            net_output_after_gas: U256::from(amount_out.saturating_sub(gas_out)),
            backend: ConvexBackendUsed::SinglePathIncumbent,
        }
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
        // Rust review 2: 100 plus gas worth 10 costs more than 105 without gas.
        let ranked = rank_by_input_cost(vec![
            candidate(1, 100, 100, 100, 10),
            candidate(2, 105, 100, 100, 0),
        ]);
        assert_eq!(ranked_pools(&ranked), [2, 1], "gas counts");
    }

    #[test]
    fn exact_out_ranking_converts_gas_at_the_rate_of_the_least_spender() {
        // Rust review 2: pool 1 spends least, at 2 in per 1 out, so pool 1 costs 100 + 2·10 = 120
        // and pool 2 costs 110 + 2·4 = 118. At the rate of the larger spender (1:1) the order
        // would flip (110 against 114).
        let ranked = rank_by_input_cost(vec![
            candidate(1, 100, 50, 50, 10),
            candidate(2, 110, 110, 110, 4),
        ]);
        assert_eq!(ranked_pools(&ranked), [2, 1], "rate of the least spender");
    }

    #[test]
    fn exact_out_ranking_breaks_cost_ties_by_the_higher_enforceable_floor() {
        // Rust review 2: equal cost and gas; the higher floor ranks first, whatever the order in.
        for (first, second) in [(90, 95), (95, 90)] {
            let ranked = rank_by_input_cost(vec![
                candidate(1, 100, 100, first, 0),
                candidate(2, 100, 100, second, 0),
            ]);
            let higher = if first > second { 1 } else { 2 };
            assert_eq!(
                ranked_pools(&ranked).first(),
                Some(&higher),
                "floors {first}, {second}"
            );
        }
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
        let mut memo = CoverMemo::new(&snap, U256::from(50u64), U256::from(1_000u64));
        memo.search(
            single_path_shape(&path(0)),
            ConvexBackendUsed::SinglePathIncumbent,
            None,
            None,
        );
        memo.search(
            split([100, 100]),
            ConvexBackendUsed::CapacitySplit,
            None,
            None,
        );
        memo.search(
            split([500_000_000, 500_000_000]),
            ConvexBackendUsed::CapacitySplit,
            None,
            None,
        );
        assert_eq!(memo.searched.len(), 2, "scaled weights are one allocation");
        memo.search(
            split([999_999_999, 1]),
            ConvexBackendUsed::CapacitySplit,
            None,
            Some(U256::from(100u64)),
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
}
