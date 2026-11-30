//! End-to-end 5-Stage Pure Deterministic Convex Multi-Hop Swap Optimizer (`SPEC-06 §5`).
//!
//! [`ConvexRouter::route`] serves schema 1.x requests; [`ConvexRouter::route_v2`] serves
//! desired-state requests and returns one outcome per residual trade (design §5.5).
//!
//! How much optional search a solve does is set by the request's
//! [`SolveBudget`]: under `SolveBudget::Iterations` the router reads its
//! [`SolveClock`] for telemetry only, so equal inputs give equal plans on every machine
//! (design §5.5).

use alloy_primitives::U256;
use hpm_domain::{AssetId, Chain};
use hpm_pool_state::PoolSnapshot;
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::convex::{
    ContinuousSplitCandidate, SPLIT_WEIGHT_SCALE, solve_clarabel_conic, solve_dual_decomposition,
    solve_fast_convex_split,
};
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
use crate::replay::{PoolStateOverlay, ShapeProbe, SplitShape, enforce_reference_floors};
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
    ranked: Vec<EvaluatedActiveSet>,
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
        ranked: search.ranked_candidates.into_vec(),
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
/// 1. Every candidate path alone is searched for its least covering input. A path that cannot
///    cover reports its capacity (the most it absorbs below the ceiling) and what that buys.
/// 2. Only when no path covers alone, two kinds of split are searched as well: one over
///    pool-disjoint paths weighted by those capacities, and every split shape Stage 3 proposes
///    at the ceiling.
/// 3. Stages 2 and 3 then run at the least covering input found, so the splits (and their gas)
///    suit the trade's real size; each new shape's search starts at that input.
/// 4. Each covering shape is evaluated once at its solved input, gas included, and must replay
///    exactly the output its probe saw.
/// 5. Candidates are ranked by what they cost ([`rank_by_input_cost`]); every one of them
///    reaches the reference-floor check.
///
/// No shape is searched twice. Single paths are mandatory work; split shapes are optional work
/// that the budget gate admits. A shape whose replay fails with an error that is not about size
/// (a malformed pool) is dropped, as Stage 3 drops it. Telemetry sums both Stage-2/3 searches
/// and counts each final evaluation; probes and evaluations are Stage-4 time.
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

    let mut memo = CoverMemo::new(snapshot, amount_out, ceiling);
    let mut stats = SearchStats::default();
    let splits_allowed = request.max_splits >= 2 && subgraph.paths.len() >= 2;
    let mut split_shapes = 0u32;

    // 1. Every path alone.
    let probe_t0 = gate.now_us();
    let mut capacities: SmallVec<[PathCapacity; 24]> = SmallVec::new();
    for (index, path) in subgraph.paths.iter().enumerate() {
        let outcome = memo.search(
            single_path_shape(path),
            ConvexBackendUsed::SinglePathIncumbent,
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
    stats = stats.with_replay_us(gate.elapsed_us(probe_t0));

    // 2. Splits, when no path covers alone.
    if memo.least_cover().is_none() && splits_allowed {
        let probe_t0 = gate.now_us();
        if let Some((shape, absorbed)) =
            capacity_split_shape(&subgraph.paths, &capacities, request.max_splits)
            && gate.admits_evaluation(split_shapes)
        {
            split_shapes = split_shapes.saturating_add(1);
            memo.search(
                shape,
                ConvexBackendUsed::CapacitySplit,
                Some(absorbed.min(ceiling)),
            );
        }
        stats = stats.with_replay_us(gate.elapsed_us(probe_t0));
        let at_ceiling = search_trade(scratch, ctx, snapshot, trade, subgraph, ceiling)?;
        stats = stats.merged(at_ceiling.stats);
        let probe_t0 = gate.now_us();
        memo.search_stage3(at_ceiling.ranked, None, gate, &mut split_shapes);
        stats = stats.with_replay_us(gate.elapsed_us(probe_t0));
    }

    let Some(scale) = memo.least_cover() else {
        return Err(RoutingError::CoverUnreachable {
            amount_out,
            max_out: memo.max_out(),
        });
    };

    // 3. Splits sized for the least covering input.
    if splits_allowed {
        let at_scale = search_trade(scratch, ctx, snapshot, trade, subgraph, scale)?;
        stats = stats.merged(at_scale.stats);
        let probe_t0 = gate.now_us();
        memo.search_stage3(at_scale.ranked, Some(scale), gate, &mut split_shapes);
        stats = stats.with_replay_us(gate.elapsed_us(probe_t0));
    }

    // 4. One evaluation per covering shape, at its solved input.
    let eval_t0 = gate.now_us();
    let mut evaluated = Vec::with_capacity(memo.searched.len());
    for (searched, solution) in memo.covered() {
        stats.evaluations = stats.evaluations.saturating_add(1);
        let Ok(eval) = evaluate_shape_at(
            ctx,
            snapshot,
            trade,
            &searched.shape,
            searched.backend,
            solution.amount_in,
        ) else {
            // Gas, or a fault the probe cannot see (a pool without an address): dropped as
            // Stage 3 drops it.
            continue;
        };
        if eval.replay.total_amount_out != solution.amount_out {
            return Err(RoutingError::InvalidSnapshot(
                "exact-output probe diverged from its replay",
            ));
        }
        evaluated.push(eval);
    }
    stats = stats.with_replay_us(gate.elapsed_us(eval_t0));

    // 5. Cheapest first.
    Ok(TradeSearch {
        ranked: rank_by_input_cost(evaluated),
        stats,
    })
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

/// The shapes one exact-output trade has searched, each once, in search order.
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

    /// Whether `shape` was searched before.
    fn contains(&self, shape: &SplitShape) -> bool {
        self.searched.iter().any(|known| known.shape == *shape)
    }

    /// Searches `shape` for its least covering input, starting at `hint`, unless it was
    /// searched before; returns what the search found (`None`: dropped).
    fn search(
        &mut self,
        shape: SplitShape,
        backend: ConvexBackendUsed,
        hint: Option<U256>,
    ) -> Option<CoverOutcome> {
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

    /// Searches the split shapes of a Stage-3 ranking that are new, while the gate admits them.
    fn search_stage3(
        &mut self,
        ranked: Vec<EvaluatedActiveSet>,
        hint: Option<U256>,
        gate: &BudgetGate<'_>,
        split_shapes: &mut u32,
    ) {
        for eval in ranked {
            let Some(shape) = canonical_shape(eval.shape) else {
                continue;
            };
            if shape.paths.len() < 2 || self.contains(&shape) {
                continue;
            }
            if !gate.admits_evaluation(*split_shapes) {
                break;
            }
            *split_shapes = split_shapes.saturating_add(1);
            self.search(shape, eval.backend, hint);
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

/// `shape` without its zero-weight legs, and with the single-path weight when one leg is left,
/// so that equal allocations compare equal; `None` when no leg has weight.
fn canonical_shape(shape: SplitShape) -> Option<SplitShape> {
    let (paths, weights): (SmallVec<[CandidatePath; 8]>, SmallVec<[u64; 8]>) = shape
        .paths
        .into_iter()
        .zip(shape.weights)
        .filter(|&(_, weight)| weight > 0)
        .unzip();
    match paths.len() {
        0 => None,
        1 => Some(SplitShape {
            paths,
            weights: core::iter::once(SPLIT_WEIGHT_SCALE).collect(),
        }),
        _ => Some(SplitShape { paths, weights }),
    }
}

/// A split over pool-disjoint paths weighted by what each absorbs, with the total they absorb
/// (design §5.5), or `None` when fewer than two such paths buy anything.
///
/// Paths are taken by what they buy (most first, then by index) while they share no pool with
/// the paths already taken, up to `max_splits`. Weights are the capacities themselves, shifted
/// right together only when the largest exceeds 64 bits, so below that the highest-averages
/// allocation of the total capacity gives every path exactly its capacity, and no smaller input
/// gives any path more.
fn capacity_split_shape(
    paths: &[CandidatePath],
    capacities: &[PathCapacity],
    max_splits: u8,
) -> Option<(SplitShape, U256)> {
    let mut order: SmallVec<[PathCapacity; 24]> = capacities
        .iter()
        .filter(|cap| !cap.max_in.is_zero() && !cap.max_out.is_zero())
        .copied()
        .collect();
    order.sort_by(|a, b| b.max_out.cmp(&a.max_out).then(a.index.cmp(&b.index)));
    let mut kept: SmallVec<[(&CandidatePath, U256); 6]> = SmallVec::new();
    for cap in order {
        if kept.len() >= usize::from(max_splits) {
            break;
        }
        let Some(path) = paths.get(cap.index) else {
            continue;
        };
        let disjoint = kept.iter().all(|(taken, _)| {
            taken
                .hops
                .iter()
                .all(|t| path.hops.iter().all(|h| h.pool_id != t.pool_id))
        });
        if disjoint {
            kept.push((path, cap.max_in));
        }
    }
    if kept.len() < 2 {
        return None;
    }
    let largest = kept.iter().map(|&(_, max_in)| max_in).max()?;
    let shift = largest.bit_len().saturating_sub(64);
    let absorbed = kept
        .iter()
        .fold(U256::ZERO, |acc, &(_, max_in)| acc.saturating_add(max_in));
    let shape = SplitShape {
        paths: kept.iter().map(|&(path, _)| path.clone()).collect(),
        weights: kept
            .iter()
            .map(|&(_, max_in)| {
                u64::try_from(max_in.wrapping_shr(shift))
                    .unwrap_or(u64::MAX)
                    .max(1)
            })
            .collect(),
    };
    Some((shape, absorbed))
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

/// The whole input along `path` (the weight of a Stage-3 single-path incumbent).
fn single_path_shape(path: &CandidatePath) -> SplitShape {
    SplitShape {
        paths: core::iter::once(path.clone()).collect(),
        weights: core::iter::once(SPLIT_WEIGHT_SCALE).collect(),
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
    use crate::types::TokenDemand;

    /// Two 1:1 vaults from token 0 into token 1, each taking at most 100 per deposit.
    fn two_capped_vaults() -> Option<(PoolSnapshot, BlockRef, [AssetId; 2])> {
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
            token(share, CustodyKind::VaultShare),
            token(Address::ZERO, CustodyKind::Native),
        ];
        let pair = [TokenId(0), TokenId(1)];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags,
                row_index: 1,
            },
        ];
        let csr = PoolGraphCsr::build(3, &[&pair, &pair], locators).ok()?;
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..2);
        let header = PoolSnapshotHeader::from_block_ref(block);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        let raw = |value: u64| U256Bytes::from(U256::from(value));
        for (pid, tag) in [(0u32, 0xC0u8), (1, 0xC1)] {
            let vault = &mut snap.erc4626;
            vault.pool_ids.push(PoolId(pid));
            vault
                .vault_addresses
                .push(AddressBytes::from(Address::repeat_byte(tag)));
            vault.asset_token.push(TokenId(0));
            vault.share_token.push(TokenId(1));
            vault.total_assets.push(raw(1_000_000));
            vault.total_supply.push(raw(1_000_000));
            vault.max_deposit.push(raw(100));
            vault.max_redeem.push(raw(1_000_000));
            vault.entry_fee_bps.push(0);
            vault.exit_fee_bps.push(0);
            vault.pause_state.push(VaultPauseState::Active);
        }
        let assets = [asset, share].map(|addr| AssetId::erc20(Chain::Base, addr));
        Some((snap, block, assets))
    }

    #[test]
    fn exact_out_telemetry_counts_the_failed_ceiling_search_the_scale_search_and_each_evaluation() {
        // GPT review P2-4. Neither vault covers 150 alone and nothing replays the 1,000
        // ceiling, so the ceiling search finds no candidate; the capacity split covers at
        // exactly 150 and the search runs again there. Telemetry counts both searches and one
        // evaluation per covering shape.
        let (snap, block, [asset, share]) = two_capped_vaults().expect("vaults");
        let demand = TokenDemand::cover_deficit(
            asset,
            share,
            U256::from(1_000u64),
            U256::from(150u64),
            U256::ZERO,
        );
        let mut request = RouteRequest::single_swap(block, demand, share, 0);
        request.netting = NettingMode::FlowOnly;
        request.budget = SolveBudget::DETERMINISTIC;
        request.max_slippage_bps = 0;

        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let routed = match result.trades.as_slice() {
            [TradeOutcome::Routed(trade)] => Some(trade),
            _ => None,
        }
        .expect("one routed trade");
        assert_eq!(routed.amount_in, U256::from(150u64), "{routed:?}");
        assert_eq!(routed.legs.len(), 2, "both vaults: {routed:?}");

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
        let at_scale = search_trade(
            &mut scratch,
            &ctx,
            &snap,
            trade,
            &paths.subgraph,
            U256::from(150u64),
        )
        .expect("scale search");
        // Every split Stage 3 ranks at 150 keeps both legs within their caps, so it covers at
        // exactly 150 and is evaluated once, as is the capacity split.
        let mut stage3_splits: Vec<SplitShape> = Vec::new();
        for eval in at_scale.ranked {
            if let Some(shape) = canonical_shape(eval.shape)
                && shape.paths.len() >= 2
                && !stage3_splits.contains(&shape)
            {
                stage3_splits.push(shape);
            }
        }
        let finals = u32::try_from(stage3_splits.len())
            .expect("small")
            .saturating_add(1);

        let telemetry = routed.telemetry;
        let (ceiling, scale) = (at_ceiling.stats, at_scale.stats);
        assert_eq!(
            telemetry.active_set_evaluations,
            ceiling.evaluations + scale.evaluations + finals,
            "ceiling {} + scale {} + {finals} final evaluations",
            ceiling.evaluations,
            scale.evaluations
        );
        assert_eq!(
            telemetry.conic_iterations,
            ceiling.conic_iterations + scale.conic_iterations,
            "conic iterations of both searches"
        );
        assert_eq!(
            telemetry.dual_decomp_iterations,
            ceiling.dual_iterations + scale.dual_iterations,
            "dual iterations of both searches"
        );
        assert_eq!(
            telemetry.pruned_dust_splits,
            ceiling.pruned_dust_splits + scale.pruned_dust_splits,
            "pruned splits of both searches"
        );
    }
}
