//! End-to-end 5-Stage Pure Deterministic Convex Multi-Hop Swap Optimizer (`SPEC-06 §5`).
//!
//! [`ConvexRouter::route`] serves schema 1.x requests; [`ConvexRouter::route_v2`] serves
//! desired-state requests and returns one outcome per residual trade (design §5.5).
//!
//! How much optional search a solve does is set by the request's
//! [`SolveBudget`](crate::SolveBudget): under `SolveBudget::Iterations` the router reads its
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
use crate::exact_out::{ExactOutSolution, solve_exact_in_for_out};
use crate::gas::{
    BudgetGate, EvaluatedActiveSet, GasContext, compute_discontinuous_gas_cost,
    evaluate_active_set, select_active_sets_with_fixed_gas,
};
use crate::num::u256_mul_div_floor;
use crate::replay::{PoolStateOverlay, SplitShape, enforce_reference_floors};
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
        )?;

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
/// to `max(top_m_candidates, 4)` ranked candidates. The conic and dual-decomposition seeds run
/// only while the budget gate admits them.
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
    let search = select_active_sets_with_fixed_gas(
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
        )?,
        SwapDemandKind::CoverDeficit { amount_out } => {
            cover_candidates(scratch, ctx, snapshot, trade, &paths.subgraph, amount_out)?
        }
    };
    finish_v2_trade(ctx, snapshot, trade, &paths, found, progress)
}

/// Candidates of an exact-output trade, each evaluated at the least input that covers
/// `amount_out` through its split shape, best first.
///
/// The spend ceiling is a bound, not a size the route must absorb. A search at the ceiling
/// proposes the shape that fixes the scale; when none of its candidates covers the target (or
/// none replays the whole ceiling), every candidate path alone is tried instead, since a path
/// that cannot absorb the ceiling may still cover a smaller input. The least covering input over
/// those shapes is the scale `x`. The search then runs again at `x`, so the split (and its gas)
/// suits the trade's real size, and each of its shapes, with the scale shape last, is bisected
/// to its least covering input. Bisection replays count as Stage-4 time.
fn cover_candidates(
    scratch: &mut RoutingScratchpad,
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    trade: &NetExternalTrade,
    subgraph: &CandidateSubgraph,
    amount_out: U256,
) -> Result<TradeSearch, RoutingError> {
    let gate = ctx.gate;
    let ceiling = trade.amount_in;
    let mut stats = SearchStats::default();
    let mut max_out = U256::ZERO;
    let mut seeds: SmallVec<[(SplitShape, ConvexBackendUsed); 8]> = SmallVec::new();
    match search_trade(scratch, ctx, snapshot, trade, subgraph, ceiling) {
        Ok(found) => {
            stats = found.stats;
            for eval in found.ranked {
                max_out = max_out.max(eval.replay.total_amount_out);
                if seeds.is_empty() && eval.replay.total_amount_out >= amount_out {
                    seeds.push((eval.shape, eval.backend));
                }
            }
        }
        Err(RoutingError::Infeasible(_)) => {}
        Err(err) => return Err(err),
    }
    if seeds.is_empty() {
        seeds.extend(subgraph.paths.iter().map(|path| {
            (
                single_path_shape(path),
                ConvexBackendUsed::SinglePathIncumbent,
            )
        }));
    }

    let bisect_t0 = gate.now_us();
    let mut scale: Option<(ExactOutSolution, SplitShape, ConvexBackendUsed)> = None;
    for (shape, backend) in seeds {
        match cover_with_shape(ctx, snapshot, &shape, amount_out, ceiling) {
            Ok(solution) => {
                if scale
                    .as_ref()
                    .is_none_or(|(best, ..)| solution.amount_in < best.amount_in)
                {
                    scale = Some((solution, shape, backend));
                }
            }
            Err(RoutingError::CoverUnreachable { max_out: out, .. }) => max_out = max_out.max(out),
            Err(err) if err.is_trade_local() => {}
            Err(err) => return Err(err),
        }
    }
    stats = stats.with_replay_us(gate.elapsed_us(bisect_t0));
    let Some((scale, scale_shape, scale_backend)) = scale else {
        return Err(RoutingError::CoverUnreachable {
            amount_out,
            max_out,
        });
    };

    let at_scale = match search_trade(scratch, ctx, snapshot, trade, subgraph, scale.amount_in) {
        Ok(found) => {
            stats = stats.merged(found.stats);
            found.ranked
        }
        Err(RoutingError::Infeasible(_)) => SmallVec::new(),
        Err(err) => return Err(err),
    };
    let bisect_t0 = gate.now_us();
    let mut ranked: SmallVec<[EvaluatedActiveSet; 8]> = SmallVec::new();
    let shapes = at_scale
        .iter()
        .map(|eval| (&eval.shape, eval.backend))
        .chain(core::iter::once((&scale_shape, scale_backend)));
    for (shape, backend) in shapes {
        if ranked.iter().any(|known| known.shape == *shape) {
            continue;
        }
        match cover_with_shape(ctx, snapshot, shape, amount_out, ceiling) {
            Ok(solution) => ranked.push(evaluate_shape_at(
                ctx,
                snapshot,
                trade,
                shape,
                backend,
                solution.amount_in,
            )?),
            Err(err) if err.is_trade_local() => {}
            Err(err) => return Err(err),
        }
    }
    Ok(TradeSearch {
        ranked,
        stats: stats.with_replay_us(gate.elapsed_us(bisect_t0)),
    })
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

/// Least input in `1..=ceiling` whose replay through `shape` covers `amount_out`.
fn cover_with_shape(
    ctx: &SolveCtx<'_, '_>,
    snapshot: &PoolSnapshot,
    shape: &SplitShape,
    amount_out: U256,
    ceiling: U256,
) -> Result<ExactOutSolution, RoutingError> {
    let slippage_bps = ctx.request.max_slippage_bps;
    solve_exact_in_for_out(amount_out, ceiling, |amount_in| {
        shape
            .replay(snapshot, ctx.chain, amount_in, slippage_bps)
            .map(|replay| replay.total_amount_out)
    })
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
