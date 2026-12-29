//! Stage 2 — Isolated Continuous Convex CFMM Relaxation (`SPEC-06 §5.2`).
//!
//! `f64` arithmetic is strictly confined to this module to compute candidate continuous split
//! allocations. Emitted `RoutePlan` swap quantities NEVER read `f64` values directly — they are
//! ALWAYS produced by Stage-4 exact `U256` sequential replay!
//!
//! Implements TWO complementary clean-room convex engines:
//! 1. **Pure-Rust `clarabel 0.11.1` CSC Conic Solver** (`solve_clarabel_conic`):
//!    - Maintains distinct per-pool input vectors `Delta_i` and output vectors `Lambda_i` in
//!      native token units (NEVER a unitless scalar across tokens!).
//!    - Exact rotated `SecondOrderConeT(3)` for constant-product pools (`UniV2`, `AeroV2(Volatile)`).
//!    - Exact `PowerConeT(w)` / `GenPowerConeT(weights, 1)` for Balancer weighted pools.
//!    - Exact concave tangent/secant hypograph cuts (`NonnegativeConeT`) bounded strictly by
//!      hydrated capacity caps (`Clmm`, `AeroV2(Stable)`, `CurveNg`, `Pendle`, `Erc4626`).
//! 2. **Clean-Room Fast Warm-Start Engines** (`solve_fast_convex_split`, `solve_dual_decomposition`):
//!    - Bracketed KKT marginal-price equalization for disjoint 1–3 hop paths (`< 0.5 ms`).
//!    - Projected Frank-Wolfe over the path simplex (handles shared pools & multi-hop!).
//!    - Dual Decomposition (Diamandis et al. 2023) with closed-form constant-product pool
//!      arbitrage oracles.

use alloy_primitives::U256;
use bumpalo::collections::Vec as BumpVec;
use clarabel::algebra::CscMatrix;
use clarabel::solver::{DefaultSettings, DefaultSolver, IPSolver, SolverStatus, SupportedConeT};
use hpm_domain::Chain;
use hpm_pool_state::{
    BalancerFlavor, ClmmFlavor, CurveStableFlavor, HookPolicy, PoolFlags, PoolId, PoolKindTag,
    PoolSnapshot, ShiftedFlavor, SolidlyCurveKind, TokenId, UniV2Flavor, VaultPauseState,
    WrapperMode,
};
use hpm_protocols::math::clmm::{MAX_SQRT_RATIO, MIN_SQRT_RATIO};
use hpm_protocols::math::curve_ng::compute_d_with_precision;
use hpm_protocols::math::fixed::mul_div_down;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::math::{
    CURVE_FEE_DENOM, WAD, clmm_hydrated_max_in, clmm_sqrt_ratio_at_tick, curve_ramped_a,
};
use crate::num::{
    f64_fraction_to_weight, f64_to_u128_floor, pow10_f64, u64_to_f64, u128_to_f64, u256_to_f64,
};
use crate::replay::{
    PoolStateOverlay, PreparedHopQuoteCache, SnapshotView, apply_slippage_floor,
    replay_weighted_split_at_guaranteed_inputs_with_cache,
};
use crate::subgraph::{
    CandidatePath, CandidateSubgraph, MAX_CANDIDATE_PATHS, MAX_CANDIDATE_POOLS, PathHop,
    RoutingScratchpad,
};
use crate::types::{ConvexBackendUsed, SolveBudget, SwapDirection};

/// Weight quantization denominator (`1_000_000_000` = parts per billion) converting Stage-2
/// continuous simplex fractions into exact integer split weights for Stage 4.
pub const SPLIT_WEIGHT_SCALE: u64 = 1_000_000_000;

/// Stage-2 candidate continuous split recommendation (quantized to integer weights before Stage 4).
#[derive(Clone, Debug, PartialEq)]
pub struct ContinuousSplitCandidate {
    /// Which Stage-2 solver produced this split recommendation.
    pub backend: ConvexBackendUsed,
    /// Candidate paths assigned non-zero flow.
    pub paths: SmallVec<[CandidatePath; 8]>,
    /// Non-negative integer split weights (`0..=SPLIT_WEIGHT_SCALE`) summing to `> 0`.
    pub weights: SmallVec<[u64; 8]>,
    /// Solver iteration count for telemetry.
    pub iterations: u32,
    /// Continuous relaxation objective estimate in output-token units (diagnostics ONLY).
    pub relaxed_objective_out: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SocpDirection {
    Bidirectional,
    ZeroForOneOnly,
    OneForZeroOnly,
}

/// Per-pool continuous convex trade-set specification (`SPEC-06 §5.2`).
#[derive(Clone, Debug)]
enum PoolConeSpec {
    /// Exact rotated `SecondOrderConeT(3)` for `(r0 + gamma0*d0 - l0)(r1 + gamma1*d1 - l1) >= r0*r1`
    /// with real output caps `l0 <= 0.9999 * cap_out0`, `l1 <= 0.9999 * cap_out1`.
    /// Covers `UniV2`, `AeroV2(Volatile)`, and `ShiftedCp` (`r_k = real_r_k + virtual_r_k`).
    /// Compacts to 2 variables when candidate paths traverse only one direction of the pool.
    ConstantProductSocp {
        r0: f64,
        r1: f64,
        cap_out0: f64,
        cap_out1: f64,
        gamma0: f64,
        gamma1: f64,
        direction: SocpDirection,
    },
    /// Exact `PowerConeT(w0)` (2-token) or `GenPowerConeT(weights, 1)` (up to 8-token) for `prod R'_k^w_k >= k`.
    /// Compacts to 2 variables when a 2-token weighted pool is traversed in only one direction.
    WeightedPowerCone {
        reserves: SmallVec<[f64; 8]>,
        weights: SmallVec<[f64; 8]>,
        gamma: f64,
        direction: SocpDirection,
    },
    /// Directed concave piecewise-linear hypograph cuts (`out <= slope * in + intercept`) bounded
    /// strictly by exact hydrated capacity `max_in` across all non-SOCP/non-Weighted curve families.
    DirectedHypograph { edges: SmallVec<[HypographEdge; 1]> },
}

/// Single directed concave hypograph edge `slot_in -> slot_out` inside a pool.
#[derive(Clone, Debug)]
struct HypographEdge {
    slot_in: usize,
    slot_out: usize,
    max_in: f64,
    max_out: f64,
    /// Supporting tangent/upper-envelope cuts `(slope_out_per_in, intercept_out)`.
    cuts: SmallVec<[(f64, f64); 10]>,
}

/// Active directed `(token_in, token_out)` pairs tracked per candidate pool.
type ActivePoolDirections =
    SmallVec<[(PoolId, SmallVec<[(TokenId, TokenId); 4]>); MAX_CANDIDATE_POOLS]>;

/// Constant-product / shifted-CP pool entry for closed-form Dual Decomposition arbitrage oracles.
#[derive(Clone, Copy, Debug)]
struct CpOracle {
    pid: PoolId,
    l0: usize,
    l1: usize,
    r0: f64,
    r1: f64,
    cap_out0: f64,
    cap_out1: f64,
    gamma0: f64,
    gamma1: f64,
}

/// Directed continuous flow edge extracted from Clarabel's primal solution.
type DecomposedEdgeFlow = (PoolId, TokenId, TokenId, f64, f64);

/// Single original constant-product hop stored inside a Möbius-contracted series chain.
#[derive(Clone, Copy, Debug)]
struct ContractedCpHop {
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    r_in: f64,
    r_out: f64,
    gamma: f64,
}

/// Complete pool descriptor used to build the sparse `clarabel` CSC conic program.
#[derive(Clone, Debug)]
struct ConicPoolModel {
    pool_id: PoolId,
    /// Local token indices inside the subgraph's compact token list `0..num_local_tokens` (up to 8 coins).
    local_tokens: SmallVec<[usize; 8]>,
    /// Corresponding global `TokenId`s (up to 8 coins).
    token_ids: SmallVec<[TokenId; 8]>,
    /// Column offset for `delta_{i,0}` (`lambda_{i,k}` is at `col_offset + n_i + k`).
    col_offset: usize,
    /// Exact convex cone / hypograph representation.
    cone: PoolConeSpec,
    /// Original hops when this model was formed by exact Möbius contraction of degree-2 CP chains.
    series_hops: SmallVec<[ContractedCpHop; 4]>,
}

impl ConicPoolModel {
    fn aggregate_var_count(&self) -> usize {
        self.local_tokens.len().saturating_mul(2)
    }

    fn var_count(&self) -> usize {
        match &self.cone {
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::ZeroForOneOnly | SocpDirection::OneForZeroOnly,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::ZeroForOneOnly | SocpDirection::OneForZeroOnly,
                ..
            } => 2,
            PoolConeSpec::DirectedHypograph { edges } if edges.len() == 1 => 2,
            PoolConeSpec::DirectedHypograph { edges } => self
                .aggregate_var_count()
                .saturating_add(edges.len().saturating_mul(2)),
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::Bidirectional,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::Bidirectional,
                ..
            } => self.aggregate_var_count(),
        }
    }

    fn direction_cols(&self, edge_index: usize) -> (usize, usize) {
        if let PoolConeSpec::DirectedHypograph { edges } = &self.cone
            && edges.len() == 1
        {
            return (self.col_offset, self.col_offset.saturating_add(1));
        }
        let input = self
            .col_offset
            .saturating_add(self.aggregate_var_count())
            .saturating_add(edge_index.saturating_mul(2));
        (input, input.saturating_add(1))
    }
}

/// Sparse matrix builder accumulating `(col, row, val)` triplets inside a `bumpalo` arena and
/// emitting a valid column-major [`CscMatrix<f64>`] via O(Z) column counting + stable scatter
/// (skipping sorting on columns whose rows are already monotonic).
struct ArenaCscBuilder<'a> {
    m: usize,
    n: usize,
    arena: &'a bumpalo::Bump,
    triplets: BumpVec<'a, (usize, usize, f64)>,
}

impl<'a> ArenaCscBuilder<'a> {
    fn new(m: usize, n: usize, arena: &'a bumpalo::Bump) -> Self {
        Self {
            m,
            n,
            arena,
            triplets: BumpVec::with_capacity_in(m.saturating_mul(4), arena),
        }
    }

    #[inline]
    fn push(&mut self, row: usize, col: usize, val: f64) {
        if val.abs() > 1e-18 && val.is_finite() {
            self.triplets.push((col, row, val));
        }
    }

    fn finish(self) -> CscMatrix<f64> {
        let mut col_counts: BumpVec<'a, usize> =
            BumpVec::from_iter_in(core::iter::repeat_n(0usize, self.n), self.arena);
        for &(col, _, _) in &self.triplets {
            if let Some(count) = col_counts.get_mut(col) {
                *count = count.saturating_add(1);
            }
        }

        let mut col_starts: BumpVec<'a, usize> =
            BumpVec::with_capacity_in(self.n.saturating_add(1), self.arena);
        let mut write_pos: BumpVec<'a, usize> = BumpVec::with_capacity_in(self.n, self.arena);
        let mut total = 0usize;
        col_starts.push(0);
        for &count in &col_counts {
            write_pos.push(total);
            total = total.saturating_add(count);
            col_starts.push(total);
        }

        let mut scattered: BumpVec<'a, (usize, f64)> =
            BumpVec::from_iter_in(core::iter::repeat_n((0usize, 0.0_f64), total), self.arena);
        for &(col, row, val) in &self.triplets {
            if let Some(pos) = write_pos.get_mut(col) {
                let idx = *pos;
                *pos = idx.saturating_add(1);
                if let Some(slot) = scattered.get_mut(idx) {
                    *slot = (row, val);
                }
            }
        }

        let mut colptr = Vec::with_capacity(self.n.saturating_add(1));
        let mut rowval = Vec::with_capacity(total);
        let mut nzval = Vec::with_capacity(total);
        colptr.push(0);

        for col in 0..self.n {
            let start = col_starts.get(col).copied().unwrap_or(0);
            let end = col_starts
                .get(col.saturating_add(1))
                .copied()
                .unwrap_or(start);
            if let Some(entries) = scattered.get_mut(start..end) {
                if entries.len() > 1
                    && !entries
                        .windows(2)
                        .all(|w| w.first().zip(w.get(1)).is_some_and(|(a, b)| a.0 <= b.0))
                {
                    entries.sort_by_key(|&(r, _)| r);
                }
                let mut i = 0usize;
                while let Some(&(r, v)) = entries.get(i) {
                    let mut acc = v;
                    i = i.saturating_add(1);
                    while let Some(&(r2, v2)) = entries.get(i) {
                        if r2 == r {
                            acc += v2;
                            i = i.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if acc.abs() > 1e-18 {
                        rowval.push(r);
                        nzval.push(acc);
                    }
                }
            }
            colptr.push(nzval.len());
        }

        CscMatrix::new(self.m, self.n, colptr, rowval, nzval)
    }
}

/// Solves the continuous multi-hop convex CFMM optimization problem using pure-Rust `clarabel 0.11.1`.
///
/// Uses exact `SecondOrderConeT`, `PowerConeT` / `GenPowerConeT`, and concave hypograph cuts.
/// Enforces dimensional unit separation: every pool `i` owns distinct `Delta_i` and `Lambda_i`
/// variables in native token units (conditioned by a single per-token scale `S_t`), connected by
/// exact per-token conservation `Psi_t = sum_i A_i * (Lambda_i - Delta_i)`.
///
/// `budget` bounds the interior-point iterations; only [`SolveBudget::WallClock`] also gives the
/// solver a time limit, so a [`SolveBudget::Iterations`] solve is reproducible.
///
/// # Errors
///
/// Returns [`RoutingError::ConicSolver`] if the conic problem fails to construct or converge.
pub fn solve_clarabel_conic(
    snapshot: &PoolSnapshot,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    budget: SolveBudget,
    scratch: &mut RoutingScratchpad,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let view = SnapshotView::base(snapshot);
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    solve_clarabel_conic_with_cache(view, subgraph, amount_in, budget, scratch, &mut hop_cache)
}

#[expect(
    clippy::too_many_lines,
    reason = "Stage-2 clarabel problem setup + flow decomposition keeps token interning local"
)]
pub(crate) fn solve_clarabel_conic_with_cache<'s>(
    view: SnapshotView<'s>,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    budget: SolveBudget,
    scratch: &mut RoutingScratchpad,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let snapshot = view.snapshot();
    if subgraph.pools.is_empty() || subgraph.paths.is_empty() || amount_in.is_zero() {
        return Err(RoutingError::ConicSolver(
            "empty candidate subgraph for conic solve".to_owned(),
        ));
    }

    let amount_in_f64 = u256_to_f64(amount_in);
    if !amount_in_f64.is_finite() || amount_in_f64 <= 0.0 {
        return Err(RoutingError::ConicSolver(
            "non-positive amount_in".to_owned(),
        ));
    }

    // 1. Collect compact local token set `0..num_local_tokens` across all candidate pools.
    let mut local_token_ids: SmallVec<[TokenId; 64]> = SmallVec::new();
    let src_local = intern_local_token(&mut local_token_ids, subgraph.src);
    let dst_local = intern_local_token(&mut local_token_ids, subgraph.dst);

    // Collect directed active edges per pool from candidate paths so hypograph models know
    // exactly which directions to sample.
    let mut active_dirs_per_pool: ActivePoolDirections = SmallVec::new();
    for &pid in &subgraph.pools {
        if let Some(toks) = snapshot.csr.tokens_for_pool(pid) {
            for &t in toks {
                let _ = intern_local_token(&mut local_token_ids, t);
            }
        }
        active_dirs_per_pool.push((pid, SmallVec::new()));
    }
    let pools_sorted = active_dirs_per_pool
        .windows(2)
        .all(|w| w.first().zip(w.get(1)).is_some_and(|(a, b)| a.0 <= b.0));
    for path in &subgraph.paths {
        for hop in &path.hops {
            let slot_idx = if pools_sorted {
                active_dirs_per_pool
                    .binary_search_by_key(&hop.pool_id, |(pid, _)| *pid)
                    .ok()
            } else {
                active_dirs_per_pool
                    .iter()
                    .position(|(pid, _)| *pid == hop.pool_id)
            };
            if let Some(idx) = slot_idx
                && let Some((_, dirs)) = active_dirs_per_pool.get_mut(idx)
                && !dirs.contains(&(hop.token_in, hop.token_out))
            {
                dirs.push((hop.token_in, hop.token_out));
            }
        }
    }

    let num_tokens = local_token_ids.len();
    let token_scales = compute_token_scales(
        view,
        &local_token_ids,
        &subgraph.pools,
        src_local,
        amount_in_f64,
    );

    // 2. Build exact per-pool convex cone / hypograph models, then apply exact Möbius series
    //    contraction across degree-2 intermediate tokens before assigning column offsets.
    let mut models: SmallVec<[ConicPoolModel; MAX_CANDIDATE_POOLS]> = SmallVec::new();
    for &(pid, ref active_dirs) in &active_dirs_per_pool {
        if let Some(model) = build_pool_cone_model(
            view,
            pid,
            &local_token_ids,
            active_dirs,
            &token_scales,
            0,
            hop_cache,
        ) {
            models.push(model);
        }
    }
    if models.is_empty() {
        return Err(RoutingError::ConicSolver(
            "no valid convex pool models constructed".to_owned(),
        ));
    }

    let (compact_scales, compact_num_tokens, compact_src, compact_dst) =
        contract_series_cp_chains(&mut models, &token_scales, num_tokens, src_local, dst_local);

    // 2a. Exact 1D / Single-Hub-Star Component KKT fast path BEFORE Bellman-Ford pruning or
    //     Clarabel CSC matrix assembly: assigns column offsets once, extracts `G \ {src, dst}`
    //     components once, and solves exact `Direct + SingleHubStar` graphs directly in `O(K)`.
    let mut full_next_col = 0usize;
    for model in &mut models {
        model.col_offset = full_next_col;
        full_next_col = full_next_col
            .checked_add(model.var_count())
            .ok_or(RoutingError::MathOverflow)?;
    }
    let full_total_vars = full_next_col
        .checked_add(2)
        .ok_or(RoutingError::MathOverflow)?;

    let mut pre_extracted_components: SmallVec<[KktComponent; 32]> = SmallVec::new();
    let direct_kkt_solved = if compact_num_tokens == 2 {
        solve_1d_kkt_conic(
            &models,
            &compact_scales,
            compact_src,
            compact_dst,
            full_total_vars,
            amount_in_f64,
        )
    } else if (3..=64).contains(&compact_num_tokens) {
        let (components, all_supported) =
            extract_kkt_components(&models, compact_num_tokens, compact_src, compact_dst);
        let solved = if all_supported && !components.is_empty() {
            solve_component_1d_kkt_conic_from_extracted(
                &components,
                &compact_scales,
                compact_src,
                compact_dst,
                full_total_vars,
                amount_in_f64,
            )
        } else {
            None
        };
        if solved.is_none() {
            pre_extracted_components = components;
        }
        solved
    } else {
        None
    };

    let (used_len, used_scales, used_dst, solution_x, total_iters, obj_out_scaled) =
        if let Some((sol_x, iters, obj_s)) = direct_kkt_solved {
            (
                models.len(),
                compact_scales,
                compact_dst,
                sol_x,
                iters,
                obj_s,
            )
        } else {
            // 2b. Exact convex KKT dual-potential edge elimination (reusing already-extracted
            //     `pre_extracted_components` with ZERO duplicate extraction):
            // Any model whose maximum spot-rate path `max_from_src[u] * spot(e) * max_to_dst[v]`
            // is strictly below the sup-convolution KKT lower bound `lambda_direct_lb` is
            // mathematically provably zero (`x_e* == 0`) at the global conic optimum. Partition
            // surviving models stably to `models[..active_len]` with ZERO clones so full unpruned
            // fallback remains available if any numerical check or KKT certificate ever fails.
            let kkt_prune = prune_kkt_dominated_models_with_components(
                &mut models,
                &pre_extracted_components,
                compact_num_tokens,
                compact_src,
                compact_dst,
                amount_in_f64,
            );

            let pruned_setup = if kkt_prune.active_len < models.len()
                && kkt_prune.active_len > 0
                && let Some(active_slice) = models.get_mut(..kkt_prune.active_len)
            {
                let mut saved: SmallVec<[SmallVec<[usize; 8]>; MAX_CANDIDATE_POOLS]> =
                    SmallVec::with_capacity(kkt_prune.active_len);
                for m in active_slice.iter() {
                    saved.push(SmallVec::from_slice(&m.local_tokens));
                }
                let (p_scales, p_num, p_src, p_dst) = compact_model_tokens(
                    active_slice,
                    &compact_scales,
                    compact_num_tokens,
                    compact_src,
                    compact_dst,
                );
                Some((kkt_prune.active_len, p_scales, p_num, p_src, p_dst, saved))
            } else {
                None
            };

            // 3. Solve pruned slice (trying exact component KKT again because pruning may have
            //    disconnected dominated multi-hub bridges into pure stars, else Clarabel) and
            //    verify the KKT optimality certificate; fall back to full unpruned Clarabel on
            //    any failure or borderline margin.
            let solve_slice = |slice: &mut [ConicPoolModel],
                               scales: &[f64],
                               n_toks: usize,
                               s_tok: usize,
                               d_tok: usize,
                               try_component_kkt: bool,
                               scratch_pad: &mut RoutingScratchpad|
             -> Result<(Vec<f64>, u32, f64), RoutingError> {
                let mut next_col = 0usize;
                for model in slice.iter_mut() {
                    model.col_offset = next_col;
                    next_col = next_col
                        .checked_add(model.var_count())
                        .ok_or(RoutingError::MathOverflow)?;
                }
                let psi_col_offset = next_col;
                let total_vars = psi_col_offset
                    .checked_add(2)
                    .ok_or(RoutingError::MathOverflow)?;

                if try_component_kkt
                    && let Some(comp_res) = solve_component_1d_kkt_conic(
                        slice,
                        scales,
                        n_toks,
                        s_tok,
                        d_tok,
                        total_vars,
                        amount_in_f64,
                    )
                {
                    return Ok(comp_res);
                }

                solve_conic_instance(
                    slice,
                    scales,
                    n_toks,
                    s_tok,
                    d_tok,
                    psi_col_offset,
                    total_vars,
                    budget,
                    scratch_pad,
                )
            };

            if let Some((
                active_len,
                active_scales,
                active_num_tokens,
                active_src,
                active_dst,
                saved,
            )) = pruned_setup
            {
                let pruned_res = solve_slice(
                    models.get_mut(..active_len).unwrap_or(&mut []),
                    &active_scales,
                    active_num_tokens,
                    active_src,
                    active_dst,
                    true,
                    scratch,
                );
                let dst_scale_pruned = active_scales.get(active_dst).copied().unwrap_or(1.0);
                let cert_ok = pruned_res.as_ref().is_ok_and(|(sol_x, _, obj_s)| {
                    let obj_native = (*obj_s).max(0.0) * dst_scale_pruned;
                    obj_native >= kkt_prune.direct_1d_out * (1.0 - 1e-4)
                        && verify_kkt_pruning_certificate(
                            models.get(..active_len).unwrap_or(&[]),
                            sol_x,
                            &active_scales,
                            active_src,
                            active_dst,
                            kkt_prune.max_pruned_path_rate,
                            kkt_prune.lambda_direct_lb,
                        )
                });
                if let Ok((sol_x, iters, obj_s)) = pruned_res
                    && cert_ok
                {
                    (active_len, active_scales, active_dst, sol_x, iters, obj_s)
                } else {
                    for (m, orig) in models.iter_mut().take(active_len).zip(saved.iter()) {
                        m.local_tokens.clear();
                        m.local_tokens.extend_from_slice(orig);
                    }
                    let (sol_x, iters, obj_s) = solve_slice(
                        &mut models,
                        &compact_scales,
                        compact_num_tokens,
                        compact_src,
                        compact_dst,
                        false,
                        scratch,
                    )?;
                    (
                        models.len(),
                        compact_scales,
                        compact_dst,
                        sol_x,
                        iters,
                        obj_s,
                    )
                }
            } else {
                let (sol_x, iters, obj_s) = solve_slice(
                    &mut models,
                    &compact_scales,
                    compact_num_tokens,
                    compact_src,
                    compact_dst,
                    false,
                    scratch,
                )?;
                (
                    models.len(),
                    compact_scales,
                    compact_dst,
                    sol_x,
                    iters,
                    obj_s,
                )
            }
        };

    // 4. Extract per-pool native-unit flows and decompose into candidate paths!
    let dst_scale = used_scales.get(used_dst).copied().unwrap_or(1.0);
    let relaxed_out = obj_out_scaled.max(0.0) * dst_scale;

    let decomposed = decompose_pool_flows_to_paths(
        models.get(..used_len).unwrap_or(&[]),
        &solution_x,
        &used_scales,
        subgraph,
        amount_in_f64,
    );

    if decomposed.is_empty() {
        return Err(RoutingError::ConicSolver(
            "clarabel produced zero positive flow along candidate paths".to_owned(),
        ));
    }

    let mut out_paths: SmallVec<[CandidatePath; 8]> = SmallVec::new();
    let mut out_weights: SmallVec<[u64; 8]> = SmallVec::new();
    let total_flow: f64 = decomposed.iter().map(|(_, f)| *f).sum();
    if total_flow <= 0.0 || !total_flow.is_finite() {
        return Err(RoutingError::ConicSolver(
            "decomposed conic flow sum is non-positive".to_owned(),
        ));
    }

    for (path, flow) in decomposed.into_iter().take(8) {
        let weight = f64_fraction_to_weight(flow / total_flow, SPLIT_WEIGHT_SCALE);
        if weight > 0 {
            out_paths.push(path);
            out_weights.push(weight);
        }
    }
    if out_paths.is_empty() {
        return Err(RoutingError::ConicSolver(
            "all decomposed conic split weights rounded to zero".to_owned(),
        ));
    }

    Ok(ContinuousSplitCandidate {
        backend: ConvexBackendUsed::ClarabelConic,
        paths: out_paths,
        weights: out_weights,
        iterations: total_iters,
        relaxed_objective_out: relaxed_out,
    })
}

/// Executes the `clarabel 0.11.1` CSC conic interior-point solver on the assembled pool models.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal CSC conic matrix assembly keeps sequential row offsets in lockstep with cones"
)]
fn solve_conic_instance(
    models: &[ConicPoolModel],
    token_scales: &[f64],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
    psi_col_offset: usize,
    total_vars: usize,
    budget: SolveBudget,
    scratch: &mut RoutingScratchpad,
) -> Result<(Vec<f64>, u32, f64), RoutingError> {
    // Count rows and build cone list deterministically.
    let mut b_vec: Vec<f64> = Vec::new();

    // Pre-count rows so ArenaCscBuilder knows exact `m`.
    let psi_src_col = psi_col_offset;
    let psi_dst_col = psi_col_offset.saturating_add(1);
    let mut pool_var_count = 0usize;
    let mut upper_bound_count = 0usize;
    let mut hypograph_cut_count = 0usize;
    let mut conic_extra_rows = 0usize;
    let mut direction_sum_rows = 0usize;
    let mut nonlinear_cone_count = 0usize;

    for model in models {
        let n_i = model.local_tokens.len();
        pool_var_count = pool_var_count.saturating_add(model.var_count());
        match &model.cone {
            PoolConeSpec::ConstantProductSocp {
                r0,
                r1,
                cap_out0,
                cap_out1,
                direction,
                ..
            } => {
                // Standard SOCP `s0 >= sqrt(s1^2 + 4)` strictly enforces `l_k < r_k / s_k`;
                // only add explicit C4 upper bounds when `cap_out < r` (e.g. shifted-CP real cap).
                let ub = match direction {
                    SocpDirection::Bidirectional => {
                        usize::from(*cap_out0 < *r0).saturating_add(usize::from(*cap_out1 < *r1))
                    }
                    SocpDirection::ZeroForOneOnly => usize::from(*cap_out1 < *r1),
                    SocpDirection::OneForZeroOnly => usize::from(*cap_out0 < *r0),
                };
                upper_bound_count = upper_bound_count.saturating_add(ub);
                conic_extra_rows = conic_extra_rows.saturating_add(3);
                nonlinear_cone_count = nonlinear_cone_count.saturating_add(1);
            }
            PoolConeSpec::WeightedPowerCone {
                reserves,
                direction,
                ..
            } => {
                let ub = match direction {
                    SocpDirection::Bidirectional => reserves.len(),
                    SocpDirection::ZeroForOneOnly | SocpDirection::OneForZeroOnly => 1,
                };
                upper_bound_count = upper_bound_count.saturating_add(ub);
                conic_extra_rows =
                    conic_extra_rows.saturating_add(reserves.len().saturating_add(1));
                nonlinear_cone_count = nonlinear_cone_count.saturating_add(1);
            }
            PoolConeSpec::DirectedHypograph { edges } => {
                if edges.len() > 1 {
                    direction_sum_rows = direction_sum_rows.saturating_add(n_i.saturating_mul(2));
                    upper_bound_count = upper_bound_count.saturating_add(n_i.saturating_mul(2));
                }
                upper_bound_count = upper_bound_count.saturating_add(edges.len().saturating_mul(2));
                for edge in edges {
                    hypograph_cut_count = hypograph_cut_count.saturating_add(edge.cuts.len());
                }
            }
        }
    }

    let zero_cone_rows = num_tokens.saturating_add(direction_sum_rows);
    let nonneg_rows = 2usize // src budget + dst nonneg
        .saturating_add(pool_var_count)
        .saturating_add(upper_bound_count)
        .saturating_add(hypograph_cut_count);
    let total_rows = zero_cone_rows
        .saturating_add(nonneg_rows)
        .saturating_add(conic_extra_rows);
    let mut cones: Vec<SupportedConeT<f64>> =
        Vec::with_capacity(nonlinear_cone_count.saturating_add(2));

    scratch.reset();
    let mut a_builder = ArenaCscBuilder::new(total_rows, total_vars, scratch.bump());
    b_vec.reserve(total_rows);
    let mut row = 0usize;

    // --- Block A: Per-token flow conservation (ZeroConeT) in single O(num_tokens + P) pass ---
    // Src/Dst: Psi_t - sum Lambda_{i,k} + sum Delta_{i,k} = 0
    // Intermediate tokens: sum Delta_{i,k} - sum Lambda_{i,k} = 0 (no Psi_t var needed!)
    let block_a_start = row;
    a_builder.push(block_a_start.saturating_add(src_local), psi_src_col, 1.0);
    a_builder.push(block_a_start.saturating_add(dst_local), psi_dst_col, 1.0);
    b_vec.resize(b_vec.len().saturating_add(num_tokens), 0.0);
    for model in models {
        match &model.cone {
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::ZeroForOneOnly,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::ZeroForOneOnly,
                ..
            } => {
                if let (Some(&lt0), Some(&lt1)) =
                    (model.local_tokens.first(), model.local_tokens.get(1))
                {
                    a_builder.push(block_a_start.saturating_add(lt0), model.col_offset, 1.0);
                    a_builder.push(
                        block_a_start.saturating_add(lt1),
                        model.col_offset.saturating_add(1),
                        -1.0,
                    );
                }
            }
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::OneForZeroOnly,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::OneForZeroOnly,
                ..
            } => {
                if let (Some(&lt0), Some(&lt1)) =
                    (model.local_tokens.first(), model.local_tokens.get(1))
                {
                    a_builder.push(block_a_start.saturating_add(lt1), model.col_offset, 1.0);
                    a_builder.push(
                        block_a_start.saturating_add(lt0),
                        model.col_offset.saturating_add(1),
                        -1.0,
                    );
                }
            }
            PoolConeSpec::DirectedHypograph { edges } if edges.len() == 1 => {
                if let Some(edge) = edges.first()
                    && let (Some(&lt_in), Some(&lt_out)) = (
                        model.local_tokens.get(edge.slot_in),
                        model.local_tokens.get(edge.slot_out),
                    )
                {
                    a_builder.push(block_a_start.saturating_add(lt_in), model.col_offset, 1.0);
                    a_builder.push(
                        block_a_start.saturating_add(lt_out),
                        model.col_offset.saturating_add(1),
                        -1.0,
                    );
                }
            }
            _ => {
                let n_i = model.local_tokens.len();
                for (k, &lt) in model.local_tokens.iter().enumerate() {
                    let r = block_a_start.saturating_add(lt);
                    a_builder.push(r, model.col_offset.saturating_add(k), 1.0);
                    a_builder.push(
                        r,
                        model.col_offset.saturating_add(n_i).saturating_add(k),
                        -1.0,
                    );
                }
            }
        }
    }
    row = row.saturating_add(num_tokens);

    // --- Block B: Multi-direction hypograph aggregation (ZeroConeT) ---
    for model in models {
        if let PoolConeSpec::DirectedHypograph { edges } = &model.cone
            && edges.len() > 1
        {
            let n_i = model.local_tokens.len();
            for k in 0..n_i {
                let out_row = row.saturating_add(1);
                a_builder.push(row, model.col_offset.saturating_add(k), 1.0);
                a_builder.push(
                    out_row,
                    model.col_offset.saturating_add(n_i).saturating_add(k),
                    1.0,
                );
                for (idx, edge) in edges.iter().enumerate() {
                    let (col_in, col_out) = model.direction_cols(idx);
                    if edge.slot_in == k {
                        a_builder.push(row, col_in, -1.0);
                    }
                    if edge.slot_out == k {
                        a_builder.push(out_row, col_out, -1.0);
                    }
                }
                b_vec.extend_from_slice(&[0.0, 0.0]);
                row = row.saturating_add(2);
            }
        }
    }
    if zero_cone_rows > 0 {
        cones.push(SupportedConeT::ZeroConeT(zero_cone_rows));
    }

    // --- Block C: NonnegativeConeT (budget, bounds, concave hypograph cuts) ---
    // C1: Source budget: -Psi_src <= 1.0  (since S_src == amount_in_f64 -> scaled budget == 1.0!)
    a_builder.push(row, psi_src_col, -1.0);
    b_vec.push(1.0);
    row = row.saturating_add(1);

    // C2: Terminal output nonnegativity: Psi_dst >= 0  <=>  -Psi_dst <= 0
    a_builder.push(row, psi_dst_col, -1.0);
    b_vec.push(0.0);
    row = row.saturating_add(1);

    // C3: All Delta_{i,k} >= 0 and Lambda_{i,k} >= 0
    for model in models {
        for offset in 0..model.var_count() {
            a_builder.push(row, model.col_offset.saturating_add(offset), -1.0);
            b_vec.push(0.0);
            row = row.saturating_add(1);
        }
    }

    // C4: Upper capacity bounds per pool (reserves / hydrated tick-window caps / vault caps)
    for model in models {
        let n_i = model.local_tokens.len();
        match &model.cone {
            PoolConeSpec::ConstantProductSocp {
                r0,
                r1,
                cap_out0,
                cap_out1,
                direction,
                ..
            } => {
                let s0 = conic_token_scale(model, token_scales, 0);
                let s1 = conic_token_scale(model, token_scales, 1);
                match direction {
                    SocpDirection::Bidirectional => {
                        if *cap_out0 < *r0 {
                            a_builder.push(row, model.col_offset.saturating_add(n_i), 1.0);
                            b_vec.push((0.9999 * cap_out0) / s0);
                            row = row.saturating_add(1);
                        }
                        if *cap_out1 < *r1 {
                            a_builder.push(
                                row,
                                model.col_offset.saturating_add(n_i).saturating_add(1),
                                1.0,
                            );
                            b_vec.push((0.9999 * cap_out1) / s1);
                            row = row.saturating_add(1);
                        }
                    }
                    SocpDirection::ZeroForOneOnly => {
                        if *cap_out1 < *r1 {
                            a_builder.push(row, model.col_offset.saturating_add(1), 1.0);
                            b_vec.push((0.9999 * cap_out1) / s1);
                            row = row.saturating_add(1);
                        }
                    }
                    SocpDirection::OneForZeroOnly => {
                        if *cap_out0 < *r0 {
                            a_builder.push(row, model.col_offset.saturating_add(1), 1.0);
                            b_vec.push((0.9999 * cap_out0) / s0);
                            row = row.saturating_add(1);
                        }
                    }
                }
            }
            PoolConeSpec::WeightedPowerCone {
                reserves,
                direction,
                ..
            } => match direction {
                SocpDirection::Bidirectional => {
                    for (k, &res) in reserves.iter().enumerate() {
                        let sk = conic_token_scale(model, token_scales, k);
                        a_builder.push(
                            row,
                            model.col_offset.saturating_add(n_i).saturating_add(k),
                            1.0,
                        );
                        b_vec.push((0.999 * res) / sk);
                        row = row.saturating_add(1);
                    }
                }
                SocpDirection::ZeroForOneOnly => {
                    let s1 = conic_token_scale(model, token_scales, 1);
                    let r1 = reserves.get(1).copied().unwrap_or(0.0);
                    a_builder.push(row, model.col_offset.saturating_add(1), 1.0);
                    b_vec.push((0.999 * r1) / s1);
                    row = row.saturating_add(1);
                }
                SocpDirection::OneForZeroOnly => {
                    let s0 = conic_token_scale(model, token_scales, 0);
                    let r0 = reserves.first().copied().unwrap_or(0.0);
                    a_builder.push(row, model.col_offset.saturating_add(1), 1.0);
                    b_vec.push((0.999 * r0) / s0);
                    row = row.saturating_add(1);
                }
            },
            PoolConeSpec::DirectedHypograph { edges } if edges.len() == 1 => {}
            PoolConeSpec::DirectedHypograph { edges } => {
                for k in 0..n_i {
                    let sk = model
                        .local_tokens
                        .get(k)
                        .and_then(|&lt| token_scales.get(lt).copied())
                        .unwrap_or(1.0)
                        .max(1e-18);
                    let max_in_raw = edges
                        .iter()
                        .filter(|e| e.slot_in == k)
                        .map(|e| e.max_in)
                        .fold(0.0_f64, f64::max);
                    let max_out_raw = edges
                        .iter()
                        .filter(|e| e.slot_out == k)
                        .map(|e| e.max_out)
                        .fold(0.0_f64, f64::max);

                    a_builder.push(row, model.col_offset.saturating_add(k), 1.0);
                    b_vec.push(max_in_raw / sk);
                    row = row.saturating_add(1);

                    a_builder.push(
                        row,
                        model.col_offset.saturating_add(n_i).saturating_add(k),
                        1.0,
                    );
                    b_vec.push(max_out_raw / sk);
                    row = row.saturating_add(1);
                }
            }
        }
    }

    // C5: Per-direction capacity and concave hypograph cuts.
    // Lambda_dir * S_out <= slope * (Delta_dir * S_in) + intercept
    for model in models {
        if let PoolConeSpec::DirectedHypograph { edges } = &model.cone {
            for (idx, edge) in edges.iter().enumerate() {
                let s_in = conic_token_scale(model, token_scales, edge.slot_in);
                let s_out = conic_token_scale(model, token_scales, edge.slot_out);
                let (col_in, col_out) = model.direction_cols(idx);
                a_builder.push(row, col_in, 1.0);
                b_vec.push(edge.max_in / s_in);
                row = row.saturating_add(1);
                a_builder.push(row, col_out, 1.0);
                b_vec.push(edge.max_out / s_out);
                row = row.saturating_add(1);
                for &(slope, intercept) in &edge.cuts {
                    let scaled_slope = slope * (s_in / s_out);
                    let scaled_intercept = intercept / s_out;
                    a_builder.push(row, col_out, 1.0);
                    a_builder.push(row, col_in, -scaled_slope);
                    b_vec.push(scaled_intercept.max(0.0));
                    row = row.saturating_add(1);
                }
            }
        }
    }
    if nonneg_rows > 0 {
        cones.push(SupportedConeT::NonnegativeConeT(nonneg_rows));
    }

    // --- Block D: Exact Nonlinear CFMM Cones (SecondOrderConeT & PowerConeT/GenPowerConeT) ---
    for model in models {
        let n_i = model.local_tokens.len();
        match &model.cone {
            PoolConeSpec::ConstantProductSocp {
                r0,
                r1,
                gamma0,
                gamma1,
                direction,
                ..
            } => {
                let s0 = model
                    .local_tokens
                    .first()
                    .and_then(|&lt| token_scales.get(lt).copied())
                    .unwrap_or(1.0);
                let s1 = model
                    .local_tokens
                    .get(1)
                    .and_then(|&lt| token_scales.get(lt).copied())
                    .unwrap_or(1.0);
                let a0 = (gamma0 * s0) / r0.max(1e-18);
                let b0 = s0 / r0.max(1e-18);
                let a1 = (gamma1 * s1) / r1.max(1e-18);
                let b1 = s1 / r1.max(1e-18);

                match direction {
                    SocpDirection::Bidirectional => {
                        let d0 = model.col_offset;
                        let d1 = model.col_offset.saturating_add(1);
                        let l0 = model.col_offset.saturating_add(n_i);
                        let l1 = model.col_offset.saturating_add(n_i).saturating_add(1);

                        // Row 0: s0 = R'_0 + R'_1 = 2 + a0*d0 - b0*l0 + a1*d1 - b1*l1
                        a_builder.push(row, d0, -a0);
                        a_builder.push(row, l0, b0);
                        a_builder.push(row, d1, -a1);
                        a_builder.push(row, l1, b1);
                        b_vec.push(2.0);
                        row = row.saturating_add(1);

                        // Row 1: s1 = R'_0 - R'_1 = 0 + a0*d0 - b0*l0 - a1*d1 + b1*l1
                        a_builder.push(row, d0, -a0);
                        a_builder.push(row, l0, b0);
                        a_builder.push(row, d1, a1);
                        a_builder.push(row, l1, -b1);
                        b_vec.push(0.0);
                        row = row.saturating_add(1);
                    }
                    SocpDirection::ZeroForOneOnly => {
                        let d0 = model.col_offset;
                        let l1 = model.col_offset.saturating_add(1);

                        // Row 0: s0 = R'_0 + R'_1 = 2 + a0*d0 - b1*l1
                        a_builder.push(row, d0, -a0);
                        a_builder.push(row, l1, b1);
                        b_vec.push(2.0);
                        row = row.saturating_add(1);

                        // Row 1: s1 = R'_0 - R'_1 = a0*d0 + b1*l1
                        a_builder.push(row, d0, -a0);
                        a_builder.push(row, l1, -b1);
                        b_vec.push(0.0);
                        row = row.saturating_add(1);
                    }
                    SocpDirection::OneForZeroOnly => {
                        let d1 = model.col_offset;
                        let l0 = model.col_offset.saturating_add(1);

                        // Row 0: s0 = R'_0 + R'_1 = 2 - b0*l0 + a1*d1
                        a_builder.push(row, l0, b0);
                        a_builder.push(row, d1, -a1);
                        b_vec.push(2.0);
                        row = row.saturating_add(1);

                        // Row 1: s1 = R'_0 - R'_1 = -b0*l0 - a1*d1
                        a_builder.push(row, l0, b0);
                        a_builder.push(row, d1, a1);
                        b_vec.push(0.0);
                        row = row.saturating_add(1);
                    }
                }

                // Row 2: s2 = 2.0 (constant 2*sqrt(1 * 1))
                b_vec.push(2.0);
                row = row.saturating_add(1);

                cones.push(SupportedConeT::SecondOrderConeT(3));
            }
            PoolConeSpec::WeightedPowerCone {
                reserves,
                weights,
                gamma,
                direction,
            } => {
                match direction {
                    SocpDirection::ZeroForOneOnly => {
                        let s0 = conic_token_scale(model, token_scales, 0);
                        let s1 = conic_token_scale(model, token_scales, 1);
                        let r0 = reserves.first().copied().unwrap_or(1.0).max(1e-18);
                        let r1 = reserves.get(1).copied().unwrap_or(1.0).max(1e-18);
                        let a0 = (gamma * s0) / r0;
                        let b1 = s1 / r1;
                        a_builder.push(row, model.col_offset, -a0);
                        b_vec.push(1.0);
                        row = row.saturating_add(1);
                        a_builder.push(row, model.col_offset.saturating_add(1), b1);
                        b_vec.push(1.0);
                        row = row.saturating_add(1);
                    }
                    SocpDirection::OneForZeroOnly => {
                        let s0 = conic_token_scale(model, token_scales, 0);
                        let s1 = conic_token_scale(model, token_scales, 1);
                        let r0 = reserves.first().copied().unwrap_or(1.0).max(1e-18);
                        let r1 = reserves.get(1).copied().unwrap_or(1.0).max(1e-18);
                        let b0 = s0 / r0;
                        let a1 = (gamma * s1) / r1;
                        a_builder.push(row, model.col_offset.saturating_add(1), b0);
                        b_vec.push(1.0);
                        row = row.saturating_add(1);
                        a_builder.push(row, model.col_offset, -a1);
                        b_vec.push(1.0);
                        row = row.saturating_add(1);
                    }
                    SocpDirection::Bidirectional => {
                        for (k, &res) in reserves.iter().enumerate() {
                            let sk = conic_token_scale(model, token_scales, k);
                            let ak = (gamma * sk) / res.max(1e-18);
                            let bk = sk / res.max(1e-18);
                            let dk = model.col_offset.saturating_add(k);
                            let lk = model.col_offset.saturating_add(n_i).saturating_add(k);
                            // s_k = R'_k = 1 + ak*dk - bk*lk
                            a_builder.push(row, dk, -ak);
                            a_builder.push(row, lk, bk);
                            b_vec.push(1.0);
                            row = row.saturating_add(1);
                        }
                    }
                }
                // Trailing norm row s_m = 1.0 -> prod (R'_k)^w_k >= 1.0
                b_vec.push(1.0);
                row = row.saturating_add(1);

                if weights.len() == 2 {
                    let w0 = weights.first().copied().unwrap_or(0.5).clamp(0.01, 0.99);
                    cones.push(SupportedConeT::PowerConeT(w0));
                } else {
                    let mut norm_weights = weights.to_vec();
                    let w_sum: f64 = norm_weights.iter().copied().sum();
                    if w_sum > 0.0 && w_sum.is_finite() {
                        for w in &mut norm_weights {
                            *w = (*w / w_sum).max(1e-6);
                        }
                        let new_sum: f64 = norm_weights.iter().copied().sum();
                        if let Some(last) = norm_weights.last_mut() {
                            let rest = new_sum - *last;
                            let adjusted = 1.0 - rest;
                            if adjusted > 0.0 {
                                *last = adjusted;
                            }
                        }
                    }
                    cones.push(SupportedConeT::GenPowerConeT(norm_weights, 1));
                }
            }
            PoolConeSpec::DirectedHypograph { .. } => {}
        }
    }

    if row != total_rows {
        return Err(RoutingError::ConicSolver(format!(
            "internal row count mismatch: built {row} != expected {total_rows}"
        )));
    }

    let p_mat = CscMatrix::<f64>::zeros((total_vars, total_vars));
    let mut q_vec = vec![0.0_f64; total_vars];
    if let Some(slot) = q_vec.get_mut(psi_dst_col) {
        *slot = -1.0; // Maximize Psi_dst
    }
    let a_mat = a_builder.finish();

    let settings = DefaultSettings {
        verbose: false,
        max_iter: budget.conic_iterations(),
        time_limit: conic_time_limit_secs(budget),
        tol_gap_abs: 1e-7,
        tol_gap_rel: 1e-7,
        tol_feas: 1e-7,
        equilibrate_max_iter: 5,
        input_sparse_dropzeros: false,
        ..DefaultSettings::default()
    };

    let mut solver = DefaultSolver::new(&p_mat, &q_vec, &a_mat, &b_vec, &cones, settings)
        .map_err(|e| RoutingError::ConicSolver(e.to_string()))?;
    solver.solve();

    match solver.solution.status {
        SolverStatus::Solved | SolverStatus::AlmostSolved | SolverStatus::MaxIterations => {
            let psi_dst = solver.solution.x.get(psi_dst_col).copied().unwrap_or(0.0);
            if !psi_dst.is_finite() || psi_dst <= 0.0 {
                return Err(RoutingError::ConicSolver(
                    "conic solver produced non-positive output".to_owned(),
                ));
            }
            Ok((solver.solution.x, solver.solution.iterations, psi_dst))
        }
        other => Err(RoutingError::ConicSolver(format!(
            "clarabel terminated with status {other:?}"
        ))),
    }
}

/// Time limit handed to `clarabel`: none under [`SolveBudget::Iterations`] (the iteration cap
/// alone bounds the solve), the wall-clock budget capped at two seconds otherwise.
fn conic_time_limit_secs(budget: SolveBudget) -> f64 {
    match budget {
        SolveBudget::Iterations { .. } => f64::INFINITY,
        SolveBudget::WallClock { ms } => {
            let granted_ms = ms.clamp(
                SolveBudget::MIN_WALL_CLOCK_MS,
                SolveBudget::MAX_CONIC_WALL_CLOCK_MS,
            );
            u64_to_f64(granted_ms) / 1000.0
        }
    }
}

/// Materializes an indexed `(path_idx, weight)` split into a [`ContinuousSplitCandidate`].
fn materialize_split_candidate(
    paths: &[&CandidatePath],
    indexed_weights: &[(usize, u64)],
    backend: ConvexBackendUsed,
    iterations: u32,
    relaxed_objective_out: f64,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let mut out_paths: SmallVec<[CandidatePath; 8]> = SmallVec::new();
    let mut out_weights: SmallVec<[u64; 8]> = SmallVec::new();
    for &(idx, w) in indexed_weights {
        if w > 0
            && let Some(&p) = paths.get(idx)
        {
            out_paths.push(p.clone());
            out_weights.push(w);
        }
    }
    if out_paths.is_empty() {
        return Err(RoutingError::Infeasible(
            "split quantized weights are empty".to_owned(),
        ));
    }
    Ok(ContinuousSplitCandidate {
        backend,
        paths: out_paths,
        weights: out_weights,
        iterations,
        relaxed_objective_out,
    })
}

/// Clean-room fast convex split engine combining:
/// 1. **Bracketed KKT marginal-price equalization** when paths are edge-disjoint (`< 0.5 ms`);
/// 2. **Projected Pairwise Frank-Wolfe** on the path simplex (handles shared pools via sequential
///    state evaluation!).
///
/// # Errors
///
/// Returns [`RoutingError::Infeasible`] if no path in `paths` produces positive output.
pub fn solve_fast_convex_split(
    snapshot: &PoolSnapshot,
    paths: &[&CandidatePath],
    amount_in: U256,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let view = SnapshotView::base(snapshot);
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    if paths.is_empty() || amount_in.is_zero() {
        return Err(RoutingError::Infeasible(
            "no candidate paths for fast convex split".to_owned(),
        ));
    }
    if paths.len() == 1 {
        let obj = evaluate_single_path_f64_with_cache(
            view,
            paths.first().copied(),
            amount_in,
            &mut hop_cache,
        );
        return materialize_split_candidate(
            paths,
            &[(0, SPLIT_WEIGHT_SCALE)],
            ConvexBackendUsed::SinglePathIncumbent,
            1,
            obj,
        );
    }

    let edge_disjoint = paths_are_edge_disjoint(paths);
    if edge_disjoint
        && let Some(kkt) = solve_bracketed_kkt_with_cache(view, paths, amount_in, &mut hop_cache)
    {
        return Ok(kkt);
    }

    solve_projected_frank_wolfe_with_cache(view, paths, amount_in, &mut hop_cache)
}

/// Controls whether [`solve_dual_decomposition_with_fallback`] falls back to Frank-Wolfe when
/// constant-product oracles are absent or produce no direct split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DualFallback {
    AllowFrankWolfe,
    SkipDuplicateFrankWolfe,
}

/// Clean-room Dual Decomposition (Diamandis et al. 2023) using exact pool arbitrage oracles.
///
/// Solves the concave dual `min_{nu >= 0} sum_i g_i(nu) - <nu, d>` on constant-product subgraphs,
/// returning a primal candidate split cross-checkable against [`solve_clarabel_conic`]. The dual
/// ascent runs at most `max_iterations` steps ([`SolveBudget::dual_iterations`]).
///
/// # Errors
///
/// Returns [`RoutingError::Infeasible`] if dual decomposition cannot produce a positive primal split.
pub fn solve_dual_decomposition(
    snapshot: &PoolSnapshot,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    max_iterations: u32,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let view = SnapshotView::base(snapshot);
    let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
    solve_dual_decomposition_with_fallback(
        view,
        subgraph,
        amount_in,
        max_iterations,
        DualFallback::AllowFrankWolfe,
        &mut hop_cache,
    )
}

#[derive(Clone, Copy)]
struct PrecomputedCpOracle {
    pid: PoolId,
    l0: usize,
    l1: usize,
    r0: f64,
    r1: f64,
    gamma0: f64,
    gamma1: f64,
    inv_s0: f64,
    inv_s1: f64,
    r0_r1: f64,
    r0_div_g0: f64,
    r1_div_g1: f64,
    out0_cap: f64,
    delta1_max: f64,
    out1_cap: f64,
    delta0_max: f64,
}

#[expect(
    clippy::too_many_lines,
    reason = "dual ascent loop keeps closed-form pool oracles and primal extraction together"
)]
pub(crate) fn solve_dual_decomposition_with_fallback<'s>(
    view: SnapshotView<'s>,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    max_iterations: u32,
    fallback: DualFallback,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let snapshot = view.snapshot();
    if subgraph.pools.is_empty() || subgraph.paths.is_empty() || amount_in.is_zero() {
        return Err(RoutingError::Infeasible(
            "empty subgraph for dual decomposition".to_owned(),
        ));
    }

    // Collect direct & multi-hop constant-product and shifted-CP pools for closed-form arbitrage oracles.
    let mut local_tokens: SmallVec<[TokenId; 64]> = SmallVec::new();
    let src_idx = intern_local_token(&mut local_tokens, subgraph.src);
    let dst_idx = intern_local_token(&mut local_tokens, subgraph.dst);
    let mut cp_pools: SmallVec<[CpOracle; MAX_CANDIDATE_POOLS]> = SmallVec::new();

    for &pid in &subgraph.pools {
        let Some(loc) = snapshot.csr.locator(pid) else {
            continue;
        };
        let Some(toks) = snapshot.csr.tokens_for_pool(pid) else {
            continue;
        };
        if toks.len() != 2 {
            continue;
        }
        let Ok(row) = usize::try_from(loc.row_index) else {
            continue;
        };
        let (r0, r1, cap_out0, cap_out1, gamma0, gamma1) = match loc.protocol_tag {
            PoolKindTag::UniV2 => {
                if snapshot.uni_v2.flavor_at(row) == Some(UniV2Flavor::FraxswapTwamm) {
                    let (off0, off1) = view.uni_v2_twamm_offsets(pid, row);
                    if off0 != 0 || off1 != 0 {
                        continue;
                    }
                }
                let Some((res0, res1)) = view.uni_v2_reserves(pid, row) else {
                    continue;
                };
                let fee01 = snapshot.uni_v2.fee_ppm_01_at(row).unwrap_or(3_000);
                let fee10 = snapshot.uni_v2.fee_ppm_10_at(row).unwrap_or(3_000);
                if res0 == 0 || res1 == 0 || fee01 >= 1_000_000 || fee10 >= 1_000_000 {
                    continue;
                }
                let r0_f = u128_to_f64(res0);
                let r1_f = u128_to_f64(res1);
                (
                    r0_f,
                    r1_f,
                    r0_f,
                    r1_f,
                    f64::from(1_000_000u32.saturating_sub(fee01)) / 1_000_000.0,
                    f64::from(1_000_000u32.saturating_sub(fee10)) / 1_000_000.0,
                )
            }
            PoolKindTag::AeroV2 => {
                let kind = snapshot.aero_v2.curve_kind.get(row).copied();
                if kind != Some(SolidlyCurveKind::Volatile) {
                    continue;
                }
                let Some((res0, res1)) = view.aero_v2_reserves(pid, row) else {
                    continue;
                };
                let fee_ppm = snapshot.aero_v2.replay_fee_ppm(row).unwrap_or(3_000);
                if res0.is_zero() || res1.is_zero() || fee_ppm >= 1_000_000 {
                    continue;
                }
                let r0_f = u256_to_f64(res0);
                let r1_f = u256_to_f64(res1);
                let g = f64::from(1_000_000u32.saturating_sub(fee_ppm)) / 1_000_000.0;
                (r0_f, r1_f, r0_f, r1_f, g, g)
            }
            PoolKindTag::ShiftedCp if uses_native_shifted_math(snapshot, row) => {
                if fallback == DualFallback::SkipDuplicateFrankWolfe {
                    return Err(RoutingError::Infeasible(
                        "dual decomposition skipped duplicate Frank-Wolfe".to_owned(),
                    ));
                }
                let paths: SmallVec<[&CandidatePath; MAX_CANDIDATE_PATHS]> =
                    subgraph.paths.iter().collect();
                return solve_projected_frank_wolfe_with_cache(view, &paths, amount_in, hop_cache);
            }
            PoolKindTag::ShiftedCp => {
                let Some(([real0, real1], limits)) = view.shifted_cp_reserves_and_limits(pid, row)
                else {
                    continue;
                };
                let Some(virt0) = snapshot.shifted_cp.virtual_r0.get(row).map(|v| v.to_u256())
                else {
                    continue;
                };
                let Some(virt1) = snapshot.shifted_cp.virtual_r1.get(row).map(|v| v.to_u256())
                else {
                    continue;
                };
                let fee01 = snapshot
                    .shifted_cp
                    .fee_ppm_01
                    .get(row)
                    .copied()
                    .unwrap_or(0);
                let fee10 = snapshot
                    .shifted_cp
                    .fee_ppm_10
                    .get(row)
                    .copied()
                    .unwrap_or(0);
                if fee01 >= 1_000_000 || fee10 >= 1_000_000 {
                    continue;
                }
                let [cap0, cap1] = shifted_output_caps([real0, real1], limits);
                let real0_f = u256_to_f64(real0);
                let real1_f = u256_to_f64(real1);
                let eff0_f = real0_f + u256_to_f64(virt0);
                let eff1_f = real1_f + u256_to_f64(virt1);
                if eff0_f <= 0.0 || eff1_f <= 0.0 || (real0_f <= 0.0 && real1_f <= 0.0) {
                    continue;
                }
                (
                    eff0_f,
                    eff1_f,
                    cap0,
                    cap1,
                    f64::from(1_000_000u32.saturating_sub(fee01)) / 1_000_000.0,
                    f64::from(1_000_000u32.saturating_sub(fee10)) / 1_000_000.0,
                )
            }
            _ => continue,
        };
        let Some(&t0) = toks.first() else { continue };
        let Some(&t1) = toks.get(1) else { continue };
        let l0 = intern_local_token(&mut local_tokens, t0);
        let l1 = intern_local_token(&mut local_tokens, t1);
        cp_pools.push(CpOracle {
            pid,
            l0,
            l1,
            r0,
            r1,
            cap_out0,
            cap_out1,
            gamma0,
            gamma1,
        });
    }

    if cp_pools.is_empty() {
        if fallback == DualFallback::SkipDuplicateFrankWolfe {
            return Err(RoutingError::Infeasible(
                "dual decomposition skipped duplicate Frank-Wolfe".to_owned(),
            ));
        }
        // Fallback to path Frank-Wolfe when subgraph contains non-CP pools (CLMM/Curve/Balancer).
        let refs: SmallVec<[&CandidatePath; MAX_CANDIDATE_PATHS]> = subgraph.paths.iter().collect();
        return solve_projected_frank_wolfe_with_cache(view, &refs, amount_in, hop_cache);
    }

    let num_t = local_tokens.len();
    let d_in = u256_to_f64(amount_in);
    let scales = compute_token_scales(view, &local_tokens, &subgraph.pools, src_idx, d_in);
    let mut nu: SmallVec<[f64; 64]> = SmallVec::from_elem(1.0_f64, num_t);
    if let Some(slot) = nu.get_mut(dst_idx) {
        *slot = 1.0; // Numeraire: price of destination token = 1.0 in scaled units.
    }

    // Hoist per-oracle loop invariants outside the dual ascent iterations.
    let mut oracles: SmallVec<[PrecomputedCpOracle; MAX_CANDIDATE_POOLS]> =
        SmallVec::with_capacity(cp_pools.len());
    for o in cp_pools {
        let s0 = scales.get(o.l0).copied().unwrap_or(1.0).max(1e-18);
        let s1 = scales.get(o.l1).copied().unwrap_or(1.0).max(1e-18);
        let out1_cap = (0.9999 * o.cap_out1).min(0.9999 * o.r1);
        let delta0_max = if out1_cap > 0.0 {
            (o.r0 * out1_cap) / (o.gamma0 * (o.r1 - out1_cap).max(1e-18))
        } else {
            0.0
        };
        let out0_cap = (0.9999 * o.cap_out0).min(0.9999 * o.r0);
        let delta1_max = if out0_cap > 0.0 {
            (o.r1 * out0_cap) / (o.gamma1 * (o.r0 - out0_cap).max(1e-18))
        } else {
            0.0
        };
        oracles.push(PrecomputedCpOracle {
            pid: o.pid,
            l0: o.l0,
            l1: o.l1,
            r0: o.r0,
            r1: o.r1,
            gamma0: o.gamma0,
            gamma1: o.gamma1,
            inv_s0: 1.0 / s0,
            inv_s1: 1.0 / s1,
            r0_r1: o.r0 * o.r1,
            r0_div_g0: o.r0 / o.gamma0,
            r1_div_g1: o.r1 / o.gamma1,
            out0_cap,
            delta1_max,
            out1_cap,
            delta0_max,
        });
    }

    // Subgradient / Barzilai-Borwein dual ascent on normalized dual variables nu[t] > 0.
    let mut excess: SmallVec<[f64; 64]> = SmallVec::from_elem(0.0_f64, num_t);
    let mut best_pool_in: SmallVec<[(PoolId, f64); MAX_CANDIDATE_POOLS]> = SmallVec::new();
    let mut iters: u32 = 0;

    for iter in 0u32..max_iterations {
        iters = iter.saturating_add(1);
        excess.fill(0.0);
        if let Some(slot) = excess.get_mut(src_idx) {
            *slot = 1.0; // Supply of 1.0 scaled unit of src.
        }
        best_pool_in.clear();

        for &o in &oracles {
            let p0 = nu.get(o.l0).copied().unwrap_or(1.0) * o.inv_s0;
            let p1 = nu.get(o.l1).copied().unwrap_or(1.0) * o.inv_s1;

            // Check 0 -> 1 arbitrage: marginal rate gamma0 * r1 / r0 vs p0 / p1, capped by out1_cap.
            let (d0, l_out1, d1, l_out0) = if o.out1_cap > 0.0 && o.gamma0 * o.r1 * p1 > o.r0 * p0 {
                let raw_delta0 = ((p1 * o.r0_r1) / (o.gamma0 * p0)).sqrt() - o.r0_div_g0;
                let delta0 = raw_delta0.clamp(0.0, o.delta0_max);
                let out1 =
                    ((o.gamma0 * delta0 * o.r1) / o.gamma0.mul_add(delta0, o.r0)).min(o.out1_cap);
                (delta0, out1, 0.0, 0.0)
            } else if o.out0_cap > 0.0 && o.gamma1 * o.r0 * p0 > o.r1 * p1 {
                let raw_delta1 = ((p0 * o.r0_r1) / (o.gamma1 * p1)).sqrt() - o.r1_div_g1;
                let delta1 = raw_delta1.clamp(0.0, o.delta1_max);
                let out0 =
                    ((o.gamma1 * delta1 * o.r0) / o.gamma1.mul_add(delta1, o.r1)).min(o.out0_cap);
                (0.0, 0.0, delta1, out0)
            } else {
                (0.0, 0.0, 0.0, 0.0)
            };

            if let Some(e0) = excess.get_mut(o.l0) {
                *e0 = (l_out0 - d0).mul_add(o.inv_s0, *e0);
            }
            if let Some(e1) = excess.get_mut(o.l1) {
                *e1 = (l_out1 - d1).mul_add(o.inv_s1, *e1);
            }
            if o.l0 == src_idx && d0 > 0.0 {
                best_pool_in.push((o.pid, d0));
            } else if o.l1 == src_idx && d1 > 0.0 {
                best_pool_in.push((o.pid, d1));
            }
        }

        // Update dual prices nu[t] (holding dst_idx fixed as numeraire = 1.0):
        // Negative excess (net demand > supply) raises price; positive excess lowers price.
        let step = 0.5 / 0.15_f64.mul_add(f64::from(iter), 1.0);
        let mut max_err = 0.0_f64;
        for t in 0..num_t {
            if t == dst_idx {
                continue;
            }
            let ex = excess.get(t).copied().unwrap_or(0.0);
            max_err = max_err.max(ex.abs());
            if let Some(nt) = nu.get_mut(t) {
                let factor = (-step * ex).clamp(-0.6, 0.6).exp();
                *nt = (*nt * factor).clamp(1e-9, 1e9);
            }
        }
        if max_err < 1e-4 {
            break;
        }
    }

    // Map dual-optimal direct pool allocations onto candidate paths; if multi-hop or empty,
    // refine with Frank-Wolfe warm-started on all paths.
    let mut out_paths: SmallVec<[CandidatePath; 8]> = SmallVec::new();
    let mut out_weights: SmallVec<[u64; 8]> = SmallVec::new();
    let total_direct: f64 = best_pool_in.iter().map(|(_, f)| *f).sum();

    if total_direct > 0.0 {
        for (pid, flow) in &best_pool_in {
            if let Some(path) = subgraph
                .paths
                .iter()
                .find(|p| p.hops.len() == 1 && p.hops.first().is_some_and(|h| h.pool_id == *pid))
            {
                let w = f64_fraction_to_weight(*flow / total_direct, SPLIT_WEIGHT_SCALE);
                if w > 0 && out_paths.len() < 8 {
                    out_paths.push(path.clone());
                    out_weights.push(w);
                }
            }
        }
    }

    if out_paths.is_empty() {
        if fallback == DualFallback::SkipDuplicateFrankWolfe {
            return Err(RoutingError::Infeasible(
                "dual decomposition skipped duplicate Frank-Wolfe".to_owned(),
            ));
        }
        let refs: SmallVec<[&CandidatePath; MAX_CANDIDATE_PATHS]> = subgraph.paths.iter().collect();
        let mut fw = solve_projected_frank_wolfe_with_cache(view, &refs, amount_in, hop_cache)?;
        fw.iterations = fw.iterations.saturating_add(iters);
        return Ok(fw);
    }

    Ok(ContinuousSplitCandidate {
        backend: ConvexBackendUsed::DualDecompositionFrankWolfe,
        paths: out_paths,
        weights: out_weights,
        iterations: iters,
        relaxed_objective_out: 0.0,
    })
}

/// Exact analytical parameters for a 1-hop constant-product path (`UniV2`, `AeroV2(Volatile)`,
/// or standard `ShiftedCp(KyberDmm | BancorV3)`), supporting O(1) exact inverse marginal.
#[derive(Clone, Copy, Debug)]
struct CpPathParams {
    r_in: f64,
    r_out: f64,
    gamma: f64,
    max_in_cap: f64,
    spot_rate: f64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PoolSwapDirection {
    ZeroForOne,
    OneForZero,
}

fn extract_shifted_cp_params(
    view: SnapshotView<'_>,
    pid: PoolId,
    row: usize,
    dir: PoolSwapDirection,
) -> Option<(f64, f64, f64, f64)> {
    let snapshot = view.snapshot();
    if !matches!(
        snapshot.shifted_cp.flavor.get(row),
        Some(ShiftedFlavor::KyberDmm | ShiftedFlavor::BancorV3)
    ) {
        return None;
    }
    let ([real0, real1], limits) = view.shifted_cp_reserves_and_limits(pid, row)?;
    let [cap0, cap1] = shifted_output_caps([real0, real1], limits);
    let eff0 = u256_to_f64(real0) + u256_to_f64(snapshot.shifted_cp.virtual_r0.get(row)?.to_u256());
    let eff1 = u256_to_f64(real1) + u256_to_f64(snapshot.shifted_cp.virtual_r1.get(row)?.to_u256());
    let fee_ppm = match dir {
        PoolSwapDirection::ZeroForOne => *snapshot.shifted_cp.fee_ppm_01.get(row)?,
        PoolSwapDirection::OneForZero => *snapshot.shifted_cp.fee_ppm_10.get(row)?,
    };
    if eff0 <= 0.0 || eff1 <= 0.0 || fee_ppm >= 1_000_000 {
        return None;
    }
    let (ri, ro, cap_out) = match dir {
        PoolSwapDirection::ZeroForOne => (eff0, eff1, cap1),
        PoolSwapDirection::OneForZero => (eff1, eff0, cap0),
    };
    if cap_out <= 0.0 {
        return None;
    }
    let g = f64::from(1_000_000u32.saturating_sub(fee_ppm)) / 1_000_000.0;
    let out_cap = (0.9999 * cap_out).min(0.9999 * ro);
    let max_in = (ri * out_cap) / (g * (ro - out_cap).max(1e-18));
    Some((ri, ro, g, max_in))
}

impl CpPathParams {
    fn extract(view: SnapshotView<'_>, path: &CandidatePath) -> Option<Self> {
        let [hop] = path.hops.as_slice() else {
            return None;
        };
        Self::extract_hop(view, *hop)
    }

    /// Exact Möbius series composition for multi-hop uncapped constant-product paths (`len >= 2`),
    /// incorporating the `HopInput::Guaranteed` intermediate slippage retention factor
    /// `inter_hop_keep = (10_000 - max_slippage_bps) / 10_000` on every handoff between hops.
    fn extract_chain(
        view: SnapshotView<'_>,
        path: &CandidatePath,
        inter_hop_keep: f64,
    ) -> Option<Self> {
        if path.hops.len() < 2
            || !inter_hop_keep.is_finite()
            || inter_hop_keep <= 0.0
            || !path_supports_readonly_eval(view.snapshot(), &path.hops)
        {
            return None;
        }
        let mut hops = path.hops.iter().copied();
        let first = Self::extract_hop(view, hops.next()?)?;
        if !first.max_in_cap.is_infinite() {
            return None;
        }
        let mut r_in_acc = first.r_in;
        let mut r_out_acc = first.r_out;
        let gamma_acc = first.gamma;

        for hop in hops {
            let next = Self::extract_hop(view, hop)?;
            if !next.max_in_cap.is_infinite() {
                return None;
            }
            let g_eff = next.gamma * inter_hop_keep;
            let denom = g_eff.mul_add(r_out_acc, next.r_in);
            if !denom.is_finite() || denom <= 0.0 {
                return None;
            }
            r_in_acc = (r_in_acc * next.r_in) / denom;
            r_out_acc = (g_eff * r_out_acc * next.r_out) / denom;
            if !r_in_acc.is_finite()
                || r_in_acc <= 0.0
                || !r_out_acc.is_finite()
                || r_out_acc <= 0.0
            {
                return None;
            }
        }

        let spot_rate = (gamma_acc * r_out_acc) / r_in_acc;
        if !spot_rate.is_finite() || spot_rate <= 0.0 {
            return None;
        }
        Some(Self {
            r_in: r_in_acc,
            r_out: r_out_acc,
            gamma: gamma_acc,
            max_in_cap: f64::INFINITY,
            spot_rate,
        })
    }

    fn extract_hop(view: SnapshotView<'_>, hop: PathHop) -> Option<Self> {
        let snapshot = view.snapshot();
        crate::replay::pool_address_in_snapshot(snapshot, hop.pool_id).ok()?;
        let loc = snapshot.csr.locator(hop.pool_id)?;
        let row = usize::try_from(loc.row_index).ok()?;
        let toks = snapshot.csr.tokens_for_pool(hop.pool_id)?;
        if toks.len() != 2 {
            return None;
        }
        let (t0, t1) = (*toks.first()?, *toks.get(1)?);
        let dir = if hop.token_in == t0 && hop.token_out == t1 {
            PoolSwapDirection::ZeroForOne
        } else if hop.token_in == t1 && hop.token_out == t0 {
            PoolSwapDirection::OneForZero
        } else {
            return None;
        };
        let (r_in, r_out, gamma, max_in_cap) = match loc.protocol_tag {
            PoolKindTag::UniV2 => {
                if snapshot.uni_v2.flavor_at(row) == Some(UniV2Flavor::FraxswapTwamm)
                    && view.uni_v2_twamm_offsets(hop.pool_id, row) != (0, 0)
                {
                    return None;
                }
                let (res0, res1) = view.uni_v2_reserves(hop.pool_id, row)?;
                if res0 == 0 || res1 == 0 {
                    return None;
                }
                let fee_ppm = match dir {
                    PoolSwapDirection::ZeroForOne => snapshot.uni_v2.fee_ppm_01_at(row)?,
                    PoolSwapDirection::OneForZero => snapshot.uni_v2.fee_ppm_10_at(row)?,
                };
                if fee_ppm >= 1_000_000 {
                    return None;
                }
                let (ri, ro) = match dir {
                    PoolSwapDirection::ZeroForOne => (u128_to_f64(res0), u128_to_f64(res1)),
                    PoolSwapDirection::OneForZero => (u128_to_f64(res1), u128_to_f64(res0)),
                };
                let g = f64::from(1_000_000u32.saturating_sub(fee_ppm)) / 1_000_000.0;
                (ri, ro, g, f64::INFINITY)
            }
            PoolKindTag::AeroV2 => {
                if snapshot.aero_v2.curve_kind.get(row).copied() != Some(SolidlyCurveKind::Volatile)
                {
                    return None;
                }
                let (res0, res1) = view.aero_v2_reserves(hop.pool_id, row)?;
                let fee_ppm = snapshot.aero_v2.replay_fee_ppm(row)?;
                if res0.is_zero() || res1.is_zero() || fee_ppm >= 1_000_000 {
                    return None;
                }
                let (ri, ro) = match dir {
                    PoolSwapDirection::ZeroForOne => (u256_to_f64(res0), u256_to_f64(res1)),
                    PoolSwapDirection::OneForZero => (u256_to_f64(res1), u256_to_f64(res0)),
                };
                let g = f64::from(1_000_000u32.saturating_sub(fee_ppm)) / 1_000_000.0;
                (ri, ro, g, f64::INFINITY)
            }
            PoolKindTag::ShiftedCp => extract_shifted_cp_params(view, hop.pool_id, row, dir)?,
            _ => return None,
        };
        let spot_rate = (gamma * r_out) / r_in;
        if !spot_rate.is_finite() || spot_rate <= 0.0 {
            return None;
        }
        Some(Self {
            r_in,
            r_out,
            gamma,
            max_in_cap,
            spot_rate,
        })
    }

    /// Exact closed-form `Delta*(lambda) = (sqrt(gamma * r_in * r_out / lambda) - r_in) / gamma`.
    #[inline]
    fn inverse_marginal(self, target_lambda: f64, max_in: f64) -> f64 {
        if target_lambda >= self.spot_rate {
            return 0.0;
        }
        let upper = max_in.min(self.max_in_cap);
        if target_lambda <= 0.0 {
            return upper;
        }
        let ratio = (self.gamma * self.r_in) * (self.r_out / target_lambda);
        if !ratio.is_finite() || ratio <= 0.0 {
            return 0.0;
        }
        let delta = (ratio.sqrt() - self.r_in) / self.gamma;
        if delta.is_finite() && delta > 0.0 {
            delta.min(upper)
        } else {
            0.0
        }
    }

    #[inline]
    fn marginal_rate(self, at_in: f64) -> f64 {
        let x = at_in.max(0.0);
        if x >= self.max_in_cap {
            return 0.0;
        }
        let denom = self.gamma.mul_add(x, self.r_in);
        if !denom.is_finite() || denom <= 0.0 {
            return 0.0;
        }
        let rate = (self.gamma * self.r_in * self.r_out) / (denom * denom);
        if rate.is_finite() && rate > 0.0 {
            rate
        } else {
            0.0
        }
    }

    #[inline]
    fn eval_out(self, at_in: f64) -> f64 {
        let x = at_in.clamp(0.0, self.max_in_cap);
        if x <= 0.0 {
            return 0.0;
        }
        let denom = self.gamma.mul_add(x, self.r_in);
        if !denom.is_finite() || denom <= 0.0 {
            return 0.0;
        }
        let out = (self.gamma * x * self.r_out) / denom;
        if out.is_finite() && out > 0.0 {
            out
        } else {
            0.0
        }
    }
}

const CONCAVE_GRID_NUM: [u64; 17] = [
    1, 5, 20, 50, 100, 250, 500, 1_000, 1_750, 2_500, 3_500, 4_500, 5_500, 6_500, 7_500, 8_750,
    10_000,
];
const CONCAVE_GRID_DEN: u64 = 10_000;

type IndexedWeights = SmallVec<[(usize, u64); 8]>;

#[derive(Clone, Debug)]
struct ConcavePathTable {
    /// Monotone marginal-rate knots `(x_k, g_k)` with `x` increasing and `g` non-increasing.
    knots: SmallVec<[(f64, f64); 19]>,
    max_x: f64,
    spot_rate: f64,
}

/// Concave relaxation model of one candidate path on `(snapshot, amount_in)` for O(1)/O(log 17)
/// KKT inverse-marginal queries across all Stage-3 active-set re-optimizations.
#[derive(Clone, Debug)]
enum PathRelaxationModel {
    Infeasible,
    ConstantProduct(CpPathParams),
    ConcaveTable(Box<ConcavePathTable>),
}

fn sample_concave_path_points<'s>(
    view: SnapshotView<'s>,
    path: &CandidatePath,
    amount_in: U256,
    total_f: f64,
    max_slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> (SmallVec<[(f64, f64); 19]>, f64) {
    let mut pts: SmallVec<[(f64, f64); 19]> = SmallVec::new();
    pts.push((0.0, 0.0));
    let mut last_ok_u = U256::ZERO;
    let mut first_spot = 0.0_f64;

    for num in CONCAVE_GRID_NUM {
        let x_u = amount_in
            .saturating_mul(U256::from(num))
            .checked_div(U256::from(CONCAVE_GRID_DEN))
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64));
        let xf = u256_to_f64(x_u);
        if pts.last().is_some_and(|&(px, _)| xf <= px * (1.0 + 1e-9)) {
            continue;
        }
        let yf = evaluate_single_path_f64_with_cache_and_slippage(
            view,
            Some(path),
            x_u,
            max_slippage_bps,
            hop_cache,
        );
        if yf > 0.0 && yf.is_finite() {
            if first_spot <= 0.0 && xf > 0.0 {
                first_spot = yf / xf;
            }
            pts.push((xf, yf));
            last_ok_u = x_u;
        } else if !last_ok_u.is_zero() {
            // Path hit its hydrated tick/vault cap between `last_ok_u` and `x_u`: refine cap
            // in 4 probes so KKT respects the real upper capacity.
            let mut lo_u = last_ok_u;
            let mut hi_u = x_u;
            let mut cap_pt = None;
            for _ in 0..4u8 {
                let mid_u = lo_u.saturating_add(hi_u.saturating_sub(lo_u).wrapping_shr(1));
                if mid_u <= lo_u || mid_u >= hi_u {
                    break;
                }
                let mid_y = evaluate_single_path_f64_with_cache_and_slippage(
                    view,
                    Some(path),
                    mid_u,
                    max_slippage_bps,
                    hop_cache,
                );
                if mid_y > 0.0 && mid_y.is_finite() {
                    lo_u = mid_u;
                    cap_pt = Some((u256_to_f64(mid_u), mid_y));
                } else {
                    hi_u = mid_u;
                }
            }
            if let Some((cx, cy)) = cap_pt
                && pts.last().is_some_and(|&(px, _)| cx > px * (1.0 + 1e-9))
            {
                pts.push((cx, cy));
            }
            break;
        }
    }

    if pts.len() < 2 {
        let y_full = evaluate_single_path_f64_with_cache_and_slippage(
            view,
            Some(path),
            amount_in,
            max_slippage_bps,
            hop_cache,
        );
        if y_full > 0.0 && y_full.is_finite() && total_f > 0.0 {
            pts.push((total_f, y_full));
            first_spot = y_full / total_f;
        }
    }
    (pts, first_spot)
}

fn build_concave_table(
    pts: SmallVec<[(f64, f64); 19]>,
    first_spot: f64,
    total_f: f64,
) -> Option<ConcavePathTable> {
    if pts.len() < 2 {
        return None;
    }
    let mut hull: SmallVec<[(f64, f64); 18]> = SmallVec::new();
    for pt in pts {
        while hull.len() >= 2 {
            let n = hull.len();
            let Some(&(x1, y1)) = hull.get(n.saturating_sub(2)) else {
                break;
            };
            let Some(&(x2, y2)) = hull.get(n.saturating_sub(1)) else {
                break;
            };
            let slope_prev = (y2 - y1) / (x2 - x1).max(1e-18);
            let slope_next = (pt.1 - y2) / (pt.0 - x2).max(1e-18);
            if slope_next >= slope_prev {
                hull.pop();
            } else {
                break;
            }
        }
        hull.push(pt);
    }
    if hull.len() < 2 {
        return None;
    }

    let mut seg_slopes: SmallVec<[(f64, f64); 18]> = SmallVec::new();
    for pair in hull.windows(2) {
        if let (Some(&(x0, y0)), Some(&(x1, y1))) = (pair.first(), pair.get(1)) {
            let dx = x1 - x0;
            if dx > 0.0 {
                let s = ((y1 - y0) / dx).max(0.0);
                seg_slopes.push((f64::midpoint(x0, x1), s));
            }
        }
    }
    if seg_slopes.is_empty() {
        return None;
    }
    let max_x = hull.last().map_or(total_f, |&(x, _)| x);
    let first_slope = seg_slopes.first().map_or(0.0, |&(_, s)| s);
    let spot_rate = first_spot.max(first_slope);
    if !spot_rate.is_finite() || spot_rate <= 0.0 {
        return None;
    }

    let mut knots: SmallVec<[(f64, f64); 19]> =
        SmallVec::with_capacity(seg_slopes.len().saturating_add(2));
    knots.push((0.0, spot_rate));
    for &(mx, s) in &seg_slopes {
        let clamped_s = knots.last().map_or(s, |&(_, prev)| s.min(prev));
        knots.push((mx, clamped_s));
    }
    let last_slope = seg_slopes.last().map_or(0.0, |&(_, s)| s);
    let end_slope = if seg_slopes.len() >= 2 {
        let prev_slope = seg_slopes
            .get(seg_slopes.len().saturating_sub(2))
            .map_or(last_slope, |&(_, s)| s);
        2.0_f64
            .mul_add(last_slope, -prev_slope)
            .clamp(0.0, last_slope)
    } else {
        (last_slope * 0.999).max(0.0)
    };
    let end_clamped = knots
        .last()
        .map_or(end_slope, |&(_, prev)| end_slope.min(prev));
    knots.push((max_x, end_clamped));

    Some(ConcavePathTable {
        knots,
        max_x,
        spot_rate,
    })
}

impl PathRelaxationModel {
    fn build<'s>(
        view: SnapshotView<'s>,
        path: &CandidatePath,
        amount_in: U256,
        total_f: f64,
        max_slippage_bps: u16,
        inter_hop_keep: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Self {
        if let Some(cp) = CpPathParams::extract(view, path) {
            return Self::ConstantProduct(cp);
        }
        if let Some(cp) = CpPathParams::extract_chain(view, path, inter_hop_keep) {
            return Self::ConstantProduct(cp);
        }
        let (pts, first_spot) =
            sample_concave_path_points(view, path, amount_in, total_f, max_slippage_bps, hop_cache);
        build_concave_table(pts, first_spot, total_f).map_or(Self::Infeasible, |table| {
            Self::ConcaveTable(Box::new(table))
        })
    }

    #[inline]
    fn inverse_marginal(&self, target_lambda: f64, max_in: f64) -> f64 {
        match self {
            Self::Infeasible => 0.0,
            Self::ConstantProduct(cp) => cp.inverse_marginal(target_lambda, max_in),
            Self::ConcaveTable(table) => {
                if target_lambda >= table.spot_rate {
                    return 0.0;
                }
                let cap = table.max_x.min(max_in);
                let Some(&(_, last_g)) = table.knots.last() else {
                    return 0.0;
                };
                if target_lambda <= last_g {
                    return cap;
                }
                for pair in table.knots.windows(2) {
                    if let (Some(&(u0, g0)), Some(&(u1, g1))) = (pair.first(), pair.get(1))
                        && target_lambda <= g0
                        && target_lambda >= g1
                    {
                        let dg = g0 - g1;
                        if dg <= 1e-30 {
                            return u1.min(cap);
                        }
                        let t = ((g0 - target_lambda) / dg).clamp(0.0, 1.0);
                        return t.mul_add(u1 - u0, u0).min(cap);
                    }
                }
                cap
            }
        }
    }

    #[inline]
    fn marginal_rate(&self, at_in: f64) -> f64 {
        match self {
            Self::Infeasible => 0.0,
            Self::ConstantProduct(cp) => cp.marginal_rate(at_in),
            Self::ConcaveTable(table) => {
                let x = at_in.max(0.0);
                if x <= 0.0 {
                    return table.spot_rate;
                }
                if x >= table.max_x {
                    return 0.0;
                }
                for pair in table.knots.windows(2) {
                    if let (Some(&(u0, g0)), Some(&(u1, g1))) = (pair.first(), pair.get(1))
                        && x >= u0
                        && x <= u1
                    {
                        let du = u1 - u0;
                        if du <= 1e-30 {
                            return g1;
                        }
                        let t = ((x - u0) / du).clamp(0.0, 1.0);
                        return t.mul_add(g1 - g0, g0).max(0.0);
                    }
                }
                0.0
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum CachedCp {
    Unchecked,
    General,
    Cp(CpPathParams),
}

#[derive(Clone, Debug)]
struct SmoothConcaveCurve {
    /// Monotone non-increasing marginal-rate knots `(u_k, g_k)` with `u_0 = 0`, paired with
    /// exact antiderivative values `y_k = integral_0^{u_k} g(t) dt` so `dF/dx == g(x)` identically.
    knots: SmallVec<[(f64, f64, f64); 19]>,
    max_x: f64,
    sampled_max_x: f64,
    spot_rate: f64,
    /// Post-integration rescaling factor (`y_target / y_acc`, `1.0` if unscaled) so reusing
    /// this curve as a raw `ConcavePathTable` recovers exact unscaled slopes.
    scale_ratio: f64,
}

impl SmoothConcaveCurve {
    #[inline]
    fn eval_out_and_deriv(&self, at_in: f64) -> (f64, f64) {
        let x = at_in.max(0.0);
        if x <= 0.0 {
            return (0.0, self.spot_rate);
        }
        if x >= self.max_x {
            let y_max = self.knots.last().map_or(0.0, |&(_, _, y)| y);
            return (y_max, 0.0);
        }
        for pair in self.knots.windows(2) {
            if let (Some(&(u0, g0, y0)), Some(&(u1, g1, _))) = (pair.first(), pair.get(1))
                && x >= u0
                && x <= u1
            {
                let du = u1 - u0;
                if du <= 1e-30 {
                    return (y0, g1.max(0.0));
                }
                let dx = x - u0;
                let t = (dx / du).clamp(0.0, 1.0);
                let g = t.mul_add(g1 - g0, g0).max(0.0);
                let y = dx.mul_add(f64::midpoint(g0, g), y0);
                return (y.max(0.0), g);
            }
        }
        let y_max = self.knots.last().map_or(0.0, |&(_, _, y)| y);
        (y_max, 0.0)
    }
}

#[derive(Debug)]
enum ConcaveHopCurve {
    Infeasible,
    ConstantProduct(CpPathParams),
    Smooth(Box<SmoothConcaveCurve>),
}

impl ConcaveHopCurve {
    #[inline]
    fn eval_out_and_deriv(&self, at_in: f64) -> (f64, f64) {
        match self {
            Self::Infeasible => (0.0, 0.0),
            Self::ConstantProduct(cp) => (cp.eval_out(at_in), cp.marginal_rate(at_in)),
            Self::Smooth(curve) => curve.eval_out_and_deriv(at_in),
        }
    }

    #[inline]
    fn needs_widen(&self, required_max_x: f64) -> bool {
        match self {
            Self::Smooth(c) => {
                // Only widen if the hop was NOT already capacity-capped below `sampled_max_x`
                // and the new request exceeds the previously sampled domain.
                c.max_x >= c.sampled_max_x * 0.995 && required_max_x > c.sampled_max_x * 1.05
            }
            Self::Infeasible | Self::ConstantProduct(_) => false,
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass quote sampling, upper-hull marginal construction, and C^1 integration"
)]
fn build_smooth_concave_hop_curve<'s>(
    view: SnapshotView<'s>,
    hop: PathHop,
    max_in_f: f64,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> ConcaveHopCurve {
    if let Some(cp) = CpPathParams::extract_hop(view, hop) {
        return ConcaveHopCurve::ConstantProduct(cp);
    }
    if !max_in_f.is_finite() || max_in_f <= 0.0 {
        return ConcaveHopCurve::Infeasible;
    }
    let Some(max_in_u) = f64_to_u256_approx(max_in_f) else {
        return ConcaveHopCurve::Infeasible;
    };
    if max_in_u.is_zero() {
        return ConcaveHopCurve::Infeasible;
    }

    let mut pts: SmallVec<[(f64, f64); 19]> = SmallVec::new();
    pts.push((0.0, 0.0));
    let mut last_ok_u = U256::ZERO;
    let mut first_spot = 0.0_f64;

    for num in CONCAVE_GRID_NUM {
        let x_u = max_in_u
            .saturating_mul(U256::from(num))
            .checked_div(U256::from(CONCAVE_GRID_DEN))
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64));
        let xf = u256_to_f64(x_u);
        if pts.last().is_some_and(|&(px, _)| xf <= px * (1.0 + 1e-9)) {
            continue;
        }
        if let Ok(q) = hop_cache.quote_hop(hop, x_u)
            && !q.amount_out.is_zero()
        {
            let yf = u256_to_f64(q.amount_out);
            if yf > 0.0 && yf.is_finite() {
                if first_spot <= 0.0 && xf > 0.0 {
                    first_spot = yf / xf;
                }
                pts.push((xf, yf));
                last_ok_u = x_u;
                continue;
            }
        }
        if !last_ok_u.is_zero() {
            let mut lo_u = last_ok_u;
            let mut hi_u = x_u;
            let mut cap_pt = None;
            for _ in 0..4u8 {
                let mid_u = lo_u.saturating_add(hi_u.saturating_sub(lo_u).wrapping_shr(1));
                if mid_u <= lo_u || mid_u >= hi_u {
                    break;
                }
                if let Ok(q) = hop_cache.quote_hop(hop, mid_u)
                    && !q.amount_out.is_zero()
                {
                    let mid_y = u256_to_f64(q.amount_out);
                    if mid_y > 0.0 && mid_y.is_finite() {
                        lo_u = mid_u;
                        cap_pt = Some((u256_to_f64(mid_u), mid_y));
                        continue;
                    }
                }
                hi_u = mid_u;
            }
            if let Some((cx, cy)) = cap_pt
                && pts.last().is_some_and(|&(px, _)| cx > px * (1.0 + 1e-9))
            {
                pts.push((cx, cy));
            }
            break;
        }
    }

    if pts.len() < 2
        && let Ok(q) = hop_cache.quote_hop(hop, max_in_u)
        && !q.amount_out.is_zero()
    {
        let yf = u256_to_f64(q.amount_out);
        if yf > 0.0 && yf.is_finite() {
            pts.push((max_in_f, yf));
            first_spot = yf / max_in_f;
        }
    }

    let y_target = pts.last().map_or(0.0, |&(_, y)| y);
    let Some(table) = build_concave_table(pts, first_spot, max_in_f) else {
        return ConcaveHopCurve::Infeasible;
    };

    // Integrate monotone marginal-rate knots analytically to form a strictly `C^1`-smooth
    // concave curve where `dF/dx == g(x)` to machine precision.
    let mut knots: SmallVec<[(f64, f64, f64); 19]> = SmallVec::with_capacity(table.knots.len());
    let mut y_acc = 0.0_f64;
    let mut prev_u = 0.0_f64;
    let mut prev_g = table.spot_rate;
    for (idx, &(u, g)) in table.knots.iter().enumerate() {
        if idx > 0 {
            y_acc = f64::midpoint(prev_g, g).mul_add((u - prev_u).max(0.0), y_acc);
        }
        knots.push((u, g, y_acc));
        prev_u = u;
        prev_g = g;
    }
    let mut scale_ratio = 1.0_f64;
    if y_acc > 0.0 && y_target > 0.0 {
        let ratio = y_target / y_acc;
        if ratio.is_finite() && (ratio - 1.0).abs() <= 0.25 {
            scale_ratio = ratio;
            for (_, g, y) in &mut knots {
                *g *= ratio;
                *y *= ratio;
            }
        }
    }
    let spot_rate = knots.first().map_or(table.spot_rate, |&(_, g, _)| g);
    ConcaveHopCurve::Smooth(Box::new(SmoothConcaveCurve {
        knots,
        max_x: table.max_x,
        sampled_max_x: max_in_f,
        spot_rate,
        scale_ratio,
    }))
}

#[derive(Debug)]
struct CachedPathEntry {
    hops: SmallVec<[PathHop; 4]>,
    cp: CachedCp,
    spot_rate: Option<f64>,
    full_out: Option<f64>,
    model: Option<PathRelaxationModel>,
}

/// Per-solve lazy cache of path concave relaxation models shared across Stage-2 warm-starts
/// and all Stage-3 active-set re-optimizations on the same `(snapshot, amount_in)`.
///
/// Zero cross-request state: constructed fresh per trade and dropped at trade exit.
/// Interning a path ID performs ZERO AMM quotes; 17-point concave tables are built lazily ONLY
/// for non-CP paths or directed hops that are genuinely active or competitive with KKT.
#[derive(Debug)]
pub(crate) struct Stage3PathModelCache {
    amount_in: U256,
    total_f: f64,
    eps_in: U256,
    eps_f: f64,
    /// Per-hop guaranteed-input slippage tolerance (`HopInput::Guaranteed` in Stage-4 replay).
    max_slippage_bps: u16,
    /// Continuous retention factor `(10_000 - max_slippage_bps) / 10_000` applied between hops.
    inter_hop_keep: f64,
    /// Dense entries keyed by hop sequence; indexed by small path IDs `0..entries.len()`.
    entries: Vec<CachedPathEntry>,
    /// Per-directed-hop smooth concave curves shared across all coupled Stage-3 subsets.
    hop_curves: Vec<(PathHop, ConcaveHopCurve)>,
}

impl Stage3PathModelCache {
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new(amount_in: U256) -> Self {
        Self::with_slippage(amount_in, 0)
    }

    #[must_use]
    pub(crate) fn with_slippage(amount_in: U256, max_slippage_bps: u16) -> Self {
        let eps_in = amount_in
            .checked_div(U256::from(10_000u64))
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64));
        let keep_bps = 10_000u32.saturating_sub(u32::from(max_slippage_bps.min(10_000)));
        Self {
            amount_in,
            total_f: u256_to_f64(amount_in),
            eps_in,
            eps_f: u256_to_f64(eps_in).max(1.0),
            max_slippage_bps,
            inter_hop_keep: f64::from(keep_bps) / 10_000.0,
            entries: Vec::with_capacity(16),
            hop_curves: Vec::with_capacity(16),
        }
    }

    fn ensure_hop_curve_idx<'s>(
        &mut self,
        view: SnapshotView<'s>,
        hop: PathHop,
        max_in_f: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> usize {
        if let Some(pos) = self.hop_curves.iter().position(|(h, _)| *h == hop) {
            if self
                .hop_curves
                .get(pos)
                .is_some_and(|(_, c)| c.needs_widen(max_in_f))
            {
                let widened = build_smooth_concave_hop_curve(view, hop, max_in_f, hop_cache);
                if let Some((_, slot)) = self.hop_curves.get_mut(pos) {
                    *slot = widened;
                }
            }
            return pos;
        }
        let curve = build_smooth_concave_hop_curve(view, hop, max_in_f, hop_cache);
        let pos = self.hop_curves.len();
        self.hop_curves.push((hop, curve));
        pos
    }

    /// Returns a canonical dense ID `u32` for `path` with ZERO AMM quotes.
    pub(crate) fn intern_path_id(&mut self, path: &CandidatePath) -> u32 {
        if let Some(idx) = self.entries.iter().position(|e| e.hops == path.hops) {
            return u32::try_from(idx).unwrap_or(u32::MAX);
        }
        let idx = self.entries.len();
        self.entries.push(CachedPathEntry {
            hops: SmallVec::from_slice(&path.hops),
            cp: CachedCp::Unchecked,
            spot_rate: None,
            full_out: None,
            model: None,
        });
        u32::try_from(idx).unwrap_or(u32::MAX)
    }

    /// Records an already-computed exact single-path output at `amount_in` so FW seeding avoids
    /// re-quoting that path.
    pub(crate) fn seed_full_out(&mut self, path: &CandidatePath, out: U256) -> u32 {
        let id = self.intern_path_id(path);
        if let Ok(idx) = usize::try_from(id)
            && let Some(entry) = self.entries.get_mut(idx)
        {
            entry.full_out = Some(u256_to_f64(out));
        }
        id
    }

    fn ensure_cp(&mut self, view: SnapshotView<'_>, idx: usize, path: &CandidatePath) -> CachedCp {
        let Some(entry) = self.entries.get_mut(idx) else {
            return CachedCp::General;
        };
        if !matches!(entry.cp, CachedCp::Unchecked) {
            return entry.cp;
        }
        entry.cp = CpPathParams::extract(view, path).map_or(CachedCp::General, |cp| {
            entry.spot_rate = Some(cp.spot_rate);
            entry.full_out = Some(cp.eval_out(self.total_f));
            entry.model = Some(PathRelaxationModel::ConstantProduct(cp));
            CachedCp::Cp(cp)
        });
        entry.cp
    }

    fn ensure_spot_rate<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        let _ = self.ensure_cp(view, idx, path);
        let Some(entry) = self.entries.get_mut(idx) else {
            return 0.0;
        };
        if let Some(rate) = entry.spot_rate {
            return rate;
        }
        if let Some(cp) = CpPathParams::extract_chain(view, path, self.inter_hop_keep) {
            entry.spot_rate = Some(cp.spot_rate);
            entry.full_out = Some(cp.eval_out(self.total_f));
            entry.model = Some(PathRelaxationModel::ConstantProduct(cp));
            return cp.spot_rate;
        }
        let rate = evaluate_single_path_f64_with_cache_and_slippage(
            view,
            Some(path),
            self.eps_in,
            self.max_slippage_bps,
            hop_cache,
        ) / self.eps_f;
        let clean = if rate.is_finite() && rate > 0.0 {
            rate
        } else {
            0.0
        };
        entry.spot_rate = Some(clean);
        clean
    }

    fn ensure_full_out<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        let _ = self.ensure_cp(view, idx, path);
        let Some(entry) = self.entries.get_mut(idx) else {
            return 0.0;
        };
        if let Some(out) = entry.full_out {
            return out;
        }
        if let Some(cp) = CpPathParams::extract_chain(view, path, self.inter_hop_keep) {
            let out = cp.eval_out(self.total_f);
            entry.spot_rate = Some(cp.spot_rate);
            entry.full_out = Some(out);
            entry.model = Some(PathRelaxationModel::ConstantProduct(cp));
            return out;
        }
        let out = evaluate_single_path_f64_with_cache_and_slippage(
            view,
            Some(path),
            self.amount_in,
            self.max_slippage_bps,
            hop_cache,
        );
        let clean = if out.is_finite() && out > 0.0 {
            out
        } else {
            0.0
        };
        entry.full_out = Some(clean);
        clean
    }

    fn ensure_model_built<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) {
        let _ = self.ensure_cp(view, idx, path);
        if self
            .entries
            .get(idx)
            .is_none_or(|entry| entry.model.is_some())
        {
            return;
        }
        // Reuse an already-sampled 1-hop `ConcaveHopCurve` from Stage-2 coupled FW with ZERO
        // extra AMM quotes whenever its sampled domain covers `self.total_f`.
        let reused = if let [only_hop] = path.hops.as_slice() {
            self.hop_curves
                .iter()
                .find(|(h, c)| *h == *only_hop && !c.needs_widen(self.total_f))
                .map(|(_, c)| match c {
                    ConcaveHopCurve::Infeasible => PathRelaxationModel::Infeasible,
                    ConcaveHopCurve::ConstantProduct(cp) => {
                        PathRelaxationModel::ConstantProduct(*cp)
                    }
                    ConcaveHopCurve::Smooth(sc) => {
                        let inv = if sc.scale_ratio > 0.0 && sc.scale_ratio.is_finite() {
                            1.0 / sc.scale_ratio
                        } else {
                            1.0
                        };
                        let knots: SmallVec<[(f64, f64); 19]> =
                            sc.knots.iter().map(|&(u, g, _)| (u, g * inv)).collect();
                        PathRelaxationModel::ConcaveTable(Box::new(ConcavePathTable {
                            knots,
                            max_x: sc.max_x,
                            spot_rate: sc.spot_rate * inv,
                        }))
                    }
                })
        } else {
            None
        };
        let built = reused.unwrap_or_else(|| {
            PathRelaxationModel::build(
                view,
                path,
                self.amount_in,
                self.total_f,
                self.max_slippage_bps,
                self.inter_hop_keep,
                hop_cache,
            )
        });
        if let Some(entry) = self.entries.get_mut(idx) {
            entry.model = Some(built);
        }
    }

    fn ensure_model_inverse_marginal<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        target_lambda: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        self.ensure_model_built(view, idx, path, hop_cache);
        self.entries
            .get(idx)
            .and_then(|entry| entry.model.as_ref())
            .map_or(0.0, |m| m.inverse_marginal(target_lambda, self.total_f))
    }

    fn ensure_model_marginal_rate<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        at_in: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        self.ensure_model_built(view, idx, path, hop_cache);
        self.entries
            .get(idx)
            .and_then(|entry| entry.model.as_ref())
            .map_or(0.0, |m| m.marginal_rate(at_in))
    }

    /// Solves continuous split weights over `paths` returning `(index_in_paths, weight)` pairs
    /// (zero `CandidatePath` cloning!) using O(1) analytical CP or lazy cached concave tables.
    pub(crate) fn solve_split_weights<'s>(
        &mut self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<(IndexedWeights, ConvexBackendUsed, u32)> {
        let k = paths.len();
        if k < 2 || !self.total_f.is_finite() || self.total_f <= 0.0 {
            return None;
        }
        let mut model_ids: SmallVec<[usize; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
        for &path in paths {
            let id = self.intern_path_id(path);
            model_ids.push(usize::try_from(id).unwrap_or(usize::MAX));
        }

        if paths_are_edge_disjoint(paths)
            && let Some((weights, iters)) =
                self.solve_kkt_from_models(view, paths, &model_ids, hop_cache)
        {
            return Some((weights, ConvexBackendUsed::BracketedKkt, iters));
        }

        self.solve_fw_from_models(view, paths, &model_ids, hop_cache)
            .map(|(weights, iters)| {
                (
                    weights,
                    ConvexBackendUsed::DualDecompositionFrankWolfe,
                    iters,
                )
            })
    }

    /// Solves Stage-2 `ContinuousSplitCandidate` over `paths` while warming this cache for Stage 3.
    pub(crate) fn solve_fast_split_candidate<'s>(
        &mut self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Result<ContinuousSplitCandidate, RoutingError> {
        if paths.is_empty() || self.amount_in.is_zero() {
            return Err(RoutingError::Infeasible(
                "no candidate paths for fast convex split".to_owned(),
            ));
        }
        if paths.len() == 1 {
            let obj = evaluate_single_path_f64_with_cache_and_slippage(
                view,
                paths.first().copied(),
                self.amount_in,
                self.max_slippage_bps,
                hop_cache,
            );
            return materialize_split_candidate(
                paths,
                &[(0, SPLIT_WEIGHT_SCALE)],
                ConvexBackendUsed::SinglePathIncumbent,
                1,
                obj,
            );
        }

        let Some((indexed_weights, backend, iters)) =
            self.solve_split_weights(view, paths, hop_cache)
        else {
            return Err(RoutingError::Infeasible(
                "fast convex split produced no positive allocation".to_owned(),
            ));
        };
        materialize_split_candidate(paths, &indexed_weights, backend, iters, 0.0)
    }

    /// Returns `true` iff every path in `paths` is an exact, uncapped analytical constant-product
    /// curve (zero 17-point sampling, zero marginal interpolation, zero approximate capacity cap),
    /// so KKT sufficiency holds on the exact true AMM curves.
    #[must_use]
    pub(crate) fn all_paths_exact_analytical(&self, paths: &[&CandidatePath]) -> bool {
        !paths.is_empty()
            && paths.iter().all(|path| {
                self.entries
                    .iter()
                    .find(|entry| entry.hops == path.hops)
                    .is_some_and(
                        |entry| matches!(entry.cp, CachedCp::Cp(cp) if cp.max_in_cap.is_infinite()),
                    )
            })
    }

    fn solve_kkt_from_models<'s>(
        &mut self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        model_ids: &[usize],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<(IndexedWeights, u32)> {
        let k = model_ids.len();
        let mut cp_list: SmallVec<[CpPathParams; MAX_CANDIDATE_PATHS]> = SmallVec::new();
        let mut spot_rates: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
        let mut max_rate = 0.0_f64;

        for (&path, &mid) in paths.iter().zip(model_ids.iter()) {
            if let CachedCp::Cp(cp) = self.ensure_cp(view, mid, path) {
                cp_list.push(cp);
            }
            let s = self.ensure_spot_rate(view, mid, path, hop_cache);
            spot_rates.push(s);
            if s > max_rate {
                max_rate = s;
            }
        }
        if max_rate <= 0.0 {
            return None;
        }

        // Exact monotonic lower bound on lambda* from 1-hop CP paths alone (0 AMM quotes!),
        // then tightened by the single highest-spot path's marginal rate at `total_f` (reusing
        // any Stage-2 `hop_curves` entry with 0 quotes!). Any other path with `spot_rate <= lo`
        // provably gets zero KKT allocation and NEVER triggers a 17-quote table build.
        let mut lo = cp_kkt_lower_bound(&cp_list, self.total_f);
        let best_idx = spot_rates
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map_or(0, |(idx, _)| idx);
        if let (Some(&best_path), Some(&best_mid)) = (paths.get(best_idx), model_ids.get(best_idx))
        {
            let best_m = self.ensure_model_marginal_rate(
                view,
                best_mid,
                best_path,
                self.total_f * (1.0 - 1e-6),
                hop_cache,
            );
            if best_m.is_finite() && best_m > 0.0 {
                let single_lb = best_m * (1.0 - 1e-6);
                if single_lb > lo {
                    lo = single_lb;
                }
                let max_other_spot = spot_rates
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != best_idx)
                    .map(|(_, &s)| s)
                    .fold(0.0_f64, f64::max);
                if max_other_spot <= single_lb {
                    let mut out: IndexedWeights = SmallVec::new();
                    out.push((best_idx, SPLIT_WEIGHT_SCALE));
                    return Some((out, 1));
                }
            }
        }
        let mut hi = max_rate;
        let mut allocs: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
        let mut iters = 0u32;

        for _ in 0..24u8 {
            iters = iters.saturating_add(1);
            let mid = f64::midpoint(lo, hi);
            let mut sum_alloc = 0.0_f64;
            for (idx, ((&path, &model_id), &spot)) in paths
                .iter()
                .zip(model_ids.iter())
                .zip(spot_rates.iter())
                .enumerate()
            {
                let a = if spot <= mid {
                    0.0
                } else {
                    self.ensure_model_inverse_marginal(view, model_id, path, mid, hop_cache)
                };
                if let Some(slot) = allocs.get_mut(idx) {
                    *slot = a;
                }
                sum_alloc += a;
            }
            if sum_alloc > self.total_f {
                lo = mid;
            } else {
                hi = mid;
            }
            if (sum_alloc - self.total_f).abs() <= self.total_f * 1e-4 {
                break;
            }
        }

        quantize_ranked_allocs(&allocs, 1e-5).map(|out| (out, iters))
    }

    fn pick_fw_seed_index<'s>(
        &mut self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        model_ids: &[usize],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<usize> {
        let mut best_idx = 0usize;
        let mut best_val = 0.0_f64;
        for (idx, (&path, &mid)) in paths.iter().zip(model_ids.iter()).enumerate() {
            let v = self.ensure_full_out(view, mid, path, hop_cache);
            if v > best_val {
                best_val = v;
                best_idx = idx;
            }
        }
        if best_val <= 0.0 {
            let quarter_u = self.amount_in.wrapping_shr(2).max(U256::from(1u64));
            for (idx, &path) in paths.iter().enumerate() {
                let v = evaluate_single_path_f64_with_cache_and_slippage(
                    view,
                    Some(path),
                    quarter_u,
                    self.max_slippage_bps,
                    hop_cache,
                );
                if v > best_val {
                    best_val = v;
                    best_idx = idx;
                }
            }
        }
        (best_val > 0.0).then_some(best_idx)
    }

    fn eval_single_cached<'s>(
        &self,
        view: SnapshotView<'s>,
        path: &CandidatePath,
        mid: usize,
        amt_f: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        if amt_f <= 0.0 {
            return 0.0;
        }
        if let Some(entry) = self.entries.get(mid) {
            if let CachedCp::Cp(cp) = entry.cp {
                return cp.eval_out(amt_f);
            }
            if let Some(PathRelaxationModel::ConstantProduct(cp)) = entry.model {
                return cp.eval_out(amt_f);
            }
        }
        let Some(amt_u) = f64_to_u256_approx(amt_f) else {
            return 0.0;
        };
        if amt_u.is_zero() {
            return 0.0;
        }
        evaluate_single_path_f64_with_cache_and_slippage(
            view,
            Some(path),
            amt_u,
            self.max_slippage_bps,
            hop_cache,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Frank-Wolfe loop over cached relaxation models with incremental gradient updates"
    )]
    fn solve_fw_from_models<'s>(
        &mut self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        model_ids: &[usize],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<(IndexedWeights, u32)> {
        // Fast path: per-directed-hop smooth concave curves + exact coupled additive-input
        // forward pass and exact chain-rule gradient Pairwise Frank-Wolfe (ZERO `PoolStateOverlay`
        // allocations, ZERO `U256` replays inside FW!). Automatically returns `None` and falls
        // back to exact `PoolStateOverlay` FW whenever opposite-direction/multi-pair shared pools,
        // Curve metapools, or hop-DAG cycles are present.
        if let Some(res) = self.solve_fw_coupled_f64(view, paths, model_ids, hop_cache) {
            return Some(res);
        }

        let k = paths.len();
        let best_idx = self.pick_fw_seed_index(view, paths, model_ids, hop_cache)?;
        let mut spot_rates: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
        for (&path, &mid) in paths.iter().zip(model_ids.iter()) {
            spot_rates.push(self.ensure_spot_rate(view, mid, path, hop_cache));
        }

        let mut alpha: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
        if let Some(slot) = alpha.get_mut(best_idx) {
            *slot = 1.0;
        }

        let mut cur_obj = paths
            .get(best_idx)
            .zip(model_ids.get(best_idx))
            .map_or(0.0, |(&p, &mid)| {
                self.eval_single_cached(view, p, mid, self.total_f, hop_cache)
            });
        let mut grad: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_slice(&spot_rates);
        if let (Some(&seed_path), Some(&seed_mid)) = (paths.get(best_idx), model_ids.get(best_idx))
            && let Some(slot) = grad.get_mut(best_idx)
        {
            *slot =
                self.ensure_model_marginal_rate(view, seed_mid, seed_path, self.total_f, hop_cache);
        }

        let mut iters: u32 = 0;
        for iter in 0u32..32 {
            iters = iter.saturating_add(1);

            let Some((fw_idx, &fw_grad)) =
                grad.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))
            else {
                break;
            };
            let away_choice = grad
                .iter()
                .enumerate()
                .filter(|(idx, _)| alpha.get(*idx).copied().unwrap_or(0.0) > 1e-4)
                .min_by(|a, b| a.1.total_cmp(b.1));
            let Some((away_idx, &away_grad)) = away_choice else {
                break;
            };
            if fw_idx == away_idx || (fw_grad - away_grad) <= fw_grad.abs() * 1e-4 {
                break;
            }
            let max_step = alpha.get(away_idx).copied().unwrap_or(0.0);
            if max_step <= 1e-5 {
                break;
            }

            let (best_gamma, best_cand_obj) =
                if active_subset_is_disjoint_readonly(view.snapshot(), paths, &alpha, fw_idx) {
                    self.fw_line_search_disjoint(
                        view,
                        paths,
                        model_ids,
                        &alpha,
                        (fw_idx, away_idx),
                        (max_step, cur_obj),
                        hop_cache,
                    )
                } else {
                    fw_line_search_cached(
                        view,
                        paths,
                        &alpha,
                        (fw_idx, away_idx),
                        (max_step, cur_obj, self.total_f),
                        self.max_slippage_bps,
                        hop_cache,
                    )
                };
            if best_gamma <= 0.0 {
                break;
            }
            if let Some(sf) = alpha.get_mut(fw_idx) {
                *sf += best_gamma;
            }
            if let Some(sa) = alpha.get_mut(away_idx) {
                *sa = (*sa - best_gamma).max(0.0);
            }
            cur_obj = best_cand_obj;

            // Only `alpha[fw_idx]` and `alpha[away_idx]` changed; all other coordinates keep
            // bit-identical marginal rates.
            for changed in [fw_idx, away_idx] {
                if let (Some(&path), Some(&mid), Some(&spot), Some(a)) = (
                    paths.get(changed),
                    model_ids.get(changed),
                    spot_rates.get(changed),
                    alpha.get(changed).copied(),
                ) {
                    let rate = if a <= 1e-12 {
                        spot
                    } else {
                        self.ensure_model_marginal_rate(
                            view,
                            mid,
                            path,
                            a * self.total_f,
                            hop_cache,
                        )
                    };
                    if let Some(slot) = grad.get_mut(changed) {
                        *slot = rate;
                    }
                }
            }
        }

        quantize_ranked_allocs(&alpha, 1e-4).map(|out| (out, iters))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "disjoint Frank-Wolfe line search reusing prepared per-hop quote cache"
    )]
    fn fw_line_search_disjoint<'s>(
        &self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        model_ids: &[usize],
        alpha: &[f64],
        indices: (usize, usize),
        params: (f64, f64),
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> (f64, f64) {
        let (fw_idx, away_idx) = indices;
        let (max_step, cur_obj) = params;
        let mut fixed_other = 0.0_f64;
        for (idx, ((&path, &mid), &frac)) in paths
            .iter()
            .zip(model_ids.iter())
            .zip(alpha.iter())
            .enumerate()
        {
            if idx != fw_idx && idx != away_idx && frac > 1e-6 {
                fixed_other +=
                    self.eval_single_cached(view, path, mid, frac * self.total_f, hop_cache);
            }
        }
        let (Some(&fw_path), Some(&fw_mid), Some(&away_path), Some(&away_mid)) = (
            paths.get(fw_idx),
            model_ids.get(fw_idx),
            paths.get(away_idx),
            model_ids.get(away_idx),
        ) else {
            return (0.0, cur_obj);
        };
        let (Some(a_fw), Some(a_away)) = (alpha.get(fw_idx).copied(), alpha.get(away_idx).copied())
        else {
            return (0.0, cur_obj);
        };

        let mut best_gamma = 0.0_f64;
        let mut best_cand_obj = cur_obj;
        let mut step = max_step * 0.5;
        for _ in 0..8u8 {
            let fw_out = self.eval_single_cached(
                view,
                fw_path,
                fw_mid,
                (a_fw + step) * self.total_f,
                hop_cache,
            );
            let away_out = self.eval_single_cached(
                view,
                away_path,
                away_mid,
                (a_away - step).max(0.0) * self.total_f,
                hop_cache,
            );
            let val = fixed_other + fw_out + away_out;
            if val > best_cand_obj {
                best_cand_obj = val;
                best_gamma = step;
            } else if best_gamma > 0.0 {
                break;
            }
            step *= 0.5;
        }
        (best_gamma, best_cand_obj)
    }

    /// Evaluates coupled additive-input multi-path objectives and exact chain-rule gradients in
    /// `f64` using lazily built per-directed-hop [`ConcaveHopCurve`]s (up to `128` unique hops,
    /// zero `PoolStateOverlay` allocations inside FW!).
    ///
    /// Lazily builds hop curves ONLY for the incumbent seed path and paths whose cached spot-rate
    /// upper bound actually beats the active simplex's marginal rate (`grad_true[p] <= spot[p]`
    /// unconditionally for every concave hop DAG), avoiding wasted 18-quote curve sampling on
    /// dominated candidate paths.
    ///
    /// Returns `None` (triggering automatic fallback to exact `PoolStateOverlay` FW) whenever:
    /// - any pool is traversed in two different `(token_in, token_out)` directions across `paths`
    ///   (e.g., opposite-direction netting or multi-token reserve cross-coupling);
    /// - any hop uses a Curve metapool (`base_pool_id.is_some()` or `MetaPool` flavor);
    /// - the unique directed hop graph has `> 128` hops or a cycle; or
    /// - no feasible incumbent path exists.
    #[expect(
        clippy::too_many_lines,
        reason = "builds coupled hop DAG, topological order, lazy per-hop curves, exact chain-rule gradients, and Pairwise FW line search with zero heap allocations"
    )]
    fn solve_fw_coupled_f64<'s>(
        &mut self,
        view: SnapshotView<'s>,
        paths: &[&CandidatePath],
        model_ids: &[usize],
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Option<(IndexedWeights, u32)> {
        const INV_PHI: f64 = 0.618_033_988_749_894_9_f64;
        const MAX_COUPLED_HOPS: usize = 128;
        type HopUserList = SmallVec<[(usize, usize); 8]>;
        let k = paths.len();
        if !(2..=MAX_CANDIDATE_PATHS).contains(&k)
            || model_ids.len() != k
            || !self.total_f.is_finite()
            || self.total_f <= 0.0
        {
            return None;
        }

        // 1. Validate eligibility (same-direction-only shared pools, zero Curve metapools) and
        //    collect unique directed hops `0..num_hops` in deterministic canonical order.
        let mut unique_hops: SmallVec<[PathHop; 64]> = SmallVec::new();
        let mut path_hop_ids: SmallVec<[SmallVec<[usize; 4]>; MAX_CANDIDATE_PATHS]> =
            SmallVec::with_capacity(k);

        for &path in paths {
            if path.hops.is_empty() || path.hops.len() > 4 {
                return None;
            }
            let mut p_ids: SmallVec<[usize; 4]> = SmallVec::with_capacity(path.hops.len());
            for &hop in &path.hops {
                if is_curve_metapool(view.snapshot(), hop.pool_id) {
                    return None;
                }
                if let Some(existing) = unique_hops.iter().find(|h| h.pool_id == hop.pool_id)
                    && (existing.token_in != hop.token_in || existing.token_out != hop.token_out)
                {
                    return None;
                }
                let hid = if let Some(pos) = unique_hops.iter().position(|h| *h == hop) {
                    pos
                } else {
                    if unique_hops.len() >= MAX_COUPLED_HOPS {
                        return None;
                    }
                    let pos = unique_hops.len();
                    unique_hops.push(hop);
                    pos
                };
                if p_ids.contains(&hid) {
                    return None;
                }
                p_ids.push(hid);
            }
            path_hop_ids.push(p_ids);
        }

        let num_hops = unique_hops.len();
        // 2. Topological sort of the hop DAG (`<= 128` nodes) via deterministic Kahn's algorithm.
        let mut adj: SmallVec<[u128; 64]> = SmallVec::from_elem(0, num_hops);
        let mut indeg: SmallVec<[u16; 64]> = SmallVec::from_elem(0, num_hops);
        for p_ids in &path_hop_ids {
            for pair in p_ids.windows(2) {
                if let (Some(&u), Some(&v)) = (pair.first(), pair.get(1)) {
                    let bit = 1u128.checked_shl(u32::try_from(v).ok()?)?;
                    if let Some(mask) = adj.get_mut(u)
                        && (*mask & bit) == 0
                    {
                        *mask |= bit;
                        if let Some(d) = indeg.get_mut(v) {
                            *d = d.saturating_add(1);
                        }
                    }
                }
            }
        }
        let mut topo: SmallVec<[usize; 64]> = SmallVec::with_capacity(num_hops);
        let mut queue: SmallVec<[usize; 64]> = SmallVec::new();
        for (h, &d) in indeg.iter().enumerate() {
            if d == 0 {
                queue.push(h);
            }
        }
        let mut q_head = 0usize;
        while let Some(&u) = queue.get(q_head) {
            q_head = q_head.saturating_add(1);
            topo.push(u);
            let mask = adj.get(u).copied().unwrap_or(0);
            for (v, deg) in indeg.iter_mut().enumerate() {
                if let Ok(shift) = u32::try_from(v)
                    && let Some(bit) = 1u128.checked_shl(shift)
                    && (mask & bit) != 0
                {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push(v);
                    }
                }
            }
        }
        if topo.len() != num_hops {
            return None; // Cyclic hop dependency across paths -> fall back to PoolStateOverlay.
        }

        // Pre-index each hop's user `(path_idx, leg_idx)` list in canonical sequential replay
        // order (`p_0 < p_1 < ...`) for fast zero-alloc sweeps, and flag shared nonterminal hops
        // (where `replay_split_sequential` updates pool reserves between paths feeding diverging
        // downstream legs).
        let mut hop_users: SmallVec<[HopUserList; 64]> = SmallVec::with_capacity(num_hops);
        for _ in 0..num_hops {
            hop_users.push(SmallVec::new());
        }
        for (p_idx, p_ids) in path_hop_ids.iter().enumerate() {
            for (leg, &h) in p_ids.iter().enumerate() {
                if let Some(users) = hop_users.get_mut(h) {
                    users.push((p_idx, leg));
                }
            }
        }
        let mut hop_is_nonterminal_shared: SmallVec<[bool; 64]> = SmallVec::with_capacity(num_hops);
        let mut hop_user_offsets: SmallVec<[usize; 64]> = SmallVec::with_capacity(num_hops);
        let mut total_shared_nonterminal_users = 0usize;
        let mut has_shared_nonterminal = false;
        for users in &hop_users {
            let is_nonterminal_shared = users.len() > 1
                && users.iter().any(|&(p_idx, leg)| {
                    path_hop_ids
                        .get(p_idx)
                        .is_some_and(|ids| leg.saturating_add(1) < ids.len())
                });
            hop_is_nonterminal_shared.push(is_nonterminal_shared);
            hop_user_offsets.push(total_shared_nonterminal_users);
            if is_nonterminal_shared {
                has_shared_nonterminal = true;
                total_shared_nonterminal_users =
                    total_shared_nonterminal_users.saturating_add(users.len());
            }
        }

        // 3. Reuse cached incumbent seed + spot-rate upper bounds (`self.entries` already warm!).
        let best_idx = self.pick_fw_seed_index(view, paths, model_ids, hop_cache)?;
        let mut spot_rates: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
        for (&path, &mid) in paths.iter().zip(model_ids.iter()) {
            spot_rates.push(self.ensure_spot_rate(view, mid, path, hop_cache));
        }

        // Lazily realized hop curves: only build 18-quote `SmoothConcaveCurve`s for hops belonging
        // to the incumbent seed and paths that actually win `argmax_p grad_or_ub[p]`.
        let mut hop_max_in: SmallVec<[f64; 64]> = SmallVec::from_elem(0.0, num_hops);
        let mut curve_indices: SmallVec<[Option<usize>; 64]> = SmallVec::from_elem(None, num_hops);
        let mut path_ready: SmallVec<[bool; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(false, k);

        let realize_path_hops =
            |cache: &mut Self,
             p_idx: usize,
             hop_max_in_buf: &mut [f64],
             curve_idx_buf: &mut [Option<usize>],
             ready_buf: &mut [bool],
             hcache: &mut PreparedHopQuoteCache<'s>| {
                let Some(p_ids) = path_hop_ids.get(p_idx) else {
                    return;
                };
                let mut req_in = cache.total_f;
                for (leg, &h) in p_ids.iter().enumerate() {
                    if leg > 0 {
                        req_in *= 1.25;
                    }
                    let prev_max = hop_max_in_buf.get(h).copied().unwrap_or(0.0);
                    let target_in = prev_max.max(req_in);
                    if let Some(slot) = hop_max_in_buf.get_mut(h) {
                        *slot = target_in;
                    }
                    if target_in <= 0.0 || !target_in.is_finite() {
                        req_in = 0.0;
                        continue;
                    }
                    let needs_build = match curve_idx_buf.get(h).copied().flatten() {
                        None => true,
                        Some(cidx) => cache
                            .hop_curves
                            .get(cidx)
                            .is_none_or(|(_, c)| c.needs_widen(target_in)),
                    };
                    let cidx = if needs_build {
                        let Some(&hop) = unique_hops.get(h) else {
                            req_in = 0.0;
                            continue;
                        };
                        let idx = cache.ensure_hop_curve_idx(view, hop, target_in, hcache);
                        if let Some(slot) = curve_idx_buf.get_mut(h) {
                            *slot = Some(idx);
                        }
                        idx
                    } else if let Some(idx) = curve_idx_buf.get(h).copied().flatten() {
                        idx
                    } else {
                        req_in = 0.0;
                        continue;
                    };
                    let (out_max, _) = cache
                        .hop_curves
                        .get(cidx)
                        .map_or((0.0, 0.0), |(_, c)| c.eval_out_and_deriv(target_in));
                    req_in = if out_max.is_finite() && out_max > 0.0 {
                        out_max
                    } else {
                        0.0
                    };
                }
                if let Some(slot) = ready_buf.get_mut(p_idx) {
                    *slot = true;
                }
            };

        let total_f = self.total_f;
        let inter_hop_keep = self.inter_hop_keep;
        let hop_scale = |p_idx: usize, leg: usize| -> f64 {
            if path_hop_ids
                .get(p_idx)
                .is_some_and(|ids| leg.saturating_add(1) < ids.len())
            {
                inter_hop_keep
            } else {
                1.0
            }
        };
        let eval_coupled = |hop_curves: &[(PathHop, ConcaveHopCurve)],
                            curve_idx_buf: &[Option<usize>],
                            ready_buf: &[bool],
                            alpha: &[f64],
                            grad_out: Option<&mut [f64]>|
         -> f64 {
            let need_grad = grad_out.is_some();
            let mut leg_flow: SmallVec<[[f64; 5]; MAX_CANDIDATE_PATHS]> =
                SmallVec::from_elem([0.0; 5], k);
            for (p_idx, &a) in alpha.iter().enumerate() {
                if a > 0.0
                    && let Some(row) = leg_flow.get_mut(p_idx)
                {
                    row[0] = a * total_f;
                }
            }
            let mut hop_deriv: SmallVec<[f64; 64]> = SmallVec::from_elem(0.0, num_hops);
            let mut user_g_pairs: SmallVec<[(f64, f64); 128]> = if need_grad {
                SmallVec::from_elem((0.0, 0.0), total_shared_nonterminal_users)
            } else {
                SmallVec::new()
            };

            for &h in &topo {
                let Some(cidx) = curve_idx_buf.get(h).copied().flatten() else {
                    continue;
                };
                let Some((_, curve)) = hop_curves.get(cidx) else {
                    continue;
                };
                let users = hop_users.get(h).map_or(&[][..], SmallVec::as_slice);
                if users.len() == 1 {
                    let Some(&(p_idx, leg)) = users.first() else {
                        continue;
                    };
                    let fin = leg_flow
                        .get(p_idx)
                        .and_then(|r| r.get(leg))
                        .copied()
                        .unwrap_or(0.0);
                    if fin <= 0.0 && !(need_grad && ready_buf.get(p_idx).copied().unwrap_or(false))
                    {
                        continue;
                    }
                    let (y, g) = curve.eval_out_and_deriv(fin);
                    if let Some(sg) = hop_deriv.get_mut(h) {
                        *sg = g;
                    }
                    if fin > 0.0
                        && let Some(dst_slot) = leg_flow
                            .get_mut(p_idx)
                            .and_then(|r| r.get_mut(leg.saturating_add(1)))
                    {
                        *dst_slot = y * hop_scale(p_idx, leg);
                    }
                } else if !hop_is_nonterminal_shared.get(h).copied().unwrap_or(false) {
                    // Shared terminal hop: sequential incremental outputs telescope to exact
                    // `F_h(sum_j x_j)` with identical marginal derivative `F'_h(sum_j x_j)`.
                    let mut total_x = 0.0_f64;
                    for &(p_idx, leg) in users {
                        if let Some(v) = leg_flow.get(p_idx).and_then(|r| r.get(leg)) {
                            total_x += *v;
                        }
                    }
                    if total_x <= 0.0 && !need_grad {
                        continue;
                    }
                    let (y, g) = curve.eval_out_and_deriv(total_x);
                    if let Some(sg) = hop_deriv.get_mut(h) {
                        *sg = g;
                    }
                    if total_x > 0.0 {
                        let avg = y / total_x;
                        for &(p_idx, leg) in users {
                            let fin = leg_flow
                                .get(p_idx)
                                .and_then(|r| r.get(leg))
                                .copied()
                                .unwrap_or(0.0);
                            if fin > 0.0
                                && let Some(dst_slot) = leg_flow
                                    .get_mut(p_idx)
                                    .and_then(|r| r.get_mut(leg.saturating_add(1)))
                            {
                                *dst_slot = fin * avg;
                            }
                        }
                    }
                } else {
                    // Shared nonterminal hop: exact sequential replay pricing `y_j = F_h(C_{j+1})
                    // - F_h(C_j)` in canonical path order `p_0 < p_1 < ...`, matching
                    // `replay_split_at_guaranteed_inputs` verbatim.
                    let base_off = hop_user_offsets.get(h).copied().unwrap_or(0);
                    let mut cum_x = 0.0_f64;
                    let mut prev_y = 0.0_f64;
                    let mut prev_g = if need_grad {
                        curve.eval_out_and_deriv(0.0).1
                    } else {
                        0.0
                    };
                    for (u_pos, &(p_idx, leg)) in users.iter().enumerate() {
                        let fin = leg_flow
                            .get(p_idx)
                            .and_then(|r| r.get(leg))
                            .copied()
                            .unwrap_or(0.0);
                        if fin > 0.0 {
                            cum_x += fin;
                            let (y_cum, g_cum) = curve.eval_out_and_deriv(cum_x);
                            if let Some(dst_slot) = leg_flow
                                .get_mut(p_idx)
                                .and_then(|r| r.get_mut(leg.saturating_add(1)))
                            {
                                *dst_slot = (y_cum - prev_y).max(0.0) * hop_scale(p_idx, leg);
                            }
                            if need_grad
                                && let Some(slot) =
                                    user_g_pairs.get_mut(base_off.saturating_add(u_pos))
                            {
                                *slot = (prev_g, g_cum);
                            }
                            prev_y = y_cum;
                            prev_g = g_cum;
                        } else if need_grad
                            && let Some(slot) = user_g_pairs.get_mut(base_off.saturating_add(u_pos))
                        {
                            *slot = (prev_g, prev_g);
                        }
                    }
                }
            }

            let mut total_obj = 0.0_f64;
            for (p_idx, p_ids) in path_hop_ids.iter().enumerate() {
                total_obj += leg_flow
                    .get(p_idx)
                    .and_then(|r| r.get(p_ids.len()))
                    .copied()
                    .unwrap_or(0.0);
            }

            if let Some(grad) = grad_out {
                let mut leg_adj: SmallVec<[[f64; 5]; MAX_CANDIDATE_PATHS]> =
                    SmallVec::from_elem([0.0; 5], k);
                let mut force_realize: SmallVec<[bool; MAX_CANDIDATE_PATHS]> =
                    SmallVec::from_elem(false, k);
                for (p_idx, p_ids) in path_hop_ids.iter().enumerate() {
                    if ready_buf.get(p_idx).copied().unwrap_or(false)
                        && let Some(slot) =
                            leg_adj.get_mut(p_idx).and_then(|r| r.get_mut(p_ids.len()))
                    {
                        *slot = 1.0;
                    }
                }
                for &h in topo.iter().rev() {
                    if curve_idx_buf.get(h).copied().flatten().is_none() {
                        continue;
                    }
                    let users = hop_users.get(h).map_or(&[][..], SmallVec::as_slice);
                    if hop_is_nonterminal_shared.get(h).copied().unwrap_or(false) {
                        // Exact reverse-mode adjoint of sequential incremental pricing:
                        // `dJ/dx_j = a_out[j] * g_{j+1} + sum_{i > j} a_out[i] * (g_{i+1} - g_i)`.
                        let base_off = hop_user_offsets.get(h).copied().unwrap_or(0);
                        let mut suffix_shift = 0.0_f64;
                        let mut saw_neg_adj = false;
                        for (u_pos, &(p_idx, leg)) in users.iter().enumerate().rev() {
                            let (g_before, g_after) = user_g_pairs
                                .get(base_off.saturating_add(u_pos))
                                .copied()
                                .unwrap_or((0.0, 0.0));
                            let a_out = leg_adj
                                .get(p_idx)
                                .and_then(|r| r.get(leg.saturating_add(1)))
                                .copied()
                                .unwrap_or(0.0)
                                * hop_scale(p_idx, leg);
                            if a_out < 0.0 {
                                saw_neg_adj = true;
                            }
                            if ready_buf.get(p_idx).copied().unwrap_or(false)
                                && let Some(slot) =
                                    leg_adj.get_mut(p_idx).and_then(|r| r.get_mut(leg))
                            {
                                *slot = a_out.mul_add(g_after, suffix_shift);
                            }
                            suffix_shift = a_out.mul_add(g_after - g_before, suffix_shift);
                        }
                        if saw_neg_adj {
                            for &(p_idx, _) in users {
                                if !ready_buf.get(p_idx).copied().unwrap_or(false)
                                    && let Some(slot) = force_realize.get_mut(p_idx)
                                {
                                    *slot = true;
                                }
                            }
                        }
                    } else {
                        let g = hop_deriv.get(h).copied().unwrap_or(0.0);
                        for &(p_idx, leg) in users {
                            if !ready_buf.get(p_idx).copied().unwrap_or(false) {
                                continue;
                            }
                            let a_out = leg_adj
                                .get(p_idx)
                                .and_then(|r| r.get(leg.saturating_add(1)))
                                .copied()
                                .unwrap_or(0.0)
                                * hop_scale(p_idx, leg);
                            if let Some(slot) = leg_adj.get_mut(p_idx).and_then(|r| r.get_mut(leg))
                            {
                                *slot = a_out * g;
                            }
                        }
                    }
                }
                for (p_idx, g_slot) in grad.iter_mut().enumerate().take(k) {
                    *g_slot = if ready_buf.get(p_idx).copied().unwrap_or(false) {
                        leg_adj
                            .get(p_idx)
                            .and_then(|r| r.first())
                            .copied()
                            .unwrap_or(0.0)
                    } else if force_realize.get(p_idx).copied().unwrap_or(false) {
                        f64::INFINITY
                    } else {
                        // Exact upper bound (`grad_true[p] <= spot_rate[p]`) when downstream
                        // adjoints are nonnegative, with 0.5% cushion for discretization at
                        // `eps_in`; triggers lazy realization ONLY if this path can beat the
                        // active simplex!
                        spot_rates.get(p_idx).copied().unwrap_or(0.0) * 1.005
                    };
                }
            }

            total_obj
        };

        // 4. Realize ONLY the incumbent seed path's hops first.
        realize_path_hops(
            self,
            best_idx,
            &mut hop_max_in,
            &mut curve_indices,
            &mut path_ready,
            hop_cache,
        );
        let mut alpha: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
        if let Some(slot) = alpha.get_mut(best_idx) {
            *slot = 1.0;
        }
        let mut grad: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
        let mut cur_obj = eval_coupled(
            &self.hop_curves,
            &curve_indices,
            &path_ready,
            &alpha,
            Some(&mut grad),
        );
        if cur_obj <= 0.0 || !cur_obj.is_finite() {
            return None;
        }

        // 5. Exact Lazy-Realization Pairwise Frank-Wolfe with 1D golden-section line search on
        //    the `C^1` coupled objective (converges smoothly without gradient/objective oscillation!).
        let mut cand_alpha: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
        let mut fw_steps = 0u32;
        let mut lazy_realizations = 0usize;
        while fw_steps < 32 {
            let Some((fw_idx, &fw_grad)) =
                grad.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))
            else {
                break;
            };
            let away_choice = grad
                .iter()
                .enumerate()
                .filter(|(idx, _)| alpha.get(*idx).copied().unwrap_or(0.0) > 1e-5)
                .min_by(|a, b| a.1.total_cmp(b.1));
            let Some((away_idx, &away_grad)) = away_choice else {
                break;
            };
            if fw_idx == away_idx || (fw_grad - away_grad) <= fw_grad.abs() * 1e-5 {
                break;
            }
            if !path_ready.get(fw_idx).copied().unwrap_or(false) {
                if lazy_realizations >= k {
                    break;
                }
                lazy_realizations = lazy_realizations.saturating_add(1);
                realize_path_hops(
                    self,
                    fw_idx,
                    &mut hop_max_in,
                    &mut curve_indices,
                    &mut path_ready,
                    hop_cache,
                );
                cur_obj = eval_coupled(
                    &self.hop_curves,
                    &curve_indices,
                    &path_ready,
                    &alpha,
                    Some(&mut grad),
                );
                continue;
            }

            fw_steps = fw_steps.saturating_add(1);
            let max_step = alpha.get(away_idx).copied().unwrap_or(0.0);
            if max_step <= 1e-6 {
                break;
            }

            let eval_at = |gamma: f64, buf: &mut [f64]| -> f64 {
                buf.copy_from_slice(&alpha);
                if let Some(sf) = buf.get_mut(fw_idx) {
                    *sf += gamma;
                }
                if let Some(sa) = buf.get_mut(away_idx) {
                    *sa = (*sa - gamma).max(0.0);
                }
                eval_coupled(&self.hop_curves, &curve_indices, &path_ready, buf, None)
            };

            let mut lo = 0.0_f64;
            let mut hi = max_step;
            let mut c = INV_PHI.mul_add(-(hi - lo), hi);
            let mut d = INV_PHI.mul_add(hi - lo, lo);
            let mut fc = eval_at(c, &mut cand_alpha);
            let mut fd = eval_at(d, &mut cand_alpha);
            for _ in 0..10u8 {
                if fc < fd {
                    lo = c;
                    c = d;
                    fc = fd;
                    d = INV_PHI.mul_add(hi - lo, lo);
                    fd = eval_at(d, &mut cand_alpha);
                } else {
                    hi = d;
                    d = c;
                    fd = fc;
                    c = INV_PHI.mul_add(-(hi - lo), hi);
                    fc = eval_at(c, &mut cand_alpha);
                }
            }
            let f_hi = eval_at(max_step, &mut cand_alpha);
            let mut best_gamma = f64::midpoint(lo, hi);
            let mut best_val = eval_at(best_gamma, &mut cand_alpha);
            if fc > best_val {
                best_val = fc;
                best_gamma = c;
            }
            if fd > best_val {
                best_val = fd;
                best_gamma = d;
            }
            if f_hi > best_val {
                best_val = f_hi;
                best_gamma = max_step;
            }

            if best_val <= cur_obj || best_gamma <= 1e-7 {
                break;
            }
            if let Some(sf) = alpha.get_mut(fw_idx) {
                *sf += best_gamma;
            }
            if let Some(sa) = alpha.get_mut(away_idx) {
                *sa = (*sa - best_gamma).max(0.0);
            }
            cur_obj = eval_coupled(
                &self.hop_curves,
                &curve_indices,
                &path_ready,
                &alpha,
                Some(&mut grad),
            );
        }

        let iters = fw_steps.max(1);
        let order = if has_shared_nonterminal {
            AllocOrder::PreservePathIndex
        } else {
            AllocOrder::ByWeightDesc
        };
        quantize_ranked_allocs_ordered(&alpha, 1e-4, order).map(|out| (out, iters))
    }
}

fn is_curve_metapool(snapshot: &PoolSnapshot, pool_id: PoolId) -> bool {
    snapshot.csr.locator(pool_id).is_some_and(|loc| {
        loc.protocol_tag == PoolKindTag::CurveNg
            && usize::try_from(loc.row_index).is_ok_and(|row| {
                snapshot.curve_ng.base_pool_id_at(row).is_some()
                    || snapshot.curve_ng.flavor_at(row) == Some(CurveStableFlavor::MetaPool)
            })
    })
}

fn cp_kkt_lower_bound(cp_list: &[CpPathParams], total_f: f64) -> f64 {
    if cp_list.is_empty() || total_f <= 0.0 {
        return 0.0;
    }
    let mut max_cp_rate = 0.0_f64;
    let mut cap_sum = 0.0_f64;
    for &cp in cp_list {
        if cp.spot_rate > max_cp_rate {
            max_cp_rate = cp.spot_rate;
        }
        cap_sum += total_f.min(cp.max_in_cap);
    }
    if max_cp_rate <= 0.0 || cap_sum <= total_f {
        return 0.0;
    }
    let mut lo = 0.0_f64;
    let mut hi = max_cp_rate;
    for _ in 0..24u8 {
        let mid = f64::midpoint(lo, hi);
        let mut sum = 0.0_f64;
        for &cp in cp_list {
            sum += cp.inverse_marginal(mid, total_f);
        }
        if sum > total_f {
            lo = mid;
        } else {
            hi = mid;
        }
        if (sum - total_f).abs() <= total_f * 1e-4 {
            break;
        }
    }
    // Conservative 0.999 margin ensures floating rounding never prunes a borderline path.
    (lo * 0.999).max(0.0)
}

fn active_subset_is_disjoint_readonly(
    snapshot: &PoolSnapshot,
    paths: &[&CandidatePath],
    alpha: &[f64],
    fw_idx: usize,
) -> bool {
    let mut seen: SmallVec<[PoolId; 16]> = SmallVec::new();
    let mut total_hops = 0usize;
    let mut has_curve_meta = false;
    for (idx, &path) in paths.iter().enumerate() {
        if idx != fw_idx && alpha.get(idx).copied().unwrap_or(0.0) <= 1e-6 {
            continue;
        }
        for &hop in &path.hops {
            total_hops = total_hops.saturating_add(1);
            if seen.contains(&hop.pool_id) {
                return false;
            }
            seen.push(hop.pool_id);
            if !has_curve_meta
                && snapshot.csr.locator(hop.pool_id).is_some_and(|loc| {
                    loc.protocol_tag == PoolKindTag::CurveNg
                        && usize::try_from(loc.row_index)
                            .ok()
                            .and_then(|row| snapshot.curve_ng.base_pool_id_at(row))
                            .is_some()
                })
            {
                has_curve_meta = true;
            }
        }
    }
    total_hops <= 1 || !has_curve_meta
}

#[derive(Clone, Copy)]
enum UnchangedPreState {
    Zero,
    Complete(f64),
    AtCoupled {
        first_coupled_hop: usize,
        amount: U256,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurveMetaPresence {
    Absent,
    Present,
}

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "hot hop dispatcher choosing prepared cache, read-only last-touch overlay quote, or mutating overlay step"
)]
fn eval_fw_hop(
    hop: PathHop,
    cur: U256,
    coupled_pools: &[PoolId],
    last_touch_pos: &[(PoolId, usize, usize)],
    active_pos: usize,
    hop_idx: usize,
    curve_meta: CurveMetaPresence,
    hop_cache: &mut PreparedHopQuoteCache<'_>,
    overlay: &mut PoolStateOverlay<'_>,
) -> Option<U256> {
    if !coupled_pools.contains(&hop.pool_id) {
        return hop_cache.quote_hop(hop, cur).ok().map(|res| res.amount_out);
    }
    if curve_meta == CurveMetaPresence::Absent
        && last_touch_pos
            .iter()
            .any(|&(pid, pos, h)| pid == hop.pool_id && pos == active_pos && h == hop_idx)
    {
        return overlay.quote_hop(hop, cur).ok().map(|res| res.amount_out);
    }
    overlay.execute_hop(hop, cur).ok().map(|res| res.amount_out)
}

#[inline]
fn apply_inter_hop_slippage(
    amount_out: U256,
    hop_idx: usize,
    num_hops: usize,
    max_slippage_bps: u16,
) -> Option<U256> {
    if max_slippage_bps > 0 && hop_idx.saturating_add(1) < num_hops {
        let floored = apply_slippage_floor(amount_out, max_slippage_bps).ok()?;
        (!floored.is_zero()).then_some(floored)
    } else {
        Some(amount_out)
    }
}

#[inline]
fn eval_disjoint_path_f64(
    path: &CandidatePath,
    frac: f64,
    total_f: f64,
    max_slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'_>,
) -> Option<f64> {
    if frac <= 1e-6 {
        return Some(0.0);
    }
    let amt_in = f64_to_u256_approx(frac * total_f)?;
    if amt_in.is_zero() {
        return Some(0.0);
    }
    let mut cur = amt_in;
    for (hop_idx, &hop) in path.hops.iter().enumerate() {
        let out = hop_cache.quote_hop(hop, cur).ok()?.amount_out;
        cur = apply_inter_hop_slippage(out, hop_idx, path.hops.len(), max_slippage_bps)?;
    }
    Some(u256_to_f64(cur))
}

/// Bit-exact cached backtracking line search along `e_{fw_idx} - e_{away_idx}` for Frank-Wolfe.
///
/// Preserves identical sequential pool-mutation order and IEEE-754 summation order vs full
/// `PoolStateOverlay` replay while avoiding redundant work across the 8 line-search probes:
/// 1. Uncoupled pools run directly through [`PreparedHopQuoteCache`].
/// 2. Active paths strictly before `min(fw_idx, away_idx)` execute ONCE into a read-only
///    `prefix_overlay`; each step runs on a zero-clone child [`PoolStateOverlay::from_parent`].
/// 3. Unchanged paths at `idx > min(fw_idx, away_idx)` execute their uncoupled prefix hops ONCE
///    before the 8-step loop, and final touches of coupled pools skip post-state capture via
///    [`PoolStateOverlay::quote_hop`].
#[expect(
    clippy::too_many_lines,
    reason = "hybrid disjoint / prefix-checkpointed coupled Frank-Wolfe line search"
)]
fn fw_line_search_cached<'s>(
    view: SnapshotView<'s>,
    paths: &[&CandidatePath],
    alpha: &[f64],
    indices: (usize, usize),
    params: (f64, f64, f64),
    max_slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> (f64, f64) {
    let (fw_idx, away_idx) = indices;
    let (max_step, cur_obj, total_f) = params;
    let (Some(a_fw), Some(a_away)) = (alpha.get(fw_idx).copied(), alpha.get(away_idx).copied())
    else {
        return (0.0, cur_obj);
    };

    let mut active_indices: SmallVec<[usize; MAX_CANDIDATE_PATHS]> = SmallVec::new();
    for idx in 0..paths.len() {
        if idx == fw_idx || idx == away_idx || alpha.get(idx).copied().unwrap_or(0.0) > 1e-6 {
            active_indices.push(idx);
        }
    }

    let snapshot = view.snapshot();
    let mut seen_once: SmallVec<[PoolId; 32]> = SmallVec::new();
    let mut coupled_pools: SmallVec<[PoolId; 16]> = SmallVec::new();
    let mut has_curve_meta = false;
    for &idx in &active_indices {
        let Some(&path) = paths.get(idx) else {
            continue;
        };
        for &hop in &path.hops {
            if seen_once.contains(&hop.pool_id) {
                if !coupled_pools.contains(&hop.pool_id) {
                    coupled_pools.push(hop.pool_id);
                }
            } else {
                seen_once.push(hop.pool_id);
            }
            if !has_curve_meta
                && snapshot.csr.locator(hop.pool_id).is_some_and(|loc| {
                    loc.protocol_tag == PoolKindTag::CurveNg
                        && usize::try_from(loc.row_index)
                            .ok()
                            .and_then(|row| snapshot.curve_ng.base_pool_id_at(row))
                            .is_some()
                })
            {
                has_curve_meta = true;
            }
        }
    }
    if has_curve_meta {
        for &pid in &seen_once {
            if snapshot
                .csr
                .locator(pid)
                .is_some_and(|loc| loc.protocol_tag == PoolKindTag::CurveNg)
                && !coupled_pools.contains(&pid)
            {
                coupled_pools.push(pid);
            }
        }
    }

    let mut best_gamma = 0.0_f64;
    let mut best_cand_obj = cur_obj;
    let mut step = max_step * 0.5;

    // Fast path 1: all active hops are pool-disjoint (zero PoolStateOverlay needed!).
    if coupled_pools.is_empty() {
        let mut unchanged_outs: SmallVec<[f64; 16]> = SmallVec::with_capacity(active_indices.len());
        for &idx in &active_indices {
            if idx == fw_idx || idx == away_idx {
                unchanged_outs.push(0.0);
                continue;
            }
            let Some(&path) = paths.get(idx) else {
                return (0.0, cur_obj);
            };
            let frac = alpha.get(idx).copied().unwrap_or(0.0);
            let Some(out) =
                eval_disjoint_path_f64(path, frac, total_f, max_slippage_bps, hop_cache)
            else {
                return (0.0, cur_obj);
            };
            unchanged_outs.push(out);
        }
        let (Some(&fw_path), Some(&away_path)) = (paths.get(fw_idx), paths.get(away_idx)) else {
            return (0.0, cur_obj);
        };
        for _ in 0..8u8 {
            let fw_opt =
                eval_disjoint_path_f64(fw_path, a_fw + step, total_f, max_slippage_bps, hop_cache);
            let away_opt = if fw_opt.is_some() {
                eval_disjoint_path_f64(
                    away_path,
                    (a_away - step).max(0.0),
                    total_f,
                    max_slippage_bps,
                    hop_cache,
                )
            } else {
                None
            };
            let val = if let (Some(fw_out), Some(away_out)) = (fw_opt, away_opt) {
                let mut total = 0.0_f64;
                for (pos, &idx) in active_indices.iter().enumerate() {
                    if idx == fw_idx {
                        total += fw_out;
                    } else if idx == away_idx {
                        total += away_out;
                    } else {
                        total += unchanged_outs.get(pos).copied().unwrap_or(0.0);
                    }
                }
                total
            } else {
                0.0
            };
            if val > best_cand_obj {
                best_cand_obj = val;
                best_gamma = step;
            }
            step *= 0.5;
        }
        return (best_gamma, best_cand_obj);
    }

    // Fast path 2: coupled pools exist — checkpoint prefix before `min(fw_idx, away_idx)` ONCE,
    // pre-execute uncoupled prefixes of unchanged suffix paths ONCE, and skip post-state capture
    // on each coupled pool's final touch.
    let curve_meta = if has_curve_meta {
        CurveMetaPresence::Present
    } else {
        CurveMetaPresence::Absent
    };
    let mut last_touch_pos: SmallVec<[(PoolId, usize, usize); 16]> = SmallVec::new();
    if curve_meta == CurveMetaPresence::Absent {
        for (active_pos, &idx) in active_indices.iter().enumerate() {
            let Some(&path) = paths.get(idx) else {
                continue;
            };
            for (hop_idx, &hop) in path.hops.iter().enumerate() {
                if !coupled_pools.contains(&hop.pool_id) {
                    continue;
                }
                if let Some(entry) = last_touch_pos.iter_mut().find(|e| e.0 == hop.pool_id) {
                    entry.1 = active_pos;
                    entry.2 = hop_idx;
                } else {
                    last_touch_pos.push((hop.pool_id, active_pos, hop_idx));
                }
            }
        }
    }

    let min_changed = fw_idx.min(away_idx);
    let mut prefix_overlay = PoolStateOverlay::from_view(view);
    let mut prefix_total_out = 0.0_f64;
    let mut suffix_start = 0usize;

    for (active_pos, &idx) in active_indices.iter().enumerate() {
        if idx >= min_changed {
            suffix_start = active_pos;
            break;
        }
        suffix_start = active_pos.saturating_add(1);
        let Some(&path) = paths.get(idx) else {
            return (0.0, cur_obj);
        };
        let frac = alpha.get(idx).copied().unwrap_or(0.0);
        if frac <= 1e-6 {
            continue;
        }
        let Some(amt_in) = f64_to_u256_approx(frac * total_f) else {
            return (0.0, cur_obj);
        };
        if amt_in.is_zero() {
            continue;
        }
        let mut cur = amt_in;
        for (hop_idx, &hop) in path.hops.iter().enumerate() {
            let Some(raw_next) = eval_fw_hop(
                hop,
                cur,
                &coupled_pools,
                &last_touch_pos,
                active_pos,
                hop_idx,
                curve_meta,
                hop_cache,
                &mut prefix_overlay,
            ) else {
                return (0.0, cur_obj);
            };
            let Some(next) =
                apply_inter_hop_slippage(raw_next, hop_idx, path.hops.len(), max_slippage_bps)
            else {
                return (0.0, cur_obj);
            };
            cur = next;
        }
        prefix_total_out += u256_to_f64(cur);
    }

    let suffix_indices = active_indices.get(suffix_start..).unwrap_or_default();
    let mut pre_states: SmallVec<[Option<UnchangedPreState>; 16]> =
        SmallVec::with_capacity(suffix_indices.len());
    for &idx in suffix_indices {
        if idx == fw_idx || idx == away_idx {
            pre_states.push(None);
            continue;
        }
        let Some(&path) = paths.get(idx) else {
            return (0.0, cur_obj);
        };
        let frac = alpha.get(idx).copied().unwrap_or(0.0);
        if frac <= 1e-6 {
            pre_states.push(Some(UnchangedPreState::Zero));
            continue;
        }
        let Some(amt_in) = f64_to_u256_approx(frac * total_f) else {
            return (0.0, cur_obj);
        };
        if amt_in.is_zero() {
            pre_states.push(Some(UnchangedPreState::Zero));
            continue;
        }
        let mut cur = amt_in;
        let mut first_coupled_hop = path.hops.len();
        for (hop_idx, &hop) in path.hops.iter().enumerate() {
            if coupled_pools.contains(&hop.pool_id) {
                first_coupled_hop = hop_idx;
                break;
            }
            let Ok(res) = hop_cache.quote_hop(hop, cur) else {
                return (0.0, cur_obj);
            };
            let Some(next) = apply_inter_hop_slippage(
                res.amount_out,
                hop_idx,
                path.hops.len(),
                max_slippage_bps,
            ) else {
                return (0.0, cur_obj);
            };
            cur = next;
        }
        if first_coupled_hop >= path.hops.len() {
            pre_states.push(Some(UnchangedPreState::Complete(u256_to_f64(cur))));
        } else {
            pre_states.push(Some(UnchangedPreState::AtCoupled {
                first_coupled_hop,
                amount: cur,
            }));
        }
    }

    let mut step_overlay = PoolStateOverlay::from_parent(&prefix_overlay);
    for _ in 0..8u8 {
        step_overlay.reset();
        let mut total_out = prefix_total_out;
        let mut step_ok = true;
        for (rel_pos, &idx) in suffix_indices.iter().enumerate() {
            let active_pos = suffix_start.saturating_add(rel_pos);
            let Some(&path) = paths.get(idx) else {
                step_ok = false;
                break;
            };
            if idx == fw_idx || idx == away_idx {
                let frac = if idx == fw_idx {
                    a_fw + step
                } else {
                    (a_away - step).max(0.0)
                };
                if frac <= 1e-6 {
                    continue;
                }
                let Some(amt_in) = f64_to_u256_approx(frac * total_f) else {
                    step_ok = false;
                    break;
                };
                if amt_in.is_zero() {
                    continue;
                }
                let mut cur = amt_in;
                for (hop_idx, &hop) in path.hops.iter().enumerate() {
                    let Some(raw_next) = eval_fw_hop(
                        hop,
                        cur,
                        &coupled_pools,
                        &last_touch_pos,
                        active_pos,
                        hop_idx,
                        curve_meta,
                        hop_cache,
                        &mut step_overlay,
                    ) else {
                        step_ok = false;
                        break;
                    };
                    let Some(next) = apply_inter_hop_slippage(
                        raw_next,
                        hop_idx,
                        path.hops.len(),
                        max_slippage_bps,
                    ) else {
                        step_ok = false;
                        break;
                    };
                    cur = next;
                }
                if !step_ok {
                    break;
                }
                total_out += u256_to_f64(cur);
            } else {
                match pre_states.get(rel_pos).copied().flatten() {
                    Some(UnchangedPreState::Zero) | None => {}
                    Some(UnchangedPreState::Complete(v)) => {
                        total_out += v;
                    }
                    Some(UnchangedPreState::AtCoupled {
                        first_coupled_hop,
                        amount,
                    }) => {
                        let mut cur = amount;
                        for (offset, &hop) in path
                            .hops
                            .get(first_coupled_hop..)
                            .unwrap_or_default()
                            .iter()
                            .enumerate()
                        {
                            let hop_idx = first_coupled_hop.saturating_add(offset);
                            let Some(raw_next) = eval_fw_hop(
                                hop,
                                cur,
                                &coupled_pools,
                                &last_touch_pos,
                                active_pos,
                                hop_idx,
                                curve_meta,
                                hop_cache,
                                &mut step_overlay,
                            ) else {
                                step_ok = false;
                                break;
                            };
                            let Some(next) = apply_inter_hop_slippage(
                                raw_next,
                                hop_idx,
                                path.hops.len(),
                                max_slippage_bps,
                            ) else {
                                step_ok = false;
                                break;
                            };
                            cur = next;
                        }
                        if !step_ok {
                            break;
                        }
                        total_out += u256_to_f64(cur);
                    }
                }
            }
        }
        let val = if step_ok { total_out } else { 0.0 };
        if val > best_cand_obj {
            best_cand_obj = val;
            best_gamma = step;
        }
        step *= 0.5;
    }

    (best_gamma, best_cand_obj)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AllocOrder {
    ByWeightDesc,
    PreservePathIndex,
}

fn quantize_ranked_allocs(allocs: &[f64], rel_threshold: f64) -> Option<IndexedWeights> {
    quantize_ranked_allocs_ordered(allocs, rel_threshold, AllocOrder::ByWeightDesc)
}

fn quantize_ranked_allocs_ordered(
    allocs: &[f64],
    rel_threshold: f64,
    order: AllocOrder,
) -> Option<IndexedWeights> {
    let alloc_sum: f64 = allocs.iter().copied().sum();
    if alloc_sum <= 0.0 {
        return None;
    }
    let cutoff = alloc_sum * rel_threshold;
    let mut ranked: SmallVec<[(usize, f64); MAX_CANDIDATE_PATHS]> = allocs
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, a)| *a > cutoff)
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    ranked.truncate(8);
    if order == AllocOrder::PreservePathIndex {
        // Shared nonterminal hops are priced in canonical sequential replay order (`p_0 < p_1`),
        // so preserve that exact path order after keeping the top-8 weights.
        ranked.sort_unstable_by_key(|&(idx, _)| idx);
    }

    let kept_sum: f64 = ranked.iter().map(|(_, a)| *a).sum();
    if kept_sum <= 0.0 {
        return None;
    }
    let mut out: IndexedWeights = SmallVec::new();
    for (idx, a) in ranked {
        let w = f64_fraction_to_weight(a / kept_sum, SPLIT_WEIGHT_SCALE);
        if w > 0 {
            out.push((idx, w));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Bracketed 1D KKT marginal-price equalization over edge-disjoint concave paths (`< 0.5 ms`).
///
/// Uses exact analytical closed-form O(1) inverse marginals for 1-hop constant-product paths and
/// persisted monotonic `[path_lo, path_hi]` brackets with early exit + [`PreparedHopQuoteCache`]
/// for general paths.
fn solve_bracketed_kkt_with_cache<'s>(
    view: SnapshotView<'s>,
    paths: &[&CandidatePath],
    amount_in: U256,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<ContinuousSplitCandidate> {
    let k = paths.len();
    if k < 2 {
        return None;
    }
    let total_f = u256_to_f64(amount_in);
    if !total_f.is_finite() || total_f <= 0.0 {
        return None;
    }

    let eps_in = amount_in
        .checked_div(U256::from(10_000u64))
        .unwrap_or(U256::ZERO)
        .max(U256::from(1u64));
    let eps_f = u256_to_f64(eps_in).max(1.0);
    let mut cp_params: SmallVec<[Option<CpPathParams>; MAX_CANDIDATE_PATHS]> =
        SmallVec::with_capacity(k);
    let mut spot_rates: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
    let mut max_rate = 0.0_f64;
    for &path in paths {
        let cp = CpPathParams::extract(view, path);
        let rate = cp.map_or_else(
            || evaluate_single_path_f64_with_cache(view, Some(path), eps_in, hop_cache) / eps_f,
            |params| params.spot_rate,
        );
        cp_params.push(cp);
        spot_rates.push(rate);
        if rate > max_rate {
            max_rate = rate;
        }
    }
    if max_rate <= 0.0 {
        return None;
    }

    let mut lo = 0.0_f64;
    let mut hi = max_rate;
    let mut allocs: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
    let mut path_lo: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
    let mut path_hi: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(total_f, k);
    let bracket_tol = (total_f * 1e-4).max(1.0);
    let mut iters: u32 = 0;

    for _ in 0..24u8 {
        iters = iters.saturating_add(1);
        let mid = f64::midpoint(lo, hi);
        let mut sum_alloc = 0.0_f64;
        for (idx, ((&path, &spot), &cp_opt)) in paths
            .iter()
            .zip(spot_rates.iter())
            .zip(cp_params.iter())
            .enumerate()
        {
            let a = if spot <= mid {
                0.0
            } else if let Some(cp) = cp_opt {
                cp.inverse_marginal(mid, total_f)
            } else {
                let p_lo = path_lo.get(idx).copied().unwrap_or(0.0);
                let p_hi = path_hi.get(idx).copied().unwrap_or(total_f);
                path_inverse_marginal_bracketed_with_cache(
                    view, path, cp_opt, mid, p_lo, p_hi, total_f, hop_cache,
                )
            };
            if let Some(slot) = allocs.get_mut(idx) {
                *slot = a;
            }
            sum_alloc += a;
        }
        if sum_alloc > total_f {
            lo = mid;
            for (hi_slot, &a) in path_hi.iter_mut().zip(allocs.iter()) {
                *hi_slot = (a + bracket_tol).min(*hi_slot);
            }
        } else {
            hi = mid;
            for (lo_slot, &a) in path_lo.iter_mut().zip(allocs.iter()) {
                *lo_slot = (a - bracket_tol).max(*lo_slot);
            }
        }
        if (sum_alloc - total_f).abs() <= total_f * 1e-4 {
            break;
        }
    }

    let indexed = quantize_ranked_allocs(&allocs, 1e-5)?;
    let w_sum: u64 = indexed.iter().map(|&(_, w)| w).sum();
    let w_sum_f = u64_to_f64(w_sum).max(1.0);
    let mut obj_est = 0.0_f64;
    for &(idx, w) in &indexed {
        if let Some(&path) = paths.get(idx)
            && let Some(u_amt) = f64_to_u128_floor((u64_to_f64(w) / w_sum_f) * total_f)
        {
            obj_est +=
                evaluate_single_path_f64_with_cache(view, Some(path), U256::from(u_amt), hop_cache);
        }
    }
    materialize_split_candidate(
        paths,
        &indexed,
        ConvexBackendUsed::BracketedKkt,
        iters,
        obj_est,
    )
    .ok()
}

/// Finds `Delta in [init_lo, init_hi]` where path marginal rate `f'_p(Delta) == target_lambda`,
/// stopping early once `(hi - lo) <= total_ref * 1e-4`.
#[expect(
    clippy::too_many_arguments,
    reason = "internal bracketed inverse-marginal solver reusing pre-extracted CP params and hop cache"
)]
fn path_inverse_marginal_bracketed_with_cache<'s>(
    view: SnapshotView<'s>,
    path: &CandidatePath,
    cp_opt: Option<CpPathParams>,
    target_lambda: f64,
    init_lo: f64,
    init_hi: f64,
    total_ref: f64,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> f64 {
    let mut lo = init_lo.max(0.0);
    let mut hi = init_hi.min(total_ref).max(lo);
    let tol = (total_ref * 1e-4).max(1.0);
    for _ in 0..16u8 {
        if hi - lo <= tol {
            break;
        }
        let mid = f64::midpoint(lo, hi);
        let marg = path_marginal_rate_f64_with_cache(view, path, cp_opt, mid, total_ref, hop_cache);
        if marg > target_lambda {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    f64::midpoint(lo, hi)
}

fn path_marginal_rate_f64_with_cache<'s>(
    view: SnapshotView<'s>,
    path: &CandidatePath,
    cp_opt: Option<CpPathParams>,
    at_in: f64,
    total_ref: f64,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> f64 {
    if let Some(cp) = cp_opt {
        return cp.marginal_rate(at_in);
    }
    let step = (total_ref * 1e-4).max(1.0);
    let x1 = at_in.max(0.0);
    let x2 = x1 + step;
    let Some(u2) = f64_to_u256_approx(x2) else {
        return 0.0;
    };
    let y2 = evaluate_single_path_f64_with_cache(view, Some(path), u2, hop_cache);
    if y2 <= 0.0 {
        return 0.0;
    }
    let y1 = if x1 <= 1.0 {
        0.0
    } else {
        f64_to_u256_approx(x1).map_or(0.0, |u1| {
            evaluate_single_path_f64_with_cache(view, Some(path), u1, hop_cache)
        })
    };
    ((y2 - y1) / step).max(0.0)
}

/// Clean-room Pairwise Projected Frank-Wolfe over the candidate-path simplex (works for shared pools!)
/// reusing [`PreparedHopQuoteCache`], incremental gradient updates, and prefix-checkpointed line search.
#[expect(
    clippy::too_many_lines,
    reason = "Frank-Wolfe loop keeps simplex initialization, incremental gradients, pairwise line search, and quantization together"
)]
fn solve_projected_frank_wolfe_with_cache<'s>(
    view: SnapshotView<'s>,
    paths: &[&CandidatePath],
    amount_in: U256,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<ContinuousSplitCandidate, RoutingError> {
    let k = paths.len();
    let total_f = u256_to_f64(amount_in);
    if k == 0 || !total_f.is_finite() || total_f <= 0.0 {
        return Err(RoutingError::Infeasible(
            "invalid inputs to projected Frank-Wolfe".to_owned(),
        ));
    }

    let mut cp_params: SmallVec<[Option<CpPathParams>; MAX_CANDIDATE_PATHS]> =
        SmallVec::with_capacity(k);
    for &path in paths {
        cp_params.push(CpPathParams::extract(view, path));
    }

    // Initialize at the single best feasible path (guaranteed feasible incumbent vertex!).
    let mut best_idx = 0usize;
    let mut best_val = 0.0_f64;
    for (idx, &path) in paths.iter().enumerate() {
        let v = evaluate_single_path_f64_with_cache(view, Some(path), amount_in, hop_cache);
        if v > best_val {
            best_val = v;
            best_idx = idx;
        }
    }
    if best_val <= 0.0 {
        // Fallback: probe 1/4 size in case single full-size trade exceeds a single pool's hydrated cap.
        let quarter = amount_in
            .checked_div(U256::from(4u64))
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64));
        for (idx, &path) in paths.iter().enumerate() {
            let v = evaluate_single_path_f64_with_cache(view, Some(path), quarter, hop_cache);
            if v > best_val {
                best_val = v;
                best_idx = idx;
            }
        }
    }

    let mut alpha: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
    if let Some(slot) = alpha.get_mut(best_idx) {
        *slot = 1.0;
    }

    // Evaluate initial vertex at `f64_to_u256_approx(total_f)` for bit-exact parity with
    // `evaluate_coupled_simplex_f64_with_overlay` even when `amount_in > 2^53`.
    let mut cur_obj = f64_to_u256_approx(total_f).map_or(0.0, |u_init| {
        if u_init.is_zero() {
            0.0
        } else {
            evaluate_single_path_f64_with_cache(
                view,
                paths.get(best_idx).copied(),
                u_init,
                hop_cache,
            )
        }
    });

    // Compute initial marginal gradient vector once; subsequent iterations update ONLY the two
    // coordinates `(fw_idx, away_idx)` whose simplex weight changed (100% bit-exact!).
    let mut grad: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
    for (p_idx, (&path, &cp_opt)) in paths.iter().zip(cp_params.iter()).enumerate() {
        let cur_in = alpha.get(p_idx).copied().unwrap_or(0.0) * total_f;
        let rate =
            path_marginal_rate_f64_with_cache(view, path, cp_opt, cur_in, total_f, hop_cache);
        grad.push(rate);
    }
    let mut iters: u32 = 0;

    for iter in 0u32..32 {
        iters = iter.saturating_add(1);

        // FW vertex (highest marginal rate) and away vertex (lowest marginal rate among active).
        let Some((fw_idx, &fw_grad)) = grad.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))
        else {
            break;
        };
        let away_choice = grad
            .iter()
            .enumerate()
            .filter(|(idx, _)| alpha.get(*idx).copied().unwrap_or(0.0) > 1e-4)
            .min_by(|a, b| a.1.total_cmp(b.1));
        let Some((away_idx, &away_grad)) = away_choice else {
            break;
        };

        if fw_idx == away_idx || (fw_grad - away_grad) <= fw_grad.abs() * 1e-4 {
            break;
        }

        let max_step = alpha.get(away_idx).copied().unwrap_or(0.0);
        if max_step <= 1e-5 {
            break;
        }

        // Exact backtracking line search along pairwise direction e_fw - e_away.
        let (best_gamma, best_cand_obj) = fw_line_search_cached(
            view,
            paths,
            &alpha,
            (fw_idx, away_idx),
            (max_step, cur_obj, total_f),
            0,
            hop_cache,
        );

        if best_gamma <= 0.0 {
            break;
        }
        if let Some(sf) = alpha.get_mut(fw_idx) {
            *sf += best_gamma;
        }
        if let Some(sa) = alpha.get_mut(away_idx) {
            *sa = (*sa - best_gamma).max(0.0);
        }
        cur_obj = best_cand_obj;

        for changed in [fw_idx, away_idx] {
            if let (Some(&path), Some(&cp_opt), Some(a)) = (
                paths.get(changed),
                cp_params.get(changed),
                alpha.get(changed).copied(),
            ) && let Some(slot) = grad.get_mut(changed)
            {
                *slot = path_marginal_rate_f64_with_cache(
                    view,
                    path,
                    cp_opt,
                    a * total_f,
                    total_f,
                    hop_cache,
                );
            }
        }
    }

    // Collect top-8 active paths.
    let mut active: SmallVec<[(usize, f64); MAX_CANDIDATE_PATHS]> = alpha
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, a)| *a > 1e-4)
        .collect();
    active.sort_by(|a, b| b.1.total_cmp(&a.1));

    let active_sum: f64 = active.iter().take(8).map(|(_, a)| *a).sum();
    if active_sum <= 0.0 {
        return Err(RoutingError::Infeasible(
            "Frank-Wolfe collapsed to zero weight".to_owned(),
        ));
    }

    let mut out_paths: SmallVec<[CandidatePath; 8]> = SmallVec::new();
    let mut out_weights: SmallVec<[u64; 8]> = SmallVec::new();
    for (idx, a) in active.into_iter().take(8) {
        if let Some(&path) = paths.get(idx) {
            let w = f64_fraction_to_weight(a / active_sum, SPLIT_WEIGHT_SCALE);
            if w > 0 {
                out_paths.push(path.clone());
                out_weights.push(w);
            }
        }
    }
    if out_paths.is_empty() {
        return Err(RoutingError::Infeasible(
            "Frank-Wolfe quantized weights are empty".to_owned(),
        ));
    }

    Ok(ContinuousSplitCandidate {
        backend: ConvexBackendUsed::DualDecompositionFrankWolfe,
        paths: out_paths,
        weights: out_weights,
        iterations: iters,
        relaxed_objective_out: cur_obj,
    })
}

/// Evaluates coupled sequential output across a simplex split reusing `overlay` (respecting shared-pool mutations!).
#[cfg(test)]
fn evaluate_coupled_simplex_f64_with_overlay(
    overlay: &mut PoolStateOverlay<'_>,
    paths: &[&CandidatePath],
    alpha: &[f64],
    total_f: f64,
    max_slippage_bps: u16,
) -> f64 {
    overlay.reset();
    let mut total_out = 0.0_f64;
    for (&path, &frac) in paths.iter().zip(alpha.iter()) {
        if frac <= 1e-6 {
            continue;
        }
        let Some(amt_in) = f64_to_u256_approx(frac * total_f) else {
            return 0.0;
        };
        if amt_in.is_zero() {
            continue;
        }
        let mut cur = amt_in;
        for (idx, &hop) in path.hops.iter().enumerate() {
            match overlay.execute_hop(hop, cur) {
                Ok(res) => {
                    cur = if max_slippage_bps > 0 && idx.saturating_add(1) < path.hops.len() {
                        match apply_slippage_floor(res.amount_out, max_slippage_bps) {
                            Ok(v) if !v.is_zero() => v,
                            _ => return 0.0,
                        }
                    } else {
                        res.amount_out
                    };
                }
                Err(_) => return 0.0,
            }
        }
        total_out += u256_to_f64(cur);
    }
    total_out
}

/// Returns `true` when every hop in `hops` can be evaluated read-only via `quote_pool_swap_for_execution`
/// without mutating a `PoolOverlay` (all single-hop paths, plus all distinct-pool multi-hop paths
/// without Curve metapool-base overlap).
#[inline]
pub(crate) fn path_supports_readonly_eval(snapshot: &PoolSnapshot, hops: &[PathHop]) -> bool {
    if !hops
        .iter()
        .all(|h| crate::replay::pool_address_in_snapshot(snapshot, h.pool_id).is_ok())
    {
        return false;
    }
    let distinct = match hops {
        [] | [_] => return true,
        [a, b] => a.pool_id != b.pool_id,
        [a, b, c] => a.pool_id != b.pool_id && a.pool_id != c.pool_id && b.pool_id != c.pool_id,
        [a, b, c, d] => {
            a.pool_id != b.pool_id
                && a.pool_id != c.pool_id
                && a.pool_id != d.pool_id
                && b.pool_id != c.pool_id
                && b.pool_id != d.pool_id
                && c.pool_id != d.pool_id
        }
        _ => hops.iter().enumerate().all(|(i, h)| {
            hops.get(i.saturating_add(1)..)
                .unwrap_or_default()
                .iter()
                .all(|other| h.pool_id != other.pool_id)
        }),
    };
    if !distinct {
        return false;
    }
    // Conservatively use PoolOverlay if a multi-hop path contains a CurveNg metapool whose
    // underlying swap also mutates its base pool.
    !hops.iter().any(|h| {
        snapshot.csr.locator(h.pool_id).is_some_and(|loc| {
            loc.protocol_tag == PoolKindTag::CurveNg
                && usize::try_from(loc.row_index)
                    .ok()
                    .and_then(|row| snapshot.curve_ng.base_pool_id_at(row))
                    .is_some()
        })
    })
}

/// Zero-overlay sequential read-only quote for a simple path verified by [`path_supports_readonly_eval`].
#[cfg(test)]
#[inline]
pub(crate) fn quote_path_readonly_u256(
    snapshot: &PoolSnapshot,
    hops: &[PathHop],
    amount_in: U256,
) -> Option<U256> {
    let mut cur = amount_in;
    for &hop in hops {
        let q = hpm_protocols::math::quote_pool_swap_for_execution(
            snapshot,
            hop.pool_id,
            hop.token_in,
            hop.token_out,
            cur,
        )
        .ok()?;
        cur = q.amount_out;
    }
    Some(cur)
}

/// Zero-overlay sequential read-only quote reusing a per-trade [`PreparedHopQuoteCache`].
#[inline]
pub(crate) fn quote_path_readonly_u256_with_cache(
    hops: &[PathHop],
    amount_in: U256,
    hop_cache: &mut PreparedHopQuoteCache<'_>,
) -> Option<U256> {
    quote_path_readonly_u256_with_cache_and_slippage(hops, amount_in, 0, hop_cache)
}

#[inline]
fn quote_path_readonly_u256_with_cache_and_slippage(
    hops: &[PathHop],
    amount_in: U256,
    max_slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'_>,
) -> Option<U256> {
    let mut cur = amount_in;
    for (idx, &hop) in hops.iter().enumerate() {
        if cur.is_zero() {
            return None;
        }
        let q = hop_cache
            .quote_swap(hop.pool_id, hop.token_in, hop.token_out, cur)
            .ok()?;
        cur = if max_slippage_bps > 0 && idx.saturating_add(1) < hops.len() {
            apply_slippage_floor(q.amount_out, max_slippage_bps).ok()?
        } else {
            q.amount_out
        };
    }
    Some(cur)
}

fn evaluate_single_path_f64_with_cache<'s>(
    view: SnapshotView<'s>,
    path: Option<&CandidatePath>,
    amount_in: U256,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> f64 {
    evaluate_single_path_f64_with_cache_and_slippage(view, path, amount_in, 0, hop_cache)
}

fn evaluate_single_path_f64_with_cache_and_slippage<'s>(
    view: SnapshotView<'s>,
    path: Option<&CandidatePath>,
    amount_in: U256,
    max_slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> f64 {
    let Some(p) = path else {
        return 0.0;
    };
    if path_supports_readonly_eval(view.snapshot(), &p.hops) {
        return quote_path_readonly_u256_with_cache_and_slippage(
            &p.hops,
            amount_in,
            max_slippage_bps,
            hop_cache,
        )
        .map_or(0.0, u256_to_f64);
    }
    let mut overlay = PoolStateOverlay::from_view(view);
    let mut cur = amount_in;
    for (idx, &hop) in p.hops.iter().enumerate() {
        if cur.is_zero() {
            return 0.0;
        }
        match overlay.execute_hop(hop, cur) {
            Ok(res) => {
                cur = if max_slippage_bps > 0 && idx.saturating_add(1) < p.hops.len() {
                    match apply_slippage_floor(res.amount_out, max_slippage_bps) {
                        Ok(v) => v,
                        Err(_) => return 0.0,
                    }
                } else {
                    res.amount_out
                };
            }
            Err(_) => return 0.0,
        }
    }
    u256_to_f64(cur)
}

#[cfg(test)]
fn evaluate_single_path_f64(
    snapshot: &PoolSnapshot,
    path: Option<&CandidatePath>,
    amount_in: U256,
) -> f64 {
    let Some(p) = path else {
        return 0.0;
    };
    if path_supports_readonly_eval(snapshot, &p.hops) {
        return quote_path_readonly_u256(snapshot, &p.hops, amount_in).map_or(0.0, u256_to_f64);
    }
    let mut overlay = PoolStateOverlay::new(snapshot);
    let mut cur = amount_in;
    for &hop in &p.hops {
        match overlay.execute_hop(hop, cur) {
            Ok(res) => cur = res.amount_out,
            Err(_) => return 0.0,
        }
    }
    u256_to_f64(cur)
}

fn paths_are_edge_disjoint(paths: &[&CandidatePath]) -> bool {
    let mut seen: SmallVec<[PoolId; MAX_CANDIDATE_POOLS]> = SmallVec::new();
    for &path in paths {
        for hop in &path.hops {
            if seen.contains(&hop.pool_id) {
                return false;
            }
            seen.push(hop.pool_id);
        }
    }
    true
}

fn intern_local_token(list: &mut SmallVec<[TokenId; 64]>, tid: TokenId) -> usize {
    list.iter().position(|&t| t == tid).unwrap_or_else(|| {
        let idx = list.len();
        list.push(tid);
        idx
    })
}

/// Computes per-token positive conditioning scales `S_t` so variables are O(1) across 6/8/18 decimals.
fn compute_token_scales(
    view: SnapshotView<'_>,
    local_tokens: &[TokenId],
    pools: &[PoolId],
    src_local: usize,
    amount_in_f64: f64,
) -> SmallVec<[f64; 64]> {
    let snapshot = view.snapshot();
    let src_tid = local_tokens.get(src_local).copied();
    let src_meta = src_tid.and_then(|t| snapshot.token_meta(t));
    let src_hint = src_meta.map_or(0, |m| m.base_price_hint_e18);
    let src_dec = src_meta.map_or(18, |m| m.decimals);

    let mut scales: SmallVec<[f64; 64]> = SmallVec::with_capacity(local_tokens.len());
    for (idx, &tid) in local_tokens.iter().enumerate() {
        if idx == src_local {
            scales.push(amount_in_f64.max(1.0));
            continue;
        }
        let meta = snapshot.token_meta(tid);
        let hint = meta.map_or(0, |m| m.base_price_hint_e18);
        let dec = meta.map_or(18, |m| m.decimals);
        let mut scale = if src_hint > 0 && hint > 0 {
            let ratio = (u128_to_f64(src_hint) / u128_to_f64(hint))
                * (pow10_f64(dec) / pow10_f64(src_dec).max(1.0));
            amount_in_f64 * ratio
        } else {
            typical_token_reserve_f64(view, pools, tid).unwrap_or_else(|| pow10_f64(dec))
        };
        if !scale.is_finite() || scale <= 1.0 {
            scale = pow10_f64(dec).max(1.0);
        }
        scales.push(scale);
    }
    scales
}

fn clmm_virtual_reserve_f64(
    view: SnapshotView<'_>,
    pid: PoolId,
    tag: PoolKindTag,
    clmm: &hpm_pool_state::ClmmSoA,
    row: usize,
    pos: usize,
) -> Option<f64> {
    let flavor = clmm.flavor_at(row).unwrap_or(ClmmFlavor::UniV3Q96);
    let q_f64 = if flavor == ClmmFlavor::EkuboQ128 {
        u128_to_f64(1u128 << 64) * u128_to_f64(1u128 << 64)
    } else {
        u128_to_f64(1u128 << 96)
    };
    let (sqrt_p_u256, _, active_liq) = view.clmm_state(pid, tag, row)?;
    let eff_liq = if flavor == ClmmFlavor::AmbientL {
        active_liq.saturating_add(clmm.ambient_liq_at(row))
    } else {
        active_liq
    };
    let liq = u128_to_f64(eff_liq);
    if liq <= 0.0 {
        return None;
    }
    let sqrt_p = u256_to_f64(sqrt_p_u256);
    if !sqrt_p.is_finite() || sqrt_p <= 0.0 {
        return None;
    }
    let p_sqrt = sqrt_p / q_f64;
    if !p_sqrt.is_finite() || p_sqrt <= 0.0 {
        return None;
    }
    let res = if pos == 0 { liq / p_sqrt } else { liq * p_sqrt };
    (res.is_finite() && res > 0.0).then_some(res)
}

fn pool_token_reserve_f64(
    view: SnapshotView<'_>,
    pid: PoolId,
    tag: PoolKindTag,
    row: usize,
    pos: usize,
    tid: TokenId,
) -> Option<f64> {
    let snapshot = view.snapshot();
    match tag {
        PoolKindTag::UniV2 => {
            let (r0, r1) = view.uni_v2_reserves(pid, row)?;
            Some(u128_to_f64(if pos == 0 { r0 } else { r1 }))
        }
        PoolKindTag::AeroV2 => {
            let (r0, r1) = view.aero_v2_reserves(pid, row)?;
            Some(u256_to_f64(if pos == 0 { r0 } else { r1 }))
        }
        PoolKindTag::UniV3 => clmm_virtual_reserve_f64(view, pid, tag, &snapshot.uni_v3, row, pos),
        PoolKindTag::AeroCl => {
            clmm_virtual_reserve_f64(view, pid, tag, &snapshot.aero_cl, row, pos)
        }
        PoolKindTag::UniV4 => {
            if matches!(
                snapshot.uni_v4.hook_policy.get(row).copied(),
                Some(HookPolicy::Denied) | None
            ) {
                None
            } else {
                clmm_virtual_reserve_f64(view, pid, tag, &snapshot.uni_v4.clmm, row, pos)
            }
        }
        PoolKindTag::CurveNg
        | PoolKindTag::Balancer
        | PoolKindTag::CurveCrypto
        | PoolKindTag::GyroElliptic => view.multi_coin_balance(pid, tag, row, pos).map(u256_to_f64),
        PoolKindTag::Pendle => {
            let (pt, sy) = view.pendle_reserves(pid, row)?;
            let raw = if pos == 0 { pt } else { sy };
            (raw > 0).then(|| u128_to_f64(raw.unsigned_abs()))
        }
        PoolKindTag::Erc4626 => {
            let (total_assets, total_supply, _, _) = view.erc4626_amounts(pid, row)?;
            if snapshot.erc4626.asset_token.get(row).copied() == Some(tid) {
                Some(u256_to_f64(total_assets))
            } else if snapshot.erc4626.share_token.get(row).copied() == Some(tid) {
                Some(u256_to_f64(total_supply))
            } else {
                None
            }
        }
        PoolKindTag::DiscreteBin => {
            let (sum_x, sum_y) = view.discrete_bin_reserve_sums(pid, row)?;
            let sum = if pos == 0 { sum_x } else { sum_y };
            (sum > 0).then(|| u128_to_f64(sum))
        }
        PoolKindTag::ProactivePmm => {
            let (r0, r1, second) = view.pmm_reserves(pid, row)?;
            let v = match pos {
                0 => Some(r0),
                1 => Some(r1),
                2 => second,
                _ => None,
            };
            v.map(u256_to_f64).filter(|&r| r > 0.0)
        }
        PoolKindTag::ShiftedCp => {
            let ([real0, real1], _) = view.shifted_cp_reserves_and_limits(pid, row)?;
            let real = u256_to_f64(if pos == 0 { real0 } else { real1 });
            if real > 0.0 {
                Some(real)
            } else {
                let virt = if pos == 0 {
                    snapshot.shifted_cp.virtual_r0.get(row)
                } else {
                    snapshot.shifted_cp.virtual_r1.get(row)
                }
                .map(|x| u256_to_f64(x.to_u256()))?;
                (virt > 0.0).then_some(virt)
            }
        }
    }
}

fn typical_token_reserve_f64(
    view: SnapshotView<'_>,
    pools: &[PoolId],
    tid: TokenId,
) -> Option<f64> {
    let snapshot = view.snapshot();
    let mut max_res = 0.0_f64;
    for &pid in pools {
        let Some(toks) = snapshot.csr.tokens_for_pool(pid) else {
            continue;
        };
        let Some(pos) = toks.iter().position(|&t| t == tid) else {
            continue;
        };
        let Some(loc) = snapshot.csr.locator(pid) else {
            continue;
        };
        let Ok(row) = usize::try_from(loc.row_index) else {
            continue;
        };
        if let Some(r) = pool_token_reserve_f64(view, pid, loc.protocol_tag, row, pos, tid)
            && r > max_res
        {
            max_res = r;
        }
    }
    if max_res > 0.0 {
        Some((max_res * 0.05).max(1.0))
    } else {
        None
    }
}

fn uses_native_shifted_math(snapshot: &PoolSnapshot, row: usize) -> bool {
    matches!(
        snapshot.shifted_cp.flavor.get(row),
        Some(ShiftedFlavor::FluidDex | ShiftedFlavor::CarbonAsym)
    )
}

fn shifted_output_caps(real: [U256; 2], caps: [U256; 2]) -> [f64; 2] {
    let cap = |reserve: U256, limit: U256| {
        let available = reserve.saturating_sub(U256::ONE);
        u256_to_f64(if limit.is_zero() {
            available
        } else {
            available.min(limit)
        })
    };
    let [r0, r1] = real;
    let [c0, c1] = caps;
    [cap(r0, c0), cap(r1, c1)]
}

/// Builds a pool's exact conic or piecewise-concave hypograph model from `SnapshotView`.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 14-family PoolKindTag convex geometry dispatch"
)]
fn build_pool_cone_model<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    local_token_ids: &[TokenId],
    active_dirs: &[(TokenId, TokenId)],
    token_scales: &[f64],
    col_offset: usize,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<ConicPoolModel> {
    let snapshot = view.snapshot();
    let loc = snapshot.csr.locator(pid)?;
    let row = usize::try_from(loc.row_index).ok()?;
    let pool_toks = snapshot.csr.tokens_for_pool(pid)?;
    if pool_toks.len() < 2 || pool_toks.len() > 8 {
        return None;
    }

    let mut local_tokens: SmallVec<[usize; 8]> = SmallVec::with_capacity(pool_toks.len());
    let mut token_ids: SmallVec<[TokenId; 8]> = SmallVec::with_capacity(pool_toks.len());
    for &t in pool_toks {
        let lt = local_token_ids.iter().position(|&x| x == t)?;
        local_tokens.push(lt);
        token_ids.push(t);
    }

    let socp_direction = if let (Some(&t0), Some(&t1)) = (token_ids.first(), token_ids.get(1)) {
        let has_01 = active_dirs.contains(&(t0, t1));
        let has_10 = active_dirs.contains(&(t1, t0));
        match (has_01, has_10) {
            (true, false) => SocpDirection::ZeroForOneOnly,
            (false, true) => SocpDirection::OneForZeroOnly,
            _ => SocpDirection::Bidirectional,
        }
    } else {
        SocpDirection::Bidirectional
    };

    let cone = match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let is_twamm = snapshot.uni_v2.flavor_at(row) == Some(UniV2Flavor::FraxswapTwamm)
                && view.uni_v2_twamm_offsets(pid, row) != (0, 0);
            if is_twamm {
                build_sampled_hypograph(
                    view,
                    pid,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )?
            } else {
                let (res0, res1) = view.uni_v2_reserves(pid, row)?;
                let r0 = u128_to_f64(res0);
                let r1 = u128_to_f64(res1);
                let fee01 = snapshot.uni_v2.fee_ppm_01_at(row)?;
                let fee10 = snapshot.uni_v2.fee_ppm_10_at(row)?;
                if r0 <= 0.0 || r1 <= 0.0 || fee01 >= 1_000_000 || fee10 >= 1_000_000 {
                    return None;
                }
                let gamma0 = f64::from(1_000_000u32.saturating_sub(fee01)) / 1_000_000.0;
                let gamma1 = f64::from(1_000_000u32.saturating_sub(fee10)) / 1_000_000.0;
                PoolConeSpec::ConstantProductSocp {
                    r0,
                    r1,
                    cap_out0: r0,
                    cap_out1: r1,
                    gamma0,
                    gamma1,
                    direction: socp_direction,
                }
            }
        }
        PoolKindTag::AeroV2 => {
            let kind = *snapshot.aero_v2.curve_kind.get(row)?;
            let fee_ppm = snapshot.aero_v2.replay_fee_ppm(row)?;
            if fee_ppm >= 1_000_000 {
                return None;
            }
            match kind {
                SolidlyCurveKind::Volatile => {
                    let (res0, res1) = view.aero_v2_reserves(pid, row)?;
                    let r0 = u256_to_f64(res0);
                    let r1 = u256_to_f64(res1);
                    if r0 <= 0.0 || r1 <= 0.0 {
                        return None;
                    }
                    let gamma = f64::from(1_000_000u32.saturating_sub(fee_ppm)) / 1_000_000.0;
                    PoolConeSpec::ConstantProductSocp {
                        r0,
                        r1,
                        cap_out0: r0,
                        cap_out1: r1,
                        gamma0: gamma,
                        gamma1: gamma,
                        direction: socp_direction,
                    }
                }
                SolidlyCurveKind::Stable => build_sampled_hypograph(
                    view,
                    pid,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )?,
            }
        }
        PoolKindTag::ShiftedCp if uses_native_shifted_math(snapshot, row) => {
            build_sampled_hypograph(
                view,
                pid,
                &token_ids,
                &local_tokens,
                active_dirs,
                token_scales,
                hop_cache,
            )?
        }
        PoolKindTag::ShiftedCp => {
            let ([real0, real1], limits) = view.shifted_cp_reserves_and_limits(pid, row)?;
            let [cap0, cap1] = shifted_output_caps([real0, real1], limits);
            let eff0 = u256_to_f64(real0)
                + u256_to_f64(snapshot.shifted_cp.virtual_r0.get(row)?.to_u256());
            let eff1 = u256_to_f64(real1)
                + u256_to_f64(snapshot.shifted_cp.virtual_r1.get(row)?.to_u256());
            let fee01 = *snapshot.shifted_cp.fee_ppm_01.get(row)?;
            let fee10 = *snapshot.shifted_cp.fee_ppm_10.get(row)?;
            if eff0 > 0.0
                && eff1 > 0.0
                && (cap0 > 0.0 || cap1 > 0.0)
                && fee01 < 1_000_000
                && fee10 < 1_000_000
            {
                let gamma0 = f64::from(1_000_000u32.saturating_sub(fee01)) / 1_000_000.0;
                let gamma1 = f64::from(1_000_000u32.saturating_sub(fee10)) / 1_000_000.0;
                PoolConeSpec::ConstantProductSocp {
                    r0: eff0,
                    r1: eff1,
                    cap_out0: cap0,
                    cap_out1: cap1,
                    gamma0,
                    gamma1,
                    direction: socp_direction,
                }
            } else {
                build_sampled_hypograph(
                    view,
                    pid,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )?
            }
        }
        PoolKindTag::Balancer => {
            let amp = *snapshot.balancer.amplification.get(row)?;
            let flavor = snapshot
                .balancer
                .flavor_at(row)
                .unwrap_or(BalancerFlavor::Weighted);
            if flavor == BalancerFlavor::Weighted && amp == 0 {
                let range = *snapshot.balancer.token_range.get(row)?;
                let start = usize::try_from(range.start).ok()?;
                let len = usize::try_from(range.len).ok()?;
                let end = start.checked_add(len)?;
                if len != pool_toks.len() {
                    return None;
                }
                let bals = view.multi_coin_balances(pid, PoolKindTag::Balancer, row)?;
                if bals.len() != len {
                    return None;
                }
                let ws = snapshot.balancer.weights_wad.get(start..end)?;
                let fee_wad = *snapshot.balancer.swap_fee_wad.get(row)?;
                if u128::from(fee_wad) >= WAD {
                    return None;
                }
                let mut reserves: SmallVec<[f64; 8]> = SmallVec::with_capacity(len);
                let mut weights: SmallVec<[f64; 8]> = SmallVec::with_capacity(len);
                let mut w_sum = 0.0_f64;
                for (&b, w) in bals.iter().zip(ws.iter()) {
                    let bf = u256_to_f64(b);
                    let wf = u256_to_f64(w.to_u256()) / u128_to_f64(WAD);
                    if bf <= 0.0 || wf <= 0.0 {
                        return None;
                    }
                    reserves.push(bf);
                    weights.push(wf);
                    w_sum += wf;
                }
                if w_sum <= 0.0 {
                    return None;
                }
                for w in &mut weights {
                    *w /= w_sum;
                }
                let gamma = 1.0 - (u64_to_f64(fee_wad) / u128_to_f64(WAD));
                // A 2-token 50/50 Balancer weighted pool (`R0'^0.5 * R1'^0.5 >= R0^0.5 * R1^0.5`)
                // is algebraically identical to constant-product `R0' * R1' >= R0 * R1`. Representing
                // it as symmetric `ConstantProductSocp` (`SecondOrderConeT(3)`) avoids forcing
                // Clarabel into its non-symmetric 3rd-order `PowerConeT` barrier solver AND lets
                // `contract_series_cp_chains` Möbius-contract it inside multi-hop chains.
                if let (Some(&r0), Some(&r1), Some(&w0), Some(&w1)) = (
                    reserves.first(),
                    reserves.get(1),
                    weights.first(),
                    weights.get(1),
                ) && reserves.len() == 2
                    && weights.len() == 2
                    && (w0 - 0.5_f64).abs() <= 1e-9
                    && (w1 - 0.5_f64).abs() <= 1e-9
                {
                    PoolConeSpec::ConstantProductSocp {
                        r0,
                        r1,
                        cap_out0: r0,
                        cap_out1: r1,
                        gamma0: gamma,
                        gamma1: gamma,
                        direction: socp_direction,
                    }
                } else {
                    let direction = if reserves.len() == 2 && weights.len() == 2 {
                        socp_direction
                    } else {
                        SocpDirection::Bidirectional
                    };
                    PoolConeSpec::WeightedPowerCone {
                        reserves,
                        weights,
                        gamma,
                        direction,
                    }
                }
            } else {
                build_sampled_hypograph(
                    view,
                    pid,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )?
            }
        }
        PoolKindTag::Erc4626 => {
            if snapshot.erc4626.mode_at(row) == Some(WrapperMode::ConvexCurveBooster) {
                build_sampled_hypograph(
                    view,
                    pid,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )?
            } else {
                build_erc4626_hypograph(view, pid, row, &token_ids, active_dirs)?
            }
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4 => {
            let clmm = match loc.protocol_tag {
                PoolKindTag::UniV3 => &snapshot.uni_v3,
                PoolKindTag::AeroCl => &snapshot.aero_cl,
                PoolKindTag::UniV4 => &snapshot.uni_v4.clmm,
                _ => return None,
            };
            let flavor = clmm.flavor_at(row).unwrap_or(ClmmFlavor::UniV3Q96);
            if flavor == ClmmFlavor::UniV3Q96 {
                build_clmm_hypograph(
                    view,
                    pid,
                    loc.protocol_tag,
                    row,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )
                .or_else(|| {
                    build_sampled_hypograph(
                        view,
                        pid,
                        &token_ids,
                        &local_tokens,
                        active_dirs,
                        token_scales,
                        hop_cache,
                    )
                })?
            } else {
                build_sampled_hypograph(
                    view,
                    pid,
                    &token_ids,
                    &local_tokens,
                    active_dirs,
                    token_scales,
                    hop_cache,
                )?
            }
        }
        PoolKindTag::CurveNg
        | PoolKindTag::Pendle
        | PoolKindTag::CurveCrypto
        | PoolKindTag::GyroElliptic
        | PoolKindTag::DiscreteBin
        | PoolKindTag::ProactivePmm => build_sampled_hypograph(
            view,
            pid,
            &token_ids,
            &local_tokens,
            active_dirs,
            token_scales,
            hop_cache,
        )?,
    };

    Some(ConicPoolModel {
        pool_id: pid,
        local_tokens,
        token_ids,
        col_offset,
        cone,
        series_hops: SmallVec::new(),
    })
}

fn unconstrained_directed_cp(
    model: &ConicPoolModel,
) -> Option<(usize, usize, TokenId, TokenId, f64, f64, f64)> {
    let PoolConeSpec::ConstantProductSocp {
        r0,
        r1,
        cap_out0,
        cap_out1,
        gamma0,
        gamma1,
        direction,
    } = model.cone
    else {
        return None;
    };
    let (&lt0, &lt1) = (model.local_tokens.first()?, model.local_tokens.get(1)?);
    let (&t0, &t1) = (model.token_ids.first()?, model.token_ids.get(1)?);
    match direction {
        SocpDirection::ZeroForOneOnly if cap_out1 >= r1 => Some((lt0, lt1, t0, t1, r0, r1, gamma0)),
        SocpDirection::OneForZeroOnly if cap_out0 >= r0 => Some((lt1, lt0, t1, t0, r1, r0, gamma1)),
        _ => None,
    }
}

fn push_model_cp_hops(
    model: &ConicPoolModel,
    t_in: TokenId,
    t_out: TokenId,
    r_in: f64,
    r_out: f64,
    gamma: f64,
    out: &mut SmallVec<[ContractedCpHop; 4]>,
) {
    if model.series_hops.is_empty() {
        out.push(ContractedCpHop {
            pool_id: model.pool_id,
            token_in: t_in,
            token_out: t_out,
            r_in,
            r_out,
            gamma,
        });
    } else {
        out.extend_from_slice(&model.series_hops);
    }
}

/// Exact Möbius series contraction of degree-2 intermediate tokens connecting two unconstrained
/// constant-product pools (`f2(f1(x))` is algebraically identical to a single CP pool!), followed
/// by compacting surviving token indices `0..new_num_tokens`.
fn contract_series_cp_chains(
    models: &mut SmallVec<[ConicPoolModel; MAX_CANDIDATE_POOLS]>,
    token_scales: &[f64],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
) -> (SmallVec<[f64; 64]>, usize, usize, usize) {
    let mut counts: SmallVec<[u16; 64]> = SmallVec::from_elem(0, num_tokens);
    for _pass in 0..3u8 {
        counts.fill(0);
        for m in models.iter() {
            for &lt in &m.local_tokens {
                if let Some(c) = counts.get_mut(lt) {
                    *c = c.saturating_add(1);
                }
            }
        }
        let mut contracted_any = false;
        let mut tok = 0usize;
        while tok < num_tokens {
            if tok != src_local
                && tok != dst_local
                && counts.get(tok).copied() == Some(2)
                && try_contract_token(models, tok)
            {
                contracted_any = true;
            }
            tok = tok.saturating_add(1);
        }
        if !contracted_any {
            break;
        }
    }

    // Compact surviving local token indices so Clarabel has zero empty rows for eliminated tokens.
    compact_model_tokens(models, token_scales, num_tokens, src_local, dst_local)
}

fn compact_model_tokens(
    models: &mut [ConicPoolModel],
    token_scales: &[f64],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
) -> (SmallVec<[f64; 64]>, usize, usize, usize) {
    let mut remap: SmallVec<[Option<usize>; 64]> = SmallVec::from_elem(None, num_tokens);
    let mut compact_scales: SmallVec<[f64; 64]> = SmallVec::new();
    let mut assign = |old: usize| -> usize {
        if let Some(Some(new_idx)) = remap.get(old) {
            return *new_idx;
        }
        let new_idx = compact_scales.len();
        compact_scales.push(token_scales.get(old).copied().unwrap_or(1.0));
        if let Some(slot) = remap.get_mut(old) {
            *slot = Some(new_idx);
        }
        new_idx
    };
    let new_src = assign(src_local);
    let new_dst = assign(dst_local);
    for m in models.iter_mut() {
        for lt in &mut m.local_tokens {
            *lt = assign(*lt);
        }
    }
    let new_num_tokens = compact_scales.len();
    (compact_scales, new_num_tokens, new_src, new_dst)
}

#[derive(Clone, Copy, Debug)]
struct KktPruneSummary {
    active_len: usize,
    lambda_direct_lb: f64,
    direct_1d_out: f64,
    max_pruned_path_rate: f64,
}

#[derive(Clone, Copy, Debug)]
struct DirectLinearSeg {
    width: f64,
    slope: f64,
}

#[derive(Debug)]
enum Direct1dEdgeKind {
    ConstantProduct {
        r_in: f64,
        r_out: f64,
        gamma: f64,
        max_in: f64,
    },
    Weighted2 {
        r_in: f64,
        r_out: f64,
        w_in: f64,
        w_out: f64,
        gamma: f64,
    },
    PiecewiseLinear {
        segs: Box<[DirectLinearSeg]>,
        max_in: f64,
    },
}

#[derive(Debug)]
struct Direct1dEdge {
    col_in: usize,
    col_out: usize,
    kind: Direct1dEdgeKind,
    spot_rate: f64,
}

impl Direct1dEdge {
    fn inv_marginal_range(&self, lambda: f64, max_budget: f64) -> (f64, f64) {
        if !lambda.is_finite() || lambda < 0.0 || lambda > self.spot_rate * (1.0 + 1e-12) {
            return (0.0, 0.0);
        }
        match &self.kind {
            Direct1dEdgeKind::ConstantProduct {
                r_in,
                r_out,
                gamma,
                max_in,
            } => {
                if lambda >= self.spot_rate {
                    return (0.0, 0.0);
                }
                let upper = max_budget.min(*max_in);
                if lambda <= 0.0 {
                    return (upper, upper);
                }
                let ratio = (*gamma * *r_in) * (*r_out / lambda);
                if !ratio.is_finite() || ratio <= 0.0 {
                    return (0.0, 0.0);
                }
                let x = ((ratio.sqrt() - *r_in) / *gamma).clamp(0.0, upper);
                (x, x)
            }
            Direct1dEdgeKind::Weighted2 {
                r_in,
                r_out: _,
                w_in,
                w_out,
                gamma,
            } => {
                if lambda >= self.spot_rate {
                    return (0.0, 0.0);
                }
                if lambda <= 0.0 {
                    return (max_budget, max_budget);
                }
                let exp = *w_out / (*w_in + *w_out);
                let ratio = self.spot_rate / lambda;
                if !ratio.is_finite() || ratio <= 1.0 {
                    return (0.0, 0.0);
                }
                let x = ((*r_in / *gamma) * (ratio.powf(exp) - 1.0)).clamp(0.0, max_budget);
                (x, x)
            }
            Direct1dEdgeKind::PiecewiseLinear { segs, max_in } => {
                let upper = max_budget.min(*max_in);
                if lambda <= 0.0 {
                    let total_w: f64 = segs.iter().map(|s| s.width).sum();
                    let w = total_w.min(upper);
                    return (w, w);
                }
                let tol = lambda.abs() * 1e-12;
                let mut x_lo = 0.0_f64;
                let mut x_hi = 0.0_f64;
                for seg in segs {
                    if seg.slope > lambda + tol {
                        x_lo += seg.width;
                        x_hi += seg.width;
                    } else if seg.slope >= lambda - tol {
                        x_hi += seg.width;
                    } else {
                        break;
                    }
                }
                (x_lo.min(upper), x_hi.min(upper))
            }
        }
    }

    fn eval_out(&self, x_raw: f64) -> f64 {
        let x = x_raw.max(0.0);
        if x <= 0.0 {
            return 0.0;
        }
        match &self.kind {
            Direct1dEdgeKind::ConstantProduct {
                r_in,
                r_out,
                gamma,
                max_in,
            } => {
                let xc = x.min(*max_in);
                let denom = gamma.mul_add(xc, *r_in);
                if denom > 0.0 {
                    (*gamma * xc * *r_out) / denom
                } else {
                    0.0
                }
            }
            Direct1dEdgeKind::Weighted2 {
                r_in,
                r_out,
                w_in,
                w_out,
                gamma,
            } => {
                let denom = gamma.mul_add(x, *r_in);
                if denom <= 0.0 || *w_out <= 0.0 {
                    return 0.0;
                }
                let ratio = (*r_in / denom).powf(*w_in / *w_out);
                (*r_out * (1.0 - ratio)).max(0.0)
            }
            Direct1dEdgeKind::PiecewiseLinear { segs, max_in } => {
                let mut rem = x.min(*max_in);
                let mut acc = 0.0_f64;
                for seg in segs {
                    if rem <= 0.0 {
                        break;
                    }
                    let take = rem.min(seg.width);
                    acc = take.mul_add(seg.slope, acc);
                    rem -= take;
                }
                acc
            }
        }
    }

    fn marginal_at(&self, x_raw: f64) -> f64 {
        let x = x_raw.max(0.0);
        match &self.kind {
            Direct1dEdgeKind::ConstantProduct {
                r_in,
                r_out,
                gamma,
                max_in,
            } => {
                if x >= *max_in {
                    return 0.0;
                }
                let denom = gamma.mul_add(x, *r_in);
                if denom > 0.0 {
                    (*gamma * *r_in * *r_out) / (denom * denom)
                } else {
                    0.0
                }
            }
            Direct1dEdgeKind::Weighted2 {
                r_in,
                r_out: _,
                w_in,
                w_out,
                gamma,
            } => {
                let denom = gamma.mul_add(x, *r_in);
                if denom <= 0.0 || *w_out <= 0.0 {
                    return 0.0;
                }
                let pow_exp = (*w_in / *w_out) + 1.0;
                self.spot_rate * (*r_in / denom).powf(pow_exp)
            }
            Direct1dEdgeKind::PiecewiseLinear { segs, max_in } => {
                if x >= *max_in {
                    return 0.0;
                }
                let mut rem = x;
                for seg in segs {
                    if rem < seg.width * (1.0 - 1e-9) {
                        return seg.slope;
                    }
                    rem -= seg.width;
                }
                0.0
            }
        }
    }
}

/// Builds the exact concave upper-envelope piecewise-linear segments `(width, slope)` of
/// `y(x) = min(max_out, min_k (a_k * x + b_k))` over `x in [0, max_in]`.
fn build_hypograph_envelope_segments(
    cuts: &[(f64, f64)],
    max_in: f64,
    max_out: f64,
) -> Option<(SmallVec<[DirectLinearSeg; 10]>, f64)> {
    if cuts.is_empty()
        || !max_in.is_finite()
        || !max_out.is_finite()
        || max_in <= 0.0
        || max_out <= 0.0
    {
        return None;
    }
    // Collect normalized lines `(slope, intercept)` including horizontal cap `y <= max_out`,
    // sorted by strictly decreasing slope (keeping lowest intercept on duplicate slopes).
    let mut lines: SmallVec<[(f64, f64); 12]> =
        SmallVec::with_capacity(cuts.len().saturating_add(1));
    for &(a, b) in cuts {
        if a.is_finite() && b.is_finite() && a >= 0.0 && b >= 0.0 {
            lines.push((a, b));
        }
    }
    lines.push((0.0, max_out));
    lines.sort_unstable_by(|x, y| y.0.total_cmp(&x.0).then_with(|| x.1.total_cmp(&y.1)));

    // Standard lower-envelope sweep for concave `min_k (a_k * x + b_k)` with decreasing `a_k`:
    // maintain stack of `(x_start, a, b)` with strictly increasing `x_start`.
    let mut env: SmallVec<[(f64, f64, f64); 12]> = SmallVec::new();
    for (a, b) in lines {
        if let Some(&(_, prev_a, prev_b)) = env.last() {
            // Never merge a horizontal cap (`slope == 0.0`) with a positive slope (`slope > 0.0`),
            // and compare positive slopes strictly scale-relative so small unit ratios (e.g.
            // 18-decimal -> 6-decimal pairs at `1e-18` vs `5e-19`) remain distinct. Only skip a
            // duplicate-slope line when its intercept is >= `prev_b` (strictly dominated).
            let duplicate_dominated = if prev_a == 0.0 || a == 0.0 {
                prev_a == 0.0 && a == 0.0
            } else {
                (prev_a - a).abs() <= 1e-12 * prev_a.abs().max(a.abs()) && b >= prev_b
            };
            if duplicate_dominated {
                continue;
            }
        }
        loop {
            let Some(&(x_prev, a_prev, b_prev)) = env.last() else {
                env.push((0.0, a, b));
                break;
            };
            let denom = a_prev - a;
            if denom <= 0.0 {
                break;
            }
            let x_inter = (b - b_prev) / denom;
            if !x_inter.is_finite() {
                if b < b_prev {
                    env.pop();
                    continue;
                }
                break;
            }
            if x_inter <= x_prev {
                env.pop();
            } else {
                if x_inter < max_in {
                    env.push((x_inter, a, b));
                }
                break;
            }
        }
    }
    // `Direct1dEdgeKind::PiecewiseLinear::eval_out` integrates segment slopes from `y(0) = 0`;
    // fall back to Clarabel if the active envelope has a nonzero positive intercept at `x = 0`.
    let first_b = env.first().map_or(0.0, |&(_, _, b0)| b0);
    if first_b > max_out * 1e-12 {
        return None;
    }
    let width_eps = max_in * 1e-12;
    let mut segs: SmallVec<[DirectLinearSeg; 10]> = SmallVec::new();
    for idx in 0..env.len() {
        let Some(&(x0, slope, _)) = env.get(idx) else {
            continue;
        };
        let x1 = env
            .get(idx.saturating_add(1))
            .map_or(max_in, |&(nx, _, _)| nx.min(max_in));
        let start = x0.max(0.0);
        let width = x1 - start;
        if width > width_eps && slope > 0.0 {
            segs.push(DirectLinearSeg { width, slope });
        }
    }
    let spot = segs.first().map_or(0.0, |s| s.slope);
    if segs.is_empty() || spot <= 0.0 {
        None
    } else {
        Some((segs, spot))
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass extraction of all three ConicPoolModel variants into 1D KKT direct edges"
)]
fn extract_direct_1d_edges(
    models: &[ConicPoolModel],
    src_local: usize,
    dst_local: usize,
) -> (SmallVec<[Direct1dEdge; 32]>, bool) {
    let mut edges: SmallVec<[Direct1dEdge; 32]> = SmallVec::new();
    let mut all_supported = true;
    for model in models {
        let n_i = model.local_tokens.len();
        match &model.cone {
            PoolConeSpec::ConstantProductSocp {
                r0,
                r1,
                cap_out0,
                cap_out1,
                gamma0,
                gamma1,
                direction,
            } => {
                if n_i != 2 {
                    all_supported = false;
                    continue;
                }
                let (Some(&lt0), Some(&lt1)) =
                    (model.local_tokens.first(), model.local_tokens.get(1))
                else {
                    all_supported = false;
                    continue;
                };
                if lt0 == src_local
                    && lt1 == dst_local
                    && *direction != SocpDirection::OneForZeroOnly
                {
                    let (col_in, col_out) = match direction {
                        SocpDirection::ZeroForOneOnly => {
                            (model.col_offset, model.col_offset.saturating_add(1))
                        }
                        SocpDirection::Bidirectional => (
                            model.col_offset,
                            model.col_offset.saturating_add(n_i).saturating_add(1),
                        ),
                        SocpDirection::OneForZeroOnly => continue,
                    };
                    let max_in = if *cap_out1 < *r1 && *cap_out1 > 0.0 {
                        let denom = *gamma0 * (*r1 - *cap_out1);
                        if denom > 0.0 {
                            (*r0 * *cap_out1) / denom
                        } else {
                            f64::INFINITY
                        }
                    } else {
                        f64::INFINITY
                    };
                    let spot_rate = if *r0 > 0.0 {
                        (*gamma0 * *r1) / *r0
                    } else {
                        0.0
                    };
                    if spot_rate.is_finite() && spot_rate > 0.0 {
                        edges.push(Direct1dEdge {
                            col_in,
                            col_out,
                            kind: Direct1dEdgeKind::ConstantProduct {
                                r_in: *r0,
                                r_out: *r1,
                                gamma: *gamma0,
                                max_in,
                            },
                            spot_rate,
                        });
                    }
                } else if lt1 == src_local
                    && lt0 == dst_local
                    && *direction != SocpDirection::ZeroForOneOnly
                {
                    let (col_in, col_out) = match direction {
                        SocpDirection::OneForZeroOnly => {
                            (model.col_offset, model.col_offset.saturating_add(1))
                        }
                        SocpDirection::Bidirectional => (
                            model.col_offset.saturating_add(1),
                            model.col_offset.saturating_add(n_i),
                        ),
                        SocpDirection::ZeroForOneOnly => continue,
                    };
                    let max_in = if *cap_out0 < *r0 && *cap_out0 > 0.0 {
                        let denom = *gamma1 * (*r0 - *cap_out0);
                        if denom > 0.0 {
                            (*r1 * *cap_out0) / denom
                        } else {
                            f64::INFINITY
                        }
                    } else {
                        f64::INFINITY
                    };
                    let spot_rate = if *r1 > 0.0 {
                        (*gamma1 * *r0) / *r1
                    } else {
                        0.0
                    };
                    if spot_rate.is_finite() && spot_rate > 0.0 {
                        edges.push(Direct1dEdge {
                            col_in,
                            col_out,
                            kind: Direct1dEdgeKind::ConstantProduct {
                                r_in: *r1,
                                r_out: *r0,
                                gamma: *gamma1,
                                max_in,
                            },
                            spot_rate,
                        });
                    }
                } else {
                    all_supported = false;
                }
            }
            PoolConeSpec::WeightedPowerCone {
                reserves,
                weights,
                gamma,
                direction,
            } => {
                if n_i != 2 || reserves.len() != 2 || weights.len() != 2 {
                    all_supported = false;
                    continue;
                }
                let (Some(&lt0), Some(&lt1), Some(&r0), Some(&r1), Some(&w0), Some(&w1)) = (
                    model.local_tokens.first(),
                    model.local_tokens.get(1),
                    reserves.first(),
                    reserves.get(1),
                    weights.first(),
                    weights.get(1),
                ) else {
                    all_supported = false;
                    continue;
                };
                if lt0 == src_local
                    && lt1 == dst_local
                    && *direction != SocpDirection::OneForZeroOnly
                {
                    let (col_in, col_out) = match direction {
                        SocpDirection::ZeroForOneOnly => {
                            (model.col_offset, model.col_offset.saturating_add(1))
                        }
                        SocpDirection::Bidirectional => (
                            model.col_offset,
                            model.col_offset.saturating_add(n_i).saturating_add(1),
                        ),
                        SocpDirection::OneForZeroOnly => continue,
                    };
                    let spot_rate = if r0 > 0.0 && w1 > 0.0 {
                        (*gamma * r1 * w0) / (r0 * w1)
                    } else {
                        0.0
                    };
                    if spot_rate.is_finite() && spot_rate > 0.0 {
                        edges.push(Direct1dEdge {
                            col_in,
                            col_out,
                            kind: Direct1dEdgeKind::Weighted2 {
                                r_in: r0,
                                r_out: r1,
                                w_in: w0,
                                w_out: w1,
                                gamma: *gamma,
                            },
                            spot_rate,
                        });
                    }
                } else if lt1 == src_local
                    && lt0 == dst_local
                    && *direction != SocpDirection::ZeroForOneOnly
                {
                    let (col_in, col_out) = match direction {
                        SocpDirection::OneForZeroOnly => {
                            (model.col_offset, model.col_offset.saturating_add(1))
                        }
                        SocpDirection::Bidirectional => (
                            model.col_offset.saturating_add(1),
                            model.col_offset.saturating_add(n_i),
                        ),
                        SocpDirection::ZeroForOneOnly => continue,
                    };
                    let spot_rate = if r1 > 0.0 && w0 > 0.0 {
                        (*gamma * r0 * w1) / (r1 * w0)
                    } else {
                        0.0
                    };
                    if spot_rate.is_finite() && spot_rate > 0.0 {
                        edges.push(Direct1dEdge {
                            col_in,
                            col_out,
                            kind: Direct1dEdgeKind::Weighted2 {
                                r_in: r1,
                                r_out: r0,
                                w_in: w1,
                                w_out: w0,
                                gamma: *gamma,
                            },
                            spot_rate,
                        });
                    }
                } else {
                    all_supported = false;
                }
            }
            PoolConeSpec::DirectedHypograph { edges: hyp_edges } => {
                for (edge_idx, he) in hyp_edges.iter().enumerate() {
                    let lt_in = model.local_tokens.get(he.slot_in).copied();
                    let lt_out = model.local_tokens.get(he.slot_out).copied();
                    if lt_in == Some(src_local) && lt_out == Some(dst_local) {
                        let (col_in, col_out) = model.direction_cols(edge_idx);
                        if let Some((segs, spot_rate)) =
                            build_hypograph_envelope_segments(&he.cuts, he.max_in, he.max_out)
                        {
                            edges.push(Direct1dEdge {
                                col_in,
                                col_out,
                                kind: Direct1dEdgeKind::PiecewiseLinear {
                                    segs: segs.into_vec().into_boxed_slice(),
                                    max_in: he.max_in,
                                },
                                spot_rate,
                            });
                        } else {
                            all_supported = false;
                        }
                    } else if lt_in != Some(dst_local) || lt_out != Some(src_local) {
                        all_supported = false;
                    }
                }
            }
        }
    }
    (edges, all_supported)
}

/// Solves the 1D concave KKT allocation `max sum_e f_e(x_e)` s.t. `sum_e x_e <= amount_in`,
/// returning `(lambda_star, allocs, total_out, iters)`.
fn solve_1d_kkt_allocations(
    edges: &[Direct1dEdge],
    amount_in: f64,
) -> Option<(f64, SmallVec<[f64; 32]>, f64, u32)> {
    if edges.is_empty() || !amount_in.is_finite() || amount_in <= 0.0 {
        return None;
    }
    let mut max_spot = 0.0_f64;
    let mut total_cap = 0.0_f64;
    for e in edges {
        if e.spot_rate > max_spot {
            max_spot = e.spot_rate;
        }
        let (_, hi) = e.inv_marginal_range(0.0, amount_in);
        total_cap += hi;
    }
    if max_spot <= 0.0 || !max_spot.is_finite() {
        return None;
    }
    if total_cap <= amount_in {
        // Every direct edge saturates completely (`lambda* == 0.0`).
        let mut allocs: SmallVec<[f64; 32]> = SmallVec::with_capacity(edges.len());
        let mut total_out = 0.0_f64;
        for e in edges {
            let (_, hi) = e.inv_marginal_range(0.0, amount_in);
            allocs.push(hi);
            total_out += e.eval_out(hi);
        }
        return (total_out > 0.0).then_some((0.0, allocs, total_out, 1));
    }

    let mut lo = 0.0_f64;
    let mut hi = max_spot;
    let mut iters = 0u32;
    for _ in 0..56u8 {
        iters = iters.saturating_add(1);
        let mid = f64::midpoint(lo, hi);
        let mut sum_lo = 0.0_f64;
        let mut sum_hi = 0.0_f64;
        for e in edges {
            let (el, eh) = e.inv_marginal_range(mid, amount_in);
            sum_lo += el;
            sum_hi += eh;
        }
        if sum_lo > amount_in {
            lo = mid;
        } else if sum_hi < amount_in {
            hi = mid;
        } else {
            lo = mid;
            hi = mid;
            break;
        }
        if (hi - lo) <= hi.abs() * 1e-12 {
            break;
        }
    }
    let lambda = f64::midpoint(lo, hi);
    let mut sum_lo = 0.0_f64;
    let mut sum_hi = 0.0_f64;
    let mut ranges: SmallVec<[(f64, f64); 32]> = SmallVec::with_capacity(edges.len());
    for e in edges {
        let r = e.inv_marginal_range(lambda, amount_in);
        sum_lo += r.0;
        sum_hi += r.1;
        ranges.push(r);
    }
    let span = sum_hi - sum_lo;
    let t = if span > amount_in * 1e-15 && span > 0.0 {
        ((amount_in - sum_lo) / span).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let mut allocs: SmallVec<[f64; 32]> = SmallVec::with_capacity(edges.len());
    let mut alloc_sum = 0.0_f64;
    let mut total_out = 0.0_f64;
    for (e, &(el, eh)) in edges.iter().zip(ranges.iter()) {
        let x = t.mul_add(eh - el, el).max(0.0);
        allocs.push(x);
        alloc_sum += x;
        total_out += e.eval_out(x);
    }
    if (alloc_sum - amount_in).abs() > amount_in * 1e-5
        || !total_out.is_finite()
        || total_out <= 0.0
    {
        return None;
    }
    Some((lambda, allocs, total_out, iters))
}

/// Exact 1D KKT closed-form conic fast path when `num_tokens == 2` (all surviving models are
/// direct `src -> dst` edges), completely bypassing Clarabel's sparse LDL solver.
fn solve_1d_kkt_conic(
    models: &[ConicPoolModel],
    token_scales: &[f64],
    src_local: usize,
    dst_local: usize,
    total_vars: usize,
    amount_in: f64,
) -> Option<(Vec<f64>, u32, f64)> {
    let (edges, all_supported) = extract_direct_1d_edges(models, src_local, dst_local);
    if !all_supported || edges.is_empty() {
        return None;
    }
    let (_, allocs, total_out, iters) = solve_1d_kkt_allocations(&edges, amount_in)?;
    let s_src = token_scales.get(src_local).copied().unwrap_or(1.0);
    let s_dst = token_scales.get(dst_local).copied().unwrap_or(1.0);
    if !s_src.is_finite() || s_src <= 0.0 || !s_dst.is_finite() || s_dst <= 0.0 {
        return None;
    }
    let mut sol_x = vec![0.0_f64; total_vars];
    let mut used_in = 0.0_f64;
    for (e, &x_native) in edges.iter().zip(allocs.iter()) {
        if x_native <= 0.0 {
            continue;
        }
        let y_native = e.eval_out(x_native);
        if y_native <= 0.0 {
            continue;
        }
        used_in += x_native;
        if let Some(slot) = sol_x.get_mut(e.col_in) {
            *slot = x_native / s_src;
        }
        if let Some(slot) = sol_x.get_mut(e.col_out) {
            *slot = y_native / s_dst;
        }
    }
    let psi_src_col = total_vars.saturating_sub(2);
    let psi_dst_col = total_vars.saturating_sub(1);
    if let Some(slot) = sol_x.get_mut(psi_src_col) {
        *slot = -(used_in / s_src);
    }
    let obj_out_scaled = total_out / s_dst;
    if let Some(slot) = sol_x.get_mut(psi_dst_col) {
        *slot = obj_out_scaled;
    }
    Some((sol_x, iters, obj_out_scaled))
}

/// Extracts one directed 1D edge `(u -> v)` plus any opposite-direction spot rate `(v -> u)`
/// from a 2-token `ConicPoolModel`.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass extraction across ConstantProductSocp, WeightedPowerCone, and DirectedHypograph"
)]
fn extract_1d_edge_for_pair(
    model: &ConicPoolModel,
    u: usize,
    v: usize,
) -> Option<(Direct1dEdge, f64)> {
    let n_i = model.local_tokens.len();
    match &model.cone {
        PoolConeSpec::ConstantProductSocp {
            r0,
            r1,
            cap_out0,
            cap_out1,
            gamma0,
            gamma1,
            direction,
        } => {
            if n_i != 2 {
                return None;
            }
            let (&lt0, &lt1) = (model.local_tokens.first()?, model.local_tokens.get(1)?);
            if lt0 == u && lt1 == v && *direction != SocpDirection::OneForZeroOnly {
                let (col_in, col_out, rev_spot) = match direction {
                    SocpDirection::ZeroForOneOnly => {
                        (model.col_offset, model.col_offset.saturating_add(1), 0.0)
                    }
                    SocpDirection::Bidirectional => (
                        model.col_offset,
                        model.col_offset.saturating_add(n_i).saturating_add(1),
                        if *r1 > 0.0 && *cap_out0 > 0.0 {
                            (*gamma1 * *r0) / *r1
                        } else {
                            0.0
                        },
                    ),
                    SocpDirection::OneForZeroOnly => return None,
                };
                let max_in = if *cap_out1 < *r1 && *cap_out1 > 0.0 {
                    let denom = *gamma0 * (*r1 - *cap_out1);
                    if denom > 0.0 {
                        (*r0 * *cap_out1) / denom
                    } else {
                        f64::INFINITY
                    }
                } else {
                    f64::INFINITY
                };
                let spot_rate = if *r0 > 0.0 {
                    (*gamma0 * *r1) / *r0
                } else {
                    0.0
                };
                if !spot_rate.is_finite() || spot_rate <= 0.0 {
                    return None;
                }
                Some((
                    Direct1dEdge {
                        col_in,
                        col_out,
                        kind: Direct1dEdgeKind::ConstantProduct {
                            r_in: *r0,
                            r_out: *r1,
                            gamma: *gamma0,
                            max_in,
                        },
                        spot_rate,
                    },
                    rev_spot,
                ))
            } else if lt1 == u && lt0 == v && *direction != SocpDirection::ZeroForOneOnly {
                let (col_in, col_out, rev_spot) = match direction {
                    SocpDirection::OneForZeroOnly => {
                        (model.col_offset, model.col_offset.saturating_add(1), 0.0)
                    }
                    SocpDirection::Bidirectional => (
                        model.col_offset.saturating_add(1),
                        model.col_offset.saturating_add(n_i),
                        if *r0 > 0.0 && *cap_out1 > 0.0 {
                            (*gamma0 * *r1) / *r0
                        } else {
                            0.0
                        },
                    ),
                    SocpDirection::ZeroForOneOnly => return None,
                };
                let max_in = if *cap_out0 < *r0 && *cap_out0 > 0.0 {
                    let denom = *gamma1 * (*r0 - *cap_out0);
                    if denom > 0.0 {
                        (*r1 * *cap_out0) / denom
                    } else {
                        f64::INFINITY
                    }
                } else {
                    f64::INFINITY
                };
                let spot_rate = if *r1 > 0.0 {
                    (*gamma1 * *r0) / *r1
                } else {
                    0.0
                };
                if !spot_rate.is_finite() || spot_rate <= 0.0 {
                    return None;
                }
                Some((
                    Direct1dEdge {
                        col_in,
                        col_out,
                        kind: Direct1dEdgeKind::ConstantProduct {
                            r_in: *r1,
                            r_out: *r0,
                            gamma: *gamma1,
                            max_in,
                        },
                        spot_rate,
                    },
                    rev_spot,
                ))
            } else {
                None
            }
        }
        PoolConeSpec::WeightedPowerCone {
            reserves,
            weights,
            gamma,
            direction,
        } => {
            if n_i != 2 || reserves.len() != 2 || weights.len() != 2 {
                return None;
            }
            let (&lt0, &lt1, &r0, &r1, &w0, &w1) = (
                model.local_tokens.first()?,
                model.local_tokens.get(1)?,
                reserves.first()?,
                reserves.get(1)?,
                weights.first()?,
                weights.get(1)?,
            );
            if lt0 == u && lt1 == v && *direction != SocpDirection::OneForZeroOnly {
                let (col_in, col_out, rev_spot) = match direction {
                    SocpDirection::ZeroForOneOnly => {
                        (model.col_offset, model.col_offset.saturating_add(1), 0.0)
                    }
                    SocpDirection::Bidirectional => (
                        model.col_offset,
                        model.col_offset.saturating_add(n_i).saturating_add(1),
                        if r1 > 0.0 && w0 > 0.0 {
                            (*gamma * r0 * w1) / (r1 * w0)
                        } else {
                            0.0
                        },
                    ),
                    SocpDirection::OneForZeroOnly => return None,
                };
                let spot_rate = if r0 > 0.0 && w1 > 0.0 {
                    (*gamma * r1 * w0) / (r0 * w1)
                } else {
                    0.0
                };
                if !spot_rate.is_finite() || spot_rate <= 0.0 {
                    return None;
                }
                Some((
                    Direct1dEdge {
                        col_in,
                        col_out,
                        kind: Direct1dEdgeKind::Weighted2 {
                            r_in: r0,
                            r_out: r1,
                            w_in: w0,
                            w_out: w1,
                            gamma: *gamma,
                        },
                        spot_rate,
                    },
                    rev_spot,
                ))
            } else if lt1 == u && lt0 == v && *direction != SocpDirection::ZeroForOneOnly {
                let (col_in, col_out, rev_spot) = match direction {
                    SocpDirection::OneForZeroOnly => {
                        (model.col_offset, model.col_offset.saturating_add(1), 0.0)
                    }
                    SocpDirection::Bidirectional => (
                        model.col_offset.saturating_add(1),
                        model.col_offset.saturating_add(n_i),
                        if r0 > 0.0 && w1 > 0.0 {
                            (*gamma * r1 * w0) / (r0 * w1)
                        } else {
                            0.0
                        },
                    ),
                    SocpDirection::ZeroForOneOnly => return None,
                };
                let spot_rate = if r1 > 0.0 && w0 > 0.0 {
                    (*gamma * r0 * w1) / (r1 * w0)
                } else {
                    0.0
                };
                if !spot_rate.is_finite() || spot_rate <= 0.0 {
                    return None;
                }
                Some((
                    Direct1dEdge {
                        col_in,
                        col_out,
                        kind: Direct1dEdgeKind::Weighted2 {
                            r_in: r1,
                            r_out: r0,
                            w_in: w1,
                            w_out: w0,
                            gamma: *gamma,
                        },
                        spot_rate,
                    },
                    rev_spot,
                ))
            } else {
                None
            }
        }
        PoolConeSpec::DirectedHypograph { edges } => {
            let mut fwd: Option<Direct1dEdge> = None;
            let mut rev_spot = 0.0_f64;
            for (edge_idx, he) in edges.iter().enumerate() {
                let lt_in = model.local_tokens.get(he.slot_in).copied();
                let lt_out = model.local_tokens.get(he.slot_out).copied();
                if lt_in == Some(u) && lt_out == Some(v) {
                    if fwd.is_some() {
                        return None;
                    }
                    let (col_in, col_out) = model.direction_cols(edge_idx);
                    let (segs, spot_rate) =
                        build_hypograph_envelope_segments(&he.cuts, he.max_in, he.max_out)?;
                    fwd = Some(Direct1dEdge {
                        col_in,
                        col_out,
                        kind: Direct1dEdgeKind::PiecewiseLinear {
                            segs: segs.into_vec().into_boxed_slice(),
                            max_in: he.max_in,
                        },
                        spot_rate,
                    });
                } else if lt_in == Some(v) && lt_out == Some(u) {
                    let s = he
                        .cuts
                        .iter()
                        .map(|&(a, _)| a)
                        .filter(|a| a.is_finite() && *a > 0.0)
                        .fold(0.0_f64, f64::max);
                    rev_spot = rev_spot.max(s);
                } else {
                    return None;
                }
            }
            fwd.map(|e| (e, rev_spot))
        }
    }
}

/// Independent single-intermediate-token star component `src ==(in_edges)==> mid ==(out_edges)==> dst`
/// isolated from all other intermediate tokens in `G \ {src, dst}`.
///
/// Exact concave composition `V_mid(x) = F_out(F_in(x))` solved in `O(|E_in| + |E_out|)` per
/// monotone 1D bisection step on the intermediate shadow price `mu_out` with ZERO Clarabel IPM.
#[derive(Debug)]
struct SingleHubStar {
    mid_local: usize,
    in_edges: SmallVec<[Direct1dEdge; 2]>,
    out_edges: SmallVec<[Direct1dEdge; 2]>,
    max_spot_in: f64,
    max_spot_out: f64,
    spot_rate: f64,
    max_rev_in_spot: f64,
    max_rev_out_spot: f64,
}

impl SingleHubStar {
    fn eval_y_balance(
        &self,
        lambda: f64,
        mu_out: f64,
        max_budget: f64,
    ) -> (f64, f64, f64, f64, f64, f64) {
        let mu_in = lambda / mu_out.max(1e-30);
        let mut lhs_lo = 0.0_f64;
        let mut lhs_hi = 0.0_f64;
        let mut x_lo_sum = 0.0_f64;
        let mut x_hi_sum = 0.0_f64;
        for e in &self.in_edges {
            let (xl, xh) = e.inv_marginal_range(mu_in, max_budget);
            x_lo_sum += xl;
            x_hi_sum += xh;
            lhs_lo += e.eval_out(xl);
            lhs_hi += e.eval_out(xh);
        }
        let mut rhs_lo = 0.0_f64;
        let mut rhs_hi = 0.0_f64;
        for e in &self.out_edges {
            let (yl, yh) = e.inv_marginal_range(mu_out, f64::INFINITY);
            rhs_lo += yl;
            rhs_hi += yh;
        }
        (lhs_lo, lhs_hi, rhs_lo, rhs_hi, x_lo_sum, x_hi_sum)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles both zero-lambda saturation cap and positive-lambda monotone mu_out bisection cleanly"
    )]
    fn inv_marginal_range(&self, lambda: f64, max_budget: f64) -> (f64, f64) {
        if !lambda.is_finite() || lambda < 0.0 || lambda > self.spot_rate * (1.0 + 1e-12) {
            return (0.0, 0.0);
        }
        if lambda <= 0.0 {
            let mut x_cap = 0.0_f64;
            let mut y_in_cap = 0.0_f64;
            for e in &self.in_edges {
                let (_, xh) = e.inv_marginal_range(0.0, max_budget);
                x_cap += xh;
                y_in_cap += e.eval_out(xh);
            }
            let mut y_out_cap = 0.0_f64;
            for e in &self.out_edges {
                let (_, yh) = e.inv_marginal_range(0.0, f64::INFINITY);
                y_out_cap += yh;
            }
            if y_in_cap <= y_out_cap {
                let c = x_cap.min(max_budget);
                return (c, c);
            }
            // Outgoing star saturates before incoming star: bisect `mu_in` for `F_in(x) == y_out_cap`.
            let mut lo = 0.0_f64;
            let mut hi = self.max_spot_in;
            for _ in 0..48u8 {
                let mid = f64::midpoint(lo, hi);
                let mut yl = 0.0_f64;
                let mut yh = 0.0_f64;
                for e in &self.in_edges {
                    let (el, eh) = e.inv_marginal_range(mid, max_budget);
                    yl += e.eval_out(el);
                    yh += e.eval_out(eh);
                }
                if yl > y_out_cap {
                    lo = mid;
                } else if yh < y_out_cap {
                    hi = mid;
                } else {
                    lo = mid;
                    hi = mid;
                    break;
                }
                if (hi - lo) <= hi.abs() * 1e-12 {
                    break;
                }
            }
            let mu = f64::midpoint(lo, hi);
            let mut xl = 0.0_f64;
            let mut xh = 0.0_f64;
            let mut yl = 0.0_f64;
            let mut yh = 0.0_f64;
            for e in &self.in_edges {
                let (el, eh) = e.inv_marginal_range(mu, max_budget);
                xl += el;
                xh += eh;
                yl += e.eval_out(el);
                yh += e.eval_out(eh);
            }
            let span_y = yh - yl;
            let x_sat = if span_y > y_out_cap * 1e-15 && span_y > 0.0 {
                let t = ((y_out_cap - yl) / span_y).clamp(0.0, 1.0);
                t.mul_add(xh - xl, xl)
            } else {
                f64::midpoint(xl, xh)
            }
            .clamp(0.0, max_budget);
            return (x_sat, x_sat);
        }

        // Exact monotone 1D root on `mu_out in [lambda / max_spot_in, max_spot_out]`:
        // `LHS(mu_out)` is non-decreasing and `RHS(mu_out)` is non-increasing.
        let mut mu_lo = (lambda / self.max_spot_in).max(1e-30);
        let mut mu_hi = self.max_spot_out;
        if mu_lo >= mu_hi * (1.0 + 1e-12) {
            return (0.0, 0.0);
        }
        if mu_lo > mu_hi {
            mu_lo = mu_hi;
        }
        for _ in 0..48u8 {
            let mid = f64::midpoint(mu_lo, mu_hi);
            let (lhs_lo, lhs_hi, rhs_lo, rhs_hi, _, _) =
                self.eval_y_balance(lambda, mid, max_budget);
            if lhs_hi < rhs_lo {
                mu_lo = mid;
            } else if lhs_lo > rhs_hi {
                mu_hi = mid;
            } else {
                mu_lo = mid;
                mu_hi = mid;
                break;
            }
            if (mu_hi - mu_lo) <= mu_hi.abs() * 1e-12 {
                break;
            }
        }
        let mu_out = f64::midpoint(mu_lo, mu_hi);
        let (lhs_lo, lhs_hi, rhs_lo, rhs_hi, x_lo, x_hi) =
            self.eval_y_balance(lambda, mu_out, max_budget);
        let y_lo = lhs_lo.max(rhs_lo);
        let y_hi = lhs_hi.min(rhs_hi);
        let (adj_lo, adj_hi) = if y_hi >= y_lo {
            let span_y = lhs_hi - lhs_lo;
            if span_y > 1e-18 * lhs_hi.max(1.0) {
                let t_lo = ((y_lo - lhs_lo) / span_y).clamp(0.0, 1.0);
                let t_hi = ((y_hi - lhs_lo) / span_y).clamp(0.0, 1.0);
                (
                    t_lo.mul_add(x_hi - x_lo, x_lo),
                    t_hi.mul_add(x_hi - x_lo, x_lo),
                )
            } else {
                (x_lo, x_hi)
            }
        } else {
            let xm = f64::midpoint(x_lo, x_hi);
            (xm, xm)
        };
        (adj_lo.clamp(0.0, max_budget), adj_hi.clamp(0.0, max_budget))
    }

    fn eval_out(&self, x_target: f64) -> Option<(f64, f64, f64)> {
        if x_target <= 0.0 {
            return Some((0.0, self.max_spot_in, self.max_spot_out));
        }
        let (mu_in, _, y_mid, _) = solve_1d_kkt_allocations(&self.in_edges, x_target)?;
        let (mu_out, _, z_out, _) = solve_1d_kkt_allocations(&self.out_edges, y_mid)?;
        Some((z_out, mu_in, mu_out))
    }

    fn populate_sol_x(
        &self,
        lambda: f64,
        x_target: f64,
        s_src: f64,
        s_mid: f64,
        s_dst: f64,
        sol_x: &mut [f64],
    ) -> Option<(f64, f64)> {
        if x_target <= 0.0 {
            // Inactive star: a valid dual price `nu[mid]` exists for all forward & reverse edges
            // iff `max(max_spot_out, lambda * max_rev_in_spot) <= min(lambda / max_spot_in, 1 / max_rev_out_spot)`.
            // The first three pairs already hold (`x_target == 0` and intra-pair no-arb checks);
            // the remaining reverse 2-hop no-arb condition is `lambda * rev_in * rev_out <= 1`.
            if self.max_rev_in_spot > 0.0
                && self.max_rev_out_spot > 0.0
                && lambda * self.max_rev_in_spot * self.max_rev_out_spot > 1.0 - 1e-4
            {
                return None;
            }
            return Some((0.0, 0.0));
        }
        let (_, x_allocs, y_mid, _) = solve_1d_kkt_allocations(&self.in_edges, x_target)?;
        let (mu_out, y_allocs, z_out, _) = solve_1d_kkt_allocations(&self.out_edges, y_mid)?;
        if !y_mid.is_finite() || y_mid <= 0.0 || !z_out.is_finite() || z_out <= 0.0 {
            return None;
        }
        // Verify reverse KKT dual feasibility on any bidirectional pool in this star:
        // nu[src] = lambda [dst/src], nu[mid] = mu_out [dst/mid], nu[dst] = 1.
        // Reverse in (mid -> src, [src/mid]): nu[src] * spot_rev_in <= nu[mid].
        // Reverse out (dst -> mid, [mid/dst]): nu[mid] * spot_rev_out <= nu[dst] = 1.
        if self.max_rev_in_spot > 0.0 && lambda * self.max_rev_in_spot > mu_out * (1.0 + 1e-4) {
            return None;
        }
        if self.max_rev_out_spot > 0.0 && mu_out * self.max_rev_out_spot > 1.0 + 1e-4 {
            return None;
        }
        let mut used_in = 0.0_f64;
        let mut mid_in_sum = 0.0_f64;
        for (e, &x_native) in self.in_edges.iter().zip(x_allocs.iter()) {
            if x_native <= 0.0 {
                continue;
            }
            let y_native = e.eval_out(x_native);
            if y_native <= 0.0 {
                continue;
            }
            used_in += x_native;
            mid_in_sum += y_native;
            if let Some(slot) = sol_x.get_mut(e.col_in) {
                *slot = x_native / s_src;
            }
            if let Some(slot) = sol_x.get_mut(e.col_out) {
                *slot = y_native / s_mid;
            }
        }
        let mut mid_out_sum = 0.0_f64;
        let mut total_out = 0.0_f64;
        for (e, &y_native) in self.out_edges.iter().zip(y_allocs.iter()) {
            if y_native <= 0.0 {
                continue;
            }
            let z_native = e.eval_out(y_native);
            if z_native <= 0.0 {
                continue;
            }
            mid_out_sum += y_native;
            total_out += z_native;
            if let Some(slot) = sol_x.get_mut(e.col_in) {
                *slot = y_native / s_mid;
            }
            if let Some(slot) = sol_x.get_mut(e.col_out) {
                *slot = z_native / s_dst;
            }
        }
        if (mid_in_sum - mid_out_sum).abs() > mid_in_sum.max(1.0) * 1e-5 {
            return None;
        }
        Some((used_in, total_out))
    }
}

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "compact inline SingleHubStar (~320B) eliminates per-star Box heap allocations during component extraction"
)]
enum KktComponent {
    Direct { edge: Direct1dEdge, rev_spot: f64 },
    Star(SingleHubStar),
}

impl KktComponent {
    const fn spot_rate(&self) -> f64 {
        match self {
            Self::Direct { edge, .. } => edge.spot_rate,
            Self::Star(star) => star.spot_rate,
        }
    }

    fn inv_marginal_range(&self, lambda: f64, max_budget: f64) -> (f64, f64) {
        match self {
            Self::Direct { edge, .. } => edge.inv_marginal_range(lambda, max_budget),
            Self::Star(star) => star.inv_marginal_range(lambda, max_budget),
        }
    }

    fn eval_out(&self, x: f64) -> Option<f64> {
        match self {
            Self::Direct { edge, .. } => Some(edge.eval_out(x)),
            Self::Star(star) => star.eval_out(x).map(|(z, _, _)| z),
        }
    }
}

/// Decomposes `models` by connected components of `G \ {src_local, dst_local}` into exact
/// independent `Direct` edges and `SingleHubStar` components.
///
/// Returns `(components, all_supported)`:
/// - Every returned component shares ZERO intermediate tokens and ZERO pools with any other
///   component or residual model, so by sup-convolution `lambda*_C <= lambda*_full` ALWAYS holds.
/// - `all_supported == true` iff EVERY model in `models` is covered by `components` (zero
///   multi-intermediate-token or unsupported residual components remain).
#[expect(
    clippy::too_many_lines,
    reason = "union-find component partitioning and direct/star extraction over compact token graph"
)]
fn extract_kkt_components(
    models: &[ConicPoolModel],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
) -> (SmallVec<[KktComponent; 32]>, bool) {
    if models.is_empty() || !(2..=64).contains(&num_tokens) {
        return (SmallVec::new(), false);
    }
    let mut parent: SmallVec<[usize; 64]> = (0..num_tokens).collect();
    let find_root = |parent: &mut [usize], mut x: usize| -> usize {
        while let Some(&p) = parent.get(x) {
            if p == x {
                break;
            }
            if let Some(&gp) = parent.get(p)
                && let Some(slot) = parent.get_mut(x)
            {
                *slot = gp;
            }
            x = p;
        }
        x
    };

    // Union pairs of intermediate tokens co-occurring in the same pool model.
    for model in models {
        let mut first_mid: Option<usize> = None;
        for &lt in &model.local_tokens {
            if lt == src_local || lt == dst_local || lt >= num_tokens {
                continue;
            }
            if let Some(fm) = first_mid {
                let ra = find_root(&mut parent, fm);
                let rb = find_root(&mut parent, lt);
                if ra != rb
                    && let Some(slot) = parent.get_mut(rb)
                {
                    *slot = ra;
                }
            } else {
                first_mid = Some(lt);
            }
        }
    }

    // Count intermediate tokens per connected component root.
    let mut comp_tok_count: SmallVec<[u16; 64]> = SmallVec::from_elem(0, num_tokens);
    for t in 0..num_tokens {
        if t == src_local || t == dst_local {
            continue;
        }
        let r = find_root(&mut parent, t);
        if let Some(c) = comp_tok_count.get_mut(r) {
            *c = c.saturating_add(1);
        }
    }

    let mut components: SmallVec<[KktComponent; 32]> = SmallVec::new();
    let mut all_supported = true;

    // Group models touching a singleton intermediate token (`comp_tok_count[root] == 1`).
    let mut star_builders: SmallVec<[(usize, SingleHubStar); 16]> = SmallVec::new();
    let mut star_invalid: SmallVec<[bool; 64]> = SmallVec::from_elem(false, num_tokens);

    for model in models {
        let mut mid_opt: Option<usize> = None;
        let mut multi_mid = false;
        for &lt in &model.local_tokens {
            if lt == src_local || lt == dst_local {
                continue;
            }
            if let Some(prev) = mid_opt {
                if prev != lt {
                    multi_mid = true;
                }
            } else {
                mid_opt = Some(lt);
            }
        }

        if multi_mid {
            all_supported = false;
            continue;
        }

        let Some(mid) = mid_opt else {
            // Pure `{src, dst}` model.
            if let Some((edge, rev_spot)) = extract_1d_edge_for_pair(model, src_local, dst_local) {
                components.push(KktComponent::Direct { edge, rev_spot });
            } else {
                all_supported = false;
            }
            continue;
        };

        let root = find_root(&mut parent, mid);
        if comp_tok_count.get(root).copied().unwrap_or(0) != 1 {
            all_supported = false;
            continue;
        }

        if star_invalid.get(mid).copied().unwrap_or(true) {
            all_supported = false;
            continue;
        }

        let pos = star_builders
            .iter()
            .position(|(m, _)| *m == mid)
            .unwrap_or_else(|| {
                let p = star_builders.len();
                star_builders.push((
                    mid,
                    SingleHubStar {
                        mid_local: mid,
                        in_edges: SmallVec::new(),
                        out_edges: SmallVec::new(),
                        max_spot_in: 0.0,
                        max_spot_out: 0.0,
                        spot_rate: 0.0,
                        max_rev_in_spot: 0.0,
                        max_rev_out_spot: 0.0,
                    },
                ));
                p
            });

        let has_src = model.local_tokens.contains(&src_local);
        let has_dst = model.local_tokens.contains(&dst_local);
        if has_src && !has_dst {
            if let Some((edge, rev_spot)) = extract_1d_edge_for_pair(model, src_local, mid)
                && let Some((_, star)) = star_builders.get_mut(pos)
            {
                star.max_spot_in = star.max_spot_in.max(edge.spot_rate);
                star.max_rev_in_spot = star.max_rev_in_spot.max(rev_spot);
                star.in_edges.push(edge);
            } else {
                if let Some(inv) = star_invalid.get_mut(mid) {
                    *inv = true;
                }
                all_supported = false;
            }
        } else if has_dst && !has_src {
            if let Some((edge, rev_spot)) = extract_1d_edge_for_pair(model, mid, dst_local)
                && let Some((_, star)) = star_builders.get_mut(pos)
            {
                star.max_spot_out = star.max_spot_out.max(edge.spot_rate);
                star.max_rev_out_spot = star.max_rev_out_spot.max(rev_spot);
                star.out_edges.push(edge);
            } else {
                if let Some(inv) = star_invalid.get_mut(mid) {
                    *inv = true;
                }
                all_supported = false;
            }
        } else {
            if let Some(inv) = star_invalid.get_mut(mid) {
                *inv = true;
            }
            all_supported = false;
        }
    }

    for (mid, mut star) in star_builders {
        if star_invalid.get(mid).copied().unwrap_or(true) {
            all_supported = false;
            continue;
        }
        if star.in_edges.is_empty() || star.out_edges.is_empty() {
            // Isolated dead-end intermediate token cannot carry src -> dst flow; fail closed if
            // bidirectional pools could create a local cycle, otherwise safely omit.
            if star.max_rev_in_spot > 0.0 || star.max_rev_out_spot > 0.0 {
                all_supported = false;
            }
            continue;
        }
        // Reject intra-pair arbitrage cycles before admitting star.
        if star.max_spot_in * star.max_rev_in_spot > 1.0 + 1e-7
            || star.max_spot_out * star.max_rev_out_spot > 1.0 + 1e-7
        {
            all_supported = false;
            continue;
        }
        star.spot_rate = star.max_spot_in * star.max_spot_out;
        if !star.spot_rate.is_finite() || star.spot_rate <= 0.0 {
            all_supported = false;
            continue;
        }
        components.push(KktComponent::Star(star));
    }

    (components, all_supported)
}

/// Solves 1D concave KKT allocation across independent `KktComponent`s (`Direct` + `Star`),
/// returning `(lambda_star, allocs, total_out, iters)`.
///
/// Exploits exact sup-convolution monotonicity to tighten the outer lower bound `lo` BEFORE
/// touching any star bisection:
/// 1. If direct edges cover `amount_in`, solves direct-only 1D KKT (`O(|direct|)`): if no star
///    beats `lambda_direct`, returns immediately with ZERO star bisections; otherwise sets
///    `lo = lambda_direct` (skipping all stars with `spot_rate <= lo`).
/// 2. Otherwise checks the highest-spot single component at `amount_in`: if its marginal rate
///    already beats every other component's spot rate, returns immediately with ZERO outer loops;
///    otherwise sets `lo = lambda_single` and filters/sorts active components by descending
///    `spot_rate` with early `sum_lo > amount_in` cutoff.
#[expect(
    clippy::too_many_lines,
    reason = "direct-first short-circuit, sup-convolution lower-bound tightening, and sorted-spot outer 1D KKT bisection"
)]
fn solve_component_kkt_allocations(
    components: &[KktComponent],
    amount_in: f64,
) -> Option<(f64, SmallVec<[f64; 32]>, f64, u32)> {
    if components.is_empty() || !amount_in.is_finite() || amount_in <= 0.0 {
        return None;
    }

    let mut direct_edges: SmallVec<[&Direct1dEdge; 32]> = SmallVec::new();
    let mut direct_indices: SmallVec<[usize; 32]> = SmallVec::new();
    let mut direct_cap = 0.0_f64;
    let mut max_direct_spot = 0.0_f64;
    let mut max_star_spot = 0.0_f64;

    for (idx, c) in components.iter().enumerate() {
        match c {
            KktComponent::Direct { edge, .. } => {
                if edge.spot_rate > max_direct_spot {
                    max_direct_spot = edge.spot_rate;
                }
                direct_cap += edge.inv_marginal_range(0.0, amount_in).1;
                direct_edges.push(edge);
                direct_indices.push(idx);
            }
            KktComponent::Star(star) => {
                if star.spot_rate > max_star_spot {
                    max_star_spot = star.spot_rate;
                }
            }
        }
    }

    let max_spot = max_direct_spot.max(max_star_spot);
    if max_spot <= 0.0 || !max_spot.is_finite() {
        return None;
    }

    let mut lo = 0.0_f64;
    if !direct_edges.is_empty() && direct_cap > amount_in {
        // Direct-only 1D KKT (`O(|direct|)`, ZERO clones and ZERO star bisections).
        let mut d_lo = 0.0_f64;
        let mut d_hi = max_direct_spot;
        let mut d_iters = 0u32;
        for _ in 0..56u8 {
            d_iters = d_iters.saturating_add(1);
            let mid = f64::midpoint(d_lo, d_hi);
            let mut sum_lo = 0.0_f64;
            let mut sum_hi = 0.0_f64;
            for edge in &direct_edges {
                let (el, eh) = edge.inv_marginal_range(mid, amount_in);
                sum_lo += el;
                sum_hi += eh;
            }
            if sum_lo > amount_in {
                d_lo = mid;
            } else if sum_hi < amount_in {
                d_hi = mid;
            } else {
                d_lo = mid;
                d_hi = mid;
                break;
            }
            if (d_hi - d_lo) <= d_hi.abs() * 1e-12 {
                break;
            }
        }
        let lambda_direct = f64::midpoint(d_lo, d_hi);
        if lambda_direct.is_finite() && lambda_direct > 0.0 {
            if max_star_spot <= lambda_direct * (1.0 - 1e-9) {
                let mut sum_lo = 0.0_f64;
                let mut sum_hi = 0.0_f64;
                let mut d_ranges: SmallVec<[(f64, f64); 32]> =
                    SmallVec::with_capacity(direct_edges.len());
                for edge in &direct_edges {
                    let r = edge.inv_marginal_range(lambda_direct, amount_in);
                    sum_lo += r.0;
                    sum_hi += r.1;
                    d_ranges.push(r);
                }
                let span = sum_hi - sum_lo;
                let t = if span > amount_in * 1e-15 && span > 0.0 {
                    ((amount_in - sum_lo) / span).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let mut allocs: SmallVec<[f64; 32]> = SmallVec::from_elem(0.0, components.len());
                let mut alloc_sum = 0.0_f64;
                let mut d_out = 0.0_f64;
                for ((&orig_idx, edge), &(el, eh)) in direct_indices
                    .iter()
                    .zip(direct_edges.iter())
                    .zip(d_ranges.iter())
                {
                    let x = t.mul_add(eh - el, el).max(0.0);
                    if let Some(slot) = allocs.get_mut(orig_idx) {
                        *slot = x;
                    }
                    alloc_sum += x;
                    d_out += edge.eval_out(x);
                }
                if (alloc_sum - amount_in).abs() <= amount_in * 1e-5
                    && d_out.is_finite()
                    && d_out > 0.0
                {
                    return Some((lambda_direct, allocs, d_out, d_iters));
                }
            }
            lo = (lambda_direct * (1.0 - 1e-9)).max(0.0);
        }
    } else {
        // Direct edges alone do not cover `amount_in`: check total capacity across all components
        // and tighten `lo` from the highest-spot single component that alone covers `amount_in`.
        let mut caps: SmallVec<[f64; 32]> = SmallVec::with_capacity(components.len());
        let mut total_cap = 0.0_f64;
        for c in components {
            let cap = c.inv_marginal_range(0.0, amount_in).1;
            caps.push(cap);
            total_cap += cap;
        }
        if total_cap <= amount_in {
            let mut allocs: SmallVec<[f64; 32]> = SmallVec::with_capacity(components.len());
            let mut total_out = 0.0_f64;
            for (c, &cap) in components.iter().zip(caps.iter()) {
                allocs.push(cap);
                total_out += c.eval_out(cap)?;
            }
            return (total_out > 0.0).then_some((0.0, allocs, total_out, 1));
        }

        // Single-component sup-convolution lower bound: if the highest-spot component `best_idx`
        // alone has capacity > `amount_in`, its shadow price at `amount_in` is a valid lower bound
        // `lambda_single <= lambda*`, and if it already beats every other component's spot rate we
        // finish in O(1) with ZERO outer iterations!
        let mut best_cover: Option<(usize, f64)> = None;
        for (idx, (c, &cap)) in components.iter().zip(caps.iter()).enumerate() {
            if cap > amount_in {
                let s = c.spot_rate();
                if best_cover.is_none_or(|(_, bs)| s > bs) {
                    best_cover = Some((idx, s));
                }
            }
        }
        if let Some((best_idx, _)) = best_cover
            && let Some(best_comp) = components.get(best_idx)
        {
            let max_other_spot = components
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != best_idx)
                .map(|(_, c)| c.spot_rate())
                .fold(0.0_f64, f64::max);
            let single_res = match best_comp {
                KktComponent::Direct { edge, .. } => {
                    let m = edge.marginal_at(amount_in);
                    let out = edge.eval_out(amount_in);
                    (m.is_finite() && m > 0.0 && out.is_finite() && out > 0.0).then_some((m, out))
                }
                KktComponent::Star(star) => {
                    star.eval_out(amount_in).and_then(|(out, mu_in, mu_out)| {
                        let m = mu_in * mu_out;
                        (m.is_finite() && m > 0.0 && out.is_finite() && out > 0.0)
                            .then_some((m, out))
                    })
                }
            };
            if let Some((lambda_single, single_out)) = single_res {
                if max_other_spot <= lambda_single * (1.0 - 1e-9) {
                    let mut allocs: SmallVec<[f64; 32]> =
                        SmallVec::from_elem(0.0, components.len());
                    if let Some(slot) = allocs.get_mut(best_idx) {
                        *slot = amount_in;
                    }
                    return Some((lambda_single, allocs, single_out, 1));
                }
                lo = lo.max(lambda_single * (1.0 - 1e-9));
            }
        }
    }

    // Keep only components whose spot rate can beat `lo`, sorted by descending spot rate so
    // inactive low-spot stars are skipped in O(1) and `sum_lo > amount_in` cuts off early.
    let mut active_indices: SmallVec<[usize; 32]> = components
        .iter()
        .enumerate()
        .filter_map(|(idx, c)| (c.spot_rate() > lo * (1.0 - 1e-12)).then_some(idx))
        .collect();
    if active_indices.is_empty() {
        return None;
    }
    active_indices.sort_by(|&a, &b| {
        let sa = components.get(a).map_or(0.0, KktComponent::spot_rate);
        let sb = components.get(b).map_or(0.0, KktComponent::spot_rate);
        sb.total_cmp(&sa).then_with(|| a.cmp(&b))
    });

    let mut hi = max_spot;
    let mut iters = 0u32;
    for _ in 0..52u8 {
        iters = iters.saturating_add(1);
        let mid = f64::midpoint(lo, hi);
        let mut sum_lo = 0.0_f64;
        let mut sum_hi = 0.0_f64;
        for &idx in &active_indices {
            let Some(c) = components.get(idx) else {
                continue;
            };
            if c.spot_rate() <= mid {
                break;
            }
            let (cl, ch) = c.inv_marginal_range(mid, amount_in);
            sum_lo += cl;
            sum_hi += ch;
            if sum_lo > amount_in {
                break;
            }
        }
        if sum_lo > amount_in {
            lo = mid;
        } else if sum_hi < amount_in {
            hi = mid;
        } else {
            lo = mid;
            hi = mid;
            break;
        }
        if (hi - lo) <= hi.abs() * 1e-12 {
            break;
        }
    }
    let lambda = f64::midpoint(lo, hi);
    let mut sum_lo = 0.0_f64;
    let mut sum_hi = 0.0_f64;
    let mut ranges: SmallVec<[(usize, f64, f64); 32]> =
        SmallVec::with_capacity(active_indices.len());
    for &idx in &active_indices {
        let Some(c) = components.get(idx) else {
            continue;
        };
        if c.spot_rate() <= lambda {
            break;
        }
        let (cl, ch) = c.inv_marginal_range(lambda, amount_in);
        sum_lo += cl;
        sum_hi += ch;
        ranges.push((idx, cl, ch));
    }
    let span = sum_hi - sum_lo;
    let t = if span > amount_in * 1e-15 && span > 0.0 {
        ((amount_in - sum_lo) / span).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let mut allocs: SmallVec<[f64; 32]> = SmallVec::from_elem(0.0, components.len());
    let mut alloc_sum = 0.0_f64;
    let mut total_out = 0.0_f64;
    for &(idx, cl, ch) in &ranges {
        let Some(c) = components.get(idx) else {
            continue;
        };
        let x = t.mul_add(ch - cl, cl).max(0.0);
        if let Some(slot) = allocs.get_mut(idx) {
            *slot = x;
        }
        alloc_sum += x;
        total_out += c.eval_out(x)?;
    }
    if (alloc_sum - amount_in).abs() > amount_in * 1e-5
        || !total_out.is_finite()
        || total_out <= 0.0
    {
        return None;
    }
    Some((lambda, allocs, total_out, iters))
}

/// Exact component-wise 1D KKT fast path from pre-extracted `components` (zero duplicate graph
/// partitioning).
fn solve_component_1d_kkt_conic_from_extracted(
    components: &[KktComponent],
    token_scales: &[f64],
    src_local: usize,
    dst_local: usize,
    total_vars: usize,
    amount_in: f64,
) -> Option<(Vec<f64>, u32, f64)> {
    if components.is_empty() {
        return None;
    }
    let (lambda, allocs, _, iters) = solve_component_kkt_allocations(components, amount_in)?;
    let s_src = token_scales.get(src_local).copied().unwrap_or(1.0);
    let s_dst = token_scales.get(dst_local).copied().unwrap_or(1.0);
    if !s_src.is_finite() || s_src <= 0.0 || !s_dst.is_finite() || s_dst <= 0.0 {
        return None;
    }
    let mut sol_x = vec![0.0_f64; total_vars];
    let mut used_in = 0.0_f64;
    let mut total_out = 0.0_f64;
    for (comp, &x_native) in components.iter().zip(allocs.iter()) {
        match comp {
            KktComponent::Direct { edge, rev_spot } => {
                // Reverse (dst -> src, [src/dst]): nu[src] * rev_spot <= nu[dst] = 1.
                if *rev_spot > 0.0 && lambda * *rev_spot > 1.0 + 1e-4 {
                    return None;
                }
                if x_native <= 0.0 {
                    continue;
                }
                let y_native = edge.eval_out(x_native);
                if y_native <= 0.0 {
                    continue;
                }
                used_in += x_native;
                total_out += y_native;
                if let Some(slot) = sol_x.get_mut(edge.col_in) {
                    *slot = x_native / s_src;
                }
                if let Some(slot) = sol_x.get_mut(edge.col_out) {
                    *slot = y_native / s_dst;
                }
            }
            KktComponent::Star(star) => {
                let s_mid = token_scales.get(star.mid_local).copied().unwrap_or(1.0);
                if !s_mid.is_finite() || s_mid <= 0.0 {
                    return None;
                }
                let (c_in, c_out) =
                    star.populate_sol_x(lambda, x_native, s_src, s_mid, s_dst, &mut sol_x)?;
                used_in += c_in;
                total_out += c_out;
            }
        }
    }
    if !total_out.is_finite() || total_out <= 0.0 || used_in <= 0.0 {
        return None;
    }
    let psi_src_col = total_vars.saturating_sub(2);
    let psi_dst_col = total_vars.saturating_sub(1);
    if let Some(slot) = sol_x.get_mut(psi_src_col) {
        *slot = -(used_in / s_src);
    }
    let obj_out_scaled = total_out / s_dst;
    if let Some(slot) = sol_x.get_mut(psi_dst_col) {
        *slot = obj_out_scaled;
    }
    Some((sol_x, iters, obj_out_scaled))
}

/// Exact component-wise 1D KKT fast path solving arbitrary graphs whose `G \ {src, dst}`
/// connected components each have `<= 1` intermediate token (direct edges + single-hub stars),
/// completely bypassing Clarabel's sparse LDL solver with `1e-12` optimality.
fn solve_component_1d_kkt_conic(
    models: &[ConicPoolModel],
    token_scales: &[f64],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
    total_vars: usize,
    amount_in: f64,
) -> Option<(Vec<f64>, u32, f64)> {
    if num_tokens == 2 {
        return solve_1d_kkt_conic(
            models,
            token_scales,
            src_local,
            dst_local,
            total_vars,
            amount_in,
        );
    }
    let (components, all_supported) =
        extract_kkt_components(models, num_tokens, src_local, dst_local);
    if !all_supported || components.is_empty() {
        return None;
    }
    solve_component_1d_kkt_conic_from_extracted(
        &components,
        token_scales,
        src_local,
        dst_local,
        total_vars,
        amount_in,
    )
}

fn push_model_directed_spot_edges(
    model_idx: usize,
    model: &ConicPoolModel,
    out: &mut SmallVec<[(usize, usize, usize, f64); 128]>,
) {
    match &model.cone {
        PoolConeSpec::ConstantProductSocp {
            r0,
            r1,
            cap_out0,
            cap_out1,
            gamma0,
            gamma1,
            direction,
        } => {
            if let (Some(&lt0), Some(&lt1)) =
                (model.local_tokens.first(), model.local_tokens.get(1))
            {
                if *direction != SocpDirection::OneForZeroOnly
                    && *r0 > 0.0
                    && *r1 > 0.0
                    && *cap_out1 > 0.0
                {
                    let rate = (*gamma0 * *r1) / *r0;
                    if rate.is_finite() && rate > 0.0 {
                        out.push((model_idx, lt0, lt1, rate));
                    }
                }
                if *direction != SocpDirection::ZeroForOneOnly
                    && *r0 > 0.0
                    && *r1 > 0.0
                    && *cap_out0 > 0.0
                {
                    let rate = (*gamma1 * *r0) / *r1;
                    if rate.is_finite() && rate > 0.0 {
                        out.push((model_idx, lt1, lt0, rate));
                    }
                }
            }
        }
        PoolConeSpec::WeightedPowerCone {
            reserves,
            weights,
            gamma,
            direction,
        } => {
            let n = model
                .local_tokens
                .len()
                .min(reserves.len())
                .min(weights.len());
            for i in 0..n {
                for j in 0..n {
                    if i == j {
                        continue;
                    }
                    if n == 2 {
                        if *direction == SocpDirection::ZeroForOneOnly && (i != 0 || j != 1) {
                            continue;
                        }
                        if *direction == SocpDirection::OneForZeroOnly && (i != 1 || j != 0) {
                            continue;
                        }
                    }
                    if let (Some(&lt_i), Some(&lt_j), Some(&ri), Some(&rj), Some(&wi), Some(&wj)) = (
                        model.local_tokens.get(i),
                        model.local_tokens.get(j),
                        reserves.get(i),
                        reserves.get(j),
                        weights.get(i),
                        weights.get(j),
                    ) && ri > 0.0
                        && rj > 0.0
                        && wi > 0.0
                        && wj > 0.0
                    {
                        let rate = (*gamma * rj * wi) / (ri * wj);
                        if rate.is_finite() && rate > 0.0 {
                            out.push((model_idx, lt_i, lt_j, rate));
                        }
                    }
                }
            }
        }
        PoolConeSpec::DirectedHypograph { edges } => {
            for he in edges {
                if let (Some(&lt_in), Some(&lt_out)) = (
                    model.local_tokens.get(he.slot_in),
                    model.local_tokens.get(he.slot_out),
                ) && he.max_in > 0.0
                    && he.max_out > 0.0
                {
                    let max_slope = he
                        .cuts
                        .iter()
                        .map(|&(a, _)| a)
                        .filter(|a| a.is_finite() && *a > 0.0)
                        .fold(0.0_f64, f64::max);
                    if max_slope > 0.0 {
                        out.push((model_idx, lt_in, lt_out, max_slope));
                    }
                }
            }
        }
    }
}

/// Exact convex KKT dual-potential edge elimination before Clarabel matrix assembly.
///
/// Computes the direct-edge 1D KKT shadow price lower bound `lambda_direct_lb <= lambda_full*`
/// and exact upper-bound spot-rate potentials `max_from_src[u]` and `max_to_dst[v]`. Any model
/// whose every directed edge satisfies `max_from_src[u] * spot_rate * max_to_dst[v] <
/// lambda_direct_lb * (1 - 1e-4)` is mathematically provably zero (`x_e* == 0`) at the global
/// conic optimum. Partitioned stably in-place to `models[..active_len]` with ZERO clones.
#[cfg(test)]
fn prune_kkt_dominated_models(
    models: &mut [ConicPoolModel],
    _token_scales: &[f64],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
    amount_in: f64,
) -> KktPruneSummary {
    let (kkt_components, _) = extract_kkt_components(models, num_tokens, src_local, dst_local);
    prune_kkt_dominated_models_with_components(
        models,
        &kkt_components,
        num_tokens,
        src_local,
        dst_local,
        amount_in,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "1D KKT lower bound, Bellman-Ford log-rate potentials, and zero-clone in-place partitioning"
)]
fn prune_kkt_dominated_models_with_components(
    models: &mut [ConicPoolModel],
    kkt_components: &[KktComponent],
    num_tokens: usize,
    src_local: usize,
    dst_local: usize,
    amount_in: f64,
) -> KktPruneSummary {
    let fallback = KktPruneSummary {
        active_len: models.len(),
        lambda_direct_lb: 0.0,
        direct_1d_out: 0.0,
        max_pruned_path_rate: 0.0,
    };
    if models.len() <= 2 || !(2..=64).contains(&num_tokens) {
        return fallback;
    }

    // Exact sup-convolution lower bound `lambda_lb <= lambda_full*` across ALL direct edges AND
    // isolated single-intermediate-token star components (zero shared intermediate tokens with
    // residual components, so sup-convolution monotonicity holds unconditionally).
    let Some((lambda_lb, _, direct_out, _)) =
        solve_component_kkt_allocations(kkt_components, amount_in)
    else {
        return fallback;
    };
    if !lambda_lb.is_finite() || lambda_lb <= 0.0 {
        return fallback;
    }

    let mut dir_edges: SmallVec<[(usize, usize, usize, f64); 128]> = SmallVec::new();
    for (idx, model) in models.iter().enumerate() {
        push_model_directed_spot_edges(idx, model, &mut dir_edges);
    }

    // Compute longest log-rate path from `src_local` (`max_from_src`) and to `dst_local`
    // (`max_to_dst`) via Bellman-Ford. If any positive-gain arbitrage cycle (`product > 1 + 1e-7`)
    // exists, abort pruning cleanly and keep all models!
    let mut log_from: SmallVec<[f64; 64]> = SmallVec::from_elem(f64::NEG_INFINITY, num_tokens);
    let mut log_to: SmallVec<[f64; 64]> = SmallVec::from_elem(f64::NEG_INFINITY, num_tokens);
    if let Some(s) = log_from.get_mut(src_local) {
        *s = 0.0;
    }
    if let Some(d) = log_to.get_mut(dst_local) {
        *d = 0.0;
    }
    let mut log_edges: SmallVec<[(usize, usize, usize, f64); 128]> =
        SmallVec::with_capacity(dir_edges.len());
    for &(midx, u, v, rate) in &dir_edges {
        let lr = rate.ln();
        if lr.is_finite() {
            log_edges.push((midx, u, v, lr));
        }
    }

    for pass in 0..num_tokens {
        let mut changed = false;
        for &(_, u, v, lr) in &log_edges {
            let lu = log_from.get(u).copied().unwrap_or(f64::NEG_INFINITY);
            if lu.is_finite() {
                let cand = lu + lr;
                if let Some(lv) = log_from.get_mut(v)
                    && cand > *lv + 1e-12
                {
                    *lv = cand;
                    changed = true;
                }
            }
            let rv = log_to.get(v).copied().unwrap_or(f64::NEG_INFINITY);
            if rv.is_finite() {
                let cand = rv + lr;
                if let Some(ru) = log_to.get_mut(u)
                    && cand > *ru + 1e-12
                {
                    *ru = cand;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
        if pass.saturating_add(1) == num_tokens {
            // Positive-gain cycle detected in spot-rate graph: skip pruning for safety.
            return fallback;
        }
    }

    // Conservative `1e-4` safety margin prevents floating-point rounding from pruning any
    // marginally-active edge near the KKT boundary.
    let log_threshold = (lambda_lb * (1.0 - 1e-4)).ln();
    let mut keep: SmallVec<[bool; MAX_CANDIDATE_POOLS]> = SmallVec::from_elem(false, models.len());
    for &(midx, u, v, lr) in &log_edges {
        let lu = log_from.get(u).copied().unwrap_or(f64::NEG_INFINITY);
        let rv = log_to.get(v).copied().unwrap_or(f64::NEG_INFINITY);
        let path_log = lu + lr + rv;
        if path_log.is_finite()
            && path_log >= log_threshold
            && let Some(slot) = keep.get_mut(midx)
        {
            *slot = true;
        }
    }

    // Recompute exact max pruned path rate ONLY over models actually pruned.
    let mut max_pruned_rate = 0.0_f64;
    for &(midx, u, v, lr) in &log_edges {
        if !keep.get(midx).copied().unwrap_or(false) {
            let lu = log_from.get(u).copied().unwrap_or(f64::NEG_INFINITY);
            let rv = log_to.get(v).copied().unwrap_or(f64::NEG_INFINITY);
            let path_log = lu + lr + rv;
            if path_log.is_finite() {
                let r = path_log.exp();
                if r.is_finite() && r > max_pruned_rate {
                    max_pruned_rate = r;
                }
            }
        }
    }

    let kept_count = keep.iter().filter(|&&b| b).count();
    if kept_count == 0 || kept_count == models.len() {
        return KktPruneSummary {
            active_len: models.len(),
            lambda_direct_lb: lambda_lb,
            direct_1d_out: direct_out,
            max_pruned_path_rate: 0.0,
        };
    }

    // Stable in-place partition (preserving canonical order of kept models in `0..kept_count`
    // and pruned models in `kept_count..`, with ZERO clones!).
    let mut write_idx = 0usize;
    for read_idx in 0..models.len() {
        if keep.get(read_idx).copied().unwrap_or(false) {
            if read_idx > write_idx
                && let Some(sub) = models.get_mut(write_idx..=read_idx)
            {
                sub.rotate_right(1);
            }
            write_idx = write_idx.saturating_add(1);
        }
    }

    KktPruneSummary {
        active_len: write_idx,
        lambda_direct_lb: lambda_lb,
        direct_1d_out: direct_out,
        max_pruned_path_rate: max_pruned_rate,
    }
}

/// Verifies the KKT optimality certificate on the pruned solution: no pruned edge's upper-bound
/// spot-rate path `max_from_src * spot * max_to_dst` may beat the proven direct-edge KKT lower
/// bound `lambda_direct_lb` OR any active interior direct edge's right-hand marginal rate.
/// If violated, the caller restores unpruned models and re-solves full Clarabel.
fn verify_kkt_pruning_certificate(
    active_models: &[ConicPoolModel],
    sol_x: &[f64],
    token_scales: &[f64],
    src_local: usize,
    dst_local: usize,
    max_pruned_path_rate: f64,
    lambda_direct_lb: f64,
) -> bool {
    if max_pruned_path_rate <= 0.0 {
        return true;
    }
    if max_pruned_path_rate >= lambda_direct_lb * (1.0 - 1e-6) {
        return false;
    }
    let s_src = token_scales
        .get(src_local)
        .copied()
        .unwrap_or(1.0)
        .max(1e-18);
    let (components, _) =
        extract_kkt_components(active_models, token_scales.len(), src_local, dst_local);
    for comp in &components {
        match comp {
            KktComponent::Direct { edge, .. } => {
                let x_native = sol_x.get(edge.col_in).copied().unwrap_or(0.0).max(0.0) * s_src;
                if x_native > s_src * 1e-6 {
                    let m = edge.marginal_at(x_native);
                    if m.is_finite() && m > 0.0 && max_pruned_path_rate >= m * (1.0 - 1e-6) {
                        return false;
                    }
                }
            }
            KktComponent::Star(star) => {
                let mut x_star = 0.0_f64;
                for e in &star.in_edges {
                    x_star = sol_x
                        .get(e.col_in)
                        .copied()
                        .unwrap_or(0.0)
                        .max(0.0)
                        .mul_add(s_src, x_star);
                }
                if x_star > s_src * 1e-6
                    && let Some((_, mu_in, mu_out)) = star.eval_out(x_star)
                {
                    let m = mu_in * mu_out;
                    if m.is_finite() && m > 0.0 && max_pruned_path_rate >= m * (1.0 - 1e-6) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Relative Lagrangian duality-gap tolerance (`1e-5` = `0.1 bps`, matching coupled FW's own
/// `1e-5` stopping criterion) for certifying Stage-2 fast KKT/FW global optimality over the
/// entire `subgraph.pools` network before invoking Clarabel.
const FAST_DUALITY_GAP_TOL: f64 = 1e-5;

/// Exact concave analytical model of one pool in `subgraph.pools` for O(|M|) Lagrangian Weak
/// Duality certification (`P* <= nu[src] * D + sum_i arb_i(nu)`).
#[derive(Clone, Copy, Debug)]
enum DualPoolKind {
    ConstantProduct {
        r0: f64,
        r1: f64,
        cap_out0: f64,
        cap_out1: f64,
        gamma0: f64,
        gamma1: f64,
        /// Extra per-swap floored-fee slack in output units (`0.0` for `UniV2`, `1.0 * r_out / r_in` for Solidly).
        floor_fee_slack_01: f64,
        floor_fee_slack_10: f64,
    },
    Weighted2 {
        r0: f64,
        r1: f64,
        w0: f64,
        w1: f64,
        gamma: f64,
    },
    Clmm {
        sqrt_p: f64,
        cur_tick: i32,
        liq: u128,
        gamma01: f64,
        gamma10: f64,
        tag: PoolKindTag,
        row: usize,
    },
    AeroStable {
        x0: f64,
        y0: f64,
        dec0: f64,
        dec1: f64,
        gamma: f64,
        k: f64,
    },
    Curve2CoinInactive {
        spot_01: f64,
        spot_10: f64,
    },
    Erc4626 {
        rate_01: f64,
        max_in_01: f64,
        rate_10: f64,
        max_in_10: f64,
    },
}

#[derive(Clone, Copy, Debug)]
struct DualPoolModel {
    pid: PoolId,
    l0: usize,
    l1: usize,
    t0: TokenId,
    t1: TokenId,
    kind: DualPoolKind,
}

#[inline]
fn solidly_stable_slope(x: f64, y: f64) -> f64 {
    let x2 = x * x;
    let y2 = y * y;
    let num = y * (3.0_f64.mul_add(x2, y2));
    let den = x * (3.0_f64.mul_add(y2, x2));
    if den > 0.0 && num.is_finite() && den.is_finite() {
        num / den
    } else {
        0.0
    }
}

/// Solves `u^3 * v + v^3 * u = k` for `u > 0` given `v > 0` via quadratically convergent Newton.
fn solve_solidly_stable_partner(v: f64, k: f64) -> Option<f64> {
    if !v.is_finite() || v <= 0.0 || !k.is_finite() || k <= 0.0 {
        return None;
    }
    let mut u = (k / v).cbrt().max(1e-18);
    let v2 = v * v;
    for _ in 0..10u8 {
        let u2 = u * u;
        let f = (u * v).mul_add(u2 + v2, -k);
        let df = v * 3.0_f64.mul_add(u2, v2);
        if !df.is_finite() || df <= 0.0 {
            return None;
        }
        let step = f / df;
        u = (u - step).max(1e-18);
        if f.abs() <= k * 1e-12 {
            break;
        }
    }
    let resid = (u * v).mul_add(u.mul_add(u, v2), -k).abs();
    (u.is_finite() && u > 0.0 && resid <= k * 1e-9).then_some(u)
}

const fn clmm_add_liq_delta(liq: u128, delta: i128) -> Option<u128> {
    if delta >= 0 {
        liq.checked_add(delta.unsigned_abs())
    } else {
        liq.checked_sub(delta.unsigned_abs())
    }
}

fn clmm_page_for_tag(
    snapshot: &PoolSnapshot,
    tag: PoolKindTag,
    row: usize,
) -> Option<(&[i32], &[i128])> {
    let clmm = match tag {
        PoolKindTag::UniV3 => &snapshot.uni_v3,
        PoolKindTag::AeroCl => &snapshot.aero_cl,
        PoolKindTag::UniV4 => &snapshot.uni_v4.clmm,
        _ => return None,
    };
    let range = *clmm.tick_page_range.get(row)?;
    clmm.ticks.page(range)
}

fn clmm_sqrt_p_f64(tick: i32) -> Option<f64> {
    let q96 = u128_to_f64(1u128 << 96);
    let sp = u256_to_f64(clmm_sqrt_ratio_at_tick(tick).ok()?) / q96;
    (sp.is_finite() && sp > 0.0).then_some(sp)
}

/// Walks CLMM initialized ticks for `flow_in` in `dir` to compute exact post-swap marginal rate.
#[expect(
    clippy::too_many_arguments,
    reason = "borrows unpacked CLMM state fields without allocating a temporary descriptor"
)]
fn clmm_post_marginal(
    snapshot: &PoolSnapshot,
    sqrt_p_init: f64,
    cur_tick: i32,
    liq_init: u128,
    gamma: f64,
    tag: PoolKindTag,
    row: usize,
    dir: PoolSwapDirection,
    flow_in: f64,
) -> Option<f64> {
    if !sqrt_p_init.is_finite() || sqrt_p_init <= 0.0 || !gamma.is_finite() || gamma <= 0.0 {
        return None;
    }
    let p = sqrt_p_init * sqrt_p_init;
    if flow_in <= 0.0 {
        let rate = match dir {
            PoolSwapDirection::ZeroForOne => gamma * p,
            PoolSwapDirection::OneForZero => gamma / p,
        };
        return (rate.is_finite() && rate > 0.0).then_some(rate);
    }
    let (ticks, liq_net) = clmm_page_for_tag(snapshot, tag, row)?;
    if ticks.is_empty() || ticks.len() != liq_net.len() {
        return None;
    }
    let pos = ticks.partition_point(|&t| t <= cur_tick);
    let mut sp = sqrt_p_init;
    let mut liq = liq_init;
    let mut rem_net = flow_in * gamma;
    let mut next_idx: Option<usize> = match dir {
        PoolSwapDirection::ZeroForOne => pos.checked_sub(1),
        PoolSwapDirection::OneForZero => (pos < ticks.len()).then_some(pos),
    };

    for _ in 0..=ticks.len() {
        if rem_net <= 0.0 {
            break;
        }
        let idx = next_idx?;
        let next_tick = *ticks.get(idx)?;
        let sp_next = clmm_sqrt_p_f64(next_tick)?;
        let l_f = u128_to_f64(liq);
        match dir {
            PoolSwapDirection::ZeroForOne => {
                if l_f > 0.0 && sp > sp_next {
                    let max_dx = l_f * ((1.0 / sp_next) - (1.0 / sp));
                    if rem_net <= max_dx {
                        let inv_sp_post = (1.0 / sp) + (rem_net / l_f);
                        let sp_post = 1.0 / inv_sp_post;
                        let rate = gamma * sp_post * sp_post;
                        return (rate.is_finite() && rate > 0.0).then_some(rate);
                    }
                    rem_net -= max_dx;
                }
                sp = sp.min(sp_next);
                let delta = (*liq_net.get(idx)?).checked_neg()?;
                liq = clmm_add_liq_delta(liq, delta)?;
                next_idx = idx.checked_sub(1);
            }
            PoolSwapDirection::OneForZero => {
                if l_f > 0.0 && sp_next > sp {
                    let max_dx = l_f * (sp_next - sp);
                    if rem_net <= max_dx {
                        let sp_post = sp + (rem_net / l_f);
                        let rate = gamma / (sp_post * sp_post);
                        return (rate.is_finite() && rate > 0.0).then_some(rate);
                    }
                    rem_net -= max_dx;
                }
                sp = sp.max(sp_next);
                let delta = *liq_net.get(idx)?;
                liq = clmm_add_liq_delta(liq, delta)?;
                let n = idx.saturating_add(1);
                next_idx = (n < ticks.len()).then_some(n);
            }
        }
    }
    if rem_net > 0.0 {
        return None;
    }
    let rate = match dir {
        PoolSwapDirection::ZeroForOne => gamma * sp * sp,
        PoolSwapDirection::OneForZero => gamma / (sp * sp),
    };
    (rate.is_finite() && rate > 0.0).then_some(rate)
}

/// Exact CLMM arbitrage profit `max_{dx >= 0} (nu_out_eff * dy(dx) - nu_in * dx)` over hydrated
/// initialized ticks (O(1) = `0.0` whenever spot rate `<= nu_in / nu_out_eff`).
#[expect(
    clippy::too_many_arguments,
    reason = "exact hydrated CLMM tick-walk arbitrage upper bound"
)]
fn clmm_arb_upper_bound(
    snapshot: &PoolSnapshot,
    sqrt_p_init: f64,
    cur_tick: i32,
    liq_init: u128,
    gamma: f64,
    tag: PoolKindTag,
    row: usize,
    dir: PoolSwapDirection,
    nu_in: f64,
    nu_out_eff: f64,
) -> Option<f64> {
    if !sqrt_p_init.is_finite()
        || sqrt_p_init <= 0.0
        || !gamma.is_finite()
        || gamma <= 0.0
        || !nu_in.is_finite()
        || nu_in <= 0.0
        || !nu_out_eff.is_finite()
        || nu_out_eff <= 0.0
    {
        return None;
    }
    let p = sqrt_p_init * sqrt_p_init;
    let spot = match dir {
        PoolSwapDirection::ZeroForOne => gamma * p,
        PoolSwapDirection::OneForZero => gamma / p,
    };
    if nu_out_eff * spot <= nu_in {
        return Some(0.0);
    }
    let (ticks, liq_net) = clmm_page_for_tag(snapshot, tag, row)?;
    if ticks.is_empty() || ticks.len() != liq_net.len() {
        return None;
    }
    let sp_target = match dir {
        PoolSwapDirection::ZeroForOne => (nu_in / (nu_out_eff * gamma)).sqrt(),
        PoolSwapDirection::OneForZero => ((nu_out_eff * gamma) / nu_in).sqrt(),
    };
    if !sp_target.is_finite() || sp_target <= 0.0 {
        return None;
    }
    let pos = ticks.partition_point(|&t| t <= cur_tick);
    let mut sp = sqrt_p_init;
    let mut liq = liq_init;
    let mut sum_in = 0.0_f64;
    let mut sum_out = 0.0_f64;
    let mut next_idx: Option<usize> = match dir {
        PoolSwapDirection::ZeroForOne => pos.checked_sub(1),
        PoolSwapDirection::OneForZero => (pos < ticks.len()).then_some(pos),
    };

    let mut reached_target = false;
    while let Some(idx) = next_idx {
        let next_tick = *ticks.get(idx)?;
        let sp_tick = clmm_sqrt_p_f64(next_tick)?;
        let l_f = u128_to_f64(liq);
        match dir {
            PoolSwapDirection::ZeroForOne => {
                let sp_end = sp_tick.max(sp_target);
                if l_f > 0.0 && sp > sp_end {
                    let dx = (l_f / gamma) * ((1.0 / sp_end) - (1.0 / sp));
                    let dy = l_f * (sp - sp_end);
                    sum_in += dx;
                    sum_out += dy;
                }
                if sp_target >= sp_tick {
                    reached_target = true;
                    break;
                }
                sp = sp.min(sp_tick);
                let delta = (*liq_net.get(idx)?).checked_neg()?;
                liq = clmm_add_liq_delta(liq, delta)?;
                next_idx = idx.checked_sub(1);
            }
            PoolSwapDirection::OneForZero => {
                let sp_end = sp_tick.min(sp_target);
                if l_f > 0.0 && sp_end > sp {
                    let dx = (l_f / gamma) * (sp_end - sp);
                    let dy = l_f * ((1.0 / sp) - (1.0 / sp_end));
                    sum_in += dx;
                    sum_out += dy;
                }
                if sp_target <= sp_tick {
                    reached_target = true;
                    break;
                }
                sp = sp.max(sp_tick);
                let delta = *liq_net.get(idx)?;
                liq = clmm_add_liq_delta(liq, delta)?;
                let n = idx.saturating_add(1);
                next_idx = (n < ticks.len()).then_some(n);
            }
        }
    }
    if !reached_target && liq > 0 {
        return None;
    }
    let profit = nu_out_eff.mul_add(sum_out, -(nu_in * sum_in));
    (profit.is_finite()).then(|| profit.max(0.0))
}

impl DualPoolModel {
    #[expect(
        clippy::too_many_lines,
        reason = "fail-closed analytical dual model extraction across all 14 PoolKindTags"
    )]
    fn build(
        view: SnapshotView<'_>,
        pid: PoolId,
        local_tokens: &mut SmallVec<[TokenId; 64]>,
    ) -> Option<Self> {
        let snapshot = view.snapshot();
        let loc = snapshot.csr.locator(pid)?;
        if loc.flags.contains(PoolFlags::PAUSED) {
            return None;
        }
        let toks = snapshot.csr.tokens_for_pool(pid)?;
        if toks.len() != 2 {
            return None;
        }
        let (&t0, &t1) = (toks.first()?, toks.get(1)?);
        let l0 = intern_local_token(local_tokens, t0);
        let l1 = intern_local_token(local_tokens, t1);
        if local_tokens.len() > 64 {
            return None;
        }
        let row = usize::try_from(loc.row_index).ok()?;

        let kind = match loc.protocol_tag {
            PoolKindTag::UniV2 => {
                if snapshot.uni_v2.flavor_at(row) == Some(UniV2Flavor::FraxswapTwamm)
                    && view.uni_v2_twamm_offsets(pid, row) != (0, 0)
                {
                    return None;
                }
                let (res0, res1) = view.uni_v2_reserves(pid, row)?;
                let fee01 = snapshot.uni_v2.fee_ppm_01_at(row)?;
                let fee10 = snapshot.uni_v2.fee_ppm_10_at(row)?;
                if res0 == 0 || res1 == 0 || fee01 >= 1_000_000 || fee10 >= 1_000_000 {
                    return None;
                }
                let r0 = u128_to_f64(res0);
                let r1 = u128_to_f64(res1);
                let gamma0 = f64::from(1_000_000u32.saturating_sub(fee01)) / 1_000_000.0;
                let gamma1 = f64::from(1_000_000u32.saturating_sub(fee10)) / 1_000_000.0;
                DualPoolKind::ConstantProduct {
                    r0,
                    r1,
                    cap_out0: r0,
                    cap_out1: r1,
                    gamma0,
                    gamma1,
                    floor_fee_slack_01: 0.0,
                    floor_fee_slack_10: 0.0,
                }
            }
            PoolKindTag::AeroV2 => {
                let curve_kind = *snapshot.aero_v2.curve_kind.get(row)?;
                let (res0, res1) = view.aero_v2_reserves(pid, row)?;
                let fee_ppm = snapshot.aero_v2.replay_fee_ppm(row)?;
                if res0.is_zero() || res1.is_zero() || fee_ppm >= 1_000_000 {
                    return None;
                }
                let r0 = u256_to_f64(res0);
                let r1 = u256_to_f64(res1);
                let gamma = f64::from(1_000_000u32.saturating_sub(fee_ppm)) / 1_000_000.0;
                match curve_kind {
                    SolidlyCurveKind::Volatile => DualPoolKind::ConstantProduct {
                        r0,
                        r1,
                        cap_out0: r0,
                        cap_out1: r1,
                        gamma0: gamma,
                        gamma1: gamma,
                        floor_fee_slack_01: r1 / r0,
                        floor_fee_slack_10: r0 / r1,
                    },
                    SolidlyCurveKind::Stable => {
                        let dec0 = u256_to_f64(snapshot.aero_v2.dec0_scale.get(row)?.to_u256());
                        let dec1 = u256_to_f64(snapshot.aero_v2.dec1_scale.get(row)?.to_u256());
                        if !dec0.is_finite() || dec0 <= 0.0 || !dec1.is_finite() || dec1 <= 0.0 {
                            return None;
                        }
                        let x0 = r0 / dec0;
                        let y0 = r1 / dec1;
                        if !x0.is_finite() || !y0.is_finite() || x0 < 1.0 || y0 < 1.0 {
                            return None;
                        }
                        let k = (x0 * y0) * x0.mul_add(x0, y0 * y0);
                        if !k.is_finite() || k <= 0.0 {
                            return None;
                        }
                        DualPoolKind::AeroStable {
                            x0,
                            y0,
                            dec0,
                            dec1,
                            gamma,
                            k,
                        }
                    }
                }
            }
            PoolKindTag::ShiftedCp => {
                if !matches!(
                    snapshot.shifted_cp.flavor.get(row),
                    Some(ShiftedFlavor::KyberDmm | ShiftedFlavor::BancorV3)
                ) {
                    return None;
                }
                let ([real0, real1], limits) = view.shifted_cp_reserves_and_limits(pid, row)?;
                let [cap0, cap1] = shifted_output_caps([real0, real1], limits);
                let eff0 = u256_to_f64(real0)
                    + u256_to_f64(snapshot.shifted_cp.virtual_r0.get(row)?.to_u256());
                let eff1 = u256_to_f64(real1)
                    + u256_to_f64(snapshot.shifted_cp.virtual_r1.get(row)?.to_u256());
                let fee01 = *snapshot.shifted_cp.fee_ppm_01.get(row)?;
                let fee10 = *snapshot.shifted_cp.fee_ppm_10.get(row)?;
                if eff0 <= 0.0 || eff1 <= 0.0 || fee01 >= 1_000_000 || fee10 >= 1_000_000 {
                    return None;
                }
                let gamma0 = f64::from(1_000_000u32.saturating_sub(fee01)) / 1_000_000.0;
                let gamma1 = f64::from(1_000_000u32.saturating_sub(fee10)) / 1_000_000.0;
                DualPoolKind::ConstantProduct {
                    r0: eff0,
                    r1: eff1,
                    cap_out0: cap0,
                    cap_out1: cap1,
                    gamma0,
                    gamma1,
                    floor_fee_slack_01: 0.0,
                    floor_fee_slack_10: 0.0,
                }
            }
            PoolKindTag::Balancer => {
                let amp = *snapshot.balancer.amplification.get(row)?;
                let flavor = snapshot.balancer.flavor_at(row)?;
                if flavor != BalancerFlavor::Weighted || amp != 0 {
                    return None;
                }
                let range = *snapshot.balancer.token_range.get(row)?;
                if range.len != 2 {
                    return None;
                }
                let start = usize::try_from(range.start).ok()?;
                let end = start.checked_add(2)?;
                let bals = view.multi_coin_balances(pid, PoolKindTag::Balancer, row)?;
                if bals.len() != 2 {
                    return None;
                }
                let ws = snapshot.balancer.weights_wad.get(start..end)?;
                let fee_wad = *snapshot.balancer.swap_fee_wad.get(row)?;
                if u128::from(fee_wad) >= WAD {
                    return None;
                }
                let r0 = u256_to_f64(*bals.first()?);
                let r1 = u256_to_f64(*bals.get(1)?);
                let w0_raw = u256_to_f64(ws.first()?.to_u256()) / u128_to_f64(WAD);
                let w1_raw = u256_to_f64(ws.get(1)?.to_u256()) / u128_to_f64(WAD);
                let w_sum = w0_raw + w1_raw;
                if r0 <= 0.0 || r1 <= 0.0 || w0_raw <= 0.0 || w1_raw <= 0.0 || w_sum <= 0.0 {
                    return None;
                }
                let gamma = 1.0 - (u64_to_f64(fee_wad) / u128_to_f64(WAD));
                if !gamma.is_finite() || gamma <= 0.0 {
                    return None;
                }
                DualPoolKind::Weighted2 {
                    r0,
                    r1,
                    w0: w0_raw / w_sum,
                    w1: w1_raw / w_sum,
                    gamma,
                }
            }
            PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4 => {
                let (fee01_ppm, fee10_ppm) = match loc.protocol_tag {
                    PoolKindTag::UniV3 => {
                        let c = &snapshot.uni_v3;
                        if c.flavor_at(row) != Some(ClmmFlavor::UniV3Q96) {
                            return None;
                        }
                        let f = c.replay_fee_ppm(row)?;
                        (f, f)
                    }
                    PoolKindTag::AeroCl => {
                        let c = &snapshot.aero_cl;
                        if c.flavor_at(row) != Some(ClmmFlavor::UniV3Q96) {
                            return None;
                        }
                        let f = c.replay_fee_ppm(row)?;
                        (f, f)
                    }
                    PoolKindTag::UniV4 => {
                        if snapshot.uni_v4.hook_policy.get(row).copied()
                            != Some(HookPolicy::Hookless)
                        {
                            return None;
                        }
                        let c = &snapshot.uni_v4.clmm;
                        if c.flavor_at(row) != Some(ClmmFlavor::UniV3Q96) {
                            return None;
                        }
                        let lp = snapshot.uni_v4.live_lp_fee_ppm_at(row)?;
                        let p01 = snapshot
                            .uni_v4
                            .protocol_fee_01_ppm
                            .get(row)
                            .copied()
                            .unwrap_or(0);
                        let p10 = snapshot
                            .uni_v4
                            .protocol_fee_10_ppm
                            .get(row)
                            .copied()
                            .unwrap_or(0);
                        let f01 = p01.checked_add(lp)?.checked_sub(
                            u32::try_from(
                                u64::from(p01)
                                    .checked_mul(u64::from(lp))?
                                    .div_ceil(1_000_000),
                            )
                            .ok()?,
                        )?;
                        let f10 = p10.checked_add(lp)?.checked_sub(
                            u32::try_from(
                                u64::from(p10)
                                    .checked_mul(u64::from(lp))?
                                    .div_ceil(1_000_000),
                            )
                            .ok()?,
                        )?;
                        (f01, f10)
                    }
                    _ => return None,
                };
                if fee01_ppm >= 1_000_000 || fee10_ppm >= 1_000_000 {
                    return None;
                }
                let (sqrt_p_u, cur_tick, liq) = view.clmm_state(pid, loc.protocol_tag, row)?;
                if sqrt_p_u < MIN_SQRT_RATIO || sqrt_p_u > MAX_SQRT_RATIO {
                    return None;
                }
                let (ticks, liq_net) = clmm_page_for_tag(snapshot, loc.protocol_tag, row)?;
                if ticks.is_empty() || ticks.len() != liq_net.len() {
                    return None;
                }
                let q96 = u128_to_f64(1u128 << 96);
                let sqrt_p = u256_to_f64(sqrt_p_u) / q96;
                if !sqrt_p.is_finite() || sqrt_p <= 0.0 {
                    return None;
                }
                let gamma01 = f64::from(1_000_000u32.saturating_sub(fee01_ppm)) / 1_000_000.0;
                let gamma10 = f64::from(1_000_000u32.saturating_sub(fee10_ppm)) / 1_000_000.0;
                DualPoolKind::Clmm {
                    sqrt_p,
                    cur_tick,
                    liq,
                    gamma01,
                    gamma10,
                    tag: loc.protocol_tag,
                    row,
                }
            }
            PoolKindTag::CurveNg => {
                let flavor = snapshot.curve_ng.flavor_at(row)?;
                if !matches!(
                    flavor,
                    CurveStableFlavor::V1Plain | CurveStableFlavor::StableNg
                ) || snapshot.curve_ng.base_pool_id_at(row).is_some()
                {
                    return None;
                }
                let range = *snapshot.curve_ng.coin_range.get(row)?;
                if range.len != 2 {
                    return None;
                }
                let start = usize::try_from(range.start).ok()?;
                let end = start.checked_add(2)?;
                let bals = view.multi_coin_balances(pid, PoolKindTag::CurveNg, row)?;
                if bals.len() != 2 {
                    return None;
                }
                let rates = snapshot.curve_ng.stored_rates.get(start..end)?;
                let fee = *snapshot.curve_ng.fee.get(row)?;
                if fee >= CURVE_FEE_DENOM {
                    return None;
                }
                let wad_u = U256::from(WAD);
                let b0 = *bals.first()?;
                let b1 = *bals.get(1)?;
                let r0_u = rates.first()?.to_u256();
                let r1_u = rates.get(1)?.to_u256();
                if b0.is_zero() || b1.is_zero() || r0_u.is_zero() || r1_u.is_zero() {
                    return None;
                }
                let xp0 = mul_div_down(b0, r0_u, wad_u).ok()?;
                let xp1 = mul_div_down(b1, r1_u, wad_u).ok()?;
                if xp0.is_zero() || xp1.is_zero() {
                    return None;
                }
                let gamma =
                    u64_to_f64(CURVE_FEE_DENOM.saturating_sub(fee)) / u64_to_f64(CURVE_FEE_DENOM);
                let rate_ratio_01 = u256_to_f64(r0_u) / u256_to_f64(r1_u);
                let rate_ratio_10 = u256_to_f64(r1_u) / u256_to_f64(r0_u);
                let curve_slope_ub = |x_in: U256, x_out: U256| -> Option<f64> {
                    if x_in >= x_out {
                        return Some(1.0);
                    }
                    let amp = curve_ramped_a(
                        *snapshot.curve_ng.initial_a.get(row)?,
                        *snapshot.curve_ng.future_a.get(row)?,
                        *snapshot.curve_ng.initial_a_time.get(row)?,
                        *snapshot.curve_ng.future_a_time.get(row)?,
                        snapshot.header.timestamp,
                    );
                    let a_prec = snapshot.curve_ng.a_precision_at(row)?;
                    let d_est = compute_d_with_precision(&[x_in, x_out], amp, a_prec).ok()?;
                    if d_est.is_zero() {
                        return None;
                    }
                    let d_f = u256_to_f64(d_est.saturating_add(U256::from(2u64)));
                    let in_f = u256_to_f64(x_in);
                    let out_f = u256_to_f64(x_out);
                    let ann = u256_to_f64(amp) * 2.0;
                    let ap = u64_to_f64(a_prec);
                    let d_p = (d_f * d_f * d_f) / (4.0 * in_f * out_f);
                    let p_term = d_p * ap;
                    let m = (ann + p_term / in_f) / (ann + p_term / out_f);
                    (m.is_finite() && m > 0.0).then_some(m * (1.0 + 1e-9))
                };
                let m01 = curve_slope_ub(xp0, xp1)?;
                let m10 = curve_slope_ub(xp1, xp0)?;
                DualPoolKind::Curve2CoinInactive {
                    spot_01: gamma * rate_ratio_01 * m01,
                    spot_10: gamma * rate_ratio_10 * m10,
                }
            }
            PoolKindTag::Erc4626 => {
                let mode = snapshot.erc4626.mode_at(row)?;
                if !matches!(
                    mode,
                    WrapperMode::Standard4626
                        | WrapperMode::OneWayMintOnly
                        | WrapperMode::LinearRate
                ) {
                    return None;
                }
                let pause = snapshot
                    .erc4626
                    .pause_state
                    .get(row)
                    .copied()
                    .unwrap_or(VaultPauseState::Active);
                let asset = *snapshot.erc4626.asset_token.get(row)?;
                let share = *snapshot.erc4626.share_token.get(row)?;
                let (assets_u, supply_u, max_dep_u, max_red_u) = view.erc4626_amounts(pid, row)?;
                if assets_u.is_zero() != supply_u.is_zero() {
                    return None;
                }
                let total_assets = u256_to_f64(assets_u);
                let total_supply = u256_to_f64(supply_u);
                let max_dep = u256_to_f64(max_dep_u);
                let max_red = u256_to_f64(max_red_u);
                let entry_bps = *snapshot.erc4626.entry_fee_bps.get(row)?;
                let exit_bps = *snapshot.erc4626.exit_fee_bps.get(row)?;
                if u32::from(entry_bps) >= 10_000 || u32::from(exit_bps) >= 10_000 {
                    return None;
                }
                let dep_rate = if matches!(
                    pause,
                    VaultPauseState::DepositsPaused | VaultPauseState::FullyPaused
                ) || max_dep <= 0.0
                {
                    0.0
                } else {
                    let raw = if total_assets > 0.0 && total_supply > 0.0 {
                        total_supply / total_assets
                    } else {
                        1.0
                    };
                    raw * (f64::from(10_000u32.saturating_sub(u32::from(entry_bps))) / 10_000.0)
                };
                let red_rate = if mode == WrapperMode::OneWayMintOnly
                    || matches!(
                        pause,
                        VaultPauseState::RedemptionsPaused | VaultPauseState::FullyPaused
                    )
                    || max_red <= 0.0
                    || total_supply <= 0.0
                {
                    0.0
                } else {
                    if mode != WrapperMode::LinearRate && assets_u != supply_u {
                        return None;
                    }
                    (total_assets / total_supply)
                        * (f64::from(10_000u32.saturating_sub(u32::from(exit_bps))) / 10_000.0)
                };
                let (rate_01, max_in_01, rate_10, max_in_10) = if t0 == asset && t1 == share {
                    (dep_rate, max_dep, red_rate, max_red)
                } else if t0 == share && t1 == asset {
                    (red_rate, max_red, dep_rate, max_dep)
                } else {
                    return None;
                };
                DualPoolKind::Erc4626 {
                    rate_01,
                    max_in_01,
                    rate_10,
                    max_in_10,
                }
            }
            PoolKindTag::Pendle
            | PoolKindTag::CurveCrypto
            | PoolKindTag::GyroElliptic
            | PoolKindTag::DiscreteBin
            | PoolKindTag::ProactivePmm => return None,
        };

        Some(Self {
            pid,
            l0,
            l1,
            t0,
            t1,
            kind,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "closed dispatch over DualPoolKind post-flow marginal rates"
    )]
    fn marginal_rate(
        &self,
        snapshot: &PoolSnapshot,
        dir: PoolSwapDirection,
        flow_in: f64,
    ) -> Option<f64> {
        let x = flow_in.max(0.0);
        match self.kind {
            DualPoolKind::ConstantProduct {
                r0,
                r1,
                cap_out0,
                cap_out1,
                gamma0,
                gamma1,
                ..
            } => {
                let (ri, ro, g, cap) = match dir {
                    PoolSwapDirection::ZeroForOne => (r0, r1, gamma0, cap_out1),
                    PoolSwapDirection::OneForZero => (r1, r0, gamma1, cap_out0),
                };
                if cap <= 0.0 || ri <= 0.0 || ro <= 0.0 {
                    return Some(0.0);
                }
                let denom = g.mul_add(x, ri);
                let out = (g * x * ro) / denom;
                if out >= cap {
                    return Some(0.0);
                }
                let rate = (g * ri * ro) / (denom * denom);
                (rate.is_finite() && rate >= 0.0).then_some(rate)
            }
            DualPoolKind::Weighted2 {
                r0,
                r1,
                w0,
                w1,
                gamma,
            } => {
                let (ri, ro, wi, wo) = match dir {
                    PoolSwapDirection::ZeroForOne => (r0, r1, w0, w1),
                    PoolSwapDirection::OneForZero => (r1, r0, w1, w0),
                };
                let spot = (gamma * ro * wi) / (ri * wo);
                if x <= 0.0 {
                    return (spot.is_finite() && spot > 0.0).then_some(spot);
                }
                let denom = gamma.mul_add(x, ri);
                let rate = spot * (ri / denom).powf((wi / wo) + 1.0);
                (rate.is_finite() && rate >= 0.0).then_some(rate)
            }
            DualPoolKind::Clmm {
                sqrt_p,
                cur_tick,
                liq,
                gamma01,
                gamma10,
                tag,
                row,
            } => {
                let gamma = match dir {
                    PoolSwapDirection::ZeroForOne => gamma01,
                    PoolSwapDirection::OneForZero => gamma10,
                };
                clmm_post_marginal(snapshot, sqrt_p, cur_tick, liq, gamma, tag, row, dir, x)
            }
            DualPoolKind::AeroStable {
                x0,
                y0,
                dec0,
                dec1,
                gamma,
                k,
            } => {
                let (u0, v0, dec_in, dec_out) = match dir {
                    PoolSwapDirection::ZeroForOne => (x0, y0, dec0, dec1),
                    PoolSwapDirection::OneForZero => (y0, x0, dec1, dec0),
                };
                let (u, v) = if x <= 0.0 {
                    (u0, v0)
                } else {
                    let u_new = u0 + (gamma * x) / dec_in;
                    let v_new = solve_solidly_stable_partner(u_new, k)?;
                    (u_new, v_new)
                };
                let m = solidly_stable_slope(u, v);
                let rate = gamma * (dec_out / dec_in) * m;
                (rate.is_finite() && rate >= 0.0).then_some(rate)
            }
            DualPoolKind::Curve2CoinInactive { spot_01, spot_10 } => {
                if x > 0.0 {
                    return None;
                }
                let rate = match dir {
                    PoolSwapDirection::ZeroForOne => spot_01,
                    PoolSwapDirection::OneForZero => spot_10,
                };
                (rate.is_finite() && rate >= 0.0).then_some(rate)
            }
            DualPoolKind::Erc4626 {
                rate_01,
                max_in_01,
                rate_10,
                max_in_10,
            } => {
                let (r, cap) = match dir {
                    PoolSwapDirection::ZeroForOne => (rate_01, max_in_01),
                    PoolSwapDirection::OneForZero => (rate_10, max_in_10),
                };
                if x >= cap { Some(0.0) } else { Some(r) }
            }
        }
    }

    /// Exact weak-duality arbitrage profit upper bound `max (nu_out_eff * y - nu_in * x)` across
    /// BOTH directions `(0 -> 1)` and `(1 -> 0)` of this pool.
    #[expect(
        clippy::too_many_lines,
        reason = "closed dispatch over DualPoolKind weak-duality arbitrage upper bounds"
    )]
    fn arb_upper_bound(
        &self,
        snapshot: &PoolSnapshot,
        nu0: f64,
        nu1: f64,
        k0_out: f64,
        k1_out: f64,
    ) -> Option<f64> {
        let nu1_eff = nu1 * k1_out;
        let nu0_eff = nu0 * k0_out;
        if !nu0.is_finite()
            || !nu1.is_finite()
            || !nu0_eff.is_finite()
            || !nu1_eff.is_finite()
            || nu0 <= 0.0
            || nu1 <= 0.0
        {
            return None;
        }
        match self.kind {
            DualPoolKind::ConstantProduct {
                r0,
                r1,
                cap_out0,
                cap_out1,
                gamma0,
                gamma1,
                floor_fee_slack_01,
                floor_fee_slack_10,
            } => {
                let cp_dir = |ri: f64,
                              ro: f64,
                              cap: f64,
                              g: f64,
                              slack: f64,
                              n_in: f64,
                              n_out: f64|
                 -> Option<f64> {
                    if cap <= 0.0 || n_out * g * ro <= n_in * ri {
                        return Some(0.0);
                    }
                    let a = n_out * ro;
                    let b = (n_in * ri) / g;
                    let profit = if cap < ro {
                        let x_star = (((g * ri * ro * n_out) / n_in).sqrt() - ri) / g;
                        let y_star = (g * x_star * ro) / g.mul_add(x_star, ri);
                        if y_star <= cap {
                            let diff = a.sqrt() - b.sqrt();
                            diff * diff
                        } else {
                            let x_cap = (ri * cap) / (g * (ro - cap).max(1e-18));
                            n_out.mul_add(cap, -(n_in * x_cap)).max(0.0)
                        }
                    } else {
                        let diff = a.sqrt() - b.sqrt();
                        diff * diff
                    };
                    let with_slack = n_out.mul_add(slack, profit);
                    with_slack.is_finite().then_some(with_slack.max(0.0))
                };
                let p01 = cp_dir(r0, r1, cap_out1, gamma0, floor_fee_slack_01, nu0, nu1_eff)?;
                let p10 = cp_dir(r1, r0, cap_out0, gamma1, floor_fee_slack_10, nu1, nu0_eff)?;
                Some(p01.max(p10))
            }
            DualPoolKind::Weighted2 {
                r0,
                r1,
                w0,
                w1,
                gamma,
            } => {
                let w_dir =
                    |ri: f64, ro: f64, wi: f64, wo: f64, n_in: f64, n_out: f64| -> Option<f64> {
                        let spot = (gamma * ro * wi) / (ri * wo);
                        if n_out * spot <= n_in {
                            return Some(0.0);
                        }
                        let ratio = (n_out * spot) / n_in;
                        let x = (ri / gamma) * (ratio.powf(wo / (wi + wo)) - 1.0);
                        let denom = gamma.mul_add(x, ri);
                        let y = ro * (1.0 - (ri / denom).powf(wi / wo));
                        let profit = n_out.mul_add(y, -(n_in * x));
                        profit.is_finite().then_some(profit.max(0.0))
                    };
                let p01 = w_dir(r0, r1, w0, w1, nu0, nu1_eff)?;
                let p10 = w_dir(r1, r0, w1, w0, nu1, nu0_eff)?;
                Some(p01.max(p10))
            }
            DualPoolKind::Clmm {
                sqrt_p,
                cur_tick,
                liq,
                gamma01,
                gamma10,
                tag,
                row,
            } => {
                let p01 = clmm_arb_upper_bound(
                    snapshot,
                    sqrt_p,
                    cur_tick,
                    liq,
                    gamma01,
                    tag,
                    row,
                    PoolSwapDirection::ZeroForOne,
                    nu0,
                    nu1_eff,
                )?;
                let p10 = clmm_arb_upper_bound(
                    snapshot,
                    sqrt_p,
                    cur_tick,
                    liq,
                    gamma10,
                    tag,
                    row,
                    PoolSwapDirection::OneForZero,
                    nu1,
                    nu0_eff,
                )?;
                Some(p01.max(p10))
            }
            DualPoolKind::AeroStable {
                x0,
                y0,
                dec0,
                dec1,
                gamma,
                k,
            } => {
                let stable_dir = |u0: f64,
                                  v0: f64,
                                  dec_in: f64,
                                  dec_out: f64,
                                  n_in: f64,
                                  n_out: f64|
                 -> Option<f64> {
                    let m0 = solidly_stable_slope(u0, v0);
                    let scale = gamma * (dec_out / dec_in);
                    let spot = scale * m0;
                    if n_out * spot <= n_in {
                        return Some(0.0);
                    }
                    let m_target = n_in / (n_out * scale);
                    if !m_target.is_finite() || m_target <= 0.0 {
                        return None;
                    }
                    let mut lo = 1e-12_f64.min(v0 * 1e-6);
                    let mut hi = v0;
                    for _ in 0..44u8 {
                        let mid = f64::midpoint(lo, hi);
                        let u_mid = solve_solidly_stable_partner(mid, k)?;
                        let m_mid = solidly_stable_slope(u_mid, mid);
                        if m_mid < m_target {
                            lo = mid;
                        } else {
                            hi = mid;
                        }
                        if (hi - lo) <= hi * 1e-12 {
                            break;
                        }
                    }
                    let v_star = f64::midpoint(lo, hi);
                    let u_star = solve_solidly_stable_partner(v_star, k)?;
                    let dx = ((u_star - u0).max(0.0) / gamma) * dec_in;
                    let dy = (v0 - v_star).max(0.0) * dec_out;
                    let profit = n_out.mul_add(spot, n_out.mul_add(dy, -(n_in * dx)).max(0.0));
                    profit.is_finite().then_some(profit)
                };
                let p01 = stable_dir(x0, y0, dec0, dec1, nu0, nu1_eff)?;
                let p10 = stable_dir(y0, x0, dec1, dec0, nu1, nu0_eff)?;
                Some(p01.max(p10))
            }
            DualPoolKind::Curve2CoinInactive { spot_01, spot_10 } => {
                if nu1_eff * spot_01 <= nu0 && nu0_eff * spot_10 <= nu1 {
                    Some(0.0)
                } else {
                    None
                }
            }
            DualPoolKind::Erc4626 {
                rate_01,
                max_in_01,
                rate_10,
                max_in_10,
            } => {
                let p01 = if rate_01 > 0.0 && nu1_eff * rate_01 > nu0 {
                    nu1_eff.mul_add(rate_01, -nu0) * max_in_01
                } else {
                    0.0
                };
                let p10 = if rate_10 > 0.0 && nu0_eff * rate_10 > nu1 {
                    nu0_eff.mul_add(rate_10, -nu1) * max_in_10
                } else {
                    0.0
                };
                let p = p01.max(p10);
                p.is_finite().then_some(p)
            }
        }
    }
}

/// Exact Lagrangian Weak-Duality optimality gate certifying that `fast` (produced by Stage-2
/// fast KKT / coupled Frank-Wolfe) is within [`FAST_DUALITY_GAP_TOL`] (`1e-5` = `0.1 bps`) of
/// the global continuous multi-hop optimum across the ENTIRE `subgraph.pools` network under
/// `HopInput::Guaranteed` (`max_slippage_bps`), BEFORE building Clarabel conic models or
/// invoking Clarabel IPM / Dual Decomposition.
///
/// Fails closed (`false`) whenever:
/// - any pool in `subgraph.pools` is unsupported, paused, cyclic, or multi-coin (> 2 tokens);
/// - the candidate subgraph has `> 64` local tokens;
/// - a positive-gain arbitrage cycle exists in the post-flow marginal graph;
/// - `fast` fails exact Stage-4 `U256` replay or uses any pool bidirectionally; or
/// - the certified Lagrangian upper bound `D(nu) = nu[src] * amount_in + sum_i arb_i(nu)`
///   exceeds `primal_out * (1 + FAST_DUALITY_GAP_TOL)`.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "self-contained weak-duality certificate keeping token interning, active flow extraction, Bellman-Ford duals, and per-pool arbitrage bounds local"
)]
pub(crate) fn certify_fast_split_duality_gap<'s>(
    view: SnapshotView<'s>,
    subgraph: &CandidateSubgraph,
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    fast: &ContinuousSplitCandidate,
    known_single_out: Option<U256>,
    chain: Chain,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> bool {
    let snapshot = view.snapshot();
    if subgraph.pools.is_empty()
        || amount_in.is_zero()
        || fast.paths.is_empty()
        || fast.paths.len() != fast.weights.len()
    {
        return false;
    }
    let amount_in_f64 = u256_to_f64(amount_in);
    if !amount_in_f64.is_finite() || amount_in_f64 <= 0.0 {
        return false;
    }

    // 1-2. Single-pass local token interning + fail-closed exact analytical dual models for EVERY
    //      pool in `subgraph.pools` (ZERO U256 AMM quotes, ZERO heap allocations).
    let mut local_tokens: SmallVec<[TokenId; 64]> = SmallVec::new();
    let src_local = intern_local_token(&mut local_tokens, subgraph.src);
    let dst_local = intern_local_token(&mut local_tokens, subgraph.dst);
    let mut dual_models: SmallVec<[DualPoolModel; MAX_CANDIDATE_POOLS]> =
        SmallVec::with_capacity(subgraph.pools.len());
    for &pid in &subgraph.pools {
        let Some(model) = DualPoolModel::build(view, pid, &mut local_tokens) else {
            return false;
        };
        dual_models.push(model);
    }
    let num_tokens = local_tokens.len();

    // 3. Extract active top-`max_splits` legs of `fast` (matching Stage-3 truncation verbatim) and
    //    compute exact Stage-4 `U256` primal output + per-pool directed input flows.
    let max_splits_us = usize::from(max_splits.clamp(1, 6));
    let mut active: SmallVec<[(&CandidatePath, u64); 8]> = fast
        .paths
        .iter()
        .zip(fast.weights.iter())
        .filter(|(_, w)| **w > 0)
        .map(|(p, &w)| (p, w))
        .collect();
    active.sort_by_key(|entry| core::cmp::Reverse(entry.1));
    active.truncate(max_splits_us);
    if active.is_empty() {
        return false;
    }

    let mut flow_01: SmallVec<[f64; MAX_CANDIDATE_POOLS]> =
        SmallVec::from_elem(0.0, dual_models.len());
    let mut flow_10: SmallVec<[f64; MAX_CANDIDATE_POOLS]> =
        SmallVec::from_elem(0.0, dual_models.len());

    let primal_out = if let [(only_path, _)] = active.as_slice()
        && only_path.hops.len() == 1
        && let Some(u_out) = known_single_out
    {
        if u_out.is_zero() {
            return false;
        }
        let Some(&hop) = only_path.hops.first() else {
            return false;
        };
        let Some(m_idx) = dual_models.iter().position(|m| m.pid == hop.pool_id) else {
            return false;
        };
        let Some(m) = dual_models.get(m_idx) else {
            return false;
        };
        if hop.token_in == m.t0 && hop.token_out == m.t1 {
            if let Some(slot) = flow_01.get_mut(m_idx) {
                *slot = amount_in_f64;
            }
        } else if hop.token_in == m.t1 && hop.token_out == m.t0 {
            if let Some(slot) = flow_10.get_mut(m_idx) {
                *slot = amount_in_f64;
            }
        } else {
            return false;
        }
        u256_to_f64(u_out)
    } else {
        let path_refs: SmallVec<[&CandidatePath; 8]> = active.iter().map(|&(p, _)| p).collect();
        let weights: SmallVec<[u64; 8]> = active.iter().map(|&(_, w)| w).collect();
        let Ok(replay) = replay_weighted_split_at_guaranteed_inputs_with_cache(
            view,
            chain,
            &path_refs,
            &weights,
            amount_in,
            max_slippage_bps,
            hop_cache,
        ) else {
            return false;
        };
        if replay.total_amount_out.is_zero() {
            return false;
        }
        let mut leg_iter = replay.legs.iter();
        for &path in &path_refs {
            for &hop in &path.hops {
                let Some(leg) = leg_iter.next() else {
                    return false;
                };
                if leg.pool_id != hop.pool_id {
                    return false;
                }
                let Some(m_idx) = dual_models.iter().position(|m| m.pid == hop.pool_id) else {
                    return false;
                };
                let Some(m) = dual_models.get(m_idx) else {
                    return false;
                };
                let amt_f = u256_to_f64(leg.amount_in);
                if !amt_f.is_finite() || amt_f < 0.0 {
                    return false;
                }
                if hop.token_in == m.t0 && hop.token_out == m.t1 {
                    if let Some(slot) = flow_01.get_mut(m_idx) {
                        *slot += amt_f;
                    }
                } else if hop.token_in == m.t1 && hop.token_out == m.t0 {
                    if let Some(slot) = flow_10.get_mut(m_idx) {
                        *slot += amt_f;
                    }
                } else {
                    return false;
                }
            }
        }
        if leg_iter.next().is_some() {
            return false;
        }
        u256_to_f64(replay.total_amount_out)
    };

    if !primal_out.is_finite() || primal_out <= 0.0 {
        return false;
    }

    // Fail closed if `fast` routed bidirectionally through the same pool.
    for (f01, f10) in flow_01.iter().zip(flow_10.iter()) {
        if *f01 > 0.0 && *f10 > 0.0 {
            return false;
        }
    }

    let keep_bps = 10_000u32.saturating_sub(u32::from(max_slippage_bps.min(10_000)));
    let inter_hop_keep = f64::from(keep_bps) / 10_000.0;
    if inter_hop_keep <= 0.0 || !inter_hop_keep.is_finite() {
        return false;
    }
    let k_out = |tok: usize| -> f64 {
        if tok == dst_local {
            1.0
        } else {
            inter_hop_keep
        }
    };

    // 4. Construct optimal dual prices `nu[t]` (`nu[dst] = 1.0`) via multiplicative Bellman-Ford
    //    on post-flow effective marginal rates `k_out(v) * m_e(flow_e)` (ZERO `ln`/`exp` calls).
    let mut eff_edges: SmallVec<[(usize, usize, f64); 128]> =
        SmallVec::with_capacity(dual_models.len().saturating_mul(2));
    for (idx, m) in dual_models.iter().enumerate() {
        let f01 = flow_01.get(idx).copied().unwrap_or(0.0);
        let f10 = flow_10.get(idx).copied().unwrap_or(0.0);
        if f10 <= 0.0 {
            let Some(rate) = m.marginal_rate(snapshot, PoolSwapDirection::ZeroForOne, f01) else {
                return false;
            };
            let eff = rate * k_out(m.l1);
            if eff > 0.0 && eff.is_finite() {
                eff_edges.push((m.l0, m.l1, eff));
            }
        }
        if f01 <= 0.0 {
            let Some(rate) = m.marginal_rate(snapshot, PoolSwapDirection::OneForZero, f10) else {
                return false;
            };
            let eff = rate * k_out(m.l0);
            if eff > 0.0 && eff.is_finite() {
                eff_edges.push((m.l1, m.l0, eff));
            }
        }
    }

    let mut nu: SmallVec<[f64; 64]> = SmallVec::from_elem(0.0, num_tokens);
    if let Some(d) = nu.get_mut(dst_local) {
        *d = 1.0;
    }
    for pass in 0..num_tokens {
        let mut changed = false;
        for &(u, v, eff) in &eff_edges {
            let nv = nu.get(v).copied().unwrap_or(0.0);
            if nv > 0.0 {
                let cand = nv * eff;
                if !cand.is_finite() {
                    return false;
                }
                if let Some(nu_u) = nu.get_mut(u)
                    && cand > *nu_u * (1.0 + 1e-12)
                {
                    *nu_u = cand;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
        if pass.saturating_add(1) == num_tokens {
            return false;
        }
    }

    if nu.iter().any(|&v| !v.is_finite() || v <= 0.0) {
        return false;
    }

    // 5. Evaluate exact Lagrangian Weak-Duality upper bound over ALL pools in `subgraph.pools`:
    //    `P* <= D(nu) = nu[src] * amount_in + sum_{i in subgraph.pools} arb_i(nu)`.
    let Some(&nu_src) = nu.get(src_local) else {
        return false;
    };
    let mut dual_ub = nu_src * amount_in_f64;
    if !dual_ub.is_finite() {
        return false;
    }
    let allowed_ub = primal_out * (1.0 + FAST_DUALITY_GAP_TOL);
    for m in &dual_models {
        let (Some(&nu0), Some(&nu1)) = (nu.get(m.l0), nu.get(m.l1)) else {
            return false;
        };
        let Some(arb) = m.arb_upper_bound(snapshot, nu0, nu1, k_out(m.l0), k_out(m.l1)) else {
            return false;
        };
        dual_ub += arb;
        if !dual_ub.is_finite() || dual_ub > allowed_ub {
            return false;
        }
    }

    dual_ub <= allowed_ub
}

fn try_contract_token(
    models: &mut SmallVec<[ConicPoolModel; MAX_CANDIDATE_POOLS]>,
    mid_tok: usize,
) -> bool {
    let mut touch: SmallVec<[usize; 2]> = SmallVec::new();
    for (idx, m) in models.iter().enumerate() {
        if m.local_tokens.contains(&mid_tok) {
            touch.push(idx);
            if touch.len() > 2 {
                return false;
            }
        }
    }
    let [idx_a, idx_b] = touch.as_slice() else {
        return false;
    };
    let (Some(ma), Some(mb)) = (models.get(*idx_a), models.get(*idx_b)) else {
        return false;
    };
    let (Some(da), Some(db)) = (unconstrained_directed_cp(ma), unconstrained_directed_cp(mb))
    else {
        return false;
    };
    let (first_idx, second_idx, first, second) = if da.1 == mid_tok && db.0 == mid_tok {
        (*idx_a, *idx_b, da, db)
    } else if db.1 == mid_tok && da.0 == mid_tok {
        (*idx_b, *idx_a, db, da)
    } else {
        return false;
    };
    if first.0 == second.1 {
        return false;
    }
    let (lt_u, _, t_u, t_m1, r_in1, r_out1, gamma1) = first;
    let (_, lt_v, t_m2, t_v, r_in2, r_out2, gamma2) = second;
    let denom = gamma2.mul_add(r_out1, r_in2);
    if !denom.is_finite() || denom <= 0.0 {
        return false;
    }
    let r_in_eff = (r_in1 * r_in2) / denom;
    let r_out_eff = (gamma2 * r_out1 * r_out2) / denom;
    if !r_in_eff.is_finite() || r_in_eff <= 0.0 || !r_out_eff.is_finite() || r_out_eff <= 0.0 {
        return false;
    }

    let mut hops: SmallVec<[ContractedCpHop; 4]> = SmallVec::new();
    if let Some(m1) = models.get(first_idx) {
        push_model_cp_hops(m1, t_u, t_m1, r_in1, r_out1, gamma1, &mut hops);
    }
    if let Some(m2) = models.get(second_idx) {
        push_model_cp_hops(m2, t_m2, t_v, r_in2, r_out2, gamma2, &mut hops);
    }
    if hops.len() > 4 {
        return false;
    }

    let mut local_tokens = SmallVec::new();
    local_tokens.push(lt_u);
    local_tokens.push(lt_v);
    let mut token_ids = SmallVec::new();
    token_ids.push(t_u);
    token_ids.push(t_v);
    let composed = ConicPoolModel {
        pool_id: hops.first().map_or(PoolId(0), |h| h.pool_id),
        local_tokens,
        token_ids,
        col_offset: 0,
        cone: PoolConeSpec::ConstantProductSocp {
            r0: r_in_eff,
            r1: r_out_eff,
            cap_out0: r_in_eff,
            cap_out1: r_out_eff,
            gamma0: gamma1,
            gamma1,
            direction: SocpDirection::ZeroForOneOnly,
        },
        series_hops: hops,
    };

    if let Some(slot) = models.get_mut(first_idx) {
        *slot = composed;
    }
    models.remove(second_idx);
    true
}

/// Exact linear directed edge model for ERC-4626 vaults respecting `maxDeposit` / `maxRedeem`.
fn build_erc4626_hypograph(
    view: SnapshotView<'_>,
    pid: PoolId,
    row: usize,
    token_ids: &[TokenId],
    active_dirs: &[(TokenId, TokenId)],
) -> Option<PoolConeSpec> {
    let snapshot = view.snapshot();
    let pause = *snapshot.erc4626.pause_state.get(row)?;
    let asset = *snapshot.erc4626.asset_token.get(row)?;
    let share = *snapshot.erc4626.share_token.get(row)?;
    let (total_assets_u, total_supply_u, max_dep_u, max_red_u) = view.erc4626_amounts(pid, row)?;
    let total_assets = u256_to_f64(total_assets_u);
    let total_supply = u256_to_f64(total_supply_u);
    let max_dep = u256_to_f64(max_dep_u);
    let max_red = u256_to_f64(max_red_u);
    let entry_bps = *snapshot.erc4626.entry_fee_bps.get(row)?;
    let exit_bps = *snapshot.erc4626.exit_fee_bps.get(row)?;

    let mut edges: SmallVec<[HypographEdge; 1]> = SmallVec::new();
    for &(t_in, t_out) in active_dirs {
        let slot_in = token_ids.iter().position(|&t| t == t_in)?;
        let slot_out = token_ids.iter().position(|&t| t == t_out)?;
        if t_in == asset && t_out == share {
            if matches!(
                pause,
                VaultPauseState::DepositsPaused | VaultPauseState::FullyPaused
            ) || max_dep <= 0.0
            {
                continue;
            }
            let raw_rate = if total_assets > 0.0 && total_supply > 0.0 {
                total_supply / total_assets
            } else {
                1.0
            };
            let eff_rate =
                raw_rate * (f64::from(10_000u32.saturating_sub(u32::from(entry_bps))) / 10_000.0);
            let mut cuts = SmallVec::new();
            cuts.push((eff_rate, 0.0));
            edges.push(HypographEdge {
                slot_in,
                slot_out,
                max_in: max_dep,
                max_out: max_dep * eff_rate,
                cuts,
            });
        } else if t_in == share && t_out == asset {
            if snapshot.erc4626.mode_at(row) == Some(WrapperMode::OneWayMintOnly) {
                continue;
            }
            if matches!(
                pause,
                VaultPauseState::RedemptionsPaused | VaultPauseState::FullyPaused
            ) || max_red <= 0.0
                || total_supply <= 0.0
            {
                continue;
            }
            let raw_rate = total_assets / total_supply;
            let eff_rate =
                raw_rate * (f64::from(10_000u32.saturating_sub(u32::from(exit_bps))) / 10_000.0);
            let mut cuts = SmallVec::new();
            cuts.push((eff_rate, 0.0));
            edges.push(HypographEdge {
                slot_in,
                slot_out,
                max_in: max_red,
                max_out: max_red * eff_rate,
                cuts,
            });
        }
    }
    if edges.is_empty() {
        return None;
    }
    Some(PoolConeSpec::DirectedHypograph { edges })
}

/// Concave piecewise-linear hypograph for CLMM pools strictly bounded by hydrated initialized ticks
/// and focused to the trade-scale horizon (`<= 8.0 * token_scale[in]`) to eliminate chord sag.
#[expect(
    clippy::too_many_arguments,
    reason = "shares exact signature pattern with build_sampled_hypograph to apply trade-scale horizon capping"
)]
fn build_clmm_hypograph<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    tag: PoolKindTag,
    row: usize,
    token_ids: &[TokenId],
    local_tokens: &[usize],
    active_dirs: &[(TokenId, TokenId)],
    token_scales: &[f64],
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<PoolConeSpec> {
    let snapshot = view.snapshot();
    let clmm = match tag {
        PoolKindTag::UniV3 => &snapshot.uni_v3,
        PoolKindTag::AeroCl => &snapshot.aero_cl,
        PoolKindTag::UniV4 => {
            let policy = snapshot.uni_v4.hook_policy.get(row).copied()?;
            if policy == HookPolicy::Denied {
                return None;
            }
            &snapshot.uni_v4.clmm
        }
        _ => return None,
    };
    let (sqrt_p, tick, liq) = view.clmm_state(pid, tag, row)?;
    let fee_ppm = clmm.replay_fee_ppm(row)?;
    let tick_spacing = *clmm.tick_spacing.get(row)?;
    let tick_range = *clmm.tick_page_range.get(row)?;
    let (tick_idx, liq_net) = clmm.ticks.page(tick_range)?;

    let mut edges: SmallVec<[HypographEdge; 1]> = SmallVec::new();
    for &(t_in, t_out) in active_dirs {
        let slot_in = token_ids.iter().position(|&t| t == t_in)?;
        let slot_out = token_ids.iter().position(|&t| t == t_out)?;
        let dir = match (slot_in, slot_out) {
            (0, 1) => SwapDirection::ZeroForOne,
            (1, 0) => SwapDirection::OneForZero,
            _ => continue,
        };
        let Ok(raw_max_in) = clmm_hydrated_max_in(
            pid,
            sqrt_p,
            tick,
            liq,
            fee_ppm,
            tick_spacing,
            tick_idx,
            liq_net,
            dir,
        ) else {
            continue;
        };
        if raw_max_in.is_zero() {
            continue;
        }
        // Keep strictly inside the exact hydrated boundary (99.9%) AND focus tangent cuts within
        // `8.0 * s_in` of the trade's input scale so log-spaced cuts never collapse into flat
        // chords when hydrated CLMM capacity exceeds `amount_in` by orders of magnitude.
        let hop = PathHop {
            pool_id: pid,
            token_in: t_in,
            token_out: t_out,
        };
        let mut cap = raw_max_in
            .saturating_mul(U256::from(999u64))
            .checked_div(U256::from(1_000u64))
            .unwrap_or(raw_max_in)
            .max(U256::from(1u64));
        let s_in = local_tokens
            .get(slot_in)
            .and_then(|&lt| token_scales.get(lt).copied())
            .unwrap_or(0.0);
        if s_in.is_finite()
            && s_in > 0.0
            && let Some(horizon_u256) = f64_to_u256_approx(s_in * 8.0)
            && !horizon_u256.is_zero()
            && horizon_u256 < cap
        {
            cap = horizon_u256;
        }
        let mut max_out_u256 = U256::ZERO;
        for _ in 0..8u8 {
            if let Ok(q) = hop_cache.quote_hop(hop, cap)
                && !q.amount_out.is_zero()
            {
                max_out_u256 = q.amount_out;
                break;
            }
            cap = cap.wrapping_shr(1);
            if cap.is_zero() {
                break;
            }
        }
        let max_in = u256_to_f64(cap);
        let max_out = u256_to_f64(max_out_u256);
        if max_in <= 0.0 || max_out <= 0.0 {
            continue;
        }

        let cuts = sample_concave_tangent_cuts(hop, cap, max_out_u256, hop_cache);
        if cuts.is_empty() {
            continue;
        }
        edges.push(HypographEdge {
            slot_in,
            slot_out,
            max_in,
            max_out,
            cuts,
        });
    }
    if edges.is_empty() {
        return None;
    }
    Some(PoolConeSpec::DirectedHypograph { edges })
}

/// Samples exact `U256` swap quotes over `[0, max_in]` to construct a concave tangent hypograph
/// for `CurveNg`, `AeroV2(Stable)`, `Balancer(Stable)`, and `Pendle`.
fn build_sampled_hypograph<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    token_ids: &[TokenId],
    local_tokens: &[usize],
    active_dirs: &[(TokenId, TokenId)],
    token_scales: &[f64],
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<PoolConeSpec> {
    let mut edges: SmallVec<[HypographEdge; 1]> = SmallVec::new();
    for &(t_in, t_out) in active_dirs {
        let slot_in = token_ids.iter().position(|&t| t == t_in)?;
        let slot_out = token_ids.iter().position(|&t| t == t_out)?;
        let s_in = local_tokens
            .get(slot_in)
            .and_then(|&lt| token_scales.get(lt).copied())
            .unwrap_or(1.0);
        let probe_cap = estimate_pool_input_cap(view, pid, slot_in, s_in)?;
        let hop = PathHop {
            pool_id: pid,
            token_in: t_in,
            token_out: t_out,
        };

        let mut cap = probe_cap;
        let mut valid_out = U256::ZERO;
        for _ in 0..16u8 {
            if cap.is_zero() {
                break;
            }
            if let Ok(q) = hop_cache.quote_hop(hop, cap)
                && !q.amount_out.is_zero()
            {
                valid_out = q.amount_out;
                break;
            }
            cap = cap.wrapping_shr(1);
        }
        if cap.is_zero() || valid_out.is_zero() {
            continue;
        }
        let cuts = sample_concave_tangent_cuts(hop, cap, valid_out, hop_cache);
        if cuts.is_empty() {
            continue;
        }
        edges.push(HypographEdge {
            slot_in,
            slot_out,
            max_in: u256_to_f64(cap),
            max_out: u256_to_f64(valid_out),
            cuts,
        });
    }
    if edges.is_empty() {
        return None;
    }
    Some(PoolConeSpec::DirectedHypograph { edges })
}

fn estimate_pool_input_cap(
    view: SnapshotView<'_>,
    pid: PoolId,
    slot_in: usize,
    scale_in: f64,
) -> Option<U256> {
    let snapshot = view.snapshot();
    let loc = snapshot.csr.locator(pid)?;
    let row = usize::try_from(loc.row_index).ok()?;
    let target = f64_to_u256_approx(scale_in.max(1.0))?;
    match loc.protocol_tag {
        PoolKindTag::AeroV2 => {
            let (r0, r1) = view.aero_v2_reserves(pid, row)?;
            Some(target.min(if slot_in == 0 { r0 } else { r1 }))
        }
        PoolKindTag::CurveNg
        | PoolKindTag::Balancer
        | PoolKindTag::CurveCrypto
        | PoolKindTag::GyroElliptic => {
            let bal = view.multi_coin_balance(pid, loc.protocol_tag, row, slot_in)?;
            Some(target.min(bal))
        }
        PoolKindTag::Pendle => {
            let (pt, sy) = view.pendle_reserves(pid, row)?;
            if pt <= 0 || sy <= 0 {
                return None;
            }
            let r = if slot_in == 0 {
                U256::from(pt.unsigned_abs())
            } else {
                U256::from(sy.unsigned_abs())
            };
            let safe_cap = r.wrapping_shr(1).max(U256::from(1u64));
            Some(target.min(safe_cap))
        }
        PoolKindTag::ShiftedCp if uses_native_shifted_math(snapshot, row) => Some(target),
        PoolKindTag::ShiftedCp => {
            let ([real0, real1], _) = view.shifted_cp_reserves_and_limits(pid, row)?;
            let (real, virt) = if slot_in == 0 {
                (real0, snapshot.shifted_cp.virtual_r0.get(row)?.to_u256())
            } else {
                (real1, snapshot.shifted_cp.virtual_r1.get(row)?.to_u256())
            };
            let cap = real.saturating_add(virt).max(U256::from(1u64));
            Some(target.min(cap))
        }
        PoolKindTag::DiscreteBin
        | PoolKindTag::ProactivePmm
        | PoolKindTag::UniV2
        | PoolKindTag::UniV3
        | PoolKindTag::AeroCl
        | PoolKindTag::UniV4
        | PoolKindTag::Erc4626 => Some(target),
    }
}

/// Samples 8 log-dense points in `(0, cap]` using exact `U256` quotes (reusing already-quoted
/// `cap_out` at `cap`) and returns supporting concave tangent cuts `(slope, intercept)`.
fn sample_concave_tangent_cuts(
    hop: PathHop,
    cap: U256,
    cap_out: U256,
    hop_cache: &mut PreparedHopQuoteCache<'_>,
) -> SmallVec<[(f64, f64); 10]> {
    const FRACS_NUM: [u64; 7] = [2, 10, 30, 100, 250, 500, 750];
    const FRACS_DEN: u64 = 1_000;

    let mut pts: SmallVec<[(f64, f64); 10]> = SmallVec::new();
    pts.push((0.0, 0.0));
    for num in FRACS_NUM {
        let x_u = cap
            .saturating_mul(U256::from(num))
            .checked_div(U256::from(FRACS_DEN))
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64));
        if x_u >= cap {
            continue;
        }
        if let Ok(q) = hop_cache.quote_hop(hop, x_u)
            && !q.amount_out.is_zero()
        {
            let xf = u256_to_f64(x_u);
            let yf = u256_to_f64(q.amount_out);
            if pts.last().is_none_or(|&(px, _)| xf > px * (1.0 + 1e-9)) {
                pts.push((xf, yf));
            }
        }
    }
    if !cap_out.is_zero() {
        let xf = u256_to_f64(cap);
        let yf = u256_to_f64(cap_out);
        if pts.last().is_none_or(|&(px, _)| xf > px * (1.0 + 1e-9)) {
            pts.push((xf, yf));
        }
    }
    if pts.len() < 2 {
        return SmallVec::new();
    }

    // Build upper concave hull of sampled points so every chord slope is strictly non-increasing.
    let mut hull: SmallVec<[(f64, f64); 10]> = SmallVec::new();
    for pt in pts {
        while hull.len() >= 2 {
            let n = hull.len();
            let Some(&(x1, y1)) = hull.get(n.saturating_sub(2)) else {
                break;
            };
            let Some(&(x2, y2)) = hull.get(n.saturating_sub(1)) else {
                break;
            };
            let slope_prev = (y2 - y1) / (x2 - x1).max(1e-18);
            let slope_next = (pt.1 - y2) / (pt.0 - x2).max(1e-18);
            if slope_next >= slope_prev {
                hull.pop();
            } else {
                break;
            }
        }
        hull.push(pt);
    }

    let mut cuts: SmallVec<[(f64, f64); 10]> = SmallVec::with_capacity(hull.len());
    for pair in hull.windows(2) {
        if let (Some(&(x0, y0)), Some(&(x1, y1))) = (pair.first(), pair.get(1)) {
            let dx = x1 - x0;
            if dx <= 0.0 {
                continue;
            }
            let slope = ((y1 - y0) / dx).max(0.0);
            let intercept = (-slope).mul_add(x0, y0).max(0.0);
            cuts.push((slope, intercept));
        }
    }
    cuts
}

fn conic_token_scale(model: &ConicPoolModel, token_scales: &[f64], slot: usize) -> f64 {
    model
        .local_tokens
        .get(slot)
        .and_then(|&token| token_scales.get(token).copied())
        .unwrap_or(1.0)
        .max(1e-18)
}

fn collect_directed_flows(
    model: &ConicPoolModel,
    edges: &[HypographEdge],
    sol_x: &[f64],
    token_scales: &[f64],
    edge_flows: &mut SmallVec<[DecomposedEdgeFlow; 128]>,
) {
    for (idx, edge) in edges.iter().enumerate() {
        let (col_in, col_out) = model.direction_cols(idx);
        let delta = sol_x.get(col_in).copied().unwrap_or_default();
        let lambda = sol_x.get(col_out).copied().unwrap_or_default();
        if delta > 1e-7
            && lambda > 1e-7
            && let (Some(&token_in), Some(&token_out)) = (
                model.token_ids.get(edge.slot_in),
                model.token_ids.get(edge.slot_out),
            )
        {
            edge_flows.push((
                model.pool_id,
                token_in,
                token_out,
                delta * conic_token_scale(model, token_scales, edge.slot_in),
                lambda * conic_token_scale(model, token_scales, edge.slot_out),
            ));
        }
    }
}

/// Decomposes Clarabel's optimal per-pool trade vectors `(Delta_i*, Lambda_i*)` into concrete
/// ordered simple paths from `subgraph.src` to `subgraph.dst`.
#[expect(
    clippy::too_many_lines,
    reason = "flow extraction + bottleneck path peeling keeps edge residuals contiguous"
)]
fn decompose_pool_flows_to_paths(
    models: &[ConicPoolModel],
    sol_x: &[f64],
    token_scales: &[f64],
    subgraph: &CandidateSubgraph,
    amount_in_f64: f64,
) -> SmallVec<[(CandidatePath, f64); 16]> {
    let mut edge_flows: SmallVec<[DecomposedEdgeFlow; 128]> = SmallVec::new();
    for model in models {
        match &model.cone {
            PoolConeSpec::DirectedHypograph { edges } => {
                collect_directed_flows(model, edges, sol_x, token_scales, &mut edge_flows);
                continue;
            }
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::ZeroForOneOnly,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::ZeroForOneOnly,
                ..
            } => {
                let s0 = conic_token_scale(model, token_scales, 0);
                let s1 = conic_token_scale(model, token_scales, 1);
                let d0 = sol_x.get(model.col_offset).copied().unwrap_or(0.0).max(0.0) * s0;
                let l1 = sol_x
                    .get(model.col_offset.saturating_add(1))
                    .copied()
                    .unwrap_or(0.0)
                    .max(0.0)
                    * s1;
                if d0 > s0 * 1e-7 && l1 > s1 * 1e-7 {
                    if !model.series_hops.is_empty() {
                        let mut cur_in = d0;
                        for hop in &model.series_hops {
                            let denom = hop.gamma.mul_add(cur_in, hop.r_in);
                            if !denom.is_finite() || denom <= 0.0 {
                                break;
                            }
                            let cur_out = (hop.gamma * hop.r_out * cur_in) / denom;
                            if !cur_out.is_finite() || cur_out <= 0.0 {
                                break;
                            }
                            edge_flows.push((
                                hop.pool_id,
                                hop.token_in,
                                hop.token_out,
                                cur_in,
                                cur_out,
                            ));
                            cur_in = cur_out;
                        }
                    } else if let (Some(&t0), Some(&t1)) =
                        (model.token_ids.first(), model.token_ids.get(1))
                    {
                        edge_flows.push((model.pool_id, t0, t1, d0, l1));
                    }
                }
                continue;
            }
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::OneForZeroOnly,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::OneForZeroOnly,
                ..
            } => {
                let s0 = conic_token_scale(model, token_scales, 0);
                let s1 = conic_token_scale(model, token_scales, 1);
                let d1 = sol_x.get(model.col_offset).copied().unwrap_or(0.0).max(0.0) * s1;
                let l0 = sol_x
                    .get(model.col_offset.saturating_add(1))
                    .copied()
                    .unwrap_or(0.0)
                    .max(0.0)
                    * s0;
                if d1 > s1 * 1e-7
                    && l0 > s0 * 1e-7
                    && let (Some(&t0), Some(&t1)) =
                        (model.token_ids.first(), model.token_ids.get(1))
                {
                    edge_flows.push((model.pool_id, t1, t0, d1, l0));
                }
                continue;
            }
            PoolConeSpec::ConstantProductSocp {
                direction: SocpDirection::Bidirectional,
                ..
            }
            | PoolConeSpec::WeightedPowerCone {
                direction: SocpDirection::Bidirectional,
                ..
            } => {}
        }
        let n_i = model.local_tokens.len();
        let mut inflows: SmallVec<[(usize, f64); 8]> = SmallVec::new();
        let mut outflows: SmallVec<[(usize, f64); 8]> = SmallVec::new();
        for k in 0..n_i {
            let sk = model
                .local_tokens
                .get(k)
                .and_then(|&lt| token_scales.get(lt).copied())
                .unwrap_or(1.0);
            let d = sol_x
                .get(model.col_offset.saturating_add(k))
                .copied()
                .unwrap_or(0.0)
                .max(0.0)
                * sk;
            let l = sol_x
                .get(model.col_offset.saturating_add(n_i).saturating_add(k))
                .copied()
                .unwrap_or(0.0)
                .max(0.0)
                * sk;
            let net = d - l;
            if net > sk * 1e-7 {
                inflows.push((k, net));
            } else if (-net) > sk * 1e-7 {
                outflows.push((k, -net));
            }
        }
        let total_out: f64 = outflows.iter().map(|(_, v)| *v).sum();
        if total_out <= 0.0 {
            continue;
        }
        for &(k_in, in_amt) in &inflows {
            for &(k_out, out_amt) in &outflows {
                if k_in == k_out {
                    continue;
                }
                if let (Some(&t_in), Some(&t_out)) =
                    (model.token_ids.get(k_in), model.token_ids.get(k_out))
                {
                    let frac = out_amt / total_out;
                    edge_flows.push((model.pool_id, t_in, t_out, in_amt * frac, out_amt));
                }
            }
        }
    }

    // First match flows directly onto enumerated candidate paths in `subgraph.paths` (preserving
    // canonical path structure and extracting exact path bottlenecks without inventing cycles!).
    let mut results: SmallVec<[(CandidatePath, f64); 16]> = SmallVec::new();
    let mut rem_in: SmallVec<[f64; 128]> = edge_flows.iter().map(|e| e.3).collect();
    let mut rem_out: SmallVec<[f64; 128]> = edge_flows.iter().map(|e| e.4).collect();

    // Sort candidate paths shortest-first so direct 1-hop pools claim their exact flow first.
    let mut path_order: SmallVec<[usize; MAX_CANDIDATE_PATHS]> =
        (0..subgraph.paths.len()).collect();
    path_order.sort_by_key(|&idx| subgraph.paths.get(idx).map_or(usize::MAX, |p| p.hops.len()));

    for p_idx in path_order {
        let Some(path) = subgraph.paths.get(p_idx) else {
            continue;
        };
        let mut hop_edge_indices: SmallVec<[usize; 4]> = SmallVec::new();
        let mut all_present = true;
        for hop in &path.hops {
            if let Some(e_idx) = edge_flows.iter().enumerate().position(|(idx, e)| {
                e.0 == hop.pool_id
                    && e.1 == hop.token_in
                    && e.2 == hop.token_out
                    && rem_in.get(idx).copied().unwrap_or(0.0) > 0.0
            }) {
                hop_edge_indices.push(e_idx);
            } else {
                all_present = false;
                break;
            }
        }
        if !all_present || hop_edge_indices.is_empty() {
            continue;
        }

        // Compute bottleneck source-equivalent input flow along this path.
        let mut scale_factor = 1.0_f64;
        let mut bottleneck_src = f64::INFINITY;
        for &e_idx in &hop_edge_indices {
            let avail_in = rem_in.get(e_idx).copied().unwrap_or(0.0);
            let orig_in = edge_flows.get(e_idx).map_or(0.0, |e| e.3);
            let orig_out = edge_flows.get(e_idx).map_or(0.0, |e| e.4);
            if avail_in <= 0.0 || orig_in <= 0.0 || orig_out <= 0.0 {
                bottleneck_src = 0.0;
                break;
            }
            let max_src_here = avail_in / scale_factor.max(1e-30);
            if max_src_here < bottleneck_src {
                bottleneck_src = max_src_here;
            }
            scale_factor *= orig_out / orig_in;
        }

        if bottleneck_src > amount_in_f64 * 1e-5 && bottleneck_src.is_finite() {
            // Deduct extracted flow along each hop.
            let mut cur_flow = bottleneck_src;
            for &e_idx in &hop_edge_indices {
                let orig_in = edge_flows.get(e_idx).map_or(1.0, |e| e.3).max(1e-30);
                let orig_out = edge_flows.get(e_idx).map_or(0.0, |e| e.4);
                let next_flow = cur_flow * (orig_out / orig_in);
                if let Some(ri) = rem_in.get_mut(e_idx) {
                    *ri = (*ri - cur_flow).max(0.0);
                }
                if let Some(ro) = rem_out.get_mut(e_idx) {
                    *ro = (*ro - next_flow).max(0.0);
                }
                cur_flow = next_flow;
            }
            results.push((path.clone(), bottleneck_src));
        }
    }

    results.sort_by(|a, b| b.1.total_cmp(&a.1));
    results
}

/// Converts a finite non-negative `f64` to an approximate `U256` strictly for Stage-2 probing
/// (never used for final emitted route quantities!).
fn f64_to_u256_approx(val: f64) -> Option<U256> {
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    if let Some(u128_v) = f64_to_u128_floor(val) {
        return Some(U256::from(u128_v));
    }
    // Scale down by 2^64 for values in [2^128, 2^192).
    let scaled = val / crate::num::TWO_POW_64;
    let hi = f64_to_u128_floor(scaled)?;
    Some(U256::from(hi).wrapping_shl(64))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256};
    use hpm_domain::{BlockRef, Chain};
    use std::collections::BTreeMap;

    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
        PoolSnapshotHeader, RangeU32, TokenFlags, TokenMeta, U256Bytes,
    };
    use smallvec::smallvec;

    use super::*;
    use crate::replay::quote_single_hop_readonly;

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs a pinned three-coin Curve and unfunded feeder"
    )]
    fn curve_conic_output_is_independent_of_idle_direction() {
        let (a, b, c) = (TokenId(0), TokenId(1), TokenId(2));
        let curve = PoolId(0);
        let unfunded = PoolId(1);
        let tokens = [1, 2, 3].map(|i| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(i)),
            decimals: 18,
            flags: TokenFlags::default(),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        });
        let csr = PoolGraphCsr::build(
            3,
            &[&[a, b, c], &[a, c]],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags: PoolFlags::default(),
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags: PoolFlags::default(),
                    row_index: 0,
                },
            ],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(BlockRef {
                chain: Chain::Base,
                number: 1,
                hash: B256::repeat_byte(1),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1,
            }),
            Vec::from(tokens),
            csr,
            bitmaps,
        );
        let table = &mut snapshot.curve_ng;
        let wad = U256::from(10u64.pow(18));
        table.pool_ids.push(curve);
        table
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(4)));
        table.coin_range.push(RangeU32 { start: 0, len: 3 });
        table.balances = vec![U256Bytes::from(U256::from(100_000) * wad); 3];
        table.stored_rates = vec![U256Bytes::from(wad); 3];
        table.initial_a.push(5_000);
        table.future_a.push(5_000);
        table.initial_a_time.push(0);
        table.future_a_time.push(0);
        table.fee.push(4_000_000);
        table.offpeg_fee_multiplier.push(0);
        table.admin_fee.push(0);
        let v2 = &mut snapshot.uni_v2;
        v2.pool_ids.push(unfunded);
        v2.addresses
            .push(AddressBytes::from(Address::repeat_byte(5)));
        v2.reserve0.push(0);
        v2.reserve1.push(0);
        v2.fee_bps.push(30);
        v2.gas_overhead.push(0);
        snapshot.validate_invariants().unwrap();

        let direct = PathHop {
            pool_id: curve,
            token_in: a,
            token_out: b,
        };
        let graph = CandidateSubgraph {
            src: a,
            dst: b,
            pools: smallvec![curve, unfunded],
            paths: smallvec![
                CandidatePath {
                    hops: smallvec![direct],
                    heuristic_score: 1
                },
                CandidatePath {
                    hops: smallvec![
                        PathHop {
                            pool_id: unfunded,
                            token_in: a,
                            token_out: c
                        },
                        PathHop {
                            pool_id: curve,
                            token_in: c,
                            token_out: b
                        },
                    ],
                    heuristic_score: 0,
                },
            ],
            pools_scanned: 2,
        };
        let amount_in = U256::from(50_000) * wad;
        let expected_out = quote_single_hop_readonly(&snapshot, direct, amount_in)
            .unwrap()
            .amount_out;
        let solved = solve_clarabel_conic(
            &snapshot,
            &graph,
            amount_in,
            SolveBudget::DETERMINISTIC,
            &mut RoutingScratchpad::new(),
        )
        .unwrap();
        assert_eq!(solved.paths.len(), 1);
        assert_eq!(solved.paths.first().unwrap().hops.as_slice(), &[direct]);
        assert_eq!(solved.weights.as_slice(), &[SPLIT_WEIGHT_SCALE]);
        assert!((solved.relaxed_objective_out / u256_to_f64(expected_out) - 1.0).abs() < 1e-5);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs multi-venue UniV2/AeroV2/Balancer/UniV3 fixture"
    )]
    fn compact_conic_replays_multi_venue_split_cleanly() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 63_500_000,
            hash: B256::repeat_byte(0x42),
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x40),
            timestamp: 1_795_100_000,
        };
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(1)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(2)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(3)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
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
        let flags = PoolFlags::default();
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
        let csr = PoolGraphCsr::build(3, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;

        snap.uni_v2
            .pool_ids
            .extend_from_slice(&[PoolId(0), PoolId(4)]);
        snap.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(10)),
            AddressBytes::from(Address::repeat_byte(14)),
        ]);
        snap.uni_v2
            .reserve0
            .extend_from_slice(&[500 * eth, 600 * eth]);
        snap.uni_v2
            .reserve1
            .extend_from_slice(&[1_500_000 * usdc, 1_800_000 * usdc]);
        snap.uni_v2.fee_bps.extend_from_slice(&[30, 25]);
        snap.uni_v2
            .gas_overhead
            .extend_from_slice(&[95_000, 95_000]);

        snap.aero_v2
            .pool_ids
            .extend_from_slice(&[PoolId(1), PoolId(5)]);
        snap.aero_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(11)),
            AddressBytes::from(Address::repeat_byte(15)),
        ]);
        snap.aero_v2
            .curve_kind
            .extend_from_slice(&[SolidlyCurveKind::Volatile, SolidlyCurveKind::Stable]);
        snap.aero_v2.reserve0.extend_from_slice(&[
            U256Bytes::from(U256::from(400 * eth)),
            U256Bytes::from(U256::from(5_000_000 * usdc)),
        ]);
        snap.aero_v2.reserve1.extend_from_slice(&[
            U256Bytes::from(U256::from(1_200_000 * usdc)),
            U256Bytes::from(U256::from(5_000_000 * usdc)),
        ]);
        snap.aero_v2.dec0_scale.extend_from_slice(&[
            U256Bytes::from(U256::from(eth)),
            U256Bytes::from(U256::from(usdc)),
        ]);
        snap.aero_v2.dec1_scale.extend_from_slice(&[
            U256Bytes::from(U256::from(usdc)),
            U256Bytes::from(U256::from(usdc)),
        ]);
        snap.aero_v2.fee_ppm.extend_from_slice(&[2_000, 400]);

        snap.balancer.pool_ids.push(PoolId(2));
        snap.balancer
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(12)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 2 });
        snap.balancer.balances.extend_from_slice(&[
            U256Bytes::from(U256::from(350 * eth)),
            U256Bytes::from(U256::from(1_050_000 * usdc)),
        ]);
        snap.balancer.weights_wad.extend_from_slice(&[
            U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
            U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
        ]);
        snap.balancer.scaling_factors.extend_from_slice(&[
            U256Bytes::from(U256::from(eth)),
            U256Bytes::from(U256::from(1_000_000_000_000u128 * eth)),
        ]);
        snap.balancer.swap_fee_wad.push(1_500_000_000_000_000);
        snap.balancer.amplification.push(0);

        let active_tick = -196_255;
        let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let tick_entries = [
            (-202_260, 40_000_000_000_000_000_000i128),
            (-199_260, 20_000_000_000_000_000_000i128),
            (-193_260, -20_000_000_000_000_000_000i128),
            (-190_260, -40_000_000_000_000_000_000i128),
        ];
        let range = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(3));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(13)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(60_000_000_000_000_000_000);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(hpm_pool_state::TickWordCoverage::inclusive(-80, -73));
        snap.validate_invariants().unwrap();

        let graph = CandidateSubgraph {
            src: TokenId(0),
            dst: TokenId(1),
            pools: smallvec![
                PoolId(0),
                PoolId(1),
                PoolId(2),
                PoolId(3),
                PoolId(4),
                PoolId(5)
            ],
            paths: smallvec![
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(0),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 100,
                },
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(1),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 90,
                },
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(2),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 80,
                },
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(3),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 70,
                },
                CandidatePath {
                    hops: smallvec![
                        PathHop {
                            pool_id: PoolId(4),
                            token_in: TokenId(0),
                            token_out: TokenId(2)
                        },
                        PathHop {
                            pool_id: PoolId(5),
                            token_in: TokenId(2),
                            token_out: TokenId(1)
                        },
                    ],
                    heuristic_score: 60,
                },
            ],
            pools_scanned: 6,
        };
        let amount_in = U256::from(150 * eth);
        let conic = solve_clarabel_conic(
            &snap,
            &graph,
            amount_in,
            SolveBudget::DETERMINISTIC,
            &mut RoutingScratchpad::new(),
        )
        .unwrap();
        let path_refs: Vec<_> = conic.paths.iter().collect();
        let amts =
            crate::replay::quantize_split_amounts_u256(amount_in, &conic.weights, 0).unwrap();
        let replayed =
            crate::replay::replay_split_sequential(&snap, Chain::Base, &path_refs, &amts, 50)
                .unwrap();
        assert!(
            replayed.total_amount_out >= U256::from(420_000 * usdc),
            "multi-venue conic split output {:?}, paths={:?}, weights={:?}",
            replayed.total_amount_out,
            conic.paths,
            conic.weights
        );
    }

    fn make_test_block() -> BlockRef {
        BlockRef {
            chain: Chain::Base,
            number: 63_500_000,
            hash: B256::repeat_byte(0x42),
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x40),
            timestamp: 1_795_100_000,
        }
    }

    fn make_token_meta(byte: u8, decimals: u8, price_hint: u128) -> TokenMeta {
        TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(byte)),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: price_hint,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs multi-hop, parallel, near-threshold, and dominated mixed-venue conic problem"
    )]
    fn kkt_dual_potential_pruning_matches_unpruned_clarabel_optimum() {
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;
        // Tokens: 0 = WETH (18d), 1 = USDC (6d), 2 = USDbC (6d, competitive),
        //         3 = T3 (6d, strictly dominated), 4 = T4 (6d, strictly dominated)
        let tokens = vec![
            make_token_meta(1, 18, 3_000 * eth),
            make_token_meta(2, 6, eth),
            make_token_meta(3, 6, eth),
            make_token_meta(4, 6, eth),
            make_token_meta(5, 6, eth),
        ];
        // Pools:
        // 0: WETH/USDC UniV2 (direct, spot ~3000 * 0.997 = 2991)
        // 1: WETH/USDC AeroV2 Volatile (direct, spot ~3000 * 0.998 = 2994)
        // 2: WETH/USDC UniV3 CLMM (direct, active tick ~3000, 5bps fee)
        // 3: WETH/USDbC UniV2 + 4: USDbC/USDC AeroV2 Stable (competitive 2-hop, spot ~3015)
        // 5: WETH/T3 UniV2 + 6: T3/USDC UniV2 (badly dominated 2-hop, spot ~1500 << lambda_direct_lb)
        // 7: WETH/T4 UniV2 + 8: T4/USDC UniV2 (strictly dominated 2-hop, spot ~2200 << lambda_direct_lb)
        let pairs: [&[TokenId]; 9] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(2)],
            &[TokenId(2), TokenId(1)],
            &[TokenId(0), TokenId(3)],
            &[TokenId(3), TokenId(1)],
            &[TokenId(0), TokenId(4)],
            &[TokenId(4), TokenId(1)],
        ];
        let flags = PoolFlags::default();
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
        ];
        let csr = PoolGraphCsr::build(5, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            tokens,
            csr,
            bitmaps,
        );

        // UniV2 rows 0..6: pools 0, 3, 5, 6, 7, 8
        snap.uni_v2.pool_ids.extend_from_slice(&[
            PoolId(0),
            PoolId(3),
            PoolId(5),
            PoolId(6),
            PoolId(7),
            PoolId(8),
        ]);
        snap.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(20)),
            AddressBytes::from(Address::repeat_byte(23)),
            AddressBytes::from(Address::repeat_byte(25)),
            AddressBytes::from(Address::repeat_byte(26)),
            AddressBytes::from(Address::repeat_byte(27)),
            AddressBytes::from(Address::repeat_byte(28)),
        ]);
        snap.uni_v2.reserve0.extend_from_slice(&[
            500 * eth,      // Pool 0: 500 ETH / 1.5M USDC (3000)
            400 * eth,      // Pool 3: 400 ETH / 1.21M USDbC (3025, competitive!)
            200 * eth,      // Pool 5: 200 ETH / 300k T3 (1500, dominated)
            300_000 * usdc, // Pool 6: 300k T3 / 300k USDC (1.0)
            200 * eth,      // Pool 7: 200 ETH / 440k T4 (2200, dominated)
            440_000 * usdc, // Pool 8: 440k T4 / 440k USDC (1.0)
        ]);
        snap.uni_v2.reserve1.extend_from_slice(&[
            1_500_000 * usdc,
            1_210_000 * usdc,
            300_000 * usdc,
            300_000 * usdc,
            440_000 * usdc,
            440_000 * usdc,
        ]);
        snap.uni_v2
            .fee_bps
            .extend_from_slice(&[30, 25, 30, 30, 30, 30]);
        snap.uni_v2
            .gas_overhead
            .extend_from_slice(&[95_000, 95_000, 95_000, 95_000, 95_000, 95_000]);

        // AeroV2 rows 0..2: pools 1 (Volatile direct) & 4 (Stable USDbC/USDC)
        snap.aero_v2
            .pool_ids
            .extend_from_slice(&[PoolId(1), PoolId(4)]);
        snap.aero_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(21)),
            AddressBytes::from(Address::repeat_byte(24)),
        ]);
        snap.aero_v2
            .curve_kind
            .extend_from_slice(&[SolidlyCurveKind::Volatile, SolidlyCurveKind::Stable]);
        snap.aero_v2.reserve0.extend_from_slice(&[
            U256Bytes::from(U256::from(400 * eth)),
            U256Bytes::from(U256::from(5_000_000 * usdc)),
        ]);
        snap.aero_v2.reserve1.extend_from_slice(&[
            U256Bytes::from(U256::from(1_200_000 * usdc)),
            U256Bytes::from(U256::from(5_000_000 * usdc)),
        ]);
        snap.aero_v2.dec0_scale.extend_from_slice(&[
            U256Bytes::from(U256::from(eth)),
            U256Bytes::from(U256::from(usdc)),
        ]);
        snap.aero_v2.dec1_scale.extend_from_slice(&[
            U256Bytes::from(U256::from(usdc)),
            U256Bytes::from(U256::from(usdc)),
        ]);
        snap.aero_v2.fee_ppm.extend_from_slice(&[2_000, 400]);

        // UniV3 row 0: pool 2 (direct CLMM)
        let active_tick = -196_255;
        let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let tick_entries = [
            (-202_260, 40_000_000_000_000_000_000i128),
            (-199_260, 20_000_000_000_000_000_000i128),
            (-193_260, -20_000_000_000_000_000_000i128),
            (-190_260, -40_000_000_000_000_000_000i128),
        ];
        let range = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(2));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(22)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(60_000_000_000_000_000_000);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(hpm_pool_state::TickWordCoverage::inclusive(-80, -73));
        snap.validate_invariants().unwrap();

        let graph = CandidateSubgraph {
            src: TokenId(0),
            dst: TokenId(1),
            pools: smallvec![
                PoolId(0),
                PoolId(1),
                PoolId(2),
                PoolId(3),
                PoolId(4),
                PoolId(5),
                PoolId(6),
                PoolId(7),
                PoolId(8),
            ],
            paths: smallvec![
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(0),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 100,
                },
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(1),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 95,
                },
                CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(2),
                        token_in: TokenId(0),
                        token_out: TokenId(1)
                    }],
                    heuristic_score: 90,
                },
                CandidatePath {
                    hops: smallvec![
                        PathHop {
                            pool_id: PoolId(3),
                            token_in: TokenId(0),
                            token_out: TokenId(2)
                        },
                        PathHop {
                            pool_id: PoolId(4),
                            token_in: TokenId(2),
                            token_out: TokenId(1)
                        },
                    ],
                    heuristic_score: 85,
                },
                CandidatePath {
                    hops: smallvec![
                        PathHop {
                            pool_id: PoolId(5),
                            token_in: TokenId(0),
                            token_out: TokenId(3)
                        },
                        PathHop {
                            pool_id: PoolId(6),
                            token_in: TokenId(3),
                            token_out: TokenId(1)
                        },
                    ],
                    heuristic_score: 40,
                },
                CandidatePath {
                    hops: smallvec![
                        PathHop {
                            pool_id: PoolId(7),
                            token_in: TokenId(0),
                            token_out: TokenId(4)
                        },
                        PathHop {
                            pool_id: PoolId(8),
                            token_in: TokenId(4),
                            token_out: TokenId(1)
                        },
                    ],
                    heuristic_score: 50,
                },
            ],
            pools_scanned: 9,
        };
        let amount_in = U256::from(50 * eth);
        let amount_in_f64 = u256_to_f64(amount_in);

        // Build models identically to `solve_clarabel_conic_with_cache` so we can compare
        // KKT-pruned Clarabel vs full unpruned Clarabel directly.
        let mut unique_tokens: SmallVec<[TokenId; 64]> = SmallVec::new();
        unique_tokens.push(graph.src);
        unique_tokens.push(graph.dst);
        for &pid in &graph.pools {
            if let Some(toks) = snap.csr.tokens_for_pool(pid) {
                for &t in toks {
                    if !unique_tokens.contains(&t) {
                        unique_tokens.push(t);
                    }
                }
            }
        }
        let num_tokens = unique_tokens.len();
        let token_scales = compute_token_scales(
            SnapshotView::base(&snap),
            &unique_tokens,
            &graph.pools,
            0,
            amount_in_f64,
        );
        let mut active_dirs: BTreeMap<PoolId, SmallVec<[(TokenId, TokenId); 4]>> = BTreeMap::new();
        for path in &graph.paths {
            for hop in &path.hops {
                let dirs = active_dirs.entry(hop.pool_id).or_default();
                let pair = (hop.token_in, hop.token_out);
                if !dirs.contains(&pair) {
                    dirs.push(pair);
                }
            }
        }
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        let mut unpruned_models: SmallVec<[ConicPoolModel; MAX_CANDIDATE_POOLS]> = SmallVec::new();
        for &pid in &graph.pools {
            let dirs = active_dirs.get(&pid).map_or(&[][..], SmallVec::as_slice);
            if let Some(m) = build_pool_cone_model(
                SnapshotView::base(&snap),
                pid,
                &unique_tokens,
                dirs,
                &token_scales,
                0,
                &mut hop_cache,
            ) {
                unpruned_models.push(m);
            }
        }
        let (scales_c, num_toks_c, src_c, dst_c) =
            contract_series_cp_chains(&mut unpruned_models, &token_scales, num_tokens, 0, 1);

        // Solve FULL unpruned Clarabel directly (ground truth!).
        let mut next_col = 0usize;
        for m in &mut unpruned_models {
            m.col_offset = next_col;
            next_col += m.var_count();
        }
        let mut scratch = RoutingScratchpad::new();
        let (_, _, unpruned_obj_scaled) = solve_conic_instance(
            &unpruned_models,
            &scales_c,
            num_toks_c,
            src_c,
            dst_c,
            next_col,
            next_col + 2,
            SolveBudget::DETERMINISTIC,
            &mut scratch,
        )
        .unwrap();
        let unpruned_obj_native = unpruned_obj_scaled * scales_c.get(dst_c).copied().unwrap();

        // Now run `prune_kkt_dominated_models` and verify dominated chains were eliminated,
        // competitive USDbC path was kept, and KKT certificate passes (and rejects bad rate!).
        let total_before = unpruned_models.len();
        let prune = prune_kkt_dominated_models(
            &mut unpruned_models,
            &scales_c,
            num_toks_c,
            src_c,
            dst_c,
            amount_in_f64,
        );
        assert!(
            prune.active_len < total_before,
            "expected dominated multi-hop chains to be pruned: active={} total={}",
            prune.active_len,
            total_before
        );
        assert!(
            prune.max_pruned_path_rate < prune.lambda_direct_lb,
            "max_pruned_path_rate={} must be strictly below lambda_direct_lb={}",
            prune.max_pruned_path_rate,
            prune.lambda_direct_lb
        );
        // Solve the KKT-pruned slice via full `solve_clarabel_conic` and compare to ground truth!
        let pruned_sol = solve_clarabel_conic(
            &snap,
            &graph,
            amount_in,
            SolveBudget::DETERMINISTIC,
            &mut scratch,
        )
        .unwrap();
        let rel_err = (pruned_sol.relaxed_objective_out - unpruned_obj_native).abs()
            / unpruned_obj_native.max(1.0);
        assert!(
            rel_err < 1e-4,
            "pruned objective {} diverged from unpruned Clarabel {} (rel_err={})",
            pruned_sol.relaxed_objective_out,
            unpruned_obj_native,
            rel_err
        );

        // Verify KKT certificate rejects an artificially inflated pruned path rate (proving fallback).
        let mut active_only = unpruned_models;
        active_only.truncate(prune.active_len);
        let (p_scales, p_num, p_src, p_dst) =
            compact_model_tokens(&mut active_only, &scales_c, num_toks_c, src_c, dst_c);
        let mut p_col = 0usize;
        for m in &mut active_only {
            m.col_offset = p_col;
            p_col += m.var_count();
        }
        let (p_sol_x, _, _) = solve_conic_instance(
            &active_only,
            &p_scales,
            p_num,
            p_src,
            p_dst,
            p_col,
            p_col + 2,
            SolveBudget::DETERMINISTIC,
            &mut scratch,
        )
        .unwrap();
        assert!(verify_kkt_pruning_certificate(
            &active_only,
            &p_sol_x,
            &p_scales,
            p_src,
            p_dst,
            prune.max_pruned_path_rate,
            prune.lambda_direct_lb,
        ));
        assert!(!verify_kkt_pruning_certificate(
            &active_only,
            &p_sol_x,
            &p_scales,
            p_src,
            p_dst,
            prune.lambda_direct_lb * 1.01,
            prune.lambda_direct_lb,
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs 2-token mixed CP + 80/20 Balancer + CLMM fixture to verify 1D KKT parity vs Clarabel"
    )]
    fn one_d_kkt_closed_form_matches_clarabel_conic_parity() {
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;
        let tokens = vec![
            make_token_meta(1, 18, 3_000 * eth),
            make_token_meta(2, 6, eth),
        ];
        let pairs: [&[TokenId]; 4] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
        ];
        let flags = PoolFlags::default();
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
        ];
        let csr = PoolGraphCsr::build(2, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            tokens,
            csr,
            bitmaps,
        );

        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(30)));
        snap.uni_v2.reserve0.push(400 * eth);
        snap.uni_v2.reserve1.push(1_200_000 * usdc);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);

        snap.aero_v2.pool_ids.push(PoolId(1));
        snap.aero_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(31)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(350 * eth)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(1_055_000 * usdc)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(eth)));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(usdc)));
        snap.aero_v2.fee_ppm.push(2_000);

        // Non-50/50 80/20 Balancer WeightedPowerCone!
        // Spot rate = gamma * (r1 / w1) / (r0 / w0) = 0.9985 * (300_000 / 0.2) / (400 / 0.8) = 2995.5
        snap.balancer.pool_ids.push(PoolId(2));
        snap.balancer
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(32)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 2 });
        snap.balancer.balances.extend_from_slice(&[
            U256Bytes::from(U256::from(400 * eth)),
            U256Bytes::from(U256::from(300_000 * usdc)),
        ]);
        snap.balancer.weights_wad.extend_from_slice(&[
            U256Bytes::from(U256::from(800_000_000_000_000_000u128)),
            U256Bytes::from(U256::from(200_000_000_000_000_000u128)),
        ]);
        snap.balancer.scaling_factors.extend_from_slice(&[
            U256Bytes::from(U256::from(eth)),
            U256Bytes::from(U256::from(1_000_000_000_000u128 * eth)),
        ]);
        snap.balancer.swap_fee_wad.push(1_500_000_000_000_000);
        snap.balancer.amplification.push(0);

        // UniV3 CLMM (DirectedHypograph)
        let active_tick = -196_255;
        let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let tick_entries = [
            (-202_260, 40_000_000_000_000_000_000i128),
            (-199_260, 20_000_000_000_000_000_000i128),
            (-193_260, -20_000_000_000_000_000_000i128),
            (-190_260, -40_000_000_000_000_000_000i128),
        ];
        let range = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(3));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(33)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(60_000_000_000_000_000_000);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(hpm_pool_state::TickWordCoverage::inclusive(-80, -73));
        snap.validate_invariants().unwrap();

        let amount_in = U256::from(80 * eth);
        let amount_in_f64 = u256_to_f64(amount_in);
        let unique_tokens = [TokenId(0), TokenId(1)];
        let pool_ids = [PoolId(0), PoolId(1), PoolId(2), PoolId(3)];
        let scales = compute_token_scales(
            SnapshotView::base(&snap),
            &unique_tokens,
            &pool_ids,
            0,
            amount_in_f64,
        );
        let dirs = [(TokenId(0), TokenId(1))];
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        let mut models: SmallVec<[ConicPoolModel; MAX_CANDIDATE_POOLS]> = SmallVec::new();
        let mut next_col = 0usize;
        for pid in pool_ids {
            let mut m = build_pool_cone_model(
                SnapshotView::base(&snap),
                pid,
                &unique_tokens,
                &dirs,
                &scales,
                next_col,
                &mut hop_cache,
            )
            .unwrap();
            m.col_offset = next_col;
            next_col += m.var_count();
            models.push(m);
        }
        let total_vars = next_col + 2;

        let (kkt_x, kkt_iters, kkt_obj) =
            solve_1d_kkt_conic(&models, &scales, 0, 1, total_vars, amount_in_f64).unwrap();
        let (clarabel_x, _, clarabel_obj) = solve_conic_instance(
            &models,
            &scales,
            2,
            0,
            1,
            next_col,
            total_vars,
            SolveBudget::DETERMINISTIC,
            &mut RoutingScratchpad::new(),
        )
        .unwrap();

        assert!(kkt_iters > 0);
        let rel_obj_err = (kkt_obj - clarabel_obj).abs() / clarabel_obj.max(1e-18);
        assert!(
            rel_obj_err < 1e-4,
            "1D KKT obj {kkt_obj} diverged from Clarabel {clarabel_obj} (rel_err={rel_obj_err})"
        );
        // Verify exact scaled input conservation (`sum Delta_in == 1.0`).
        let mut sum_in_kkt = 0.0_f64;
        let mut sum_in_clarabel = 0.0_f64;
        for m in &models {
            sum_in_kkt += kkt_x.get(m.col_offset).copied().unwrap();
            sum_in_clarabel += clarabel_x.get(m.col_offset).copied().unwrap();
        }
        assert!(
            (sum_in_kkt - 1.0).abs() < 1e-6,
            "1D KKT violated flow conservation: sum_in={sum_in_kkt}"
        );
        assert!(
            (sum_in_kkt - sum_in_clarabel).abs() < 1e-3,
            "1D KKT total input {sum_in_kkt} vs Clarabel {sum_in_clarabel}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests coupled f64 Pairwise FW parity on shared-CLMM paths plus opposite-direction & Curve metapool fallbacks"
    )]
    fn coupled_f64_pairwise_fw_parity_and_fallbacks() {
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;

        // (a) Shared-CLMM diamond + parallel direct UniV2:
        // Tokens: 0 = WETH, 1 = USDC, 2 = MID (6d)
        // Pool 0: WETH/MID UniV3 CLMM (shared leg for path 0 & path 1!)
        // Pool 1: MID/USDC UniV2 (leg B of path 0)
        // Pool 2: MID/USDC AeroV2 Volatile (leg B of path 1)
        // Pool 3: WETH/USDC UniV2 (disjoint direct path 2)
        let tokens = vec![
            make_token_meta(1, 18, 3_000 * eth),
            make_token_meta(2, 6, eth),
            make_token_meta(3, 6, eth),
        ];
        let pairs: [&[TokenId]; 4] = [
            &[TokenId(0), TokenId(2)],
            &[TokenId(2), TokenId(1)],
            &[TokenId(2), TokenId(1)],
            &[TokenId(0), TokenId(1)],
        ];
        let flags = PoolFlags::default();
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
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 1,
            },
        ];
        let csr = PoolGraphCsr::build(3, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            tokens,
            csr,
            bitmaps,
        );

        let active_tick = -196_255;
        let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let tick_entries = [
            (-202_260, 40_000_000_000_000_000_000i128),
            (-199_260, 20_000_000_000_000_000_000i128),
            (-193_260, -20_000_000_000_000_000_000i128),
            (-190_260, -40_000_000_000_000_000_000i128),
        ];
        let range = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(0));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(40)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(60_000_000_000_000_000_000);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(hpm_pool_state::TickWordCoverage::inclusive(-80, -73));

        snap.uni_v2
            .pool_ids
            .extend_from_slice(&[PoolId(1), PoolId(3)]);
        snap.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(41)),
            AddressBytes::from(Address::repeat_byte(43)),
        ]);
        snap.uni_v2
            .reserve0
            .extend_from_slice(&[1_000_000 * usdc, 300 * eth]);
        snap.uni_v2
            .reserve1
            .extend_from_slice(&[1_010_000 * usdc, 900_000 * usdc]);
        snap.uni_v2.fee_bps.extend_from_slice(&[10, 30]);
        snap.uni_v2
            .gas_overhead
            .extend_from_slice(&[95_000, 95_000]);

        snap.aero_v2.pool_ids.push(PoolId(2));
        snap.aero_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(42)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(1_000_000 * usdc)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(1_008_000 * usdc)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(usdc)));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(usdc)));
        snap.aero_v2.fee_ppm.push(1_000);
        snap.validate_invariants().unwrap();

        let p0 = CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(0),
                    token_in: TokenId(0),
                    token_out: TokenId(2)
                },
                PathHop {
                    pool_id: PoolId(1),
                    token_in: TokenId(2),
                    token_out: TokenId(1)
                },
            ],
            heuristic_score: 100,
        };
        let p1 = CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(0),
                    token_in: TokenId(0),
                    token_out: TokenId(2)
                },
                PathHop {
                    pool_id: PoolId(2),
                    token_in: TokenId(2),
                    token_out: TokenId(1)
                },
            ],
            heuristic_score: 95,
        };
        let p2 = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(3),
                token_in: TokenId(0),
                token_out: TokenId(1),
            }],
            heuristic_score: 90,
        };
        let amount_in = U256::from(60 * eth);
        let paths = [&p0, &p1, &p2];

        let mut cache = Stage3PathModelCache::new(amount_in);
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        let model_ids: Vec<usize> = paths
            .iter()
            .map(|p| usize::try_from(cache.intern_path_id(p)).unwrap())
            .collect();
        let (coupled_iw, coupled_iters) = cache
            .solve_fw_coupled_f64(
                SnapshotView::base(&snap),
                &paths,
                &model_ids,
                &mut hop_cache,
            )
            .expect("coupled f64 Pairwise FW should succeed on same-direction shared CLMM DAG");
        assert!(coupled_iters > 0);
        let coupled_cand = materialize_split_candidate(
            &paths,
            &coupled_iw,
            ConvexBackendUsed::DualDecompositionFrankWolfe,
            coupled_iters,
            0.0,
        )
        .unwrap();
        let weight_sum: u64 = coupled_cand.weights.iter().copied().sum();
        assert!(
            weight_sum <= SPLIT_WEIGHT_SCALE
                && SPLIT_WEIGHT_SCALE.saturating_sub(weight_sum)
                    <= u64::try_from(paths.len()).unwrap(),
            "weight sum {weight_sum} drifted from SPLIT_WEIGHT_SCALE={SPLIT_WEIGHT_SCALE}"
        );
        let exact_fw_cand = solve_projected_frank_wolfe_with_cache(
            SnapshotView::base(&snap),
            &paths,
            amount_in,
            &mut hop_cache,
        )
        .unwrap();

        let replay_out = |cand: &ContinuousSplitCandidate| -> U256 {
            let refs: Vec<&CandidatePath> = cand.paths.iter().collect();
            let amts =
                crate::replay::quantize_split_amounts_u256(amount_in, &cand.weights, 0).unwrap();
            crate::replay::replay_split_sequential(&snap, Chain::Base, &refs, &amts, 50)
                .unwrap()
                .total_amount_out
        };
        let out_coupled = replay_out(&coupled_cand);
        let out_exact = replay_out(&exact_fw_cand);
        let diff = out_coupled.abs_diff(out_exact);
        assert!(
            diff.saturating_mul(U256::from(200u64)) <= out_exact,
            "coupled f64 FW output {out_coupled} differed >0.5% from exact PoolStateOverlay FW {out_exact}"
        );

        // (b) Opposite-direction shared-pool fallback: Pool 1 traversed both MID->USDC and USDC->MID.
        let opp_p0 = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(1),
                token_in: TokenId(2),
                token_out: TokenId(1),
            }],
            heuristic_score: 50,
        };
        let opp_p1 = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(1),
                token_in: TokenId(1),
                token_out: TokenId(2),
            }],
            heuristic_score: 50,
        };
        let opp_paths = [&opp_p0, &opp_p1];
        let opp_ids: Vec<usize> = opp_paths
            .iter()
            .map(|p| usize::try_from(cache.intern_path_id(p)).unwrap())
            .collect();
        assert!(
            cache
                .solve_fw_coupled_f64(
                    SnapshotView::base(&snap),
                    &opp_paths,
                    &opp_ids,
                    &mut hop_cache
                )
                .is_none(),
            "opposite-direction shared pool must fall back cleanly from coupled f64 FW"
        );

        // (c) Curve metapool fallback: `is_curve_metapool` true => `solve_fw_coupled_f64` returns `None`.
        let wad = U256::from(10u64.pow(18));
        let meta_tokens = vec![
            make_token_meta(1, 18, eth),
            make_token_meta(2, 18, eth),
            make_token_meta(3, 18, eth),
        ];
        let meta_csr = PoolGraphCsr::build(
            3,
            &[&[TokenId(0), TokenId(1)], &[TokenId(1), TokenId(2)]],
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
            ],
        )
        .unwrap();
        let meta_bm = PoolBitmaps::from_csr(&meta_csr);
        let mut meta_snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            meta_tokens,
            meta_csr,
            meta_bm,
        );
        let tbl = &mut meta_snap.curve_ng;
        tbl.pool_ids.extend_from_slice(&[PoolId(0), PoolId(1)]);
        tbl.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(50)),
            AddressBytes::from(Address::repeat_byte(51)),
        ]);
        tbl.coin_range
            .extend_from_slice(&[RangeU32 { start: 0, len: 2 }, RangeU32 { start: 2, len: 2 }]);
        tbl.balances = vec![U256Bytes::from(U256::from(100_000) * wad); 4];
        tbl.stored_rates = vec![U256Bytes::from(wad); 4];
        tbl.initial_a.extend_from_slice(&[1_000, 1_000]);
        tbl.future_a.extend_from_slice(&[1_000, 1_000]);
        tbl.initial_a_time.extend_from_slice(&[0, 0]);
        tbl.future_a_time.extend_from_slice(&[0, 0]);
        tbl.fee.extend_from_slice(&[4_000_000, 4_000_000]);
        tbl.offpeg_fee_multiplier.extend_from_slice(&[0, 0]);
        tbl.admin_fee.extend_from_slice(&[0, 0]);
        tbl.flavor
            .extend_from_slice(&[CurveStableFlavor::StableNg, CurveStableFlavor::MetaPool]);
        tbl.base_pool_id
            .extend_from_slice(&[hpm_pool_state::NO_LINKED_POOL, 0]);
        tbl.base_virtual_price
            .extend_from_slice(&[U256Bytes::from(U256::ZERO), U256Bytes::from(wad)]);
        tbl.lp_total_supply.extend_from_slice(&[
            U256Bytes::from(U256::from(200_000) * wad),
            U256Bytes::from(U256::ZERO),
        ]);
        meta_snap.validate_invariants().unwrap();

        assert!(!is_curve_metapool(&meta_snap, PoolId(0)));
        assert!(is_curve_metapool(&meta_snap, PoolId(1)));
        let mp0 = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(0),
                token_in: TokenId(0),
                token_out: TokenId(1),
            }],
            heuristic_score: 10,
        };
        let mp1 = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(1),
                token_in: TokenId(1),
                token_out: TokenId(2),
            }],
            heuristic_score: 10,
        };
        let mut meta_cache = Stage3PathModelCache::new(U256::from(100) * wad);
        let mut meta_hop_cache = PreparedHopQuoteCache::new(&meta_snap);
        let meta_paths = [&mp0, &mp1];
        let meta_ids: Vec<usize> = meta_paths
            .iter()
            .map(|p| usize::try_from(meta_cache.intern_path_id(p)).unwrap())
            .collect();
        assert!(
            meta_cache
                .solve_fw_coupled_f64(
                    SnapshotView::base(&meta_snap),
                    &meta_paths,
                    &meta_ids,
                    &mut meta_hop_cache
                )
                .is_none(),
            "Curve metapool must fall back cleanly from coupled f64 FW"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs deep-CLMM $1k-scale fixture to verify 8.0*s_in horizon cap and Clarabel convergence"
    )]
    fn trade_scale_clmm_horizon_fixes_small_trade_clarabel_and_preserves_precision() {
        let eth = 1_000_000_000_000_000_000u128;
        let usdc = 1_000_000u128;
        // Token 0 = USDC (6d), Token 1 = WETH (18d), Token 2 = USDbC (6d)
        // Deep CLMM pool 0 has huge hydrated liquidity (~1000x larger than a $1k trade),
        // plus a secondary 2-hop route so Clarabel (not just 1D KKT) exercises the hypograph!
        let tokens = vec![
            make_token_meta(1, 6, eth),
            make_token_meta(2, 18, 3_000 * eth),
            make_token_meta(3, 6, eth),
        ];
        let pairs: [&[TokenId]; 3] = [
            &[TokenId(1), TokenId(0)], // Pool 0: WETH (t0) / USDC (t1) deep UniV3 CLMM
            &[TokenId(0), TokenId(2)], // Pool 1: USDC / USDbC UniV2
            &[TokenId(2), TokenId(1)], // Pool 2: USDbC / WETH UniV2
        ];
        let flags = PoolFlags::default();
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
        ];
        let csr = PoolGraphCsr::build(3, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            tokens,
            csr,
            bitmaps,
        );

        let active_tick = -196_255;
        let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).unwrap();
        let tick_entries = [
            (-210_000, 300_000_000_000_000_000_000i128),
            (-204_000, 200_000_000_000_000_000_000i128),
            (-188_000, -200_000_000_000_000_000_000i128),
            (-182_000, -300_000_000_000_000_000_000i128),
        ];
        let range = snap.uni_v3.ticks.push_page(&tick_entries).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(0));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(60)));
        snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
        snap.uni_v3.tick.push(active_tick);
        snap.uni_v3.liquidity.push(500_000_000_000_000_000_000);
        snap.uni_v3.fee_ppm.push(500);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(range);
        snap.uni_v3
            .hydrated_word_bounds
            .push(hpm_pool_state::TickWordCoverage::inclusive(-90, -70));

        snap.uni_v2
            .pool_ids
            .extend_from_slice(&[PoolId(1), PoolId(2)]);
        snap.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(61)),
            AddressBytes::from(Address::repeat_byte(62)),
        ]);
        snap.uni_v2
            .reserve0
            .extend_from_slice(&[10_000_000 * usdc, 10_000_000 * usdc]);
        snap.uni_v2
            .reserve1
            .extend_from_slice(&[10_000_000 * usdc, 3_333 * eth]);
        snap.uni_v2.fee_bps.extend_from_slice(&[5, 5]);
        snap.uni_v2
            .gas_overhead
            .extend_from_slice(&[95_000, 95_000]);
        snap.validate_invariants().unwrap();

        // Small $1k USDC -> WETH trade (`1_000 * 1e6`).
        let amount_in = U256::from(1_000 * usdc);
        let amount_in_f64 = u256_to_f64(amount_in);
        let unique_tokens = [TokenId(0), TokenId(1), TokenId(2)];
        let scales = compute_token_scales(
            SnapshotView::base(&snap),
            &unique_tokens,
            &[PoolId(0), PoolId(1), PoolId(2)],
            0,
            amount_in_f64,
        );
        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        let cone = build_clmm_hypograph(
            SnapshotView::base(&snap),
            PoolId(0),
            PoolKindTag::UniV3,
            0,
            &[TokenId(1), TokenId(0)],
            &[1, 0],
            &[(TokenId(0), TokenId(1))],
            &scales,
            &mut hop_cache,
        )
        .unwrap();
        let edges = match cone {
            PoolConeSpec::DirectedHypograph { edges } => edges,
            PoolConeSpec::ConstantProductSocp { .. } | PoolConeSpec::WeightedPowerCone { .. } => {
                SmallVec::new()
            }
        };
        assert_eq!(edges.len(), 1);
        let first_edge = edges.first().unwrap();
        assert!(
            first_edge.max_in <= amount_in_f64 * 8.05,
            "CLMM hypograph horizon {} should be capped to <= 8.0 * s_in ({})",
            first_edge.max_in,
            amount_in_f64 * 8.0
        );

        let direct = PathHop {
            pool_id: PoolId(0),
            token_in: TokenId(0),
            token_out: TokenId(1),
        };
        let graph = CandidateSubgraph {
            src: TokenId(0),
            dst: TokenId(1),
            pools: smallvec![PoolId(0), PoolId(1), PoolId(2)],
            paths: smallvec![
                CandidatePath {
                    hops: smallvec![direct],
                    heuristic_score: 100,
                },
                CandidatePath {
                    hops: smallvec![
                        PathHop {
                            pool_id: PoolId(1),
                            token_in: TokenId(0),
                            token_out: TokenId(2)
                        },
                        PathHop {
                            pool_id: PoolId(2),
                            token_in: TokenId(2),
                            token_out: TokenId(1)
                        },
                    ],
                    heuristic_score: 80,
                },
            ],
            pools_scanned: 3,
        };
        let solved = solve_clarabel_conic(
            &snap,
            &graph,
            amount_in,
            SolveBudget::DETERMINISTIC,
            &mut RoutingScratchpad::new(),
        )
        .expect("1k-scale CLMM trade must converge cleanly with trade-scale hypograph horizon");
        let path_refs: Vec<&CandidatePath> = solved.paths.iter().collect();
        let amts =
            crate::replay::quantize_split_amounts_u256(amount_in, &solved.weights, 0).unwrap();
        let replayed =
            crate::replay::replay_split_sequential(&snap, Chain::Base, &path_refs, &amts, 50)
                .unwrap();
        let direct_quote = quote_single_hop_readonly(&snap, direct, amount_in)
            .unwrap()
            .amount_out;
        assert!(
            replayed.total_amount_out >= direct_quote,
            "1k CLMM conic replay {} should be >= direct quote {}",
            replayed.total_amount_out,
            direct_quote
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs 3-pool shared-nonterminal CP fixture and verifies exact 312e6 sequential replay parity in both path orderings"
    )]
    fn coupled_fw_preserves_exact_sequential_pricing_for_shared_nonterminal_prefix() {
        // Codex P2 #1 counterexample (scaled by 1e6 to eliminate integer truncation):
        //   input = 100e6
        //   Pool 0 (shared nonterminal prefix, 0-fee CP): (100e6, 100e6)  [T0 -> T1]
        //   Pool 1 (downstream leg A, 0-fee CP):          (10e6, 324e6)   [T1 -> T2]
        //   Pool 2 (downstream leg B, 0-fee CP):          (10e6, 100e6)   [T1 -> T2]
        // Proportional prefix pricing picks ~70/30 -> replays to ~307.565e6.
        // Exact sequential pricing picks ~53.846/46.154 (or ~17.647/82.353 when reversed) ->
        // replays to the global sequential optimum 312.0e6!
        let scale = 1_000_000u128;
        let tokens = vec![
            make_token_meta(1, 6, scale),
            make_token_meta(2, 6, scale),
            make_token_meta(3, 6, scale),
        ];
        let flags = PoolFlags::default();
        let csr = PoolGraphCsr::build(
            3,
            &[
                &[TokenId(0), TokenId(1)],
                &[TokenId(1), TokenId(2)],
                &[TokenId(1), TokenId(2)],
            ],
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
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 2,
                },
            ],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            tokens,
            csr,
            bitmaps,
        );
        snap.uni_v2
            .pool_ids
            .extend_from_slice(&[PoolId(0), PoolId(1), PoolId(2)]);
        snap.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(70)),
            AddressBytes::from(Address::repeat_byte(71)),
            AddressBytes::from(Address::repeat_byte(72)),
        ]);
        snap.uni_v2
            .reserve0
            .extend_from_slice(&[100 * scale, 10 * scale, 10 * scale]);
        snap.uni_v2
            .reserve1
            .extend_from_slice(&[100 * scale, 324 * scale, 100 * scale]);
        snap.uni_v2.fee_bps.extend_from_slice(&[0, 0, 0]);
        snap.uni_v2
            .gas_overhead
            .extend_from_slice(&[90_000, 90_000, 90_000]);
        snap.validate_invariants().unwrap();

        let shared_prefix = PathHop {
            pool_id: PoolId(0),
            token_in: TokenId(0),
            token_out: TokenId(1),
        };
        let path_big = CandidatePath {
            hops: smallvec![
                shared_prefix,
                PathHop {
                    pool_id: PoolId(1),
                    token_in: TokenId(1),
                    token_out: TokenId(2),
                },
            ],
            heuristic_score: 100,
        };
        let path_small = CandidatePath {
            hops: smallvec![
                shared_prefix,
                PathHop {
                    pool_id: PoolId(2),
                    token_in: TokenId(1),
                    token_out: TokenId(2),
                },
            ],
            heuristic_score: 80,
        };
        let amount_in = U256::from(100 * scale);

        // Verify BOTH canonical orderings `[path_big, path_small]` AND `[path_small, path_big]`
        // hit the exact `312e6` sequential optimum (strictly beating the `307.565e6` proportional
        // split!).
        for (label, paths) in [
            ("big_then_small", [&path_big, &path_small]),
            ("small_then_big", [&path_small, &path_big]),
        ] {
            let mut cache = Stage3PathModelCache::new(amount_in);
            let mut hop_cache = PreparedHopQuoteCache::new(&snap);
            let model_ids: Vec<usize> = paths
                .iter()
                .map(|p| usize::try_from(cache.intern_path_id(p)).unwrap())
                .collect();
            let (iw, iters) = cache
                .solve_fw_coupled_f64(
                    SnapshotView::base(&snap),
                    &paths,
                    &model_ids,
                    &mut hop_cache,
                )
                .expect("coupled f64 FW must solve shared-nonterminal CP prefix cleanly");
            assert!(iters > 0);
            let cand = materialize_split_candidate(
                &paths,
                &iw,
                ConvexBackendUsed::DualDecompositionFrankWolfe,
                iters,
                0.0,
            )
            .unwrap();
            let cand_refs: Vec<&CandidatePath> = cand.paths.iter().collect();
            let amts =
                crate::replay::quantize_split_amounts_u256(amount_in, &cand.weights, 0).unwrap();
            let replayed =
                crate::replay::replay_split_sequential(&snap, Chain::Base, &cand_refs, &amts, 50)
                    .unwrap();
            assert!(
                replayed.total_amount_out >= U256::from(311_990_000u128),
                "{label}: expected sequential optimum ~312_000_000, got {} (weights={:?})",
                replayed.total_amount_out,
                cand.weights
            );
            assert!(
                replayed.total_amount_out <= U256::from(312_000_000u128),
                "{label}: output {} cannot exceed exact analytical optimum 312_000_000",
                replayed.total_amount_out
            );
        }
    }

    #[test]
    fn direct_1d_kkt_hypograph_uses_scale_relative_slopes_and_preserves_small_slope_cap() {
        // Codex P2 #2 counterexample: 18-decimal -> 6-decimal style tiny slopes (`1e-18` vs
        // `5e-19`) with horizontal output cap `max_out = 550.0` at `max_in = 1e21`.
        // An absolute `1e-15` slope tolerance merged `5e-19` and `0.0` into `1e-18`, reporting
        // `1000.0` instead of `550.0`!
        let cuts = vec![(1e-18_f64, 0.0_f64), (5e-19_f64, 50.0_f64)];
        let max_in = 1e21_f64;

        // Case 1: exact boundary cap `max_out = 550.0` (both positive-slope cuts active)
        let (segs_550, spot_550) = build_hypograph_envelope_segments(&cuts, max_in, 550.0)
            .expect("small-slope hypograph must build cleanly");
        assert_eq!(segs_550.len(), 2, "must keep both 1e-18 and 5e-19 segments");
        assert!((spot_550 - 1e-18).abs() <= 1e-30);

        let build_model = |max_out: f64| -> Vec<ConicPoolModel> {
            vec![ConicPoolModel {
                pool_id: PoolId(0),
                local_tokens: smallvec![0, 1],
                token_ids: smallvec![TokenId(0), TokenId(1)],
                col_offset: 0,
                cone: PoolConeSpec::DirectedHypograph {
                    edges: smallvec![HypographEdge {
                        slot_in: 0,
                        slot_out: 1,
                        max_in,
                        max_out,
                        cuts: SmallVec::from_slice(&cuts),
                    }],
                },
                series_hops: SmallVec::new(),
            }]
        };

        // Compare 1D KKT direct solver directly against Clarabel on BOTH `max_out = 550.0`
        // (second cut binds) and `max_out = 400.0` (horizontal cap `slope == 0.0` binds strictly
        // before `max_in`)!
        for (max_out, expected_out) in [(550.0_f64, 550.0_f64), (400.0_f64, 400.0_f64)] {
            let models = build_model(max_out);
            let token_scales = [max_in, expected_out];
            let total_vars = 4usize; // 2 edge cols (in, out) + 2 psi cols (psi_src, psi_dst)
            let (_, _, kkt_scaled_out) =
                solve_1d_kkt_conic(&models, &token_scales, 0, 1, total_vars, max_in)
                    .expect("1D KKT fast path must solve small-slope hypograph");
            let kkt_native_out = kkt_scaled_out * token_scales[1];
            assert!(
                kkt_native_out <= max_out + 1e-9,
                "1D KKT output {kkt_native_out} exceeded max_out {max_out}"
            );
            assert!(
                (kkt_native_out - expected_out).abs() <= 1e-6 * expected_out,
                "1D KKT output {kkt_native_out} diverged from exact optimum {expected_out}"
            );

            let (_, _, clarabel_scaled_out) = solve_conic_instance(
                &models,
                &token_scales,
                2,
                0,
                1,
                2,
                total_vars,
                SolveBudget::DETERMINISTIC,
                &mut RoutingScratchpad::new(),
            )
            .expect("Clarabel reference solve must succeed");
            let clarabel_native_out = clarabel_scaled_out * token_scales[1];
            assert!(
                (kkt_native_out - clarabel_native_out).abs() <= 1e-4 * expected_out,
                "1D KKT ({kkt_native_out}) must match Clarabel ({clarabel_native_out}) for max_out={max_out}"
            );
        }
    }

    fn build_slippage_aware_multihop_test_snapshot() -> PoolSnapshot {
        let weth_1e18 = 1_000_000_000_000_000_000u128;
        let usdc_1e6 = 1_000_000u128;
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x01)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x02)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x03)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let p0 = [TokenId(0), TokenId(2)];
        let p1 = [TokenId(2), TokenId(1)];
        let p2 = [TokenId(0), TokenId(1)];
        let csr = PoolGraphCsr::build(
            3,
            &[p0.as_slice(), p1.as_slice(), p2.as_slice()],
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
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 2,
                },
            ],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(make_test_block()),
            tokens,
            csr,
            bitmaps,
        );
        snap.uni_v2
            .pool_ids
            .extend_from_slice(&[PoolId(0), PoolId(1), PoolId(2)]);
        snap.uni_v2.addresses.extend_from_slice(&[
            AddressBytes::from(Address::repeat_byte(0x81)),
            AddressBytes::from(Address::repeat_byte(0x82)),
            AddressBytes::from(Address::repeat_byte(0x83)),
        ]);
        snap.uni_v2.reserve0.extend_from_slice(&[
            800u128 * weth_1e18,
            5_000_000u128 * usdc_1e6,
            500u128 * weth_1e18,
        ]);
        snap.uni_v2.reserve1.extend_from_slice(&[
            2_400_000u128 * usdc_1e6,
            5_000_000u128 * usdc_1e6,
            1_500_000u128 * usdc_1e6,
        ]);
        snap.uni_v2.fee_bps.extend_from_slice(&[10, 5, 30]);
        snap.uni_v2
            .gas_overhead
            .extend_from_slice(&[95_000, 95_000, 95_000]);
        snap.validate_invariants().unwrap();
        snap
    }

    #[test]
    fn stage3_model_cache_slippage_aware_multihop_split_beats_zero_slippage_under_guaranteed_replay()
     {
        // Reproduces the exact 2-hop (WETH->USDT->USDC) vs 1-hop (WETH->USDC) UniV2 topology
        // from `dust_flooded_10k_and_50k_hubs_preserve_optimal_route_and_never_miss_executable_route`
        // under `max_slippage_bps = 50` (`HopInput::Guaranteed`).
        let weth_1e18 = 1_000_000_000_000_000_000u128;
        let snap = build_slippage_aware_multihop_test_snapshot();

        let two_hop = CandidatePath {
            hops: smallvec![
                PathHop {
                    pool_id: PoolId(0),
                    token_in: TokenId(0),
                    token_out: TokenId(2),
                },
                PathHop {
                    pool_id: PoolId(1),
                    token_in: TokenId(2),
                    token_out: TokenId(1),
                },
            ],
            heuristic_score: 100,
        };
        let direct = CandidatePath {
            hops: smallvec![PathHop {
                pool_id: PoolId(2),
                token_in: TokenId(0),
                token_out: TokenId(1),
            }],
            heuristic_score: 90,
        };
        let path_refs = [&two_hop, &direct];
        let amount_in = U256::from(50u128 * weth_1e18);

        let mut hop_cache = PreparedHopQuoteCache::new(&snap);
        let mut zero_slip = Stage3PathModelCache::with_slippage(amount_in, 0);
        let mut slip_50 = Stage3PathModelCache::with_slippage(amount_in, 50);

        let cand_zero = zero_slip
            .solve_fast_split_candidate(SnapshotView::base(&snap), &path_refs, &mut hop_cache)
            .unwrap();
        let cand_50 = slip_50
            .solve_fast_split_candidate(SnapshotView::base(&snap), &path_refs, &mut hop_cache)
            .unwrap();

        // Zero-slippage parity check: `with_slippage(amount_in, 0)` matches `new(amount_in)`.
        let mut default_cache = Stage3PathModelCache::new(amount_in);
        let cand_default = default_cache
            .solve_fast_split_candidate(SnapshotView::base(&snap), &path_refs, &mut hop_cache)
            .unwrap();
        assert_eq!(cand_zero.weights, cand_default.weights);

        let refs_zero: SmallVec<[&CandidatePath; 2]> = cand_zero.paths.iter().collect();
        let refs_50: SmallVec<[&CandidatePath; 2]> = cand_50.paths.iter().collect();
        let out_zero = crate::replay::replay_weighted_split_at_guaranteed_inputs(
            &snap,
            Chain::Base,
            &refs_zero,
            &cand_zero.weights,
            amount_in,
            50,
        )
        .unwrap()
        .total_amount_out;
        let out_50 = crate::replay::replay_weighted_split_at_guaranteed_inputs(
            &snap,
            Chain::Base,
            &refs_50,
            &cand_50.weights,
            amount_in,
            50,
        )
        .unwrap()
        .total_amount_out;

        // Under 50 bps intermediate guaranteed-input slippage, optimizing the real guaranteed
        // objective shifts ~0.66 WETH from the 2-hop path to the 1-hop path and yields > $4 more!
        assert!(
            out_50 > out_zero + U256::from(4_000_000u64),
            "slippage-aware Stage3PathModelCache ({out_50}) must beat zero-slippage seed ({out_zero}) by > 4 USDC"
        );
    }

    /// Reference uncached Pairwise Projected Frank-Wolfe (exact `e892d2d` algorithm without
    /// `PreparedHopQuoteCache`, incremental gradients, or prefix checkpointing).
    #[expect(
        clippy::too_many_lines,
        reason = "exact uncached Frank-Wolfe reference for differential equivalence proofs"
    )]
    fn solve_projected_frank_wolfe_uncached_ref(
        snapshot: &PoolSnapshot,
        paths: &[&CandidatePath],
        amount_in: U256,
    ) -> Result<ContinuousSplitCandidate, RoutingError> {
        let k = paths.len();
        let total_f = u256_to_f64(amount_in);
        if k == 0 || !total_f.is_finite() || total_f <= 0.0 {
            return Err(RoutingError::Infeasible("invalid inputs".to_owned()));
        }
        let mut cp_params: SmallVec<[Option<CpPathParams>; MAX_CANDIDATE_PATHS]> =
            SmallVec::with_capacity(k);
        for &path in paths {
            cp_params.push(CpPathParams::extract(SnapshotView::base(snapshot), path));
        }

        let mut best_idx = 0usize;
        let mut best_val = 0.0_f64;
        for (idx, &path) in paths.iter().enumerate() {
            let v = evaluate_single_path_f64(snapshot, Some(path), amount_in);
            if v > best_val {
                best_val = v;
                best_idx = idx;
            }
        }
        if best_val <= 0.0 {
            let quarter = amount_in
                .checked_div(U256::from(4u64))
                .unwrap_or(U256::ZERO)
                .max(U256::from(1u64));
            for (idx, &path) in paths.iter().enumerate() {
                let v = evaluate_single_path_f64(snapshot, Some(path), quarter);
                if v > best_val {
                    best_val = v;
                    best_idx = idx;
                }
            }
        }

        let mut alpha: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::from_elem(0.0, k);
        if let Some(slot) = alpha.get_mut(best_idx) {
            *slot = 1.0;
        }
        let mut overlay = PoolStateOverlay::new(snapshot);
        let mut cur_obj =
            evaluate_coupled_simplex_f64_with_overlay(&mut overlay, paths, &alpha, total_f, 0);
        let mut iters = 0u32;

        let uncached_marginal = |path: &CandidatePath, cp_opt: Option<CpPathParams>, at_in: f64| {
            if let Some(cp) = cp_opt {
                return cp.marginal_rate(at_in);
            }
            let step = (total_f * 1e-4).max(1.0);
            let x1 = at_in.max(0.0);
            let x2 = x1 + step;
            let Some(u2) = f64_to_u256_approx(x2) else {
                return 0.0;
            };
            let y2 = evaluate_single_path_f64(snapshot, Some(path), u2);
            if y2 <= 0.0 {
                return 0.0;
            }
            let y1 = if x1 <= 1.0 {
                0.0
            } else {
                f64_to_u256_approx(x1)
                    .map_or(0.0, |u1| evaluate_single_path_f64(snapshot, Some(path), u1))
            };
            ((y2 - y1) / step).max(0.0)
        };

        for iter in 0u32..32 {
            iters = iter.saturating_add(1);
            let mut grad: SmallVec<[f64; MAX_CANDIDATE_PATHS]> = SmallVec::with_capacity(k);
            for (p_idx, (&path, &cp_opt)) in paths.iter().zip(cp_params.iter()).enumerate() {
                let cur_in = alpha.get(p_idx).copied().unwrap_or(0.0) * total_f;
                grad.push(uncached_marginal(path, cp_opt, cur_in));
            }
            let Some((fw_idx, &fw_grad)) =
                grad.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))
            else {
                break;
            };
            let away_choice = grad
                .iter()
                .enumerate()
                .filter(|(idx, _)| alpha.get(*idx).copied().unwrap_or(0.0) > 1e-4)
                .min_by(|a, b| a.1.total_cmp(b.1));
            let Some((away_idx, &away_grad)) = away_choice else {
                break;
            };
            if fw_idx == away_idx || (fw_grad - away_grad) <= fw_grad.abs() * 1e-4 {
                break;
            }
            let max_step = alpha.get(away_idx).copied().unwrap_or(0.0);
            if max_step <= 1e-5 {
                break;
            }

            let mut best_gamma = 0.0_f64;
            let mut best_cand_obj = cur_obj;
            let mut step = max_step * 0.5;
            if let (Some(a_fw), Some(a_away)) =
                (alpha.get(fw_idx).copied(), alpha.get(away_idx).copied())
            {
                for _ in 0..8u8 {
                    if let Some(sf) = alpha.get_mut(fw_idx) {
                        *sf = a_fw + step;
                    }
                    if let Some(sa) = alpha.get_mut(away_idx) {
                        *sa = (a_away - step).max(0.0);
                    }
                    let val = evaluate_coupled_simplex_f64_with_overlay(
                        &mut overlay,
                        paths,
                        &alpha,
                        total_f,
                        0,
                    );
                    if val > best_cand_obj {
                        best_cand_obj = val;
                        best_gamma = step;
                    }
                    step *= 0.5;
                }
                if let Some(sf) = alpha.get_mut(fw_idx) {
                    *sf = a_fw;
                }
                if let Some(sa) = alpha.get_mut(away_idx) {
                    *sa = a_away;
                }
            }
            if best_gamma <= 0.0 {
                break;
            }
            if let Some(sf) = alpha.get_mut(fw_idx) {
                *sf += best_gamma;
            }
            if let Some(sa) = alpha.get_mut(away_idx) {
                *sa = (*sa - best_gamma).max(0.0);
            }
            cur_obj = best_cand_obj;
        }

        let mut active: SmallVec<[(usize, f64); MAX_CANDIDATE_PATHS]> = alpha
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, a)| *a > 1e-4)
            .collect();
        active.sort_by(|a, b| b.1.total_cmp(&a.1));
        let active_sum: f64 = active.iter().take(8).map(|(_, a)| *a).sum();
        let mut out_paths: SmallVec<[CandidatePath; 8]> = SmallVec::new();
        let mut out_weights: SmallVec<[u64; 8]> = SmallVec::new();
        for (idx, a) in active.into_iter().take(8) {
            if let Some(&path) = paths.get(idx) {
                let w = f64_fraction_to_weight(a / active_sum, SPLIT_WEIGHT_SCALE);
                if w > 0 {
                    out_paths.push(path.clone());
                    out_weights.push(w);
                }
            }
        }
        Ok(ContinuousSplitCandidate {
            backend: ConvexBackendUsed::DualDecompositionFrankWolfe,
            paths: out_paths,
            weights: out_weights,
            iterations: iters,
            relaxed_objective_out: cur_obj,
        })
    }

    #[expect(
        clippy::too_many_lines,
        clippy::arithmetic_side_effects,
        reason = "constructs bounded multi-protocol shared-hub non-CP test graph (CurveNg/Balancer/UniV3/Pendle/GyroE)"
    )]
    fn build_non_cp_fw_test_graph(num_pools: u32) -> (PoolSnapshot, Vec<CandidatePath>) {
        use alloy_primitives::I256;
        use hpm_pool_state::{
            B256Bytes, BalancerFlavor, CurveStableFlavor, GyroFlavor, I256Bytes, NO_LINKED_POOL,
            TickWordCoverage,
        };
        use hpm_protocols::math::{gyro::derive_eclp_params, pendle::IMPLIED_RATE_TIME};

        let make_addr = |id: u32| -> AddressBytes {
            let mut b = [0u8; 20];
            b[0] = 0xCC;
            let le = id.to_le_bytes();
            b[16..20].copy_from_slice(&le);
            AddressBytes::from(Address::new(b))
        };

        let num_tokens = 7u32;
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|i| TokenMeta {
                address: make_addr(100 + i),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();

        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(usize::try_from(num_pools).unwrap());
        let mut locators: Vec<PoolLocator> =
            Vec::with_capacity(usize::try_from(num_pools).unwrap());
        let [mut c_row, mut b_row, mut v_row, mut p_row, mut g_row] = [0u32; 5];

        for p in 0..num_pools {
            let pair = if p < num_pools / 3 {
                [TokenId(0), TokenId(1)]
            } else if p < (2 * num_pools) / 3 {
                [TokenId(0), TokenId(2 + (p % 5))]
            } else {
                [TokenId(2 + (p % 5)), TokenId(1)]
            };
            pairs.push(pair);
            let (tag, row_index) = match p % 5 {
                0 => {
                    let r = c_row;
                    c_row += 1;
                    (PoolKindTag::CurveNg, r)
                }
                1 => {
                    let r = b_row;
                    b_row += 1;
                    (PoolKindTag::Balancer, r)
                }
                2 => {
                    let r = v_row;
                    v_row += 1;
                    (PoolKindTag::UniV3, r)
                }
                3 => {
                    let r = p_row;
                    p_row += 1;
                    (PoolKindTag::Pendle, r)
                }
                _ => {
                    let r = g_row;
                    g_row += 1;
                    (PoolKindTag::GyroElliptic, r)
                }
            };
            locators.push(PoolLocator {
                protocol_tag: tag,
                flags,
                row_index,
            });
        }

        let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &slices, locators.clone()).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..num_pools);
        let now = 1_750_000_000u64;
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 1,
                block_number: 22_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x55)),
                parent_hash: B256Bytes::from(B256::repeat_byte(0x54)),
                state_root: B256Bytes::from(B256::repeat_byte(0x53)),
                timestamp: now,
            },
            tokens,
            csr,
            bitmaps,
        );

        let eclp = derive_eclp_params(
            I256::try_from(707_106_781_186_547_524i128).unwrap(),
            I256::try_from(707_106_781_186_547_524i128).unwrap(),
            I256::try_from(950_000_000_000_000_000i128).unwrap(),
            I256::try_from(1_050_000_000_000_000_000i128).unwrap(),
            I256::try_from(2_000_000_000_000_000_000i128).unwrap(),
        )
        .unwrap();

        let wad_u256 = U256::from(WAD);
        for (idx, loc) in locators.iter().enumerate() {
            let pid_u32 = u32::try_from(idx).unwrap();
            let pid = PoolId(pid_u32);
            let depth_units = 400_000u64 + (u64::from(pid_u32) % 7) * 15_000;
            let depth = U256::from(depth_units) * wad_u256;
            match loc.protocol_tag {
                PoolKindTag::CurveNg => {
                    let start = u32::try_from(snap.curve_ng.balances.len()).unwrap();
                    snap.curve_ng.pool_ids.push(pid);
                    snap.curve_ng.addresses.push(make_addr(10_000 + pid_u32));
                    snap.curve_ng.coin_range.push(RangeU32 { start, len: 2 });
                    snap.curve_ng.balances.push(U256Bytes::from(depth));
                    snap.curve_ng
                        .balances
                        .push(U256Bytes::from(depth + U256::from(2_000u64) * wad_u256));
                    snap.curve_ng.stored_rates.push(U256Bytes::from(wad_u256));
                    snap.curve_ng.stored_rates.push(U256Bytes::from(wad_u256));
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
                }
                PoolKindTag::Balancer => {
                    let start = u32::try_from(snap.balancer.balances.len()).unwrap();
                    snap.balancer.pool_ids.push(pid);
                    snap.balancer.addresses.push(make_addr(10_000 + pid_u32));
                    snap.balancer.token_range.push(RangeU32 { start, len: 2 });
                    snap.balancer.balances.push(U256Bytes::from(depth));
                    snap.balancer.balances.push(U256Bytes::from(depth));
                    snap.balancer.weights_wad.push(U256Bytes::from(U256::ZERO));
                    snap.balancer.weights_wad.push(U256Bytes::from(U256::ZERO));
                    snap.balancer
                        .scaling_factors
                        .push(U256Bytes::from(wad_u256));
                    snap.balancer
                        .scaling_factors
                        .push(U256Bytes::from(wad_u256));
                    snap.balancer.swap_fee_wad.push(1_000_000_000_000_000);
                    snap.balancer.amplification.push(200_000);
                    snap.balancer.flavor.push(BalancerFlavor::StableSurge);
                    snap.balancer.amp_precision.push(1_000);
                    snap.balancer.max_surge_fee_wad.push(50_000_000_000_000_000);
                    snap.balancer
                        .surge_threshold_wad
                        .push(100_000_000_000_000_000);
                    snap.balancer
                        .virtual_balance_0
                        .push(U256Bytes::from(U256::ZERO));
                    snap.balancer
                        .virtual_balance_1
                        .push(U256Bytes::from(U256::ZERO));
                }
                PoolKindTag::UniV3 => {
                    let liq: i128 = 20_000_000_000_000_000_000_000;
                    let range = snap
                        .uni_v3
                        .ticks
                        .push_page(&[
                            (-6000, liq),
                            (-1200, liq),
                            (-120, liq),
                            (120, -liq),
                            (1200, -liq),
                            (6000, -liq),
                        ])
                        .unwrap();
                    snap.uni_v3.pool_ids.push(pid);
                    snap.uni_v3.addresses.push(make_addr(10_000 + pid_u32));
                    snap.uni_v3
                        .sqrt_price_x96
                        .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).unwrap()));
                    snap.uni_v3.tick.push(0);
                    snap.uni_v3.liquidity.push(liq.unsigned_abs() * 3);
                    snap.uni_v3.fee_ppm.push(500);
                    snap.uni_v3.tick_spacing.push(60);
                    snap.uni_v3.tick_page_range.push(range);
                    snap.uni_v3
                        .hydrated_word_bounds
                        .push(TickWordCoverage::None);
                }
                PoolKindTag::Pendle => {
                    let d_i128 = i128::from(depth_units) * 1_000_000_000_000_000_000;
                    snap.pendle.pool_ids.push(pid);
                    snap.pendle.addresses.push(make_addr(10_000 + pid_u32));
                    snap.pendle.total_pt.push(d_i128);
                    snap.pendle.total_sy.push(d_i128);
                    snap.pendle.total_lp.push(d_i128);
                    snap.pendle.expiry.push(now + IMPLIED_RATE_TIME / 2);
                    snap.pendle.scalar_root.push(50_000_000_000_000_000_000);
                    snap.pendle.initial_anchor.push(1_050_000_000_000_000_000);
                    snap.pendle.ln_fee_rate_root.push(10_000_000_000_000_000);
                    snap.pendle
                        .last_ln_implied_rate
                        .push(80_000_000_000_000_000);
                    snap.pendle.py_index_stored.push(U256Bytes::from(wad_u256));
                    snap.pendle.reserve_fee_percent.push(80);
                }
                PoolKindTag::GyroElliptic => {
                    let start = u32::try_from(snap.gyro.balances.len()).unwrap();
                    snap.gyro.pool_ids.push(pid);
                    snap.gyro.addresses.push(make_addr(10_000 + pid_u32));
                    snap.gyro.flavor.push(GyroFlavor::GyroE);
                    snap.gyro.token_range.push(RangeU32 { start, len: 2 });
                    snap.gyro.balances.push(U256Bytes::from(depth));
                    snap.gyro.balances.push(U256Bytes::from(depth));
                    snap.gyro.scaling_factors.push(U256Bytes::from(wad_u256));
                    snap.gyro.scaling_factors.push(U256Bytes::from(wad_u256));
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
                }
                _ => {}
            }
        }

        let mut paths: Vec<CandidatePath> = Vec::new();
        for p in 0..num_pools {
            let p_idx = usize::try_from(p).unwrap();
            if pairs.get(p_idx).copied() == Some([TokenId(0), TokenId(1)]) && paths.len() < 48 {
                paths.push(CandidatePath {
                    hops: smallvec![PathHop {
                        pool_id: PoolId(p),
                        token_in: TokenId(0),
                        token_out: TokenId(1),
                    }],
                    heuristic_score: 1_000,
                });
            }
        }
        for p1 in 0..num_pools {
            let [a1, b1] = pairs.get(usize::try_from(p1).unwrap()).copied().unwrap();
            if a1 == TokenId(0) && b1 != TokenId(1) {
                for p2 in 0..num_pools {
                    let [a2, b2] = pairs.get(usize::try_from(p2).unwrap()).copied().unwrap();
                    if a2 == b1 && b2 == TokenId(1) && paths.len() < 48 {
                        paths.push(CandidatePath {
                            hops: smallvec![
                                PathHop {
                                    pool_id: PoolId(p1),
                                    token_in: TokenId(0),
                                    token_out: b1,
                                },
                                PathHop {
                                    pool_id: PoolId(p2),
                                    token_in: b1,
                                    token_out: TokenId(1),
                                },
                            ],
                            heuristic_score: 900,
                        });
                    }
                }
            }
        }
        paths.truncate(48);
        (snap, paths)
    }

    #[test]
    fn frank_wolfe_prepared_cache_matches_uncached_reference_bit_for_bit() {
        let wad_u256 = U256::from(WAD);
        for (num_pools, amount_units) in [(37u32, 800_000u64), (100u32, 900_000u64)] {
            let (snap, paths) = build_non_cp_fw_test_graph(num_pools);
            let path_refs: Vec<&CandidatePath> = paths.iter().collect();
            let amount_in = U256::from(amount_units) * wad_u256;

            let uncached =
                solve_projected_frank_wolfe_uncached_ref(&snap, &path_refs, amount_in).unwrap();
            let cached = solve_fast_convex_split(&snap, &path_refs, amount_in).unwrap();

            assert_eq!(
                cached.backend,
                ConvexBackendUsed::DualDecompositionFrankWolfe,
                "shared-hub graph must exercise Frank-Wolfe"
            );
            assert!(
                cached.iterations >= 4,
                "expected multi-iteration coupled Frank-Wolfe on {num_pools}-pool graph, got {}",
                cached.iterations
            );
            assert_eq!(cached.iterations, uncached.iterations);
            assert_eq!(cached.paths, uncached.paths);
            assert_eq!(cached.weights, uncached.weights);
            assert_eq!(
                cached.relaxed_objective_out.to_bits(),
                uncached.relaxed_objective_out.to_bits(),
                "Frank-Wolfe relaxed objective must match uncached reference bit-for-bit"
            );

            // Stage-4 exact U256 replay also matches identically.
            let c_refs: Vec<_> = cached.paths.iter().collect();
            let u_refs: Vec<_> = uncached.paths.iter().collect();
            let c_amts =
                crate::replay::quantize_split_amounts_u256(amount_in, &cached.weights, 0).unwrap();
            let u_amts =
                crate::replay::quantize_split_amounts_u256(amount_in, &uncached.weights, 0)
                    .unwrap();
            let c_rep =
                crate::replay::replay_split_sequential(&snap, Chain::Base, &c_refs, &c_amts, 50)
                    .unwrap();
            let u_rep =
                crate::replay::replay_split_sequential(&snap, Chain::Base, &u_refs, &u_amts, 50)
                    .unwrap();
            assert_eq!(c_rep.total_amount_out, u_rep.total_amount_out);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "randomized differential test comparing component 1D KKT vs raw Clarabel across 48 multi-hub star graphs"
    )]
    fn component_1d_kkt_matches_raw_clarabel_on_randomized_multi_hub_stars() {
        let mut rng = 0x517C_C1B7_2722_0A95u64;
        let mut next_f64 = |lo: f64, hi: f64| -> f64 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let frac = u64_to_f64(rng >> 11) / u64_to_f64(1u64 << 53);
            (hi - lo).mul_add(frac, lo)
        };

        let mut scratch = RoutingScratchpad::new();
        let budget = SolveBudget::DETERMINISTIC;

        for case in 0..48usize {
            let num_hubs = 1 + (case % 4);
            let num_tokens = 2 + num_hubs;
            let src_local = 0usize;
            let dst_local = 1usize;
            let amount_in = next_f64(2.0, 250.0);

            let mut models: SmallVec<[ConicPoolModel; MAX_CANDIDATE_POOLS]> = SmallVec::new();
            let mut next_pid = 0u32;

            // Optional 0..=2 direct edges (CP and/or Weighted 80/20).
            let num_direct = case % 3;
            for d in 0..num_direct {
                let r0 = next_f64(100.0, 1_500.0);
                let rate = next_f64(2_850.0, 3_050.0);
                let r1 = r0 * rate;
                let dir = if case % 4 == 0 {
                    SocpDirection::Bidirectional
                } else {
                    SocpDirection::ZeroForOneOnly
                };
                let cone = if d == 1 {
                    let mut reserves = SmallVec::new();
                    reserves.push(r0 * 4.0);
                    reserves.push(r1);
                    let mut weights = SmallVec::new();
                    weights.push(0.8);
                    weights.push(0.2);
                    PoolConeSpec::WeightedPowerCone {
                        reserves,
                        weights,
                        gamma: 0.9985,
                        direction: dir,
                    }
                } else {
                    PoolConeSpec::ConstantProductSocp {
                        r0,
                        r1,
                        cap_out0: r0,
                        cap_out1: if case % 5 == 0 { r1 * 0.12 } else { r1 },
                        gamma0: 0.997,
                        gamma1: 0.997,
                        direction: dir,
                    }
                };
                models.push(ConicPoolModel {
                    pool_id: PoolId(next_pid),
                    local_tokens: SmallVec::from_slice(&[src_local, dst_local]),
                    token_ids: SmallVec::from_slice(&[TokenId(0), TokenId(1)]),
                    col_offset: 0,
                    cone,
                    series_hops: SmallVec::new(),
                });
                next_pid += 1;
            }

            // `num_hubs` independent SingleHubStars (`src ==in==> hub ==out==> dst`).
            for h in 0..num_hubs {
                let hub_local = 2 + h;
                let hub_tid = TokenId(u32::try_from(hub_local).unwrap());
                let in_count = 1 + ((case + h) % 2);
                let out_count = 1 + ((case + h + 1) % 2);
                for j in 0..in_count {
                    let r_src = next_f64(80.0, 1_200.0);
                    let r_hub = r_src * next_f64(2_900.0, 3_100.0);
                    let cone = if j == 1 && (case + h) % 2 == 0 {
                        // Concave piecewise-linear hypograph edge.
                        let mut cuts: SmallVec<[(f64, f64); 10]> = SmallVec::new();
                        let s0 = next_f64(2_920.0, 3_060.0);
                        let s1 = s0 * 0.96;
                        let s2 = s0 * 0.90;
                        let b1 = (s0 - s1) * 40.0;
                        let b2 = (s1 - s2).mul_add(100.0, b1);
                        cuts.push((s0, 0.0));
                        cuts.push((s1, b1));
                        cuts.push((s2, b2));
                        let max_in = 160.0;
                        let max_out = s2.mul_add(max_in, b2);
                        let mut edges: SmallVec<[HypographEdge; 1]> = SmallVec::new();
                        edges.push(HypographEdge {
                            slot_in: 0,
                            slot_out: 1,
                            cuts,
                            max_in,
                            max_out,
                        });
                        PoolConeSpec::DirectedHypograph { edges }
                    } else {
                        PoolConeSpec::ConstantProductSocp {
                            r0: r_src,
                            r1: r_hub,
                            cap_out0: r_src,
                            cap_out1: r_hub,
                            gamma0: 0.997,
                            gamma1: 0.997,
                            direction: SocpDirection::ZeroForOneOnly,
                        }
                    };
                    models.push(ConicPoolModel {
                        pool_id: PoolId(next_pid),
                        local_tokens: SmallVec::from_slice(&[src_local, hub_local]),
                        token_ids: SmallVec::from_slice(&[TokenId(0), hub_tid]),
                        col_offset: 0,
                        cone,
                        series_hops: SmallVec::new(),
                    });
                    next_pid += 1;
                }
                for _ in 0..out_count {
                    let r_hub = next_f64(150_000.0, 3_000_000.0);
                    let r_dst = r_hub * next_f64(0.985, 1.015);
                    models.push(ConicPoolModel {
                        pool_id: PoolId(next_pid),
                        local_tokens: SmallVec::from_slice(&[hub_local, dst_local]),
                        token_ids: SmallVec::from_slice(&[hub_tid, TokenId(1)]),
                        col_offset: 0,
                        cone: PoolConeSpec::ConstantProductSocp {
                            r0: r_hub,
                            r1: r_dst,
                            cap_out0: r_hub,
                            cap_out1: r_dst,
                            gamma0: 0.998,
                            gamma1: 0.998,
                            direction: SocpDirection::ZeroForOneOnly,
                        },
                        series_hops: SmallVec::new(),
                    });
                    next_pid += 1;
                }
            }

            let mut token_scales =
                SmallVec::<[f64; 64]>::from_elem(amount_in * 3_000.0, num_tokens);
            if let Some(s) = token_scales.get_mut(src_local) {
                *s = amount_in;
            }

            let mut next_col = 0usize;
            for m in &mut models {
                m.col_offset = next_col;
                next_col += m.var_count();
            }
            let psi_col_offset = next_col;
            let total_vars = psi_col_offset + 2;

            let (kkt_sol, _kkt_iters, kkt_obj_s) = solve_component_1d_kkt_conic(
                &models,
                &token_scales,
                num_tokens,
                src_local,
                dst_local,
                total_vars,
                amount_in,
            )
            .expect("pure direct+star graph must solve via component 1D KKT");

            let (_clar_sol, _clar_iters, clar_obj_s) = solve_conic_instance(
                &models,
                &token_scales,
                num_tokens,
                src_local,
                dst_local,
                psi_col_offset,
                total_vars,
                budget,
                &mut scratch,
            )
            .expect("raw Clarabel reference solve");

            let dst_scale = token_scales.get(dst_local).copied().unwrap_or(1.0);
            let kkt_out = kkt_obj_s * dst_scale;
            let clar_out = clar_obj_s * dst_scale;
            let rel_err = (kkt_out - clar_out).abs() / clar_out.max(1.0);
            assert!(
                rel_err <= 5e-4,
                "case {case}: component KKT out {kkt_out} diverged from raw Clarabel {clar_out} (rel_err={rel_err})"
            );

            // Verify exact flow conservation at every intermediate hub token.
            let mut net_flow = vec![0.0_f64; num_tokens];
            let scale_of = |lt: usize| token_scales.get(lt).copied().unwrap_or(1.0);
            let sol_of = |col: usize| kkt_sol.get(col).copied().unwrap_or(0.0);
            for m in &models {
                match &m.cone {
                    PoolConeSpec::ConstantProductSocp { direction, .. }
                    | PoolConeSpec::WeightedPowerCone { direction, .. } => {
                        let lt0 = m.local_tokens.first().copied().unwrap_or(0);
                        let lt1 = m.local_tokens.get(1).copied().unwrap_or(0);
                        match direction {
                            SocpDirection::ZeroForOneOnly => {
                                let d0 = sol_of(m.col_offset) * scale_of(lt0);
                                let l1 = sol_of(m.col_offset + 1) * scale_of(lt1);
                                if let Some(slot) = net_flow.get_mut(lt0) {
                                    *slot -= d0;
                                }
                                if let Some(slot) = net_flow.get_mut(lt1) {
                                    *slot += l1;
                                }
                            }
                            SocpDirection::OneForZeroOnly => {
                                let d1 = sol_of(m.col_offset) * scale_of(lt1);
                                let l0 = sol_of(m.col_offset + 1) * scale_of(lt0);
                                if let Some(slot) = net_flow.get_mut(lt1) {
                                    *slot -= d1;
                                }
                                if let Some(slot) = net_flow.get_mut(lt0) {
                                    *slot += l0;
                                }
                            }
                            SocpDirection::Bidirectional => {
                                for k in 0..2 {
                                    let lt = m.local_tokens.get(k).copied().unwrap_or(0);
                                    let d = sol_of(m.col_offset + k) * scale_of(lt);
                                    let l = sol_of(m.col_offset + 2 + k) * scale_of(lt);
                                    if let Some(slot) = net_flow.get_mut(lt) {
                                        *slot += l - d;
                                    }
                                }
                            }
                        }
                    }
                    PoolConeSpec::DirectedHypograph { edges } => {
                        for (e_idx, he) in edges.iter().enumerate() {
                            let col_in = m.col_offset + e_idx * 2;
                            let lt_in = m.local_tokens.get(he.slot_in).copied().unwrap_or(0);
                            let lt_out = m.local_tokens.get(he.slot_out).copied().unwrap_or(0);
                            let amt_in = sol_of(col_in) * scale_of(lt_in);
                            let amt_out = sol_of(col_in + 1) * scale_of(lt_out);
                            if let Some(slot) = net_flow.get_mut(lt_in) {
                                *slot -= amt_in;
                            }
                            if let Some(slot) = net_flow.get_mut(lt_out) {
                                *slot += amt_out;
                            }
                        }
                    }
                }
            }
            for (h, &nf) in net_flow.iter().enumerate().skip(2) {
                assert!(
                    nf.abs() <= scale_of(h) * 1e-5,
                    "case {case} hub {h}: flow conservation violated ({nf})"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests four adversarial duality-gate scenarios: unenumerated path, arbitrage cycle, paused pool, and optimal direct pool"
    )]
    fn certify_fast_split_duality_gap_rejects_unenumerated_path_cycle_and_paused_pool() {
        use alloy_primitives::{Address, B256};
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
            PoolSnapshotHeader, TokenFlags, TokenMeta,
        };

        let make_uni_v2_snap = |pools: &[(usize, usize, u128, u128, u16, PoolFlags)]| {
            let mut tokens = Vec::new();
            for i in 0..3u8 {
                let mut b = [0u8; 20];
                b[19] = i + 1;
                tokens.push(TokenMeta {
                    address: AddressBytes::from(Address::from(b)),
                    decimals: 18,
                    custody_kind: CustodyKind::FungibleErc20,
                    flags: TokenFlags::NONE,
                    base_price_hint_e18: WAD,
                });
            }
            let mut pairs: Vec<[TokenId; 2]> = Vec::new();
            let mut locators: Vec<PoolLocator> = Vec::new();
            for (idx, &(t0, t1, _, _, _, flags)) in pools.iter().enumerate() {
                pairs.push([
                    TokenId(u32::try_from(t0).unwrap()),
                    TokenId(u32::try_from(t1).unwrap()),
                ]);
                locators.push(PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    row_index: u32::try_from(idx).unwrap(),
                    flags,
                });
            }
            let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
            let csr = PoolGraphCsr::build(3, &pair_slices, locators).unwrap();
            let bitmaps = PoolBitmaps::from_csr(&csr);
            let header = PoolSnapshotHeader {
                chain_id: 8453,
                block_number: 22_000_000,
                block_hash: B256::ZERO.into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_750_000_000,
            };
            let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
            for (idx, &(_, _, r0, r1, fee_bps, _)) in pools.iter().enumerate() {
                let pid = PoolId(u32::try_from(idx).unwrap());
                snap.uni_v2.pool_ids.push(pid);
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(Address::from_word(B256::from(
                        U256::from(u64::try_from(idx).unwrap() + 10),
                    ))));
                snap.uni_v2.reserve0.push(r0);
                snap.uni_v2.reserve1.push(r1);
                snap.uni_v2.fee_bps.push(fee_bps);
            }
            snap
        };

        let amount_in = U256::from(10u128 * WAD);
        let direct_path = CandidatePath {
            hops: smallvec::smallvec![PathHop {
                pool_id: PoolId(0),
                token_in: TokenId(0),
                token_out: TokenId(1),
            }],
            heuristic_score: 0,
        };
        let fast_direct = ContinuousSplitCandidate {
            paths: smallvec::smallvec![direct_path.clone()],
            weights: smallvec::smallvec![SPLIT_WEIGHT_SCALE],
            backend: ConvexBackendUsed::DualDecompositionFrankWolfe,
            iterations: 1,
            relaxed_objective_out: 0.0,
        };
        let clean =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let paused = PoolFlags::new(
            PoolFlags::ACTIVE
                | PoolFlags::VERIFIED_CODEHASH
                | PoolFlags::HOOK_SAFE
                | PoolFlags::PAUSED,
        );

        // 1. Unenumerated better 2-hop path (0 -> 2 -> 1 at 1.10x rate vs direct 1.00x):
        //    `subgraph.paths` only has direct PoolId(0), while `subgraph.pools` contains all 3!
        //    Duality gate MUST return `false` so Clarabel discovers the unenumerated 2-hop path.
        let snap_unenum = make_uni_v2_snap(&[
            (0, 1, 1_000 * WAD, 1_000 * WAD, 30, clean),
            (0, 2, 1_000 * WAD, 1_100 * WAD, 30, clean),
            (2, 1, 1_000 * WAD, 1_050 * WAD, 30, clean),
        ]);
        let sub_unenum = CandidateSubgraph {
            src: TokenId(0),
            dst: TokenId(1),
            pools: smallvec::smallvec![PoolId(0), PoolId(1), PoolId(2)],
            paths: smallvec::smallvec![direct_path.clone()],
            pools_scanned: 3,
        };
        let view_u = SnapshotView::base(&snap_unenum);
        let mut hcache_u = PreparedHopQuoteCache::new_with_view(view_u);
        assert!(
            !certify_fast_split_duality_gap(
                view_u,
                &sub_unenum,
                amount_in,
                4,
                50,
                &fast_direct,
                None,
                Chain::Base,
                &mut hcache_u,
            ),
            "must reject when an unenumerated 2-hop path in subgraph.pools beats fast"
        );

        // 2. Positive-gain arbitrage cycle (0 -> 2 -> 1 -> 0 with product > 1.0): MUST fail closed.
        let snap_cycle = make_uni_v2_snap(&[
            (0, 1, 1_000 * WAD, 1_000 * WAD, 10, clean),
            (0, 2, 1_000 * WAD, 1_500 * WAD, 10, clean),
            (2, 1, 1_000 * WAD, 1_500 * WAD, 10, clean),
        ]);
        let view_c = SnapshotView::base(&snap_cycle);
        let mut hcache_c = PreparedHopQuoteCache::new_with_view(view_c);
        assert!(
            !certify_fast_split_duality_gap(
                view_c,
                &sub_unenum,
                amount_in,
                4,
                0,
                &fast_direct,
                None,
                Chain::Base,
                &mut hcache_c,
            ),
            "must fail closed on positive-gain arbitrage cycle"
        );

        // 3. Paused pool in subgraph.pools: MUST fail closed (`false`).
        let snap_paused = make_uni_v2_snap(&[
            (0, 1, 1_000 * WAD, 1_000 * WAD, 30, clean),
            (0, 2, 1_000 * WAD, 500 * WAD, 30, paused),
        ]);
        let sub_paused = CandidateSubgraph {
            src: TokenId(0),
            dst: TokenId(1),
            pools: smallvec::smallvec![PoolId(0), PoolId(1)],
            paths: smallvec::smallvec![direct_path],
            pools_scanned: 2,
        };
        let view_p = SnapshotView::base(&snap_paused);
        let mut hcache_p = PreparedHopQuoteCache::new_with_view(view_p);
        assert!(
            !certify_fast_split_duality_gap(
                view_p,
                &sub_paused,
                amount_in,
                4,
                50,
                &fast_direct,
                None,
                Chain::Base,
                &mut hcache_p,
            ),
            "must fail closed when subgraph.pools contains a paused pool"
        );

        // 4. Truly optimal direct pool dominating a balanced higher-fee 2-hop path (zero arb cycle):
        //    MUST certify `true`!
        let snap_opt = make_uni_v2_snap(&[
            (0, 1, 10_000 * WAD, 10_000 * WAD, 5, clean),
            (0, 2, 1_000 * WAD, 1_000 * WAD, 100, clean),
            (2, 1, 1_000 * WAD, 1_000 * WAD, 100, clean),
        ]);
        let view_o = SnapshotView::base(&snap_opt);
        let mut hcache_o = PreparedHopQuoteCache::new_with_view(view_o);
        assert!(
            certify_fast_split_duality_gap(
                view_o,
                &sub_unenum,
                amount_in,
                4,
                50,
                &fast_direct,
                None,
                Chain::Base,
                &mut hcache_o,
            ),
            "must certify optimal direct route when all other paths in subgraph.pools are dominated"
        );
    }
}
