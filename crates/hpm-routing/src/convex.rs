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
use hpm_pool_state::{
    BalancerFlavor, ClmmFlavor, PoolId, PoolKindTag, PoolSnapshot, ShiftedFlavor, SolidlyCurveKind,
    TokenId, UniV2Flavor, VaultPauseState, WrapperMode,
};
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::math::{WAD, clmm_hydrated_max_in};
use crate::num::{
    f64_fraction_to_weight, f64_to_u128_floor, pow10_f64, u64_to_f64, u128_to_f64, u256_to_f64,
};
use crate::replay::{PoolStateOverlay, PreparedHopQuoteCache, SnapshotView};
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
    DirectedHypograph { edges: Vec<HypographEdge> },
}

/// Single directed concave hypograph edge `slot_in -> slot_out` inside a pool.
#[derive(Clone, Debug)]
struct HypographEdge {
    slot_in: usize,
    slot_out: usize,
    max_in: f64,
    max_out: f64,
    /// Supporting tangent/upper-envelope cuts `(slope_out_per_in, intercept_out)`.
    cuts: Vec<(f64, f64)>,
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
    let mut next_col = 0usize;
    for model in &mut models {
        model.col_offset = next_col;
        next_col = next_col
            .checked_add(model.var_count())
            .ok_or(RoutingError::MathOverflow)?;
    }

    // Only `Psi_src` (`psi_col_offset`) and `Psi_dst` (`psi_col_offset + 1`) are needed:
    // intermediate tokens satisfy `sum (Delta - Lambda) = 0` directly without auxiliary Psi vars.
    let psi_col_offset = next_col;
    let total_vars = psi_col_offset
        .checked_add(2)
        .ok_or(RoutingError::MathOverflow)?;

    // 3. Solve with Clarabel (plus up to 1 outer cutting-plane refinement for non-SOCP hypographs).
    let (solution_x, total_iters, obj_out_scaled) = solve_conic_instance(
        &models,
        &compact_scales,
        compact_num_tokens,
        compact_src,
        compact_dst,
        psi_col_offset,
        total_vars,
        budget,
        scratch,
    )?;

    // 4. Extract per-pool native-unit flows and decompose into candidate paths!
    let dst_scale = compact_scales.get(compact_dst).copied().unwrap_or(1.0);
    let relaxed_out = obj_out_scaled.max(0.0) * dst_scale;

    let decomposed = decompose_pool_flows_to_paths(
        &models,
        &solution_x,
        &compact_scales,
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
        let yf = evaluate_single_path_f64_with_cache(view, Some(path), x_u, hop_cache);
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
                let mid_y = evaluate_single_path_f64_with_cache(view, Some(path), mid_u, hop_cache);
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
        let y_full = evaluate_single_path_f64_with_cache(view, Some(path), amount_in, hop_cache);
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
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> Self {
        if let Some(cp) = CpPathParams::extract(view, path) {
            return Self::ConstantProduct(cp);
        }
        let (pts, first_spot) =
            sample_concave_path_points(view, path, amount_in, total_f, hop_cache);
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
/// for non-CP paths that are genuinely active or competitive with the KKT shadow price.
#[derive(Debug)]
pub(crate) struct Stage3PathModelCache {
    amount_in: U256,
    total_f: f64,
    eps_in: U256,
    eps_f: f64,
    /// Dense entries keyed by hop sequence; indexed by small path IDs `0..entries.len()`.
    entries: Vec<CachedPathEntry>,
}

impl Stage3PathModelCache {
    #[must_use]
    pub(crate) fn new(amount_in: U256) -> Self {
        let eps_in = amount_in
            .checked_div(U256::from(10_000u64))
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64));
        Self {
            amount_in,
            total_f: u256_to_f64(amount_in),
            eps_in,
            eps_f: u256_to_f64(eps_in).max(1.0),
            entries: Vec::with_capacity(16),
        }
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
        let rate = evaluate_single_path_f64_with_cache(view, Some(path), self.eps_in, hop_cache)
            / self.eps_f;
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
        let out = evaluate_single_path_f64_with_cache(view, Some(path), self.amount_in, hop_cache);
        let clean = if out.is_finite() && out > 0.0 {
            out
        } else {
            0.0
        };
        entry.full_out = Some(clean);
        clean
    }

    fn ensure_model_inverse_marginal<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        target_lambda: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        let _ = self.ensure_cp(view, idx, path);
        let Some(entry) = self.entries.get_mut(idx) else {
            return 0.0;
        };
        let model = entry.model.get_or_insert_with(|| {
            PathRelaxationModel::build(view, path, self.amount_in, self.total_f, hop_cache)
        });
        model.inverse_marginal(target_lambda, self.total_f)
    }

    fn ensure_model_marginal_rate<'s>(
        &mut self,
        view: SnapshotView<'s>,
        idx: usize,
        path: &CandidatePath,
        at_in: f64,
        hop_cache: &mut PreparedHopQuoteCache<'s>,
    ) -> f64 {
        let _ = self.ensure_cp(view, idx, path);
        let Some(entry) = self.entries.get_mut(idx) else {
            return 0.0;
        };
        let model = entry.model.get_or_insert_with(|| {
            PathRelaxationModel::build(view, path, self.amount_in, self.total_f, hop_cache)
        });
        model.marginal_rate(at_in)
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
            let obj = evaluate_single_path_f64_with_cache(
                view,
                paths.first().copied(),
                self.amount_in,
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

        // Exact monotonic lower bound on lambda* from 1-hop CP paths alone (0 AMM quotes!):
        // any non-CP path with `spot_rate <= lambda_lb` provably gets zero KKT allocation.
        let mut lo = cp_kkt_lower_bound(&cp_list, self.total_f);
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
                let v = evaluate_single_path_f64_with_cache(view, Some(path), quarter_u, hop_cache);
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
        if let Some(entry) = self.entries.get(mid)
            && let CachedCp::Cp(cp) = entry.cp
        {
            return cp.eval_out(amt_f);
        }
        let Some(amt_u) = f64_to_u256_approx(amt_f) else {
            return 0.0;
        };
        if amt_u.is_zero() {
            return 0.0;
        }
        evaluate_single_path_f64_with_cache(view, Some(path), amt_u, hop_cache)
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
fn eval_disjoint_path_f64(
    path: &CandidatePath,
    frac: f64,
    total_f: f64,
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
    for &hop in &path.hops {
        cur = hop_cache.quote_hop(hop, cur).ok()?.amount_out;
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
            let Some(out) = eval_disjoint_path_f64(path, frac, total_f, hop_cache) else {
                return (0.0, cur_obj);
            };
            unchanged_outs.push(out);
        }
        let (Some(&fw_path), Some(&away_path)) = (paths.get(fw_idx), paths.get(away_idx)) else {
            return (0.0, cur_obj);
        };
        for _ in 0..8u8 {
            let fw_opt = eval_disjoint_path_f64(fw_path, a_fw + step, total_f, hop_cache);
            let away_opt = if fw_opt.is_some() {
                eval_disjoint_path_f64(away_path, (a_away - step).max(0.0), total_f, hop_cache)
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
            let Some(next) = eval_fw_hop(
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
            cur = res.amount_out;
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
                    let Some(next) = eval_fw_hop(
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
                            let Some(next) = eval_fw_hop(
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

fn quantize_ranked_allocs(allocs: &[f64], rel_threshold: f64) -> Option<IndexedWeights> {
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

    let kept_sum: f64 = ranked.iter().take(8).map(|(_, a)| *a).sum();
    if kept_sum <= 0.0 {
        return None;
    }
    let mut out: IndexedWeights = SmallVec::new();
    for (idx, a) in ranked.into_iter().take(8) {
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
        for &hop in &path.hops {
            match overlay.execute_hop(hop, cur) {
                Ok(res) => cur = res.amount_out,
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
    let mut cur = amount_in;
    for &hop in hops {
        let q = hop_cache
            .quote_swap(hop.pool_id, hop.token_in, hop.token_out, cur)
            .ok()?;
        cur = q.amount_out;
    }
    Some(cur)
}

fn evaluate_single_path_f64_with_cache<'s>(
    view: SnapshotView<'s>,
    path: Option<&CandidatePath>,
    amount_in: U256,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> f64 {
    let Some(p) = path else {
        return 0.0;
    };
    if path_supports_readonly_eval(view.snapshot(), &p.hops) {
        return quote_path_readonly_u256_with_cache(&p.hops, amount_in, hop_cache)
            .map_or(0.0, u256_to_f64);
    }
    let mut overlay = PoolStateOverlay::from_view(view);
    let mut cur = amount_in;
    for &hop in &p.hops {
        match overlay.execute_hop(hop, cur) {
            Ok(res) => cur = res.amount_out,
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
                Some(hpm_pool_state::HookPolicy::Denied) | None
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
                    active_dirs,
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

    let mut edges: Vec<HypographEdge> = Vec::new();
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
            edges.push(HypographEdge {
                slot_in,
                slot_out,
                max_in: max_dep,
                max_out: max_dep * eff_rate,
                cuts: vec![(eff_rate, 0.0)],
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
            edges.push(HypographEdge {
                slot_in,
                slot_out,
                max_in: max_red,
                max_out: max_red * eff_rate,
                cuts: vec![(eff_rate, 0.0)],
            });
        }
    }
    if edges.is_empty() {
        return None;
    }
    Some(PoolConeSpec::DirectedHypograph { edges })
}

/// Concave piecewise-linear hypograph for CLMM pools strictly bounded by hydrated initialized ticks!
fn build_clmm_hypograph<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    tag: PoolKindTag,
    row: usize,
    token_ids: &[TokenId],
    active_dirs: &[(TokenId, TokenId)],
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Option<PoolConeSpec> {
    let snapshot = view.snapshot();
    let clmm = match tag {
        PoolKindTag::UniV3 => &snapshot.uni_v3,
        PoolKindTag::AeroCl => &snapshot.aero_cl,
        PoolKindTag::UniV4 => {
            let policy = snapshot.uni_v4.hook_policy.get(row).copied()?;
            if policy == hpm_pool_state::HookPolicy::Denied {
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

    let mut edges: Vec<HypographEdge> = Vec::new();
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
        // Keep strictly inside the exact hydrated boundary (99.9%) so Stage-4 exact rounding never trips the boundary.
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
    let mut edges: Vec<HypographEdge> = Vec::new();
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
) -> Vec<(f64, f64)> {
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
        return Vec::new();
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

    let mut cuts: Vec<(f64, f64)> = Vec::with_capacity(hull.len());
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
        let sqrt_p = crate::clmm_sqrt_ratio_at_tick(active_tick).unwrap();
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
            evaluate_coupled_simplex_f64_with_overlay(&mut overlay, paths, &alpha, total_f);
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
                        .push(U256Bytes::from(crate::clmm_sqrt_ratio_at_tick(0).unwrap()));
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
}
