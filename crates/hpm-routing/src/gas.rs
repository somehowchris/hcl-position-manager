//! Stage 3 — Discontinuous Fixed-Gas Active-Set Pruning (`SPEC-06 §5.3`).
//!
//! Models execution gas strictly as a **discontinuous fixed step cost**:
//! `G(S) = g_tx_base + sum_{i in S} (g_i * 1[Delta_i > 0] + g_tick * k_ticks(i)) + G_L1_DA(S)`
//! (NEVER smooth zero-intercept gas!). Greedily prunes unprofitable dust splits whose marginal
//! output gain fails to cover fixed per-pool + per-tick gas cost in output token units, using
//! exact Stage-4 `U256` sequential replay for every candidate active set.
//!
//! How much optional work a solve may do is decided by a [`BudgetGate`] built from the request's
//! [`SolveBudget`] (design §5.5).

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_pool_state::{CustodyKind, PoolFlags, PoolId, PoolSnapshot, TokenId};
use smallvec::SmallVec;

use crate::convex::{ContinuousSplitCandidate, SPLIT_WEIGHT_SCALE, solve_fast_convex_split};
use crate::error::RoutingError;
use crate::math::WAD;
use crate::num::{pow10_u256, u256_mul_div_ceil};
use crate::replay::{SplitReplayOutcome, SplitShape, replay_weighted_split};
use crate::subgraph::{CandidatePath, CandidateSubgraph, fast_pool_depth_score};
use crate::types::{ConvexBackendUsed, SolveBudget, SolveClock};

/// Fixed base transaction + router dispatch gas overhead paid whenever `legs.len() > 0`.
pub const BASE_TX_GAS_UNITS: u64 = 45_000;

/// Approximate calldata bytes for transaction envelope overhead.
const BASE_CALLDATA_BYTES: u64 = 68;

/// Approximate calldata bytes per encoded swap leg (pool address, tokens, amounts, routing flags).
const PER_LEG_CALLDATA_BYTES: u64 = 160;

/// Calldata gas weight per non-zero byte (EIP-2028 / Base L1 DA conservative upper bound).
const L1_DA_GAS_PER_BYTE: u64 = 16;

/// Leg gas of the representative one-leg fee that gas pricing is checked with before any search.
const PREFLIGHT_LEGS_GAS_UNITS: u64 = 100_000;

/// Budget gate of one solve, fixed from a [`SolveBudget`] when the solve starts.
///
/// It decides whether optional work may still start: the conic and dual-decomposition Stage-2
/// seeds, and every Stage-3 evaluation beyond the single-path incumbents. Under
/// [`SolveBudget::Iterations`] it counts and never reads the clock; under
/// [`SolveBudget::WallClock`] it compares the clock with the deadline. The clock is read for
/// telemetry in both modes.
#[derive(Debug)]
pub struct BudgetGate<'c> {
    clock: &'c SolveClock,
    budget: SolveBudget,
    /// Consulted only under [`SolveBudget::WallClock`].
    deadline_us: u64,
}

impl<'c> BudgetGate<'c> {
    /// Fixes the gate of a solve starting now on `clock`.
    #[must_use]
    pub fn new(budget: SolveBudget, clock: &'c SolveClock) -> Self {
        let deadline_us = match budget {
            SolveBudget::Iterations { .. } => u64::MAX,
            SolveBudget::WallClock { ms } => {
                let budget_us = ms.max(SolveBudget::MIN_WALL_CLOCK_MS).saturating_mul(1_000);
                clock.now_us().saturating_add(budget_us)
            }
        };
        Self {
            clock,
            budget,
            deadline_us,
        }
    }

    /// The budget this gate enforces.
    #[must_use]
    pub const fn budget(&self) -> SolveBudget {
        self.budget
    }

    /// Whether the Stage-2 conic seed may run.
    #[must_use]
    pub fn admits_conic_seed(&self) -> bool {
        match self.budget {
            SolveBudget::Iterations { conic, .. } => conic > 0,
            SolveBudget::WallClock { .. } => self.before_deadline(),
        }
    }

    /// Whether the Stage-2 dual-decomposition seed may run.
    #[must_use]
    pub fn admits_dual_seed(&self) -> bool {
        match self.budget {
            SolveBudget::Iterations { dual, .. } => dual > 0,
            SolveBudget::WallClock { .. } => self.before_deadline(),
        }
    }

    /// Whether another optional Stage-3 evaluation may start after `spent` evaluations.
    #[must_use]
    pub fn admits_evaluation(&self, spent: u32) -> bool {
        match self.budget {
            SolveBudget::Iterations { active_sets, .. } => spent < active_sets,
            SolveBudget::WallClock { .. } => self.before_deadline(),
        }
    }

    /// Current clock reading in microseconds (telemetry only).
    #[must_use]
    pub fn now_us(&self) -> u64 {
        self.clock.now_us()
    }

    /// Microseconds elapsed since the reading `since_us` (telemetry only).
    #[must_use]
    pub fn elapsed_us(&self, since_us: u64) -> u64 {
        self.clock.now_us().saturating_sub(since_us)
    }

    fn before_deadline(&self) -> bool {
        self.clock.now_us() < self.deadline_us
    }
}

/// Gas pricing parameters for Stage-3 discontinuous active-set selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasContext {
    /// Execution gas price in wei per L2/L1 gas unit.
    pub gas_price_wei: u128,
    /// Optional L1 data-availability base fee in wei (Base Fjord/Jovian L1 DA fee).
    pub l1_base_fee_wei: Option<u128>,
    /// Base valuation currency asset ID.
    pub base_currency: AssetId,
    /// Primary output token ID.
    pub output_token_id: TokenId,
}

/// Complete exact-`U256` evaluation of one concrete discrete active set `S` after Stage-4 replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedActiveSet {
    /// The evaluated split route, replayable at another size (the exact-output search).
    pub shape: SplitShape,
    /// Concrete sequential replay legs and gross totals.
    pub replay: SplitReplayOutcome,
    /// Total discontinuous execution gas units (`BASE_TX_GAS_UNITS + replay.total_legs_gas`).
    pub total_gas_units: u64,
    /// Gas + L1 DA cost expressed in `base_currency` smallest units (rounded UP).
    pub gas_cost_base: U256,
    /// Gas + L1 DA cost expressed in output token smallest units (rounded UP).
    pub gas_cost_out_token: U256,
    /// Net-of-gas output (`replay.total_amount_out.saturating_sub(gas_cost_out_token)`).
    pub net_output_after_gas: U256,
    /// Stage-2 backend provenance for telemetry.
    pub backend: ConvexBackendUsed,
}

/// Output of Stage-3 active-set pruning and search.
#[derive(Clone, Debug)]
pub struct ActiveSetSearchOutput {
    /// Top-$M$ distinct exact-`U256` candidates ranked strictly by net-of-gas output.
    pub ranked_candidates: SmallVec<[EvaluatedActiveSet; 8]>,
    /// Number of distinct discrete active sets replayed.
    pub evaluations: u32,
    /// Number of unprofitable dust splits eliminated by fixed-gas pruning.
    pub pruned_dust_splits: u32,
    /// Cumulative Stage-4 sequential replay time inside Stage 3 (microseconds).
    pub replay_us: u64,
}

/// Converts REVM-observed total execution + L1 DA + operator fee in native wei into
/// `output_token_id` smallest units (conservative ceiling) using the pinned [`PoolSnapshot`].
///
/// Reuses the exact fail-closed dimensional gas conversion rules of Stage 3 (never falling back to
/// `$1/ETH`, `1 ETH == 1 token`, or raw wei for a non-native token). Intended for `hpm-sim` when
/// sealing a verified external quote REVM receipt from local REVM 42 execution fees.
///
/// # Errors
///
/// Returns [`RoutingError::GasUnpriced`] if the target token has no price hint and no active
/// direct native-to-target pool, [`RoutingError::InvalidSnapshot`] if the native token itself is
/// unpriced, or [`RoutingError::MathOverflow`] on arithmetic overflow.
pub fn convert_wei_fee_to_token_units_ceil(
    snapshot: &PoolSnapshot,
    total_fee_wei: U256,
    output_token_id: TokenId,
) -> Result<U256, RoutingError> {
    if total_fee_wei.is_zero() {
        return Ok(U256::ZERO);
    }
    let native_info = resolve_native_token_and_hint(snapshot);
    wei_to_token_units_ceil(snapshot, total_fee_wei, native_info, output_token_id)
}

/// Computes exact discontinuous gas + optional L1 DA cost in native wei, output token units,
/// and `base_currency` units (conservative `Rounding::Up` so gas is NEVER underestimated!).
///
/// The base currency is valued first: an unpriced base condemns the whole request, so it is
/// reported as such even when the output token is the same unpriced token.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if gas cannot be valued in the base currency,
/// [`RoutingError::GasUnpriced`] if it cannot be valued in the output token (a fault of that
/// trade only), [`RoutingError::InvalidSnapshot`] if the native token is unpriced, or
/// [`RoutingError::MathOverflow`] on `U256` arithmetic overflow.
pub fn compute_discontinuous_gas_cost(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
    legs_count: usize,
    legs_gas_units: u64,
) -> Result<(u64, U256, U256), RoutingError> {
    if legs_count == 0 {
        return Ok((0, U256::ZERO, U256::ZERO));
    }
    let (total_gas_units, total_wei) = gas_fee_wei(
        gas_ctx.gas_price_wei,
        gas_ctx.l1_base_fee_wei,
        legs_count,
        legs_gas_units,
    )?;
    if total_wei.is_zero() {
        return Ok((total_gas_units, U256::ZERO, U256::ZERO));
    }

    let native_info = resolve_native_token_and_hint(snapshot);
    let gas_cost_base = wei_to_base_units(snapshot, total_wei, native_info, gas_ctx.base_currency)?;
    let gas_cost_out =
        wei_to_token_units_ceil(snapshot, total_wei, native_info, gas_ctx.output_token_id)?;
    Ok((total_gas_units, gas_cost_base, gas_cost_out))
}

/// Checks, once per request, that gas can be valued in `base_currency` (design §5.5).
///
/// Nothing is checked when no gas is priced. Otherwise a representative one-leg fee is
/// converted into the base currency, as every trade's gas will be.
///
/// # Errors
///
/// [`RoutingError::InvalidRequest`] for a base currency that is absent from the snapshot or has
/// no price hint and no active native pool, [`RoutingError::InvalidSnapshot`] if the native
/// token is unpriced, or [`RoutingError::MathOverflow`].
pub(crate) fn validate_request_gas_pricing(
    snapshot: &PoolSnapshot,
    gas_price_wei: u128,
    l1_base_fee_wei: Option<u128>,
    base_currency: AssetId,
) -> Result<(), RoutingError> {
    let (_, total_wei) = gas_fee_wei(gas_price_wei, l1_base_fee_wei, 1, PREFLIGHT_LEGS_GAS_UNITS)?;
    if total_wei.is_zero() {
        return Ok(());
    }
    let native_info = resolve_native_token_and_hint(snapshot);
    wei_to_base_units(snapshot, total_wei, native_info, base_currency).map(|_| ())
}

/// Checks that a trade's gas can be valued at all before it is searched: the base currency and
/// `gas_ctx`'s output token, with a representative one-leg fee. A no-op when no gas is priced.
///
/// # Errors
///
/// As [`compute_discontinuous_gas_cost`].
pub(crate) fn preflight_gas_pricing(
    snapshot: &PoolSnapshot,
    gas_ctx: GasContext,
) -> Result<(), RoutingError> {
    if gas_ctx.gas_price_wei > 0 || gas_ctx.l1_base_fee_wei.is_some_and(|f| f > 0) {
        compute_discontinuous_gas_cost(snapshot, gas_ctx, 1, PREFLIGHT_LEGS_GAS_UNITS)?;
    }
    Ok(())
}

/// Total gas units of `legs_count` legs using `legs_gas_units`, and their execution plus L1
/// data fee in native wei.
fn gas_fee_wei(
    gas_price_wei: u128,
    l1_base_fee_wei: Option<u128>,
    legs_count: usize,
    legs_gas_units: u64,
) -> Result<(u64, U256), RoutingError> {
    let total_gas_units = BASE_TX_GAS_UNITS.saturating_add(legs_gas_units);
    let exec_fee_wei = U256::from(total_gas_units)
        .checked_mul(U256::from(gas_price_wei))
        .ok_or(RoutingError::MathOverflow)?;

    let l1_da_fee_wei = match l1_base_fee_wei {
        Some(l1_fee) if l1_fee > 0 => {
            let legs_u64 = u64::try_from(legs_count).unwrap_or(u64::MAX);
            let bytes =
                BASE_CALLDATA_BYTES.saturating_add(PER_LEG_CALLDATA_BYTES.saturating_mul(legs_u64));
            let da_gas = bytes.saturating_mul(L1_DA_GAS_PER_BYTE);
            U256::from(da_gas)
                .checked_mul(U256::from(l1_fee))
                .ok_or(RoutingError::MathOverflow)?
        }
        _ => U256::ZERO,
    };

    let total_wei = exec_fee_wei
        .checked_add(l1_da_fee_wei)
        .ok_or(RoutingError::MathOverflow)?;
    Ok((total_gas_units, total_wei))
}

/// `total_wei` of gas valued in `base_currency` (rounded up).
fn wei_to_base_units(
    snapshot: &PoolSnapshot,
    total_wei: U256,
    native_info: (Option<TokenId>, Option<u128>),
    base_currency: AssetId,
) -> Result<U256, RoutingError> {
    match base_currency.kind {
        AssetKind::Native => Ok(total_wei),
        AssetKind::Erc20(addr) => {
            let base_tid = snapshot.token_id(addr).ok_or(RoutingError::InvalidRequest(
                "base_currency ERC-20 token is absent from pinned PoolSnapshot",
            ))?;
            // An unpriced base currency condemns every trade of the request, not one.
            wei_to_token_units_ceil(snapshot, total_wei, native_info, base_tid).map_err(|err| {
                match err {
                    RoutingError::GasUnpriced { .. } => RoutingError::InvalidRequest(
                        "base_currency has no price hint and no active native pool",
                    ),
                    other => other,
                }
            })
        }
    }
}

/// Evaluates a concrete `(paths, weights)` split via Stage-4 sequential replay and exact
/// discontinuous gas deduction.
///
/// # Errors
///
/// Returns [`RoutingError`] if quantization, sequential replay, or gas calculation fails.
#[expect(
    clippy::too_many_arguments,
    reason = "hot active-set evaluator taking borrowed snapshot slices without temporary allocation"
)]
pub fn evaluate_active_set<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let replay =
        replay_weighted_split(snapshot, chain, paths, weights, amount_in, max_slippage_bps)?;
    let (total_gas_units, gas_cost_base, gas_cost_out_token) = compute_discontinuous_gas_cost(
        snapshot,
        gas_ctx,
        replay.legs.len(),
        replay.total_legs_gas,
    )?;
    let net_output_after_gas = replay.total_amount_out.saturating_sub(gas_cost_out_token);

    Ok(EvaluatedActiveSet {
        shape: SplitShape {
            paths: paths.iter().map(|&path| path.clone()).collect(),
            weights: weights.iter().map(|&w| w.into()).collect(),
        },
        replay,
        total_gas_units,
        gas_cost_base,
        gas_cost_out_token,
        net_output_after_gas,
        backend,
    })
}

/// Type alias for a bounded slice of `(CandidatePath, weight)` split assignments.
type WeightedSplitList = SmallVec<[(CandidatePath, u64); 8]>;

/// Runs Stage-3 discontinuous fixed-gas active-set selection & dust-split pruning (`SPEC-06 §5.3`).
///
/// 1. Establishes immediate `k = 1` single-path incumbents via exact Stage-4 replay.
/// 2. Evaluates every Stage-2 continuous relaxation candidate (`clarabel`, KKT, Frank-Wolfe,
///    Dual Decomposition) capped to `max_splits`, and runs backward greedy dust-split elimination
///    dropping any leg whose marginal output gain fails to cover its discontinuous gas step!
/// 3. Runs bounded forward greedy expansion (`k = 2..=max_splits`) from the best
///    incumbent to guarantee multi-pool synergy is discovered even if a single solver stalled.
/// 4. Returns Top-`M` distinct verified candidates sorted strictly by `net_output_after_gas`.
///
/// Steps 2 and 3 are optional work: each evaluation starts only while `gate` admits it.
///
/// # Errors
///
/// Returns [`RoutingError::Infeasible`] if zero feasible executable routes exist.
#[expect(
    clippy::too_many_arguments,
    reason = "Stage-3 active-set orchestrator combining subgraph, continuous seeds, gas, and budget parameters"
)]
pub fn select_active_sets_with_fixed_gas(
    snapshot: &PoolSnapshot,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    continuous_seeds: &[ContinuousSplitCandidate],
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    top_m: u8,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let search = search_active_sets(
        snapshot,
        chain,
        subgraph,
        continuous_seeds,
        amount_in,
        max_splits,
        max_slippage_bps,
        top_m,
        gas_ctx,
        gate,
    )?;
    if search.ranked_candidates.is_empty() {
        return Err(RoutingError::Infeasible(STAGE3_INFEASIBLE.to_owned()));
    }
    Ok(search)
}

/// Reason [`select_active_sets_with_fixed_gas`] gives when every candidate active set fails.
pub(crate) const STAGE3_INFEASIBLE: &str =
    "all candidate active sets failed exact U256 sequential replay";

/// [`select_active_sets_with_fixed_gas`] that keeps its counters when every candidate fails:
/// the result then has no ranked candidates (design §5.5 telemetry).
///
/// # Errors
///
/// A gas pricing fault from the pre-flight check.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Stage-3 active-set orchestrator combining subgraph, continuous seeds, gas, and budget parameters"
)]
pub(crate) fn search_active_sets(
    snapshot: &PoolSnapshot,
    chain: Chain,
    subgraph: &CandidateSubgraph,
    continuous_seeds: &[ContinuousSplitCandidate],
    amount_in: U256,
    max_splits: u8,
    max_slippage_bps: u16,
    top_m: u8,
    gas_ctx: GasContext,
    gate: &BudgetGate<'_>,
) -> Result<ActiveSetSearchOutput, RoutingError> {
    let max_splits_us = usize::from(max_splits.clamp(1, 6));
    let top_m_us = usize::from(top_m.clamp(1, 8));

    // Pre-flight dimensional gas validation so missing native/base/output price hints fail closed
    // immediately (`InvalidSnapshot` / `InvalidRequest` / `GasUnpriced`) instead of collapsing
    // into `Infeasible`.
    preflight_gas_pricing(snapshot, gas_ctx)?;

    let mut evaluated: Vec<EvaluatedActiveSet> = Vec::with_capacity(32);
    let mut evaluations: u32 = 0;
    let mut pruned_dust_splits: u32 = 0;
    let mut replay_us: u64 = 0;

    // 1. Evaluate all k = 1 single-path incumbents first (immediate executable fallback!).
    let mut single_path_scores: SmallVec<[(usize, U256); 24]> = SmallVec::new();
    for (idx, path) in subgraph.paths.iter().enumerate() {
        let t0 = gate.now_us();
        let res = evaluate_active_set(
            snapshot,
            chain,
            &[path],
            &[SPLIT_WEIGHT_SCALE],
            amount_in,
            max_slippage_bps,
            gas_ctx,
            ConvexBackendUsed::SinglePathIncumbent,
        );
        replay_us = replay_us.saturating_add(gate.elapsed_us(t0));
        evaluations = evaluations.saturating_add(1);
        if let Ok(eval) = res {
            single_path_scores.push((idx, eval.net_output_after_gas));
            evaluated.push(eval);
        }
    }

    // 2. Evaluate and backward-prune each Stage-2 continuous split candidate.
    if max_splits_us >= 2 {
        for seed in continuous_seeds {
            if !gate.admits_evaluation(evaluations) {
                break;
            }
            if seed.paths.is_empty() {
                continue;
            }

            // Trim seed to at most max_splits highest-weight paths.
            let mut active: WeightedSplitList = seed
                .paths
                .iter()
                .zip(seed.weights.iter())
                .filter(|(_, w)| **w > 0)
                .map(|(p, &w)| (p.clone(), w))
                .collect();
            active.sort_by_key(|entry| core::cmp::Reverse(entry.1));
            active.truncate(max_splits_us);
            if active.is_empty() {
                continue;
            }

            let eval_cur = evaluate_owned_pairs(
                snapshot,
                chain,
                &active,
                amount_in,
                max_slippage_bps,
                gas_ctx,
                seed.backend,
                gate,
                &mut evaluations,
                &mut replay_us,
            );
            let Ok(mut current_best) = eval_cur else {
                continue;
            };
            evaluated.push(current_best.clone());

            // Backward greedy discontinuous-gas dust-split elimination:
            // Drop any split whose removal strictly increases net-of-gas output (or ties with less gas)!
            while active.len() > 1 {
                if !gate.admits_evaluation(evaluations) {
                    break;
                }
                let mut best_drop: Option<(usize, EvaluatedActiveSet, WeightedSplitList)> = None;

                for drop_idx in 0..active.len() {
                    if !gate.admits_evaluation(evaluations) {
                        break;
                    }
                    let reduced_paths: SmallVec<[&CandidatePath; 8]> = active
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != drop_idx)
                        .map(|(_, (p, _))| p)
                        .collect();
                    if reduced_paths.is_empty() {
                        continue;
                    }

                    // Re-optimize weights over the reduced active set!
                    let reduced_pairs: SmallVec<[(CandidatePath, u64); 8]> =
                        if reduced_paths.len() == 1 {
                            let mut single = SmallVec::new();
                            if let Some(&p0) = reduced_paths.first() {
                                single.push((p0.clone(), SPLIT_WEIGHT_SCALE));
                            }
                            single
                        } else if let Ok(reopt) =
                            solve_fast_convex_split(snapshot, &reduced_paths, amount_in)
                        {
                            reopt.paths.into_iter().zip(reopt.weights).collect()
                        } else {
                            // Proportional redistribution fallback.
                            active
                                .iter()
                                .enumerate()
                                .filter(|(i, _)| *i != drop_idx)
                                .map(|(_, (p, w))| (p.clone(), *w))
                                .collect()
                        };

                    let reduced_backend = if reduced_pairs.len() == 1 {
                        ConvexBackendUsed::SinglePathIncumbent
                    } else {
                        seed.backend
                    };

                    if let Ok(cand) = evaluate_owned_pairs(
                        snapshot,
                        chain,
                        &reduced_pairs,
                        amount_in,
                        max_slippage_bps,
                        gas_ctx,
                        reduced_backend,
                        gate,
                        &mut evaluations,
                        &mut replay_us,
                    ) {
                        evaluated.push(cand.clone());
                        if is_strictly_better(&cand, &current_best)
                            && best_drop
                                .as_ref()
                                .is_none_or(|(_, prev, _)| is_strictly_better(&cand, prev))
                        {
                            best_drop = Some((drop_idx, cand, reduced_pairs));
                        }
                    }
                }

                if let Some((_, improved, new_active)) = best_drop {
                    pruned_dust_splits = pruned_dust_splits.saturating_add(1);
                    current_best = improved;
                    active = new_active;
                } else {
                    break;
                }
            }
        }

        // 3. Bounded forward greedy active-set expansion from best single-path incumbent (k = 2..=max_splits).
        single_path_scores.sort_by_key(|entry| core::cmp::Reverse(entry.1));
        if let Some(&(best_single_idx, _)) = single_path_scores.first()
            && let Some(first_path) = subgraph.paths.get(best_single_idx)
        {
            let mut greedy_set: SmallVec<[usize; 6]> = SmallVec::new();
            greedy_set.push(best_single_idx);
            let mut greedy_best = evaluated
                .iter()
                .filter(|e| e.replay.legs.len() == first_path.hops.len())
                .max_by(|a, b| cmp_candidates(b, a))
                .cloned();

            let top_pool_indices: SmallVec<[usize; 8]> = single_path_scores
                .iter()
                .take(8)
                .map(|&(idx, _)| idx)
                .collect();

            while greedy_set.len() < max_splits_us {
                if !gate.admits_evaluation(evaluations) {
                    break;
                }
                let mut best_addition: Option<(usize, EvaluatedActiveSet)> = None;
                for &cand_idx in &top_pool_indices {
                    if !gate.admits_evaluation(evaluations) {
                        break;
                    }
                    if greedy_set.contains(&cand_idx) {
                        continue;
                    }
                    let mut trial_refs: SmallVec<[&CandidatePath; 6]> = SmallVec::new();
                    for &idx in &greedy_set {
                        if let Some(p) = subgraph.paths.get(idx) {
                            trial_refs.push(p);
                        }
                    }
                    if let Some(p) = subgraph.paths.get(cand_idx) {
                        trial_refs.push(p);
                    }
                    if let Ok(opt) = solve_fast_convex_split(snapshot, &trial_refs, amount_in) {
                        let pairs: SmallVec<[(CandidatePath, u64); 8]> =
                            opt.paths.into_iter().zip(opt.weights).collect();
                        if let Ok(eval) = evaluate_owned_pairs(
                            snapshot,
                            chain,
                            &pairs,
                            amount_in,
                            max_slippage_bps,
                            gas_ctx,
                            opt.backend,
                            gate,
                            &mut evaluations,
                            &mut replay_us,
                        ) {
                            evaluated.push(eval.clone());
                            let beats_current = greedy_best
                                .as_ref()
                                .is_none_or(|cur| is_strictly_better(&eval, cur));
                            if beats_current
                                && best_addition
                                    .as_ref()
                                    .is_none_or(|(_, prev)| is_strictly_better(&eval, prev))
                            {
                                best_addition = Some((cand_idx, eval));
                            }
                        }
                    }
                }
                if let Some((added_idx, improved)) = best_addition {
                    greedy_set.push(added_idx);
                    greedy_best = Some(improved);
                } else {
                    break;
                }
            }
        }
    }

    // 4. Deterministic canonical ranking & deduplication into Top-M finalists.
    evaluated.sort_by(cmp_candidates);
    let mut ranked: SmallVec<[EvaluatedActiveSet; 8]> = SmallVec::new();
    for cand in evaluated {
        if ranked.len() >= top_m_us {
            break;
        }
        let is_dup = ranked
            .iter()
            .any(|existing| same_leg_signature(existing, &cand));
        if !is_dup {
            ranked.push(cand);
        }
    }

    Ok(ActiveSetSearchOutput {
        ranked_candidates: ranked,
        evaluations,
        pruned_dust_splits,
        replay_us,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal wrapper bridging owned (path, weight) pairs into evaluate_active_set"
)]
fn evaluate_owned_pairs(
    snapshot: &PoolSnapshot,
    chain: Chain,
    pairs: &[(CandidatePath, u64)],
    amount_in: U256,
    max_slippage_bps: u16,
    gas_ctx: GasContext,
    backend: ConvexBackendUsed,
    gate: &BudgetGate<'_>,
    evaluations: &mut u32,
    replay_us: &mut u64,
) -> Result<EvaluatedActiveSet, RoutingError> {
    let path_refs: SmallVec<[&CandidatePath; 8]> = pairs.iter().map(|(p, _)| p).collect();
    let weights: SmallVec<[u64; 8]> = pairs.iter().map(|(_, w)| *w).collect();
    let t0 = gate.now_us();
    let res = evaluate_active_set(
        snapshot,
        chain,
        &path_refs,
        &weights,
        amount_in,
        max_slippage_bps,
        gas_ctx,
        backend,
    );
    *replay_us = replay_us.saturating_add(gate.elapsed_us(t0));
    *evaluations = evaluations.saturating_add(1);
    res
}

fn is_strictly_better(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> bool {
    cmp_candidates(a, b) == core::cmp::Ordering::Less
}

/// Canonical total order: highest `net_output_after_gas`, then highest gross output, then lowest
/// `total_gas_units`, then deterministic lexicographical leg ordering.
fn cmp_candidates(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> core::cmp::Ordering {
    b.net_output_after_gas
        .cmp(&a.net_output_after_gas)
        .then_with(|| b.replay.total_amount_out.cmp(&a.replay.total_amount_out))
        .then_with(|| a.total_gas_units.cmp(&b.total_gas_units))
        .then_with(|| a.replay.legs.len().cmp(&b.replay.legs.len()))
        .then_with(|| cmp_leg_order(a, b))
}

/// Lexicographic order of the candidates' legs by `(pool_id, amount_in)`.
pub(crate) fn cmp_leg_order(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> core::cmp::Ordering {
    let iter_a = a.replay.legs.iter().map(|l| (l.pool_id.0, l.amount_in));
    let iter_b = b.replay.legs.iter().map(|l| (l.pool_id.0, l.amount_in));
    iter_a.cmp(iter_b)
}

/// Whether `a` and `b` execute the same legs with the same inputs.
pub(crate) fn same_leg_signature(a: &EvaluatedActiveSet, b: &EvaluatedActiveSet) -> bool {
    if a.replay.legs.len() != b.replay.legs.len() {
        return false;
    }
    a.replay
        .legs
        .iter()
        .zip(b.replay.legs.iter())
        .all(|(la, lb)| {
            la.pool_id == lb.pool_id
                && la.token_in == lb.token_in
                && la.token_out == lb.token_out
                && la.amount_in == lb.amount_in
        })
}

/// Resolves the snapshot's native gas token ID and its `base_price_hint_e18` (if present and > 0).
fn resolve_native_token_and_hint(snapshot: &PoolSnapshot) -> (Option<TokenId>, Option<u128>) {
    if let Some(native_tid) = snapshot.token_id(Address::ZERO)
        && let Some(meta) = snapshot.token_meta(native_tid)
        && meta.custody_kind == CustodyKind::Native
    {
        let hint = (meta.base_price_hint_e18 > 0).then_some(meta.base_price_hint_e18);
        return (Some(native_tid), hint);
    }
    for (idx, meta) in snapshot.tokens.iter().enumerate() {
        if meta.custody_kind == CustodyKind::Native
            && let Ok(tid_u32) = u32::try_from(idx)
        {
            let hint = (meta.base_price_hint_e18 > 0).then_some(meta.base_price_hint_e18);
            return (Some(TokenId(tid_u32)), hint);
        }
    }
    (None, None)
}

/// Converts native execution wei into `target_token` smallest units (conservative ceiling).
///
/// Enforces dimensional unit integrity: NEVER falls back to `$1/ETH`, `1 ETH == 1 token`, or raw
/// unscaled wei for a non-native token! Uses:
/// 1. Exact 1:1 identity when `target_token` is `CustodyKind::Native`.
/// 2. Verified `base_price_hint_e18` ratio when both native and target carry positive hints.
/// 3. Active direct native-to-target pool spot quote via `hpm-protocols::math` when hints are absent.
/// 4. Fails closed otherwise: [`RoutingError::GasUnpriced`] when only the target is unpriced,
///    [`RoutingError::InvalidSnapshot`] when the native token is.
fn wei_to_token_units_ceil(
    snapshot: &PoolSnapshot,
    total_wei: U256,
    native_info: (Option<TokenId>, Option<u128>),
    target_token: TokenId,
) -> Result<U256, RoutingError> {
    if total_wei.is_zero() {
        return Ok(U256::ZERO);
    }

    let meta = snapshot
        .token_meta(target_token)
        .ok_or(RoutingError::InvalidSnapshot(
            "gas conversion target token missing from PoolSnapshot",
        ))?;
    if meta.custody_kind == CustodyKind::Native {
        return Ok(total_wei);
    }

    let (native_tid_opt, native_hint_opt) = native_info;
    let wad = U256::from(WAD);
    let dec_scale = pow10_u256(meta.decimals).ok_or(RoutingError::MathOverflow)?;

    if let Some(native_hint_e18) = native_hint_opt
        && meta.base_price_hint_e18 > 0
    {
        let value_base_e18 = u256_mul_div_ceil(total_wei, U256::from(native_hint_e18), wad)?;
        return u256_mul_div_ceil(
            value_base_e18,
            dec_scale,
            U256::from(meta.base_price_hint_e18),
        );
    }

    // Fallback ONLY to the deepest verified, hook-safe active direct pool quoting
    // `native -> target_token`, computing a conservative ceiling (`>= 1` on nonzero gas).
    if let Some(native_tid) = native_tid_opt
        && let Some(pools) = snapshot.pools_for_token(native_tid)
    {
        let mut best: Option<(bool, u64, PoolId)> = None;
        for &pid in pools {
            if !snapshot.bitmaps.active_pools.contains(pid.0)
                || !snapshot.bitmaps.hook_safe_pools.contains(pid.0)
            {
                continue;
            }
            let Some(loc) = snapshot.csr.locator(pid) else {
                continue;
            };
            if !loc.flags.contains(PoolFlags::ACTIVE)
                || !loc.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                || !loc.flags.contains(PoolFlags::HOOK_SAFE)
                || loc.flags.contains(PoolFlags::PAUSED)
            {
                continue;
            }
            if !snapshot
                .csr
                .tokens_for_pool(pid)
                .is_some_and(|toks| toks.contains(&target_token))
            {
                continue;
            }
            let depth = fast_pool_depth_score(snapshot, pid);
            if depth == 0 {
                continue;
            }
            let is_liquid = snapshot.bitmaps.liquid_tier_pools.contains(pid.0);
            let better = match best {
                None => true,
                Some((best_liq, best_depth, best_pid)) => {
                    (is_liquid, depth) > (best_liq, best_depth)
                        || ((is_liquid, depth) == (best_liq, best_depth) && pid.0 < best_pid.0)
                }
            };
            if better {
                best = Some((is_liquid, depth, pid));
            }
        }

        if let Some((_, _, best_pid)) = best {
            // Compute a conservative ceiling: probe a reference spot notional (`>= 0.001 ETH`)
            // when available so sub-unit L2 gas fees round UP cleanly instead of truncating to 0.
            let probe_wei = total_wei.max(U256::from(1_000_000_000_000_000u64));
            let probe_ceil = hpm_protocols::math::quote_pool_swap(
                snapshot,
                best_pid,
                native_tid,
                target_token,
                probe_wei,
            )
            .ok()
            .filter(|q| !q.amount_out.is_zero())
            .and_then(|q| u256_mul_div_ceil(total_wei, q.amount_out, probe_wei).ok());

            if let Ok(direct) = hpm_protocols::math::quote_pool_swap(
                snapshot,
                best_pid,
                native_tid,
                target_token,
                total_wei,
            ) {
                let direct_ceil = if direct.amount_out.is_zero() {
                    U256::from(1u64)
                } else {
                    direct.amount_out.saturating_add(U256::from(1u64))
                };
                let conservative = probe_ceil
                    .map_or(direct_ceil, |p| p.max(direct.amount_out))
                    .max(U256::from(1u64));
                return Ok(conservative);
            }
            if let Some(p) = probe_ceil {
                return Ok(p.max(U256::from(1u64)));
            }
        }
    }

    if native_hint_opt.is_some() {
        return Err(RoutingError::GasUnpriced {
            token_id: target_token,
        });
    }
    Err(RoutingError::InvalidSnapshot(
        "cannot convert non-zero gas wei to target token without verified native/target price hints or active native pool",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SteppedClock;

    const fn stepping(step_us: u64) -> SolveClock {
        SolveClock::Stepped(SteppedClock::new(step_us))
    }

    #[test]
    fn budget_gate_iterations_decide_without_reading_the_clock() {
        let clock = stepping(1_000_000);
        let budget = SolveBudget::Iterations {
            conic: 0,
            dual: 7,
            active_sets: 3,
        };
        let gate = BudgetGate::new(budget, &clock);

        assert!(!gate.admits_conic_seed(), "conic = 0 skips the conic seed");
        assert!(gate.admits_dual_seed());
        assert!(gate.admits_evaluation(0));
        assert!(gate.admits_evaluation(2));
        assert!(!gate.admits_evaluation(3), "the cap is exact");
        assert!(!gate.admits_evaluation(u32::MAX));
        assert_eq!(gate.budget(), budget);
        assert_eq!(
            clock.now_us(),
            0,
            "an iteration budget never reads the clock: the first read is still at 0"
        );
    }

    #[test]
    fn budget_gate_wall_clock_closes_at_the_deadline() {
        let clock = stepping(4_000);
        // 10 ms budget fixed at t = 0; each read advances 4 ms.
        let gate = BudgetGate::new(SolveBudget::WallClock { ms: 10 }, &clock);
        assert!(gate.admits_conic_seed(), "t = 4 ms");
        assert!(gate.admits_dual_seed(), "t = 8 ms");
        assert!(!gate.admits_evaluation(0), "t = 12 ms is past the deadline");
        assert_eq!(
            clock.now_us(),
            16_000,
            "a wall-clock budget read the clock 4 times"
        );
    }

    #[test]
    fn budget_gate_wall_clock_grants_the_minimum_budget() {
        let clock = stepping(9_000);
        let gate = BudgetGate::new(SolveBudget::WallClock { ms: 0 }, &clock);
        assert!(
            gate.admits_evaluation(0),
            "a zero budget is raised to MIN_WALL_CLOCK_MS (t = 9 ms < 10 ms)"
        );
        assert!(!gate.admits_evaluation(0), "t = 18 ms");
    }

    #[test]
    fn budget_gate_telemetry_reads_the_clock_in_every_mode() {
        let clock = stepping(5);
        let gate = BudgetGate::new(SolveBudget::DETERMINISTIC, &clock);
        let t0 = gate.now_us();
        assert_eq!(gate.elapsed_us(t0), 5);
        assert_eq!(clock.now_us(), 10, "two telemetry reads");
    }

    #[test]
    fn budget_deterministic_default_matches_wall_clock_iteration_caps() {
        let wall = SolveBudget::WallClock { ms: 150 };
        assert_eq!(
            SolveBudget::DETERMINISTIC.conic_iterations(),
            wall.conic_iterations()
        );
        assert_eq!(
            SolveBudget::DETERMINISTIC.dual_iterations(),
            wall.dual_iterations()
        );
    }
}
