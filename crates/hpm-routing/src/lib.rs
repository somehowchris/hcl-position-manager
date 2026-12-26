#![doc = include_str!("../README.md")]

//! Pure deterministic RPC-free convex CFMM multi-hop gas-aware swap optimizer (`SPEC-06`).
//!
//! Strictly enforces the five mathematical & engineering invariants of `SPEC-06 §1`:
//! - **Zero `hpm-rpc` / network / HTTP dependencies** (verified by `xtask check-signer-isolation`).
//! - **Zero `dyn`, zero `unsafe`, zero non-test `unwrap`/`expect`/`panic!`/`as` casts**.
//! - **Dimensional token-unit separation**: every pool owns distinct input (`Delta_i`) and output
//!   (`Lambda_i`) vectors in native token units.
//! - **Stage 0 `CoW` Portfolio Netting**: nets opposing same-custody demands via
//!   [`hpm_kernel::verify_netting_rewrite`] before external AMM routing.
//! - **Stage 1 Roaring + CSR Subgraph Pruning**: SIMD bitmap intersections + bounded-`K`-hop
//!   arena-allocated (`bumpalo::Bump`) candidate graph extraction.
//! - **Stage 2 Isolated Continuous Convex Relaxation**: pure-Rust `clarabel 0.11.1` CSC conic
//!   solver (`SecondOrderConeT`, `PowerConeT`/`GenPowerConeT`, concave hypograph cuts) paired with
//!   clean-room Bracketed KKT, Projected Frank-Wolfe, and Dual Decomposition warm-starts.
//! - **Stage 3 Discontinuous Fixed-Gas Active-Set Pruning**: models gas as a discontinuous fixed
//!   step (`g_i * z_i + g_tick * k_ticks`) to prune unprofitable dust splits.
//! - **Stage 4 Exact `U256` Sequential Replay**: mutates cloned pool state after every hop so a
//!   shared pool is NEVER quoted twice from stale initial reserves (ZERO floats in outputs!).
//! - **Stage 5 Top-`M` Finalist Ranking & Opt-In External Quote Comparison**: deterministic
//!   offline ranking with local REVM re-ranking hook and fail-closed `E4021`/REVM comparison gate.

#![deny(clippy::arithmetic_side_effects)]

pub mod convex;
mod cover_splits;
pub mod cow;
pub mod error;
pub mod exact_out;
pub mod gas;
pub mod math;
pub mod num;
pub mod ranking;
pub mod replay;
pub mod router;
pub mod subgraph;
pub mod types;

/// Canonical schema version for routing plans.
pub const ROUTING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

pub use convex::{
    ContinuousSplitCandidate, SPLIT_WEIGHT_SCALE, solve_clarabel_conic, solve_dual_decomposition,
    solve_fast_convex_split,
};
pub use cow::{
    CowNettingOutcome, NetExternalTrade, VerifiedTokenNetting, allocate_proceeds_to_demands,
    net_same_token_flows, run_cow_netting,
};
pub use cow::{FlowOnlyResiduals, allocate_trade_proceeds, flow_only_residuals};
pub use error::RoutingError;
pub use exact_out::{ExactOutSolution, MAX_BISECTION_ITERATIONS, solve_exact_in_for_out};
pub use gas::BudgetGate;
pub use gas::{
    ActiveSetSearchOutput, BASE_TX_GAS_UNITS, EvaluatedActiveSet, ExecutionBackendKind, GasContext,
    GasPricingMode, HolderFunding, RoutingDaModel, apply_singleton_warm_gas_and_da_bytes,
    compute_discontinuous_gas_cost, compute_discontinuous_gas_cost_for_legs,
    compute_legs_gas_and_da_bytes, convert_wei_fee_to_token_units_ceil, evaluate_active_set,
    select_active_sets_with_fixed_gas,
};
pub use math::{
    CLMM_TICK_GAS_UNITS, CURVE_FEE_DENOM, ExactSwapOutput, MAX_CLMM_TICK, MIN_CLMM_TICK, WAD,
    aerov2_swap_exact_in, balancer_swap_exact_in, clmm_hydrated_max_in, clmm_sqrt_ratio_at_tick,
    clmm_swap_exact_in, clmm_tick_at_sqrt_ratio, curve_ng_swap_exact_in, curve_ramped_a,
    erc4626_swap_exact_in, pendle_swap_exact_in, univ2_swap_exact_in,
};
pub use ranking::{
    rank_candidate_validations, rerank_candidates_with_revm, signed_bps_delta,
    validate_external_quote_submission_parity,
};
pub use replay::{
    PER_TICK_GAS_UNITS, PoolStateOverlay, ReplayedHop, ReplayedPath, SplitReplayOutcome,
    apply_slippage_floor, quantize_split_amounts_u256, quote_single_hop_readonly,
    replay_split_sequential, replay_weighted_split_at_guaranteed_inputs,
};
pub use replay::{SplitShape, enforce_reference_floors, replay_weighted_split};
pub use router::ConvexRouter;
pub use subgraph::{
    CandidatePath, CandidateSubgraph, DirectScreenContext, MAX_CANDIDATE_PATHS,
    MAX_CANDIDATE_POOLS, PathHop, RoutingScratchpad, extract_candidate_subgraph,
    extract_candidate_subgraph_for_trade, fast_pool_depth_score, filter_eligible_pools,
    filter_eligible_pools_for_request, normalized_pool_score,
};
pub use types::{
    CandidateValidation, CandidateValidationOutcome, CandidateValidationStatus, ConvexBackendUsed,
    CowNettingRecord, EMPTY_CALLDATA_KECCAK256, EXTERNAL_QUOTE_RECEIPT_DOMAIN,
    ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission, FinalistLimit,
    PositionAllocation, ProtocolMask, RevmVerificationState, RouteCandidate, RoutePlan,
    RouteRequest, RoutingResult, SolverTelemetry, SwapDirection, SwapLeg, SwapRouter, TokenDemand,
    compute_external_calldata_hash, default_protocol_id, resolved_protocol_id,
};
pub use types::{MonotonicClock, SolveBudget, SolveClock, SteppedClock};
pub use types::{NettingMode, PathFamilies};
pub use types::{PortfolioFinalist, RoutedTrade, RoutingResultV2, SwapDemandKind, TradeOutcome};
