//! Pure, `#![no_std]`, zero-dependency, Creusot-ready financial verification kernels.
//!
//! This crate sits at the root of the workspace DAG (`hpm-kernel -> ∅`). Every function is
//! panic-free, overflow-checked and allocation-free, and every function outside [`archetype`]
//! mirrors the Pearlite contracts specified in `docs/specs/04-position-accounting.md` §5:
//!
//! - [`fixed_point`]: Checked `mul_div` (`u64`, `u128`, 4-limb `u256`), basis-point scaling, and
//!   exact GCD normalization (closing `DEF-LS-01` ceiling overflow boundary).
//! - [`risk_guards`]: Zero-truncation cross-multiplied scam/drain, slippage, dual-valuation
//!   inefficiency spread, and lending health-factor bounds.
//! - [`allocation_and_rewrites`]: Claim-attribution conservation, anti-double-counting nested
//!   position tree NAV aggregation, opposing-flow netting, and rewrite-witness validation.
//! - [`schedule_and_approval`]: DAG topological acyclicity verification, `ExecutionId` +
//!   receipt-availability approval gating, and gate-block freshness.
//! - [`policy_math`] (Kernel D): exact splits of positive weights, validation of explicit
//!   allocations, exact tolerance bands, bucket-round conservation, cooldown gates, and harvest
//!   economics (fee drag, minimum economic amount, compounding threshold) for desired-state diffs
//!   and policies.
//! - [`protection_math`] (Kernel E): exact zero-float protection cost-optimization math
//!   (`SPEC-14 §3.3`), strict `(I1)` economic margin, `(I2)` hard cost ceiling with bounded
//!   catastrophic override, `(I3)` joint optimal bribe ceiling, conservative rounding conversions,
//!   bid-tier selection, and rolling 24-hour anti-griefing budget checks.
//! - [`archetype`]: week-aligned vote-escrow term math (`week_floor`, `ve_end_for_weeks`,
//!   `ve_extension_weeks`) with the maximum term as a parameter; proptested, not mirrored in
//!   `verification/creusot/`.

#![no_std]
#![doc = include_str!("../README.md")]
#![deny(clippy::arithmetic_side_effects)]

#[cfg(test)]
extern crate std;

pub mod allocation_and_rewrites;
pub mod archetype;
pub mod fixed_point;
pub mod policy_math;
pub mod protection_math;
pub mod risk_guards;
pub mod schedule_and_approval;

pub use allocation_and_rewrites::{
    CheckpointAttestation, CustodyNodeMode, FlatTreeNode, NettingResult, RewriteProofInput,
    aggregate_tree_nav, net_opposing_flows, pro_rata_allocate_u128, verify_claim_attribution,
    verify_flow_rewrite, verify_netting_rewrite,
};
pub use archetype::{WEEK_SECS, ve_end_for_weeks, ve_extension_weeks, week_floor};
pub use fixed_point::{
    BPS_DENOMINATOR, KernelMathError, Rounding, U256Limbs, apply_bps_u64, apply_bps_u128,
    apply_bps_u256, checked_mul_div_u64, checked_mul_div_u128, checked_mul_div_u256, gcd_u128,
    gcd_u256, mul_div_ceil_u64, mul_div_ceil_u128, mul_div_ceil_u256, mul_div_floor_u64,
    mul_div_floor_u128, mul_div_floor_u256,
};
pub use policy_math::{
    ExactAllocationCheck, TimeGate, check_exact_allocation, compound_threshold_met,
    deviation_exceeds, evaluate_time_gate, fee_drag_within_bps, min_economic_amount,
    share_within_tolerance, split_exact_u128, verify_round_conservation,
};
pub use protection_math::{
    BPS_SQUARED_DENOMINATOR, BidTierCandidate, BidTierCandidateU128, CatastrophicOverride,
    ConfirmationTier, ProtectionCostInputs, ProtectionCostInputsU128, ProtectionDecision,
    ProtectionDecisionU128, SelectedBidTier, SelectedBidTierU128, SuppressReason,
    TIER0_DEFAULT_SAFETY_MULT_BPS, TIER1_DEFAULT_SAFETY_MULT_BPS, TIER2_DEFAULT_SAFETY_MULT_BPS,
    base_units_to_wei_floor, base_units_to_wei_floor_u128, default_safety_mult_bps,
    evaluate_protection_trigger, evaluate_protection_trigger_u128, expected_loss_saved_floor,
    expected_loss_saved_floor_u128, griefing_budget_exceeded, griefing_budget_exceeded_u128,
    max_bribe_ceiling_i3, max_bribe_ceiling_i3_u128, meets_cost_ceiling_i2,
    meets_cost_ceiling_i2_u128, meets_economic_margin_i1, meets_economic_margin_i1_u128,
    reentry_buffer_ceil, reentry_buffer_ceil_u128, select_optimal_bid_tier,
    select_optimal_bid_tier_u128, u256_limbs_from_u128, wei_to_base_units_ceil,
    wei_to_base_units_ceil_u128,
};
pub use risk_guards::{
    exceeds_drain_guard, exceeds_drain_guard_u128, exceeds_slippage_guard_u128,
    health_ratio_ge_bps, inefficiency_gap_bps_u128,
};
pub use schedule_and_approval::{
    ApprovalCheckResult, GateFreshness, ReceiptGate, evaluate_approval_gate,
    evaluate_gate_freshness, verify_approval_gate, verify_topo_order,
};
