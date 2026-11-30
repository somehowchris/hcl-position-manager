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
pub mod risk_guards;
pub mod schedule_and_approval;

pub mod policy_math;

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
pub use risk_guards::{
    exceeds_drain_guard, exceeds_drain_guard_u128, exceeds_slippage_guard_u128,
    health_ratio_ge_bps, inefficiency_gap_bps_u128,
};
pub use schedule_and_approval::{
    ApprovalCheckResult, ReceiptGate, evaluate_approval_gate, verify_approval_gate,
    verify_topo_order,
};

pub use policy_math::{
    ExactAllocationCheck, TimeGate, check_exact_allocation, compound_threshold_met,
    deviation_exceeds, evaluate_time_gate, fee_drag_within_bps, min_economic_amount,
    share_within_tolerance, split_exact_u128, verify_round_conservation,
};
pub use schedule_and_approval::{GateFreshness, evaluate_gate_freshness};
