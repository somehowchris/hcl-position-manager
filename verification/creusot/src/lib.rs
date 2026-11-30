//! Isolated Creusot / Pearlite deductive verification mirror of `crates/hpm-kernel` (`SPEC-04 §5`).
//!
//! Every public type, constant, and function signature mirrors `crates/hpm-kernel/src/*.rs` with
//! zero drift (checked automatically by `verification/creusot/check-kernel-sync.py`) and zero
//! `#[trusted]` escapes on arithmetic, conservation, or approval bodies (`ACCT-004`).
//!
//! - [`kernel_a_fixed_point_guards`]: Checked `mul_div` (`u64`, `u128`), floor/ceil rounding
//!   boundaries (`DEF-LS-01`), zero-truncation drain/slippage guards, health-ratio cross-products,
//!   and dual-valuation inefficiency spread bounds.
//! - [`kernel_b_allocation_nav`]: Claim-attribution conservation, pro-rata floor allocation with
//!   exact remainder conservation, anti-double-counting nested tree NAV aggregation, opposing-flow
//!   netting, and `FC-06` flow/netting rewrite validation.
//! - [`kernel_c_schedule_approval`]: DAG topological acyclicity certificate, `FC-01` / `FC-07`
//!   `ExecutionId` + expiry + receipt-availability approval gating, and gate-block freshness.
//! - [`kernel_d_policy_math`]: exact splits of positive weights (floors, remainder to the last
//!   entry, `Σ out == total`), validation of explicit allocations, exact tolerance bands
//!   (`deviation_exceeds`, `share_within_tolerance`) as 256-bit cross products, bucket-round
//!   conservation, cooldown gates, and harvest economics (`fee_drag_within_bps`,
//!   `min_economic_amount`, `compound_threshold_met`).

#![no_std]

pub mod kernel_a_fixed_point_guards;
pub mod kernel_b_allocation_nav;
pub mod kernel_c_schedule_approval;
pub mod kernel_d_policy_math;

pub use kernel_a_fixed_point_guards::{
    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u64, checked_mul_div_u128,
    exceeds_drain_guard, exceeds_drain_guard_u128, exceeds_slippage_guard_u128,
    health_ratio_ge_bps, inefficiency_gap_bps_u128, mul_div_ceil_u64, mul_div_ceil_u128,
    mul_div_floor_u64, mul_div_floor_u128,
};
pub use kernel_b_allocation_nav::{
    CheckpointAttestation, CustodyNodeMode, FlatTreeNode, NettingResult, RewriteProofInput,
    aggregate_tree_nav, net_opposing_flows, pro_rata_allocate_u128, verify_claim_attribution,
    verify_flow_rewrite, verify_netting_rewrite,
};
pub use kernel_c_schedule_approval::{
    ApprovalCheckResult, ReceiptGate, evaluate_approval_gate, verify_approval_gate,
    verify_topo_order,
};
pub use kernel_d_policy_math::{
    ExactAllocationCheck, TimeGate, check_exact_allocation, compound_threshold_met,
    deviation_exceeds, evaluate_time_gate, fee_drag_within_bps, min_economic_amount,
    share_within_tolerance, split_exact_u128, verify_round_conservation,
};
pub use kernel_c_schedule_approval::{GateFreshness, evaluate_gate_freshness};
