//! Kernel E: exact zero-float protection cost-optimization math (`SPEC-14 §3.3`, `SENT-002`).
//!
//! Pure, `#![no_std]`, zero-dependency, allocation-free, Creusot-ready integer arithmetic for
//! real-time position protection and cost-optimized preemptive exit:
//!
//! - Conservative rounding conversions: costs convert from native wei to base currency with
//!   [`Rounding::Up`] ([`wei_to_base_units_ceil_u128`], [`wei_to_base_units_ceil`]), bribe
//!   budgets convert back to native wei with [`Rounding::Down`] ([`base_units_to_wei_floor_u128`],
//!   [`base_units_to_wei_floor`]), expected loss saved rounds [`Rounding::Down`]
//!   ([`expected_loss_saved_floor_u128`], [`expected_loss_saved_floor`]), and re-entry buffers
//!   round [`Rounding::Up`] ([`reentry_buffer_ceil_u128`], [`reentry_buffer_ceil`]).
//! - Exact cross-multiplied firing inequalities (zero division truncation, zero overflow):
//!   - `(I1)` strict economic margin (`meets_economic_margin_i1_u128` / `meets_economic_margin_i1`)
//!   - `(I2)` hard cost ceiling with bounded catastrophic override exception
//!     (`meets_cost_ceiling_i2_u128` / `meets_cost_ceiling_i2`)
//!   - `(I3)` joint optimal bribe ceiling bounded simultaneously by strict `(I1)`, `(I2)`, and
//!     `policy_fee_ceiling_base` (`max_bribe_ceiling_i3_u128` / `max_bribe_ceiling_i3`)
//! - End-to-end trigger evaluator (`evaluate_protection_trigger_u128` /
//!   `evaluate_protection_trigger`), minimum-cost feasible bid-tier selector
//!   (`select_optimal_bid_tier_u128` / `select_optimal_bid_tier`), and Layer-4 rolling 24-hour
//!   anti-griefing budget guard (`griefing_budget_exceeded_u128` / `griefing_budget_exceeded`).
//!
//! All `u128` functions and shared types are mirrored 1:1 with Pearlite contracts in
//! `verification/creusot/src/kernel_e_protection_math.rs` and proven in Z3 in
//! `verification/smt/kernel_e_protection_math.smt2`.

use core::cmp::Ordering;

use crate::fixed_point::{
    BPS_DENOMINATOR, KernelMathError, Rounding, U256Limbs, checked_mul_div_u128,
    checked_mul_div_u256, mul_u128_wide,
};

/// Basis-points squared denominator (`10_000 * 10_000 = 100_000_000`).
pub const BPS_SQUARED_DENOMINATOR: u128 = 100_000_000;

/// Default safety multiplier (`3.00x`) for Tier-0 unconfirmed Ethereum L1 mempool transactions.
pub const TIER0_DEFAULT_SAFETY_MULT_BPS: u32 = 30_000;

/// Default safety multiplier (`1.50x`) for Tier-1 append-only sequencer preconfirmations
/// (Optimism 200 ms Flashblocks or Arbitrum One 125 ms Fast Feed).
pub const TIER1_DEFAULT_SAFETY_MULT_BPS: u32 = 15_000;

/// Default safety multiplier (`1.15x`) for Tier-2 canonical sealed blocks
/// (Ethereum L1 or Base post-Denim 200 ms canonical blocks).
pub const TIER2_DEFAULT_SAFETY_MULT_BPS: u32 = 11_500;

/// Confirmation confidence tier governing anti-bait safety multiplier `M_tier_bps` (`SPEC-14 §3.5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-tier confirmation ontology matching SPEC-14 §3.5"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfirmationTier {
    /// Unconfirmed Ethereum L1 mempool tx (default `M_tier = 30_000` = 3.00x).
    Tier0UnconfirmedMempool,
    /// Append-only OP 200 ms Flashblock or Arbitrum 125 ms Fast Feed (`M_tier = 15_000` = 1.50x).
    Tier1SequencerPreconf,
    /// Canonical sealed block — ETH L1 or Base post-Denim 200 ms (`M_tier = 11_500` = 1.15x).
    Tier2CanonicalBlock,
}

/// Policy for the bounded catastrophic override exception to `(I2)` (`SPEC-14 §3.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-state catastrophic override ontology matching SPEC-14 §3.3"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CatastrophicOverride {
    /// Hard exit-cost ceiling `(I2)` is absolute; no override is permitted.
    Disabled,
    /// Permit overriding `(I2)` only when `delta_loss * 10_000 >= v_pre * min_loss_bps`
    /// and strictly `c_total < delta_loss`.
    Enabled {
        /// Minimum avoidable loss in basis points of `v_pre_base` (`0..=10_000`).
        min_loss_bps: u16,
    },
}

/// Deterministic suppression cause returned when a protection trigger degrades to `AlertOnly`
/// (`SPEC-14 §5.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed protection suppression ontology matching SPEC-14 §5.3"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuppressReason {
    /// Counterfactual post-threat value did not drop below pre-threat value (`delta_loss == 0`).
    ZeroAvoidableLoss,
    /// Strict `(I1)` economic margin hurdle was not met.
    EconomicMarginBelowHurdle,
    /// `(I2)` hard exit-cost ceiling was exceeded (and no catastrophic override qualified).
    CostExceedsHardCeiling,
    /// Candidate bribe exceeded the joint `(I3)` ceiling `C_bribe_max` (including policy fee cap).
    BribeExceedsOptimalCeiling,
    /// Rolling 24-hour anti-griefing protection cost budget was exhausted (`E9112`).
    GriefingBudgetExhausted,
    /// ONNX sidecar verdict uncertainty exceeded `max_uncertainty_bps` (`W9155`).
    HighOnnxUncertainty,
}

/// Exact `u128` integer inputs to the Creusot-verified protection cost optimizer (`SPEC-14 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtectionCostInputsU128 {
    /// Pre-threat realizable position value in `base_currency` smallest integer units (`V_pre`).
    pub v_pre_base: u128,
    /// Counterfactual unprotected post-threat value in `base_currency` units (`V_post,unprotected`).
    pub v_post_unprotected_base: u128,
    /// Exact REVM exit slippage/unwind impact cost (`C_slippage`).
    pub c_slippage_base: u128,
    /// L1/L2 execution base-fee cost rounded [`Rounding::Up`] (`C_exec_gas`).
    pub c_exec_gas_base: u128,
    /// Rollup L1 data-availability fee cost rounded [`Rounding::Up`] (`C_l1_da`).
    pub c_l1_da_base: u128,
    /// OP Stack Jovian/Isthmus operator fee cost rounded [`Rounding::Up`] (`C_operator`).
    pub c_operator_base: u128,
    /// Priority-fee / builder-tip cost rounded [`Rounding::Up`] (`C_bribe`).
    pub c_bribe_base: u128,
    /// Re-entry slippage, re-entry gas, and forgone yield buffer rounded [`Rounding::Up`]
    /// (`C_reentry_buf`).
    pub c_reentry_buf_base: u128,
    /// Calibrated threat materialization probability in basis points (`0..=10_000`).
    pub p_material_bps: u16,
    /// Calibrated inclusion probability for the chosen bid tier in basis points (`0..=10_000`).
    pub p_incl_bps: u16,
    /// Confirmation-tier safety margin multiplier in basis points (`>= 10_000`).
    pub m_tier_bps: u32,
    /// Hard exit-cost ceiling as basis points of `v_pre_base` (`0..=10_000`).
    pub max_exit_cost_bps: u16,
    /// Whether the bounded catastrophic override exception to `(I2)` is enabled.
    pub allow_catastrophic_override: bool,
    /// Minimum avoidable loss (in bps of `v_pre_base`) required to activate catastrophic override
    /// (`0..=10_000`).
    pub catastrophic_loss_bps: u16,
    /// Policy-level absolute priority-fee/bribe cap in `base_currency` smallest integer units.
    pub policy_fee_ceiling_base: u128,
}

/// Deterministic decision returned by [`evaluate_protection_trigger_u128`] (`SPEC-14 §5.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-outcome protection trigger decision matching SPEC-14 §5.3"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionDecisionU128 {
    /// All of `(I1)`, `(I2)`, and `(I3)` passed; exit is authorized up to `c_bribe_max_base`.
    Fire {
        /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
        delta_loss_base: u128,
        /// Exact total exit cost `c_fixed + c_bribe_base`.
        c_total_base: u128,
        /// Joint `(I1)/(I2)/(I3)` maximum allowable priority-fee/bribe cost.
        c_bribe_max_base: u128,
        /// `true` iff standard `(I2)` ceiling was exceeded and catastrophic override authorized it.
        used_catastrophic_override: bool,
    },
    /// At least one guard failed; suppress automated dispatch and emit `AlertOnly`.
    SuppressAlertOnly {
        /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
        delta_loss_base: u128,
        /// Exact total exit cost `c_fixed + c_bribe_base`.
        c_total_base: u128,
        /// First failing guard reason.
        reason: SuppressReason,
    },
}

/// Candidate competitive priority-fee / bribe tier evaluated by [`select_optimal_bid_tier_u128`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BidTierCandidateU128 {
    /// Priority-fee / bribe cost of this tier in base-currency units (rounded [`Rounding::Up`]).
    pub c_bribe_base: u128,
    /// Calibrated inclusion probability for this bid tier in basis points (`0..=10_000`).
    pub p_incl_bps: u16,
}

/// Minimum-cost competitive bid tier guaranteed to satisfy `(I1)`, `(I2)`, and `(I3)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SelectedBidTierU128 {
    /// Zero-based index of the selected tier in the caller's candidate slice.
    pub tier_index: usize,
    /// Selected tier's priority-fee / bribe cost in base-currency units.
    pub c_bribe_base: u128,
    /// Exact total exit cost (`c_fixed + c_bribe_base`) for the selected tier.
    pub c_total_base: u128,
    /// Joint `(I1)/(I2)/(I3)` bribe ceiling computed at the selected tier's `p_incl_bps`.
    pub c_bribe_max_base: u128,
    /// `true` iff catastrophic override of `(I2)` was required for the selected tier.
    pub used_catastrophic_override: bool,
}

/// Exact 4-limb 256-bit (`U256Limbs`) inputs to the protection cost optimizer (`SPEC-14 §5.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtectionCostInputs {
    /// Pre-threat realizable position value in `base_currency` smallest integer units (`V_pre`).
    pub v_pre_base: U256Limbs,
    /// Counterfactual unprotected post-threat value in `base_currency` units (`V_post,unprotected`).
    pub v_post_unprotected_base: U256Limbs,
    /// Exact REVM exit slippage/unwind impact cost (`C_slippage`).
    pub c_slippage_base: U256Limbs,
    /// L1/L2 execution base-fee cost rounded [`Rounding::Up`] (`C_exec_gas`).
    pub c_exec_gas_base: U256Limbs,
    /// Rollup L1 data-availability fee cost rounded [`Rounding::Up`] (`C_l1_da`).
    pub c_l1_da_base: U256Limbs,
    /// OP Stack Jovian/Isthmus operator fee cost rounded [`Rounding::Up`] (`C_operator`).
    pub c_operator_base: U256Limbs,
    /// Priority-fee / builder-tip cost rounded [`Rounding::Up`] (`C_bribe`).
    pub c_bribe_base: U256Limbs,
    /// Re-entry slippage, re-entry gas, and forgone yield buffer rounded [`Rounding::Up`]
    /// (`C_reentry_buf`).
    pub c_reentry_buf_base: U256Limbs,
    /// Calibrated threat materialization probability in basis points (`0..=10_000`).
    pub p_material_bps: u16,
    /// Calibrated inclusion probability for the chosen bid tier in basis points (`0..=10_000`).
    pub p_incl_bps: u16,
    /// Confirmation-tier safety margin multiplier in basis points (`>= 10_000`).
    pub m_tier_bps: u32,
    /// Hard exit-cost ceiling as basis points of `v_pre_base` (`0..=10_000`).
    pub max_exit_cost_bps: u16,
    /// Whether the bounded catastrophic override exception to `(I2)` is enabled.
    pub allow_catastrophic_override: bool,
    /// Minimum avoidable loss (in bps of `v_pre_base`) required to activate catastrophic override
    /// (`0..=10_000`).
    pub catastrophic_loss_bps: u16,
    /// Policy-level absolute priority-fee/bribe cap in `base_currency` smallest integer units.
    pub policy_fee_ceiling_base: U256Limbs,
}

/// Deterministic 256-bit decision returned by [`evaluate_protection_trigger`] (`SPEC-14 §5.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-outcome protection trigger decision matching SPEC-14 §5.3"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionDecision {
    /// All of `(I1)`, `(I2)`, and `(I3)` passed; exit is authorized up to `c_bribe_max_base`.
    Fire {
        /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
        delta_loss_base: U256Limbs,
        /// Exact total exit cost `c_fixed + c_bribe_base`.
        c_total_base: U256Limbs,
        /// Joint `(I1)/(I2)/(I3)` maximum allowable priority-fee/bribe cost.
        c_bribe_max_base: U256Limbs,
        /// `true` iff standard `(I2)` ceiling was exceeded and catastrophic override authorized it.
        used_catastrophic_override: bool,
    },
    /// At least one guard failed; suppress automated dispatch and emit `AlertOnly`.
    SuppressAlertOnly {
        /// Avoidable loss `sat_sub(v_pre_base, v_post_unprotected_base)`.
        delta_loss_base: U256Limbs,
        /// Exact total exit cost `c_fixed + c_bribe_base`.
        c_total_base: U256Limbs,
        /// First failing guard reason.
        reason: SuppressReason,
    },
}

/// Candidate 256-bit competitive priority-fee / bribe tier evaluated by [`select_optimal_bid_tier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BidTierCandidate {
    /// Priority-fee / bribe cost of this tier in base-currency units (rounded [`Rounding::Up`]).
    pub c_bribe_base: U256Limbs,
    /// Calibrated inclusion probability for this bid tier in basis points (`0..=10_000`).
    pub p_incl_bps: u16,
}

/// Minimum-cost 256-bit competitive bid tier guaranteed to satisfy `(I1)`, `(I2)`, and `(I3)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SelectedBidTier {
    /// Zero-based index of the selected tier in the caller's candidate slice.
    pub tier_index: usize,
    /// Selected tier's priority-fee / bribe cost in base-currency units.
    pub c_bribe_base: U256Limbs,
    /// Exact total exit cost (`c_fixed + c_bribe_base`) for the selected tier.
    pub c_total_base: U256Limbs,
    /// Joint `(I1)/(I2)/(I3)` bribe ceiling computed at the selected tier's `p_incl_bps`.
    pub c_bribe_max_base: U256Limbs,
    /// `true` iff catastrophic override of `(I2)` was required for the selected tier.
    pub used_catastrophic_override: bool,
}

// ============================================================================
// Private Creusot-Mirrored Helpers (u128 / exact 256-bit pairs)
// ============================================================================

/// Compares exact 256-bit unsigned `(hi, lo)` pairs: `a > b`.
#[inline]
const fn u256_pair_gt(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 > b.1)
}

/// Compares exact 256-bit unsigned `(hi, lo)` pairs: `a <= b`.
#[inline]
const fn u256_pair_le(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 < b.0 || (a.0 == b.0 && a.1 <= b.1)
}

/// Exact sum `a + b` as a 256-bit `(hi, lo)` pair with `hi in {0, 1}`.
#[inline]
const fn u128_add_wide(a: u128, b: u128) -> (u128, u128) {
    let (lo, carried) = a.overflowing_add(b);
    let hi: u128 = if carried { 1 } else { 0 };
    (hi, lo)
}

/// Checked sum of the 5 non-bribe fixed exit-cost components in `u128`.
fn checked_sum_fixed_costs_u128(
    inputs: &ProtectionCostInputsU128,
) -> Result<u128, KernelMathError> {
    let s1 = inputs
        .c_slippage_base
        .checked_add(inputs.c_exec_gas_base)
        .ok_or(KernelMathError::Overflow)?;
    let s2 = s1
        .checked_add(inputs.c_l1_da_base)
        .ok_or(KernelMathError::Overflow)?;
    let s3 = s2
        .checked_add(inputs.c_operator_base)
        .ok_or(KernelMathError::Overflow)?;
    s3.checked_add(inputs.c_reentry_buf_base)
        .ok_or(KernelMathError::Overflow)
}

// ============================================================================
// Public Creusot-Mirrored u128 Protection Math API (Kernel E)
// ============================================================================

/// Returns the default anti-bait safety multiplier `M_tier_bps` for `tier` (`SPEC-14 §3.5`).
#[must_use]
pub const fn default_safety_mult_bps(tier: ConfirmationTier) -> u32 {
    match tier {
        ConfirmationTier::Tier0UnconfirmedMempool => TIER0_DEFAULT_SAFETY_MULT_BPS,
        ConfirmationTier::Tier1SequencerPreconf => TIER1_DEFAULT_SAFETY_MULT_BPS,
        ConfirmationTier::Tier2CanonicalBlock => TIER2_DEFAULT_SAFETY_MULT_BPS,
    }
}

/// Converts a native cost in wei to `base_currency` units rounded [`Rounding::Up`].
///
/// Computes `ceil(fee_wei * native_price_base / wei_per_native)` so exit costs are never
/// understated (`SPEC-14 §3.3`).
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `wei_per_native == 0`, or
/// [`KernelMathError::Overflow`] if the ceiling-rounded result exceeds `u128::MAX`.
pub fn wei_to_base_units_ceil_u128(
    fee_wei: u128,
    native_price_base: u128,
    wei_per_native: u128,
) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(fee_wei, native_price_base, wei_per_native, Rounding::Up)
}

/// Converts a `base_currency` bribe budget back to native wei rounded [`Rounding::Down`].
///
/// Computes `floor(amount_base * wei_per_native / native_price_base)`, guaranteeing that
/// converting back to base units with [`wei_to_base_units_ceil_u128`] never exceeds `amount_base`.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `native_price_base == 0`, or
/// [`KernelMathError::Overflow`] if the floor-rounded result exceeds `u128::MAX`.
pub fn base_units_to_wei_floor_u128(
    amount_base: u128,
    native_price_base: u128,
    wei_per_native: u128,
) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(
        amount_base,
        wei_per_native,
        native_price_base,
        Rounding::Down,
    )
}

/// Computes expected loss saved in `base_currency` units rounded [`Rounding::Down`].
///
/// Evaluates `floor(delta_loss_base * p_material_bps * p_incl_bps / 10^8)` so expected protection
/// benefit is never overstated (`SPEC-14 §3.3`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `p_material_bps > 10_000` or `p_incl_bps > 10_000`.
pub fn expected_loss_saved_floor_u128(
    delta_loss_base: u128,
    p_material_bps: u16,
    p_incl_bps: u16,
) -> Result<u128, KernelMathError> {
    if u32::from(p_material_bps) > BPS_DENOMINATOR || u32::from(p_incl_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let p_prod = u128::from(p_material_bps).wrapping_mul(u128::from(p_incl_bps));
    checked_mul_div_u128(
        delta_loss_base,
        p_prod,
        BPS_SQUARED_DENOMINATOR,
        Rounding::Down,
    )
}

/// Computes the conservative re-entry cost buffer (`C_reentry_buf`, `SPEC-14 §3.3`):
/// `ceil(exit_value_base * reentry_slippage_bps / 10_000) + reentry_gas_base + forgone_yield_base`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `reentry_slippage_bps > 10_000`, or
/// [`KernelMathError::Overflow`] if the total buffer exceeds `u128::MAX`.
pub fn reentry_buffer_ceil_u128(
    exit_value_base: u128,
    reentry_slippage_bps: u16,
    reentry_gas_base: u128,
    forgone_yield_base: u128,
) -> Result<u128, KernelMathError> {
    if u32::from(reentry_slippage_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let reentry_slippage = checked_mul_div_u128(
        exit_value_base,
        u128::from(reentry_slippage_bps),
        u128::from(BPS_DENOMINATOR),
        Rounding::Up,
    )?;
    let with_gas = reentry_slippage
        .checked_add(reentry_gas_base)
        .ok_or(KernelMathError::Overflow)?;
    with_gas
        .checked_add(forgone_yield_base)
        .ok_or(KernelMathError::Overflow)
}

/// Evaluates strict `(I1)` economic margin inequality over exact 256-bit cross products
/// (`SPEC-14 §3.3`):
///
/// `delta_loss * p_material * p_incl * 10_000 > c_total * m_tier * 10_000 * 10_000`
///
/// Equivalently (cancelling the positive common factor `10_000`):
/// `delta_loss * (p_material * p_incl) > c_total * (m_tier * 10_000)`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `p_material_bps > 10_000` or `p_incl_bps > 10_000`,
/// or [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`.
pub fn meets_economic_margin_i1_u128(
    delta_loss_base: u128,
    c_total_base: u128,
    p_material_bps: u16,
    p_incl_bps: u16,
    m_tier_bps: u32,
) -> Result<bool, KernelMathError> {
    if u32::from(p_material_bps) > BPS_DENOMINATOR || u32::from(p_incl_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    if m_tier_bps < BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidInput);
    }
    let p_prod = u128::from(p_material_bps).wrapping_mul(u128::from(p_incl_bps));
    let m_scaled = u128::from(m_tier_bps).wrapping_mul(u128::from(BPS_DENOMINATOR));
    let lhs = mul_u128_wide(delta_loss_base, p_prod);
    let rhs = mul_u128_wide(c_total_base, m_scaled);
    Ok(u256_pair_gt(lhs, rhs))
}

/// Evaluates `(I2)` hard cost ceiling with its bounded catastrophic override exception
/// (`SPEC-14 §3.3`).
///
/// - Standard ceiling: `c_total * 10_000 <= v_pre * max_exit_cost_bps`.
/// - Catastrophic override: permitted ONLY under [`CatastrophicOverride::Enabled`] when
///   `delta_loss * 10_000 >= v_pre * min_loss_bps` AND strictly `c_total < delta_loss`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_exit_cost_bps > 10_000` or
/// `min_loss_bps > 10_000`.
pub fn meets_cost_ceiling_i2_u128(
    v_pre_base: u128,
    delta_loss_base: u128,
    c_total_base: u128,
    max_exit_cost_bps: u16,
    catastrophic_override: CatastrophicOverride,
) -> Result<bool, KernelMathError> {
    if u32::from(max_exit_cost_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    match catastrophic_override {
        CatastrophicOverride::Disabled => {}
        CatastrophicOverride::Enabled { min_loss_bps } => {
            if u32::from(min_loss_bps) > BPS_DENOMINATOR {
                return Err(KernelMathError::InvalidBps);
            }
        }
    }
    let scaled_cost = mul_u128_wide(c_total_base, u128::from(BPS_DENOMINATOR));
    let allowed_cost = mul_u128_wide(v_pre_base, u128::from(max_exit_cost_bps));
    if u256_pair_le(scaled_cost, allowed_cost) {
        return Ok(true);
    }
    match catastrophic_override {
        CatastrophicOverride::Disabled => Ok(false),
        CatastrophicOverride::Enabled { min_loss_bps } => {
            let scaled_loss = mul_u128_wide(delta_loss_base, u128::from(BPS_DENOMINATOR));
            let catastrophic_floor = mul_u128_wide(v_pre_base, u128::from(min_loss_bps));
            Ok(u256_pair_le(catastrophic_floor, scaled_loss) && c_total_base < delta_loss_base)
        }
    }
}

/// Computes the `(I3)` joint optimal priority-fee / bribe ceiling `C_bribe_max` (`SPEC-14 §3.3`),
/// bounded simultaneously by strict `(I1)`, `(I2)` (or active catastrophic override), and
/// `policy_fee_ceiling_base`:
///
/// - `C_max_I1 = 0` if `P == 0`, else `floor((P - 1) / (M_tier * 10_000)) == ceil(P / (M_tier * 10_000)) - 1`,
///   where `P = delta_loss * p_material * p_incl`.
/// - `C_max_I2 = sat_sub(delta_loss, 1)` if catastrophic override is active, else
///   `floor(v_pre * max_exit_cost_bps / 10_000)`.
/// - `C_bribe_max = min(policy_fee_ceiling_base, sat_sub(min(C_max_I1, C_max_I2), C_fixed))`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if any basis-point parameter exceeds `10_000`,
/// [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`, or [`KernelMathError::Overflow`]
/// if summing the 5 fixed cost components overflows `u128`.
pub fn max_bribe_ceiling_i3_u128(
    inputs: &ProtectionCostInputsU128,
) -> Result<u128, KernelMathError> {
    if u32::from(inputs.p_material_bps) > BPS_DENOMINATOR
        || u32::from(inputs.p_incl_bps) > BPS_DENOMINATOR
        || u32::from(inputs.max_exit_cost_bps) > BPS_DENOMINATOR
        || u32::from(inputs.catastrophic_loss_bps) > BPS_DENOMINATOR
    {
        return Err(KernelMathError::InvalidBps);
    }
    if inputs.m_tier_bps < BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidInput);
    }
    let c_fixed = checked_sum_fixed_costs_u128(inputs)?;
    let delta_loss = inputs
        .v_pre_base
        .saturating_sub(inputs.v_post_unprotected_base);
    let p_prod = u128::from(inputs.p_material_bps).wrapping_mul(u128::from(inputs.p_incl_bps));
    let m_scaled = u128::from(inputs.m_tier_bps).wrapping_mul(u128::from(BPS_DENOMINATOR));
    let ceil_i1 = checked_mul_div_u128(delta_loss, p_prod, m_scaled, Rounding::Up)?;
    let c_max_i1 = ceil_i1.saturating_sub(1);

    let scaled_loss = mul_u128_wide(delta_loss, u128::from(BPS_DENOMINATOR));
    let catastrophic_floor =
        mul_u128_wide(inputs.v_pre_base, u128::from(inputs.catastrophic_loss_bps));
    let cat_active =
        inputs.allow_catastrophic_override && u256_pair_le(catastrophic_floor, scaled_loss);
    let c_max_i2 = if cat_active {
        delta_loss.saturating_sub(1)
    } else {
        checked_mul_div_u128(
            inputs.v_pre_base,
            u128::from(inputs.max_exit_cost_bps),
            u128::from(BPS_DENOMINATOR),
            Rounding::Down,
        )?
    };

    let c_max_joint = if c_max_i1 < c_max_i2 {
        c_max_i1
    } else {
        c_max_i2
    };
    let room = c_max_joint.saturating_sub(c_fixed);
    if inputs.policy_fee_ceiling_base < room {
        Ok(inputs.policy_fee_ceiling_base)
    } else {
        Ok(room)
    }
}

/// Evaluates a protection trigger against `(I1)`, `(I2)`, and `(I3)` over `u128` base-currency
/// units (`SPEC-14 §3.3`, `§5.3`, `SENT-002`).
///
/// Authorizes [`ProtectionDecisionU128::Fire`] if and only if:
/// 1. `delta_loss > 0`,
/// 2. strict `(I1)` holds,
/// 3. `(I2)` holds (standard ceiling or bounded catastrophic override), and
/// 4. `c_bribe_base <= c_bribe_max_base` (which simultaneously enforces `policy_fee_ceiling_base`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if any basis-point field exceeds `10_000`,
/// [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`, or [`KernelMathError::Overflow`]
/// if summing exit costs overflows `u128`.
pub fn evaluate_protection_trigger_u128(
    inputs: &ProtectionCostInputsU128,
) -> Result<ProtectionDecisionU128, KernelMathError> {
    if u32::from(inputs.p_material_bps) > BPS_DENOMINATOR
        || u32::from(inputs.p_incl_bps) > BPS_DENOMINATOR
        || u32::from(inputs.max_exit_cost_bps) > BPS_DENOMINATOR
        || u32::from(inputs.catastrophic_loss_bps) > BPS_DENOMINATOR
    {
        return Err(KernelMathError::InvalidBps);
    }
    if inputs.m_tier_bps < BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidInput);
    }
    let c_fixed = checked_sum_fixed_costs_u128(inputs)?;
    let c_total = c_fixed
        .checked_add(inputs.c_bribe_base)
        .ok_or(KernelMathError::Overflow)?;
    let delta_loss = inputs
        .v_pre_base
        .saturating_sub(inputs.v_post_unprotected_base);

    if delta_loss == 0 {
        return Ok(ProtectionDecisionU128::SuppressAlertOnly {
            delta_loss_base: 0,
            c_total_base: c_total,
            reason: SuppressReason::ZeroAvoidableLoss,
        });
    }

    if !meets_economic_margin_i1_u128(
        delta_loss,
        c_total,
        inputs.p_material_bps,
        inputs.p_incl_bps,
        inputs.m_tier_bps,
    )? {
        return Ok(ProtectionDecisionU128::SuppressAlertOnly {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            reason: SuppressReason::EconomicMarginBelowHurdle,
        });
    }

    let std_ok = u256_pair_le(
        mul_u128_wide(c_total, u128::from(BPS_DENOMINATOR)),
        mul_u128_wide(inputs.v_pre_base, u128::from(inputs.max_exit_cost_bps)),
    );
    let catastrophic_override = if inputs.allow_catastrophic_override {
        CatastrophicOverride::Enabled {
            min_loss_bps: inputs.catastrophic_loss_bps,
        }
    } else {
        CatastrophicOverride::Disabled
    };
    let i2_ok = meets_cost_ceiling_i2_u128(
        inputs.v_pre_base,
        delta_loss,
        c_total,
        inputs.max_exit_cost_bps,
        catastrophic_override,
    )?;
    if !i2_ok {
        return Ok(ProtectionDecisionU128::SuppressAlertOnly {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            reason: SuppressReason::CostExceedsHardCeiling,
        });
    }
    let used_catastrophic_override = !std_ok;

    let c_bribe_max = max_bribe_ceiling_i3_u128(inputs)?;
    if inputs.c_bribe_base > c_bribe_max {
        return Ok(ProtectionDecisionU128::SuppressAlertOnly {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            reason: SuppressReason::BribeExceedsOptimalCeiling,
        });
    }

    Ok(ProtectionDecisionU128::Fire {
        delta_loss_base: delta_loss,
        c_total_base: c_total,
        c_bribe_max_base: c_bribe_max,
        used_catastrophic_override,
    })
}

/// Selects the minimum-cost feasible bid tier satisfying `(I1)`, `(I2)`, and `(I3)`.
///
/// Evaluates every candidate in `tiers`, breaking exact bribe ties in favor of higher `p_incl_bps`
/// and then earliest slice index (`SPEC-14 §3.3`).
///
/// Returns `Ok(None)` when no candidate tier is feasible (suppressing to `AlertOnly`). Any
/// candidate whose `c_fixed + c_bribe` would overflow `u128` is strictly infeasible (`> delta_loss`)
/// and is skipped rather than aborting cheaper feasible tiers.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if any basis-point parameter in `base_inputs` or any
/// candidate tier exceeds `10_000`, [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`,
/// or [`KernelMathError::Overflow`] if summing the 5 fixed cost components overflows `u128`.
pub fn select_optimal_bid_tier_u128(
    base_inputs: &ProtectionCostInputsU128,
    tiers: &[BidTierCandidateU128],
) -> Result<Option<SelectedBidTierU128>, KernelMathError> {
    if u32::from(base_inputs.p_material_bps) > BPS_DENOMINATOR
        || u32::from(base_inputs.p_incl_bps) > BPS_DENOMINATOR
        || u32::from(base_inputs.max_exit_cost_bps) > BPS_DENOMINATOR
        || u32::from(base_inputs.catastrophic_loss_bps) > BPS_DENOMINATOR
    {
        return Err(KernelMathError::InvalidBps);
    }
    if base_inputs.m_tier_bps < BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidInput);
    }
    let c_fixed = checked_sum_fixed_costs_u128(base_inputs)?;

    let delta_loss = base_inputs
        .v_pre_base
        .saturating_sub(base_inputs.v_post_unprotected_base);
    let p_material = u128::from(base_inputs.p_material_bps);
    let m_scaled = u128::from(base_inputs.m_tier_bps).wrapping_mul(u128::from(BPS_DENOMINATOR));
    let has_positive_ev = delta_loss > 0 && p_material > 0;
    let std_max_i2 = if has_positive_ev {
        checked_mul_div_u128(
            base_inputs.v_pre_base,
            u128::from(base_inputs.max_exit_cost_bps),
            u128::from(BPS_DENOMINATOR),
            Rounding::Down,
        )?
    } else {
        0
    };
    let cat_active = has_positive_ev
        && base_inputs.allow_catastrophic_override
        && u256_pair_le(
            mul_u128_wide(
                base_inputs.v_pre_base,
                u128::from(base_inputs.catastrophic_loss_bps),
            ),
            mul_u128_wide(delta_loss, u128::from(BPS_DENOMINATOR)),
        );
    let c_max_i2 = if cat_active {
        delta_loss.saturating_sub(1)
    } else {
        std_max_i2
    };
    let policy_fee_ceiling = base_inputs.policy_fee_ceiling_base;
    let can_fire = has_positive_ev && c_fixed <= c_max_i2;
    let max_bribe_i2 = c_max_i2.saturating_sub(c_fixed);
    let max_bribe_cap = if policy_fee_ceiling < max_bribe_i2 {
        policy_fee_ceiling
    } else {
        max_bribe_i2
    };

    let mut best: Option<SelectedBidTierU128> = None;
    let mut best_p_incl: u16 = 0;
    let mut cur_index: usize = 0;

    for &tier in tiers {
        if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
            return Err(KernelMathError::InvalidBps);
        }
        if can_fire && tier.p_incl_bps > 0 && tier.c_bribe_base <= max_bribe_cap {
            let improves = match best {
                Some(prev) if tier.c_bribe_base < prev.c_bribe_base => true,
                Some(prev) if tier.c_bribe_base == prev.c_bribe_base => {
                    tier.p_incl_bps > best_p_incl
                }
                Some(_) => false,
                None => true,
            };
            if improves && let Some(c_total_base) = c_fixed.checked_add(tier.c_bribe_base) {
                let p_prod = p_material.wrapping_mul(u128::from(tier.p_incl_bps));
                let lhs_i1 = mul_u128_wide(delta_loss, p_prod);
                let rhs_i1 = mul_u128_wide(c_total_base, m_scaled);
                if u256_pair_gt(lhs_i1, rhs_i1) {
                    let ceil_i1 = checked_mul_div_u128(delta_loss, p_prod, m_scaled, Rounding::Up)?;
                    let c_max_i1 = ceil_i1.saturating_sub(1);
                    let c_max_joint = if c_max_i1 < c_max_i2 {
                        c_max_i1
                    } else {
                        c_max_i2
                    };
                    let room = c_max_joint.saturating_sub(c_fixed);
                    let c_bribe_max_base = if policy_fee_ceiling < room {
                        policy_fee_ceiling
                    } else {
                        room
                    };
                    if tier.c_bribe_base <= c_bribe_max_base {
                        best = Some(SelectedBidTierU128 {
                            tier_index: cur_index,
                            c_bribe_base: tier.c_bribe_base,
                            c_total_base,
                            c_bribe_max_base,
                            used_catastrophic_override: c_total_base > std_max_i2,
                        });
                        best_p_incl = tier.p_incl_bps;
                    }
                }
            }
        }
        cur_index = cur_index.wrapping_add(1);
    }

    Ok(best)
}

/// Checks Layer-4 rolling 24-hour anti-griefing budget cap (`SPEC-14 §3.5`, `E9112`).
///
/// Returns `Ok(true)` iff `(spent_24h_base + next_cost_base) * 10_000 > v_pre_base * max_cost_bps_per_24h`
/// using exact wide integer arithmetic with zero overflow across the full `u128` range.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_cost_bps_per_24h > 10_000`.
pub fn griefing_budget_exceeded_u128(
    v_pre_base: u128,
    spent_24h_base: u128,
    next_cost_base: u128,
    max_cost_bps_per_24h: u16,
) -> Result<bool, KernelMathError> {
    if u32::from(max_cost_bps_per_24h) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let (carry, total_lo) = u128_add_wide(spent_24h_base, next_cost_base);
    if carry != 0 {
        return Ok(true);
    }
    let lhs = mul_u128_wide(total_lo, u128::from(BPS_DENOMINATOR));
    let rhs = mul_u128_wide(v_pre_base, u128::from(max_cost_bps_per_24h));
    Ok(u256_pair_gt(lhs, rhs))
}

// ============================================================================
// Private Exact 256-bit / 320-bit Helpers (U256Limbs = [u64; 4])
// ============================================================================

/// Zero value in 4-limb 256-bit representation.
const U256_ZERO: U256Limbs = [0, 0, 0, 0];

/// Unit value `1` in 4-limb 256-bit representation.
const U256_ONE: U256Limbs = [1, 0, 0, 0];

/// Standard 18-decimal native unit (`10^18` wei per ETH / OP / Base / Arbitrum native token).
const WEI_PER_ETH_U64: u64 = 1_000_000_000_000_000_000;

/// Maximum `m_tier_bps` for the exact overflow-free `u128` product path (`m_scaled <= 10^9 < 2^30`).
const FAST_U128_MAX_M_TIER_BPS: u32 = 100_000;

/// High-limb ceiling `< 2^33` ensuring `x < 2^97` so `(x + y) * m_scaled < 2^98 * 2^30 = 2^128`.
const FAST_U128_HI_LIMIT: u64 = 1u64 << 33;

/// Splits a `u128` into little-endian `(lo, hi)` `u64` words with zero `as` casts.
#[inline]
const fn split_u128(val: u128) -> (u64, u64) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = val.to_le_bytes();
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

#[inline]
const fn join_u128(lo: u64, hi: u64) -> u128 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = lo.to_le_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = hi.to_le_bytes();
    u128::from_le_bytes([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ])
}

/// Converts a `u128` into little-endian 4-limb [`U256Limbs`].
#[must_use]
pub const fn u256_limbs_from_u128(val: u128) -> U256Limbs {
    let (lo, hi) = split_u128(val);
    [lo, hi, 0, 0]
}

/// Returns `true` iff all 4 limbs are zero.
#[inline]
const fn u256_is_zero(a: U256Limbs) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

/// Exact comparison of two little-endian 4-limb 256-bit integers.
#[inline]
const fn u256_cmp(a: U256Limbs, b: U256Limbs) -> Ordering {
    if a[3] != b[3] {
        return if a[3] < b[3] {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    if a[2] != b[2] {
        return if a[2] < b[2] {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    if a[1] != b[1] {
        return if a[1] < b[1] {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    if a[0] < b[0] {
        Ordering::Less
    } else if a[0] > b[0] {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Minimum of two 256-bit integers.
#[inline]
const fn u256_min(a: U256Limbs, b: U256Limbs) -> U256Limbs {
    if matches!(u256_cmp(a, b), Ordering::Less) {
        a
    } else {
        b
    }
}

/// Exact addition of two 256-bit integers returning `(sum, carry_out)`.
#[inline]
const fn u256_add_carry(a: U256Limbs, b: U256Limbs) -> (U256Limbs, bool) {
    let (s0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (s1, c1b) = t1.overflowing_add(if c0 { 1 } else { 0 });
    let c1 = c1a || c1b;
    let (t2, c2a) = a[2].overflowing_add(b[2]);
    let (s2, c2b) = t2.overflowing_add(if c1 { 1 } else { 0 });
    let c2 = c2a || c2b;
    let (t3, c3a) = a[3].overflowing_add(b[3]);
    let (s3, c3b) = t3.overflowing_add(if c2 { 1 } else { 0 });
    ([s0, s1, s2, s3], c3a || c3b)
}

/// Checked addition of two 256-bit integers.
#[inline]
const fn u256_checked_add(a: U256Limbs, b: U256Limbs) -> Option<U256Limbs> {
    let (sum, carry) = u256_add_carry(a, b);
    if carry { None } else { Some(sum) }
}

/// Saturating subtraction `sat_sub(a, b)` over 256-bit integers.
#[inline]
const fn u256_sat_sub(a: U256Limbs, b: U256Limbs) -> U256Limbs {
    let (d0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (d1, b1b) = t1.overflowing_sub(if b0 { 1 } else { 0 });
    let b1 = b1a || b1b;
    let (t2, b2a) = a[2].overflowing_sub(b[2]);
    let (d2, b2b) = t2.overflowing_sub(if b1 { 1 } else { 0 });
    let b2 = b2a || b2b;
    let (t3, b3a) = a[3].overflowing_sub(b[3]);
    let (d3, b3b) = t3.overflowing_sub(if b2 { 1 } else { 0 });
    if b3a || b3b {
        U256_ZERO
    } else {
        [d0, d1, d2, d3]
    }
}

/// Subtracts `1` from a non-zero 320-bit integer `[u64; 5]`.
#[inline]
const fn u320_sub_one(u: [u64; 5]) -> [u64; 5] {
    let (d0, b0) = u[0].overflowing_sub(1);
    let (d1, b1) = u[1].overflowing_sub(if b0 { 1 } else { 0 });
    let (d2, b2) = u[2].overflowing_sub(if b1 { 1 } else { 0 });
    let (d3, b3) = u[3].overflowing_sub(if b2 { 1 } else { 0 });
    [d0, d1, d2, d3, u[4].wrapping_sub(if b3 { 1 } else { 0 })]
}

/// Exact straight-line 4-limb x 1-limb -> 5-limb (320-bit) product.
#[inline]
fn u256_mul_u64_wide(a: U256Limbs, k: u64) -> [u64; 5] {
    let k128 = u128::from(k);
    let (o0, c0) = split_u128(u128::from(a[0]).wrapping_mul(k128));
    let (o1, c1) = split_u128(
        u128::from(a[1])
            .wrapping_mul(k128)
            .wrapping_add(u128::from(c0)),
    );
    let (o2, c2) = split_u128(
        u128::from(a[2])
            .wrapping_mul(k128)
            .wrapping_add(u128::from(c1)),
    );
    let (o3, o4) = split_u128(
        u128::from(a[3])
            .wrapping_mul(k128)
            .wrapping_add(u128::from(c2)),
    );
    [o0, o1, o2, o3, o4]
}

/// Exact comparison of two little-endian 5-limb (320-bit) integers.
#[inline]
const fn u320_cmp(a: [u64; 5], b: [u64; 5]) -> Ordering {
    if a[4] != b[4] {
        return if a[4] < b[4] {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    u256_cmp([a[0], a[1], a[2], a[3]], [b[0], b[1], b[2], b[3]])
}

/// Branchless 320-bit exact Hensel division (`u[4] < ODD << SHIFT`, `ODD < 2^43`).
#[inline]
fn div_u320_by_hensel<
    const SHIFT: u32,
    const ODD: u64,
    const INV: u64,
    const B1: u64,
    const B2: u64,
    const B3: u64,
    const B4: u64,
>(
    u: [u64; 5],
) -> (U256Limbs, u64) {
    let mask = (1u64 << SHIFT).wrapping_sub(1);
    let r_low = u[0] & mask;
    let rsh = 64u32.wrapping_sub(SHIFT);
    let t0 = (u[0] >> SHIFT) | (u[1] << rsh);
    let t1 = (u[1] >> SHIFT) | (u[2] << rsh);
    let t2 = (u[2] >> SHIFT) | (u[3] << rsh);
    let t3 = (u[3] >> SHIFT) | (u[4] << rsh);
    let t4 = u[4] >> SHIFT;

    let sum = u128::from(t0)
        .wrapping_add(u128::from(t1).wrapping_mul(u128::from(B1)))
        .wrapping_add(u128::from(t2).wrapping_mul(u128::from(B2)))
        .wrapping_add(u128::from(t3).wrapping_mul(u128::from(B3)))
        .wrapping_add(u128::from(t4).wrapping_mul(u128::from(B4)));
    let rem_k = split_u128(sum.checked_rem(u128::from(ODD)).unwrap_or(0)).0;

    let (w0, b0) = t0.overflowing_sub(rem_k);
    let q0 = w0.wrapping_mul(INV);
    let (_, hi0) = split_u128(u128::from(q0).wrapping_mul(u128::from(ODD)));
    let c0 = hi0.wrapping_add(u64::from(b0));

    let (w1, b1) = t1.overflowing_sub(c0);
    let q1 = w1.wrapping_mul(INV);
    let (_, hi1) = split_u128(u128::from(q1).wrapping_mul(u128::from(ODD)));
    let c1 = hi1.wrapping_add(u64::from(b1));

    let (w2, b2) = t2.overflowing_sub(c1);
    let q2 = w2.wrapping_mul(INV);
    let (_, hi2) = split_u128(u128::from(q2).wrapping_mul(u128::from(ODD)));
    let c2 = hi2.wrapping_add(u64::from(b2));

    let q3 = t3.wrapping_sub(c2).wrapping_mul(INV);
    ([q0, q1, q2, q3], (rem_k << SHIFT) | r_low)
}

#[inline]
fn div_u320_by_bps(u: [u64; 5]) -> (U256Limbs, u64) {
    div_u320_by_hensel::<4, 625, 0xd288_ce70_3afb_7e91, 366, 206, 396, 561>(u)
}

#[inline]
fn div_u320_by_bps_sq(u: [u64; 5]) -> (U256Limbs, u64) {
    div_u320_by_hensel::<8, 390_625, 0xc767_074b_22e9_0e21, 176_616, 242_706, 137_896, 343_061>(u)
}

#[inline]
fn div_u320_by_1e18(u: [u64; 5]) -> (U256Limbs, u64) {
    div_u320_by_hensel::<
        18,
        3_814_697_265_625,
        0xc177_3b91_fac1_0669,
        1_062_234_942_241,
        345_586_570_831,
        2_416_915_372_271,
        649_946_046_186,
    >(u)
}

/// Exact `floor(val / d)` for `val < 2^111` and `10_000 <= d <= 100_000` using a single 64-bit
/// reciprocal division and three 64-bit multiplies (zero `__udivti3` calls).
#[inline]
fn div_u111_by_u32_fast(val: u128, d: u64) -> u128 {
    let rcp = (1u64 << 63).wrapping_div(d);
    let step = |x: u64| -> (u64, u64) {
        let p = u128::from(x).wrapping_mul(u128::from(rcp));
        let mut q = split_u128(p << 1).1;
        let mut r = x.wrapping_sub(q.wrapping_mul(d));
        if r >= d {
            q = q.wrapping_add(1);
            r = r.wrapping_sub(d);
        }
        (q, r)
    };
    let (lo, hi) = split_u128(val);
    let (q_hi, r1) = step(hi);
    let (q_mid, r2) = step((r1 << 46) | (lo >> 18));
    let (q_bot, _) = step((r2 << 18) | (lo & 0x3_FFFF));
    join_u128((q_mid << 18) | q_bot, q_hi)
}

/// Computes `floor((lhs_i1 - 1) / (m_tier_bps * 10_000))` for `lhs_i1 < 2^97 * 10^8` and
/// `10_000 <= m_tier_bps <= 100_000` without `__udivti3` (3 register args, zero stack args).
#[inline(never)]
fn compute_c_max_i1_u128(lhs_i1: u128, m_tier_bps: u32) -> u128 {
    if lhs_i1 == 0 {
        return 0;
    }
    let pm1 = lhs_i1.wrapping_sub(1);
    match m_tier_bps {
        11_500 => pm1 / 115_000_000,
        15_000 => pm1 / 150_000_000,
        30_000 => pm1 / 300_000_000,
        10_000 => pm1 / 100_000_000,
        _ => div_u111_by_u32_fast(pm1 / 10_000, u64::from(m_tier_bps)),
    }
}

/// Encodes the `(I2)` cost ceiling state without boolean flags or redundant divisions.
#[derive(Clone, Copy)]
enum I2Ceiling<T> {
    Catastrophic,
    Standard,
    Precomputed(T),
}

/// Pure register `u128` `(I3)` bribe ceiling with zero-division policy & `(I2)` short-circuits.
/// Precondition: `c_fixed + policy_cap < 2^98`, `delta_loss < 2^97`, `v_pre < 2^97`,
/// `m_tier_bps <= 100_000`, so every intermediate product fits strictly in `u128`.
#[expect(
    clippy::inline_always,
    clippy::too_many_arguments,
    reason = "inlines pure-register (I3) short-circuit to avoid passing 8 arguments via stack"
)]
#[inline(always)]
fn compute_bribe_max_u128_fast(
    lhs_i1: u128,
    m_tier_bps: u32,
    m_scaled: u64,
    allowed_cost: u128,
    delta_loss: u128,
    c_fixed: u128,
    policy_cap: u128,
    i2_ceiling: I2Ceiling<u128>,
) -> u128 {
    if policy_cap == 0 || lhs_i1 == 0 {
        return 0;
    }
    let c_pol = c_fixed.wrapping_add(policy_cap);
    let i2_ok = match i2_ceiling {
        I2Ceiling::Precomputed(c_max_i2) => c_pol <= c_max_i2,
        I2Ceiling::Catastrophic => c_pol < delta_loss,
        I2Ceiling::Standard => c_pol.wrapping_mul(10_000) <= allowed_cost,
    };
    if i2_ok && lhs_i1 > c_pol.wrapping_mul(u128::from(m_scaled)) {
        return policy_cap;
    }
    let c_max_i2 = match i2_ceiling {
        I2Ceiling::Catastrophic => {
            let c_max_i1 = compute_c_max_i1_u128(lhs_i1, m_tier_bps);
            return policy_cap.min(c_max_i1.saturating_sub(c_fixed));
        }
        I2Ceiling::Precomputed(v) => v,
        I2Ceiling::Standard => allowed_cost / 10_000,
    };
    if c_max_i2 <= c_fixed {
        return 0;
    }
    let c_max_joint = if lhs_i1 > c_max_i2.wrapping_mul(u128::from(m_scaled)) {
        c_max_i2
    } else {
        compute_c_max_i1_u128(lhs_i1, m_tier_bps)
    };
    policy_cap.min(c_max_joint.saturating_sub(c_fixed))
}

/// Computes `c_max_i1 = floor((lhs_i1 - 1) / m_scaled)` for full 256-bit `U256Limbs`.
#[inline]
fn compute_c_max_i1_u320(
    lhs_i1: [u64; 5],
    delta_loss: U256Limbs,
    p_prod: u64,
    m_scaled: u64,
) -> Result<U256Limbs, KernelMathError> {
    if (lhs_i1[0] | lhs_i1[1] | lhs_i1[2] | lhs_i1[3] | lhs_i1[4]) == 0 {
        return Ok(U256_ZERO);
    }
    let p_minus_1 = u320_sub_one(lhs_i1);
    match m_scaled {
        115_000_000 => Ok(div_u320_by_hensel::<
            6,
            1_796_875,
            0x57de_becd_8d27_88a3,
            1_582_866,
            1_102_081,
            762_896,
            1_046_186,
        >(p_minus_1)
        .0),
        150_000_000 => Ok(div_u320_by_hensel::<
            7,
            1_171_875,
            0x97cd_026e_60f8_5a0b,
            567_241,
            633_331,
            137_896,
            1_124_311,
        >(p_minus_1)
        .0),
        300_000_000 => Ok(div_u320_by_hensel::<
            8,
            1_171_875,
            0x97cd_026e_60f8_5a0b,
            567_241,
            633_331,
            137_896,
            1_124_311,
        >(p_minus_1)
        .0),
        100_000_000 => Ok(div_u320_by_bps_sq(p_minus_1).0),
        _ => {
            let ceil_i1 = checked_mul_div_u256(
                delta_loss,
                [p_prod, 0, 0, 0],
                [m_scaled, 0, 0, 0],
                Rounding::Up,
            )?;
            Ok(u256_sat_sub(ceil_i1, U256_ONE))
        }
    }
}

/// Computes `c_bribe_max` for full 256-bit `U256Limbs` with zero-division short-circuits.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "reuses precomputed wide products across evaluate_protection_trigger, max_bribe_ceiling_i3, and select_optimal_bid_tier"
)]
fn compute_bribe_max_u256_fast(
    lhs_i1: [u64; 5],
    delta_loss: U256Limbs,
    p_prod: u64,
    m_scaled: u64,
    allowed_cost_320: [u64; 5],
    c_fixed: U256Limbs,
    policy_cap: U256Limbs,
    i2_ceiling: I2Ceiling<U256Limbs>,
) -> Result<U256Limbs, KernelMathError> {
    if u256_is_zero(policy_cap) || (lhs_i1[0] | lhs_i1[1] | lhs_i1[2] | lhs_i1[3] | lhs_i1[4]) == 0
    {
        return Ok(U256_ZERO);
    }
    if let Some(c_pol) = u256_checked_add(c_fixed, policy_cap) {
        let i2_pol_ok = match i2_ceiling {
            I2Ceiling::Precomputed(c_max_i2) => {
                !matches!(u256_cmp(c_pol, c_max_i2), Ordering::Greater)
            }
            I2Ceiling::Catastrophic => matches!(u256_cmp(c_pol, delta_loss), Ordering::Less),
            I2Ceiling::Standard => !matches!(
                u320_cmp(u256_mul_u64_wide(c_pol, 10_000), allowed_cost_320),
                Ordering::Greater
            ),
        };
        if i2_pol_ok
            && matches!(
                u320_cmp(lhs_i1, u256_mul_u64_wide(c_pol, m_scaled)),
                Ordering::Greater
            )
        {
            return Ok(policy_cap);
        }
    }
    let c_max_i2 = match i2_ceiling {
        I2Ceiling::Catastrophic => {
            let c_max_i1 = compute_c_max_i1_u320(lhs_i1, delta_loss, p_prod, m_scaled)?;
            return Ok(u256_min(policy_cap, u256_sat_sub(c_max_i1, c_fixed)));
        }
        I2Ceiling::Precomputed(v) => v,
        I2Ceiling::Standard => div_u320_by_bps(allowed_cost_320).0,
    };
    if !matches!(u256_cmp(c_max_i2, c_fixed), Ordering::Greater) {
        return Ok(U256_ZERO);
    }
    let c_max_joint = if matches!(
        u320_cmp(lhs_i1, u256_mul_u64_wide(c_max_i2, m_scaled)),
        Ordering::Greater
    ) {
        c_max_i2
    } else {
        compute_c_max_i1_u320(lhs_i1, delta_loss, p_prod, m_scaled)?
    };
    Ok(u256_min(policy_cap, u256_sat_sub(c_max_joint, c_fixed)))
}

/// Returns `Some(c_fixed)` when all `inputs` (and `extra_limbs`) plus `c_fixed` fit strictly
/// below `2^97` and `m_tier_bps <= 100_000`, so every intermediate product fits in `u128`.
#[expect(
    clippy::inline_always,
    reason = "single-entry fast-path predicate inlined into the 3 hot trigger evaluators"
)]
#[inline(always)]
const fn try_fixed_costs_fast_u128(
    inputs: &ProtectionCostInputs,
    extra_limbs: &U256Limbs,
) -> Option<u128> {
    let hi23 = inputs.v_pre_base[2]
        | inputs.v_pre_base[3]
        | inputs.v_post_unprotected_base[2]
        | inputs.v_post_unprotected_base[3]
        | inputs.c_slippage_base[2]
        | inputs.c_slippage_base[3]
        | inputs.c_exec_gas_base[2]
        | inputs.c_exec_gas_base[3]
        | inputs.c_l1_da_base[2]
        | inputs.c_l1_da_base[3]
        | inputs.c_operator_base[2]
        | inputs.c_operator_base[3]
        | inputs.c_reentry_buf_base[2]
        | inputs.c_reentry_buf_base[3]
        | inputs.policy_fee_ceiling_base[2]
        | inputs.policy_fee_ceiling_base[3]
        | extra_limbs[2]
        | extra_limbs[3];
    if hi23 != 0 || inputs.m_tier_bps > FAST_U128_MAX_M_TIER_BPS {
        return None;
    }
    let limb1_or = inputs.v_pre_base[1]
        | inputs.v_post_unprotected_base[1]
        | inputs.c_slippage_base[1]
        | inputs.c_exec_gas_base[1]
        | inputs.c_l1_da_base[1]
        | inputs.c_operator_base[1]
        | inputs.c_reentry_buf_base[1]
        | inputs.policy_fee_ceiling_base[1]
        | extra_limbs[1];
    if limb1_or >= FAST_U128_HI_LIMIT {
        return None;
    }
    let c_fixed = join_u128(inputs.c_slippage_base[0], inputs.c_slippage_base[1])
        .wrapping_add(join_u128(
            inputs.c_exec_gas_base[0],
            inputs.c_exec_gas_base[1],
        ))
        .wrapping_add(join_u128(inputs.c_l1_da_base[0], inputs.c_l1_da_base[1]))
        .wrapping_add(join_u128(
            inputs.c_operator_base[0],
            inputs.c_operator_base[1],
        ))
        .wrapping_add(join_u128(
            inputs.c_reentry_buf_base[0],
            inputs.c_reentry_buf_base[1],
        ));
    if split_u128(c_fixed).1 < FAST_U128_HI_LIMIT {
        Some(c_fixed)
    } else {
        None
    }
}

#[inline]
fn validate_cost_inputs(inputs: &ProtectionCostInputs) -> Result<(), KernelMathError> {
    if u32::from(inputs.p_material_bps) > BPS_DENOMINATOR
        || u32::from(inputs.p_incl_bps) > BPS_DENOMINATOR
        || u32::from(inputs.max_exit_cost_bps) > BPS_DENOMINATOR
        || u32::from(inputs.catastrophic_loss_bps) > BPS_DENOMINATOR
    {
        return Err(KernelMathError::InvalidBps);
    }
    if inputs.m_tier_bps < BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidInput);
    }
    Ok(())
}

#[inline]
fn is_cat_active_u256(inputs: &ProtectionCostInputs, delta_loss: U256Limbs) -> bool {
    inputs.allow_catastrophic_override
        && !matches!(
            u320_cmp(
                u256_mul_u64_wide(inputs.v_pre_base, u64::from(inputs.catastrophic_loss_bps)),
                u256_mul_u64_wide(delta_loss, u64::from(BPS_DENOMINATOR)),
            ),
            Ordering::Greater
        )
}

#[inline]
fn validate_tiers_bps(tiers: &[BidTierCandidate]) -> Result<(), KernelMathError> {
    for &tier in tiers {
        if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
            return Err(KernelMathError::InvalidBps);
        }
    }
    Ok(())
}

/// Checked sum of the 5 non-bribe fixed exit-cost components in 256-bit `U256Limbs`.
#[inline]
fn checked_sum_fixed_costs_u256(
    inputs: &ProtectionCostInputs,
) -> Result<U256Limbs, KernelMathError> {
    let s1 = u256_checked_add(inputs.c_slippage_base, inputs.c_exec_gas_base)
        .ok_or(KernelMathError::Overflow)?;
    let s2 = u256_checked_add(s1, inputs.c_l1_da_base).ok_or(KernelMathError::Overflow)?;
    let s3 = u256_checked_add(s2, inputs.c_operator_base).ok_or(KernelMathError::Overflow)?;
    u256_checked_add(s3, inputs.c_reentry_buf_base).ok_or(KernelMathError::Overflow)
}

// ============================================================================
// Public Full 256-bit U256Limbs Protection Math API (`SPEC-14 §5.3`)
// ============================================================================

/// Converts a native cost in wei (`U256Limbs`) to `base_currency` smallest integer units with
/// conservative [`Rounding::Up`], never understating exit costs (`SPEC-14 §3.3`).
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `wei_per_native == [0; 4]`, or
/// [`KernelMathError::Overflow`] if the ceiling-rounded result exceeds `2^256 - 1`.
pub fn wei_to_base_units_ceil(
    fee_wei: U256Limbs,
    native_price_base: U256Limbs,
    wei_per_native: U256Limbs,
) -> Result<U256Limbs, KernelMathError> {
    if wei_per_native[0] == WEI_PER_ETH_U64
        && (wei_per_native[1] | wei_per_native[2] | wei_per_native[3]) == 0
    {
        let prod = if (native_price_base[1] | native_price_base[2] | native_price_base[3]) == 0 {
            u256_mul_u64_wide(fee_wei, native_price_base[0])
        } else if (fee_wei[1] | fee_wei[2] | fee_wei[3]) == 0 {
            u256_mul_u64_wide(native_price_base, fee_wei[0])
        } else if (fee_wei[2] | fee_wei[3] | native_price_base[2] | native_price_base[3]) == 0 {
            let (hi, lo) = mul_u128_wide(
                join_u128(fee_wei[0], fee_wei[1]),
                join_u128(native_price_base[0], native_price_base[1]),
            );
            if hi == 0 {
                let q = lo / 1_000_000_000_000_000_000;
                let rem = lo.wrapping_sub(q.wrapping_mul(u128::from(WEI_PER_ETH_U64)));
                return Ok(u256_limbs_from_u128(q.wrapping_add(u128::from(rem != 0))));
            }
            let (p0, p1) = split_u128(lo);
            let (p2, p3) = split_u128(hi);
            [p0, p1, p2, p3, 0]
        } else {
            return checked_mul_div_u256(fee_wei, native_price_base, wei_per_native, Rounding::Up);
        };
        if prod[4] >= WEI_PER_ETH_U64 {
            return Err(KernelMathError::Overflow);
        }
        let (q, rem) = div_u320_by_1e18(prod);
        return if rem != 0 {
            u256_checked_add(q, U256_ONE).ok_or(KernelMathError::Overflow)
        } else {
            Ok(q)
        };
    }
    checked_mul_div_u256(fee_wei, native_price_base, wei_per_native, Rounding::Up)
}

/// Converts a `base_currency` bribe ceiling (`U256Limbs`) back to native wei with conservative
/// [`Rounding::Down`], guaranteeing round-trip [`wei_to_base_units_ceil`] never exceeds
/// `amount_base`.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `native_price_base == [0; 4]`, or
/// [`KernelMathError::Overflow`] if the floor-rounded result exceeds `2^256 - 1`.
pub fn base_units_to_wei_floor(
    amount_base: U256Limbs,
    native_price_base: U256Limbs,
    wei_per_native: U256Limbs,
) -> Result<U256Limbs, KernelMathError> {
    checked_mul_div_u256(
        amount_base,
        wei_per_native,
        native_price_base,
        Rounding::Down,
    )
}

#[cold]
#[inline(never)]
fn expected_loss_saved_floor_u256_slow(delta_loss_base: U256Limbs, p_prod: u64) -> U256Limbs {
    div_u320_by_bps_sq(u256_mul_u64_wide(delta_loss_base, p_prod)).0
}

/// Computes conservative expected loss saved in 256-bit `base_currency` units rounded
/// [`Rounding::Down`] (`floor(delta_loss * p_material * p_incl / 10^8)`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `p_material_bps > 10_000` or `p_incl_bps > 10_000`.
pub fn expected_loss_saved_floor(
    delta_loss_base: U256Limbs,
    p_material_bps: u16,
    p_incl_bps: u16,
) -> Result<U256Limbs, KernelMathError> {
    if u32::from(p_material_bps) > BPS_DENOMINATOR || u32::from(p_incl_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let p_prod = u64::from(p_material_bps).wrapping_mul(u64::from(p_incl_bps));
    if (delta_loss_base[2] | delta_loss_base[3]) == 0 && delta_loss_base[1] < (1u64 << 37) {
        let prod =
            join_u128(delta_loss_base[0], delta_loss_base[1]).wrapping_mul(u128::from(p_prod));
        return Ok(u256_limbs_from_u128(prod / 100_000_000));
    }
    if p_prod == 0 || u256_is_zero(delta_loss_base) {
        return Ok(U256_ZERO);
    }
    if p_prod == 100_000_000 {
        return Ok(delta_loss_base);
    }
    Ok(expected_loss_saved_floor_u256_slow(delta_loss_base, p_prod))
}

#[cold]
#[inline(never)]
fn reentry_buffer_ceil_u256_slow(
    exit_value_base: U256Limbs,
    reentry_slippage_bps: u16,
    reentry_gas_base: U256Limbs,
    forgone_yield_base: U256Limbs,
) -> Result<U256Limbs, KernelMathError> {
    let reentry_slippage = if reentry_slippage_bps == 0 || u256_is_zero(exit_value_base) {
        U256_ZERO
    } else if u32::from(reentry_slippage_bps) == BPS_DENOMINATOR {
        exit_value_base
    } else {
        let (q, rem) = div_u320_by_bps(u256_mul_u64_wide(
            exit_value_base,
            u64::from(reentry_slippage_bps),
        ));
        if rem != 0 {
            u256_checked_add(q, U256_ONE).ok_or(KernelMathError::Overflow)?
        } else {
            q
        }
    };
    let with_gas =
        u256_checked_add(reentry_slippage, reentry_gas_base).ok_or(KernelMathError::Overflow)?;
    u256_checked_add(with_gas, forgone_yield_base).ok_or(KernelMathError::Overflow)
}

/// Computes the 256-bit conservative re-entry cost buffer (`C_reentry_buf`, `SPEC-14 §3.3`):
/// `ceil(exit_value_base * reentry_slippage_bps / 10_000) + reentry_gas_base + forgone_yield_base`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `reentry_slippage_bps > 10_000`, or
/// [`KernelMathError::Overflow`] if the total buffer exceeds `2^256 - 1`.
pub fn reentry_buffer_ceil(
    exit_value_base: U256Limbs,
    reentry_slippage_bps: u16,
    reentry_gas_base: U256Limbs,
    forgone_yield_base: U256Limbs,
) -> Result<U256Limbs, KernelMathError> {
    if u32::from(reentry_slippage_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    if (exit_value_base[2]
        | exit_value_base[3]
        | reentry_gas_base[2]
        | reentry_gas_base[3]
        | forgone_yield_base[2]
        | forgone_yield_base[3])
        == 0
        && exit_value_base[1] < (1u64 << 50)
    {
        let prod = join_u128(exit_value_base[0], exit_value_base[1])
            .wrapping_mul(u128::from(reentry_slippage_bps));
        let slip = prod.wrapping_add(9_999) / 10_000;
        let gas = join_u128(reentry_gas_base[0], reentry_gas_base[1]);
        let forgone = join_u128(forgone_yield_base[0], forgone_yield_base[1]);
        let (s1, c1) = slip.overflowing_add(gas);
        let (s2, c2) = s1.overflowing_add(forgone);
        let (lo, hi) = split_u128(s2);
        return Ok([lo, hi, u64::from(c1).wrapping_add(u64::from(c2)), 0]);
    }
    reentry_buffer_ceil_u256_slow(
        exit_value_base,
        reentry_slippage_bps,
        reentry_gas_base,
        forgone_yield_base,
    )
}

/// Evaluates strict `(I1)` economic margin inequality over full 256-bit amounts using exact
/// 320-bit cross products (zero division truncation, zero overflow across `0..=2^256 - 1`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `p_material_bps > 10_000` or `p_incl_bps > 10_000`,
/// or [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`.
pub fn meets_economic_margin_i1(
    delta_loss_base: U256Limbs,
    c_total_base: U256Limbs,
    p_material_bps: u16,
    p_incl_bps: u16,
    m_tier_bps: u32,
) -> Result<bool, KernelMathError> {
    if u32::from(p_material_bps) > BPS_DENOMINATOR || u32::from(p_incl_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    if m_tier_bps < BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidInput);
    }
    let p_prod = u64::from(p_material_bps).wrapping_mul(u64::from(p_incl_bps));
    let m_scaled = u64::from(m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
    let lhs = u256_mul_u64_wide(delta_loss_base, p_prod);
    let rhs = u256_mul_u64_wide(c_total_base, m_scaled);
    Ok(matches!(u320_cmp(lhs, rhs), Ordering::Greater))
}

/// Evaluates `(I2)` hard cost ceiling and bounded catastrophic override exception over full
/// 256-bit amounts using exact 320-bit cross products.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_exit_cost_bps > 10_000` or
/// `min_loss_bps > 10_000`.
pub fn meets_cost_ceiling_i2(
    v_pre_base: U256Limbs,
    delta_loss_base: U256Limbs,
    c_total_base: U256Limbs,
    max_exit_cost_bps: u16,
    catastrophic_override: CatastrophicOverride,
) -> Result<bool, KernelMathError> {
    if u32::from(max_exit_cost_bps) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    match catastrophic_override {
        CatastrophicOverride::Disabled => {}
        CatastrophicOverride::Enabled { min_loss_bps } => {
            if u32::from(min_loss_bps) > BPS_DENOMINATOR {
                return Err(KernelMathError::InvalidBps);
            }
        }
    }
    let scaled_cost = u256_mul_u64_wide(c_total_base, u64::from(BPS_DENOMINATOR));
    let allowed_cost = u256_mul_u64_wide(v_pre_base, u64::from(max_exit_cost_bps));
    if !matches!(u320_cmp(scaled_cost, allowed_cost), Ordering::Greater) {
        return Ok(true);
    }
    match catastrophic_override {
        CatastrophicOverride::Disabled => Ok(false),
        CatastrophicOverride::Enabled { min_loss_bps } => {
            let scaled_loss = u256_mul_u64_wide(delta_loss_base, u64::from(BPS_DENOMINATOR));
            let catastrophic_floor = u256_mul_u64_wide(v_pre_base, u64::from(min_loss_bps));
            let cat_loss_met =
                !matches!(u320_cmp(catastrophic_floor, scaled_loss), Ordering::Greater);
            Ok(cat_loss_met && matches!(u256_cmp(c_total_base, delta_loss_base), Ordering::Less))
        }
    }
}

#[cold]
#[inline(never)]
fn max_bribe_ceiling_i3_u256_slow(
    inputs: &ProtectionCostInputs,
) -> Result<U256Limbs, KernelMathError> {
    let c_fixed = checked_sum_fixed_costs_u256(inputs)?;
    let delta_loss = u256_sat_sub(inputs.v_pre_base, inputs.v_post_unprotected_base);
    let p_prod = u64::from(inputs.p_material_bps).wrapping_mul(u64::from(inputs.p_incl_bps));
    if u256_is_zero(delta_loss) || p_prod == 0 || u256_is_zero(inputs.policy_fee_ceiling_base) {
        return Ok(U256_ZERO);
    }
    let m_scaled = u64::from(inputs.m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
    let lhs_i1 = u256_mul_u64_wide(delta_loss, p_prod);
    let cat_active = is_cat_active_u256(inputs, delta_loss);
    let allowed_cost_320 = if cat_active {
        [0; 5]
    } else {
        u256_mul_u64_wide(inputs.v_pre_base, u64::from(inputs.max_exit_cost_bps))
    };
    compute_bribe_max_u256_fast(
        lhs_i1,
        delta_loss,
        p_prod,
        m_scaled,
        allowed_cost_320,
        c_fixed,
        inputs.policy_fee_ceiling_base,
        if cat_active {
            I2Ceiling::Catastrophic
        } else {
            I2Ceiling::Standard
        },
    )
}

/// Computes the full 256-bit `(I3)` joint optimal bribe ceiling `C_bribe_max` (`SPEC-14 §3.3`),
/// bounded simultaneously by strict `(I1)`, `(I2)` (or active catastrophic override), and
/// `policy_fee_ceiling_base`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if any basis-point field exceeds `10_000`,
/// [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`, or [`KernelMathError::Overflow`]
/// if summing the 5 fixed cost components exceeds `2^256 - 1`.
pub fn max_bribe_ceiling_i3(inputs: &ProtectionCostInputs) -> Result<U256Limbs, KernelMathError> {
    validate_cost_inputs(inputs)?;
    if let Some(c_fixed) = try_fixed_costs_fast_u128(inputs, &U256_ZERO) {
        let v_pre = join_u128(inputs.v_pre_base[0], inputs.v_pre_base[1]);
        let v_post = join_u128(
            inputs.v_post_unprotected_base[0],
            inputs.v_post_unprotected_base[1],
        );
        let delta_loss = v_pre.saturating_sub(v_post);
        let p_prod = u64::from(inputs.p_material_bps).wrapping_mul(u64::from(inputs.p_incl_bps));
        let policy_cap = join_u128(
            inputs.policy_fee_ceiling_base[0],
            inputs.policy_fee_ceiling_base[1],
        );
        if delta_loss == 0 || p_prod == 0 || policy_cap == 0 {
            return Ok(U256_ZERO);
        }
        let m_scaled = u64::from(inputs.m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
        let lhs_i1 = delta_loss.wrapping_mul(u128::from(p_prod));
        let cat_active = inputs.allow_catastrophic_override
            && v_pre.wrapping_mul(u128::from(inputs.catastrophic_loss_bps))
                <= delta_loss.wrapping_mul(10_000);
        let allowed_cost = if cat_active {
            0u128
        } else {
            v_pre.wrapping_mul(u128::from(inputs.max_exit_cost_bps))
        };
        return Ok(u256_limbs_from_u128(compute_bribe_max_u128_fast(
            lhs_i1,
            inputs.m_tier_bps,
            m_scaled,
            allowed_cost,
            delta_loss,
            c_fixed,
            policy_cap,
            if cat_active {
                I2Ceiling::Catastrophic
            } else {
                I2Ceiling::Standard
            },
        )));
    }
    max_bribe_ceiling_i3_u256_slow(inputs)
}

#[cold]
#[inline(never)]
fn evaluate_protection_trigger_u256_slow(
    inputs: &ProtectionCostInputs,
) -> Result<ProtectionDecision, KernelMathError> {
    let c_fixed = checked_sum_fixed_costs_u256(inputs)?;
    let c_total =
        u256_checked_add(c_fixed, inputs.c_bribe_base).ok_or(KernelMathError::Overflow)?;
    let delta_loss = u256_sat_sub(inputs.v_pre_base, inputs.v_post_unprotected_base);

    if u256_is_zero(delta_loss) {
        return Ok(ProtectionDecision::SuppressAlertOnly {
            delta_loss_base: U256_ZERO,
            c_total_base: c_total,
            reason: SuppressReason::ZeroAvoidableLoss,
        });
    }

    let m_scaled = u64::from(inputs.m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
    let p_prod = u64::from(inputs.p_material_bps).wrapping_mul(u64::from(inputs.p_incl_bps));
    let lhs_i1 = u256_mul_u64_wide(delta_loss, p_prod);
    let rhs_i1 = u256_mul_u64_wide(c_total, m_scaled);
    if !matches!(u320_cmp(lhs_i1, rhs_i1), Ordering::Greater) {
        return Ok(ProtectionDecision::SuppressAlertOnly {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            reason: SuppressReason::EconomicMarginBelowHurdle,
        });
    }

    let allowed_cost_320 =
        u256_mul_u64_wide(inputs.v_pre_base, u64::from(inputs.max_exit_cost_bps));
    let scaled_cost = u256_mul_u64_wide(c_total, u64::from(BPS_DENOMINATOR));
    let std_ok = !matches!(u320_cmp(scaled_cost, allowed_cost_320), Ordering::Greater);
    let cat_active = is_cat_active_u256(inputs, delta_loss);
    let i2_ok = std_ok || (cat_active && matches!(u256_cmp(c_total, delta_loss), Ordering::Less));
    if !i2_ok {
        return Ok(ProtectionDecision::SuppressAlertOnly {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            reason: SuppressReason::CostExceedsHardCeiling,
        });
    }

    if matches!(
        u256_cmp(inputs.c_bribe_base, inputs.policy_fee_ceiling_base),
        Ordering::Greater
    ) {
        return Ok(ProtectionDecision::SuppressAlertOnly {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            reason: SuppressReason::BribeExceedsOptimalCeiling,
        });
    }

    let c_bribe_max = if inputs.c_bribe_base == inputs.policy_fee_ceiling_base {
        inputs.policy_fee_ceiling_base
    } else {
        compute_bribe_max_u256_fast(
            lhs_i1,
            delta_loss,
            p_prod,
            m_scaled,
            allowed_cost_320,
            c_fixed,
            inputs.policy_fee_ceiling_base,
            if cat_active {
                I2Ceiling::Catastrophic
            } else {
                I2Ceiling::Standard
            },
        )?
    };

    Ok(ProtectionDecision::Fire {
        delta_loss_base: delta_loss,
        c_total_base: c_total,
        c_bribe_max_base: c_bribe_max,
        used_catastrophic_override: !std_ok,
    })
}

/// Evaluates a full 256-bit protection trigger against `(I1)`, `(I2)`, and `(I3)` (`SPEC-14 §3.3`,
/// `§5.3`, `SENT-002`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if any basis-point field exceeds `10_000`,
/// [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`, or [`KernelMathError::Overflow`]
/// if summing exit costs exceeds `2^256 - 1`.
pub fn evaluate_protection_trigger(
    inputs: &ProtectionCostInputs,
) -> Result<ProtectionDecision, KernelMathError> {
    validate_cost_inputs(inputs)?;

    if let Some(c_fixed) = try_fixed_costs_fast_u128(inputs, &inputs.c_bribe_base) {
        let c_bribe = join_u128(inputs.c_bribe_base[0], inputs.c_bribe_base[1]);
        let c_total = c_fixed.wrapping_add(c_bribe);
        let v_pre = join_u128(inputs.v_pre_base[0], inputs.v_pre_base[1]);
        let v_post = join_u128(
            inputs.v_post_unprotected_base[0],
            inputs.v_post_unprotected_base[1],
        );
        let delta_loss = v_pre.saturating_sub(v_post);
        if delta_loss == 0 {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: U256_ZERO,
                c_total_base: u256_limbs_from_u128(c_total),
                reason: SuppressReason::ZeroAvoidableLoss,
            });
        }
        let m_scaled = u64::from(inputs.m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
        let p_prod = u64::from(inputs.p_material_bps).wrapping_mul(u64::from(inputs.p_incl_bps));
        let lhs_i1 = delta_loss.wrapping_mul(u128::from(p_prod));
        if lhs_i1 <= c_total.wrapping_mul(u128::from(m_scaled)) {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: u256_limbs_from_u128(delta_loss),
                c_total_base: u256_limbs_from_u128(c_total),
                reason: SuppressReason::EconomicMarginBelowHurdle,
            });
        }
        let allowed_cost = v_pre.wrapping_mul(u128::from(inputs.max_exit_cost_bps));
        let std_ok = c_total.wrapping_mul(10_000) <= allowed_cost;
        let cat_active = inputs.allow_catastrophic_override
            && v_pre.wrapping_mul(u128::from(inputs.catastrophic_loss_bps))
                <= delta_loss.wrapping_mul(10_000);
        if !(std_ok || (cat_active && c_total < delta_loss)) {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: u256_limbs_from_u128(delta_loss),
                c_total_base: u256_limbs_from_u128(c_total),
                reason: SuppressReason::CostExceedsHardCeiling,
            });
        }
        let policy_cap = join_u128(
            inputs.policy_fee_ceiling_base[0],
            inputs.policy_fee_ceiling_base[1],
        );
        if c_bribe > policy_cap {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: u256_limbs_from_u128(delta_loss),
                c_total_base: u256_limbs_from_u128(c_total),
                reason: SuppressReason::BribeExceedsOptimalCeiling,
            });
        }
        let c_bribe_max = if c_bribe == policy_cap {
            policy_cap
        } else {
            compute_bribe_max_u128_fast(
                lhs_i1,
                inputs.m_tier_bps,
                m_scaled,
                allowed_cost,
                delta_loss,
                c_fixed,
                policy_cap,
                if cat_active {
                    I2Ceiling::Catastrophic
                } else {
                    I2Ceiling::Standard
                },
            )
        };
        return Ok(ProtectionDecision::Fire {
            delta_loss_base: u256_limbs_from_u128(delta_loss),
            c_total_base: u256_limbs_from_u128(c_total),
            c_bribe_max_base: u256_limbs_from_u128(c_bribe_max),
            used_catastrophic_override: !std_ok,
        });
    }

    evaluate_protection_trigger_u256_slow(inputs)
}

#[cold]
#[inline(never)]
fn select_optimal_bid_tier_u256_slow(
    base_inputs: &ProtectionCostInputs,
    tiers: &[BidTierCandidate],
) -> Result<Option<SelectedBidTier>, KernelMathError> {
    let c_fixed = checked_sum_fixed_costs_u256(base_inputs)?;
    let delta_loss = u256_sat_sub(base_inputs.v_pre_base, base_inputs.v_post_unprotected_base);

    if tiers.is_empty() {
        return Ok(None);
    }
    if u256_is_zero(delta_loss) || base_inputs.p_material_bps == 0 {
        validate_tiers_bps(tiers)?;
        return Ok(None);
    }

    let m_scaled = u64::from(base_inputs.m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
    let allowed_cost_320 = u256_mul_u64_wide(
        base_inputs.v_pre_base,
        u64::from(base_inputs.max_exit_cost_bps),
    );
    let std_max_i2 = div_u320_by_bps(allowed_cost_320).0;
    let cat_active = is_cat_active_u256(base_inputs, delta_loss);
    let c_max_i2 = if cat_active {
        u256_sat_sub(delta_loss, U256_ONE)
    } else {
        std_max_i2
    };
    if matches!(u256_cmp(c_fixed, c_max_i2), Ordering::Greater) {
        validate_tiers_bps(tiers)?;
        return Ok(None);
    }
    let mut cap = u256_min(
        base_inputs.policy_fee_ceiling_base,
        u256_sat_sub(c_max_i2, c_fixed),
    );
    let mut best_idx = usize::MAX;
    let mut best_p_incl = 0u16;
    for (idx, &tier) in tiers.iter().enumerate() {
        if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
            return Err(KernelMathError::InvalidBps);
        }
        let eligible = match u256_cmp(tier.c_bribe_base, cap) {
            Ordering::Less => true,
            Ordering::Equal => best_idx == usize::MAX || tier.p_incl_bps > best_p_incl,
            Ordering::Greater => false,
        };
        if eligible && tier.p_incl_bps > 0 {
            let c_total = u256_add_carry(c_fixed, tier.c_bribe_base).0;
            let p_prod =
                u64::from(base_inputs.p_material_bps).wrapping_mul(u64::from(tier.p_incl_bps));
            let lhs_i1 = u256_mul_u64_wide(delta_loss, p_prod);
            if matches!(
                u320_cmp(lhs_i1, u256_mul_u64_wide(c_total, m_scaled)),
                Ordering::Greater
            ) {
                best_idx = idx;
                cap = tier.c_bribe_base;
                best_p_incl = tier.p_incl_bps;
            }
        }
    }
    if best_idx == usize::MAX {
        return Ok(None);
    }
    let c_total_base = u256_add_carry(c_fixed, cap).0;
    let winner_p_prod = u64::from(base_inputs.p_material_bps).wrapping_mul(u64::from(best_p_incl));
    let winner_lhs_i1 = u256_mul_u64_wide(delta_loss, winner_p_prod);
    let c_bribe_max_base = if cap == base_inputs.policy_fee_ceiling_base {
        base_inputs.policy_fee_ceiling_base
    } else {
        compute_bribe_max_u256_fast(
            winner_lhs_i1,
            delta_loss,
            winner_p_prod,
            m_scaled,
            allowed_cost_320,
            c_fixed,
            base_inputs.policy_fee_ceiling_base,
            if cat_active {
                I2Ceiling::Catastrophic
            } else {
                I2Ceiling::Precomputed(c_max_i2)
            },
        )?
    };
    Ok(Some(SelectedBidTier {
        tier_index: best_idx,
        c_bribe_base: cap,
        c_total_base,
        c_bribe_max_base,
        used_catastrophic_override: matches!(u256_cmp(c_total_base, std_max_i2), Ordering::Greater),
    }))
}

/// Selects the minimum-cost 256-bit feasible bid tier satisfying `(I1)`, `(I2)`, and `(I3)`.
///
/// Breaks exact bribe ties by higher `p_incl_bps` and then earliest slice index (`SPEC-14 §3.3`).
/// Returns `Ok(None)` if no tier is feasible (suppressing to `AlertOnly`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if any basis-point field exceeds `10_000`,
/// [`KernelMathError::InvalidInput`] if `m_tier_bps < 10_000`, or [`KernelMathError::Overflow`]
/// if summing the 5 fixed cost components exceeds `2^256 - 1`.
pub fn select_optimal_bid_tier(
    base_inputs: &ProtectionCostInputs,
    tiers: &[BidTierCandidate],
) -> Result<Option<SelectedBidTier>, KernelMathError> {
    validate_cost_inputs(base_inputs)?;

    if let Some(c_fixed) = try_fixed_costs_fast_u128(base_inputs, &U256_ZERO) {
        if tiers.is_empty() {
            return Ok(None);
        }
        let v_pre = join_u128(base_inputs.v_pre_base[0], base_inputs.v_pre_base[1]);
        let v_post = join_u128(
            base_inputs.v_post_unprotected_base[0],
            base_inputs.v_post_unprotected_base[1],
        );
        let delta_loss = v_pre.saturating_sub(v_post);
        if delta_loss == 0 || base_inputs.p_material_bps == 0 {
            validate_tiers_bps(tiers)?;
            return Ok(None);
        }
        let m_scaled = u64::from(base_inputs.m_tier_bps).wrapping_mul(u64::from(BPS_DENOMINATOR));
        let allowed_cost = v_pre.wrapping_mul(u128::from(base_inputs.max_exit_cost_bps));
        let cat_active = base_inputs.allow_catastrophic_override
            && v_pre.wrapping_mul(u128::from(base_inputs.catastrophic_loss_bps))
                <= delta_loss.wrapping_mul(10_000);
        let c_max_i2 = if cat_active {
            delta_loss.saturating_sub(1)
        } else {
            allowed_cost / 10_000
        };
        if c_fixed > c_max_i2 {
            validate_tiers_bps(tiers)?;
            return Ok(None);
        }
        let policy_cap = join_u128(
            base_inputs.policy_fee_ceiling_base[0],
            base_inputs.policy_fee_ceiling_base[1],
        );
        let mut cap = policy_cap.min(c_max_i2.saturating_sub(c_fixed));
        let m_scaled_128 = u128::from(m_scaled);
        let p_mat = u64::from(base_inputs.p_material_bps);
        let mut best_idx = usize::MAX;
        let mut best_p_incl = 0u16;
        for (idx, &tier) in tiers.iter().enumerate() {
            if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
                return Err(KernelMathError::InvalidBps);
            }
            if (tier.c_bribe_base[2] | tier.c_bribe_base[3]) == 0 && tier.p_incl_bps > 0 {
                let bribe = join_u128(tier.c_bribe_base[0], tier.c_bribe_base[1]);
                if bribe <= cap
                    && (best_idx == usize::MAX || bribe < cap || tier.p_incl_bps > best_p_incl)
                {
                    let c_total = c_fixed.wrapping_add(bribe);
                    let p_prod = p_mat.wrapping_mul(u64::from(tier.p_incl_bps));
                    if delta_loss.wrapping_mul(u128::from(p_prod))
                        > c_total.wrapping_mul(m_scaled_128)
                    {
                        best_idx = idx;
                        cap = bribe;
                        best_p_incl = tier.p_incl_bps;
                    }
                }
            }
        }
        if best_idx == usize::MAX {
            return Ok(None);
        }
        let bribe = cap;
        let c_total = c_fixed.wrapping_add(bribe);
        let winner_lhs_i1 =
            delta_loss.wrapping_mul(u128::from(p_mat.wrapping_mul(u64::from(best_p_incl))));
        let c_bribe_max = if bribe == policy_cap {
            policy_cap
        } else {
            compute_bribe_max_u128_fast(
                winner_lhs_i1,
                base_inputs.m_tier_bps,
                m_scaled,
                allowed_cost,
                delta_loss,
                c_fixed,
                policy_cap,
                if cat_active {
                    I2Ceiling::Catastrophic
                } else {
                    I2Ceiling::Precomputed(c_max_i2)
                },
            )
        };
        return Ok(Some(SelectedBidTier {
            tier_index: best_idx,
            c_bribe_base: u256_limbs_from_u128(bribe),
            c_total_base: u256_limbs_from_u128(c_total),
            c_bribe_max_base: u256_limbs_from_u128(c_bribe_max),
            used_catastrophic_override: cat_active && c_total.wrapping_mul(10_000) > allowed_cost,
        }));
    }

    select_optimal_bid_tier_u256_slow(base_inputs, tiers)
}

/// Checks Layer-4 rolling 24-hour anti-griefing budget cap over 256-bit amounts (`SPEC-14 §3.5`).
///
/// Returns `Ok(true)` iff `(spent_24h_base + next_cost_base) * 10_000 > v_pre_base * max_cost_bps_per_24h`
/// (`E9112`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_cost_bps_per_24h > 10_000`.
pub fn griefing_budget_exceeded(
    v_pre_base: U256Limbs,
    spent_24h_base: U256Limbs,
    next_cost_base: U256Limbs,
    max_cost_bps_per_24h: u16,
) -> Result<bool, KernelMathError> {
    if u32::from(max_cost_bps_per_24h) > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let (total_lo, carried) = u256_add_carry(spent_24h_base, next_cost_base);
    if carried {
        return Ok(true);
    }
    let lhs = u256_mul_u64_wide(total_lo, u64::from(BPS_DENOMINATOR));
    let rhs = u256_mul_u64_wide(v_pre_base, u64::from(max_cost_bps_per_24h));
    Ok(matches!(u320_cmp(lhs, rhs), Ordering::Greater))
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{
        Just, ProptestConfig, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{
        BPS_DENOMINATOR, BidTierCandidate, BidTierCandidateU128, CatastrophicOverride,
        ConfirmationTier, KernelMathError, ProtectionCostInputs, ProtectionCostInputsU128,
        ProtectionDecision, ProtectionDecisionU128, SelectedBidTier, SelectedBidTierU128,
        SuppressReason, TIER0_DEFAULT_SAFETY_MULT_BPS, TIER1_DEFAULT_SAFETY_MULT_BPS,
        TIER2_DEFAULT_SAFETY_MULT_BPS, base_units_to_wei_floor, base_units_to_wei_floor_u128,
        default_safety_mult_bps, evaluate_protection_trigger, evaluate_protection_trigger_u128,
        expected_loss_saved_floor, expected_loss_saved_floor_u128, griefing_budget_exceeded,
        griefing_budget_exceeded_u128, max_bribe_ceiling_i3, max_bribe_ceiling_i3_u128,
        meets_cost_ceiling_i2, meets_cost_ceiling_i2_u128, meets_economic_margin_i1,
        meets_economic_margin_i1_u128, reentry_buffer_ceil, reentry_buffer_ceil_u128,
        select_optimal_bid_tier, select_optimal_bid_tier_u128, u256_add_carry, u256_checked_add,
        u256_cmp, u256_limbs_from_u128, u256_sat_sub, wei_to_base_units_ceil,
        wei_to_base_units_ceil_u128,
    };
    use crate::fixed_point::U256Limbs;

    /// `$3,000 / ETH` in 6-decimal USDC base units (`1 USDC = 1_000_000`) and `10^18` wei/ETH.
    const ETH_PRICE_USDC_E6: u128 = 3_000_000_000;
    const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;

    fn lift_inputs(inputs: &ProtectionCostInputsU128) -> ProtectionCostInputs {
        ProtectionCostInputs {
            v_pre_base: u256_limbs_from_u128(inputs.v_pre_base),
            v_post_unprotected_base: u256_limbs_from_u128(inputs.v_post_unprotected_base),
            c_slippage_base: u256_limbs_from_u128(inputs.c_slippage_base),
            c_exec_gas_base: u256_limbs_from_u128(inputs.c_exec_gas_base),
            c_l1_da_base: u256_limbs_from_u128(inputs.c_l1_da_base),
            c_operator_base: u256_limbs_from_u128(inputs.c_operator_base),
            c_bribe_base: u256_limbs_from_u128(inputs.c_bribe_base),
            c_reentry_buf_base: u256_limbs_from_u128(inputs.c_reentry_buf_base),
            p_material_bps: inputs.p_material_bps,
            p_incl_bps: inputs.p_incl_bps,
            m_tier_bps: inputs.m_tier_bps,
            max_exit_cost_bps: inputs.max_exit_cost_bps,
            allow_catastrophic_override: inputs.allow_catastrophic_override,
            catastrophic_loss_bps: inputs.catastrophic_loss_bps,
            policy_fee_ceiling_base: u256_limbs_from_u128(inputs.policy_fee_ceiling_base),
        }
    }

    fn lift_decision(decision: ProtectionDecisionU128) -> ProtectionDecision {
        match decision {
            ProtectionDecisionU128::Fire {
                delta_loss_base,
                c_total_base,
                c_bribe_max_base,
                used_catastrophic_override,
            } => ProtectionDecision::Fire {
                delta_loss_base: u256_limbs_from_u128(delta_loss_base),
                c_total_base: u256_limbs_from_u128(c_total_base),
                c_bribe_max_base: u256_limbs_from_u128(c_bribe_max_base),
                used_catastrophic_override,
            },
            ProtectionDecisionU128::SuppressAlertOnly {
                delta_loss_base,
                c_total_base,
                reason,
            } => ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: u256_limbs_from_u128(delta_loss_base),
                c_total_base: u256_limbs_from_u128(c_total_base),
                reason,
            },
        }
    }

    // ------------------------------------------------------------------------
    // SPEC-14 §3.3 Worked Integer Examples (Verbatim)
    // ------------------------------------------------------------------------

    #[test]
    fn spec14_worked_example_1_base_denim_tier2_fire() {
        // Costs rounded UP at $3,000/ETH, 500,000 gas limit:
        // C_exec_gas = ceil(500_000 * 0.05 gwei * 3000e6 / 1e18) = 75_000
        let c_exec_gas =
            wei_to_base_units_ceil_u128(500_000 * 50_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_exec_gas, 75_000, "Base 0.05 gwei exec gas cost");
        // C_operator = 1 wei operator fee rounds UP to 1 micro-USDC
        let c_operator = wei_to_base_units_ceil_u128(1, ETH_PRICE_USDC_E6, WEI_PER_ETH).unwrap();
        assert_eq!(
            c_operator, 1,
            "Jovian operator fee rounds up to 1 micro-USDC"
        );
        // C_bribe = 500_000 * 2 gwei = $3.00 = 3_000_000
        let c_bribe =
            wei_to_base_units_ceil_u128(500_000 * 2_000_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_bribe, 3_000_000, "Base 2 gwei p99 PGA tip");

        let inputs = ProtectionCostInputsU128 {
            v_pre_base: 100_000_000_000,
            v_post_unprotected_base: 88_000_000_000, // delta_loss = 12_000_000_000 ($12,000)
            c_slippage_base: 350_000_000,
            c_exec_gas_base: c_exec_gas,
            c_l1_da_base: 25_000,
            c_operator_base: c_operator,
            c_bribe_base: c_bribe,
            c_reentry_buf_base: 400_000_000,
            p_material_bps: 10_000,
            p_incl_bps: 9_500,
            m_tier_bps: default_safety_mult_bps(ConfirmationTier::Tier2CanonicalBlock),
            max_exit_cost_bps: 200,
            allow_catastrophic_override: true,
            catastrophic_loss_bps: 2_500,
            policy_fee_ceiling_base: u128::MAX,
        };

        assert_eq!(
            inputs.m_tier_bps, TIER2_DEFAULT_SAFETY_MULT_BPS,
            "Tier 2 safety multiplier is 11_500"
        );
        assert_eq!(
            expected_loss_saved_floor_u128(12_000_000_000, 10_000, 9_500),
            Ok(11_400_000_000),
            "Example 1 expected loss saved is $11,400.00"
        );

        let decision = evaluate_protection_trigger_u128(&inputs).unwrap();
        assert_eq!(
            decision,
            ProtectionDecisionU128::Fire {
                delta_loss_base: 12_000_000_000,
                c_total_base: 753_100_001,
                c_bribe_max_base: 1_249_899_999,
                used_catastrophic_override: false,
            },
            "SPEC-14 Example 1 must FIRE with exact C_total and C_bribe_max"
        );

        // Exact parity with U256Limbs entry point.
        let u256_inputs = lift_inputs(&inputs);
        assert_eq!(
            evaluate_protection_trigger(&u256_inputs),
            Ok(lift_decision(decision)),
            "Example 1 U256Limbs parity"
        );
    }

    #[test]
    fn spec14_worked_example_2_eth_l1_mempool_bait_suppress() {
        let c_exec_gas =
            wei_to_base_units_ceil_u128(500_000 * 30_000_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_exec_gas, 45_000_000, "L1 30 gwei exec gas");
        let c_bribe =
            wei_to_base_units_ceil_u128(500_000 * 80_000_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_bribe, 120_000_000, "L1 80 gwei priority tip");

        let inputs = ProtectionCostInputsU128 {
            v_pre_base: 100_000_000_000,
            v_post_unprotected_base: 98_000_000_000, // delta_loss = 2_000_000_000 ($2,000)
            c_slippage_base: 150_000_000,
            c_exec_gas_base: c_exec_gas,
            c_l1_da_base: 0,
            c_operator_base: 0,
            c_bribe_base: c_bribe,
            c_reentry_buf_base: 200_000_000,
            p_material_bps: 4_000,
            p_incl_bps: 8_000,
            m_tier_bps: default_safety_mult_bps(ConfirmationTier::Tier0UnconfirmedMempool),
            max_exit_cost_bps: 200,
            allow_catastrophic_override: true,
            catastrophic_loss_bps: 2_500,
            policy_fee_ceiling_base: u128::MAX,
        };

        assert_eq!(
            inputs.m_tier_bps, TIER0_DEFAULT_SAFETY_MULT_BPS,
            "Tier 0 safety multiplier is 30_000"
        );
        assert_eq!(
            expected_loss_saved_floor_u128(2_000_000_000, 4_000, 8_000),
            Ok(640_000_000),
            "Example 2 expected loss saved is $640.00"
        );

        let decision = evaluate_protection_trigger_u128(&inputs).unwrap();
        assert_eq!(
            decision,
            ProtectionDecisionU128::SuppressAlertOnly {
                delta_loss_base: 2_000_000_000,
                c_total_base: 515_000_000,
                reason: SuppressReason::EconomicMarginBelowHurdle,
            },
            "SPEC-14 Example 2 must SUPPRESS due to (I1)"
        );

        assert_eq!(
            evaluate_protection_trigger(&lift_inputs(&inputs)),
            Ok(lift_decision(decision)),
            "Example 2 U256Limbs parity"
        );
    }

    #[test]
    fn spec14_worked_example_3_arbitrum_pga_tier1_fire() {
        let c_exec_gas =
            wei_to_base_units_ceil_u128(1_500_000 * 10_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_exec_gas, 45_000, "Arb 1.5M * 0.01 gwei exec gas");
        let c_l1_da =
            wei_to_base_units_ceil_u128(400 * 50_000_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_l1_da, 60_000, "Arb 400B Brotli * 50 gwei/B L1 DA");
        let c_bribe =
            wei_to_base_units_ceil_u128(1_500_000 * 1_000_000_000, ETH_PRICE_USDC_E6, WEI_PER_ETH)
                .unwrap();
        assert_eq!(c_bribe, 4_500_000, "Arb 1.5M * 1.0 gwei PGA tip");

        let inputs = ProtectionCostInputsU128 {
            v_pre_base: 50_000_000_000,
            v_post_unprotected_base: 46_000_000_000, // delta_loss = 4_000_000_000 ($4,000)
            c_slippage_base: 120_000_000,
            c_exec_gas_base: c_exec_gas,
            c_l1_da_base: c_l1_da,
            c_operator_base: 0,
            c_bribe_base: c_bribe,
            c_reentry_buf_base: 150_000_000,
            p_material_bps: 9_800,
            p_incl_bps: 9_500,
            m_tier_bps: default_safety_mult_bps(ConfirmationTier::Tier1SequencerPreconf),
            max_exit_cost_bps: 200,
            allow_catastrophic_override: true,
            catastrophic_loss_bps: 2_500,
            policy_fee_ceiling_base: u128::MAX,
        };

        assert_eq!(
            inputs.m_tier_bps, TIER1_DEFAULT_SAFETY_MULT_BPS,
            "Tier 1 safety multiplier is 15_000"
        );
        assert_eq!(
            expected_loss_saved_floor_u128(4_000_000_000, 9_800, 9_500),
            Ok(3_724_000_000),
            "Example 3 expected loss saved is $3,724.00"
        );

        let decision = evaluate_protection_trigger_u128(&inputs).unwrap();
        assert_eq!(
            decision,
            ProtectionDecisionU128::Fire {
                delta_loss_base: 4_000_000_000,
                c_total_base: 274_605_000,
                c_bribe_max_base: 729_895_000,
                used_catastrophic_override: false,
            },
            "SPEC-14 Example 3 must FIRE with exact C_total and C_bribe_max"
        );

        assert_eq!(
            evaluate_protection_trigger(&lift_inputs(&inputs)),
            Ok(lift_decision(decision)),
            "Example 3 U256Limbs parity"
        );
    }

    // ------------------------------------------------------------------------
    // Boundary, Strictness, Catastrophic Override & Bid-Tier Selector Tests
    // ------------------------------------------------------------------------

    #[test]
    fn i1_strict_inequality_and_i3_zero_remainder_boundary() {
        // Zero-remainder boundary: P = delta_loss * 10_000 * 10_000 = 1_000 * 10^8,
        // D = 10_000 * 10_000 = 10^8 => P / D = 1_000 with rem == 0!
        // Strict (I1) MUST hold at C_total = 999 and FAIL at C_total = 1_000.
        // C_max_I1 MUST be 999 (not 1_000!).
        assert_eq!(
            meets_economic_margin_i1_u128(1_000, 999, 10_000, 10_000, 10_000),
            Ok(true),
            "C = 999 satisfies strict (I1)"
        );
        assert_eq!(
            meets_economic_margin_i1_u128(1_000, 1_000, 10_000, 10_000, 10_000),
            Ok(false),
            "C = 1_000 ties LHS == RHS and must FAIL strict (I1)"
        );

        let mut inputs = ProtectionCostInputsU128 {
            v_pre_base: 100_000,
            v_post_unprotected_base: 99_000, // delta_loss = 1_000
            c_slippage_base: 100,
            c_exec_gas_base: 0,
            c_l1_da_base: 0,
            c_operator_base: 0,
            c_bribe_base: 899, // c_total = 999
            c_reentry_buf_base: 0,
            p_material_bps: 10_000,
            p_incl_bps: 10_000,
            m_tier_bps: 10_000,
            max_exit_cost_bps: 10_000,
            allow_catastrophic_override: false,
            catastrophic_loss_bps: 10_000,
            policy_fee_ceiling_base: 10_000,
        };
        assert_eq!(
            max_bribe_ceiling_i3_u128(&inputs),
            Ok(899),
            "C_bribe_max must exclude zero-remainder tie C_total = 1_000"
        );
        assert!(
            matches!(
                evaluate_protection_trigger_u128(&inputs),
                Ok(ProtectionDecisionU128::Fire {
                    c_bribe_max_base: 899,
                    ..
                })
            ),
            "bribe == 899 must FIRE"
        );
        inputs.c_bribe_base = 900; // c_total = 1_000 (tie!)
        assert_eq!(
            evaluate_protection_trigger_u128(&inputs),
            Ok(ProtectionDecisionU128::SuppressAlertOnly {
                delta_loss_base: 1_000,
                c_total_base: 1_000,
                reason: SuppressReason::EconomicMarginBelowHurdle,
            }),
            "bribe == 900 ties LHS == RHS and must suppress"
        );
    }

    #[test]
    fn i2_catastrophic_override_and_policy_fee_ceiling() {
        // Position $100,000; hard cost cap 200 bps ($2,000); catastrophic threshold 2500 bps ($25,000).
        // Case A: delta_loss = $24,999.999999 (< 25%) and C_total = $2,000.000001 (> 2%) => FAIL (I2).
        let mut inputs = ProtectionCostInputsU128 {
            v_pre_base: 100_000_000_000,
            v_post_unprotected_base: 75_000_000_001, // delta_loss = 24_999_999_999
            c_slippage_base: 2_000_000_001,
            c_exec_gas_base: 0,
            c_l1_da_base: 0,
            c_operator_base: 0,
            c_bribe_base: 0,
            c_reentry_buf_base: 0,
            p_material_bps: 10_000,
            p_incl_bps: 10_000,
            m_tier_bps: 11_500,
            max_exit_cost_bps: 200,
            allow_catastrophic_override: true,
            catastrophic_loss_bps: 2_500,
            policy_fee_ceiling_base: 10_000_000_000,
        };
        assert_eq!(
            evaluate_protection_trigger_u128(&inputs),
            Ok(ProtectionDecisionU128::SuppressAlertOnly {
                delta_loss_base: 24_999_999_999,
                c_total_base: 2_000_000_001,
                reason: SuppressReason::CostExceedsHardCeiling,
            }),
            "1 micro-unit short of 25% must NOT activate catastrophic override"
        );

        // Case B: delta_loss = $25,000 exactly (== 25%) => catastrophic override activates!
        inputs.v_post_unprotected_base = 75_000_000_000;
        let decision = evaluate_protection_trigger_u128(&inputs).unwrap();
        assert!(
            matches!(
                decision,
                ProtectionDecisionU128::Fire {
                    delta_loss_base: 25_000_000_000,
                    c_total_base: 2_000_000_001,
                    used_catastrophic_override: true,
                    ..
                }
            ),
            "exact 25% loss must activate catastrophic override when C_total < delta_loss"
        );

        // Case C: catastrophic override disabled => fails (I2).
        inputs.allow_catastrophic_override = false;
        assert_eq!(
            evaluate_protection_trigger_u128(&inputs),
            Ok(ProtectionDecisionU128::SuppressAlertOnly {
                delta_loss_base: 25_000_000_000,
                c_total_base: 2_000_000_001,
                reason: SuppressReason::CostExceedsHardCeiling,
            }),
            "disabling catastrophic override must enforce standard 200 bps cap"
        );

        // Case D: policy_fee_ceiling caps bribe even when (I1) and (I2) both pass.
        inputs.allow_catastrophic_override = true;
        inputs.c_slippage_base = 100_000_000;
        inputs.c_bribe_base = 50_000_000;
        inputs.policy_fee_ceiling_base = 49_999_999;
        assert_eq!(
            evaluate_protection_trigger_u128(&inputs),
            Ok(ProtectionDecisionU128::SuppressAlertOnly {
                delta_loss_base: 25_000_000_000,
                c_total_base: 150_000_000,
                reason: SuppressReason::BribeExceedsOptimalCeiling,
            }),
            "bribe above policy_fee_ceiling_base must suppress with BribeExceedsOptimalCeiling"
        );
    }

    #[test]
    fn bid_tier_selector_picks_min_feasible_tier_and_suppresses_when_none_fit() {
        let base = ProtectionCostInputsU128 {
            v_pre_base: 100_000_000_000,
            v_post_unprotected_base: 88_000_000_000,
            c_slippage_base: 350_000_000,
            c_exec_gas_base: 75_000,
            c_l1_da_base: 25_000,
            c_operator_base: 1,
            c_bribe_base: 0,
            c_reentry_buf_base: 400_000_000,
            p_material_bps: 10_000,
            p_incl_bps: 0,
            m_tier_bps: 11_500,
            max_exit_cost_bps: 200,
            allow_catastrophic_override: false,
            catastrophic_loss_bps: 2_500,
            policy_fee_ceiling_base: 50_000_000, // $50 bribe cap
        };

        let tiers = [
            // Tier 0: $60 bribe -> exceeds policy_fee_ceiling ($50)
            BidTierCandidateU128 {
                c_bribe_base: 60_000_000,
                p_incl_bps: 9_900,
            },
            // Tier 1: $5 bribe, p_incl = 9_500 -> feasible
            BidTierCandidateU128 {
                c_bribe_base: 5_000_000,
                p_incl_bps: 9_500,
            },
            // Tier 2: $3 bribe, p_incl = 9_000 -> feasible and cheaper!
            BidTierCandidateU128 {
                c_bribe_base: 3_000_000,
                p_incl_bps: 9_000,
            },
            // Tier 3: $3 bribe, p_incl = 9_600 -> ties bribe with Tier 2, higher p_incl wins!
            BidTierCandidateU128 {
                c_bribe_base: 3_000_000,
                p_incl_bps: 9_600,
            },
            // Tier 4: $0 bribe, p_incl = 0 -> violates strict (I1) (P == 0)!
            BidTierCandidateU128 {
                c_bribe_base: 0,
                p_incl_bps: 0,
            },
        ];

        let selected = select_optimal_bid_tier_u128(&base, &tiers).unwrap();
        assert_eq!(
            selected,
            Some(SelectedBidTierU128 {
                tier_index: 3,
                c_bribe_base: 3_000_000,
                c_total_base: 753_100_001,
                c_bribe_max_base: 50_000_000,
                used_catastrophic_override: false,
            }),
            "selector must pick cheapest feasible tier, breaking ties by highest p_incl_bps"
        );

        // When p_material == 0 (so P == 0), even a $0 bribe tier MUST NOT be selected!
        let mut zero_prob = base;
        zero_prob.p_material_bps = 0;
        let zero_tier = [BidTierCandidateU128 {
            c_bribe_base: 0,
            p_incl_bps: 10_000,
        }];
        assert_eq!(
            select_optimal_bid_tier_u128(&zero_prob, &zero_tier),
            Ok(None),
            "zero P must never select a tier, even at 0 bribe"
        );

        // Exact parity with U256Limbs selector.
        let u256_tiers = [
            BidTierCandidate {
                c_bribe_base: u256_limbs_from_u128(60_000_000),
                p_incl_bps: 9_900,
            },
            BidTierCandidate {
                c_bribe_base: u256_limbs_from_u128(5_000_000),
                p_incl_bps: 9_500,
            },
            BidTierCandidate {
                c_bribe_base: u256_limbs_from_u128(3_000_000),
                p_incl_bps: 9_000,
            },
            BidTierCandidate {
                c_bribe_base: u256_limbs_from_u128(3_000_000),
                p_incl_bps: 9_600,
            },
            BidTierCandidate {
                c_bribe_base: u256_limbs_from_u128(0),
                p_incl_bps: 0,
            },
        ];
        assert_eq!(
            select_optimal_bid_tier(&lift_inputs(&base), &u256_tiers),
            Ok(Some(SelectedBidTier {
                tier_index: 3,
                c_bribe_base: u256_limbs_from_u128(3_000_000),
                c_total_base: u256_limbs_from_u128(753_100_001),
                c_bribe_max_base: u256_limbs_from_u128(50_000_000),
                used_catastrophic_override: false,
            })),
            "U256Limbs bid-tier selector parity"
        );
    }

    #[test]
    fn rounding_helpers_and_griefing_budget_boundaries() {
        // Cost conversion rounds UP, expected loss saved rounds DOWN, reentry buffer rounds UP.
        assert_eq!(
            wei_to_base_units_ceil_u128(1, 1, 1_000_000),
            Ok(1),
            "nonzero tiny wei fee rounds UP to 1 base unit"
        );
        assert_eq!(
            wei_to_base_units_ceil_u128(0, ETH_PRICE_USDC_E6, WEI_PER_ETH),
            Ok(0),
            "zero wei fee converts to 0"
        );
        assert_eq!(
            expected_loss_saved_floor_u128(99_999_999, 1, 1),
            Ok(0),
            "expected loss saved rounds DOWN conservatively"
        );
        assert_eq!(
            expected_loss_saved_floor_u128(100_000_000, 1, 1),
            Ok(1),
            "exact 1 unit expected loss saved"
        );
        assert_eq!(
            reentry_buffer_ceil_u128(10_001, 35, 100, 200),
            Ok(36 + 100 + 200),
            "reentry slippage rounds UP (10001 * 35 / 10000 = 35.0035 -> 36)"
        );

        // Round-trip wei conversion duality: ceil_base(floor_wei(budget)) <= budget.
        let budget = 1_249_899_999u128;
        let max_wei = base_units_to_wei_floor_u128(budget, ETH_PRICE_USDC_E6, WEI_PER_ETH).unwrap();
        let back_base =
            wei_to_base_units_ceil_u128(max_wei, ETH_PRICE_USDC_E6, WEI_PER_ETH).unwrap();
        assert!(
            back_base <= budget,
            "floor wei budget converted back up must never exceed base budget"
        );

        // Griefing 24h budget cap: 300 bps of 100_000_000_000 = 3_000_000_000.
        assert_eq!(
            griefing_budget_exceeded_u128(100_000_000_000, 2_000_000_000, 1_000_000_000, 300),
            Ok(false),
            "exact 300 bps cap is allowed"
        );
        assert_eq!(
            griefing_budget_exceeded_u128(100_000_000_000, 2_000_000_000, 1_000_000_001, 300),
            Ok(true),
            "1 unit over 300 bps cap exceeds griefing budget"
        );
        assert_eq!(
            griefing_budget_exceeded_u128(u128::MAX, u128::MAX, 1, 10_000),
            Ok(true),
            "overflowing 24h spend always exceeds budget"
        );

        // Full U256Limbs max-range smoke tests (no overflow at 2^256 - 1!).
        let max256: U256Limbs = [u64::MAX; 4];
        let max256_minus_1: U256Limbs = [u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX];
        assert_eq!(
            meets_economic_margin_i1(max256, max256_minus_1, 10_000, 10_000, 10_000),
            Ok(true),
            "U256::MAX vs U256::MAX-1 at 1.00x passes strict (I1) without overflow"
        );
        assert_eq!(
            meets_economic_margin_i1(max256, max256, 10_000, 10_000, 10_000),
            Ok(false),
            "U256::MAX vs U256::MAX at 1.00x ties and fails strict (I1)"
        );
        assert_eq!(
            meets_economic_margin_i1(max256, max256, 10_000, 10_000, u32::MAX),
            Ok(false),
            "U256::MAX with m_tier = u32::MAX must not overflow"
        );
        assert_eq!(
            expected_loss_saved_floor(max256, 10_000, 10_000),
            Ok(max256),
            "ELS at 100% probability equals delta_loss at U256::MAX"
        );
        assert_eq!(
            griefing_budget_exceeded(max256, max256, [1, 0, 0, 0], 10_000),
            Ok(true),
            "U256 overflowing 24h spend exceeds budget"
        );
        let max_inputs = ProtectionCostInputs {
            v_pre_base: max256,
            v_post_unprotected_base: [0; 4],
            c_slippage_base: [0; 4],
            c_exec_gas_base: [0; 4],
            c_l1_da_base: [0; 4],
            c_operator_base: [0; 4],
            c_bribe_base: [1, 0, 0, 0],
            c_reentry_buf_base: [0; 4],
            p_material_bps: 10_000,
            p_incl_bps: 10_000,
            m_tier_bps: 10_000,
            max_exit_cost_bps: 10_000,
            allow_catastrophic_override: true,
            catastrophic_loss_bps: 10_000,
            policy_fee_ceiling_base: max256,
        };
        assert_eq!(
            max_bribe_ceiling_i3(&max_inputs),
            Ok(max256_minus_1),
            "C_bribe_max at U256::MAX is U256::MAX - 1 without overflow"
        );
    }

    #[test]
    fn invalid_inputs_fail_closed() {
        let base = ProtectionCostInputsU128 {
            v_pre_base: 100,
            v_post_unprotected_base: 50,
            c_slippage_base: 1,
            c_exec_gas_base: 0,
            c_l1_da_base: 0,
            c_operator_base: 0,
            c_bribe_base: 0,
            c_reentry_buf_base: 0,
            p_material_bps: 10_000,
            p_incl_bps: 10_000,
            m_tier_bps: 10_000,
            max_exit_cost_bps: 500,
            allow_catastrophic_override: false,
            catastrophic_loss_bps: 2_500,
            policy_fee_ceiling_base: 100,
        };
        let mut bad_p = base;
        bad_p.p_material_bps = 10_001;
        assert_eq!(
            evaluate_protection_trigger_u128(&bad_p),
            Err(KernelMathError::InvalidBps),
            "p_material_bps > 10_000 fails closed"
        );
        let mut bad_m = base;
        bad_m.m_tier_bps = 9_999;
        assert_eq!(
            evaluate_protection_trigger_u128(&bad_m),
            Err(KernelMathError::InvalidInput),
            "m_tier_bps < 10_000 fails closed"
        );
        let mut bad_sum = base;
        bad_sum.c_slippage_base = u128::MAX;
        bad_sum.c_exec_gas_base = 1;
        assert_eq!(
            evaluate_protection_trigger_u128(&bad_sum),
            Err(KernelMathError::Overflow),
            "overflowing cost sum fails closed"
        );
        assert_eq!(
            wei_to_base_units_ceil_u128(10, 10, 0),
            Err(KernelMathError::DivisionByZero),
            "zero wei_per_native fails closed"
        );
        assert_eq!(
            base_units_to_wei_floor_u128(10, 0, WEI_PER_ETH),
            Err(KernelMathError::DivisionByZero),
            "zero native_price_base fails closed"
        );
        assert_eq!(
            reentry_buffer_ceil_u128(100, 10_001, 0, 0),
            Err(KernelMathError::InvalidBps),
            "reentry slippage > 10_000 fails closed"
        );
        assert_eq!(
            griefing_budget_exceeded_u128(100, 0, 0, 10_001),
            Err(KernelMathError::InvalidBps),
            "griefing cap > 10_000 fails closed"
        );
        assert_eq!(
            wei_to_base_units_ceil([1, 0, 0, 0], [1, 0, 0, 0], [0; 4]),
            Err(KernelMathError::DivisionByZero),
            "U256 zero wei_per_native fails closed"
        );
        assert_eq!(
            base_units_to_wei_floor([1, 0, 0, 0], [0; 4], [1, 0, 0, 0]),
            Err(KernelMathError::DivisionByZero),
            "U256 zero native_price_base fails closed"
        );
        assert_eq!(
            reentry_buffer_ceil([100, 0, 0, 0], 10_001, [0; 4], [0; 4]),
            Err(KernelMathError::InvalidBps),
            "U256 reentry slippage > 10_000 fails closed"
        );
    }

    fn reference_select_optimal_bid_tier_u128(
        base_inputs: &ProtectionCostInputsU128,
        tiers: &[BidTierCandidateU128],
    ) -> Result<Option<SelectedBidTierU128>, KernelMathError> {
        if u32::from(base_inputs.p_material_bps) > BPS_DENOMINATOR
            || u32::from(base_inputs.p_incl_bps) > BPS_DENOMINATOR
            || u32::from(base_inputs.max_exit_cost_bps) > BPS_DENOMINATOR
            || u32::from(base_inputs.catastrophic_loss_bps) > BPS_DENOMINATOR
        {
            return Err(KernelMathError::InvalidBps);
        }
        if base_inputs.m_tier_bps < BPS_DENOMINATOR {
            return Err(KernelMathError::InvalidInput);
        }
        let c_fixed = super::checked_sum_fixed_costs_u128(base_inputs)?;

        let mut best: Option<SelectedBidTierU128> = None;
        let mut best_p_incl: u16 = 0;

        for (cur_index, &tier) in tiers.iter().enumerate() {
            if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
                return Err(KernelMathError::InvalidBps);
            }
            if c_fixed.checked_add(tier.c_bribe_base).is_some() {
                let mut candidate = *base_inputs;
                candidate.c_bribe_base = tier.c_bribe_base;
                candidate.p_incl_bps = tier.p_incl_bps;
                if let ProtectionDecisionU128::Fire {
                    c_total_base,
                    c_bribe_max_base,
                    used_catastrophic_override,
                    ..
                } = evaluate_protection_trigger_u128(&candidate)?
                {
                    let next_sel = SelectedBidTierU128 {
                        tier_index: cur_index,
                        c_bribe_base: tier.c_bribe_base,
                        c_total_base,
                        c_bribe_max_base,
                        used_catastrophic_override,
                    };
                    let improves = best.is_none_or(|prev| {
                        tier.c_bribe_base < prev.c_bribe_base
                            || (tier.c_bribe_base == prev.c_bribe_base
                                && tier.p_incl_bps > best_p_incl)
                    });
                    if improves {
                        best = Some(next_sel);
                        best_p_incl = tier.p_incl_bps;
                    }
                }
            }
        }
        Ok(best)
    }

    fn base_bid_tier_test_inputs() -> ProtectionCostInputsU128 {
        ProtectionCostInputsU128 {
            v_pre_base: 100_000,
            v_post_unprotected_base: 40_000,
            c_slippage_base: 1_000,
            c_exec_gas_base: 200,
            c_l1_da_base: 100,
            c_operator_base: 50,
            c_bribe_base: 0,
            c_reentry_buf_base: 150,
            p_material_bps: 9_000,
            p_incl_bps: 0,
            m_tier_bps: 15_000,
            max_exit_cost_bps: 500, // std_max_i2 = 5_000
            allow_catastrophic_override: true,
            catastrophic_loss_bps: 5_000, // delta_loss = 60_000 >= 50_000 -> cat_active
            policy_fee_ceiling_base: 10_000,
        }
    }

    #[test]
    fn bid_tier_selector_u128_hoisted_matches_reference_error_priority_and_override() {
        let base = base_bid_tier_test_inputs();

        // 1. Error priority: invalid tier p_incl_bps MUST fail closed even when delta_loss == 0,
        //    p_material_bps == 0, c_fixed > c_max_i2, or after a cheaper feasible tier.
        let bad_tail_tiers = [
            BidTierCandidateU128 {
                c_bribe_base: 100,
                p_incl_bps: 9_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: u128::MAX,
                p_incl_bps: 10_001,
            },
        ];
        let mut zero_loss = base;
        zero_loss.v_post_unprotected_base = zero_loss.v_pre_base;
        assert_eq!(
            select_optimal_bid_tier_u128(&zero_loss, &bad_tail_tiers),
            Err(KernelMathError::InvalidBps),
            "invalid tier p_incl_bps must fail closed when delta_loss == 0"
        );
        assert_eq!(
            select_optimal_bid_tier_u128(&base, &bad_tail_tiers),
            Err(KernelMathError::InvalidBps),
            "invalid tier p_incl_bps after feasible tier must fail closed"
        );

        let mut zero_p_mat = base;
        zero_p_mat.p_material_bps = 0;
        assert_eq!(
            select_optimal_bid_tier_u128(&zero_p_mat, &bad_tail_tiers),
            Err(KernelMathError::InvalidBps),
            "invalid tier p_incl_bps must fail closed when p_material_bps == 0"
        );

        let mut fixed_over_i2 = base;
        fixed_over_i2.allow_catastrophic_override = false;
        fixed_over_i2.c_slippage_base = 6_000;
        assert_eq!(
            select_optimal_bid_tier_u128(&fixed_over_i2, &bad_tail_tiers),
            Err(KernelMathError::InvalidBps),
            "invalid tier p_incl_bps must fail closed when c_fixed > c_max_i2"
        );

        // 2. Overflowing c_fixed + c_bribe is skipped without aborting feasible tiers.
        let overflow_and_valid = [
            BidTierCandidateU128 {
                c_bribe_base: u128::MAX,
                p_incl_bps: 10_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: 4_500, // c_total = 6_000 > std_max_i2 (5_000) -> catastrophic
                p_incl_bps: 9_000,
            },
        ];
        assert_eq!(
            select_optimal_bid_tier_u128(&base, &overflow_and_valid),
            reference_select_optimal_bid_tier_u128(&base, &overflow_and_valid),
            "overflowing bribe skipped and catastrophic override flag matches reference"
        );
        let cat_sel = select_optimal_bid_tier_u128(&base, &overflow_and_valid)
            .unwrap()
            .unwrap();
        assert!(
            cat_sel.used_catastrophic_override,
            "c_total > std_max_i2 must report used_catastrophic_override = true"
        );

        // 3. Catastrophic override active, but winning tier stays within standard ceiling:
        //    used_catastrophic_override MUST be false while c_bribe_max uses catastrophic c_max_i2.
        let within_std = [BidTierCandidateU128 {
            c_bribe_base: 500,
            p_incl_bps: 9_000,
        }];
        let std_sel = select_optimal_bid_tier_u128(&base, &within_std)
            .unwrap()
            .unwrap();
        assert_eq!(
            Some(std_sel),
            reference_select_optimal_bid_tier_u128(&base, &within_std).unwrap(),
            "cat_active with c_total <= std_max_i2 matches reference"
        );
        assert!(
            !std_sel.used_catastrophic_override,
            "c_total <= std_max_i2 must report used_catastrophic_override = false"
        );
    }

    #[test]
    fn bid_tier_selector_u128_hoisted_matches_reference_ties_and_ceilings() {
        let base = base_bid_tier_test_inputs();

        // 1. Catastrophic override active where std_max_i2 > delta_loss - 1.
        let mut high_std_cap = base;
        high_std_cap.max_exit_cost_bps = 9_000; // std_max_i2 = 90_000 > delta_loss = 60_000
        let high_std_tiers = [
            BidTierCandidateU128 {
                c_bribe_base: 60_000,
                p_incl_bps: 10_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: 2_000,
                p_incl_bps: 8_000,
            },
        ];
        assert_eq!(
            select_optimal_bid_tier_u128(&high_std_cap, &high_std_tiers),
            reference_select_optimal_bid_tier_u128(&high_std_cap, &high_std_tiers),
            "cat_active with std_max_i2 > delta_loss matches reference"
        );

        // 2. Tie breaking: equal bribe prefers strictly higher p_incl_bps, then earliest index.
        let ties = [
            BidTierCandidateU128 {
                c_bribe_base: 1_000,
                p_incl_bps: 7_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: 1_000,
                p_incl_bps: 8_500,
            },
            BidTierCandidateU128 {
                c_bribe_base: 1_000,
                p_incl_bps: 8_500,
            },
            BidTierCandidateU128 {
                c_bribe_base: 1_000,
                p_incl_bps: 8_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: 1_500,
                p_incl_bps: 10_000,
            },
        ];
        let tie_sel = select_optimal_bid_tier_u128(&base, &ties).unwrap().unwrap();
        assert_eq!(
            Some(tie_sel),
            reference_select_optimal_bid_tier_u128(&base, &ties).unwrap(),
            "tie-breaking matches reference"
        );
        assert_eq!(
            tie_sel.tier_index, 1,
            "equal bribe picks highest p_incl_bps and earliest slice index"
        );

        // 3. Descending bribes and policy_fee_ceiling clamping.
        let mut tight_cap = base;
        tight_cap.policy_fee_ceiling_base = 800;
        let descending = [
            BidTierCandidateU128 {
                c_bribe_base: 1_200,
                p_incl_bps: 9_900,
            },
            BidTierCandidateU128 {
                c_bribe_base: 801,
                p_incl_bps: 9_500,
            },
            BidTierCandidateU128 {
                c_bribe_base: 800,
                p_incl_bps: 9_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: 400,
                p_incl_bps: 8_000,
            },
            BidTierCandidateU128 {
                c_bribe_base: 100,
                p_incl_bps: 0,
            },
        ];
        assert_eq!(
            select_optimal_bid_tier_u128(&tight_cap, &descending),
            reference_select_optimal_bid_tier_u128(&tight_cap, &descending),
            "descending bribes with policy_fee_ceiling clamp match reference"
        );
    }

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_differential_case(
        state: &mut u64,
        case: u32,
    ) -> (
        ProtectionCostInputsU128,
        std::vec::Vec<BidTierCandidateU128>,
    ) {
        let (r0, r1, r2, r3) = (
            splitmix64(state),
            splitmix64(state),
            splitmix64(state),
            splitmix64(state),
        );
        let v_pre = match case % 10 {
            0 => 0,
            1 => 1,
            2 => u128::MAX,
            3 => u128::MAX.saturating_sub(u128::from(r0 & 0xff)),
            _ => (u128::from(r0) << 32) ^ u128::from(r1),
        };
        let v_post = match case % 7 {
            0 => v_pre,
            1 => v_pre.saturating_add(1),
            2 => 0,
            3 => v_pre.saturating_sub(1),
            _ => {
                let div = u128::from(r2 % 20).saturating_add(1);
                v_pre.saturating_sub(v_pre.checked_div(div).unwrap_or(0))
            }
        };
        let c_fixed_budget = if case.is_multiple_of(19) {
            u128::MAX
        } else {
            let bound = v_pre.saturating_add(1).min(1_000_000_000_000);
            u128::from(r1).checked_rem(bound).unwrap_or(0)
        };
        let bps = |raw: u64, bad: bool| -> u16 {
            if bad {
                10_001
            } else {
                u16::try_from(raw % 10_001).unwrap()
            }
        };
        let inputs = ProtectionCostInputsU128 {
            v_pre_base: v_pre,
            v_post_unprotected_base: v_post,
            c_slippage_base: c_fixed_budget / 2,
            c_exec_gas_base: c_fixed_budget / 4,
            c_l1_da_base: c_fixed_budget / 8,
            c_operator_base: if case.is_multiple_of(19) {
                u128::MAX
            } else {
                0
            },
            c_bribe_base: 0,
            c_reentry_buf_base: c_fixed_budget % 97,
            p_material_bps: if case.is_multiple_of(13) {
                0
            } else {
                bps(r2, case.is_multiple_of(41))
            },
            p_incl_bps: if case.is_multiple_of(43) { 10_001 } else { 0 },
            m_tier_bps: if case.is_multiple_of(47) {
                9_999
            } else {
                10_000u32.saturating_add(u32::try_from(r3 % 40_000).unwrap())
            },
            max_exit_cost_bps: bps(r2 >> 16, case.is_multiple_of(53)),
            allow_catastrophic_override: (r3 & 1) == 1,
            catastrophic_loss_bps: bps(r2 >> 32, case.is_multiple_of(59)),
            policy_fee_ceiling_base: match case % 11 {
                0 => u128::MAX,
                1 => 0,
                _ => (u128::from(r3) << 16) ^ u128::from(r0),
            },
        };

        let n_tiers = usize::try_from((r3 >> 48) % 24).unwrap();
        let mut tiers = std::vec::Vec::with_capacity(n_tiers);
        for t in 0..n_tiers {
            let rt = splitmix64(state);
            let bribe = match t % 7 {
                0 => 0,
                1 => u128::MAX,
                2 => u128::MAX.saturating_sub(c_fixed_budget),
                3 => tiers
                    .last()
                    .map_or(100, |prev: &BidTierCandidateU128| prev.c_bribe_base),
                _ => {
                    let bound = v_pre.saturating_add(10).min(500_000_000_000);
                    u128::from(rt).checked_rem(bound).unwrap_or(0)
                }
            };
            let p_incl = if case.is_multiple_of(31) && t.saturating_add(1) == n_tiers {
                10_001
            } else if t.is_multiple_of(5) {
                0
            } else {
                u16::try_from((rt >> 32) % 10_001).unwrap()
            };
            tiers.push(BidTierCandidateU128 {
                c_bribe_base: bribe,
                p_incl_bps: p_incl,
            });
        }
        (inputs, tiers)
    }

    #[test]
    fn bid_tier_selector_u128_hoisted_matches_reference_differential_matrix() {
        let mut state: u64 = 0x10_cafe_babe_d00d;
        for case in 0u32..2_000 {
            let (inputs, tiers) = gen_differential_case(&mut state, case);
            assert_eq!(
                select_optimal_bid_tier_u128(&inputs, &tiers),
                reference_select_optimal_bid_tier_u128(&inputs, &tiers),
                "differential mismatch on case {case}: inputs={inputs:?}, tiers={tiers:?}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // Proptest Strategies & Invariant Soundness / Monotonicity Suites
    // ------------------------------------------------------------------------

    fn edge_u128() -> impl Strategy<Value = u128> {
        prop_oneof![
            any::<u128>(),
            0u128..=1_000_000,
            (u128::MAX - 1_000_000)..=u128::MAX,
            Just(0),
            Just(1),
            Just(u128::MAX),
        ]
    }

    fn edge_u256() -> impl Strategy<Value = U256Limbs> {
        prop_oneof![
            any::<U256Limbs>(),
            any::<u128>().prop_map(u256_limbs_from_u128),
            Just([0, 0, 0, 0]),
            Just([1, 0, 0, 0]),
            Just([u64::MAX, u64::MAX, u64::MAX, u64::MAX]),
            Just([u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX]),
            Just([0, 0, 0, 1]),
        ]
    }

    fn valid_bps_u16() -> impl Strategy<Value = u16> {
        prop_oneof![0u16..=10_000, Just(0), Just(1), Just(10_000)]
    }

    fn valid_m_tier() -> impl Strategy<Value = u32> {
        prop_oneof![
            10_000u32..=100_000,
            10_000u32..=u32::MAX,
            Just(BPS_DENOMINATOR),
            Just(TIER2_DEFAULT_SAFETY_MULT_BPS),
            Just(TIER1_DEFAULT_SAFETY_MULT_BPS),
            Just(TIER0_DEFAULT_SAFETY_MULT_BPS),
            Just(u32::MAX),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// Soundness and tightness of (I3) across the FULL `u128` domain:
        /// - Any `c_bribe <= c_bribe_max` (when `P > 0` and fixed cost fits) MUST satisfy
        ///   strict `(I1)`, `(I2)`, and `<= policy_fee_ceiling_base`.
        /// - Any `c_bribe > c_bribe_max` MUST violate at least one of `(I1)`, `(I2)`, or
        ///   `policy_fee_ceiling_base` (or overflow `u128`).
        #[test]
        fn prop_i3_ceiling_is_sound_and_tight_u128(
            v_pre in edge_u128(),
            v_post in edge_u128(),
            c_fixed in edge_u128(),
            p_mat in valid_bps_u16(),
            p_incl in valid_bps_u16(),
            m_tier in valid_m_tier(),
            max_cost_bps in valid_bps_u16(),
            allow_cat in any::<bool>(),
            cat_bps in valid_bps_u16(),
            fee_cap in edge_u128(),
        ) {
            let inputs = ProtectionCostInputsU128 {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post,
                c_slippage_base: c_fixed,
                c_exec_gas_base: 0,
                c_l1_da_base: 0,
                c_operator_base: 0,
                c_bribe_base: 0,
                c_reentry_buf_base: 0,
                p_material_bps: p_mat,
                p_incl_bps: p_incl,
                m_tier_bps: m_tier,
                max_exit_cost_bps: max_cost_bps,
                allow_catastrophic_override: allow_cat,
                catastrophic_loss_bps: cat_bps,
                policy_fee_ceiling_base: fee_cap,
            };

            let c_bribe_max = max_bribe_ceiling_i3_u128(&inputs).unwrap();
            prop_assert!(c_bribe_max <= fee_cap, "C_bribe_max must respect policy_fee_ceiling");

            // Parity with U256Limbs.
            let u256_inputs = lift_inputs(&inputs);
            prop_assert_eq!(
                max_bribe_ceiling_i3(&u256_inputs),
                Ok(u256_limbs_from_u128(c_bribe_max)),
                "u128 and U256Limbs C_bribe_max must match"
            );

            let delta_loss = v_pre.saturating_sub(v_post);
            // If c_bribe_max > 0, then (c_fixed + c_bribe_max) MUST satisfy both (I1) and (I2)!
            if c_bribe_max > 0 {
                let c_total = c_fixed.checked_add(c_bribe_max);
                prop_assert!(c_total.is_some(), "positive C_bribe_max must not overflow c_fixed + c_bribe");
                let c_total = c_total.unwrap();
                prop_assert_eq!(
                    meets_economic_margin_i1_u128(delta_loss, c_total, p_mat, p_incl, m_tier),
                    Ok(true),
                    "C_fixed + C_bribe_max must satisfy strict (I1)"
                );
                let cat_cfg = if allow_cat {
                    CatastrophicOverride::Enabled {
                        min_loss_bps: cat_bps,
                    }
                } else {
                    CatastrophicOverride::Disabled
                };
                prop_assert_eq!(
                    meets_cost_ceiling_i2_u128(v_pre, delta_loss, c_total, max_cost_bps, cat_cfg),
                    Ok(true),
                    "C_fixed + C_bribe_max must satisfy (I2)"
                );
                let mut at_max = inputs;
                at_max.c_bribe_base = c_bribe_max;
                prop_assert!(
                    matches!(evaluate_protection_trigger_u128(&at_max), Ok(ProtectionDecisionU128::Fire { .. })),
                    "evaluate_protection_trigger must FIRE at c_bribe == c_bribe_max > 0"
                );
            }

            // Tightness: at c_bribe_max + 1, trigger MUST NOT fire (suppress or overflow).
            if let Some(over_bribe) = c_bribe_max.checked_add(1) {
                let mut over = inputs;
                over.c_bribe_base = over_bribe;
                match evaluate_protection_trigger_u128(&over) {
                    Ok(ProtectionDecisionU128::Fire { .. }) => {
                        prop_assert!(false, "c_bribe_max + 1 must NEVER fire");
                    }
                    Ok(ProtectionDecisionU128::SuppressAlertOnly { .. })
                    | Err(KernelMathError::Overflow) => {}
                    Err(other) => {
                        prop_assert!(false, "unexpected error at c_bribe_max + 1: {:?}", other);
                    }
                }
            }
        }

        /// Monotonicity of (I1), (I2), and (I3):
        /// - Increasing `delta_loss`, `p_material`, or `p_incl` can only make (I1) easier and
        ///   `C_bribe_max` weakly larger.
        /// - Increasing `c_total` or `m_tier` can only make (I1) harder and `C_bribe_max` weakly
        ///   smaller.
        #[test]
        fn prop_monotonicity_u128(
            v_pre in edge_u128(),
            d1 in edge_u128(),
            d2 in edge_u128(),
            c1 in edge_u128(),
            c2 in edge_u128(),
            p1 in valid_bps_u16(),
            p2 in valid_bps_u16(),
            q1 in valid_bps_u16(),
            q2 in valid_bps_u16(),
            m1 in valid_m_tier(),
            m2 in valid_m_tier(),
            max_cost_bps in valid_bps_u16(),
        ) {
            let (d_lo, d_hi) = if d1 <= d2 { (d1, d2) } else { (d2, d1) };
            let (c_lo, c_hi) = if c1 <= c2 { (c1, c2) } else { (c2, c1) };
            let (p_lo, p_hi) = if p1 <= p2 { (p1, p2) } else { (p2, p1) };
            let (q_lo, q_hi) = if q1 <= q2 { (q1, q2) } else { (q2, q1) };
            let (m_lo, m_hi) = if m1 <= m2 { (m1, m2) } else { (m2, m1) };

            // (I1) monotone up in (delta_loss, p_mat, p_incl) and monotone down in (c_total, m_tier).
            if meets_economic_margin_i1_u128(d_lo, c_hi, p_lo, q_lo, m_hi).unwrap() {
                prop_assert!(
                    meets_economic_margin_i1_u128(d_hi, c_lo, p_hi, q_hi, m_lo).unwrap(),
                    "(I1) must be monotone in benefit up / cost & hurdle down"
                );
            }

            // (I2) monotone down in c_total (for fixed v_pre and delta_loss).
            let cat_2500 = CatastrophicOverride::Enabled { min_loss_bps: 2_500 };
            if meets_cost_ceiling_i2_u128(v_pre, d_lo, c_hi, max_cost_bps, cat_2500).unwrap() {
                prop_assert!(
                    meets_cost_ceiling_i2_u128(v_pre, d_hi, c_lo, max_cost_bps, cat_2500).unwrap(),
                    "(I2) must be monotone in cost down / delta_loss up"
                );
            }

            // Expected loss saved monotone in (delta_loss, p_mat, p_incl).
            let els_lo = expected_loss_saved_floor_u128(d_lo, p_lo, q_lo).unwrap();
            let els_hi = expected_loss_saved_floor_u128(d_hi, p_hi, q_hi).unwrap();
            prop_assert!(els_lo <= els_hi, "ELS must be monotone");

            // (I3) C_bribe_max monotone in (p_incl up, m_tier down, c_fixed down).
            let v_post_lo = v_pre.saturating_sub(d_lo);
            let v_post_hi = v_pre.saturating_sub(d_hi);
            let worse = ProtectionCostInputsU128 {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post_lo,
                c_slippage_base: c_hi,
                c_exec_gas_base: 0,
                c_l1_da_base: 0,
                c_operator_base: 0,
                c_bribe_base: 0,
                c_reentry_buf_base: 0,
                p_material_bps: p_lo,
                p_incl_bps: q_lo,
                m_tier_bps: m_hi,
                max_exit_cost_bps: max_cost_bps,
                allow_catastrophic_override: true,
                catastrophic_loss_bps: 2_500,
                policy_fee_ceiling_base: u128::MAX,
            };
            let better = ProtectionCostInputsU128 {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post_hi,
                c_slippage_base: c_lo,
                c_exec_gas_base: 0,
                c_l1_da_base: 0,
                c_operator_base: 0,
                c_bribe_base: 0,
                c_reentry_buf_base: 0,
                p_material_bps: p_hi,
                p_incl_bps: q_hi,
                m_tier_bps: m_lo,
                max_exit_cost_bps: max_cost_bps,
                allow_catastrophic_override: true,
                catastrophic_loss_bps: 2_500,
                policy_fee_ceiling_base: u128::MAX,
            };
            prop_assert!(
                max_bribe_ceiling_i3_u128(&worse).unwrap() <= max_bribe_ceiling_i3_u128(&better).unwrap(),
                "C_bribe_max must be monotone"
            );
        }

        /// Bid-tier selector soundness & optimality across arbitrary candidate lists:
        /// - Any selected tier MUST satisfy `(I1)`, `(I2)`, `(I3)`, and `c_bribe <= fee_cap`.
        /// - No feasible candidate tier has a strictly smaller `c_bribe_base`.
        /// - If `None` is returned, NO candidate tier fires.
        #[test]
        fn prop_bid_tier_selector_is_sound_and_optimal_u128(
            v_pre in edge_u128(),
            v_post in edge_u128(),
            c_fixed in edge_u128(),
            p_mat in valid_bps_u16(),
            m_tier in valid_m_tier(),
            max_cost_bps in valid_bps_u16(),
            allow_cat in any::<bool>(),
            cat_bps in valid_bps_u16(),
            fee_cap in edge_u128(),
            tiers in prop_vec((edge_u128(), valid_bps_u16()), 0..=8),
        ) {
            let base = ProtectionCostInputsU128 {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post,
                c_slippage_base: c_fixed,
                c_exec_gas_base: 0,
                c_l1_da_base: 0,
                c_operator_base: 0,
                c_bribe_base: 0,
                c_reentry_buf_base: 0,
                p_material_bps: p_mat,
                p_incl_bps: 0,
                m_tier_bps: m_tier,
                max_exit_cost_bps: max_cost_bps,
                allow_catastrophic_override: allow_cat,
                catastrophic_loss_bps: cat_bps,
                policy_fee_ceiling_base: fee_cap,
            };
            let candidates: std::vec::Vec<BidTierCandidateU128> = tiers
                .iter()
                .map(|&(c_bribe_base, p_incl_bps)| BidTierCandidateU128 {
                    c_bribe_base,
                    p_incl_bps,
                })
                .collect();

            let selected = select_optimal_bid_tier_u128(&base, &candidates).unwrap();
            let delta_loss = v_pre.saturating_sub(v_post);

            if let Some(sel) = selected {
                let tier = candidates.get(sel.tier_index).unwrap();
                prop_assert_eq!(sel.c_bribe_base, tier.c_bribe_base, "selected bribe matches tier");
                prop_assert!(sel.c_bribe_base <= sel.c_bribe_max_base, "selected bribe <= C_bribe_max");
                prop_assert!(sel.c_bribe_base <= fee_cap, "selected bribe <= policy_fee_ceiling");
                prop_assert_eq!(
                    meets_economic_margin_i1_u128(delta_loss, sel.c_total_base, p_mat, tier.p_incl_bps, m_tier),
                    Ok(true),
                    "selected tier MUST satisfy strict (I1)"
                );
                let cat_cfg = if allow_cat {
                    CatastrophicOverride::Enabled {
                        min_loss_bps: cat_bps,
                    }
                } else {
                    CatastrophicOverride::Disabled
                };
                prop_assert_eq!(
                    meets_cost_ceiling_i2_u128(v_pre, delta_loss, sel.c_total_base, max_cost_bps, cat_cfg),
                    Ok(true),
                    "selected tier MUST satisfy (I2)"
                );
            }

            for (idx, tier) in candidates.iter().enumerate() {
                if c_fixed.checked_add(tier.c_bribe_base).is_none() {
                    continue;
                }
                let mut cand = base;
                cand.c_bribe_base = tier.c_bribe_base;
                cand.p_incl_bps = tier.p_incl_bps;
                if matches!(
                    evaluate_protection_trigger_u128(&cand),
                    Ok(ProtectionDecisionU128::Fire { .. })
                ) {
                    let sel = selected.expect("feasible tier must be selected");
                    prop_assert!(
                        sel.c_bribe_base < tier.c_bribe_base
                            || (sel.c_bribe_base == tier.c_bribe_base
                                && (candidates.get(sel.tier_index).unwrap().p_incl_bps > tier.p_incl_bps
                                    || (candidates.get(sel.tier_index).unwrap().p_incl_bps == tier.p_incl_bps
                                        && sel.tier_index <= idx))),
                        "selected tier must be minimum-cost optimal"
                    );
                }
            }
        }

        /// Full 256-bit `U256Limbs` no-overflow and invariant soundness across `[0; 4]..=[u64::MAX; 4]`.
        #[test]
        fn prop_u256_full_range_no_overflow_and_soundness(
            v_pre in edge_u256(),
            v_post in edge_u256(),
            c_fixed in edge_u256(),
            c_bribe in edge_u256(),
            p_mat in valid_bps_u16(),
            p_incl in valid_bps_u16(),
            m_tier in valid_m_tier(),
            max_cost_bps in valid_bps_u16(),
            allow_cat in any::<bool>(),
            cat_bps in valid_bps_u16(),
            fee_cap in edge_u256(),
        ) {
            let inputs = ProtectionCostInputs {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post,
                c_slippage_base: c_fixed,
                c_exec_gas_base: [0; 4],
                c_l1_da_base: [0; 4],
                c_operator_base: [0; 4],
                c_bribe_base: c_bribe,
                c_reentry_buf_base: [0; 4],
                p_material_bps: p_mat,
                p_incl_bps: p_incl,
                m_tier_bps: m_tier,
                max_exit_cost_bps: max_cost_bps,
                allow_catastrophic_override: allow_cat,
                catastrophic_loss_bps: cat_bps,
                policy_fee_ceiling_base: fee_cap,
            };

            let c_bribe_max = max_bribe_ceiling_i3(&inputs).unwrap();
            prop_assert!(
                !matches!(u256_cmp(c_bribe_max, fee_cap), core::cmp::Ordering::Greater),
                "U256 C_bribe_max <= policy_fee_ceiling"
            );

            let cat_cfg = if allow_cat {
                CatastrophicOverride::Enabled {
                    min_loss_bps: cat_bps,
                }
            } else {
                CatastrophicOverride::Disabled
            };
            let delta_loss = u256_sat_sub(v_pre, v_post);
            if c_bribe_max != [0; 4] {
                let c_total = u256_checked_add(c_fixed, c_bribe_max).unwrap();
                prop_assert_eq!(
                    meets_economic_margin_i1(delta_loss, c_total, p_mat, p_incl, m_tier),
                    Ok(true),
                    "U256 C_fixed + C_bribe_max satisfies strict (I1)"
                );
                prop_assert_eq!(
                    meets_cost_ceiling_i2(v_pre, delta_loss, c_total, max_cost_bps, cat_cfg),
                    Ok(true),
                    "U256 C_fixed + C_bribe_max satisfies (I2)"
                );
            }

            let decision = evaluate_protection_trigger(&inputs);
            if u256_checked_add(c_fixed, c_bribe).is_none() {
                prop_assert_eq!(decision, Err(KernelMathError::Overflow), "overflowing U256 total cost");
            } else {
                let dec = decision.unwrap();
                if let ProtectionDecision::Fire {
                    delta_loss_base,
                    c_total_base,
                    c_bribe_max_base,
                    ..
                } = dec
                {
                    prop_assert_eq!(delta_loss_base, delta_loss, "delta_loss matches");
                    prop_assert_eq!(c_bribe_max_base, c_bribe_max, "c_bribe_max matches");
                    prop_assert_eq!(
                        meets_economic_margin_i1(delta_loss_base, c_total_base, p_mat, p_incl, m_tier),
                        Ok(true),
                        "Fire implies strict (I1)"
                    );
                    prop_assert_eq!(
                        meets_cost_ceiling_i2(v_pre, delta_loss_base, c_total_base, max_cost_bps, cat_cfg),
                        Ok(true),
                        "Fire implies (I2)"
                    );
                    prop_assert!(
                        !matches!(u256_cmp(c_bribe, c_bribe_max_base), core::cmp::Ordering::Greater),
                        "Fire implies c_bribe <= C_bribe_max"
                    );
                }
            }

            // Griefing budget check never panics/overflows across full U256 range.
            let grief = griefing_budget_exceeded(v_pre, c_fixed, c_bribe, max_cost_bps).unwrap();
            let (_, carried) = u256_add_carry(c_fixed, c_bribe);
            if carried {
                prop_assert!(grief, "overflowing U256 24h spend must exceed budget");
            }
        }

        /// Conservative rounding duality: `wei_to_base_units_ceil(base_units_to_wei_floor(b)) <= b`.
        #[test]
        fn prop_wei_base_rounding_duality_u128(
            budget in edge_u128(),
            price in 1u128..=1_000_000_000_000u128,
            unit in 1u128..=1_000_000_000_000_000_000u128,
        ) {
            if let Ok(wei) = base_units_to_wei_floor_u128(budget, price, unit) {
                let back = wei_to_base_units_ceil_u128(wei, price, unit).unwrap();
                prop_assert!(
                    back <= budget,
                    "round-trip ceil(floor(budget)) must never exceed budget"
                );
            }
        }

        /// Full-range U256 bid-tier selector parity with per-candidate `evaluate_protection_trigger`
        /// AND exact parity with `select_optimal_bid_tier_u128` on the u128 subdomain.
        #[test]
        fn prop_u256_bid_tier_selector_matches_direct_evaluation(
            v_pre in edge_u256(),
            v_post in edge_u256(),
            c_fixed in edge_u256(),
            p_mat in valid_bps_u16(),
            m_tier in valid_m_tier(),
            max_cost_bps in valid_bps_u16(),
            allow_cat in any::<bool>(),
            cat_bps in valid_bps_u16(),
            fee_cap in edge_u256(),
            tiers in prop_vec((edge_u256(), valid_bps_u16()), 0..=8),
        ) {
            let base = ProtectionCostInputs {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post,
                c_slippage_base: c_fixed,
                c_exec_gas_base: [0; 4],
                c_l1_da_base: [0; 4],
                c_operator_base: [0; 4],
                c_bribe_base: [0; 4],
                c_reentry_buf_base: [0; 4],
                p_material_bps: p_mat,
                p_incl_bps: 0,
                m_tier_bps: m_tier,
                max_exit_cost_bps: max_cost_bps,
                allow_catastrophic_override: allow_cat,
                catastrophic_loss_bps: cat_bps,
                policy_fee_ceiling_base: fee_cap,
            };
            let candidates: std::vec::Vec<BidTierCandidate> = tiers
                .iter()
                .map(|&(c_bribe_base, p_incl_bps)| BidTierCandidate {
                    c_bribe_base,
                    p_incl_bps,
                })
                .collect();

            let actual = select_optimal_bid_tier(&base, &candidates).unwrap();

            // Reference: evaluate each candidate independently via `evaluate_protection_trigger`.
            let mut expected: Option<SelectedBidTier> = None;
            let mut expected_p_incl: u16 = 0;
            for (idx, &tier) in candidates.iter().enumerate() {
                if u256_checked_add(c_fixed, tier.c_bribe_base).is_none() {
                    continue;
                }
                let mut cand = base;
                cand.c_bribe_base = tier.c_bribe_base;
                cand.p_incl_bps = tier.p_incl_bps;
                if let ProtectionDecision::Fire {
                    c_total_base,
                    c_bribe_max_base,
                    used_catastrophic_override,
                    ..
                } = evaluate_protection_trigger(&cand).unwrap()
                {
                    let next_sel = SelectedBidTier {
                        tier_index: idx,
                        c_bribe_base: tier.c_bribe_base,
                        c_total_base,
                        c_bribe_max_base,
                        used_catastrophic_override,
                    };
                    let take = expected.is_none_or(|prev| {
                        match u256_cmp(tier.c_bribe_base, prev.c_bribe_base) {
                            core::cmp::Ordering::Less => true,
                            core::cmp::Ordering::Equal => tier.p_incl_bps > expected_p_incl,
                            core::cmp::Ordering::Greater => false,
                        }
                    });
                    if take {
                        expected = Some(next_sel);
                        expected_p_incl = tier.p_incl_bps;
                    }
                }
            }

            prop_assert_eq!(
                actual,
                expected,
                "precomputed U256 bid-tier selector must match direct per-tier evaluation bit-for-bit"
            );
        }
    }

    fn eager_trigger_oracle(
        inputs: &ProtectionCostInputs,
    ) -> Result<ProtectionDecision, KernelMathError> {
        use super::{U256_ZERO, checked_sum_fixed_costs_u256, u256_is_zero};

        let c_fixed = checked_sum_fixed_costs_u256(inputs)?;
        let c_total =
            u256_checked_add(c_fixed, inputs.c_bribe_base).ok_or(KernelMathError::Overflow)?;
        let delta_loss = u256_sat_sub(inputs.v_pre_base, inputs.v_post_unprotected_base);
        if u256_is_zero(delta_loss) {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: U256_ZERO,
                c_total_base: c_total,
                reason: SuppressReason::ZeroAvoidableLoss,
            });
        }
        if !meets_economic_margin_i1(
            delta_loss,
            c_total,
            inputs.p_material_bps,
            inputs.p_incl_bps,
            inputs.m_tier_bps,
        )? {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: delta_loss,
                c_total_base: c_total,
                reason: SuppressReason::EconomicMarginBelowHurdle,
            });
        }
        let std_ok = meets_cost_ceiling_i2(
            inputs.v_pre_base,
            delta_loss,
            c_total,
            inputs.max_exit_cost_bps,
            CatastrophicOverride::Disabled,
        )?;
        let cat_override = if inputs.allow_catastrophic_override {
            CatastrophicOverride::Enabled {
                min_loss_bps: inputs.catastrophic_loss_bps,
            }
        } else {
            CatastrophicOverride::Disabled
        };
        if !meets_cost_ceiling_i2(
            inputs.v_pre_base,
            delta_loss,
            c_total,
            inputs.max_exit_cost_bps,
            cat_override,
        )? {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: delta_loss,
                c_total_base: c_total,
                reason: SuppressReason::CostExceedsHardCeiling,
            });
        }
        let c_bribe_max = max_bribe_ceiling_i3(inputs)?;
        if matches!(
            u256_cmp(inputs.c_bribe_base, c_bribe_max),
            core::cmp::Ordering::Greater
        ) {
            return Ok(ProtectionDecision::SuppressAlertOnly {
                delta_loss_base: delta_loss,
                c_total_base: c_total,
                reason: SuppressReason::BribeExceedsOptimalCeiling,
            });
        }
        Ok(ProtectionDecision::Fire {
            delta_loss_base: delta_loss,
            c_total_base: c_total,
            c_bribe_max_base: c_bribe_max,
            used_catastrophic_override: !std_ok,
        })
    }

    #[test]
    fn deferred_division_trigger_matches_eager_i1_i2_i3_oracle_across_all_paths() {
        use super::{U256_ONE, U256_ZERO};

        let mut s: u64 = 0xfeed_face_cafe_beef;
        let mut next = || -> u64 {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            s
        };
        let mut seen_reasons = [false; 4];
        let mut seen_fire_std = false;
        let mut seen_fire_cat = false;
        let mut seen_fire_eq_cap = false;

        for i in 0..2_000u32 {
            let v_pre = if i.is_multiple_of(4) {
                [next(), next(), next(), next() >> 4]
            } else {
                [next() | 0x0010_0000, 0, 0, 0]
            };
            let v_post = match i.checked_rem(7).unwrap_or(0) {
                0 => v_pre,
                1 => U256_ZERO,
                _ => [v_pre[0] >> 2, v_pre[1] >> 2, v_pre[2] >> 2, v_pre[3] >> 2],
            };
            let c_gas = [v_pre[0] >> 8, v_pre[1] >> 8, v_pre[2] >> 8, v_pre[3] >> 8];
            let c_bribe = if i.checked_rem(9).unwrap_or(0) == 0 {
                [v_pre[0] >> 10, v_pre[1] >> 10, 0, 0]
            } else {
                [next() & 0xffff, 0, 0, 0]
            };
            let policy_cap = match i.checked_rem(5).unwrap_or(0) {
                0 => c_bribe,
                1 => u256_sat_sub(c_bribe, U256_ONE),
                _ => [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
            };
            let inputs = ProtectionCostInputs {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_post,
                p_material_bps: u16::try_from(next() & 0x3fff).unwrap_or(10_000).min(10_000),
                p_incl_bps: u16::try_from(next() & 0x3fff).unwrap_or(10_000).min(10_000),
                m_tier_bps: 10_000u32.wrapping_add(u32::try_from(next() & 0x7fff).unwrap_or(0)),
                c_exec_gas_base: c_gas,
                c_l1_da_base: U256_ZERO,
                c_slippage_base: U256_ZERO,
                c_operator_base: U256_ZERO,
                c_reentry_buf_base: U256_ZERO,
                c_bribe_base: c_bribe,
                max_exit_cost_bps: u16::try_from(next() & 0x07ff).unwrap_or(500).min(10_000),
                allow_catastrophic_override: i.is_multiple_of(2),
                catastrophic_loss_bps: u16::try_from(next() & 0x0fff).unwrap_or(2_500).min(10_000),
                policy_fee_ceiling_base: policy_cap,
            };
            let actual = evaluate_protection_trigger(&inputs);
            let expected = eager_trigger_oracle(&inputs);
            assert_eq!(actual, expected, "mismatch on iter {i}: {inputs:?}");
            if let Ok(dec) = actual {
                match dec {
                    ProtectionDecision::SuppressAlertOnly { reason, .. } => match reason {
                        SuppressReason::ZeroAvoidableLoss => seen_reasons[0] = true,
                        SuppressReason::EconomicMarginBelowHurdle => seen_reasons[1] = true,
                        SuppressReason::CostExceedsHardCeiling => seen_reasons[2] = true,
                        SuppressReason::BribeExceedsOptimalCeiling => seen_reasons[3] = true,
                        SuppressReason::GriefingBudgetExhausted
                        | SuppressReason::HighOnnxUncertainty => {}
                    },
                    ProtectionDecision::Fire {
                        used_catastrophic_override,
                        ..
                    } => {
                        if used_catastrophic_override {
                            seen_fire_cat = true;
                        } else {
                            seen_fire_std = true;
                        }
                        if c_bribe == policy_cap {
                            seen_fire_eq_cap = true;
                        }
                    }
                }
            }
        }
        assert!(
            seen_reasons.iter().all(|&x| x),
            "missed suppress reason: {seen_reasons:?}"
        );
        assert!(seen_fire_std && seen_fire_cat && seen_fire_eq_cap);
    }

    #[test]
    fn hensel_divisors_and_wei_conversion_boundary_parity() {
        use super::{
            WEI_PER_ETH_U64, compute_c_max_i1_u128, div_u111_by_u32_fast, div_u320_by_1e18,
            div_u320_by_bps, div_u320_by_bps_sq,
        };
        use crate::fixed_point::{Rounding, checked_mul_div_u256};

        // 1. div_u111_by_u32_fast & compute_c_max_i1_u128 exactness across canonical + arbitrary tiers
        let max_u111 = (1u128 << 111) - 1;
        for d in [
            10_000u32, 10_001, 11_500, 12_500, 15_000, 17_333, 30_000, 65_535, 100_000,
        ] {
            for val in [
                0u128,
                1,
                u128::from(d) - 1,
                u128::from(d),
                u128::from(d) + 1,
                u128::from(u64::MAX),
                u128::from(u64::MAX) + 1,
                (1u128 << 96) + 987_654_321,
                max_u111 - 1,
                max_u111,
            ] {
                assert_eq!(div_u111_by_u32_fast(val, u64::from(d)), val / u128::from(d));
            }
            let m_scaled = u128::from(d) * 10_000;
            for lhs in [
                0u128,
                1,
                m_scaled,
                m_scaled + 1,
                ((1u128 << 97) - 1) * 100_000_000,
            ] {
                let expected = if lhs == 0 { 0 } else { (lhs - 1) / m_scaled };
                assert_eq!(compute_c_max_i1_u128(lhs, d), expected);
            }
        }

        // 2. Hensel 320-bit divisors (10^4, 10^8, 10^18) at extreme 256-bit boundaries
        let max_u256: U256Limbs = [u64::MAX; 4];
        for k in [0u64, 1, 9_999, 10_000] {
            let (q, rem) = div_u320_by_bps(super::u256_mul_u64_wide(max_u256, k));
            assert_eq!(
                Ok(q),
                checked_mul_div_u256(max_u256, [k, 0, 0, 0], [10_000, 0, 0, 0], Rounding::Down)
            );
            assert!(rem < 10_000);
        }
        for k in [0u64, 1, 99_999_999, 100_000_000] {
            let (q, rem) = div_u320_by_bps_sq(super::u256_mul_u64_wide(max_u256, k));
            assert_eq!(
                Ok(q),
                checked_mul_div_u256(
                    max_u256,
                    [k, 0, 0, 0],
                    [100_000_000, 0, 0, 0],
                    Rounding::Down,
                )
            );
            assert!(rem < 100_000_000);
        }
        let (q_max, rem_max) =
            div_u320_by_1e18([u64::MAX, u64::MAX, u64::MAX, u64::MAX, WEI_PER_ETH_U64 - 1]);
        assert_eq!(q_max, max_u256);
        assert_eq!(rem_max, WEI_PER_ETH_U64 - 1);
    }

    #[test]
    fn wei_conversion_and_reentry_boundary_parity() {
        use super::{WEI_PER_ETH_U64, reentry_buffer_ceil_u256_slow};
        use crate::fixed_point::{Rounding, checked_mul_div_u256};

        // wei_to_base_units_ceil across all 4 internal fast branches + overflow boundaries
        let wei_eth: U256Limbs = [WEI_PER_ETH_U64, 0, 0, 0];
        let cases = [
            ([123_456, 0, 0, 0], [3_000_000_000, 0, 0, 0], wei_eth),
            (
                [u64::MAX, u64::MAX, u64::MAX, 1],
                [WEI_PER_ETH_U64 - 1, 0, 0, 0],
                wei_eth,
            ),
            (
                [WEI_PER_ETH_U64 - 1, 0, 0, 0],
                [u64::MAX, u64::MAX, u64::MAX, 1],
                wei_eth,
            ),
            ([u64::MAX, 50_000, 0, 0], [u64::MAX, 90_000, 0, 0], wei_eth),
            (
                [u64::MAX, u64::MAX, 0, 0],
                [u64::MAX, u64::MAX, 0, 0],
                wei_eth,
            ),
            (
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [WEI_PER_ETH_U64, 0, 0, 0],
                wei_eth,
            ),
            (
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [WEI_PER_ETH_U64 + 1, 0, 0, 0],
                wei_eth,
            ),
        ];
        for (fee, price, denom) in cases {
            assert_eq!(
                wei_to_base_units_ceil(fee, price, denom),
                checked_mul_div_u256(fee, price, denom, Rounding::Up)
            );
        }

        // 4. reentry_buffer_ceil double carry (c1 + c2 == 2 into limb 2) & limb1 boundary
        for hi in [(1u64 << 50) - 1, 1u64 << 50] {
            let exit_v = [u64::MAX, hi, 0, 0];
            let gas = [u64::MAX, u64::MAX, 0, 0];
            let forgone = [u64::MAX, u64::MAX, 0, 0];
            assert_eq!(
                reentry_buffer_ceil(exit_v, 9_999, gas, forgone),
                reentry_buffer_ceil_u256_slow(exit_v, 9_999, gas, forgone)
            );
        }
    }

    #[test]
    fn fast_u128_vs_u256_slow_boundary_exact_parity() {
        use super::{
            FAST_U128_HI_LIMIT, FAST_U128_MAX_M_TIER_BPS, evaluate_protection_trigger_u256_slow,
            max_bribe_ceiling_i3_u256_slow, select_optimal_bid_tier_u256_slow,
        };

        for v_hi in [FAST_U128_HI_LIMIT - 1, FAST_U128_HI_LIMIT] {
            for m_tier in [
                10_000u32,
                11_500,
                12_500,
                15_000,
                30_000,
                FAST_U128_MAX_M_TIER_BPS,
                FAST_U128_MAX_M_TIER_BPS + 1,
            ] {
                for allow_cat in [false, true] {
                    for pol_hi in [0u64, v_hi >> 6, v_hi >> 2] {
                        let inputs = ProtectionCostInputs {
                            v_pre_base: [u64::MAX, v_hi, 0, 0],
                            v_post_unprotected_base: [0, v_hi / 2, 0, 0],
                            c_slippage_base: [123, v_hi >> 9, 0, 0],
                            c_exec_gas_base: [456, 0, 0, 0],
                            c_l1_da_base: [789, 0, 0, 0],
                            c_operator_base: [111, 0, 0, 0],
                            c_reentry_buf_base: [222, v_hi >> 10, 0, 0],
                            c_bribe_base: [333, v_hi >> 10, 0, 0],
                            p_material_bps: 9_100,
                            p_incl_bps: 8_700,
                            m_tier_bps: m_tier,
                            max_exit_cost_bps: 200,
                            allow_catastrophic_override: allow_cat,
                            catastrophic_loss_bps: 2_500,
                            policy_fee_ceiling_base: [999, pol_hi, 0, 0],
                        };
                        assert_eq!(
                            max_bribe_ceiling_i3(&inputs),
                            max_bribe_ceiling_i3_u256_slow(&inputs)
                        );
                        assert_eq!(
                            evaluate_protection_trigger(&inputs),
                            evaluate_protection_trigger_u256_slow(&inputs)
                        );
                        let tiers = [
                            BidTierCandidate {
                                c_bribe_base: [333, v_hi >> 10, 0, 0],
                                p_incl_bps: 7_500,
                            },
                            BidTierCandidate {
                                c_bribe_base: [333, v_hi >> 10, 0, 0],
                                p_incl_bps: 9_200,
                            },
                            BidTierCandidate {
                                c_bribe_base: [1, 0, 1, 0],
                                p_incl_bps: 10_000,
                            },
                            BidTierCandidate {
                                c_bribe_base: [10, v_hi >> 11, 0, 0],
                                p_incl_bps: 8_000,
                            },
                        ];
                        assert_eq!(
                            select_optimal_bid_tier(&inputs, &tiers),
                            select_optimal_bid_tier_u256_slow(&inputs, &tiers)
                        );
                    }
                }
            }
        }
    }
}
