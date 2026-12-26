//! Kernel E — Exact Zero-Float Protection Cost-Optimization Math (`SPEC-14 §3.3`, `SENT-002`).
//!
//! Mirrors `crates/hpm-kernel/src/protection_math.rs` (`u128` verified core) with exact
//! algorithmic body parity, complete `creusot-contracts 0.8.0` Pearlite contracts (`#[ensures]`,
//! `#[invariant]`, `#[variant]`, `#[logic(open)]`) and ZERO `#[trusted]` escapes.

use creusot_contracts::prelude::*;

use crate::kernel_a_fixed_point_guards::{
    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u128, mul_u128_wide,
};

/// Basis-points squared denominator (`10_000 * 10_000 = 100_000_000`).
pub const BPS_SQUARED_DENOMINATOR: u128 = 100_000_000;

/// Default safety multiplier (`3.00x`) for Tier-0 unconfirmed Ethereum L1 mempool transactions.
pub const TIER0_DEFAULT_SAFETY_MULT_BPS: u32 = 30_000;

/// Default safety multiplier (`1.50x`) for Tier-1 append-only sequencer preconfirmations.
pub const TIER1_DEFAULT_SAFETY_MULT_BPS: u32 = 15_000;

/// Default safety multiplier (`1.15x`) for Tier-2 canonical sealed blocks.
pub const TIER2_DEFAULT_SAFETY_MULT_BPS: u32 = 11_500;

/// Confirmation confidence tier governing anti-bait safety multiplier `M_tier_bps` (`SPEC-14 §3.5`).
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

/// Deterministic suppression cause returned when a protection trigger degrades to `AlertOnly`.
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
    /// Re-entry slippage, re-entry gas, and forgone yield buffer rounded [`Rounding::Up`].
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
    /// Minimum avoidable loss (in bps of `v_pre_base`) required to activate catastrophic override.
    pub catastrophic_loss_bps: u16,
    /// Policy-level absolute priority-fee/bribe cap in `base_currency` smallest integer units.
    pub policy_fee_ceiling_base: u128,
}

/// Deterministic decision returned by [`evaluate_protection_trigger_u128`] (`SPEC-14 §5.3`).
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

// ============================================================================
// Pearlite Logical Specifications
// ============================================================================

/// Unbounded mathematical sum of the 5 non-bribe fixed exit-cost components.
#[logic(open)]
pub fn fixed_cost_sum(inputs: ProtectionCostInputsU128) -> Int {
    pearlite! {
        inputs.c_slippage_base@
            + inputs.c_exec_gas_base@
            + inputs.c_l1_da_base@
            + inputs.c_operator_base@
            + inputs.c_reentry_buf_base@
    }
}

/// Saturating avoidable loss `max(0, v_pre - v_post)`.
#[logic(open)]
pub fn delta_loss_spec(v_pre: Int, v_post: Int) -> Int {
    pearlite! { if v_pre >= v_post { v_pre - v_post } else { 0 } }
}

/// Exact mathematical `(I1)` strict economic margin inequality (`SPEC-14 §3.3`).
#[logic(open)]
pub fn i1_holds_spec(delta_loss: Int, c_total: Int, p_mat: Int, p_incl: Int, m_tier: Int) -> bool {
    pearlite! {
        delta_loss * p_mat * p_incl * BPS_DENOMINATOR@
            > c_total * m_tier * BPS_DENOMINATOR@ * BPS_DENOMINATOR@
    }
}

/// Exact mathematical standard `(I2)` hard exit-cost ceiling.
#[logic(open)]
pub fn i2_std_spec(v_pre: Int, c_total: Int, max_cost_bps: Int) -> bool {
    pearlite! { c_total * BPS_DENOMINATOR@ <= v_pre * max_cost_bps }
}

/// Exact mathematical catastrophic override activation condition.
#[logic(open)]
pub fn i2_cat_active_spec(v_pre: Int, delta_loss: Int, allow_cat: bool, cat_bps: Int) -> bool {
    pearlite! { allow_cat && delta_loss * BPS_DENOMINATOR@ >= v_pre * cat_bps }
}

/// Exact mathematical `(I2)` acceptance predicate (standard ceiling or bounded catastrophic override).
#[logic(open)]
pub fn i2_holds_spec(
    v_pre: Int,
    delta_loss: Int,
    c_total: Int,
    max_cost_bps: Int,
    allow_cat: bool,
    cat_bps: Int,
) -> bool {
    pearlite! {
        i2_std_spec(v_pre, c_total, max_cost_bps)
            || (i2_cat_active_spec(v_pre, delta_loss, allow_cat, cat_bps) && c_total < delta_loss)
    }
}

/// Valid basis-point bounds across all 4 bps fields of `ProtectionCostInputsU128`.
#[logic(open)]
pub fn inputs_bps_ok(inputs: ProtectionCostInputsU128) -> bool {
    pearlite! {
        inputs.p_material_bps@ <= BPS_DENOMINATOR@
            && inputs.p_incl_bps@ <= BPS_DENOMINATOR@
            && inputs.max_exit_cost_bps@ <= BPS_DENOMINATOR@
            && inputs.catastrophic_loss_bps@ <= BPS_DENOMINATOR@
    }
}

/// Exact mathematical feasibility predicate for a candidate bid tier.
#[logic(open)]
pub fn tier_feasible_spec(base: ProtectionCostInputsU128, tier: BidTierCandidateU128) -> bool {
    pearlite! {
        let dl = delta_loss_spec(base.v_pre_base@, base.v_post_unprotected_base@);
        let cf = fixed_cost_sum(base);
        let ct = cf + tier.c_bribe_base@;
        dl > 0
            && ct <= u128::MAX@
            && tier.c_bribe_base@ <= base.policy_fee_ceiling_base@
            && i1_holds_spec(dl, ct, base.p_material_bps@, tier.p_incl_bps@, base.m_tier_bps@)
            && i2_holds_spec(
                base.v_pre_base@,
                dl,
                ct,
                base.max_exit_cost_bps@,
                base.allow_catastrophic_override,
                base.catastrophic_loss_bps@,
            )
    }
}

// ============================================================================
// Private Mirrored Helpers
// ============================================================================

/// Compares exact 256-bit unsigned `(hi, lo)` pairs: `a > b`.
#[ensures(result == (
    crate::kernel_a_fixed_point_guards::u256_pair_val(a)
        > crate::kernel_a_fixed_point_guards::u256_pair_val(b)
))]
#[inline]
const fn u256_pair_gt(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 > b.1)
}

/// Compares exact 256-bit unsigned `(hi, lo)` pairs: `a <= b`.
#[ensures(result == (
    crate::kernel_a_fixed_point_guards::u256_pair_val(a)
        <= crate::kernel_a_fixed_point_guards::u256_pair_val(b)
))]
#[inline]
const fn u256_pair_le(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 < b.0 || (a.0 == b.0 && a.1 <= b.1)
}

/// Exact sum `a + b` as a 256-bit `(hi, lo)` pair with `hi in {0, 1}`.
#[ensures(crate::kernel_a_fixed_point_guards::u256_pair_val(result) == a@ + b@)]
#[ensures(result.0@ <= 1)]
#[inline]
const fn u128_add_wide(a: u128, b: u128) -> (u128, u128) {
    let (lo, carried) = a.overflowing_add(b);
    let hi: u128 = if carried { 1 } else { 0 };
    (hi, lo)
}

/// Checked sum of the 5 non-bribe fixed exit-cost components in `u128`.
#[ensures(match result {
    Ok(sum) => sum@ == fixed_cost_sum(*inputs),
    Err(KernelMathError::Overflow) => fixed_cost_sum(*inputs) > u128::MAX@,
    Err(_) => false,
})]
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
// Public Mirrored Protection Math API (Kernel E)
// ============================================================================

/// Returns the default anti-bait safety multiplier `M_tier_bps` for `tier` (`SPEC-14 §3.5`).
#[ensures(result@ >= BPS_DENOMINATOR@)]
#[ensures(match tier {
    ConfirmationTier::Tier0UnconfirmedMempool => result == TIER0_DEFAULT_SAFETY_MULT_BPS,
    ConfirmationTier::Tier1SequencerPreconf => result == TIER1_DEFAULT_SAFETY_MULT_BPS,
    ConfirmationTier::Tier2CanonicalBlock => result == TIER2_DEFAULT_SAFETY_MULT_BPS,
})]
#[must_use]
pub const fn default_safety_mult_bps(tier: ConfirmationTier) -> u32 {
    match tier {
        ConfirmationTier::Tier0UnconfirmedMempool => TIER0_DEFAULT_SAFETY_MULT_BPS,
        ConfirmationTier::Tier1SequencerPreconf => TIER1_DEFAULT_SAFETY_MULT_BPS,
        ConfirmationTier::Tier2CanonicalBlock => TIER2_DEFAULT_SAFETY_MULT_BPS,
    }
}

/// Converts a native cost in wei to `base_currency` units rounded [`Rounding::Up`].
#[ensures(match result {
    Ok(q) => crate::kernel_a_fixed_point_guards::mul_div_bounds(
        fee_wei@ * native_price_base@,
        wei_per_native@,
        q@,
        Rounding::Up,
    ),
    Err(KernelMathError::DivisionByZero) => wei_per_native@ == 0,
    Err(KernelMathError::Overflow) =>
        wei_per_native@ > 0 && fee_wei@ * native_price_base@ > u128::MAX@ * wei_per_native@,
    Err(_) => false,
})]
pub fn wei_to_base_units_ceil_u128(
    fee_wei: u128,
    native_price_base: u128,
    wei_per_native: u128,
) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(fee_wei, native_price_base, wei_per_native, Rounding::Up)
}

/// Converts a `base_currency` bribe budget back to native wei rounded [`Rounding::Down`].
#[ensures(match result {
    Ok(q) => crate::kernel_a_fixed_point_guards::mul_div_bounds(
        amount_base@ * wei_per_native@,
        native_price_base@,
        q@,
        Rounding::Down,
    ),
    Err(KernelMathError::DivisionByZero) => native_price_base@ == 0,
    Err(KernelMathError::Overflow) =>
        native_price_base@ > 0
            && amount_base@ * wei_per_native@
                >= crate::kernel_a_fixed_point_guards::pow2_128() * native_price_base@,
    Err(_) => false,
})]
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
#[ensures((p_material_bps@ > BPS_DENOMINATOR@ || p_incl_bps@ > BPS_DENOMINATOR@)
    ==> result == Err(KernelMathError::InvalidBps))]
#[ensures((p_material_bps@ <= BPS_DENOMINATOR@ && p_incl_bps@ <= BPS_DENOMINATOR@) ==> match result {
    Ok(els) =>
        els@ <= delta_loss_base@
        && crate::kernel_a_fixed_point_guards::mul_div_bounds(
            delta_loss_base@ * p_material_bps@ * p_incl_bps@,
            BPS_SQUARED_DENOMINATOR@,
            els@,
            Rounding::Down,
        ),
    Err(_) => false,
})]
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

/// Computes the conservative re-entry cost buffer (`C_reentry_buf`, `SPEC-14 §3.3`).
#[ensures(reentry_slippage_bps@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(reentry_slippage_bps@ <= BPS_DENOMINATOR@ ==> match result {
    Ok(buf) => exists<slip: Int>
        crate::kernel_a_fixed_point_guards::mul_div_bounds(
            exit_value_base@ * reentry_slippage_bps@,
            BPS_DENOMINATOR@,
            slip,
            Rounding::Up,
        )
        && buf@ == slip + reentry_gas_base@ + forgone_yield_base@,
    Err(KernelMathError::Overflow) => exists<slip: Int>
        crate::kernel_a_fixed_point_guards::mul_div_bounds(
            exit_value_base@ * reentry_slippage_bps@,
            BPS_DENOMINATOR@,
            slip,
            Rounding::Up,
        )
        && slip + reentry_gas_base@ + forgone_yield_base@ > u128::MAX@,
    Err(_) => false,
})]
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

/// Evaluates strict `(I1)` economic margin inequality over exact 256-bit cross products.
#[ensures((p_material_bps@ > BPS_DENOMINATOR@ || p_incl_bps@ > BPS_DENOMINATOR@)
    ==> result == Err(KernelMathError::InvalidBps))]
#[ensures((p_material_bps@ <= BPS_DENOMINATOR@ && p_incl_bps@ <= BPS_DENOMINATOR@
    && m_tier_bps@ < BPS_DENOMINATOR@) ==> result == Err(KernelMathError::InvalidInput))]
#[ensures((p_material_bps@ <= BPS_DENOMINATOR@ && p_incl_bps@ <= BPS_DENOMINATOR@
    && m_tier_bps@ >= BPS_DENOMINATOR@) ==> result == Ok(
        i1_holds_spec(delta_loss_base@, c_total_base@, p_material_bps@, p_incl_bps@, m_tier_bps@)
    ))]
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

/// Evaluates `(I2)` hard cost ceiling with its bounded catastrophic override exception.
#[ensures(match catastrophic_override {
    CatastrophicOverride::Disabled =>
        if max_exit_cost_bps@ > BPS_DENOMINATOR@ {
            result == Err(KernelMathError::InvalidBps)
        } else {
            result == Ok(i2_std_spec(v_pre_base@, c_total_base@, max_exit_cost_bps@))
        },
    CatastrophicOverride::Enabled { min_loss_bps } =>
        if max_exit_cost_bps@ > BPS_DENOMINATOR@ || min_loss_bps@ > BPS_DENOMINATOR@ {
            result == Err(KernelMathError::InvalidBps)
        } else {
            result == Ok(i2_holds_spec(
                v_pre_base@,
                delta_loss_base@,
                c_total_base@,
                max_exit_cost_bps@,
                true,
                min_loss_bps@,
            ))
        },
})]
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

/// Computes the `(I3)` joint optimal priority-fee / bribe ceiling `C_bribe_max` (`SPEC-14 §3.3`).
#[ensures(!inputs_bps_ok(*inputs) ==> result == Err(KernelMathError::InvalidBps))]
#[ensures((inputs_bps_ok(*inputs) && inputs.m_tier_bps@ < BPS_DENOMINATOR@)
    ==> result == Err(KernelMathError::InvalidInput))]
#[ensures(match result {
    Ok(bribe_max) =>
        inputs_bps_ok(*inputs)
        && inputs.m_tier_bps@ >= BPS_DENOMINATOR@
        && fixed_cost_sum(*inputs) <= u128::MAX@
        && bribe_max@ <= inputs.policy_fee_ceiling_base@
        && (bribe_max@ > 0 ==> (
            let dl = delta_loss_spec(inputs.v_pre_base@, inputs.v_post_unprotected_base@);
            let ct = fixed_cost_sum(*inputs) + bribe_max@;
            ct <= u128::MAX@
                && i1_holds_spec(
                    dl,
                    ct,
                    inputs.p_material_bps@,
                    inputs.p_incl_bps@,
                    inputs.m_tier_bps@,
                )
                && i2_holds_spec(
                    inputs.v_pre_base@,
                    dl,
                    ct,
                    inputs.max_exit_cost_bps@,
                    inputs.allow_catastrophic_override,
                    inputs.catastrophic_loss_bps@,
                )
        )),
    Err(KernelMathError::InvalidBps) => !inputs_bps_ok(*inputs),
    Err(KernelMathError::InvalidInput) =>
        inputs_bps_ok(*inputs) && inputs.m_tier_bps@ < BPS_DENOMINATOR@,
    Err(KernelMathError::Overflow) =>
        inputs_bps_ok(*inputs)
        && inputs.m_tier_bps@ >= BPS_DENOMINATOR@
        && fixed_cost_sum(*inputs) > u128::MAX@,
    Err(_) => false,
})]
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

/// Evaluates a protection trigger against `(I1)`, `(I2)`, and `(I3)` over `u128` base units.
#[ensures(match result {
    Ok(ProtectionDecisionU128::Fire {
        delta_loss_base,
        c_total_base,
        c_bribe_max_base,
        used_catastrophic_override,
    }) =>
        inputs_bps_ok(*inputs)
        && inputs.m_tier_bps@ >= BPS_DENOMINATOR@
        && delta_loss_base@ == delta_loss_spec(inputs.v_pre_base@, inputs.v_post_unprotected_base@)
        && delta_loss_base@ > 0
        && c_total_base@ == fixed_cost_sum(*inputs) + inputs.c_bribe_base@
        && inputs.c_bribe_base@ <= c_bribe_max_base@
        && c_bribe_max_base@ <= inputs.policy_fee_ceiling_base@
        && i1_holds_spec(
            delta_loss_base@,
            c_total_base@,
            inputs.p_material_bps@,
            inputs.p_incl_bps@,
            inputs.m_tier_bps@,
        )
        && i2_holds_spec(
            inputs.v_pre_base@,
            delta_loss_base@,
            c_total_base@,
            inputs.max_exit_cost_bps@,
            inputs.allow_catastrophic_override,
            inputs.catastrophic_loss_bps@,
        )
        && (used_catastrophic_override == !i2_std_spec(
            inputs.v_pre_base@,
            c_total_base@,
            inputs.max_exit_cost_bps@,
        )),
    Ok(ProtectionDecisionU128::SuppressAlertOnly {
        delta_loss_base,
        c_total_base,
        reason,
    }) =>
        inputs_bps_ok(*inputs)
        && inputs.m_tier_bps@ >= BPS_DENOMINATOR@
        && delta_loss_base@ == delta_loss_spec(inputs.v_pre_base@, inputs.v_post_unprotected_base@)
        && c_total_base@ == fixed_cost_sum(*inputs) + inputs.c_bribe_base@
        && match reason {
            SuppressReason::ZeroAvoidableLoss => delta_loss_base@ == 0,
            SuppressReason::EconomicMarginBelowHurdle =>
                delta_loss_base@ > 0
                && !i1_holds_spec(
                    delta_loss_base@,
                    c_total_base@,
                    inputs.p_material_bps@,
                    inputs.p_incl_bps@,
                    inputs.m_tier_bps@,
                ),
            SuppressReason::CostExceedsHardCeiling =>
                delta_loss_base@ > 0
                && !i2_holds_spec(
                    inputs.v_pre_base@,
                    delta_loss_base@,
                    c_total_base@,
                    inputs.max_exit_cost_bps@,
                    inputs.allow_catastrophic_override,
                    inputs.catastrophic_loss_bps@,
                ),
            SuppressReason::BribeExceedsOptimalCeiling =>
                inputs.c_bribe_base@ > inputs.policy_fee_ceiling_base@,
            SuppressReason::GriefingBudgetExhausted | SuppressReason::HighOnnxUncertainty => false,
        },
    Err(KernelMathError::InvalidBps) => !inputs_bps_ok(*inputs),
    Err(KernelMathError::InvalidInput) =>
        inputs_bps_ok(*inputs) && inputs.m_tier_bps@ < BPS_DENOMINATOR@,
    Err(KernelMathError::Overflow) =>
        inputs_bps_ok(*inputs)
        && inputs.m_tier_bps@ >= BPS_DENOMINATOR@
        && fixed_cost_sum(*inputs) + inputs.c_bribe_base@ > u128::MAX@,
    Err(_) => false,
})]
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
#[ensures(match result {
    Ok(Some(sel)) =>
        sel.tier_index@ < tiers@.len()
        && sel.c_bribe_base == tiers@[sel.tier_index@].c_bribe_base
        && sel.c_bribe_base@ <= sel.c_bribe_max_base@
        && sel.c_bribe_max_base@ <= base_inputs.policy_fee_ceiling_base@
        && tier_feasible_spec(*base_inputs, tiers@[sel.tier_index@])
        && (forall<k: Int> 0 <= k && k < tiers@.len()
            && tier_feasible_spec(*base_inputs, tiers@[k])
            ==> sel.c_bribe_base@ <= tiers@[k].c_bribe_base@),
    Ok(None) =>
        forall<k: Int> 0 <= k && k < tiers@.len()
            ==> !tier_feasible_spec(*base_inputs, tiers@[k]),
    Err(KernelMathError::InvalidBps) =>
        !inputs_bps_ok(*base_inputs)
        || exists<k: Int> 0 <= k && k < tiers@.len() && tiers@[k].p_incl_bps@ > BPS_DENOMINATOR@,
    Err(KernelMathError::InvalidInput) =>
        inputs_bps_ok(*base_inputs) && base_inputs.m_tier_bps@ < BPS_DENOMINATOR@,
    Err(KernelMathError::Overflow) =>
        inputs_bps_ok(*base_inputs)
        && base_inputs.m_tier_bps@ >= BPS_DENOMINATOR@
        && fixed_cost_sum(*base_inputs) > u128::MAX@,
    Err(_) => false,
})]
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
    let mut i: usize = 0;

    #[invariant(i@ <= tiers@.len())]
    #[invariant(cur_index@ == i@)]
    #[invariant(match best {
        None => forall<k: Int> 0 <= k && k < i@ ==> !tier_feasible_spec(*base_inputs, tiers@[k]),
        Some(sel) =>
            sel.tier_index@ < i@
            && sel.c_bribe_base == tiers@[sel.tier_index@].c_bribe_base
            && sel.c_bribe_base@ <= sel.c_bribe_max_base@
            && sel.c_bribe_max_base@ <= base_inputs.policy_fee_ceiling_base@
            && tier_feasible_spec(*base_inputs, tiers@[sel.tier_index@])
            && (forall<k: Int> 0 <= k && k < i@ && tier_feasible_spec(*base_inputs, tiers@[k])
                ==> sel.c_bribe_base@ <= tiers@[k].c_bribe_base@),
    })]
    #[variant(tiers@.len() - i@)]
    while i < tiers.len() {
        let Some(&tier) = tiers.get(i) else {
            return Err(KernelMathError::InvalidInput);
        };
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
                    let ceil_i1 =
                        checked_mul_div_u128(delta_loss, p_prod, m_scaled, Rounding::Up)?;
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
        i += 1;
    }

    Ok(best)
}

/// Checks Layer-4 rolling 24-hour anti-griefing budget cap (`SPEC-14 §3.5`, `E9112`).
#[ensures(max_cost_bps_per_24h@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(max_cost_bps_per_24h@ <= BPS_DENOMINATOR@ ==> result == Ok(
    (spent_24h_base@ + next_cost_base@) * BPS_DENOMINATOR@ > v_pre_base@ * max_cost_bps_per_24h@
))]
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
