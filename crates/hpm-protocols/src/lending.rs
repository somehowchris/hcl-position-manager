//! Deep Tier-1 & isolated lending exact integer math primitives:
//! - Aave v2 / v3 (scaled aToken & debt indexes, LT-adjusted [`Health`], borrow headroom)
//! - Aave v4 (Liquidity Hub + Spoke `(hub, spoke, reserve_id)` accounting, `userRiskPremium`,
//!   spoke draw/add caps)
//! - Moonwell Core (Compound v2 Unitroller / mToken exchange-rate math, strict `== 0` error-code
//!   guard)
//! - Isolated / Vault lending (Morpho Blue LLTV health & share rounding, Euler v2, Compound v3,
//!   Spark, Fluid).
//!
//! Per-protocol lending action templates live declaratively in `protocols/*/protocol.hcl`
//! (see [`crate::hcl_modules::ProtocolModuleRegistry`]).

use alloy_primitives::{Address, U256};
use hpm_domain::{Health, Ratio};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};

use crate::error::ProtocolError;
use crate::math::fixed::{
    BPS_DENOM, RAY, WAD, mul_div, mul_div_down, mul_div_up, mul_ray_down, mul_ray_up, mul_wad_down,
    mul_wad_up,
};

/// `floor(u128::MAX / 10_000)` — maximum `u128` value whose product with any `bps <= 10_000`
/// fits in `u128` without overflow.
const MAX_BPS_MUL_DOWN_U128: u128 = 34_028_236_692_093_846_346_337_460_743_176_821;
/// Odd factor of `10_000 = 2^4 * 625` lowered by LLVM into division-free magic multiply-shift.
const BPS_ODD_FACTOR_U128: u128 = 625;

#[inline]
const fn split_u128(v: u128) -> (u64, u64) {
    let b = v.to_le_bytes();
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (lo, hi)
}

#[inline]
const fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    let lo_b = lo.to_le_bytes();
    let hi_b = hi.to_le_bytes();
    u128::from_le_bytes([
        lo_b[0], lo_b[1], lo_b[2], lo_b[3], lo_b[4], lo_b[5], lo_b[6], lo_b[7], hi_b[0], hi_b[1],
        hi_b[2], hi_b[3], hi_b[4], hi_b[5], hi_b[6], hi_b[7],
    ])
}

#[inline]
const fn u128_to_u256(v: u128) -> U256 {
    let (lo, hi) = split_u128(v);
    U256::from_limbs([lo, hi, 0, 0])
}

#[inline]
fn mul_u128_by_u64_wide(a: u128, b: u64) -> (u128, u128) {
    let (a0, a1) = split_u128(a);
    let b128 = u128::from(b);
    let p0 = u128::from(a0).wrapping_mul(b128);
    let (p0_lo, p0_hi) = split_u128(p0);
    let p1 = u128::from(a1)
        .wrapping_mul(b128)
        .wrapping_add(u128::from(p0_hi));
    let (p1_lo, p1_hi) = split_u128(p1);
    (u128::from(p1_hi), u128_from_limbs(p0_lo, p1_lo))
}

#[inline]
fn mul_u256_by_u32(limbs: [u64; 4], m: u32) -> [u64; 5] {
    let m128 = u128::from(m);
    let p0 = u128::from(limbs[0]).wrapping_mul(m128);
    let (r0, c0) = split_u128(p0);
    let p1 = u128::from(limbs[1])
        .wrapping_mul(m128)
        .wrapping_add(u128::from(c0));
    let (r1, c1) = split_u128(p1);
    let p2 = u128::from(limbs[2])
        .wrapping_mul(m128)
        .wrapping_add(u128::from(c1));
    let (r2, c2) = split_u128(p2);
    let p3 = u128::from(limbs[3])
        .wrapping_mul(m128)
        .wrapping_add(u128::from(c2));
    let (r3, r4) = split_u128(p3);
    [r0, r1, r2, r3, r4]
}

/// Exact `floor(value * bps / 10_000)` using division-free compile-time constant `625` magic
/// multiply-shift on the `u128` fast path (`bps <= 10_000`).
#[inline]
fn mul_bps_down_fast(value: U256, bps: u32) -> Result<U256, ProtocolError> {
    if bps == 0 {
        return Ok(U256::ZERO);
    }
    if bps == BPS_DENOMINATOR {
        return Ok(value);
    }
    let [v0, v1, v2, v3] = *value.as_limbs();
    if (v2 | v3) == 0 {
        let v128 = u128_from_limbs(v0, v1);
        if v128 <= MAX_BPS_MUL_DOWN_U128 {
            let prod = v128.wrapping_mul(u128::from(bps));
            return Ok(u128_to_u256((prod >> 4) / BPS_ODD_FACTOR_U128));
        }
    }
    mul_div_down(value, U256::from(bps), BPS_DENOM)
}

/// Exact `floor(n / d)` for any `n: u128` and non-zero `d: u32` using native 64-bit hardware
/// division with zero `__udivti3` software libcalls.
#[inline]
fn div_u128_by_u32_fast(n: u128, d: u32) -> u128 {
    let (n_lo, n_hi) = split_u128(n);
    let d64 = u64::from(d);
    if n_hi == 0 {
        return u128::from(n_lo.checked_div(d64).unwrap_or(0));
    }
    let (q_hi, r_hi) = if n_hi < d64 {
        (0u64, n_hi)
    } else {
        let q = n_hi.checked_div(d64).unwrap_or(0);
        (q, n_hi.wrapping_sub(q.wrapping_mul(d64)))
    };
    let mid = (r_hi << 32) | (n_lo >> 32);
    let q_mid = mid.checked_div(d64).unwrap_or(0);
    let r_mid = mid.wrapping_sub(q_mid.wrapping_mul(d64));
    let low = (r_mid << 32) | (n_lo & 0xFFFF_FFFF);
    let q_lo = low.checked_div(d64).unwrap_or(0);
    u128_from_limbs((q_mid << 32) | q_lo, q_hi)
}

/// Exact pre-GCD predicate `num / den >= min_bps / 10_000` (identical to
/// `Ratio::new(num, den)?.cmp_bps(min_bps) != Ordering::Less` for any `den > 0`).
#[inline]
fn ratio_ge_bps_exact(num: U256, den: U256, min_bps: u32) -> bool {
    if min_bps == 0 {
        return true;
    }
    let n = *num.as_limbs();
    let d = *den.as_limbs();
    let [n0, n1, n2, n3] = n;
    let [d0, d1, d2, d3] = d;
    if (n1 | n2 | n3 | d1 | d2 | d3) == 0 {
        return u128::from(n0).wrapping_mul(u128::from(BPS_DENOMINATOR))
            >= u128::from(d0).wrapping_mul(u128::from(min_bps));
    }
    if (n2 | n3 | d2 | d3) == 0 {
        let lhs = mul_u128_by_u64_wide(u128_from_limbs(n0, n1), u64::from(BPS_DENOMINATOR));
        let rhs = mul_u128_by_u64_wide(u128_from_limbs(d0, d1), u64::from(min_bps));
        return lhs >= rhs;
    }
    let [l0, l1, l2, l3, l4] = mul_u256_by_u32(n, BPS_DENOMINATOR);
    let [r0, r1, r2, r3, r4] = mul_u256_by_u32(d, min_bps);
    (l4, l3, l2, l1, l0) >= (r4, r3, r2, r1, r0)
}

/// Fast `u128` path for Morpho share-to-asset conversions avoiding `U256::checked_add` and
/// `__umodti3` when `shares * num_assets` fits in `u128`.
#[inline]
fn morpho_mul_div_u128_fast(
    shares: U256,
    total_assets: u128,
    total_shares: u128,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let [s0, s1, s2, s3] = *shares.as_limbs();
    if (s2 | s3) == 0
        && let (Some(num_assets), Some(den_shares)) = (
            total_assets.checked_add(MORPHO_VIRTUAL_ASSETS),
            total_shares.checked_add(MORPHO_VIRTUAL_SHARES),
        )
    {
        let s128 = u128_from_limbs(s0, s1);
        if let Some(prod) = s128.checked_mul(num_assets) {
            if let (Ok(p64), Ok(d64)) = (u64::try_from(prod), u64::try_from(den_shares)) {
                let q = p64.checked_div(d64).unwrap_or(0);
                let out = match rounding {
                    Rounding::Down => q,
                    Rounding::Up => {
                        if q.wrapping_mul(d64) == p64 {
                            q
                        } else {
                            q.wrapping_add(1)
                        }
                    }
                };
                return Ok(U256::from(out));
            }
            let q = prod.checked_div(den_shares).unwrap_or(0);
            let out = match rounding {
                Rounding::Down => u128_to_u256(q),
                Rounding::Up => {
                    if q.wrapping_mul(den_shares) == prod {
                        u128_to_u256(q)
                    } else if let Some(inc) = q.checked_add(1) {
                        u128_to_u256(inc)
                    } else {
                        U256::from_limbs([0, 0, 1, 0])
                    }
                }
            };
            return Ok(out);
        }
    }
    let num_assets = U256::from(total_assets)
        .checked_add(U256::from(MORPHO_VIRTUAL_ASSETS))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let den_shares = U256::from(total_shares)
        .checked_add(U256::from(MORPHO_VIRTUAL_SHARES))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    mul_div(shares, num_assets, den_shares, rounding)
}

/// Aave variable interest rate mode (`2`).
pub const AAVE_VARIABLE_RATE_MODE: u64 = 2;

/// Converts an Aave scaled aToken balance (`scaledBalanceOf`) into underlying asset units using
/// `liquidityIndex` (`1e27` RAY), conservatively rounded DOWN (`Rounding::Down`).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
#[inline]
pub fn aave_atoken_balance(
    scaled_balance: U256,
    liquidity_index_ray: U256,
) -> Result<U256, ProtocolError> {
    mul_ray_down(scaled_balance, liquidity_index_ray)
}

/// Converts an Aave scaled variable debt balance into actual debt liability using
/// `variableBorrowIndex` (`1e27` RAY), conservatively rounded UP (`Rounding::Up`).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
#[inline]
pub fn aave_variable_debt_balance(
    scaled_debt: U256,
    variable_borrow_index_ray: U256,
) -> Result<U256, ProtocolError> {
    mul_ray_up(scaled_debt, variable_borrow_index_ray)
}

/// Computes the exact LT-adjusted lending [`Health`] ratio:
/// `Health::NoDebt` when `total_debt_base == 0`, otherwise
/// `(total_collateral_base * liquidation_threshold_bps / 10_000) / total_debt_base`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `liquidation_threshold_bps > 10_000`, or
/// [`ProtocolError::Math`]/[`ProtocolError::Domain`] on overflow.
#[inline]
pub fn lt_adjusted_health(
    total_collateral_base: U256,
    total_debt_base: U256,
    liquidation_threshold_bps: u32,
) -> Result<Health, ProtocolError> {
    if liquidation_threshold_bps > BPS_DENOMINATOR {
        return Err(ProtocolError::InvalidParameters(
            "liquidation_threshold_bps must be <= 10_000",
        ));
    }
    if total_debt_base.is_zero() {
        return Ok(Health::NoDebt);
    }
    let adjusted_collateral = mul_bps_down_fast(total_collateral_base, liquidation_threshold_bps)?;
    let ratio = Ratio::new(adjusted_collateral, total_debt_base)?;
    Ok(Health::Ratio(ratio))
}

/// Checks whether a proposed post-action `(collateral_base, debt_base, lt_bps)` meets `min_hf_bps`
/// (`10_000 = 1.0x`, e.g., `15_000 = 1.5x`).
///
/// # Errors
///
/// Returns [`ProtocolError::HealthFactorBreach`] if the post-action health is strictly below
/// `min_hf_bps`.
#[inline]
pub fn ensure_min_health_bps(
    total_collateral_base: U256,
    total_debt_base: U256,
    liquidation_threshold_bps: u32,
    min_hf_bps: u32,
) -> Result<Health, ProtocolError> {
    if liquidation_threshold_bps > BPS_DENOMINATOR {
        return Err(ProtocolError::InvalidParameters(
            "liquidation_threshold_bps must be <= 10_000",
        ));
    }
    if total_debt_base.is_zero() {
        return Ok(Health::NoDebt);
    }
    // Since `floor(coll * lt / 10_000) * 10_000 <= coll * lt`, strict `coll * lt < debt * min_hf`
    // proves a health-factor breach without even dividing by 10_000 or running Ratio::new's GCD.
    let [c0, c1, c2, c3] = *total_collateral_base.as_limbs();
    let [d0, d1, d2, d3] = *total_debt_base.as_limbs();
    if min_hf_bps > 0 && (c2 | c3 | d2 | d3) == 0 {
        let lhs = mul_u128_by_u64_wide(
            u128_from_limbs(c0, c1),
            u64::from(liquidation_threshold_bps),
        );
        let rhs = mul_u128_by_u64_wide(u128_from_limbs(d0, d1), u64::from(min_hf_bps));
        if lhs < rhs {
            return Err(ProtocolError::HealthFactorBreach {
                min_bps: min_hf_bps,
            });
        }
    }
    let adjusted_collateral = mul_bps_down_fast(total_collateral_base, liquidation_threshold_bps)?;
    // Reject borderline floor-rounded breaches BEFORE Ratio::new's 256-bit GCD.
    if !ratio_ge_bps_exact(adjusted_collateral, total_debt_base, min_hf_bps) {
        return Err(ProtocolError::HealthFactorBreach {
            min_bps: min_hf_bps,
        });
    }
    let ratio = Ratio::new(adjusted_collateral, total_debt_base)?;
    Ok(Health::Ratio(ratio))
}

/// Computes maximum safe additional borrow in base currency while keeping `health >= min_hf_bps`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `min_hf_bps == 0` or `lt_bps > 10_000`.
#[inline]
pub fn max_additional_borrow_base(
    total_collateral_base: U256,
    current_debt_base: U256,
    liquidation_threshold_bps: u32,
    min_hf_bps: u32,
) -> Result<U256, ProtocolError> {
    if min_hf_bps == 0 || liquidation_threshold_bps > BPS_DENOMINATOR {
        return Err(ProtocolError::InvalidParameters(
            "invalid liquidation_threshold_bps or zero min_hf_bps",
        ));
    }
    let [c0, c1, c2, c3] = *total_collateral_base.as_limbs();
    if (c2 | c3) == 0 {
        let c128 = u128_from_limbs(c0, c1);
        if c128 <= MAX_BPS_MUL_DOWN_U128 {
            let adjusted = if liquidation_threshold_bps == 0 {
                0u128
            } else if liquidation_threshold_bps == BPS_DENOMINATOR {
                c128
            } else {
                (c128.wrapping_mul(u128::from(liquidation_threshold_bps)) >> 4)
                    / BPS_ODD_FACTOR_U128
            };
            let max_total_debt = if min_hf_bps == BPS_DENOMINATOR {
                adjusted
            } else {
                let num = adjusted.wrapping_mul(u128::from(BPS_DENOMINATOR));
                div_u128_by_u32_fast(num, min_hf_bps)
            };
            return Ok(u128_to_u256(max_total_debt).saturating_sub(current_debt_base));
        }
    }
    let adjusted_collateral = mul_div_down(
        total_collateral_base,
        U256::from(liquidation_threshold_bps),
        BPS_DENOM,
    )?;
    let max_total_debt = mul_div_down(adjusted_collateral, BPS_DENOM, U256::from(min_hf_bps))?;
    Ok(max_total_debt.saturating_sub(current_debt_base))
}

/// Aave v4 Hub & Spoke position/cap state (`SPEC-05 §4.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AaveV4SpokeContext {
    /// Liquidity Hub contract address (e.g., Core Hub, Plus Hub, Prime Hub).
    pub hub: Address,
    /// Spoke contract address (e.g., Bluechip Spoke, Ethena Correlated Spoke).
    pub spoke: Address,
    /// Spoke-local reserve identifier (`uint256 reserveId`).
    pub reserve_id: U256,
    /// Spoke credit draw cap (`SpokeData.drawCap`).
    pub spoke_draw_cap: U256,
    /// Currently drawn assets by this spoke.
    pub spoke_drawn_assets: U256,
    /// Spoke supply add cap (`SpokeData.addCap`).
    pub spoke_add_cap: U256,
    /// Currently added assets by this spoke.
    pub spoke_added_assets: U256,
    /// Hub base borrow rate (`1e27` RAY).
    pub hub_base_rate_ray: U256,
    /// User collateral-weighted dynamic risk premium in basis points (`userRiskPremium`).
    pub user_risk_premium_bps: u32,
}

impl AaveV4SpokeContext {
    /// Remaining spoke borrow draw-cap headroom.
    #[must_use]
    pub const fn draw_headroom(&self) -> U256 {
        self.spoke_draw_cap.saturating_sub(self.spoke_drawn_assets)
    }

    /// Remaining spoke supply add-cap headroom.
    #[must_use]
    pub const fn add_headroom(&self) -> U256 {
        self.spoke_add_cap.saturating_sub(self.spoke_added_assets)
    }

    /// Computes effective user borrow rate in `1e27` RAY incorporating the user's dynamic risk
    /// premium (`base_rate * (10_000 + user_risk_premium_bps) / 10_000`, rounded UP).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] on overflow.
    #[inline]
    pub fn effective_borrow_rate_ray(&self) -> Result<U256, ProtocolError> {
        if self.user_risk_premium_bps == 0 {
            return Ok(self.hub_base_rate_ray);
        }
        let mult = u64::from(BPS_DENOMINATOR)
            .checked_add(u64::from(self.user_risk_premium_bps))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let [r0, r1, r2, r3] = *self.hub_base_rate_ray.as_limbs();
        if (r2 | r3) == 0 {
            let r128 = u128_from_limbs(r0, r1);
            if let Some(prod) = r128.checked_mul(u128::from(mult))
                && let Some(num) = prod.checked_add(9_999)
            {
                return Ok(u128_to_u256((num >> 4) / BPS_ODD_FACTOR_U128));
            }
        }
        mul_div_up(self.hub_base_rate_ray, U256::from(mult), BPS_DENOM)
    }

    /// Validates that a spoke `supply` amount fits within `spoke_add_cap`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::SpokeCapExceeded`] if `amount > add_headroom()`.
    pub fn check_supply_cap(&self, amount: U256) -> Result<(), ProtocolError> {
        let avail = self.add_headroom();
        if amount > avail {
            return Err(ProtocolError::SpokeCapExceeded {
                requested: amount,
                available: avail,
            });
        }
        Ok(())
    }

    /// Validates that a spoke `borrow` amount fits within `spoke_draw_cap`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::SpokeCapExceeded`] if `amount > draw_headroom()`.
    pub fn check_borrow_cap(&self, amount: U256) -> Result<(), ProtocolError> {
        let avail = self.draw_headroom();
        if amount > avail {
            return Err(ProtocolError::SpokeCapExceeded {
                requested: amount,
                available: avail,
            });
        }
        Ok(())
    }
}

/// Validates Compound v2 / Moonwell non-reverting `uint256` return code (`0 == NO_ERROR`,
/// `SPEC-05 §4.5`).
///
/// # Errors
///
/// Returns [`ProtocolError::CompoundErrorCode`] whenever `code != 0`.
pub fn check_compound_error_code(code: U256) -> Result<(), ProtocolError> {
    if !code.is_zero() {
        return Err(ProtocolError::CompoundErrorCode { code });
    }
    Ok(())
}

/// Converts Moonwell / Compound v2 `mToken` balance into underlying token units using
/// `exchangeRateStored` (`1e18` mantissa), conservatively rounded DOWN.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn moonwell_mtokens_to_underlying(
    mtoken_balance: U256,
    exchange_rate_mantissa: U256,
) -> Result<U256, ProtocolError> {
    mul_wad_down(mtoken_balance, exchange_rate_mantissa)
}

/// Converts underlying token amount into minted `mToken` shares using `exchangeRateStored`
/// (`1e18` mantissa), conservatively rounded DOWN.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `exchange_rate_mantissa == 0`.
#[inline]
pub fn moonwell_underlying_to_mtokens(
    underlying_amount: U256,
    exchange_rate_mantissa: U256,
) -> Result<U256, ProtocolError> {
    if exchange_rate_mantissa.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Moonwell exchangeRateStored must be non-zero",
        ));
    }
    mul_div_down(underlying_amount, WAD, exchange_rate_mantissa)
}

/// Evaluates Moonwell `Comptroller.getAccountLiquidity(account)` return tuple `(err, liquidity,
/// shortfall)` into a fail-closed result.
///
/// # Errors
///
/// Returns [`ProtocolError::CompoundErrorCode`] if `err != 0`, or
/// [`ProtocolError::HealthFactorBreach`] if `shortfall > 0`.
pub fn validate_moonwell_liquidity(
    err_code: U256,
    liquidity_usd_e18: U256,
    shortfall_usd_e18: U256,
) -> Result<U256, ProtocolError> {
    check_compound_error_code(err_code)?;
    if !shortfall_usd_e18.is_zero() {
        return Err(ProtocolError::HealthFactorBreach {
            min_bps: BPS_DENOMINATOR,
        });
    }
    Ok(liquidity_usd_e18)
}

/// Morpho Blue isolated market state for exact LLTV health & share accounting (`SPEC-05 §5 #19`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MorphoMarketState {
    /// Total supplied loan assets.
    pub total_supply_assets: u128,
    /// Total supply shares.
    pub total_supply_shares: u128,
    /// Total borrowed loan assets.
    pub total_borrow_assets: u128,
    /// Total borrow shares.
    pub total_borrow_shares: u128,
    /// Liquidation LTV in `1e18` WAD (e.g., `860_000_000_000_000_000` = 86%).
    pub lltv_wad: U256,
}

/// Virtual share offset used by Morpho Blue (`SharesMathLib`: `+1e6` shares / `+1` asset).
const MORPHO_VIRTUAL_SHARES: u128 = 1_000_000;
const MORPHO_VIRTUAL_ASSETS: u128 = 1;

impl MorphoMarketState {
    /// Converts Morpho supply shares to underlying loan assets (rounded DOWN against depositor).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] on overflow.
    #[inline]
    pub fn supply_shares_to_assets(&self, shares: U256) -> Result<U256, ProtocolError> {
        morpho_mul_div_u128_fast(
            shares,
            self.total_supply_assets,
            self.total_supply_shares,
            Rounding::Down,
        )
    }

    /// Converts Morpho borrow shares to debt liability assets (rounded UP against borrower!).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] on overflow.
    #[inline]
    pub fn borrow_shares_to_assets(&self, borrow_shares: U256) -> Result<U256, ProtocolError> {
        morpho_mul_div_u128_fast(
            borrow_shares,
            self.total_borrow_assets,
            self.total_borrow_shares,
            Rounding::Up,
        )
    }

    /// Computes exact Morpho Blue isolated-market [`Health`] given `collateral_value_in_loan_token`
    /// and `borrow_shares`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] or [`ProtocolError::Domain`].
    #[inline]
    pub fn position_health(
        &self,
        collateral_value_in_loan: U256,
        borrow_shares: U256,
    ) -> Result<Health, ProtocolError> {
        let debt_assets = self.borrow_shares_to_assets(borrow_shares)?;
        if debt_assets.is_zero() {
            return Ok(Health::NoDebt);
        }
        let max_borrow = mul_wad_down(collateral_value_in_loan, self.lltv_wad)?;
        Ok(Health::Ratio(Ratio::new(max_borrow, debt_assets)?))
    }
}

/// Reference RAY constant re-export for lending calculations.
pub const LENDING_RAY: U256 = RAY;
/// Reference WAD constant re-export for lending calculations.
pub const LENDING_WAD: U256 = WAD;
/// Reference `mul_wad_up` helper for debt/fee rounding.
#[inline]
pub(crate) fn _keep_mul_wad_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_wad_up(a, b)
}

#[cfg(test)]
mod fast_path_parity_tests {
    use super::*;

    fn ref_lt_health(coll: U256, debt: U256, lt: u32) -> Result<Health, ProtocolError> {
        if lt > BPS_DENOMINATOR {
            return Err(ProtocolError::InvalidParameters(
                "liquidation_threshold_bps must be <= 10_000",
            ));
        }
        if debt.is_zero() {
            return Ok(Health::NoDebt);
        }
        let adj = mul_div_down(coll, U256::from(lt), BPS_DENOM)?;
        Ok(Health::Ratio(Ratio::new(adj, debt)?))
    }

    fn ref_ensure_min_hf(
        coll: U256,
        debt: U256,
        lt: u32,
        min_hf: u32,
    ) -> Result<Health, ProtocolError> {
        let h = ref_lt_health(coll, debt, lt)?;
        if !h.is_at_least_bps(min_hf) {
            return Err(ProtocolError::HealthFactorBreach { min_bps: min_hf });
        }
        Ok(h)
    }

    fn ref_max_add_borrow(
        coll: U256,
        cur: U256,
        lt: u32,
        min_hf: u32,
    ) -> Result<U256, ProtocolError> {
        if min_hf == 0 || lt > BPS_DENOMINATOR {
            return Err(ProtocolError::InvalidParameters(
                "invalid liquidation_threshold_bps or zero min_hf_bps",
            ));
        }
        let adj = mul_div_down(coll, U256::from(lt), BPS_DENOM)?;
        let max_debt = mul_div_down(adj, BPS_DENOM, U256::from(min_hf))?;
        Ok(max_debt.saturating_sub(cur))
    }

    #[test]
    fn lending_fast_paths_bit_exact_parity() {
        let vals = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(9_999u64),
            U256::from(10_000u64),
            U256::from(10_001u64),
            U256::from(u64::MAX),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(100_000_000_000_000_000_000_000u128),
            U256::from(MAX_BPS_MUL_DOWN_U128),
            U256::from(MAX_BPS_MUL_DOWN_U128.wrapping_add(1)),
            U256::from(u128::MAX),
            U256::from_limbs([17, 99, 1_000_000_007, 0]),
            U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 1]),
        ];
        let lts = [0u32, 1, 5_000, 8_250, 9_999, 10_000, 10_001];
        let hfs = [0u32, 1, 10_000, 12_500, 15_000, 20_000, u32::MAX];

        for &c in &vals {
            for &d in &vals {
                for &lt in &lts {
                    assert_eq!(
                        lt_adjusted_health(c, d, lt).map_err(|e| e.to_string()),
                        ref_lt_health(c, d, lt).map_err(|e| e.to_string()),
                        "lt_adjusted_health mismatch c={c} d={d} lt={lt}"
                    );
                    for &hf in &hfs {
                        assert_eq!(
                            ensure_min_health_bps(c, d, lt, hf).map_err(|e| e.to_string()),
                            ref_ensure_min_hf(c, d, lt, hf).map_err(|e| e.to_string()),
                            "ensure_min_health_bps mismatch c={c} d={d} lt={lt} hf={hf}"
                        );
                        assert_eq!(
                            max_additional_borrow_base(c, d, lt, hf).map_err(|e| e.to_string()),
                            ref_max_add_borrow(c, d, lt, hf).map_err(|e| e.to_string()),
                            "max_additional_borrow_base mismatch c={c} d={d} lt={lt} hf={hf}"
                        );
                    }
                }
            }
        }

        for &rate in &vals {
            for &prem in &[0u32, 1, 150, 9_999, 10_000, 50_000, u32::MAX] {
                let spoke = AaveV4SpokeContext {
                    hub: Address::ZERO,
                    spoke: Address::ZERO,
                    reserve_id: U256::ZERO,
                    spoke_draw_cap: U256::ZERO,
                    spoke_drawn_assets: U256::ZERO,
                    spoke_add_cap: U256::ZERO,
                    spoke_added_assets: U256::ZERO,
                    hub_base_rate_ray: rate,
                    user_risk_premium_bps: prem,
                };
                let mult = u64::from(BPS_DENOMINATOR).saturating_add(u64::from(prem));
                let expected = mul_div_up(rate, U256::from(mult), BPS_DENOM);
                assert_eq!(
                    spoke.effective_borrow_rate_ray().map_err(|e| e.to_string()),
                    expected.map_err(|e| e.to_string()),
                    "effective_borrow_rate_ray mismatch rate={rate} prem={prem}"
                );
            }
        }

        let morpho = MorphoMarketState {
            total_supply_assets: 1_234_567_890_123_456u128,
            total_supply_shares: 987_654_321_098_765_432u128,
            total_borrow_assets: 888_888_888_888_888u128,
            total_borrow_shares: 777_777_777_777_777_777u128,
            lltv_wad: U256::from(860_000_000_000_000_000u64),
        };
        for &sh in &vals {
            let exp_sup = mul_div(
                sh,
                U256::from(morpho.total_supply_assets)
                    .saturating_add(U256::from(MORPHO_VIRTUAL_ASSETS)),
                U256::from(morpho.total_supply_shares)
                    .saturating_add(U256::from(MORPHO_VIRTUAL_SHARES)),
                Rounding::Down,
            );
            let exp_bor = mul_div(
                sh,
                U256::from(morpho.total_borrow_assets)
                    .saturating_add(U256::from(MORPHO_VIRTUAL_ASSETS)),
                U256::from(morpho.total_borrow_shares)
                    .saturating_add(U256::from(MORPHO_VIRTUAL_SHARES)),
                Rounding::Up,
            );
            assert_eq!(
                morpho
                    .supply_shares_to_assets(sh)
                    .map_err(|e| e.to_string()),
                exp_sup.map_err(|e| e.to_string())
            );
            assert_eq!(
                morpho
                    .borrow_shares_to_assets(sh)
                    .map_err(|e| e.to_string()),
                exp_bor.map_err(|e| e.to_string())
            );
        }
    }
}
