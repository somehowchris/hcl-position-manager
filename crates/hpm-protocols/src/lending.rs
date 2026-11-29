//! Deep Tier-1 & isolated lending math and calldata encoders:
//! - Aave v2 / v3 (scaled aToken & debt indexes, LT-adjusted [`Health`], borrow headroom)
//! - Aave v4 (Liquidity Hub + Spoke `(hub, spoke, reserve_id)` accounting, `userRiskPremium`,
//!   spoke draw/add caps)
//! - Moonwell Core (Compound v2 Unitroller / mToken exchange-rate math, strict `== 0` error-code
//!   guard, WELL reward claim)
//! - Isolated / Vault lending (Morpho Blue LLTV health & share rounding, Euler v2, Compound v3,
//!   Spark, Fluid).

use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{Health, Ratio};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};

use crate::abi::{
    aave_v3 as aave_v3_abi, aave_v4 as aave_v4_abi, moonwell as moonwell_abi, tier2 as tier2_abi,
};
use crate::error::ProtocolError;
use crate::math::fixed::{
    BPS_DENOM, RAY, WAD, mul_div, mul_div_down, mul_div_up, mul_ray_down, mul_ray_up, mul_wad_down,
    mul_wad_up,
};

/// Aave variable interest rate mode (`2`).
pub const AAVE_VARIABLE_RATE_MODE: u64 = 2;

/// Converts an Aave scaled aToken balance (`scaledBalanceOf`) into underlying asset units using
/// `liquidityIndex` (`1e27` RAY), conservatively rounded DOWN (`Rounding::Down`).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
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
    let adjusted_collateral = mul_div_down(
        total_collateral_base,
        U256::from(liquidation_threshold_bps),
        BPS_DENOM,
    )?;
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
pub fn ensure_min_health_bps(
    total_collateral_base: U256,
    total_debt_base: U256,
    liquidation_threshold_bps: u32,
    min_hf_bps: u32,
) -> Result<Health, ProtocolError> {
    let health = lt_adjusted_health(
        total_collateral_base,
        total_debt_base,
        liquidation_threshold_bps,
    )?;
    if !health.is_at_least_bps(min_hf_bps) {
        return Err(ProtocolError::HealthFactorBreach {
            min_bps: min_hf_bps,
        });
    }
    Ok(health)
}

/// Computes maximum safe additional borrow in base currency while keeping `health >= min_hf_bps`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `min_hf_bps == 0` or `lt_bps > 10_000`.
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
    pub fn effective_borrow_rate_ray(&self) -> Result<U256, ProtocolError> {
        let mult = u64::from(BPS_DENOMINATOR)
            .checked_add(u64::from(self.user_risk_premium_bps))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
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
    pub fn supply_shares_to_assets(&self, shares: U256) -> Result<U256, ProtocolError> {
        let num_assets = U256::from(self.total_supply_assets)
            .checked_add(U256::from(MORPHO_VIRTUAL_ASSETS))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let den_shares = U256::from(self.total_supply_shares)
            .checked_add(U256::from(MORPHO_VIRTUAL_SHARES))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div(shares, num_assets, den_shares, Rounding::Down)
    }

    /// Converts Morpho borrow shares to debt liability assets (rounded UP against borrower!).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] on overflow.
    pub fn borrow_shares_to_assets(&self, borrow_shares: U256) -> Result<U256, ProtocolError> {
        let num_assets = U256::from(self.total_borrow_assets)
            .checked_add(U256::from(MORPHO_VIRTUAL_ASSETS))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let den_shares = U256::from(self.total_borrow_shares)
            .checked_add(U256::from(MORPHO_VIRTUAL_SHARES))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div(borrow_shares, num_assets, den_shares, Rounding::Up)
    }

    /// Computes exact Morpho Blue isolated-market [`Health`] given `collateral_value_in_loan_token`
    /// and `borrow_shares`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] or [`ProtocolError::Domain`].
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

/// Encodes Aave v2 `LendingPool.deposit(asset, amount, onBehalfOf, 0)`.
#[must_use]
pub fn encode_aave_v2_deposit(asset: Address, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v3_abi::depositCall {
            asset,
            amount,
            onBehalfOf: on_behalf_of,
            referralCode: 0,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v3 `Pool.supply(asset, amount, onBehalfOf, 0)`.
#[must_use]
pub fn encode_aave_v3_supply(asset: Address, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v3_abi::supplyCall {
            asset,
            amount,
            onBehalfOf: on_behalf_of,
            referralCode: 0,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v2/v3 `withdraw(asset, amount, to)`.
#[must_use]
pub fn encode_aave_withdraw(asset: Address, amount: U256, to: Address) -> Bytes {
    Bytes::from(aave_v3_abi::withdrawCall { asset, amount, to }.abi_encode())
}

/// Encodes Aave v2/v3 `borrow(asset, amount, interestRateMode=2, 0, onBehalfOf)`.
#[must_use]
pub fn encode_aave_borrow(asset: Address, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v3_abi::borrowCall {
            asset,
            amount,
            interestRateMode: U256::from(AAVE_VARIABLE_RATE_MODE),
            referralCode: 0,
            onBehalfOf: on_behalf_of,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v2/v3 `repay(asset, amount, interestRateMode=2, onBehalfOf)`.
#[must_use]
pub fn encode_aave_repay(asset: Address, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v3_abi::repayCall {
            asset,
            amount,
            interestRateMode: U256::from(AAVE_VARIABLE_RATE_MODE),
            onBehalfOf: on_behalf_of,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v4 `Spoke.supply(reserveId, amount, onBehalfOf)`.
#[must_use]
pub fn encode_aave_v4_supply(reserve_id: U256, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v4_abi::supplyCall {
            reserveId: reserve_id,
            amount,
            onBehalfOf: on_behalf_of,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v4 `Spoke.withdraw(reserveId, amount, onBehalfOf)`.
#[must_use]
pub fn encode_aave_v4_withdraw(reserve_id: U256, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v4_abi::withdrawCall {
            reserveId: reserve_id,
            amount,
            onBehalfOf: on_behalf_of,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v4 `Spoke.borrow(reserveId, amount, onBehalfOf)`.
#[must_use]
pub fn encode_aave_v4_borrow(reserve_id: U256, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v4_abi::borrowCall {
            reserveId: reserve_id,
            amount,
            onBehalfOf: on_behalf_of,
        }
        .abi_encode(),
    )
}

/// Encodes Aave v4 `Spoke.repay(reserveId, amount, onBehalfOf)`.
#[must_use]
pub fn encode_aave_v4_repay(reserve_id: U256, amount: U256, on_behalf_of: Address) -> Bytes {
    Bytes::from(
        aave_v4_abi::repayCall {
            reserveId: reserve_id,
            amount,
            onBehalfOf: on_behalf_of,
        }
        .abi_encode(),
    )
}

/// Encodes Moonwell `MErc20Delegator.mint(mintAmount)`.
#[must_use]
pub fn encode_moonwell_mint(amount: U256) -> Bytes {
    Bytes::from(moonwell_abi::mintCall { mintAmount: amount }.abi_encode())
}

/// Encodes Moonwell `MErc20Delegator.redeem(redeemTokens)`.
#[must_use]
pub fn encode_moonwell_redeem(mtokens: U256) -> Bytes {
    Bytes::from(
        moonwell_abi::redeemCall {
            redeemTokens: mtokens,
        }
        .abi_encode(),
    )
}

/// Encodes Moonwell `MErc20Delegator.redeemUnderlying(redeemAmount)`.
#[must_use]
pub fn encode_moonwell_redeem_underlying(underlying_amount: U256) -> Bytes {
    Bytes::from(
        moonwell_abi::redeemUnderlyingCall {
            redeemAmount: underlying_amount,
        }
        .abi_encode(),
    )
}

/// Encodes Moonwell `MErc20Delegator.borrow(borrowAmount)`.
#[must_use]
pub fn encode_moonwell_borrow(amount: U256) -> Bytes {
    Bytes::from(
        moonwell_abi::borrowCall {
            borrowAmount: amount,
        }
        .abi_encode(),
    )
}

/// Encodes Moonwell `MErc20Delegator.repayBorrow(repayAmount)`.
#[must_use]
pub fn encode_moonwell_repay_borrow(amount: U256) -> Bytes {
    Bytes::from(
        moonwell_abi::repayBorrowCall {
            repayAmount: amount,
        }
        .abi_encode(),
    )
}

/// Encodes Moonwell `Comptroller.enterMarkets(mTokens)`.
#[must_use]
pub fn encode_moonwell_enter_markets(mtokens: &[Address]) -> Bytes {
    Bytes::from(
        moonwell_abi::enterMarketsCall {
            mTokens: mtokens.to_vec(),
        }
        .abi_encode(),
    )
}

/// Encodes Moonwell `Comptroller.claimReward(holder)`.
#[must_use]
pub fn encode_moonwell_claim_reward(holder: Address) -> Bytes {
    Bytes::from(moonwell_abi::claimRewardCall { holder }.abi_encode())
}

/// Encodes Morpho Blue `supply(marketParams, assets, shares, onBehalf, data)`.
#[must_use]
pub fn encode_morpho_supply(
    market_params: tier2_abi::MarketParams,
    assets: U256,
    shares: U256,
    on_behalf: Address,
) -> Bytes {
    Bytes::from(
        tier2_abi::supplyCall {
            marketParams: market_params,
            assets,
            shares,
            onBehalf: on_behalf,
            data: alloy_primitives::Bytes::new(),
        }
        .abi_encode(),
    )
}

/// Encodes Morpho Blue `withdraw(marketParams, assets, shares, onBehalf, receiver)`.
#[must_use]
pub fn encode_morpho_withdraw(
    market_params: tier2_abi::MarketParams,
    assets: U256,
    shares: U256,
    on_behalf: Address,
    receiver: Address,
) -> Bytes {
    Bytes::from(
        tier2_abi::withdrawCall {
            marketParams: market_params,
            assets,
            shares,
            onBehalf: on_behalf,
            receiver,
        }
        .abi_encode(),
    )
}

/// Encodes Morpho Blue `borrow(marketParams, assets, shares, onBehalf, receiver)`.
#[must_use]
pub fn encode_morpho_borrow(
    market_params: tier2_abi::MarketParams,
    assets: U256,
    shares: U256,
    on_behalf: Address,
    receiver: Address,
) -> Bytes {
    Bytes::from(
        tier2_abi::borrowCall {
            marketParams: market_params,
            assets,
            shares,
            onBehalf: on_behalf,
            receiver,
        }
        .abi_encode(),
    )
}

/// Encodes Morpho Blue `repay(marketParams, assets, shares, onBehalf, data)`.
#[must_use]
pub fn encode_morpho_repay(
    market_params: tier2_abi::MarketParams,
    assets: U256,
    shares: U256,
    on_behalf: Address,
) -> Bytes {
    Bytes::from(
        tier2_abi::repayCall {
            marketParams: market_params,
            assets,
            shares,
            onBehalf: on_behalf,
            data: alloy_primitives::Bytes::new(),
        }
        .abi_encode(),
    )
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
