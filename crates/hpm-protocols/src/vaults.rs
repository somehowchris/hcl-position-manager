//! Deep Tier-1 Vault, Wrapper, and Liquid Staking math & calldata encoders:
//! - WETH9 exact 1:1 wrap/unwrap + native ETH gas-reserve ring-fence guard (`SPEC-05 §4.1`)
//! - Beefy Vault V7 (`getPricePerFullShare` + strategy `withdrawalFee` unwind valuation, `SPEC-05 §4.6`)
//! - Beefy CLM (`BeefyVaultConcLiq` dual-asset ERC-20 wrapper bridging non-fungible CLMM LP into
//!   composable ERC-20 `mooCow` shares -> Pendle SY!)
//! - Generic ERC-4626 vaults (`MetaMorpho`, Sky `sUSDS`, Yearn v3, Usual)
//! - Liquid Staking / Restaking (`Lido` wstETH, `RocketPool` rETH, `CoinbaseWrapped` cbETH,
//!   `EtherFi` weETH, `Ethena` sUSDe with cooldown lockup, `Lombard` LBTC).

use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{AssetId, Chain, ProtocolId, ReceiptStandard, ValuationOutcome};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError};

use crate::abi::{
    beefy_clm as beefy_clm_abi, beefy_v7 as beefy_v7_abi, erc4626 as erc4626_abi,
    tier2 as tier2_abi, weth as weth_abi,
};
use crate::catalog::{ProtocolAdapter, validate_position_composition};
use crate::error::ProtocolError;
use crate::math::fixed::{BPS_DENOM, WAD, mul_div_down, mul_div_up, mul_wad_down};

/// Ring-fences native gas currency before sizing a WETH9 `deposit()` (`SPEC-05 §4.1`).
///
/// Guarantees `native_balance - wrap_amount >= min_gas_reserve`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`] if `wrap_amount == 0`, or
/// [`ProtocolError::GasReserveBreach`] if wrapping would leave less than `min_gas_reserve`.
pub fn validate_weth_deposit_gas_reserve(
    native_balance: U256,
    wrap_amount: U256,
    min_gas_reserve: U256,
) -> Result<U256, ProtocolError> {
    if wrap_amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let required = wrap_amount
        .checked_add(min_gas_reserve)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if native_balance < required {
        return Err(ProtocolError::GasReserveBreach {
            balance: native_balance,
            requested: wrap_amount,
            min_reserve: min_gas_reserve,
        });
    }
    // 1:1 exact parity: ETH wrapped == WETH minted.
    Ok(wrap_amount)
}

/// Encodes `WETH9.deposit()` (0-arg selector `0xd0e30db0`, payable value carries ETH amount).
#[must_use]
pub fn encode_weth_deposit() -> Bytes {
    Bytes::from(weth_abi::depositCall {}.abi_encode())
}

/// Encodes `WETH9.withdraw(uint256 wad)` (exact 1:1 WETH -> ETH).
#[must_use]
pub fn encode_weth_withdraw(wad: U256) -> Bytes {
    Bytes::from(weth_abi::withdrawCall { wad }.abi_encode())
}

/// Beefy Vault V7 valuation & fee model (`SPEC-05 §4.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeefyV7Valuation {
    /// Onchain mark underlying claim (`shares * price_per_full_share / 1e18`, rounded DOWN).
    pub mark_underlying: U256,
    /// Protocol withdrawal fee deducted on exit (`ceil(mark * withdrawal_fee_bps / 10_000)`).
    pub withdrawal_fee: U256,
    /// Realizable net underlying claim after strategy withdrawal fee.
    pub realizable_underlying: U256,
}

/// Evaluates a Beefy Vault V7 share balance using `getPricePerFullShare()` (`1e18`) and optional
/// strategy `withdrawalFee` (`MAX = 10_000` bps).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `withdrawal_fee_bps > 10_000` or
/// [`ProtocolError::Math`] on overflow.
pub fn evaluate_beefy_v7_shares(
    shares: U256,
    price_per_full_share_wad: U256,
    withdrawal_fee_bps: u32,
) -> Result<BeefyV7Valuation, ProtocolError> {
    if withdrawal_fee_bps > BPS_DENOMINATOR {
        return Err(ProtocolError::InvalidParameters(
            "Beefy withdrawal_fee_bps must be <= 10_000",
        ));
    }
    let mark_underlying = mul_wad_down(shares, price_per_full_share_wad)?;
    let withdrawal_fee = mul_div_up(mark_underlying, U256::from(withdrawal_fee_bps), BPS_DENOM)?;
    let realizable_underlying = mark_underlying.saturating_sub(withdrawal_fee);
    Ok(BeefyV7Valuation {
        mark_underlying,
        withdrawal_fee,
        realizable_underlying,
    })
}

/// Encodes `BeefyVaultV7.deposit(amount)`.
#[must_use]
pub fn encode_beefy_v7_deposit(amount: U256) -> Bytes {
    Bytes::from(beefy_v7_abi::depositCall { amount }.abi_encode())
}

/// Encodes `BeefyVaultV7.withdraw(shares)`.
#[must_use]
pub fn encode_beefy_v7_withdraw(shares: U256) -> Bytes {
    Bytes::from(beefy_v7_abi::withdrawCall { shares }.abi_encode())
}

/// Beefy Cowcentrated CLM vault snapshot (`SPEC-05 §4.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeefyClmVaultState {
    /// Total `token0` controlled by the CLM vault strategy.
    pub total_amount0: U256,
    /// Total `token1` controlled by the CLM vault strategy.
    pub total_amount1: U256,
    /// Total fungible `mooCow` ERC-20 share supply.
    pub total_supply: U256,
}

/// Result of withdrawing fungible `mooCow` ERC-20 shares from a Beefy CLM vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeefyClmWithdrawAmounts {
    /// Underlying `token0` received (rounded DOWN).
    pub amount0: U256,
    /// Underlying `token1` received (rounded DOWN).
    pub amount1: U256,
}

impl BeefyClmVaultState {
    /// Computes proportional fungible `mooCow` shares minted for a dual-asset `(amount0, amount1)`
    /// deposit (takes the conservative minimum of the two ratios, rounded DOWN).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ZeroInputAmount`] if both inputs are zero, or
    /// [`ProtocolError::InsufficientLiquidity`] if pool totals are zero on a non-empty vault.
    pub fn preview_deposit_shares(
        &self,
        amount0: U256,
        amount1: U256,
    ) -> Result<U256, ProtocolError> {
        if amount0.is_zero() && amount1.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        if self.total_supply.is_zero() {
            // Initial bootstrap deposit: geometric mean floor(sqrt(amount0 * amount1)).
            let prod = amount0
                .checked_mul(amount1)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            return Ok(crate::math::fixed::isqrt_u256(prod));
        }
        let s0 = if self.total_amount0.is_zero() {
            None
        } else {
            Some(mul_div_down(
                amount0,
                self.total_supply,
                self.total_amount0,
            )?)
        };
        let s1 = if self.total_amount1.is_zero() {
            None
        } else {
            Some(mul_div_down(
                amount1,
                self.total_supply,
                self.total_amount1,
            )?)
        };
        match (s0, s1) {
            (Some(a), Some(b)) => Ok(a.min(b)),
            (Some(a), None) => Ok(a),
            (None, Some(b)) => Ok(b),
            (None, None) => Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Beefy CLM vault has zero total underlying balances",
            }),
        }
    }

    /// Computes proportional `(amount0, amount1)` returned when redeeming `shares` of fungible
    /// `mooCow` ERC-20 shares (conservatively rounded DOWN).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ZeroInputAmount`] or [`ProtocolError::InsufficientLiquidity`].
    pub fn preview_withdraw_amounts(
        &self,
        shares: U256,
    ) -> Result<BeefyClmWithdrawAmounts, ProtocolError> {
        if shares.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        if self.total_supply.is_zero() || shares > self.total_supply {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Beefy CLM shares exceed totalSupply",
            });
        }
        let amount0 = mul_div_down(shares, self.total_amount0, self.total_supply)?;
        let amount1 = mul_div_down(shares, self.total_amount1, self.total_supply)?;
        Ok(BeefyClmWithdrawAmounts { amount0, amount1 })
    }
}

/// Validates that a Beefy CLM wrapped ERC-20 share (`mooCow`) cleanly bridges non-fungible CLMM LP
/// into a downstream fungible Pendle SY slot (`SPEC-05 §4.2, §4.6` — passes `E3023`!).
///
/// # Errors
///
/// Returns [`ProtocolError::AssetMismatch`] (`E3020`) if the wrapper share asset differs from the
/// SY's accepted underlying asset.
pub fn validate_beefy_clm_to_pendle_sy(
    clm_share_asset: AssetId,
    pendle_sy_accepted_asset: AssetId,
) -> Result<(), ProtocolError> {
    validate_position_composition(
        ProtocolAdapter::BeefyClm,
        clm_share_asset,
        pendle_sy_accepted_asset,
        ReceiptStandard::Erc20Fungible,
    )
}

/// Encodes `BeefyVaultConcLiq.deposit(amount0, amount1, minShares)`.
#[must_use]
pub fn encode_beefy_clm_deposit(amount0: U256, amount1: U256, min_shares: U256) -> Bytes {
    Bytes::from(
        beefy_clm_abi::depositCall {
            amount0,
            amount1,
            minShares: min_shares,
        }
        .abi_encode(),
    )
}

/// Encodes `BeefyVaultConcLiq.withdraw(shares, minAmount0, minAmount1)`.
#[must_use]
pub fn encode_beefy_clm_withdraw(shares: U256, min_amount0: U256, min_amount1: U256) -> Bytes {
    Bytes::from(
        beefy_clm_abi::withdrawCall {
            shares,
            minAmount0: min_amount0,
            minAmount1: min_amount1,
        }
        .abi_encode(),
    )
}

/// Encodes standard ERC-4626 `deposit(assets, receiver)`.
#[must_use]
pub fn encode_erc4626_deposit(assets: U256, receiver: Address) -> Bytes {
    Bytes::from(erc4626_abi::depositCall { assets, receiver }.abi_encode())
}

/// Encodes standard ERC-4626 `withdraw(assets, receiver, owner)`.
#[must_use]
pub fn encode_erc4626_withdraw(assets: U256, receiver: Address, owner: Address) -> Bytes {
    Bytes::from(
        erc4626_abi::withdrawCall {
            assets,
            receiver,
            owner,
        }
        .abi_encode(),
    )
}

/// Encodes standard ERC-4626 `redeem(shares, receiver, owner)`.
#[must_use]
pub fn encode_erc4626_redeem(shares: U256, receiver: Address, owner: Address) -> Bytes {
    Bytes::from(
        erc4626_abi::redeemCall {
            shares,
            receiver,
            owner,
        }
        .abi_encode(),
    )
}

/// Cooldown lock state for liquid-staking / yield-staking vaults such as Ethena `sUSDe`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed cooldown lock classification for staking valuation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CooldownStatus {
    /// No active cooldown lock; shares can be traded or redeemed normally.
    Liquid,
    /// Shares are locked in an unstaking cooldown until `unlock_timestamp`.
    LockedUntil {
        /// Unix timestamp in seconds when assets become claimable.
        unlock_timestamp: u64,
    },
}

/// Converts a non-rebasing LST balance (`wstETH`, `rETH`, `cbETH`, `weETH`, `sUSDe`, `LBTC`) to
/// underlying base-asset units using its `1e18` exchange rate (`stEthPerToken()`,
/// `getExchangeRate()`), rounded DOWN.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `exchange_rate_wad == 0`.
pub fn lst_shares_to_underlying(
    lst_balance: U256,
    exchange_rate_wad: U256,
) -> Result<U256, ProtocolError> {
    if exchange_rate_wad.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "LST exchange_rate_wad must be non-zero",
        ));
    }
    mul_wad_down(lst_balance, exchange_rate_wad)
}

/// Converts underlying asset units into non-rebasing LST shares using its `1e18` exchange rate,
/// rounded DOWN.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `exchange_rate_wad == 0`.
pub fn underlying_to_lst_shares(
    underlying_amount: U256,
    exchange_rate_wad: U256,
) -> Result<U256, ProtocolError> {
    if exchange_rate_wad.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "LST exchange_rate_wad must be non-zero",
        ));
    }
    mul_div_down(underlying_amount, WAD, exchange_rate_wad)
}

/// Classifies the [`ValuationOutcome`] of a liquid-staking position at `now_timestamp`.
#[must_use]
pub const fn lst_valuation_outcome(
    protocol: ProtocolId,
    cooldown: CooldownStatus,
    now_timestamp: u64,
) -> ValuationOutcome {
    let _ = protocol;
    match cooldown {
        CooldownStatus::Liquid => ValuationOutcome::Valued,
        CooldownStatus::LockedUntil { unlock_timestamp } => {
            if now_timestamp < unlock_timestamp {
                ValuationOutcome::Locked
            } else {
                ValuationOutcome::Valued
            }
        }
    }
}

/// Encodes Lido `wstETH.wrap(stETHAmount)`.
#[must_use]
pub fn encode_wsteth_wrap(steth_amount: U256) -> Bytes {
    Bytes::from(
        tier2_abi::wrapCall {
            stETHAmount: steth_amount,
        }
        .abi_encode(),
    )
}

/// Encodes Lido `wstETH.unwrap(wstETHAmount)`.
#[must_use]
pub fn encode_wsteth_unwrap(wsteth_amount: U256) -> Bytes {
    Bytes::from(
        tier2_abi::unwrapCall {
            wstETHAmount: wsteth_amount,
        }
        .abi_encode(),
    )
}

/// Returns the canonical manifest contract ID for WETH9 on `chain` (if pinned in manifest).
#[must_use]
pub const fn weth_manifest_id(chain: Chain) -> Option<&'static str> {
    match chain {
        Chain::EthereumMainnet => Some("weth_eth"),
        Chain::Base => Some("weth_base"),
        Chain::Optimism | Chain::ArbitrumOne => None,
    }
}
