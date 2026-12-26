//! Exact `U256` ERC-4626 tokenized vault & LST conversion-edge math (`SPEC-06 §5.2`).
//!
//! Enforces:
//! - Strict `VaultPauseState` checks (`DepositsPaused`, `RedemptionsPaused`, `FullyPaused`)
//! - Strict `maxDeposit` / `maxRedeem` capacity cap enforcement
//! - Exact ERC-4626 directional rounding (`Rounding::Down` on `previewDeposit`/`previewRedeem`,
//!   `Rounding::Up` on `previewMint`/`previewWithdraw` and fee deductions).

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::{VaultPauseState, WrapperMode};

use crate::error::ProtocolError;
use crate::math::fixed::{BPS_DENOM, mul_div, mul_div_up};
use crate::math::univ2::u256_to_u128;

/// Basis-point denominator in `u128` (`10_000 = 100%`).
const BPS_DENOM_U128: u128 = 10_000;

/// Computes `ceil(amount * fee_bps / 10_000)` using a zero-fee / `u128` fast path with exact
/// `U256` fallback on overflow.
#[inline]
fn compute_bps_fee_up(amount: U256, fee_bps: u16) -> Result<U256, ProtocolError> {
    if fee_bps == 0 || amount.is_zero() {
        return Ok(U256::ZERO);
    }
    if let Some(amt_u128) = u256_to_u128(amount)
        && let Some(prod) = amt_u128.checked_mul(u128::from(fee_bps))
    {
        return Ok(U256::from(prod.div_ceil(BPS_DENOM_U128)));
    }
    mul_div_up(amount, U256::from(fee_bps), BPS_DENOM)
}

/// Estimated gas for a standard ERC-4626 `deposit` / `redeem` edge.
pub const ERC4626_EDGE_GAS: u64 = 95_000;

/// Explicit ERC-4626 conversion direction (zero bool parameters!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-direction ERC-4626 vault conversion enum"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultDirection {
    /// Converting underlying `asset -> share` (`deposit`).
    Deposit,
    /// Converting vault `share -> asset` (`redeem`).
    Redeem,
}

/// Snapshot state of an ERC-4626 / LST conversion edge mirroring `hpm_pool_state::Erc4626EdgeSoA`.
///
/// **Capacity semantics (`M17`):**
/// - `max_deposit` is the vault-wide deposit cap (`maxDeposit(receiver)` when unbounded/global).
/// - `max_redeem` is strictly the **vault-wide available redemption liquidity in share units**
///   (e.g., `convertToShares(min(underlying.balanceOf(vault), totalAssets))`, or `0` when
///   redemptions are paused — NEVER per-owner `maxRedeem(address(0))`, which returns `0` on
///   standard ERC-4626 vaults for an address holding zero shares).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erc4626EdgeState {
    /// Total underlying assets (`totalAssets()`).
    pub total_assets: U256,
    /// Total vault share supply (`totalSupply()`).
    pub total_supply: U256,
    /// Instantaneous vault-wide deposit cap (`maxDeposit()`).
    pub max_deposit: U256,
    /// Vault-wide available redeem liquidity in share units (NOT `maxRedeem(address(0))`).
    pub max_redeem: U256,
    /// Entry spread in basis points of the gross deposit (`0..10_000`).
    pub entry_fee_bps: u16,
    /// Exit spread in basis points of pre-fee redemption assets (`0..10_000`).
    pub exit_fee_bps: u16,
    /// Vault operational pause state.
    pub pause_state: VaultPauseState,
}

/// Computes vault-wide available ERC-4626 redemption liquidity in share units (`M17`), replacing
/// broken `maxRedeem(address(0))` probing with actual liquid underlying availability.
///
/// Returns `Ok(U256::ZERO)` when redemptions are paused or the vault has zero supply/assets;
/// otherwise returns `convert_to_shares(min(underlying_vault_balance, total_assets), ..., Down)`
/// clamped to `total_supply`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on arithmetic overflow.
pub fn vault_wide_max_redeem_shares(
    underlying_vault_balance: U256,
    total_assets: U256,
    total_supply: U256,
    pause_state: VaultPauseState,
) -> Result<U256, ProtocolError> {
    if matches!(
        pause_state,
        VaultPauseState::FullyPaused | VaultPauseState::RedemptionsPaused
    ) || total_supply.is_zero()
        || total_assets.is_zero()
    {
        return Ok(U256::ZERO);
    }
    let liquid_assets = underlying_vault_balance.min(total_assets);
    if liquid_assets.is_zero() {
        return Ok(U256::ZERO);
    }
    let shares = convert_to_shares(liquid_assets, total_assets, total_supply, Rounding::Down)?;
    Ok(shares.min(total_supply))
}

/// Result of quoting an ERC-4626 directed conversion edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erc4626Quote {
    /// Exact input amount consumed (`assets` on `Deposit`, `shares` on `Redeem`).
    pub amount_in: U256,
    /// Exact output amount received (`shares` on `Deposit`, `assets` on `Redeem`, rounded down).
    pub amount_out: U256,
    /// Fee charged (in input units on `Deposit`, output units on `Redeem`).
    pub fee_paid: U256,
    /// Post-conversion vault state with updated totals and remaining cap headroom.
    pub post_state: Erc4626EdgeState,
}

/// Standard ERC-4626 `convertToShares` with explicit [`Rounding`].
///
/// - Empty vault (`total_supply == 0 && total_assets == 0`): 1:1 bootstrap (`assets`).
/// - Drained/insolvent vault (`total_supply > 0 && total_assets == 0`): fails closed with
///   [`ProtocolError::InsufficientLiquidity`] rather than silently minting 1:1 into an insolvent vault.
/// - Donated empty vault (`total_supply == 0 && total_assets > 0`): uses `OpenZeppelin` `+1`
///   virtual offset (`assets * 1 / (total_assets + 1)`) so deposits are never quoted 1:1 on a
///   pre-seeded/inflation-attacked vault.
///
/// # Errors
///
/// Returns [`ProtocolError::InsufficientLiquidity`] on insolvent vaults or
/// [`ProtocolError::Math`] on overflow.
pub fn convert_to_shares(
    assets: U256,
    total_assets: U256,
    total_supply: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if total_supply.is_zero() {
        if total_assets.is_zero() {
            return Ok(assets);
        }
        if let (Some(assets_u128), Some(ta_u128)) =
            (u256_to_u128(assets), u256_to_u128(total_assets))
            && let Some(denom) = ta_u128.checked_add(1)
        {
            let q = match rounding {
                Rounding::Down => assets_u128 / denom,
                Rounding::Up => assets_u128.div_ceil(denom),
            };
            return Ok(U256::from(q));
        }
        let denom = total_assets
            .checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return mul_div(assets, U256::from(1u64), denom, rounding);
    }
    if total_assets.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "ERC-4626 vault is insolvent (totalAssets == 0 with non-zero totalSupply)",
        });
    }
    if assets.is_zero() {
        return Ok(U256::ZERO);
    }
    if total_supply == total_assets {
        return Ok(assets);
    }
    if let (Some(assets_u128), Some(ts_u128), Some(ta_u128)) = (
        u256_to_u128(assets),
        u256_to_u128(total_supply),
        u256_to_u128(total_assets),
    ) && let Some(prod) = assets_u128.checked_mul(ts_u128)
    {
        let shares_u128 = match rounding {
            Rounding::Down => prod / ta_u128,
            Rounding::Up => prod.div_ceil(ta_u128),
        };
        return Ok(U256::from(shares_u128));
    }
    mul_div(assets, total_supply, total_assets, rounding)
}

/// Standard ERC-4626 `convertToAssets` with explicit [`Rounding`].
///
/// - Drained/insolvent vault (`total_supply > 0 && total_assets == 0`): returns `Ok(U256::ZERO)`.
/// - Empty vault (`total_supply == 0 && total_assets == 0`): 1:1 bootstrap (`shares`).
/// - Donated empty vault (`total_supply == 0 && total_assets > 0`): returns `Ok(U256::ZERO)`
///   conservatively because zero shares are outstanding.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
pub fn convert_to_assets(
    shares: U256,
    total_assets: U256,
    total_supply: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if total_supply.is_zero() {
        return if total_assets.is_zero() {
            Ok(shares)
        } else {
            Ok(U256::ZERO)
        };
    }
    if total_assets.is_zero() || shares.is_zero() {
        return Ok(U256::ZERO);
    }
    if total_assets == total_supply {
        return Ok(shares);
    }
    if let (Some(shares_u128), Some(ta_u128), Some(ts_u128)) = (
        u256_to_u128(shares),
        u256_to_u128(total_assets),
        u256_to_u128(total_supply),
    ) && let Some(prod) = shares_u128.checked_mul(ta_u128)
    {
        let assets_u128 = match rounding {
            Rounding::Down => prod / ts_u128,
            Rounding::Up => prod.div_ceil(ts_u128),
        };
        return Ok(U256::from(assets_u128));
    }
    mul_div(shares, total_assets, total_supply, rounding)
}

/// Quotes an exact-input ERC-4626 conversion edge (`Deposit` or `Redeem`) enforcing pause state,
/// capacity caps, entry/exit fees, and strict `Rounding::Down` on user output.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::PoolPaused`],
/// [`ProtocolError::CapacityCapExceeded`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
#[expect(
    clippy::too_many_lines,
    reason = "symmetric Deposit and Redeem exact-rounding ERC-4626 conversion dispatch"
)]
pub fn quote_erc4626_edge(
    state: &Erc4626EdgeState,
    direction: VaultDirection,
    amount_in: U256,
) -> Result<Erc4626Quote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }

    match (state.pause_state, direction) {
        (VaultPauseState::FullyPaused, _)
        | (VaultPauseState::DepositsPaused, VaultDirection::Deposit)
        | (VaultPauseState::RedemptionsPaused, VaultDirection::Redeem) => {
            return Err(ProtocolError::PoolPaused { pool_id: None });
        }
        _ => {}
    }

    match direction {
        VaultDirection::Deposit => {
            if u32::from(state.entry_fee_bps) >= 10_000 {
                return Err(ProtocolError::InvalidParameters(
                    "ERC-4626 entry_fee_bps must be < 10_000",
                ));
            }
            if amount_in > state.max_deposit {
                return Err(ProtocolError::CapacityCapExceeded {
                    requested: amount_in,
                    max_allowed: state.max_deposit,
                });
            }
            let fee_paid = compute_bps_fee_up(amount_in, state.entry_fee_bps)?;
            let net_assets = if fee_paid.is_zero() {
                amount_in
            } else {
                amount_in
                    .checked_sub(fee_paid)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
            };
            let shares_out = convert_to_shares(
                net_assets,
                state.total_assets,
                state.total_supply,
                Rounding::Down,
            )?;

            let mut post = *state;
            post.total_assets = post
                .total_assets
                .checked_add(net_assets)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            post.total_supply = post
                .total_supply
                .checked_add(shares_out)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            post.max_deposit = post.max_deposit.saturating_sub(amount_in);

            Ok(Erc4626Quote {
                amount_in,
                amount_out: shares_out,
                fee_paid,
                post_state: post,
            })
        }
        VaultDirection::Redeem => {
            if u32::from(state.exit_fee_bps) >= 10_000 {
                return Err(ProtocolError::InvalidParameters(
                    "ERC-4626 exit_fee_bps must be < 10_000",
                ));
            }
            if amount_in > state.max_redeem {
                return Err(ProtocolError::CapacityCapExceeded {
                    requested: amount_in,
                    max_allowed: state.max_redeem,
                });
            }
            if amount_in > state.total_supply {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "redeem shares exceed ERC-4626 totalSupply",
                });
            }
            let gross_assets = convert_to_assets(
                amount_in,
                state.total_assets,
                state.total_supply,
                Rounding::Down,
            )?;
            let fee_paid = compute_bps_fee_up(gross_assets, state.exit_fee_bps)?;
            let net_assets = if fee_paid.is_zero() {
                gross_assets
            } else {
                gross_assets.saturating_sub(fee_paid)
            };
            if gross_assets > state.total_assets {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "redeem assets exceed ERC-4626 totalAssets",
                });
            }

            let mut post = *state;
            post.total_assets = post
                .total_assets
                .checked_sub(net_assets)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            post.total_supply = post
                .total_supply
                .checked_sub(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            post.max_redeem = post.max_redeem.saturating_sub(amount_in);

            Ok(Erc4626Quote {
                amount_in,
                amount_out: net_assets,
                fee_paid,
                post_state: post,
            })
        }
    }
}

/// Quotes an exact-input ERC-4626 / LST / Balancer buffer / Convex wrapper edge honoring its
/// [`WrapperMode`]:
/// - [`WrapperMode::Standard4626`]: standard bidirectional ERC-4626 (`deposit` / `redeem`)
/// - [`WrapperMode::OneWayMintOnly`]: permits `Deposit` only; **fails closed** on `Redeem`
///   (e.g., irreversible `CRV -> cvxCRV` via Convex `CrvDepositor`)
/// - [`WrapperMode::LinearRate`]: fixed/oracle linear exchange rate (`total_assets / total_supply`,
///   e.g., `wstETH`, `rETH`, Balancer v3 ERC-4626 buffers) preserving the oracle ratio across hops
///   while decrementing instantaneous `max_deposit`/`max_redeem` caps
/// - [`WrapperMode::ConvexCurveBooster`]: 1:1 `CurveLP <-> cvxDepositToken` wrap/unwrap enforcing
///   pause states, caps, and entry/exit fees.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] on reverse redemption of
/// [`WrapperMode::OneWayMintOnly`], or propagates any error from [`quote_erc4626_edge`].
pub fn quote_erc4626_with_mode(
    state: &Erc4626EdgeState,
    mode: WrapperMode,
    direction: VaultDirection,
    amount_in: U256,
) -> Result<Erc4626Quote, ProtocolError> {
    match mode {
        WrapperMode::Standard4626 => quote_erc4626_edge(state, direction, amount_in),
        WrapperMode::OneWayMintOnly => match direction {
            VaultDirection::Deposit => {
                quote_erc4626_edge(state, VaultDirection::Deposit, amount_in)
            }
            VaultDirection::Redeem => Err(ProtocolError::InvalidParameters(
                "OneWayMintOnly wrapper does not permit reverse redemption",
            )),
        },
        WrapperMode::LinearRate => {
            // Preserve the fixed/oracle exchange rate `(total_assets, total_supply)` across
            // sequential hops while enforcing pause states, caps, fees, and Rounding::Down.
            let mut quote = quote_erc4626_edge(state, direction, amount_in)?;
            quote.post_state.total_assets = state.total_assets;
            quote.post_state.total_supply = state.total_supply;
            Ok(quote)
        }
        WrapperMode::ConvexCurveBooster => {
            // Convex Booster wraps/unwraps Curve LP tokens 1:1 (or at stored total_assets/total_supply
            // when configured as a reward wrapper) with standard pause & capacity guards.
            quote_erc4626_edge(state, direction, amount_in)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_and_redeem_apply_their_own_spread() {
        let state = Erc4626EdgeState {
            total_assets: U256::from(20_000u32),
            total_supply: U256::from(10_000u32),
            max_deposit: U256::MAX,
            max_redeem: U256::from(10_000u32),
            entry_fee_bps: 100,
            exit_fee_bps: 200,
            pause_state: VaultPauseState::Active,
        };
        let input = U256::from(1_000u16);
        let deposit = quote_erc4626_edge(&state, VaultDirection::Deposit, input).unwrap();
        assert_eq!(deposit.fee_paid, U256::from(10u8));
        assert_eq!(deposit.amount_out, U256::from(495u16));
        let redeem = quote_erc4626_edge(&state, VaultDirection::Redeem, input).unwrap();
        assert_eq!(redeem.fee_paid, U256::from(40u8));
        assert_eq!(redeem.amount_out, U256::from(1_960u16));
    }

    fn convert_to_shares_reference(
        assets: U256,
        total_assets: U256,
        total_supply: U256,
        rounding: Rounding,
    ) -> Result<U256, ProtocolError> {
        if total_supply.is_zero() {
            if total_assets.is_zero() {
                return Ok(assets);
            }
            let denom = total_assets
                .checked_add(U256::from(1u64))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            return mul_div(assets, U256::from(1u64), denom, rounding);
        }
        if total_assets.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "ERC-4626 vault is insolvent (totalAssets == 0 with non-zero totalSupply)",
            });
        }
        mul_div(assets, total_supply, total_assets, rounding)
    }

    fn convert_to_assets_reference(
        shares: U256,
        total_assets: U256,
        total_supply: U256,
        rounding: Rounding,
    ) -> Result<U256, ProtocolError> {
        if total_supply.is_zero() {
            return if total_assets.is_zero() {
                Ok(shares)
            } else {
                Ok(U256::ZERO)
            };
        }
        if total_assets.is_zero() {
            return Ok(U256::ZERO);
        }
        mul_div(shares, total_assets, total_supply, rounding)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact mirror of Deposit/Redeem ERC-4626 reference specification for differential testing"
    )]
    fn quote_erc4626_edge_reference(
        state: &Erc4626EdgeState,
        direction: VaultDirection,
        amount_in: U256,
    ) -> Result<Erc4626Quote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        match (state.pause_state, direction) {
            (VaultPauseState::FullyPaused, _)
            | (VaultPauseState::DepositsPaused, VaultDirection::Deposit)
            | (VaultPauseState::RedemptionsPaused, VaultDirection::Redeem) => {
                return Err(ProtocolError::PoolPaused { pool_id: None });
            }
            _ => {}
        }
        match direction {
            VaultDirection::Deposit => {
                if u32::from(state.entry_fee_bps) >= 10_000 {
                    return Err(ProtocolError::InvalidParameters(
                        "ERC-4626 entry_fee_bps must be < 10_000",
                    ));
                }
                if amount_in > state.max_deposit {
                    return Err(ProtocolError::CapacityCapExceeded {
                        requested: amount_in,
                        max_allowed: state.max_deposit,
                    });
                }
                let fee_paid = mul_div_up(amount_in, U256::from(state.entry_fee_bps), BPS_DENOM)?;
                let net_assets = amount_in
                    .checked_sub(fee_paid)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                let shares_out = convert_to_shares_reference(
                    net_assets,
                    state.total_assets,
                    state.total_supply,
                    Rounding::Down,
                )?;
                let mut post = *state;
                post.total_assets = post
                    .total_assets
                    .checked_add(net_assets)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                post.total_supply = post
                    .total_supply
                    .checked_add(shares_out)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                post.max_deposit = post.max_deposit.saturating_sub(amount_in);
                Ok(Erc4626Quote {
                    amount_in,
                    amount_out: shares_out,
                    fee_paid,
                    post_state: post,
                })
            }
            VaultDirection::Redeem => {
                if u32::from(state.exit_fee_bps) >= 10_000 {
                    return Err(ProtocolError::InvalidParameters(
                        "ERC-4626 exit_fee_bps must be < 10_000",
                    ));
                }
                if amount_in > state.max_redeem {
                    return Err(ProtocolError::CapacityCapExceeded {
                        requested: amount_in,
                        max_allowed: state.max_redeem,
                    });
                }
                if amount_in > state.total_supply {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "redeem shares exceed ERC-4626 totalSupply",
                    });
                }
                let gross_assets = convert_to_assets_reference(
                    amount_in,
                    state.total_assets,
                    state.total_supply,
                    Rounding::Down,
                )?;
                let fee_paid = mul_div_up(gross_assets, U256::from(state.exit_fee_bps), BPS_DENOM)?;
                let net_assets = gross_assets.saturating_sub(fee_paid);
                if gross_assets > state.total_assets {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "redeem assets exceed ERC-4626 totalAssets",
                    });
                }
                let mut post = *state;
                post.total_assets = post
                    .total_assets
                    .checked_sub(net_assets)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                post.total_supply = post
                    .total_supply
                    .checked_sub(amount_in)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                post.max_redeem = post.max_redeem.saturating_sub(amount_in);
                Ok(Erc4626Quote {
                    amount_in,
                    amount_out: net_assets,
                    fee_paid,
                    post_state: post,
                })
            }
        }
    }

    #[test]
    fn erc4626_conversions_and_quotes_match_u256_reference_across_boundaries() {
        let vals = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(999u64),
            U256::from(10_000u64),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(u64::MAX),
            U256::from(u128::from(u64::MAX) + 1),
            U256::from(123_456_789_012_345_678_901_234_567u128),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::from(1u64),
            U256::MAX / U256::from(2u64),
            U256::MAX,
        ];

        // Exhaustive virtual-offset, 1:1, u128 boundary, and U256 fallback conversion parity.
        for &amt in &vals {
            for &ta in &vals {
                for &ts in &vals {
                    for rounding in [Rounding::Down, Rounding::Up] {
                        assert_eq!(
                            convert_to_shares(amt, ta, ts, rounding).map_err(|e| format!("{e:?}")),
                            convert_to_shares_reference(amt, ta, ts, rounding)
                                .map_err(|e| format!("{e:?}")),
                            "convert_to_shares parity mismatch for amt={amt}, ta={ta}, ts={ts}, rounding={rounding:?}"
                        );
                        assert_eq!(
                            convert_to_assets(amt, ta, ts, rounding).map_err(|e| format!("{e:?}")),
                            convert_to_assets_reference(amt, ta, ts, rounding)
                                .map_err(|e| format!("{e:?}")),
                            "convert_to_assets parity mismatch for amt={amt}, ta={ta}, ts={ts}, rounding={rounding:?}"
                        );
                    }
                }
            }
        }

        // Quote parity across 0-fee vs non-zero-fee, virtual offset, and U256 overflow boundaries.
        let fees = [0u16, 1, 30, 250, 9_999, 10_000];
        let vault_pairs = [
            (U256::ZERO, U256::ZERO),
            (U256::from(1_000u64), U256::ZERO),
            (U256::from(u128::MAX), U256::ZERO),
            (U256::MAX, U256::ZERO),
            (
                U256::from(1_500_000_000_000_000_000_000_000u128),
                U256::from(1_200_000_000_000_000_000_000_000u128),
            ),
            (U256::from(u128::MAX), U256::from(u128::MAX - 1_000_000)),
            (
                U256::from(u128::MAX) + U256::from(10_000u64),
                U256::from(u128::MAX) + U256::from(5_000u64),
            ),
            (U256::MAX / U256::from(2u64), U256::MAX / U256::from(3u64)),
        ];
        for &(ta, ts) in &vault_pairs {
            for &entry_fee in &fees {
                for &exit_fee in &[0u16, 15, 9_999] {
                    let state = Erc4626EdgeState {
                        total_assets: ta,
                        total_supply: ts,
                        max_deposit: U256::MAX,
                        max_redeem: U256::MAX,
                        entry_fee_bps: entry_fee,
                        exit_fee_bps: exit_fee,
                        pause_state: VaultPauseState::Active,
                    };
                    for &amt in &[
                        U256::ZERO,
                        U256::from(1u64),
                        U256::from(10_001u64),
                        U256::from(1_000_000_000_000_000_000u128),
                        U256::from(u128::MAX / 10_000 + 1),
                        U256::from(u128::MAX),
                        U256::from(u128::MAX) + U256::from(7u64),
                    ] {
                        for dir in [VaultDirection::Deposit, VaultDirection::Redeem] {
                            assert_eq!(
                                quote_erc4626_edge(&state, dir, amt).map_err(|e| format!("{e:?}")),
                                quote_erc4626_edge_reference(&state, dir, amt)
                                    .map_err(|e| format!("{e:?}")),
                                "quote_erc4626_edge parity mismatch for ta={ta}, ts={ts}, entry={entry_fee}, exit={exit_fee}, dir={dir:?}, amt={amt}"
                            );
                        }
                    }
                }
            }
        }
    }
}
