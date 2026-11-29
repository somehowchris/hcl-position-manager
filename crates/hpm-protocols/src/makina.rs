//! Clean-room Makina Finance (`ADR-017`) vault, periphery, and dialect helpers (`SPEC-05 §4.9`).
//!
//! Covers `Machine`, `Depositor`, `Redeemer`, `SecurityModule`, `Caliber`, and the
//! `MediciV1`/`MakinaCoreV2`/`MakinaX` dialects with zero vendored BUSL-1.1 code.

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{MakinaDialect, ValuationOutcome};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};

use crate::abi::{makina as makina_abi, makina_sm as makina_sm_abi};
use crate::error::ProtocolError;
use crate::math::fixed::{BPS_DENOM, WAD, mul_div, mul_div_up};

/// Maximum state slots addressable by a Makina/Medici MSB-first `uint128` state bitmap (`128`).
pub const MAKINA_MAX_STATE_SLOTS: usize = 128;

/// Clean-room dialect metadata distinguishing `MediciV1`, `MakinaCoreV2`, and `MakinaX`
/// execution/accounting semantics (`SPEC-05 §4.9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MakinaDialectMetadata {
    /// Target execution verifier dialect.
    pub dialect: MakinaDialect,
    /// Human-readable dialect summary (`&'static str`, zero heap allocation).
    pub summary: &'static str,
    /// Whether Merkle leaf verification uses `OpenZeppelin` double-hashing (`keccak(keccak(abi.encode(...)))`).
    pub double_hashed_leaf: bool,
    /// Maximum mutable Weiroll state slots supported by the `uint128` MSB-first bitmap (`128`).
    pub max_state_slots: usize,
}

/// Returns clean-room dialect metadata for `MediciV1`, `MakinaCoreV2`, or `MakinaX`.
#[must_use]
pub const fn makina_dialect_metadata(dialect: MakinaDialect) -> MakinaDialectMetadata {
    match dialect {
        MakinaDialect::MediciV1 => MakinaDialectMetadata {
            dialect,
            summary: "MediciV1 Executor: single-hashed leaf keccak(commandsHash || stateHash || abi.encode(uint128)) with MSB-first bitmap",
            double_hashed_leaf: false,
            max_state_slots: MAKINA_MAX_STATE_SLOTS,
        },
        MakinaDialect::MakinaCoreV2 => MakinaDialectMetadata {
            dialect,
            summary: "MakinaCoreV2 Caliber: OpenZeppelin double-hashed 9-field instruction leaf + Machine/Depositor/Redeemer/SecurityModule",
            double_hashed_leaf: true,
            max_state_slots: MAKINA_MAX_STATE_SLOTS,
        },
        MakinaDialect::MakinaX => MakinaDialectMetadata {
            dialect,
            summary: "MakinaX Safe-module WeirollComponent: OpenZeppelin double-hashed instruction leaf with 1-word accountForPosition return",
            double_hashed_leaf: true,
            max_state_slots: MAKINA_MAX_STATE_SLOTS,
        },
    }
}

/// Computes the MSB-first `uint128` bitmap bit for SSA state slot index `slot_idx` (`0..128`),
/// strictly rejecting `slot_idx >= 128` to prevent shift underflow (`SPEC-05 §4.9`).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `slot_idx >= 128`.
pub fn makina_msb_bitmap_bit(slot_idx: usize) -> Result<u128, ProtocolError> {
    if slot_idx >= MAKINA_MAX_STATE_SLOTS {
        return Err(ProtocolError::InvalidParameters(
            "Makina MSB-first state bitmap slot index must be < 128",
        ));
    }
    let shift = 127usize
        .checked_sub(slot_idx)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let shift_u32 =
        u32::try_from(shift).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    Ok(1u128 << shift_u32)
}

/// Makina Machine vault accounting snapshot (`SPEC-05 §4.9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MakinaMachineState {
    /// Latest accounting AUM (`Machine.lastTotalAum()`) in accounting token units.
    pub last_total_aum: U256,
    /// Total outstanding `ShareToken` supply.
    pub total_share_supply: U256,
    /// Optional share-supply cap (`Machine.shareLimit()`).
    pub share_limit: U256,
    /// Maximum allowed share-price change rate in basis points per update (`0..=10_000`).
    pub max_share_price_change_bps: u32,
}

impl MakinaMachineState {
    /// Computes exact Machine NAV per share (`1e18` WAD, rounded DOWN).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] on overflow.
    pub fn share_price_wad(&self) -> Result<U256, ProtocolError> {
        if self.total_share_supply.is_zero() {
            return Ok(WAD);
        }
        mul_div(
            self.last_total_aum,
            WAD,
            self.total_share_supply,
            Rounding::Down,
        )
    }

    /// Converts accounting assets into Machine shares (`Machine.convertToShares`, rounded DOWN),
    /// enforcing `share_limit` capacity if `share_limit > 0`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
    /// [`ProtocolError::CapacityCapExceeded`], or [`ProtocolError::Math`].
    pub fn convert_to_shares(&self, assets: U256) -> Result<U256, ProtocolError> {
        if assets.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        let minted = if self.total_share_supply.is_zero() {
            if self.last_total_aum.is_zero() {
                assets
            } else {
                let denom = self
                    .last_total_aum
                    .checked_add(U256::from(1u64))
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                mul_div(assets, U256::from(1u64), denom, Rounding::Down)?
            }
        } else if self.last_total_aum.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Makina Machine is insolvent (lastTotalAum == 0 with non-zero totalSupply)",
            });
        } else {
            mul_div(
                assets,
                self.total_share_supply,
                self.last_total_aum,
                Rounding::Down,
            )?
        };
        if !self.share_limit.is_zero() {
            let post_supply = self
                .total_share_supply
                .checked_add(minted)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            if post_supply > self.share_limit {
                return Err(ProtocolError::CapacityCapExceeded {
                    requested: minted,
                    max_allowed: self.share_limit.saturating_sub(self.total_share_supply),
                });
            }
        }
        Ok(minted)
    }

    /// Converts Machine shares into accounting token NAV (`Machine.convertToAssets`, rounded DOWN).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Math`] on overflow.
    pub fn convert_to_assets(&self, shares: U256) -> Result<U256, ProtocolError> {
        if shares.is_zero() {
            return Ok(U256::ZERO);
        }
        if self.total_share_supply.is_zero() {
            return Ok(shares);
        }
        mul_div(
            shares,
            self.last_total_aum,
            self.total_share_supply,
            Rounding::Down,
        )
    }
}

/// Makina `SecurityModule` staking & cooldown receipt snapshot (`SPEC-05 §4.9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MakinaSecurityModuleState {
    /// Active staked `SecurityModule` shares.
    pub staked_shares: U256,
    /// Shares currently locked in an `SMCooldownReceipt` NFT.
    pub cooldown_shares: U256,
    /// Unix timestamp in seconds when the cooldown NFT becomes redeemable (`0` if none active).
    pub cooldown_unlock_timestamp: u64,
    /// Maximum slashable fraction in basis points (`SecurityModule.maxSlashableBps()`).
    pub max_slashable_bps: u32,
}

impl MakinaSecurityModuleState {
    /// Determines whether a `SecurityModule` position is currently [`ValuationOutcome::Locked`]
    /// due to an active cooldown receipt (`SPEC-05 §4.9`).
    #[must_use]
    pub const fn valuation_outcome(&self, now_timestamp: u64) -> ValuationOutcome {
        let limbs = self.cooldown_shares.as_limbs();
        let has_cooldown = (limbs[0] | limbs[1] | limbs[2] | limbs[3]) != 0;
        if has_cooldown && now_timestamp < self.cooldown_unlock_timestamp {
            ValuationOutcome::Locked
        } else {
            ValuationOutcome::Valued
        }
    }

    /// Computes the worst-case slashable exposure (`ceil(value_base * max_slashable_bps / 10_000)`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidParameters`] if `max_slashable_bps > 10_000`.
    pub fn max_slashable_exposure(&self, position_value: U256) -> Result<U256, ProtocolError> {
        if self.max_slashable_bps > BPS_DENOMINATOR {
            return Err(ProtocolError::InvalidParameters(
                "Makina SecurityModule max_slashable_bps must be <= 10_000",
            ));
        }
        mul_div_up(
            position_value,
            U256::from(self.max_slashable_bps),
            BPS_DENOM,
        )
    }
}

/// Encodes `Depositor.deposit` / `Machine.deposit(assets, receiver, minShares, referralCode)`.
#[must_use]
pub fn encode_makina_deposit(
    assets: U256,
    receiver: Address,
    min_shares: U256,
    referral_code: B256,
) -> Bytes {
    Bytes::from(
        makina_abi::depositCall {
            assets,
            receiver,
            minShares: min_shares,
            referralCode: referral_code,
        }
        .abi_encode(),
    )
}

/// Encodes `Machine.redeem(shares, receiver, minAssets)`.
#[must_use]
pub fn encode_makina_redeem(shares: U256, receiver: Address, min_assets: U256) -> Bytes {
    Bytes::from(
        makina_abi::redeemCall {
            shares,
            receiver,
            minAssets: min_assets,
        }
        .abi_encode(),
    )
}

/// Encodes `Redeemer.requestRedeem(shares, receiver, minAssets)` (async epoch queue).
#[must_use]
pub fn encode_makina_request_redeem(shares: U256, receiver: Address, min_assets: U256) -> Bytes {
    Bytes::from(
        makina_abi::requestRedeemCall {
            shares,
            receiver,
            minAssets: min_assets,
        }
        .abi_encode(),
    )
}

/// Encodes `Redeemer.claimAssets(requestId)`.
#[must_use]
pub fn encode_makina_claim_assets(request_id: U256) -> Bytes {
    Bytes::from(
        makina_abi::claimAssetsCall {
            requestId: request_id,
        }
        .abi_encode(),
    )
}

/// Encodes `SecurityModule.lock(shares, receiver, minOut)`.
#[must_use]
pub fn encode_makina_sm_lock(shares: U256, receiver: Address, min_out: U256) -> Bytes {
    Bytes::from(
        makina_sm_abi::lockCall {
            shares,
            receiver,
            minOut: min_out,
        }
        .abi_encode(),
    )
}

/// Encodes `SecurityModule.startCooldown(shares, receiver)`.
#[must_use]
pub fn encode_makina_sm_start_cooldown(shares: U256, receiver: Address) -> Bytes {
    Bytes::from(makina_sm_abi::startCooldownCall { shares, receiver }.abi_encode())
}

/// Encodes `SecurityModule.redeem(receiptId, minAssets)`.
#[must_use]
pub fn encode_makina_sm_redeem(receipt_id: U256, min_assets: U256) -> Bytes {
    Bytes::from(
        makina_sm_abi::redeemCall {
            receiptId: receipt_id,
            minAssets: min_assets,
        }
        .abi_encode(),
    )
}
