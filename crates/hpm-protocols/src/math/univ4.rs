//! Uniswap v4 singleton `PoolManager` helpers (`SPEC-05 §4.10`):
//! - `PoolKey` -> `PoolId = keccak256(abi.encode(PoolKey))`
//! - Native ETH currency representation `Currency(Address::ZERO)`
//! - Closed `HookPolicy` classification over the lowest 14 permission bits of `hooks`
//! - `StateView` / `StateLibrary` `extsload` storage slot derivation (`POOLS_SLOT = 6`)
//! - Hook-policy-guarded exact CLMM swap dispatch.

use alloy_primitives::{Address, B256, I256, U256, keccak256};
use hpm_pool_state::{HookPolicy, SingletonVariant, UniV4PoolKey};

use crate::error::ProtocolError;
use crate::math::clmm::{
    ClmmFeeSplit, ClmmPoolView, ClmmSwapQuote, ComputePostTick, PreparedClmmQ96, SwapDirection,
    composite_swap_fee_ppm, quote_clmm_with_fee_split,
};

/// Base execution gas for a `PancakeSwap` Infinity CL singleton swap.
pub const PANCAKE_INFINITY_CL_BASE_GAS: u64 = 120_000;

/// Native ETH `Currency` sentinel in Uniswap v4 (`Currency.wrap(address(0))`).
pub const NATIVE_CURRENCY: Address = Address::ZERO;

/// Dynamic-fee bit inside Uniswap v4 `PoolKey.fee` (`uint24`, bit 23 = `0x800000`).
pub const DYNAMIC_FEE_FLAG: u32 = 0x0080_0000;

/// Storage slot index of `mapping(PoolId => Pool.State) internal _pools` inside canonical
/// Uniswap v4 `PoolManager` (`StateLibrary.POOLS_SLOT = bytes32(uint256(6))`).
pub const POOLS_SLOT: u64 = 6;

/// Offsets inside `Pool.State` relative to `pool_state_slot(pool_id)`.
const FEE_GROWTH_GLOBAL0_OFFSET: u64 = 1;
const FEE_GROWTH_GLOBAL1_OFFSET: u64 = 2;
const LIQUIDITY_OFFSET: u64 = 3;
const TICKS_OFFSET: u64 = 4;
const TICK_BITMAP_OFFSET: u64 = 5;
const POSITIONS_OFFSET: u64 = 6;

/// All 14 Uniswap v4 hook permission flags encoded in the lowest 14 bits of the hook `Address`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HookPermissionFlags(u16);

impl HookPermissionFlags {
    /// Bit 13: `beforeInitialize`.
    pub const BEFORE_INITIALIZE: u16 = 1 << 13;
    /// Bit 12: `afterInitialize`.
    pub const AFTER_INITIALIZE: u16 = 1 << 12;
    /// Bit 11: `beforeAddLiquidity`.
    pub const BEFORE_ADD_LIQUIDITY: u16 = 1 << 11;
    /// Bit 10: `afterAddLiquidity`.
    pub const AFTER_ADD_LIQUIDITY: u16 = 1 << 10;
    /// Bit 9: `beforeRemoveLiquidity`.
    pub const BEFORE_REMOVE_LIQUIDITY: u16 = 1 << 9;
    /// Bit 8: `afterRemoveLiquidity`.
    pub const AFTER_REMOVE_LIQUIDITY: u16 = 1 << 8;
    /// Bit 7: `beforeSwap`.
    pub const BEFORE_SWAP: u16 = 1 << 7;
    /// Bit 6: `afterSwap`.
    pub const AFTER_SWAP: u16 = 1 << 6;
    /// Bit 5: `beforeDonate`.
    pub const BEFORE_DONATE: u16 = 1 << 5;
    /// Bit 4: `afterDonate`.
    pub const AFTER_DONATE: u16 = 1 << 4;
    /// Bit 3: `beforeSwapReturnDelta` (custom curve / fee-on-swap delta!).
    pub const BEFORE_SWAP_RETURNS_DELTA: u16 = 1 << 3;
    /// Bit 2: `afterSwapReturnDelta` (custom output delta!).
    pub const AFTER_SWAP_RETURNS_DELTA: u16 = 1 << 2;
    /// Bit 1: `afterAddLiquidityReturnDelta`.
    pub const AFTER_ADD_LIQUIDITY_RETURNS_DELTA: u16 = 1 << 1;
    /// Bit 0: `afterRemoveLiquidityReturnDelta`.
    pub const AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA: u16 = 1 << 0;

    /// Mask of the two swap return-delta bits that invalidate pure reserve math unless allowlisted.
    pub const SWAP_RETURN_DELTA_MASK: u16 =
        Self::BEFORE_SWAP_RETURNS_DELTA | Self::AFTER_SWAP_RETURNS_DELTA;

    /// Extracts the lowest 14 permission bits from a hook contract address.
    #[must_use]
    pub fn from_address(hooks: Address) -> Self {
        let bytes = hooks.as_slice();
        let hi = bytes.get(18).copied().unwrap_or(0);
        let lo = bytes.get(19).copied().unwrap_or(0);
        let raw = u16::from_be_bytes([hi, lo]) & 0x3FFF;
        Self(raw)
    }

    /// Returns the raw 14-bit permission bitmask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` iff any bit in `mask` is set.
    #[must_use]
    pub const fn intersects(self, mask: u16) -> bool {
        (self.0 & mask) != 0
    }

    /// Returns `true` iff the hook mutates swap deltas via `beforeSwapReturnDelta` or
    /// `afterSwapReturnDelta`.
    #[must_use]
    pub const fn mutates_swap_delta(self) -> bool {
        self.intersects(Self::SWAP_RETURN_DELTA_MASK)
    }
}

/// Verified bytecode status for an observed Uniswap v4 hook contract (zero bool params).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-state hook bytecode verification input"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookBytecodeStatus {
    /// Hook runtime bytecode hash has been verified onchain.
    Verified,
    /// Hook runtime bytecode is unverified or unknown.
    Unverified,
}

/// Allowlisted deterministic Uniswap v4 hook contract record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AllowlistedHookEntry {
    /// Stable allowlist hook identifier stored in `HookPolicy::AllowlistedDeterministic(hook_id)`.
    pub hook_id: u32,
    /// Hook contract address.
    pub hooks: Address,
    /// Pinned runtime bytecode `keccak256`.
    pub codehash: B256,
}

const UINT24_MAX: u32 = 0x00FF_FFFF;
const INT24_MIN: i32 = -(1 << 23);
const INT24_MAX: i32 = (1 << 23) - 1;

/// Computes canonical Uniswap v4 `PoolId = keccak256(abi.encode(PoolKey))`.
///
/// Encodes the five static 32-byte ABI words directly into a stack `[u8; 160]` buffer with
/// exact two's-complement `int24` sign extension when `tick_spacing < 0` (zero heap allocations).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `fee` exceeds `uint24::MAX`, `tick_spacing`
/// exceeds signed `int24` bounds, or `currency0 >= currency1`.
pub fn compute_pool_id(key: &UniV4PoolKey) -> Result<B256, ProtocolError> {
    let c0 = key.currency0.to_address();
    let c1 = key.currency1.to_address();
    if c0 >= c1 {
        return Err(ProtocolError::InvalidParameters(
            "Uniswap v4 PoolKey requires currency0 < currency1",
        ));
    }
    if key.fee > UINT24_MAX {
        return Err(ProtocolError::InvalidParameters(
            "Uniswap v4 fee exceeds uint24",
        ));
    }
    if !(INT24_MIN..=INT24_MAX).contains(&key.tick_spacing) {
        return Err(ProtocolError::InvalidParameters(
            "Uniswap v4 tickSpacing exceeds int24",
        ));
    }

    let mut encoded = [0u8; 160];
    if let Some(dst) = encoded.get_mut(12..32) {
        dst.copy_from_slice(c0.as_slice());
    }
    if let Some(dst) = encoded.get_mut(44..64) {
        dst.copy_from_slice(c1.as_slice());
    }
    if let Some(dst) = encoded.get_mut(92..96) {
        dst.copy_from_slice(&key.fee.to_be_bytes());
    }
    if key.tick_spacing < 0
        && let Some(dst) = encoded.get_mut(96..124)
    {
        dst.fill(0xFF);
    }
    if let Some(dst) = encoded.get_mut(124..128) {
        dst.copy_from_slice(&key.tick_spacing.to_be_bytes());
    }
    if let Some(dst) = encoded.get_mut(140..160) {
        dst.copy_from_slice(key.hooks.to_address().as_slice());
    }
    Ok(keccak256(encoded))
}

/// Returns `true` iff `key` involves native ETH (`Currency(Address::ZERO)`).
#[must_use]
pub fn uses_native_currency(key: &UniV4PoolKey) -> bool {
    key.currency0.to_address() == NATIVE_CURRENCY || key.currency1.to_address() == NATIVE_CURRENCY
}

/// Classifies a Uniswap v4 [`UniV4PoolKey`] into its mandatory [`HookPolicy`] (`SPEC-05 §4.10`).
///
/// Rules (fail-closed):
/// 1. `hooks == Address::ZERO` and `fee & DYNAMIC_FEE_FLAG == 0` -> [`HookPolicy::Hookless`].
/// 2. Matches an entry in `allowlist` with matching `(hooks, observed_codehash)` ->
///    [`HookPolicy::AllowlistedDeterministic`].
/// 3. Unverified bytecode OR non-allowlisted `BEFORE_SWAP_RETURNS_DELTA` /
///    `AFTER_SWAP_RETURNS_DELTA` -> [`HookPolicy::Denied`].
/// 4. Verified bytecode without swap-return-delta flags -> [`HookPolicy::SimulationBounded`].
#[must_use]
pub fn classify_hook_policy(
    key: &UniV4PoolKey,
    observed_codehash: Option<B256>,
    bytecode_status: HookBytecodeStatus,
    allowlist: &[AllowlistedHookEntry],
) -> HookPolicy {
    let hooks = key.hooks.to_address();
    let is_dynamic_fee = (key.fee & DYNAMIC_FEE_FLAG) != 0;

    if hooks == Address::ZERO && !is_dynamic_fee {
        return HookPolicy::Hookless;
    }

    if let Some(codehash) = observed_codehash {
        for entry in allowlist {
            if entry.hooks == hooks && entry.codehash == codehash {
                return HookPolicy::AllowlistedDeterministic(entry.hook_id);
            }
        }
    }

    let flags = HookPermissionFlags::from_address(hooks);
    if bytecode_status == HookBytecodeStatus::Unverified || flags.mutates_swap_delta() {
        return HookPolicy::Denied;
    }

    HookPolicy::SimulationBounded
}

/// Quotes an exact-input Uniswap v4 swap strictly enforcing [`HookPolicy`].
///
/// - [`HookPolicy::Hookless`] and [`HookPolicy::AllowlistedDeterministic`] delegate to the exact
///   CLMM Q64.96 tick walk.
/// - [`HookPolicy::SimulationBounded`] returns [`ProtocolError::HookRequiresSimulation`].
/// - [`HookPolicy::Denied`] returns [`ProtocolError::HookDenied`].
///
/// # Errors
///
/// Returns [`ProtocolError::HookDenied`], [`ProtocolError::HookRequiresSimulation`], or any
/// underlying CLMM error from [`super::clmm::quote_clmm_exact_in`].
pub fn quote_univ4_exact_in(
    key: &UniV4PoolKey,
    policy: HookPolicy,
    clmm: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_univ4_with_variant(
        key,
        policy,
        SingletonVariant::UniV4,
        clmm.fee_ppm,
        clmm,
        direction,
        amount_in,
    )
}

/// Quotes an exact-input Uniswap v4 or `PancakeSwap` Infinity CL singleton swap honoring
/// [`HookPolicy`], [`SingletonVariant`], and allowlisted dynamic `lpFee` / `fee_cap_ppm`.
///
/// The supplied fee in ppm is used for the exact CLMM tick walk.
/// - [`HookPolicy::Denied`] returns [`ProtocolError::HookDenied`].
/// - [`HookPolicy::SimulationBounded`] returns [`ProtocolError::HookRequiresSimulation`].
///
/// # Errors
///
/// Returns [`ProtocolError::HookDenied`], [`ProtocolError::HookRequiresSimulation`],
/// [`ProtocolError::InvalidParameters`], or any underlying CLMM error.
pub fn quote_univ4_with_variant(
    key: &UniV4PoolKey,
    policy: HookPolicy,
    variant: SingletonVariant,
    effective_fee_ppm: u32,
    clmm: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_univ4_with_fees(
        key,
        policy,
        variant,
        (effective_fee_ppm, 0),
        clmm,
        direction,
        amount_in,
    )
}

/// Quotes a singleton swap with (LP fee, directional protocol fee) in ppm.
///
/// # Errors
///
/// Returns a hook-policy error, an invalid fee error, or an underlying CLMM swap error.
pub fn quote_univ4_with_fees(
    key: &UniV4PoolKey,
    policy: HookPolicy,
    variant: SingletonVariant,
    (lp_ppm, protocol_ppm): (u32, u32),
    clmm: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_univ4_with_fees_and_post_tick(
        key,
        policy,
        variant,
        (lp_ppm, protocol_ppm),
        clmm,
        (direction, amount_in, ComputePostTick::Compute),
    )
}

pub(super) fn prepare_univ4_with_fees<'a>(
    key: &UniV4PoolKey,
    policy: HookPolicy,
    variant: SingletonVariant,
    (lp_ppm, protocol_ppm): (u32, u32),
    clmm: ClmmPoolView<'a>,
    direction: SwapDirection,
) -> Result<PreparedClmmQ96<'a>, ProtocolError> {
    let hooks = key.hooks.to_address();
    let flags = HookPermissionFlags::from_address(hooks).bits();
    match policy {
        HookPolicy::Hookless | HookPolicy::AllowlistedDeterministic(_) => {
            let swap_ppm = composite_swap_fee_ppm(protocol_ppm, lp_ppm)?;
            let effective_view = ClmmPoolView {
                fee_ppm: swap_ppm,
                ..clmm
            };
            let gas_base_override = (variant == SingletonVariant::PancakeInfinityCl)
                .then_some(PANCAKE_INFINITY_CL_BASE_GAS);
            PreparedClmmQ96::prepare(
                effective_view,
                direction,
                ClmmFeeSplit::Singleton {
                    protocol_ppm,
                    swap_ppm,
                },
                0,
                gas_base_override,
            )
        }
        HookPolicy::SimulationBounded => {
            Err(ProtocolError::HookRequiresSimulation { hooks, flags })
        }
        HookPolicy::Denied => Err(ProtocolError::HookDenied { hooks, flags }),
    }
}

pub(super) fn quote_univ4_with_fees_and_post_tick(
    key: &UniV4PoolKey,
    policy: HookPolicy,
    variant: SingletonVariant,
    (lp_ppm, protocol_ppm): (u32, u32),
    clmm: &ClmmPoolView<'_>,
    (direction, amount_in, post_tick): (SwapDirection, U256, ComputePostTick),
) -> Result<ClmmSwapQuote, ProtocolError> {
    let hooks = key.hooks.to_address();
    let flags = HookPermissionFlags::from_address(hooks).bits();
    match policy {
        HookPolicy::Hookless | HookPolicy::AllowlistedDeterministic(_) => {
            let swap_ppm = composite_swap_fee_ppm(protocol_ppm, lp_ppm)?;
            let effective_view = ClmmPoolView {
                fee_ppm: swap_ppm,
                ..*clmm
            };
            let mut quote = quote_clmm_with_fee_split(
                &effective_view,
                direction,
                amount_in,
                ClmmFeeSplit::Singleton {
                    protocol_ppm,
                    swap_ppm,
                },
                post_tick,
            )?;
            if variant == SingletonVariant::PancakeInfinityCl {
                quote.estimated_gas = PANCAKE_INFINITY_CL_BASE_GAS.saturating_add(
                    u64::from(quote.crossed_ticks)
                        .saturating_mul(crate::math::clmm::CLMM_PER_TICK_GAS),
                );
            }
            Ok(quote)
        }
        HookPolicy::SimulationBounded => {
            Err(ProtocolError::HookRequiresSimulation { hooks, flags })
        }
        HookPolicy::Denied => Err(ProtocolError::HookDenied { hooks, flags }),
    }
}

/// Derives the base `Pool.State` storage slot (`slot0`) inside Uniswap v4 `PoolManager` for
/// `extsload`: `keccak256(abi.encodePacked(pool_id, bytes32(uint256(6))))`.
#[must_use]
pub fn pool_state_slot(pool_id: B256) -> B256 {
    mapping_slot_bytes32(pool_id, U256::from(POOLS_SLOT))
}

/// Derives the `feeGrowthGlobal0X128` `extsload` slot (`pool_state_slot + 1`).
#[must_use]
pub fn pool_fee_growth_global0_slot(pool_id: B256) -> B256 {
    add_slot_offset(pool_state_slot(pool_id), FEE_GROWTH_GLOBAL0_OFFSET)
}

/// Derives the `feeGrowthGlobal1X128` `extsload` slot (`pool_state_slot + 2`).
#[must_use]
pub fn pool_fee_growth_global1_slot(pool_id: B256) -> B256 {
    add_slot_offset(pool_state_slot(pool_id), FEE_GROWTH_GLOBAL1_OFFSET)
}

/// Derives the `liquidity` `extsload` slot (`pool_state_slot + 3`).
#[must_use]
pub fn pool_liquidity_slot(pool_id: B256) -> B256 {
    add_slot_offset(pool_state_slot(pool_id), LIQUIDITY_OFFSET)
}

/// Derives the `ticks[tick]` `extsload` slot (`keccak256(abi.encode(int24(tick), pool_state_slot + 4))`).
#[must_use]
pub fn pool_tick_info_slot(pool_id: B256, tick: i32) -> B256 {
    let ticks_mapping = add_slot_offset(pool_state_slot(pool_id), TICKS_OFFSET);
    let key_word = B256::from(I256::from_raw(sign_extend_i32_to_u256(tick)).to_be_bytes::<32>());
    mapping_slot_b256(key_word, ticks_mapping)
}

/// Derives the `tickBitmap[wordPos]` `extsload` slot (`keccak256(abi.encode(int16(wordPos), pool_state_slot + 5))`).
#[must_use]
pub fn pool_tick_bitmap_slot(pool_id: B256, word_pos: i16) -> B256 {
    let bitmap_mapping = add_slot_offset(pool_state_slot(pool_id), TICK_BITMAP_OFFSET);
    let key_word = B256::from(
        I256::from_raw(sign_extend_i32_to_u256(i32::from(word_pos))).to_be_bytes::<32>(),
    );
    mapping_slot_b256(key_word, bitmap_mapping)
}

/// Derives the `positions[positionKey]` `extsload` slot (`keccak256(abi.encode(positionKey, pool_state_slot + 6))`).
#[must_use]
pub fn pool_position_slot(pool_id: B256, position_key: B256) -> B256 {
    let pos_mapping = add_slot_offset(pool_state_slot(pool_id), POSITIONS_OFFSET);
    mapping_slot_b256(position_key, pos_mapping)
}

fn mapping_slot_bytes32(key: B256, base_slot: U256) -> B256 {
    let mut preimage = [0u8; 64];
    let slot_bytes = base_slot.to_be_bytes::<32>();
    if let Some(dst) = preimage.get_mut(0..32) {
        dst.copy_from_slice(key.as_slice());
    }
    if let Some(dst) = preimage.get_mut(32..64) {
        dst.copy_from_slice(&slot_bytes);
    }
    keccak256(preimage)
}

fn mapping_slot_b256(key: B256, mapping_slot: B256) -> B256 {
    let mut preimage = [0u8; 64];
    if let Some(dst) = preimage.get_mut(0..32) {
        dst.copy_from_slice(key.as_slice());
    }
    if let Some(dst) = preimage.get_mut(32..64) {
        dst.copy_from_slice(mapping_slot.as_slice());
    }
    keccak256(preimage)
}

fn add_slot_offset(base: B256, offset: u64) -> B256 {
    let val = U256::from_be_bytes(base.0).wrapping_add(U256::from(offset));
    B256::from(val.to_be_bytes::<32>())
}

/// Sign-extends an `i32` into two's-complement 256-bit `U256` without any `as` cast.
fn sign_extend_i32_to_u256(val: i32) -> U256 {
    if val >= 0 {
        U256::from(val.unsigned_abs())
    } else {
        let mag = U256::from(val.unsigned_abs());
        U256::ZERO.wrapping_sub(mag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_sol_types::SolValue as _;
    use hpm_pool_state::AddressBytes;

    use crate::abi::uniswap_v4 as v4_abi;

    #[test]
    fn compute_pool_id_matches_sol_abi_encode_across_negative_zero_and_positive_tick_spacings()
    -> Result<(), String> {
        let currency_pairs: &[([u8; 20], [u8; 20], [u8; 20])] = &[
            ([0x00; 20], [0x01; 20], [0x00; 20]),
            ([0x11; 20], [0x22; 20], [0xAA; 20]),
            (
                [
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                ],
                [0xFF; 20],
                [
                    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55,
                    0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                ],
            ),
        ];
        let tick_spacings: &[i32] = &[
            INT24_MIN, -887_272, -200, -60, -10, -1, 0, 1, 10, 60, 200, 887_272, INT24_MAX,
        ];
        let fees: &[u32] = &[0, 100, 500, 3_000, 10_000, DYNAMIC_FEE_FLAG, UINT24_MAX];

        for &(c0, c1, hooks) in currency_pairs {
            for &tick_spacing in tick_spacings {
                for &fee in fees {
                    let key = UniV4PoolKey {
                        currency0: AddressBytes(c0),
                        currency1: AddressBytes(c1),
                        fee,
                        tick_spacing,
                        hooks: AddressBytes(hooks),
                    };
                    let got = compute_pool_id(&key).map_err(|e| {
                        format!("compute_pool_id failed for ts={tick_spacing}: {e}")
                    })?;

                    let fee_u24 = alloy_primitives::Uint::<24, 1>::try_from(fee)
                        .map_err(|e| format!("uint24({fee}): {e}"))?;
                    let tick_i24 = alloy_primitives::Signed::<24, 1>::try_from(tick_spacing)
                        .map_err(|e| format!("int24({tick_spacing}): {e}"))?;
                    let sol_key = v4_abi::PoolKey {
                        currency0: Address::from(c0),
                        currency1: Address::from(c1),
                        fee: fee_u24,
                        tickSpacing: tick_i24,
                        hooks: Address::from(hooks),
                    };
                    let expected = keccak256(sol_key.abi_encode());
                    if got != expected {
                        return Err(format!(
                            "PoolId mismatch for fee={fee} tick_spacing={tick_spacing}: got {got}, expected {expected}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn compute_pool_id_rejects_out_of_bounds_int24_uint24_and_unordered_currencies()
    -> Result<(), String> {
        let base_key = UniV4PoolKey {
            currency0: AddressBytes([0x01; 20]),
            currency1: AddressBytes([0x02; 20]),
            fee: 3_000,
            tick_spacing: 60,
            hooks: AddressBytes([0x00; 20]),
        };

        for &bad_tick in &[i32::MIN, INT24_MIN - 1, INT24_MAX + 1, i32::MAX] {
            let key = UniV4PoolKey {
                tick_spacing: bad_tick,
                ..base_key
            };
            if alloy_primitives::Signed::<24, 1>::try_from(bad_tick).is_ok() {
                return Err(format!("expected {bad_tick} to be out of int24 range"));
            }
            if !matches!(
                compute_pool_id(&key),
                Err(ProtocolError::InvalidParameters(_))
            ) {
                return Err(format!(
                    "expected InvalidParameters for out-of-range tick_spacing={bad_tick}"
                ));
            }
        }

        for &bad_fee in &[UINT24_MAX + 1, u32::MAX] {
            let key = UniV4PoolKey {
                fee: bad_fee,
                ..base_key
            };
            if !matches!(
                compute_pool_id(&key),
                Err(ProtocolError::InvalidParameters(_))
            ) {
                return Err(format!(
                    "expected InvalidParameters for out-of-range fee={bad_fee}"
                ));
            }
        }

        let unordered = UniV4PoolKey {
            currency0: AddressBytes([0x02; 20]),
            currency1: AddressBytes([0x01; 20]),
            ..base_key
        };
        if !matches!(
            compute_pool_id(&unordered),
            Err(ProtocolError::InvalidParameters(_))
        ) {
            return Err(String::from(
                "expected InvalidParameters for currency0 > currency1",
            ));
        }

        let equal = UniV4PoolKey {
            currency0: AddressBytes([0x02; 20]),
            currency1: AddressBytes([0x02; 20]),
            ..base_key
        };
        if !matches!(
            compute_pool_id(&equal),
            Err(ProtocolError::InvalidParameters(_))
        ) {
            return Err(String::from(
                "expected InvalidParameters for currency0 == currency1",
            ));
        }
        Ok(())
    }
}
