//! Codehash-Pinned Hybrid State Materializer & Atomic `PoolSnapshot` v8 Updater
//! (`SPEC-15 §4.1–§4.2`, `ADR-030`).
//!
//! Combines:
//! - **Tier A (Direct `BundleState` / Storage-Slot Decoding):** Invoked strictly when
//!   `(address, verified_impl_codehash)` matches a pinned [`SlotLayoutKind`] and has never failed
//!   ground-truth cross-verification. Uses exact 64-byte ABI-encoded mapping-slot derivation
//!   (`keccak256(abi.encode(key, uint256(slot)))`).
//! - **Tier B (Local `evm2` Static View Fallback & Cross-Verification):** Executes read-only
//!   contract views via [`Evm2ReplaySession::static_view_call`] over local canonical state (zero
//!   network RPC). On initial binding verification and every [`CROSS_VERIFY_INTERVAL_BLOCKS`]
//!   (`1_000`) blocks, asserts 0-wei parity between Tier A and Tier B. Any discrepancy emits
//!   [`ExExIndexerError::SlotDecoderDrift`] (`E9201`), permanently disables Tier A for that
//!   `(address, verified_impl_codehash)` binding, and returns the exact Tier-B ground-truth state.
//! - **Atomic `PoolSnapshot` v8 Updates (`FORMAT_VERSION = 8`):** Updates `SoA` tables in place,
//!   constructs reversible [`ReversibleBlockDelta`] + [`ReversibleAuxiliaryDelta`] diffs, enforces
//!   anti-honeypot quarantine on `PoolBitmaps::active_pools`, and gates every mutation with
//!   [`PoolSnapshot::validate_invariants`] (`E9205`).

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use hashbrown::{HashMap, HashSet};
use hpm_indexer::{AeroV2AuxDelta, Erc4626AuxDelta, ReversibleAuxiliaryDelta};
use hpm_pool_state::{
    AddressBytes, ClmmDelta, CustodyKind, PoolBitmaps, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, PoolVenueMeta, RangeU32, ReversibleBlockDelta,
    SolidlyCurveKind, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2Delta,
};
use hpm_protocols::math::univ4::{
    POOLS_SLOT as UNIV4_POOLS_SLOT, pool_liquidity_slot as univ4_liquidity_slot,
    pool_state_slot as univ4_state_slot, pool_tick_bitmap_slot as univ4_tick_bitmap_slot,
    pool_tick_info_slot as univ4_tick_info_slot,
};
use hpm_sim::{Evm2ReplaySession, SimStateRead};

use crate::discovery::{DiscoveredEntityRecord, InitialLiquidity, pool_kind_from_u8};
use crate::error::ExExIndexerError;

/// Deterministic periodic Tier-A vs Tier-B cross-verification interval in blocks (`SPEC-15 §4.1`).
pub const CROSS_VERIFY_INTERVAL_BLOCKS: u64 = 1_000;

/// Canonical Uniswap v2 `Pair` packed reserves slot (`reserve0`, `reserve1`, `blockTimestampLast`).
pub const UNIV2_RESERVES_SLOT: u64 = 8;

/// Canonical Uniswap v3 `Pool` `slot0` storage slot.
pub const UNIV3_SLOT0_SLOT: u64 = 0;

/// Canonical Uniswap v3 `Pool` active `liquidity` storage slot.
pub const UNIV3_LIQUIDITY_SLOT: u64 = 4;

/// Canonical Uniswap v3 `Pool` `ticks` mapping base storage slot.
pub const UNIV3_TICKS_MAPPING_SLOT: u64 = 5;

/// Canonical Uniswap v3 `Pool` `tickBitmap` mapping base storage slot.
pub const UNIV3_TICK_BITMAP_MAPPING_SLOT: u64 = 6;

/// Canonical Morpho Blue `Morpho.sol` `market` mapping base storage slot.
pub const MORPHO_BLUE_MARKET_SLOT: u64 = 3;

mod view_sol {
    use super::sol;

    sol! {
        function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
        function slot0() external view returns (
            uint160 sqrtPriceX96,
            int24 tick,
            uint16 observationIndex,
            uint16 observationCardinality,
            uint16 observationCardinalityNext,
            uint8 feeProtocol,
            bool unlocked
        );
        function liquidity() external view returns (uint128);
        function totalAssets() external view returns (uint256);
        function totalSupply() external view returns (uint256);
        function maxDeposit(address receiver) external view returns (uint256);
        function maxRedeem(address owner) external view returns (uint256);
        function market(bytes32 id) external view returns (
            uint128 totalSupplyAssets,
            uint128 totalSupplyShares,
            uint128 totalBorrowAssets,
            uint128 totalBorrowShares,
            uint128 lastUpdate,
            uint128 fee
        );
    }
}

/// Closed enum selecting Tier-A direct storage-slot decoding vs Tier-B local `evm2` view
/// materialization (`SPEC-15 §4.1 & §5.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ten-variant SPEC-15 §5.3 storage-slot layout taxonomy"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotLayoutKind {
    /// Uniswap v2 / `SushiV2` / `PancakeV2` packed slot `8` reserves.
    UniV2PackedSlot8 = 0,
    /// Verified pinned Solidly / Aerodrome / Velodrome / Aero.xyz v2 reserve slots.
    SolidlyV2Pinned = 1,
    /// Canonical Uniswap v3 / `PancakeV3` / `SushiV3` (`slot0` = 0, `liquidity` = 4, `ticks` = 5, `tickBitmap` = 6).
    UniV3Canonical = 2,
    /// Verified pinned Slipstream CL 6-field `slot0` + `liquidity` + `ticks` + `tickBitmap`.
    SlipstreamClPinned = 3,
    /// Canonical Uniswap v4 `PoolManager` (`POOLS_SLOT = 6` mapping layout matching `StateLibrary.sol`).
    UniV4PoolManagerSlot6 = 4,
    /// Verified pinned Trader Joe / LFJ Liquidity Book v2.1/v2.2 parameters + `_bins[id]`.
    LbPairPinned = 5,
    /// Verified pinned Balancer v3 `Vault` packed `(rawBalance, scaledBalance)` slot.
    BalancerV3PackedBalances = 6,
    /// Immutable `Morpho.sol` `market` mapping at slot `3`.
    MorphoBlueSlot3 = 7,
    /// Codehash-pinned CCTP v2 `MessageTransmitterV2` `usedNonces[nonce]` slot.
    CctpV2PinnedNonces = 8,
    /// Tier-B local `Evm2ReplaySession::static_view_call` fallback (unpinned, Curve/Vyper, or post-`E9201`).
    LocalViewFallback = 9,
}

/// Exact 64-byte ABI-encoded Solidity mapping slot derivation:
/// `keccak256(abi.encode(key, base_slot))`.
#[must_use]
pub fn mapping_slot_u256(key: U256, base_slot: U256) -> U256 {
    let mut preimage = [0u8; 64];
    let key_bytes = key.to_be_bytes::<32>();
    let slot_bytes = base_slot.to_be_bytes::<32>();
    if let Some(head) = preimage.get_mut(0..32) {
        head.copy_from_slice(&key_bytes);
    }
    if let Some(tail) = preimage.get_mut(32..64) {
        tail.copy_from_slice(&slot_bytes);
    }
    U256::from_be_bytes(keccak256(preimage).0)
}

/// Exact 64-byte ABI-encoded Solidity mapping slot for a `bytes32` key:
/// `keccak256(abi.encode(key, uint256(base_slot)))`.
#[must_use]
pub fn mapping_slot_b256(key: B256, base_slot: u64) -> U256 {
    mapping_slot_u256(U256::from_be_bytes(key.0), U256::from(base_slot))
}

/// Exact 64-byte ABI-encoded Solidity mapping slot for an `address` key (left-padded with 12 zero
/// bytes): `keccak256(abi.encode(address, uint256(base_slot)))`.
#[must_use]
pub fn mapping_slot_address(key: Address, base_slot: u64) -> U256 {
    let mut word = [0u8; 32];
    if let Some(tail) = word.get_mut(12..32) {
        tail.copy_from_slice(key.as_slice());
    }
    mapping_slot_u256(U256::from_be_bytes(word), U256::from(base_slot))
}

/// Exact 64-byte ABI-encoded Solidity mapping slot for a signed `int24`/`int32` key (two's
/// complement sign-extended to 256 bits, zero `as` casts).
#[must_use]
pub fn mapping_slot_i32(key: i32, base_slot: U256) -> U256 {
    mapping_slot_u256(sign_extend_i32_to_u256(key), base_slot)
}

/// Exact 64-byte ABI-encoded Solidity mapping slot for a signed `int16` key (e.g. `tickBitmap`).
#[must_use]
pub fn mapping_slot_i16(key: i16, base_slot: U256) -> U256 {
    mapping_slot_i32(i32::from(key), base_slot)
}

/// Adds a small struct-field word offset to a base storage slot using wrapping 256-bit EVM
/// storage arithmetic.
#[must_use]
pub fn slot_add(base: U256, offset: u64) -> U256 {
    base.wrapping_add(U256::from(offset))
}

/// Decoded Uniswap v2 packed slot-8 reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedUniV2Reserves {
    /// Token 0 reserve (`uint112`, bits `0..112`).
    pub reserve0: u128,
    /// Token 1 reserve (`uint112`, bits `112..224`).
    pub reserve1: u128,
    /// Last block timestamp truncated to `uint32` (bits `224..256`).
    pub block_timestamp_last: u32,
}

/// Decodes canonical Uniswap v2 slot `8` (`reserve0: uint112`, `reserve1: uint112`,
/// `blockTimestampLast: uint32`).
#[must_use]
pub fn decode_univ2_slot8(word: U256) -> DecodedUniV2Reserves {
    let mask_112 = (1u128 << 112).wrapping_sub(1);
    let r0 = u256_low_u128(word) & mask_112;
    let r1 = u256_low_u128(word.wrapping_shr(112)) & mask_112;
    let ts_u128 = u256_low_u128(word.wrapping_shr(224)) & u128::from(u32::MAX);
    let ts = u32::try_from(ts_u128).unwrap_or(0);
    DecodedUniV2Reserves {
        reserve0: r0,
        reserve1: r1,
        block_timestamp_last: ts,
    }
}

/// Encodes `(reserve0, reserve1, block_timestamp_last)` back into Uniswap v2 slot-8 packed format.
#[must_use]
pub fn encode_univ2_slot8(reserve0: u128, reserve1: u128, block_timestamp_last: u32) -> U256 {
    let mask_112 = (1u128 << 112).wrapping_sub(1);
    let r0 = U256::from(reserve0 & mask_112);
    let r1 = U256::from(reserve1 & mask_112).wrapping_shl(112);
    let ts = U256::from(block_timestamp_last).wrapping_shl(224);
    r0 | r1 | ts
}

/// Decodes Solidly v2 (`AeroV2`) reserves from separate 256-bit reserve words and timestamp word.
#[must_use]
pub fn decode_solidly_v2_reserves(
    reserve0_word: U256,
    reserve1_word: U256,
    ts_word: U256,
) -> (U256, U256, u32) {
    let ts_low = u256_low_u128(ts_word) & u128::from(u32::MAX);
    let ts = u32::try_from(ts_low).unwrap_or(0);
    (reserve0_word, reserve1_word, ts)
}

/// Decoded Uniswap v3 or Slipstream CL `slot0` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedClmmSlot0 {
    /// Current `sqrtPriceX96` (`uint160`, bits `0..160`).
    pub sqrt_price_x96: U256,
    /// Current active signed `int24` tick (bits `160..184`).
    pub tick: i32,
    /// Current oracle observation index (`uint16`, bits `184..200`).
    pub observation_index: u16,
    /// Current oracle observation cardinality (`uint16`, bits `200..216`).
    pub observation_cardinality: u16,
    /// Next oracle observation cardinality (`uint16`, bits `216..232`).
    pub observation_cardinality_next: u16,
    /// Protocol fee byte (`uint8`, bits `232..240` on `UniV3`; `0` on Slipstream 6-field `slot0`).
    pub fee_protocol: u8,
    /// Reentrancy lock status (`bool`: bit `240` on `UniV3`, bit `232` on Slipstream).
    pub unlocked: bool,
}

/// Decodes canonical 7-field Uniswap v3 `slot0` (`SPEC-15 §4.1`).
#[must_use]
pub fn decode_univ3_slot0(word: U256) -> DecodedClmmSlot0 {
    let sqrt_mask = U256::from(1u64)
        .wrapping_shl(160)
        .wrapping_sub(U256::from(1u64));
    let sqrt_price_x96 = word & sqrt_mask;
    let tick_raw = u32::try_from(u256_low_u128(word.wrapping_shr(160)) & 0x00FF_FFFF).unwrap_or(0);
    let tick = decode_int24(tick_raw);
    let obs_idx = u16::try_from(u256_low_u128(word.wrapping_shr(184)) & 0xFFFF).unwrap_or(0);
    let obs_card = u16::try_from(u256_low_u128(word.wrapping_shr(200)) & 0xFFFF).unwrap_or(0);
    let obs_next = u16::try_from(u256_low_u128(word.wrapping_shr(216)) & 0xFFFF).unwrap_or(0);
    let fee_protocol = u8::try_from(u256_low_u128(word.wrapping_shr(232)) & 0xFF).unwrap_or(0);
    let unlocked = (u256_low_u128(word.wrapping_shr(240)) & 0xFF) != 0;
    DecodedClmmSlot0 {
        sqrt_price_x96,
        tick,
        observation_index: obs_idx,
        observation_cardinality: obs_card,
        observation_cardinality_next: obs_next,
        fee_protocol,
        unlocked,
    }
}

/// Encodes a 7-field Uniswap v3 `slot0` into its exact 256-bit packed storage word.
#[must_use]
pub fn encode_univ3_slot0(slot0: &DecodedClmmSlot0) -> U256 {
    let sqrt_mask = U256::from(1u64)
        .wrapping_shl(160)
        .wrapping_sub(U256::from(1u64));
    let tick24 = u32::from_be_bytes(slot0.tick.to_be_bytes()) & 0x00FF_FFFF;
    let unlocked_u8: u8 = u8::from(slot0.unlocked);
    (slot0.sqrt_price_x96 & sqrt_mask)
        | U256::from(tick24).wrapping_shl(160)
        | U256::from(slot0.observation_index).wrapping_shl(184)
        | U256::from(slot0.observation_cardinality).wrapping_shl(200)
        | U256::from(slot0.observation_cardinality_next).wrapping_shl(216)
        | U256::from(slot0.fee_protocol).wrapping_shl(232)
        | U256::from(unlocked_u8).wrapping_shl(240)
}

/// Decodes 6-field Aero/Aerodrome/Velodrome Slipstream CL `slot0` (omits `feeProtocol`).
#[must_use]
pub fn decode_slipstream_slot0(word: U256) -> DecodedClmmSlot0 {
    let sqrt_mask = U256::from(1u64)
        .wrapping_shl(160)
        .wrapping_sub(U256::from(1u64));
    let sqrt_price_x96 = word & sqrt_mask;
    let tick_raw = u32::try_from(u256_low_u128(word.wrapping_shr(160)) & 0x00FF_FFFF).unwrap_or(0);
    let tick = decode_int24(tick_raw);
    let obs_idx = u16::try_from(u256_low_u128(word.wrapping_shr(184)) & 0xFFFF).unwrap_or(0);
    let obs_card = u16::try_from(u256_low_u128(word.wrapping_shr(200)) & 0xFFFF).unwrap_or(0);
    let obs_next = u16::try_from(u256_low_u128(word.wrapping_shr(216)) & 0xFFFF).unwrap_or(0);
    let unlocked = (u256_low_u128(word.wrapping_shr(232)) & 0xFF) != 0;
    DecodedClmmSlot0 {
        sqrt_price_x96,
        tick,
        observation_index: obs_idx,
        observation_cardinality: obs_card,
        observation_cardinality_next: obs_next,
        fee_protocol: 0,
        unlocked,
    }
}

/// Decoded Uniswap v3 / v4 `ticks[tick]` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedClmmTick {
    /// Total gross liquidity referencing this tick (`uint128`, word `+0` bits `0..128`).
    pub liquidity_gross: u128,
    /// Net signed liquidity delta when crossing left-to-right (`int128`, word `+0` bits `128..256`).
    pub liquidity_net: i128,
    /// Whether this tick is initialized (`bool`, word `+3` bits `248..256`).
    pub initialized: bool,
}

/// Decodes Uniswap v3 `ticks[tick]` word `+0` and word `+3` (`SPEC-15 §4.1`).
#[must_use]
pub fn decode_clmm_tick_words(word0: U256, word3: U256) -> DecodedClmmTick {
    let liquidity_gross = u256_low_u128(word0);
    let liq_net_raw = u256_low_u128(word0.wrapping_shr(128));
    let liquidity_net = i128::from_be_bytes(liq_net_raw.to_be_bytes());
    let initialized = (u256_low_u128(word3.wrapping_shr(248)) & 0xFF) != 0;
    DecodedClmmTick {
        liquidity_gross,
        liquidity_net,
        initialized,
    }
}

/// Decoded Uniswap v4 `PoolManager` `slot0` word (`POOLS_SLOT = 6` + `0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedUniV4Slot0 {
    /// Current `sqrtPriceX96` (`uint160`, bits `0..160`).
    pub sqrt_price_x96: U256,
    /// Current active tick (`int24`, bits `160..184`).
    pub tick: i32,
    /// Packed `protocolFee` (`uint24`, bits `184..208`).
    pub protocol_fee: u32,
    /// Current `lpFee` in ppm (`uint24`, bits `208..232`).
    pub lp_fee: u32,
}

/// Decodes Uniswap v4 `PoolManager` `slot0` matching `StateLibrary.sol` bit-for-bit.
#[must_use]
pub fn decode_univ4_slot0(word: U256) -> DecodedUniV4Slot0 {
    let sqrt_mask = U256::from(1u64)
        .wrapping_shl(160)
        .wrapping_sub(U256::from(1u64));
    let sqrt_price_x96 = word & sqrt_mask;
    let tick_raw = u32::try_from(u256_low_u128(word.wrapping_shr(160)) & 0x00FF_FFFF).unwrap_or(0);
    let tick = decode_int24(tick_raw);
    let protocol_fee =
        u32::try_from(u256_low_u128(word.wrapping_shr(184)) & 0x00FF_FFFF).unwrap_or(0);
    let lp_fee = u32::try_from(u256_low_u128(word.wrapping_shr(208)) & 0x00FF_FFFF).unwrap_or(0);
    DecodedUniV4Slot0 {
        sqrt_price_x96,
        tick,
        protocol_fee,
        lp_fee,
    }
}

/// Computes canonical Uniswap v4 `PoolManager` storage slots (`POOLS_SLOT = 6`) for `pool_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UniV4PoolSlots {
    /// Base `slot0` slot (`keccak256(abi.encode(poolId, 6))`).
    pub slot0: U256,
    /// Active `liquidity` slot (`slot0 + 3`).
    pub liquidity: U256,
}

impl UniV4PoolSlots {
    /// Derives exact `StateLibrary.sol` slots using `hpm_protocols::math::univ4`.
    #[must_use]
    pub fn derive(pool_id: B256) -> Self {
        let _ = UNIV4_POOLS_SLOT;
        Self {
            slot0: U256::from_be_bytes(univ4_state_slot(pool_id).0),
            liquidity: U256::from_be_bytes(univ4_liquidity_slot(pool_id).0),
        }
    }

    /// Derives `ticks[tick]` storage slot inside `PoolManager`.
    #[must_use]
    pub fn tick_slot(pool_id: B256, tick: i32) -> U256 {
        U256::from_be_bytes(univ4_tick_info_slot(pool_id, tick).0)
    }

    /// Derives `tickBitmap[word_pos]` storage slot inside `PoolManager`.
    #[must_use]
    pub fn tick_bitmap_slot(pool_id: B256, word_pos: i16) -> U256 {
        U256::from_be_bytes(univ4_tick_bitmap_slot(pool_id, word_pos).0)
    }
}

/// Decodes Liquidity Book v2.1/v2.2 packed `_bins[id]` reserves `(reserveX: u128, reserveY: u128)`.
#[must_use]
pub fn decode_lb_bin_reserves(word: U256) -> (u128, u128) {
    let reserve_x = u256_low_u128(word);
    let reserve_y = u256_low_u128(word.wrapping_shr(128));
    (reserve_x, reserve_y)
}

/// Decodes Liquidity Book v2.1/v2.2 `activeId` (`uint24`, bits `232..256` in packed `_parameters`).
#[must_use]
pub fn decode_lb_active_id(params_word: U256) -> u32 {
    u32::try_from(u256_low_u128(params_word.wrapping_shr(232)) & 0x00FF_FFFF).unwrap_or(0)
}

/// Decoded Balancer v3 `Vault` packed token balance word (`rawBalance`, `scaledBalance`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedBalancerV3Balance {
    /// Raw token balance (`uint128`, bits `0..128`).
    pub raw_balance: u128,
    /// Rate-scaled balance (`uint128`, bits `128..256`).
    pub scaled_balance: u128,
}

/// Decodes Balancer v3 `Vault._poolTokenBalances[pool][idx]` packed `bytes32` word.
#[must_use]
pub fn decode_balancer_v3_packed_balance(word: U256) -> DecodedBalancerV3Balance {
    DecodedBalancerV3Balance {
        raw_balance: u256_low_u128(word),
        scaled_balance: u256_low_u128(word.wrapping_shr(128)),
    }
}

/// Decoded Morpho Blue isolated market state (`Morpho.sol` mapping at slot `3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedMorphoMarket {
    /// Total supplied assets (`uint128`, word `+0` bits `0..128`).
    pub total_supply_assets: u128,
    /// Total supply shares (`uint128`, word `+0` bits `128..256`).
    pub total_supply_shares: u128,
    /// Total borrowed assets (`uint128`, word `+1` bits `0..128`).
    pub total_borrow_assets: u128,
    /// Total borrow shares (`uint128`, word `+1` bits `128..256`).
    pub total_borrow_shares: u128,
    /// Last interest accrual Unix timestamp (`uint128`, word `+2` bits `0..128`).
    pub last_update: u128,
    /// Protocol fee in WAD (`uint128`, word `+2` bits `128..256`).
    pub fee: u128,
}

/// Derives the three consecutive storage slots (`+0`, `+1`, `+2`) of `Morpho.market[market_id]`.
#[must_use]
pub fn morpho_blue_market_slots(market_id: B256) -> [U256; 3] {
    let base = mapping_slot_b256(market_id, MORPHO_BLUE_MARKET_SLOT);
    [base, slot_add(base, 1), slot_add(base, 2)]
}

/// Decodes Morpho Blue `market[id]` words `(+0, +1, +2)` into [`DecodedMorphoMarket`].
#[must_use]
pub fn decode_morpho_blue_market(word0: U256, word1: U256, word2: U256) -> DecodedMorphoMarket {
    DecodedMorphoMarket {
        total_supply_assets: u256_low_u128(word0),
        total_supply_shares: u256_low_u128(word0.wrapping_shr(128)),
        total_borrow_assets: u256_low_u128(word1),
        total_borrow_shares: u256_low_u128(word1.wrapping_shr(128)),
        last_update: u256_low_u128(word2),
        fee: u256_low_u128(word2.wrapping_shr(128)),
    }
}

/// Decodes CCTP v2 `MessageTransmitterV2.usedNonces[nonce]` storage word (`!= 0` => consumed).
#[must_use]
pub fn decode_cctp_used_nonce(word: U256) -> bool {
    !word.is_zero()
}

/// Decoded ERC-4626 vault snapshot obtained via Tier-B local `Evm2ReplaySession::static_view_call`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedErc4626State {
    /// `totalAssets()`.
    pub total_assets: U256,
    /// `totalSupply()`.
    pub total_supply: U256,
    /// `maxDeposit(address(0))`.
    pub max_deposit: U256,
    /// `maxRedeem(address(0))`.
    pub max_redeem: U256,
}

/// Codehash-pinned Tier-A binding entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlotDecoderBinding {
    /// Target contract (or proxy) address.
    pub address: Address,
    /// Verified runtime (or resolved proxy implementation) keccak256 codehash.
    pub verified_impl_codehash: B256,
    /// Bound direct storage-slot layout (or [`SlotLayoutKind::LocalViewFallback`]).
    pub layout: SlotLayoutKind,
}

/// Materialization result pairing the ground-truth decoded value with any `E9201` drift error
/// triggered during Tier-A vs Tier-B cross-verification.
#[derive(Debug)]
pub struct MaterializedValue<T> {
    /// Exact decoded state (Tier-B ground truth whenever cross-verified or failed over).
    pub value: T,
    /// `true` iff Tier A produced this value directly without Tier-B fallback.
    pub used_tier_a: bool,
    /// Present (`E9201`) iff Tier A disagreed with Tier B and this binding was permanently failed
    /// over to [`SlotLayoutKind::LocalViewFallback`].
    pub drift_error: Option<ExExIndexerError>,
}

/// Registry governing codehash-pinned Tier-A slot decoding, periodic Tier-B cross-verification,
/// immediate proxy-upgrade invalidation, and permanent `E9201` failover (`SPEC-15 §4.1`).
#[derive(Clone, Debug, Default)]
pub struct SlotDecoderRegistry {
    bindings: HashMap<(Address, B256), SlotLayoutKind>,
    last_verified_block: HashMap<(Address, B256), u64>,
    failed_over_bindings: HashSet<(Address, B256)>,
    cross_verify_interval: u64,
}

impl SlotDecoderRegistry {
    /// Creates a new [`SlotDecoderRegistry`] with the canonical `1_000`-block cross-verification
    /// interval.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bindings: HashMap::new(),
            last_verified_block: HashMap::new(),
            failed_over_bindings: HashSet::new(),
            cross_verify_interval: CROSS_VERIFY_INTERVAL_BLOCKS,
        }
    }

    /// Overrides the periodic cross-verification interval in blocks.
    #[must_use]
    pub const fn with_cross_verify_interval(mut self, interval_blocks: u64) -> Self {
        self.cross_verify_interval = interval_blocks;
        self
    }

    /// Registers a codehash-pinned Tier-A [`SlotLayoutKind`] for `(address, verified_impl_codehash)`.
    ///
    /// If `(address, verified_impl_codehash)` has already failed over via `E9201`, this binding
    /// stays permanently locked in [`SlotLayoutKind::LocalViewFallback`].
    pub fn pin_binding(
        &mut self,
        address: Address,
        verified_impl_codehash: B256,
        layout: SlotLayoutKind,
    ) {
        let key = (address, verified_impl_codehash);
        if self.failed_over_bindings.contains(&key) {
            self.bindings.insert(key, SlotLayoutKind::LocalViewFallback);
        } else {
            self.bindings.insert(key, layout);
        }
    }

    /// Resolves the active [`SlotLayoutKind`] for `(address, verified_impl_codehash)`.
    /// Returns [`SlotLayoutKind::LocalViewFallback`] if unpinned or previously failed over (`E9201`).
    #[must_use]
    pub fn resolve_layout(&self, address: Address, verified_impl_codehash: B256) -> SlotLayoutKind {
        let key = (address, verified_impl_codehash);
        if self.failed_over_bindings.contains(&key) {
            return SlotLayoutKind::LocalViewFallback;
        }
        self.bindings
            .get(&key)
            .copied()
            .unwrap_or(SlotLayoutKind::LocalViewFallback)
    }

    /// Returns `true` iff `(address, verified_impl_codehash)` permanently failed over to Tier B
    /// following an `E9201` drift detection.
    #[must_use]
    pub fn is_failed_over(&self, address: Address, verified_impl_codehash: B256) -> bool {
        self.failed_over_bindings
            .contains(&(address, verified_impl_codehash))
    }

    /// Invalidates every cached Tier-A binding for `address` (called immediately on any `E3032`
    /// proxy/beacon implementation change).
    pub fn invalidate_address(&mut self, address: Address) {
        self.bindings.retain(|&(addr, _), _| addr != address);
        self.last_verified_block
            .retain(|&(addr, _), _| addr != address);
    }

    /// Permanently disables Tier-A slot decoding for `(address, verified_impl_codehash)` and
    /// switches it to [`SlotLayoutKind::LocalViewFallback`] (`E9201`).
    pub fn force_permanent_failover(&mut self, address: Address, verified_impl_codehash: B256) {
        let key = (address, verified_impl_codehash);
        self.failed_over_bindings.insert(key);
        self.bindings.insert(key, SlotLayoutKind::LocalViewFallback);
    }

    fn needs_cross_verify(&self, key: (Address, B256), block_number: u64) -> bool {
        if self.cross_verify_interval == 0 {
            return false;
        }
        match self.last_verified_block.get(&key) {
            None => true,
            Some(&last) => block_number.saturating_sub(last) >= self.cross_verify_interval,
        }
    }

    /// Returns `true` iff materializing `UniV2` reserves for `(pool, verified_codehash)` at
    /// `block_number` will execute a Tier-B `Evm2ReplaySession` static view call (either because
    /// the layout falls back to Tier B or because periodic cross-verification is due).
    #[must_use]
    pub fn needs_univ2_session(
        &self,
        pool: Address,
        verified_codehash: B256,
        block_number: u64,
    ) -> bool {
        let layout = self.resolve_layout(pool, verified_codehash);
        if layout != SlotLayoutKind::UniV2PackedSlot8 {
            return true;
        }
        self.needs_cross_verify((pool, verified_codehash), block_number)
    }

    /// Returns `true` iff materializing CLMM (`UniV3`/`AeroCl`) state for
    /// `(pool, verified_codehash)` at `block_number` will execute a Tier-B `Evm2ReplaySession`
    /// static view call.
    #[must_use]
    pub fn needs_clmm_session(
        &self,
        pool: Address,
        verified_codehash: B256,
        block_number: u64,
    ) -> bool {
        let layout = self.resolve_layout(pool, verified_codehash);
        if !matches!(
            layout,
            SlotLayoutKind::UniV3Canonical | SlotLayoutKind::SlipstreamClPinned
        ) {
            return true;
        }
        self.needs_cross_verify((pool, verified_codehash), block_number)
    }

    /// Materializes Uniswap v2 reserves for `(pool, verified_codehash)` at `block_number`, using
    /// Tier-A slot `8` decoding when pinned and cross-verifying against Tier-B
    /// `Evm2ReplaySession::static_view_call(getReserves())` on initial registration and every
    /// `cross_verify_interval` blocks (`E9201` permanent failover on any divergence!).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Simulation`] if local state or Tier-B static view execution fails.
    pub fn materialize_univ2_reserves<B: SimStateRead>(
        &mut self,
        pool: Address,
        verified_codehash: B256,
        block_number: u64,
        state: &B,
        session: Option<&mut Evm2ReplaySession<'_, B>>,
    ) -> Result<MaterializedValue<DecodedUniV2Reserves>, ExExIndexerError> {
        let key = (pool, verified_codehash);
        let layout = self.resolve_layout(pool, verified_codehash);

        if layout == SlotLayoutKind::UniV2PackedSlot8 {
            let word = state.storage_at(pool, U256::from(UNIV2_RESERVES_SLOT))?;
            let tier_a = decode_univ2_slot8(word);

            if let Some(sess) = session
                && self.needs_cross_verify(key, block_number)
            {
                let tier_b = fetch_univ2_reserves_tier_b(sess, pool)?;
                if tier_a.reserve0 != tier_b.reserve0 || tier_a.reserve1 != tier_b.reserve1 {
                    self.force_permanent_failover(pool, verified_codehash);
                    let err = ExExIndexerError::SlotDecoderDrift {
                        address: pool,
                        codehash: verified_codehash,
                        detail: format!(
                            "UniV2 slot8 ({}, {}) != getReserves() ({}, {})",
                            tier_a.reserve0, tier_a.reserve1, tier_b.reserve0, tier_b.reserve1
                        ),
                    };
                    return Ok(MaterializedValue {
                        value: tier_b,
                        used_tier_a: false,
                        drift_error: Some(err),
                    });
                }
                self.last_verified_block.insert(key, block_number);
            }

            return Ok(MaterializedValue {
                value: tier_a,
                used_tier_a: true,
                drift_error: None,
            });
        }

        // Tier B fallback
        let sess = session.ok_or_else(|| ExExIndexerError::SlotDecoderDrift {
            address: pool,
            codehash: verified_codehash,
            detail: "Tier-B Evm2ReplaySession required for LocalViewFallback".to_owned(),
        })?;
        let tier_b = fetch_univ2_reserves_tier_b(sess, pool)?;
        Ok(MaterializedValue {
            value: tier_b,
            used_tier_a: false,
            drift_error: None,
        })
    }

    /// Materializes Uniswap v3 / Slipstream CL `(slot0, liquidity)` with Tier-A direct decoding and
    /// periodic Tier-B `slot0()` + `liquidity()` `static_view_call` cross-verification (`E9201`
    /// permanent failover on any divergence!).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] if state reads or Tier-B local view calls fail.
    pub fn materialize_clmm_state<B: SimStateRead>(
        &mut self,
        pool: Address,
        verified_codehash: B256,
        block_number: u64,
        state: &B,
        session: Option<&mut Evm2ReplaySession<'_, B>>,
    ) -> Result<MaterializedValue<(DecodedClmmSlot0, u128)>, ExExIndexerError> {
        let key = (pool, verified_codehash);
        let layout = self.resolve_layout(pool, verified_codehash);

        if matches!(
            layout,
            SlotLayoutKind::UniV3Canonical | SlotLayoutKind::SlipstreamClPinned
        ) {
            let slot0_word = state.storage_at(pool, U256::from(UNIV3_SLOT0_SLOT))?;
            let liq_word = state.storage_at(pool, U256::from(UNIV3_LIQUIDITY_SLOT))?;
            let slot0_a = if layout == SlotLayoutKind::SlipstreamClPinned {
                decode_slipstream_slot0(slot0_word)
            } else {
                decode_univ3_slot0(slot0_word)
            };
            let liq_a = u256_low_u128(liq_word);

            if let Some(sess) = session
                && self.needs_cross_verify(key, block_number)
            {
                let (slot0_b, liq_b) = fetch_univ3_state_tier_b(sess, pool)?;
                if slot0_a.sqrt_price_x96 != slot0_b.sqrt_price_x96
                    || slot0_a.tick != slot0_b.tick
                    || liq_a != liq_b
                {
                    self.force_permanent_failover(pool, verified_codehash);
                    let err = ExExIndexerError::SlotDecoderDrift {
                        address: pool,
                        codehash: verified_codehash,
                        detail: format!(
                            "CLMM Tier-A (sqrt={}, tick={}, liq={}) != Tier-B (sqrt={}, tick={}, liq={})",
                            slot0_a.sqrt_price_x96,
                            slot0_a.tick,
                            liq_a,
                            slot0_b.sqrt_price_x96,
                            slot0_b.tick,
                            liq_b
                        ),
                    };
                    return Ok(MaterializedValue {
                        value: (slot0_b, liq_b),
                        used_tier_a: false,
                        drift_error: Some(err),
                    });
                }
                self.last_verified_block.insert(key, block_number);
            }

            return Ok(MaterializedValue {
                value: (slot0_a, liq_a),
                used_tier_a: true,
                drift_error: None,
            });
        }

        let sess = session.ok_or_else(|| ExExIndexerError::SlotDecoderDrift {
            address: pool,
            codehash: verified_codehash,
            detail: "Tier-B Evm2ReplaySession required for CLMM LocalViewFallback".to_owned(),
        })?;
        let tier_b = fetch_univ3_state_tier_b(sess, pool)?;
        Ok(MaterializedValue {
            value: tier_b,
            used_tier_a: false,
            drift_error: None,
        })
    }

    /// Materializes Uniswap v4 `PoolManager` `(slot0, liquidity)` directly from `POOLS_SLOT = 6`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Simulation`] if reading `PoolManager` slots fails.
    pub fn materialize_univ4_state<B: SimStateRead>(
        &self,
        pool_manager: Address,
        pool_id: B256,
        state: &B,
    ) -> Result<(DecodedUniV4Slot0, u128), ExExIndexerError> {
        let slots = UniV4PoolSlots::derive(pool_id);
        let slot0_word = state.storage_at(pool_manager, slots.slot0)?;
        let liq_word = state.storage_at(pool_manager, slots.liquidity)?;
        Ok((decode_univ4_slot0(slot0_word), u256_low_u128(liq_word)))
    }

    /// Materializes Morpho Blue isolated market state from `Morpho.sol` slot `3` with optional
    /// Tier-B `market(bytes32)` cross-verification (`E9201` permanent failover on drift).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] if state reads or Tier-B view execution fail.
    pub fn materialize_morpho_market<B: SimStateRead>(
        &mut self,
        morpho: Address,
        verified_codehash: B256,
        market_id: B256,
        block_number: u64,
        state: &B,
        session: Option<&mut Evm2ReplaySession<'_, B>>,
    ) -> Result<MaterializedValue<DecodedMorphoMarket>, ExExIndexerError> {
        let key = (morpho, verified_codehash);
        let layout = self.resolve_layout(morpho, verified_codehash);
        if layout == SlotLayoutKind::MorphoBlueSlot3 {
            let [s0, s1, s2] = morpho_blue_market_slots(market_id);
            let w0 = state.storage_at(morpho, s0)?;
            let w1 = state.storage_at(morpho, s1)?;
            let w2 = state.storage_at(morpho, s2)?;
            let tier_a = decode_morpho_blue_market(w0, w1, w2);

            if let Some(sess) = session
                && self.needs_cross_verify(key, block_number)
            {
                let tier_b = fetch_morpho_market_tier_b(sess, morpho, market_id)?;
                if tier_a != tier_b {
                    self.force_permanent_failover(morpho, verified_codehash);
                    let err = ExExIndexerError::SlotDecoderDrift {
                        address: morpho,
                        codehash: verified_codehash,
                        detail: format!(
                            "Morpho slot3 supply/borrow ({}/{}) != market() ({}/{})",
                            tier_a.total_supply_assets,
                            tier_a.total_borrow_assets,
                            tier_b.total_supply_assets,
                            tier_b.total_borrow_assets
                        ),
                    };
                    return Ok(MaterializedValue {
                        value: tier_b,
                        used_tier_a: false,
                        drift_error: Some(err),
                    });
                }
                self.last_verified_block.insert(key, block_number);
            }

            return Ok(MaterializedValue {
                value: tier_a,
                used_tier_a: true,
                drift_error: None,
            });
        }

        let sess = session.ok_or_else(|| ExExIndexerError::SlotDecoderDrift {
            address: morpho,
            codehash: verified_codehash,
            detail: "Tier-B Evm2ReplaySession required for Morpho LocalViewFallback".to_owned(),
        })?;
        let tier_b = fetch_morpho_market_tier_b(sess, morpho, market_id)?;
        Ok(MaterializedValue {
            value: tier_b,
            used_tier_a: false,
            drift_error: None,
        })
    }

    /// Materializes an ERC-4626 vault via Tier-B local `Evm2ReplaySession::static_view_call`
    /// (`totalAssets`, `totalSupply`, `maxDeposit`, `maxRedeem`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Simulation`] if any static view call reverts or fails.
    pub fn materialize_erc4626_tier_b<B: SimStateRead>(
        session: &mut Evm2ReplaySession<'_, B>,
        vault: Address,
    ) -> Result<DecodedErc4626State, ExExIndexerError> {
        let total_assets_raw = session
            .static_view_call(
                vault,
                Bytes::from(view_sol::totalAssetsCall {}.abi_encode()),
            )?
            .output;
        let total_assets = view_sol::totalAssetsCall::abi_decode_returns(total_assets_raw.as_ref())
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        let total_supply_raw = session
            .static_view_call(
                vault,
                Bytes::from(view_sol::totalSupplyCall {}.abi_encode()),
            )?
            .output;
        let total_supply = view_sol::totalSupplyCall::abi_decode_returns(total_supply_raw.as_ref())
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        let max_deposit_raw = session
            .static_view_call(
                vault,
                Bytes::from(
                    view_sol::maxDepositCall {
                        receiver: Address::ZERO,
                    }
                    .abi_encode(),
                ),
            )?
            .output;
        let max_deposit = view_sol::maxDepositCall::abi_decode_returns(max_deposit_raw.as_ref())
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        let max_redeem_raw = session
            .static_view_call(
                vault,
                Bytes::from(
                    view_sol::maxRedeemCall {
                        owner: Address::ZERO,
                    }
                    .abi_encode(),
                ),
            )?
            .output;
        let max_redeem = view_sol::maxRedeemCall::abi_decode_returns(max_redeem_raw.as_ref())
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        Ok(DecodedErc4626State {
            total_assets,
            total_supply,
            max_deposit,
            max_redeem,
        })
    }
}

/// In-place [`PoolSnapshot`] v8 mutator and reversible delta recorder.
///
/// Applies numeric pool reserve, CLMM, and vault mutations onto a working [`PoolSnapshot`],
/// refreshes [`PoolBitmaps`], validates invariants fail-closed (`E9205`), and produces paired
/// [`ReversibleBlockDelta`] and [`ReversibleAuxiliaryDelta`] records.
#[derive(Debug, Default)]
pub struct PoolSnapshotMutator;

impl PoolSnapshotMutator {
    /// Updates one `UniV2SoA` row in place and appends its exact reversible [`UniV2Delta`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if `row_index` is
    /// out of bounds.
    pub fn apply_univ2_reserves(
        snapshot: &mut PoolSnapshot,
        row_index: u32,
        next_reserve0: u128,
        next_reserve1: u128,
        block_delta: &mut ReversibleBlockDelta,
        touched_pool_ids: &mut Vec<u32>,
    ) -> Result<(), ExExIndexerError> {
        let row = usize::try_from(row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("row_index".to_owned())
        })?;
        let prev_r0 = snapshot.uni_v2.reserve0.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "uni_v2 row {row} out of bounds"
            ))
        })?;
        let prev_r1 = snapshot.uni_v2.reserve1.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "uni_v2 row {row} out of bounds"
            ))
        })?;
        if prev_r0 == next_reserve0 && prev_r1 == next_reserve1 {
            return Ok(());
        }
        if let Some(slot) = snapshot.uni_v2.reserve0.get_mut(row) {
            *slot = next_reserve0;
        }
        if let Some(slot) = snapshot.uni_v2.reserve1.get_mut(row) {
            *slot = next_reserve1;
        }
        block_delta.uni_v2_deltas.push(UniV2Delta {
            row_index,
            prev_reserve0: prev_r0,
            prev_reserve1: prev_r1,
            next_reserve0,
            next_reserve1,
        });
        if let Some(&pid) = snapshot.uni_v2.pool_ids.get(row) {
            touched_pool_ids.push(pid.0);
        }
        Ok(())
    }

    /// Updates one `ClmmSoA` row (`UniV3`, `AeroCl`, or `UniV4`) in place and appends its exact
    /// reversible [`ClmmDelta`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) on invalid table
    /// or out-of-bounds row.
    #[expect(
        clippy::too_many_arguments,
        reason = "in-place CLMM SoA update recording exact reversible ClmmDelta and touched PoolId"
    )]
    pub fn apply_clmm_state(
        snapshot: &mut PoolSnapshot,
        protocol: PoolKindTag,
        row_index: u32,
        next_sqrt_price_x96: U256,
        next_tick: i32,
        next_liquidity: u128,
        block_delta: &mut ReversibleBlockDelta,
        touched_pool_ids: &mut Vec<u32>,
    ) -> Result<(), ExExIndexerError> {
        let row = usize::try_from(row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("row_index".to_owned())
        })?;
        let clmm = match protocol {
            PoolKindTag::UniV3 => &mut snapshot.uni_v3,
            PoolKindTag::AeroCl => &mut snapshot.aero_cl,
            PoolKindTag::UniV4 => &mut snapshot.uni_v4.clmm,
            other => {
                return Err(ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                    "protocol {other:?} is not a CLMM SoA table"
                )));
            }
        };
        let prev_sp = clmm.sqrt_price_x96.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "clmm {protocol:?} row {row} out of bounds"
            ))
        })?;
        let prev_tick = clmm.tick.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "clmm {protocol:?} row {row} out of bounds"
            ))
        })?;
        let prev_liq = clmm.liquidity.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "clmm {protocol:?} row {row} out of bounds"
            ))
        })?;
        let next_sp = U256Bytes::from(next_sqrt_price_x96);
        if prev_sp == next_sp && prev_tick == next_tick && prev_liq == next_liquidity {
            return Ok(());
        }
        if let Some(s) = clmm.sqrt_price_x96.get_mut(row) {
            *s = next_sp;
        }
        if let Some(t) = clmm.tick.get_mut(row) {
            *t = next_tick;
        }
        if let Some(l) = clmm.liquidity.get_mut(row) {
            *l = next_liquidity;
        }
        block_delta.clmm_deltas.push(ClmmDelta {
            protocol,
            row_index,
            prev_sqrt_price_x96: prev_sp,
            prev_tick,
            prev_liquidity: prev_liq,
            next_sqrt_price_x96: next_sp,
            next_tick,
            next_liquidity,
        });
        if let Some(&pid) = clmm.pool_ids.get(row) {
            touched_pool_ids.push(pid.0);
        }
        Ok(())
    }

    /// Updates one `AeroV2SoA` row in place and records its reversible [`AeroV2AuxDelta`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if `row_index` is
    /// out of bounds.
    pub fn apply_aero_v2_reserves(
        snapshot: &mut PoolSnapshot,
        row_index: u32,
        next_reserve0: U256,
        next_reserve1: U256,
        aux_delta: &mut ReversibleAuxiliaryDelta,
        touched_pool_ids: &mut Vec<u32>,
    ) -> Result<(), ExExIndexerError> {
        let row = usize::try_from(row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("row_index".to_owned())
        })?;
        let prev_r0 = snapshot.aero_v2.reserve0.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "aero_v2 row {row} out of bounds"
            ))
        })?;
        let prev_r1 = snapshot.aero_v2.reserve1.get(row).copied().ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                "aero_v2 row {row} out of bounds"
            ))
        })?;
        let next_r0 = U256Bytes::from(next_reserve0);
        let next_r1 = U256Bytes::from(next_reserve1);
        if prev_r0 == next_r0 && prev_r1 == next_r1 {
            return Ok(());
        }
        if let Some(s) = snapshot.aero_v2.reserve0.get_mut(row) {
            *s = next_r0;
        }
        if let Some(s) = snapshot.aero_v2.reserve1.get_mut(row) {
            *s = next_r1;
        }
        aux_delta.aero_v2_deltas.push(AeroV2AuxDelta {
            row_index,
            prev_reserve0: prev_r0,
            prev_reserve1: prev_r1,
            next_reserve0: next_r0,
            next_reserve1: next_r1,
        });
        if let Some(&pid) = snapshot.aero_v2.pool_ids.get(row) {
            touched_pool_ids.push(pid.0);
        }
        Ok(())
    }

    /// Updates one `Erc4626EdgeSoA` row in place and records its reversible [`Erc4626AuxDelta`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if `row_index` is
    /// out of bounds.
    pub fn apply_erc4626_state(
        snapshot: &mut PoolSnapshot,
        row_index: u32,
        next_state: DecodedErc4626State,
        aux_delta: &mut ReversibleAuxiliaryDelta,
        touched_pool_ids: &mut Vec<u32>,
    ) -> Result<(), ExExIndexerError> {
        let row = usize::try_from(row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("row_index".to_owned())
        })?;
        let prev_assets = snapshot
            .erc4626
            .total_assets
            .get(row)
            .copied()
            .ok_or_else(|| {
                ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                    "erc4626 row {row} out of bounds"
                ))
            })?;
        let prev_supply = snapshot
            .erc4626
            .total_supply
            .get(row)
            .copied()
            .ok_or_else(|| {
                ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                    "erc4626 row {row} out of bounds"
                ))
            })?;
        let prev_max_deposit = snapshot
            .erc4626
            .max_deposit
            .get(row)
            .copied()
            .unwrap_or_default();
        let prev_max_redeem = snapshot
            .erc4626
            .max_redeem
            .get(row)
            .copied()
            .unwrap_or_default();

        let next_assets = U256Bytes::from(next_state.total_assets);
        let next_supply = U256Bytes::from(next_state.total_supply);
        let next_max_deposit = U256Bytes::from(next_state.max_deposit);
        let next_max_redeem = U256Bytes::from(next_state.max_redeem);

        if prev_assets == next_assets
            && prev_supply == next_supply
            && prev_max_deposit == next_max_deposit
            && prev_max_redeem == next_max_redeem
        {
            return Ok(());
        }

        if let Some(s) = snapshot.erc4626.total_assets.get_mut(row) {
            *s = next_assets;
        }
        if let Some(s) = snapshot.erc4626.total_supply.get_mut(row) {
            *s = next_supply;
        }
        if let Some(s) = snapshot.erc4626.max_deposit.get_mut(row) {
            *s = next_max_deposit;
        }
        if let Some(s) = snapshot.erc4626.max_redeem.get_mut(row) {
            *s = next_max_redeem;
        }

        aux_delta.erc4626_deltas.push(Erc4626AuxDelta {
            row_index,
            prev_total_assets: prev_assets,
            prev_total_supply: prev_supply,
            prev_max_deposit,
            prev_max_redeem,
            next_total_assets: next_assets,
            next_total_supply: next_supply,
            next_max_deposit,
            next_max_redeem,
        });
        if let Some(&pid) = snapshot.erc4626.pool_ids.get(row) {
            touched_pool_ids.push(pid.0);
        }
        Ok(())
    }

    /// Structurally appends a newly discovered AMM pool (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`)
    /// into `snapshot`, rebuilding CSR and [`PoolBitmaps`] while strictly enforcing anti-honeypot
    /// quarantine (`UnverifiedHeuristic` NEVER enters `PoolBitmaps::active_pools`!).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if the resulting
    /// snapshot fails [`PoolSnapshot::validate_invariants`].
    #[expect(
        clippy::too_many_lines,
        reason = "atomic structural insertion maintaining strict CSR, venue_meta, SoA, and RoaringBitmap parity"
    )]
    pub fn admit_discovered_amm_pool(
        snapshot: &mut PoolSnapshot,
        record: &DiscoveredEntityRecord,
        venue_meta: Option<PoolVenueMeta>,
        initial_liquidity: InitialLiquidity,
    ) -> Result<Option<PoolId>, ExExIndexerError> {
        let hpm_exex_core::DiscoveredEntityKind::AmmPool {
            address,
            pool_kind_tag,
            tokens,
            ..
        } = &record.entity
        else {
            return Ok(None);
        };
        let Some(kind) = pool_kind_from_u8(*pool_kind_tag) else {
            return Ok(None);
        };
        if tokens.len() < 2 {
            return Ok(None);
        }
        let Some(&tok0_bytes) = tokens.first() else {
            return Ok(None);
        };
        let Some(&tok1_bytes) = tokens.get(1) else {
            return Ok(None);
        };
        let tok0_addr = tok0_bytes.to_address();
        let tok1_addr = tok1_bytes.to_address();
        if tok0_addr == tok1_addr {
            return Ok(None);
        }

        // Prevent duplicate insertion of an already-indexed pool address
        if find_pool_by_address(snapshot, address.to_address()).is_some() {
            return Ok(None);
        }

        let t0 = ensure_token(snapshot, tok0_addr)?;
        let t1 = ensure_token(snapshot, tok1_addr)?;

        let new_pid = PoolId(snapshot.csr.num_pools);
        let flags = record.to_pool_flags(initial_liquidity);

        let row_index = match kind {
            PoolKindTag::UniV2 => {
                let row = u32::try_from(snapshot.uni_v2.pool_ids.len()).map_err(|_| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(
                        "uni_v2 capacity exceeded".to_owned(),
                    )
                })?;
                snapshot.uni_v2.pool_ids.push(new_pid);
                snapshot.uni_v2.addresses.push(*address);
                snapshot.uni_v2.reserve0.push(0);
                snapshot.uni_v2.reserve1.push(0);
                snapshot.uni_v2.fee_bps.push(30);
                snapshot.uni_v2.gas_overhead.push(105_000);
                row
            }
            PoolKindTag::AeroV2 => {
                let row = u32::try_from(snapshot.aero_v2.pool_ids.len()).map_err(|_| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(
                        "aero_v2 capacity exceeded".to_owned(),
                    )
                })?;
                snapshot.aero_v2.pool_ids.push(new_pid);
                snapshot.aero_v2.addresses.push(*address);
                snapshot.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
                snapshot.aero_v2.reserve0.push(U256Bytes::default());
                snapshot.aero_v2.reserve1.push(U256Bytes::default());
                snapshot
                    .aero_v2
                    .dec0_scale
                    .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
                snapshot
                    .aero_v2
                    .dec1_scale
                    .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
                snapshot.aero_v2.fee_ppm.push(3_000);
                if !snapshot.aero_v2.fee_cap_ppm.is_empty() {
                    snapshot.aero_v2.fee_cap_ppm.push(3_000);
                }
                row
            }
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                let clmm = if kind == PoolKindTag::UniV3 {
                    &mut snapshot.uni_v3
                } else {
                    &mut snapshot.aero_cl
                };
                let row = u32::try_from(clmm.pool_ids.len()).map_err(|_| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(
                        "clmm capacity exceeded".to_owned(),
                    )
                })?;
                clmm.pool_ids.push(new_pid);
                clmm.addresses.push(*address);
                clmm.sqrt_price_x96
                    .push(U256Bytes::from(U256::from(1u128 << 96)));
                clmm.tick.push(0);
                clmm.liquidity.push(0);
                clmm.fee_ppm.push(3_000);
                if !clmm.fee_cap_ppm.is_empty() {
                    clmm.fee_cap_ppm.push(3_000);
                }
                clmm.tick_spacing.push(60);
                clmm.tick_page_range.push(RangeU32::default());
                clmm.hydrated_word_bounds.push(TickWordCoverage::None);
                row
            }
            _ => return Ok(None),
        };

        // Rebuild CSR borrowing existing pool->token slices directly from `snapshot.csr`
        // (eliminating N_pools per-pool `Vec<TokenId>` clones!).
        let new_pair = [t0, t1];
        let new_csr = {
            let existing_count = usize::try_from(snapshot.csr.num_pools).unwrap_or(0);
            let mut pool_token_slices: Vec<&[TokenId]> =
                Vec::with_capacity(existing_count.saturating_add(1));
            for pid_raw in 0..snapshot.csr.num_pools {
                pool_token_slices
                    .push(snapshot.csr.tokens_for_pool(PoolId(pid_raw)).unwrap_or(&[]));
            }
            pool_token_slices.push(new_pair.as_slice());

            let mut locators = Vec::with_capacity(existing_count.saturating_add(1));
            locators.extend_from_slice(&snapshot.csr.pool_locator);
            locators.push(PoolLocator {
                protocol_tag: kind,
                flags,
                row_index,
            });

            let num_tokens = u32::try_from(snapshot.tokens.len()).map_err(|_| {
                ExExIndexerError::PoolSnapshotV8InvariantViolation(
                    "token table exceeds u32::MAX".to_owned(),
                )
            })?;
            PoolGraphCsr::build(num_tokens, &pool_token_slices, locators)
                .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?
        };
        snapshot.csr = new_csr;

        if !snapshot.venue_meta.is_empty()
            && let Some(meta) = venue_meta
        {
            snapshot.venue_meta.push(meta);
        }

        // Rebuild bitmaps strictly from CSR locators (enforcing active_pools quarantine!).
        snapshot.bitmaps = PoolBitmaps::from_csr(&snapshot.csr);
        snapshot
            .validate_invariants()
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
        Ok(Some(new_pid))
    }

    /// Structurally admits a batch of newly discovered AMM pools (`UniV2`, `AeroV2`, `UniV3`,
    /// `AeroCl`) in ONE CSR rebuild, ONE `PoolBitmaps::from_csr` rebuild, and ONE
    /// [`PoolSnapshot::validate_invariants`] check, borrowing existing token slices directly from
    /// `snapshot.csr` (zero per-pool `Vec<TokenId>` clones) and updating `pool_addr_index` in O(1).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if capacity limits
    /// or snapshot invariants fail.
    #[expect(
        clippy::too_many_lines,
        reason = "batched atomic structural insertion performing a single CSR, bitmap, and invariant rebuild per block"
    )]
    pub fn admit_discovered_amm_pools_batch(
        snapshot: &mut PoolSnapshot,
        records: &[(&DiscoveredEntityRecord, Option<PoolVenueMeta>)],
        initial_liquidity: InitialLiquidity,
        pool_addr_index: &mut HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>,
    ) -> Result<Vec<PoolId>, ExExIndexerError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }

        let mut token_index: HashMap<AddressBytes, TokenId> =
            HashMap::with_capacity(snapshot.tokens.len().saturating_add(records.len()));
        for (idx, meta) in snapshot.tokens.iter().enumerate() {
            if let Ok(id) = u32::try_from(idx) {
                token_index.entry(meta.address).or_insert(TokenId(id));
            }
        }

        let mut admitted_ids: Vec<PoolId> = Vec::new();
        let mut new_pairs: Vec<[TokenId; 2]> = Vec::new();
        let mut new_locators: Vec<PoolLocator> = Vec::new();
        let mut next_pid_raw = snapshot.csr.num_pools;

        for &(record, ref venue_meta) in records {
            let hpm_exex_core::DiscoveredEntityKind::AmmPool {
                address,
                pool_kind_tag,
                tokens,
                ..
            } = &record.entity
            else {
                continue;
            };
            let Some(kind) = pool_kind_from_u8(*pool_kind_tag) else {
                continue;
            };
            if tokens.len() < 2 {
                continue;
            }
            let (Some(&tok0_bytes), Some(&tok1_bytes)) = (tokens.first(), tokens.get(1)) else {
                continue;
            };
            if tok0_bytes == tok1_bytes {
                continue;
            }
            if pool_addr_index.contains_key(address) {
                continue;
            }

            let t0 = ensure_token_indexed(snapshot, &mut token_index, tok0_bytes)?;
            let t1 = ensure_token_indexed(snapshot, &mut token_index, tok1_bytes)?;

            let new_pid = PoolId(next_pid_raw);
            let flags = record.to_pool_flags(initial_liquidity);

            let row_index = match kind {
                PoolKindTag::UniV2 => {
                    let row = u32::try_from(snapshot.uni_v2.pool_ids.len()).map_err(|_| {
                        ExExIndexerError::PoolSnapshotV8InvariantViolation(
                            "uni_v2 capacity exceeded".to_owned(),
                        )
                    })?;
                    snapshot.uni_v2.pool_ids.push(new_pid);
                    snapshot.uni_v2.addresses.push(*address);
                    snapshot.uni_v2.reserve0.push(0);
                    snapshot.uni_v2.reserve1.push(0);
                    snapshot.uni_v2.fee_bps.push(30);
                    snapshot.uni_v2.gas_overhead.push(105_000);
                    row
                }
                PoolKindTag::AeroV2 => {
                    let row = u32::try_from(snapshot.aero_v2.pool_ids.len()).map_err(|_| {
                        ExExIndexerError::PoolSnapshotV8InvariantViolation(
                            "aero_v2 capacity exceeded".to_owned(),
                        )
                    })?;
                    snapshot.aero_v2.pool_ids.push(new_pid);
                    snapshot.aero_v2.addresses.push(*address);
                    snapshot.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
                    snapshot.aero_v2.reserve0.push(U256Bytes::default());
                    snapshot.aero_v2.reserve1.push(U256Bytes::default());
                    snapshot
                        .aero_v2
                        .dec0_scale
                        .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
                    snapshot
                        .aero_v2
                        .dec1_scale
                        .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
                    snapshot.aero_v2.fee_ppm.push(3_000);
                    if !snapshot.aero_v2.fee_cap_ppm.is_empty() {
                        snapshot.aero_v2.fee_cap_ppm.push(3_000);
                    }
                    row
                }
                PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                    let clmm = if kind == PoolKindTag::UniV3 {
                        &mut snapshot.uni_v3
                    } else {
                        &mut snapshot.aero_cl
                    };
                    let row = u32::try_from(clmm.pool_ids.len()).map_err(|_| {
                        ExExIndexerError::PoolSnapshotV8InvariantViolation(
                            "clmm capacity exceeded".to_owned(),
                        )
                    })?;
                    clmm.pool_ids.push(new_pid);
                    clmm.addresses.push(*address);
                    clmm.sqrt_price_x96
                        .push(U256Bytes::from(U256::from(1u128 << 96)));
                    clmm.tick.push(0);
                    clmm.liquidity.push(0);
                    clmm.fee_ppm.push(3_000);
                    if !clmm.fee_cap_ppm.is_empty() {
                        clmm.fee_cap_ppm.push(3_000);
                    }
                    clmm.tick_spacing.push(60);
                    clmm.tick_page_range.push(RangeU32::default());
                    clmm.hydrated_word_bounds.push(TickWordCoverage::None);
                    row
                }
                _ => continue,
            };

            next_pid_raw = next_pid_raw.checked_add(1).ok_or_else(|| {
                ExExIndexerError::PoolSnapshotV8InvariantViolation(
                    "pool count exceeds u32::MAX".to_owned(),
                )
            })?;
            pool_addr_index.insert(*address, (kind, row_index, new_pid));
            new_pairs.push([t0, t1]);
            new_locators.push(PoolLocator {
                protocol_tag: kind,
                flags,
                row_index,
            });
            if !snapshot.venue_meta.is_empty()
                && let Some(meta) = *venue_meta
            {
                snapshot.venue_meta.push(meta);
            }
            admitted_ids.push(new_pid);
        }

        if admitted_ids.is_empty() {
            return Ok(admitted_ids);
        }

        let new_csr = {
            let existing_count = usize::try_from(snapshot.csr.num_pools).unwrap_or(0);
            let total_pools = existing_count.saturating_add(new_pairs.len());
            let mut pool_token_slices: Vec<&[TokenId]> = Vec::with_capacity(total_pools);
            for pid_raw in 0..snapshot.csr.num_pools {
                pool_token_slices
                    .push(snapshot.csr.tokens_for_pool(PoolId(pid_raw)).unwrap_or(&[]));
            }
            for pair in &new_pairs {
                pool_token_slices.push(pair.as_slice());
            }

            let mut locators = Vec::with_capacity(total_pools);
            locators.extend_from_slice(&snapshot.csr.pool_locator);
            locators.extend_from_slice(&new_locators);

            let num_tokens = u32::try_from(snapshot.tokens.len()).map_err(|_| {
                ExExIndexerError::PoolSnapshotV8InvariantViolation(
                    "token table exceeds u32::MAX".to_owned(),
                )
            })?;
            PoolGraphCsr::build(num_tokens, &pool_token_slices, locators)
                .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?
        };
        snapshot.csr = new_csr;
        snapshot.bitmaps = PoolBitmaps::from_csr(&snapshot.csr);
        snapshot
            .validate_invariants()
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
        Ok(admitted_ids)
    }

    /// Advances `snapshot.header` to `next_header` and runs fail-closed
    /// [`PoolSnapshot::validate_invariants`] (`E9205`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if any invariant
    /// fails.
    pub fn finalize_and_validate(
        snapshot: &mut PoolSnapshot,
        next_header: PoolSnapshotHeader,
    ) -> Result<(), ExExIndexerError> {
        snapshot.header = next_header;
        snapshot
            .validate_invariants()
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))
    }

    /// Advances `snapshot.header` to `next_header` and validates strictly the incremental
    /// reserve-mutation invariants (`O(N_touched)` instead of `O(N_pools)`) via
    /// [`PoolSnapshot::validate_incremental_reserve_mutation`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if any checked
    /// invariant fails.
    pub fn finalize_and_validate_incremental(
        snapshot: &mut PoolSnapshot,
        next_header: PoolSnapshotHeader,
        touched_pool_ids: &[PoolId],
    ) -> Result<(), ExExIndexerError> {
        snapshot.header = next_header;
        snapshot
            .validate_incremental_reserve_mutation(touched_pool_ids)
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))
    }
}

/// Builds an O(1) lookup index mapping pool contract [`AddressBytes`] to
/// `(PoolKindTag, row_index, PoolId)` across all primary `SoA` tables in `snapshot`, matching
/// [`find_pool_by_address`] precedence verbatim.
#[must_use]
pub fn build_pool_addr_index(
    snapshot: &PoolSnapshot,
) -> HashMap<AddressBytes, (PoolKindTag, u32, PoolId)> {
    let total = snapshot
        .uni_v2
        .addresses
        .len()
        .saturating_add(snapshot.aero_v2.addresses.len())
        .saturating_add(snapshot.uni_v3.addresses.len())
        .saturating_add(snapshot.aero_cl.addresses.len())
        .saturating_add(snapshot.erc4626.vault_addresses.len());
    let mut index = HashMap::with_capacity(total);
    let tables: [(PoolKindTag, &[AddressBytes], &[PoolId]); 5] = [
        (
            PoolKindTag::UniV2,
            &snapshot.uni_v2.addresses,
            &snapshot.uni_v2.pool_ids,
        ),
        (
            PoolKindTag::AeroV2,
            &snapshot.aero_v2.addresses,
            &snapshot.aero_v2.pool_ids,
        ),
        (
            PoolKindTag::UniV3,
            &snapshot.uni_v3.addresses,
            &snapshot.uni_v3.pool_ids,
        ),
        (
            PoolKindTag::AeroCl,
            &snapshot.aero_cl.addresses,
            &snapshot.aero_cl.pool_ids,
        ),
        (
            PoolKindTag::Erc4626,
            &snapshot.erc4626.vault_addresses,
            &snapshot.erc4626.pool_ids,
        ),
    ];
    for (tag, addrs, pids) in tables {
        for (row, (&addr, &pid)) in addrs.iter().zip(pids.iter()).enumerate() {
            if let Ok(r) = u32::try_from(row) {
                index.entry(addr).or_insert((tag, r, pid));
            }
        }
    }
    index
}

/// Finds an indexed pool's `(PoolKindTag, row_index, PoolId)` by contract address across the
/// primary `SoA` tables.
#[must_use]
pub fn find_pool_by_address(
    snapshot: &PoolSnapshot,
    address: Address,
) -> Option<(PoolKindTag, u32, PoolId)> {
    let target = AddressBytes::from(address);
    if let Some(row) = snapshot.uni_v2.addresses.iter().position(|a| *a == target)
        && let Ok(r) = u32::try_from(row)
        && let Some(&pid) = snapshot.uni_v2.pool_ids.get(row)
    {
        return Some((PoolKindTag::UniV2, r, pid));
    }
    if let Some(row) = snapshot.aero_v2.addresses.iter().position(|a| *a == target)
        && let Ok(r) = u32::try_from(row)
        && let Some(&pid) = snapshot.aero_v2.pool_ids.get(row)
    {
        return Some((PoolKindTag::AeroV2, r, pid));
    }
    if let Some(row) = snapshot.uni_v3.addresses.iter().position(|a| *a == target)
        && let Ok(r) = u32::try_from(row)
        && let Some(&pid) = snapshot.uni_v3.pool_ids.get(row)
    {
        return Some((PoolKindTag::UniV3, r, pid));
    }
    if let Some(row) = snapshot.aero_cl.addresses.iter().position(|a| *a == target)
        && let Ok(r) = u32::try_from(row)
        && let Some(&pid) = snapshot.aero_cl.pool_ids.get(row)
    {
        return Some((PoolKindTag::AeroCl, r, pid));
    }
    if let Some(row) = snapshot
        .erc4626
        .vault_addresses
        .iter()
        .position(|a| *a == target)
        && let Ok(r) = u32::try_from(row)
        && let Some(&pid) = snapshot.erc4626.pool_ids.get(row)
    {
        return Some((PoolKindTag::Erc4626, r, pid));
    }
    None
}

fn ensure_token_indexed(
    snapshot: &mut PoolSnapshot,
    token_index: &mut HashMap<AddressBytes, TokenId>,
    target: AddressBytes,
) -> Result<TokenId, ExExIndexerError> {
    if let Some(&id) = token_index.get(&target) {
        return Ok(id);
    }
    let next_id = u32::try_from(snapshot.tokens.len()).map_err(|_| {
        ExExIndexerError::PoolSnapshotV8InvariantViolation(
            "token table exceeds u32::MAX".to_owned(),
        )
    })?;
    let tok_id = TokenId(next_id);
    snapshot.tokens.push(TokenMeta {
        address: target,
        decimals: 18,
        flags: TokenFlags::NONE,
        custody_kind: if target.to_address().is_zero() {
            CustodyKind::Native
        } else {
            CustodyKind::FungibleErc20
        },
        base_price_hint_e18: 0,
    });
    token_index.insert(target, tok_id);
    Ok(tok_id)
}

fn ensure_token(snapshot: &mut PoolSnapshot, addr: Address) -> Result<TokenId, ExExIndexerError> {
    let target = AddressBytes::from(addr);
    if let Some(pos) = snapshot.tokens.iter().position(|t| t.address == target) {
        let id = u32::try_from(pos).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(
                "token index exceeds u32::MAX".to_owned(),
            )
        })?;
        return Ok(TokenId(id));
    }
    let next_id = u32::try_from(snapshot.tokens.len()).map_err(|_| {
        ExExIndexerError::PoolSnapshotV8InvariantViolation(
            "token table exceeds u32::MAX".to_owned(),
        )
    })?;
    snapshot.tokens.push(TokenMeta {
        address: target,
        decimals: 18,
        flags: TokenFlags::NONE,
        custody_kind: if addr.is_zero() {
            CustodyKind::Native
        } else {
            CustodyKind::FungibleErc20
        },
        base_price_hint_e18: 0,
    });
    Ok(TokenId(next_id))
}

fn fetch_univ2_reserves_tier_b<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Result<DecodedUniV2Reserves, ExExIndexerError> {
    let raw = session
        .static_view_call(pool, Bytes::from(view_sol::getReservesCall {}.abi_encode()))?
        .output;
    let decoded = view_sol::getReservesCall::abi_decode_returns(raw.as_ref())
        .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
    let r0 = u128::try_from(decoded.reserve0).unwrap_or(0);
    let r1 = u128::try_from(decoded.reserve1).unwrap_or(0);
    Ok(DecodedUniV2Reserves {
        reserve0: r0,
        reserve1: r1,
        block_timestamp_last: decoded.blockTimestampLast,
    })
}

fn fetch_univ3_state_tier_b<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Result<(DecodedClmmSlot0, u128), ExExIndexerError> {
    let slot0_raw = session
        .static_view_call(pool, Bytes::from(view_sol::slot0Call {}.abi_encode()))?
        .output;
    let s0 = view_sol::slot0Call::abi_decode_returns(slot0_raw.as_ref())
        .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
    let liq_raw = session
        .static_view_call(pool, Bytes::from(view_sol::liquidityCall {}.abi_encode()))?
        .output;
    let liq = view_sol::liquidityCall::abi_decode_returns(liq_raw.as_ref())
        .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
    Ok((
        DecodedClmmSlot0 {
            sqrt_price_x96: U256::from(s0.sqrtPriceX96),
            tick: s0.tick.as_i32(),
            observation_index: s0.observationIndex,
            observation_cardinality: s0.observationCardinality,
            observation_cardinality_next: s0.observationCardinalityNext,
            fee_protocol: s0.feeProtocol,
            unlocked: s0.unlocked,
        },
        liq,
    ))
}

fn fetch_morpho_market_tier_b<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    morpho: Address,
    market_id: B256,
) -> Result<DecodedMorphoMarket, ExExIndexerError> {
    let raw = session
        .static_view_call(
            morpho,
            Bytes::from(view_sol::marketCall { id: market_id }.abi_encode()),
        )?
        .output;
    let m = view_sol::marketCall::abi_decode_returns(raw.as_ref())
        .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
    Ok(DecodedMorphoMarket {
        total_supply_assets: m.totalSupplyAssets,
        total_supply_shares: m.totalSupplyShares,
        total_borrow_assets: m.totalBorrowAssets,
        total_borrow_shares: m.totalBorrowShares,
        last_update: m.lastUpdate,
        fee: m.fee,
    })
}

#[inline]
fn u256_low_u128(word: U256) -> u128 {
    let bytes = word.to_be_bytes::<32>();
    let mut low = [0u8; 16];
    if let Some(tail) = bytes.get(16..32) {
        low.copy_from_slice(tail);
    }
    u128::from_be_bytes(low)
}

#[inline]
const fn decode_int24(raw24: u32) -> i32 {
    let masked = raw24 & 0x00FF_FFFF;
    if (masked & 0x0080_0000) != 0 {
        i32::from_be_bytes((masked | 0xFF00_0000).to_be_bytes())
    } else {
        i32::from_be_bytes(masked.to_be_bytes())
    }
}

#[inline]
fn sign_extend_i32_to_u256(val: i32) -> U256 {
    if val >= 0 {
        U256::from(val.unsigned_abs())
    } else {
        U256::ZERO.wrapping_sub(U256::from(val.unsigned_abs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::{Chain, DiagCode};
    use hpm_rpc::SnapshotHeader;
    use hpm_sim::{
        BaseL1FeeConfig, ChainSimulator, OfflineWitnessDb, OfflineWitnessSnapshot,
        SimulationBlockMode, WitnessMissPolicy,
    };

    /// Minimal EVM runtime contract returning ABI-encoded `(uint112, uint112, uint32)` from
    /// storage slot `source_slot` (unpacked into three 32-byte words for `getReserves()`).
    fn build_univ2_get_reserves_runtime(source_slot: u8) -> Bytes {
        // Storage slot `source_slot` holds packed: r0 [0..112], r1 [112..224], ts [224..256].
        // Stack/Memory:
        // PUSH1 source_slot, SLOAD -> [w]
        // DUP1, PUSH15 0x00ffffffffffffffffffffffffffff (mask 112), AND, PUSH1 0, MSTORE
        // DUP1, PUSH1 112, SHR, PUSH15 0x00ffffffffffffffffffffffffffff, AND, PUSH1 32, MSTORE
        // PUSH1 224, SHR, PUSH1 64, MSTORE
        // PUSH1 96, PUSH1 0, RETURN
        let mut code = Vec::new();
        code.extend_from_slice(&[0x60, source_slot, 0x54]); // PUSH1 slot, SLOAD
        code.push(0x80); // DUP1
        code.push(0x6d); // PUSH14 (112 bits = 14 bytes of 0xFF)
        code.extend_from_slice(&[0xFF; 14]);
        code.extend_from_slice(&[0x16, 0x60, 0x00, 0x52]); // AND, PUSH1 0, MSTORE
        code.push(0x80); // DUP1
        code.extend_from_slice(&[0x60, 112, 0x1c]); // PUSH1 112, SHR
        code.push(0x6d); // PUSH14
        code.extend_from_slice(&[0xFF; 14]);
        code.extend_from_slice(&[0x16, 0x60, 0x20, 0x52]); // AND, PUSH1 32, MSTORE
        code.extend_from_slice(&[0x60, 224, 0x1c, 0x60, 0x40, 0x52]); // PUSH1 224, SHR, PUSH1 64, MSTORE
        code.extend_from_slice(&[0x60, 0x60, 0x60, 0x00, 0xf3]); // PUSH1 96, PUSH1 0, RETURN
        Bytes::from(code)
    }

    fn test_chain_sim() -> ChainSimulator {
        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0xBB),
            timestamp: hpm_sim::MAINNET_BPO2_TIMESTAMP + 60,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0xCC)),
        };
        ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("chain sim")
    }

    #[test]
    fn tier_a_slot_decoders_match_exact_bit_layouts() {
        let packed_v2 =
            encode_univ2_slot8(1_234_567_890_123u128, 9_876_543_210_987u128, 1_793_901_700);
        let v2 = decode_univ2_slot8(packed_v2);
        assert_eq!(v2.reserve0, 1_234_567_890_123u128);
        assert_eq!(v2.reserve1, 9_876_543_210_987u128);
        assert_eq!(v2.block_timestamp_last, 1_793_901_700);

        // Negative int24 tick round-trip
        let orig_s0 = DecodedClmmSlot0 {
            sqrt_price_x96: U256::from(79_228_162_514_264_337_593_543_950_336u128),
            tick: -201_234,
            observation_index: 12,
            observation_cardinality: 100,
            observation_cardinality_next: 200,
            fee_protocol: 5,
            unlocked: true,
        };
        let encoded_s0 = encode_univ3_slot0(&orig_s0);
        assert_eq!(decode_univ3_slot0(encoded_s0), orig_s0);

        // UniV4 mapping slot matches hpm_protocols::math::univ4::pool_state_slot bit-for-bit
        let pool_id = B256::repeat_byte(0x42);
        let slots = UniV4PoolSlots::derive(pool_id);
        assert_eq!(slots.slot0, mapping_slot_b256(pool_id, 6));
        assert_eq!(slots.liquidity, slot_add(slots.slot0, 3));

        // Morpho Blue slot 3 decode
        let w0 = U256::from(1000u128) | (U256::from(900u128) << 128usize);
        let w1 = U256::from(400u128) | (U256::from(350u128) << 128usize);
        let w2 =
            U256::from(1_793_901_700u128) | (U256::from(50_000_000_000_000_000u128) << 128usize);
        let m = decode_morpho_blue_market(w0, w1, w2);
        assert_eq!(m.total_supply_assets, 1000);
        assert_eq!(m.total_borrow_assets, 400);
        assert_eq!(m.last_update, 1_793_901_700);
    }

    #[test]
    fn tier_a_vs_tier_b_parity_and_injected_e9201_permanent_failover() {
        let pool_good = Address::repeat_byte(0xA1);
        let code_good = build_univ2_get_reserves_runtime(8);
        let hash_good = keccak256(&code_good);

        // Drifting pool reads reserves from slot 9 in getReserves() while slot 8 has stale values!
        let pool_drift = Address::repeat_byte(0xA2);
        let code_drift = build_univ2_get_reserves_runtime(9);
        let hash_drift = keccak256(&code_drift);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_contract(pool_good, code_good.as_ref(), U256::ZERO, 1);
        snap.insert_storage(
            pool_good,
            U256::from(8u64),
            encode_univ2_slot8(500_000, 1_500_000, 1_793_901_600),
        );

        snap.insert_contract(pool_drift, code_drift.as_ref(), U256::ZERO, 1);
        snap.insert_storage(
            pool_drift,
            U256::from(8u64),
            encode_univ2_slot8(111, 222, 1_793_901_600),
        );
        snap.insert_storage(
            pool_drift,
            U256::from(9u64),
            encode_univ2_slot8(9_999_999, 8_888_888, 1_793_901_600),
        );

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mut session = Evm2ReplaySession::new(test_chain_sim(), &db);

        let mut reg = SlotDecoderRegistry::new();
        reg.pin_binding(pool_good, hash_good, SlotLayoutKind::UniV2PackedSlot8);
        reg.pin_binding(pool_drift, hash_drift, SlotLayoutKind::UniV2PackedSlot8);

        // 1. Good pool: Tier A matches Tier B with 0-wei parity!
        let good_res = reg
            .materialize_univ2_reserves(pool_good, hash_good, 100, &db, Some(&mut session))
            .expect("good materialize");
        assert!(good_res.used_tier_a);
        assert!(good_res.drift_error.is_none());
        assert_eq!(good_res.value.reserve0, 500_000);
        assert_eq!(good_res.value.reserve1, 1_500_000);

        // 2. Drifting pool: cross-check detects divergence, emits E9201, returns Tier-B truth,
        //    and permanently fails over (pool_drift, hash_drift) to LocalViewFallback!
        let drift_res = reg
            .materialize_univ2_reserves(pool_drift, hash_drift, 100, &db, Some(&mut session))
            .expect("drift materialize");
        assert!(!drift_res.used_tier_a);
        assert_eq!(
            drift_res
                .drift_error
                .as_ref()
                .map(ExExIndexerError::diag_code),
            Some(DiagCode::E9201)
        );
        assert_eq!(drift_res.value.reserve0, 9_999_999);
        assert_eq!(drift_res.value.reserve1, 8_888_888);
        assert!(reg.is_failed_over(pool_drift, hash_drift));
        assert_eq!(
            reg.resolve_layout(pool_drift, hash_drift),
            SlotLayoutKind::LocalViewFallback
        );

        // 3. Subsequent block uses Tier B directly without re-triggering Tier A.
        let after_failover = reg
            .materialize_univ2_reserves(pool_drift, hash_drift, 101, &db, Some(&mut session))
            .expect("post-failover materialize");
        assert!(!after_failover.used_tier_a);
        assert!(after_failover.drift_error.is_none());
        assert_eq!(after_failover.value.reserve0, 9_999_999);
    }
}
