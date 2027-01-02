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

use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use hashbrown::HashMap;
use hpm_indexer::{AeroV2AuxDelta, Erc4626AuxDelta, ReversibleAuxiliaryDelta};
use hpm_pool_state::{
    AddressBytes, ClmmDelta, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, PoolVenueMeta, RangeU32,
    ReversibleBlockDelta, SolidlyCurveKind, TickWordCoverage, TokenFlags, TokenId, TokenMeta,
    U256Bytes, UniV2Delta, VaultPauseState,
};
use hpm_protocols::abi::solidly_v2 as solidly_v2_abi;
use hpm_protocols::math::erc4626::vault_wide_max_redeem_shares;
use hpm_protocols::math::univ4::{
    POOLS_SLOT as UNIV4_POOLS_SLOT, pool_state_slot as univ4_state_slot,
    pool_tick_bitmap_slot as univ4_tick_bitmap_slot, pool_tick_info_slot as univ4_tick_info_slot,
};
use hpm_sim::{Evm2ReplaySession, SimStateRead};
use smallvec::SmallVec;

use crate::discovery::{
    DiscoveredEntityRecord, DiscoveredPoolParams, InitialLiquidity, pool_kind_from_u8,
};
use crate::error::ExExIndexerError;

/// Deterministic periodic Tier-A vs Tier-B cross-verification interval in blocks (`SPEC-15 §4.1`).
pub const CROSS_VERIFY_INTERVAL_BLOCKS: u64 = 1_000;

/// Canonical Uniswap v2 `Pair` packed reserves slot (`reserve0`, `reserve1`, `blockTimestampLast`).
pub const UNIV2_RESERVES_SLOT: u64 = 8;

/// Canonical Solidly / Aerodrome / Velodrome v2 `reserve0` storage slot (strictly gated by
/// [`SlotLayoutKind::SolidlyV2Pinned`]).
pub const SOLIDLY_V2_RESERVE0_SLOT: u64 = 8;

/// Canonical Solidly / Aerodrome / Velodrome v2 `reserve1` storage slot (strictly gated by
/// [`SlotLayoutKind::SolidlyV2Pinned`]).
pub const SOLIDLY_V2_RESERVE1_SLOT: u64 = 9;

/// Canonical Solidly / Aerodrome / Velodrome v2 `blockTimestampLast` storage slot (strictly gated
/// by [`SlotLayoutKind::SolidlyV2Pinned`]).
pub const SOLIDLY_V2_TIMESTAMP_SLOT: u64 = 10;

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

/// Neutral non-zero receiver address used when probing ERC-4626 `maxDeposit(receiver)` (`D1-18`).
///
/// Using a non-zero address avoids vaults that return `0` for `address(0)` receiver probes.
pub const ERC4626_PROBE_RECEIVER: Address = address!("0000000000000000000000000000000000001111");

/// Maximum supported ERC-20 decimal precision for safe `10^decimals` `U256` scaling.
const MAX_SUPPORTED_TOKEN_DECIMALS: u8 = 36;

const fn next_pow10(prev: U256) -> U256 {
    prev.wrapping_mul(U256::from_limbs([10, 0, 0, 0]))
}

/// Precomputed exact powers of 10 (`10^0 ..= 10^36`) for O(1) decimal scale lookup and binary search.
const POW10_U256: [U256; 37] = {
    let p0 = U256::from_limbs([1, 0, 0, 0]);
    let p1 = next_pow10(p0);
    let p2 = next_pow10(p1);
    let p3 = next_pow10(p2);
    let p4 = next_pow10(p3);
    let p5 = next_pow10(p4);
    let p6 = next_pow10(p5);
    let p7 = next_pow10(p6);
    let p8 = next_pow10(p7);
    let p9 = next_pow10(p8);
    let p10 = next_pow10(p9);
    let p11 = next_pow10(p10);
    let p12 = next_pow10(p11);
    let p13 = next_pow10(p12);
    let p14 = next_pow10(p13);
    let p15 = next_pow10(p14);
    let p16 = next_pow10(p15);
    let p17 = next_pow10(p16);
    let p18 = next_pow10(p17);
    let p19 = next_pow10(p18);
    let p20 = next_pow10(p19);
    let p21 = next_pow10(p20);
    let p22 = next_pow10(p21);
    let p23 = next_pow10(p22);
    let p24 = next_pow10(p23);
    let p25 = next_pow10(p24);
    let p26 = next_pow10(p25);
    let p27 = next_pow10(p26);
    let p28 = next_pow10(p27);
    let p29 = next_pow10(p28);
    let p30 = next_pow10(p29);
    let p31 = next_pow10(p30);
    let p32 = next_pow10(p31);
    let p33 = next_pow10(p32);
    let p34 = next_pow10(p33);
    let p35 = next_pow10(p34);
    let p36 = next_pow10(p35);
    [
        p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, p17, p18, p19,
        p20, p21, p22, p23, p24, p25, p26, p27, p28, p29, p30, p31, p32, p33, p34, p35, p36,
    ]
};

/// Pre-encoded `maxDeposit(ERC4626_PROBE_RECEIVER)` calldata avoiding per-call heap allocation.
const MAX_DEPOSIT_PROBE_CALLDATA: [u8; 36] = {
    let [s0, s1, s2, s3] = view_sol::maxDepositCall::SELECTOR;
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
        a16,
        a17,
        a18,
        a19,
    ] = ERC4626_PROBE_RECEIVER.0.0;
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9,
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
    ]
};

/// Fee denominator in parts-per-million (`100% = 1_000_000`).
const PPM_DENOMINATOR: u32 = 1_000_000;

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
        function asset() external view returns (address);
        function balanceOf(address account) external view returns (uint256);
        function maxDeposit(address receiver) external view returns (uint256);
        function decimals() external view returns (uint8);
        function fee() external view returns (uint24);
        function tickSpacing() external view returns (int24);
        function stable() external view returns (bool);
        function getFee(address pool, bool stable) external view returns (uint256);
        function metadata() external view returns (
            uint256 dec0,
            uint256 dec1,
            uint256 r0,
            uint256 r1,
            bool st,
            address t0,
            address t1
        );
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

mod solidly_single_fee_sol {
    use super::sol;

    sol! {
        function getFee(address pool) external view returns (uint256);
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
    let [l0, l1, l2, l3] = *word.as_limbs();
    let r0 = u128::from(l0) | (u128::from(l1 & 0x0000_FFFF_FFFF_FFFF) << 64);
    let r1 = u128::from(l1 >> 48) | (u128::from(l2) << 16) | (u128::from(l3 & 0xFFFF_FFFF) << 80);
    let ts = u32::try_from(l3 >> 32).unwrap_or(0);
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

/// Decoded Solidly v2 (`AeroV2`) reserves and last update timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedSolidlyV2Reserves {
    /// Token 0 reserve (`uint256`).
    pub reserve0: U256,
    /// Token 1 reserve (`uint256`).
    pub reserve1: U256,
    /// Last block timestamp truncated to `uint32`.
    pub block_timestamp_last: u32,
}

/// Decodes Solidly v2 (`AeroV2`) reserves from separate 256-bit reserve words and timestamp word.
#[must_use]
pub fn decode_solidly_v2_reserves(
    reserve0_word: U256,
    reserve1_word: U256,
    ts_word: U256,
) -> (U256, U256, u32) {
    let ts = u32::try_from(ts_word.as_limbs()[0] & u64::from(u32::MAX)).unwrap_or(0);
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
    let [l0, l1, l2, l3] = *word.as_limbs();
    let sqrt_price_x96 = U256::from_limbs([l0, l1, l2 & 0xFFFF_FFFF, 0]);
    let tick_raw = u32::try_from((l2 >> 32) & 0x00FF_FFFF).unwrap_or(0);
    let tick = decode_int24(tick_raw);
    let obs_idx = u16::try_from((l2 >> 56) | ((l3 & 0xFF) << 8)).unwrap_or(0);
    let obs_card = u16::try_from((l3 >> 8) & 0xFFFF).unwrap_or(0);
    let obs_next = u16::try_from((l3 >> 24) & 0xFFFF).unwrap_or(0);
    let fee_protocol = u8::try_from((l3 >> 40) & 0xFF).unwrap_or(0);
    let unlocked = ((l3 >> 48) & 0xFF) != 0;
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
    let [l0, l1, l2, l3] = *word.as_limbs();
    let sqrt_price_x96 = U256::from_limbs([l0, l1, l2 & 0xFFFF_FFFF, 0]);
    let tick_raw = u32::try_from((l2 >> 32) & 0x00FF_FFFF).unwrap_or(0);
    let tick = decode_int24(tick_raw);
    let obs_idx = u16::try_from((l2 >> 56) | ((l3 & 0xFF) << 8)).unwrap_or(0);
    let obs_card = u16::try_from((l3 >> 8) & 0xFFFF).unwrap_or(0);
    let obs_next = u16::try_from((l3 >> 24) & 0xFFFF).unwrap_or(0);
    let unlocked = ((l3 >> 40) & 0xFF) != 0;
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
    let liq_net_raw = u256_high_u128(word0);
    let liquidity_net = i128::from_ne_bytes(liq_net_raw.to_ne_bytes());
    let initialized = (word3.as_limbs()[3] >> 56) != 0;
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
    let [l0, l1, l2, l3] = *word.as_limbs();
    let sqrt_price_x96 = U256::from_limbs([l0, l1, l2 & 0xFFFF_FFFF, 0]);
    let tick_raw = u32::try_from((l2 >> 32) & 0x00FF_FFFF).unwrap_or(0);
    let tick = decode_int24(tick_raw);
    let protocol_fee = u32::try_from((l2 >> 56) | ((l3 & 0xFFFF) << 8)).unwrap_or(0);
    let lp_fee = u32::try_from((l3 >> 16) & 0x00FF_FFFF).unwrap_or(0);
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
        let slot0 = U256::from_be_bytes(univ4_state_slot(pool_id).0);
        Self {
            slot0,
            liquidity: slot_add(slot0, 3),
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
    (u256_low_u128(word), u256_high_u128(word))
}

/// Decodes Liquidity Book v2.1/v2.2 `activeId` (`uint24`, bits `232..256` in packed `_parameters`).
#[must_use]
pub fn decode_lb_active_id(params_word: U256) -> u32 {
    u32::try_from((params_word.as_limbs()[3] >> 40) & 0x00FF_FFFF).unwrap_or(0)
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
        scaled_balance: u256_high_u128(word),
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
        total_supply_shares: u256_high_u128(word0),
        total_borrow_assets: u256_low_u128(word1),
        total_borrow_shares: u256_high_u128(word1),
        last_update: u256_low_u128(word2),
        fee: u256_high_u128(word2),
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
    /// `maxDeposit(ERC4626_PROBE_RECEIVER)` clamped to `0` when deposits are paused.
    pub max_deposit: U256,
    /// Vault-wide redeemable share capacity derived from `asset.balanceOf(vault)` via
    /// [`vault_wide_max_redeem_shares`] (never `maxRedeem(address(0))`).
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

/// Consolidated per-`(address, verified_impl_codehash)` registry state enabling single-probe
/// lookup of layout, cross-verification timestamp, and permanent `E9201` failover status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BindingEntry {
    layout: Option<SlotLayoutKind>,
    last_verified_block: Option<u64>,
    failed_over: bool,
}

impl BindingEntry {
    #[inline]
    const fn effective_layout(self) -> SlotLayoutKind {
        if self.failed_over {
            SlotLayoutKind::LocalViewFallback
        } else if let Some(layout) = self.layout {
            layout
        } else {
            SlotLayoutKind::LocalViewFallback
        }
    }

    #[inline]
    const fn needs_cross_verify(self, block_number: u64, interval: u64) -> bool {
        if interval == 0 {
            return false;
        }
        match self.last_verified_block {
            None => true,
            Some(last) => block_number.saturating_sub(last) >= interval,
        }
    }
}

/// Registry governing codehash-pinned Tier-A slot decoding, periodic Tier-B cross-verification,
/// immediate proxy-upgrade invalidation, and permanent `E9201` failover (`SPEC-15 §4.1`).
#[derive(Clone, Debug, Default)]
pub struct SlotDecoderRegistry {
    entries: HashMap<(Address, B256), BindingEntry>,
    /// Reverse index `address -> pinned codehashes` enabling O(1) `invalidate_address`.
    codehashes_by_address: HashMap<Address, SmallVec<[B256; 1]>>,
    cross_verify_interval: u64,
}

impl SlotDecoderRegistry {
    /// Creates a new [`SlotDecoderRegistry`] with the canonical `1_000`-block cross-verification
    /// interval.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            codehashes_by_address: HashMap::new(),
            cross_verify_interval: CROSS_VERIFY_INTERVAL_BLOCKS,
        }
    }

    /// Overrides the periodic cross-verification interval in blocks.
    #[must_use]
    pub const fn with_cross_verify_interval(mut self, interval_blocks: u64) -> Self {
        self.cross_verify_interval = interval_blocks;
        self
    }

    fn track_address_codehash(&mut self, address: Address, codehash: B256) {
        let hashes = self.codehashes_by_address.entry(address).or_default();
        if !hashes.contains(&codehash) {
            hashes.push(codehash);
        }
    }

    #[inline]
    fn record_verified_block(&mut self, key: (Address, B256), block_number: u64) {
        self.entries.entry(key).or_default().last_verified_block = Some(block_number);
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
        let entry = self.entries.entry(key).or_default();
        let effective_layout = if entry.failed_over {
            SlotLayoutKind::LocalViewFallback
        } else {
            layout
        };
        let was_none = entry.layout.replace(effective_layout).is_none();
        if was_none {
            self.track_address_codehash(address, verified_impl_codehash);
        }
    }

    /// Resolves the active [`SlotLayoutKind`] for `(address, verified_impl_codehash)`.
    /// Returns [`SlotLayoutKind::LocalViewFallback`] if unpinned or previously failed over (`E9201`).
    #[must_use]
    pub fn resolve_layout(&self, address: Address, verified_impl_codehash: B256) -> SlotLayoutKind {
        self.entries
            .get(&(address, verified_impl_codehash))
            .copied()
            .map_or(
                SlotLayoutKind::LocalViewFallback,
                BindingEntry::effective_layout,
            )
    }

    /// Returns `true` iff `(address, verified_impl_codehash)` permanently failed over to Tier B
    /// following an `E9201` drift detection.
    #[must_use]
    pub fn is_failed_over(&self, address: Address, verified_impl_codehash: B256) -> bool {
        self.entries
            .get(&(address, verified_impl_codehash))
            .is_some_and(|e| e.failed_over)
    }

    /// Invalidates every cached Tier-A binding for `address` in O(1) (called immediately on any
    /// `E3032` proxy/beacon implementation change).
    pub fn invalidate_address(&mut self, address: Address) {
        if let Some(codehashes) = self.codehashes_by_address.remove(&address) {
            for codehash in codehashes {
                let key = (address, codehash);
                if let Some(entry) = self.entries.get_mut(&key) {
                    if entry.failed_over {
                        entry.layout = None;
                        entry.last_verified_block = None;
                    } else {
                        self.entries.remove(&key);
                    }
                }
            }
        }
    }

    /// Permanently disables Tier-A slot decoding for `(address, verified_impl_codehash)` and
    /// switches it to [`SlotLayoutKind::LocalViewFallback`] (`E9201`).
    pub fn force_permanent_failover(&mut self, address: Address, verified_impl_codehash: B256) {
        let key = (address, verified_impl_codehash);
        let entry = self.entries.entry(key).or_default();
        entry.failed_over = true;
        let was_none = entry
            .layout
            .replace(SlotLayoutKind::LocalViewFallback)
            .is_none();
        if was_none {
            self.track_address_codehash(address, verified_impl_codehash);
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
        let Some(&entry) = self.entries.get(&(pool, verified_codehash)) else {
            return true;
        };
        if entry.effective_layout() != SlotLayoutKind::UniV2PackedSlot8 {
            return true;
        }
        entry.needs_cross_verify(block_number, self.cross_verify_interval)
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
        let Some(&entry) = self.entries.get(&(pool, verified_codehash)) else {
            return true;
        };
        if !matches!(
            entry.effective_layout(),
            SlotLayoutKind::UniV3Canonical | SlotLayoutKind::SlipstreamClPinned
        ) {
            return true;
        }
        entry.needs_cross_verify(block_number, self.cross_verify_interval)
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
        let entry = self.entries.get(&key).copied().unwrap_or_default();

        if entry.effective_layout() == SlotLayoutKind::UniV2PackedSlot8 {
            let word = state.storage_at(pool, U256::from(UNIV2_RESERVES_SLOT))?;
            let tier_a = decode_univ2_slot8(word);

            if let Some(sess) = session
                && entry.needs_cross_verify(block_number, self.cross_verify_interval)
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
                self.record_verified_block(key, block_number);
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

    /// Returns `true` iff materializing Solidly v2 (`AeroV2`) reserves for
    /// `(pool, verified_codehash)` at `block_number` will execute a Tier-B `Evm2ReplaySession`
    /// static view call (either because the pool is unpinned / failed over or because periodic
    /// cross-verification is due) (`D1-17`).
    #[must_use]
    pub fn needs_solidly_v2_session(
        &self,
        pool: Address,
        verified_codehash: B256,
        block_number: u64,
    ) -> bool {
        let Some(&entry) = self.entries.get(&(pool, verified_codehash)) else {
            return true;
        };
        if entry.effective_layout() != SlotLayoutKind::SolidlyV2Pinned {
            return true;
        }
        entry.needs_cross_verify(block_number, self.cross_verify_interval)
    }

    /// Materializes Solidly v2 (`AeroV2`) reserves for `(pool, verified_codehash)` at
    /// `block_number`, gating direct slot `8`/`9`/`10` decoding strictly behind
    /// [`SlotLayoutKind::SolidlyV2Pinned`] with Tier-B `getReserves()` cross-verification and
    /// permanent `E9201` failover on any drift (`D1-17`).
    ///
    /// Unpinned or failed-over pools NEVER read raw slots `8`/`9` and execute Tier-B
    /// `Evm2ReplaySession::static_view_call(getReserves())` instead.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::SlotDecoderDrift`] if a Tier-B session is required but absent,
    /// or [`ExExIndexerError::Simulation`] / [`ExExIndexerError::PoolSnapshotV8InvariantViolation`]
    /// if local state or Tier-B static view execution fails.
    pub fn materialize_solidly_v2_reserves<B: SimStateRead>(
        &mut self,
        pool: Address,
        verified_codehash: B256,
        block_number: u64,
        state: &B,
        session: Option<&mut Evm2ReplaySession<'_, B>>,
    ) -> Result<MaterializedValue<DecodedSolidlyV2Reserves>, ExExIndexerError> {
        let key = (pool, verified_codehash);
        let entry = self.entries.get(&key).copied().unwrap_or_default();

        if entry.effective_layout() == SlotLayoutKind::SolidlyV2Pinned {
            let r0_word = state.storage_at(pool, U256::from(SOLIDLY_V2_RESERVE0_SLOT))?;
            let r1_word = state.storage_at(pool, U256::from(SOLIDLY_V2_RESERVE1_SLOT))?;
            let ts_word = state.storage_at(pool, U256::from(SOLIDLY_V2_TIMESTAMP_SLOT))?;
            let (r0, r1, ts) = decode_solidly_v2_reserves(r0_word, r1_word, ts_word);
            let tier_a = DecodedSolidlyV2Reserves {
                reserve0: r0,
                reserve1: r1,
                block_timestamp_last: ts,
            };

            if let Some(sess) = session
                && entry.needs_cross_verify(block_number, self.cross_verify_interval)
            {
                let tier_b = fetch_solidly_v2_reserves_tier_b(sess, pool)?;
                if tier_a.reserve0 != tier_b.reserve0 || tier_a.reserve1 != tier_b.reserve1 {
                    self.force_permanent_failover(pool, verified_codehash);
                    let err = ExExIndexerError::SlotDecoderDrift {
                        address: pool,
                        codehash: verified_codehash,
                        detail: format!(
                            "SolidlyV2 slots 8/9 ({}, {}) != getReserves() ({}, {})",
                            tier_a.reserve0, tier_a.reserve1, tier_b.reserve0, tier_b.reserve1
                        ),
                    };
                    return Ok(MaterializedValue {
                        value: tier_b,
                        used_tier_a: false,
                        drift_error: Some(err),
                    });
                }
                self.record_verified_block(key, block_number);
            }

            return Ok(MaterializedValue {
                value: tier_a,
                used_tier_a: true,
                drift_error: None,
            });
        }

        // Unpinned or failed-over Solidly pool: execute Tier-B local view call (never blind slots!).
        let sess = session.ok_or_else(|| ExExIndexerError::SlotDecoderDrift {
            address: pool,
            codehash: verified_codehash,
            detail: "Tier-B Evm2ReplaySession required for SolidlyV2 LocalViewFallback".to_owned(),
        })?;
        let tier_b = fetch_solidly_v2_reserves_tier_b(sess, pool)?;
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
        let entry = self.entries.get(&key).copied().unwrap_or_default();
        let layout = entry.effective_layout();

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
                && entry.needs_cross_verify(block_number, self.cross_verify_interval)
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
                self.record_verified_block(key, block_number);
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
        let entry = self.entries.get(&key).copied().unwrap_or_default();
        if entry.effective_layout() == SlotLayoutKind::MorphoBlueSlot3 {
            let [s0, s1, s2] = morpho_blue_market_slots(market_id);
            let w0 = state.storage_at(morpho, s0)?;
            let w1 = state.storage_at(morpho, s1)?;
            let w2 = state.storage_at(morpho, s2)?;
            let tier_a = decode_morpho_blue_market(w0, w1, w2);

            if let Some(sess) = session
                && entry.needs_cross_verify(block_number, self.cross_verify_interval)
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
                self.record_verified_block(key, block_number);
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

    /// Materializes an ERC-4626 vault via Tier-B local `Evm2ReplaySession::static_view_call`,
    /// computing vault-wide redemption capacity from `asset.balanceOf(vault)` (`D1-18`) rather
    /// than querying `maxRedeem(address(0))`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Simulation`] or
    /// [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] if any static view call or exact
    /// share conversion fails.
    pub fn materialize_erc4626_tier_b<B: SimStateRead>(
        session: &mut Evm2ReplaySession<'_, B>,
        vault: Address,
    ) -> Result<DecodedErc4626State, ExExIndexerError> {
        Self::materialize_erc4626_tier_b_with_context(session, vault, None, VaultPauseState::Active)
    }

    /// Materializes an ERC-4626 vault via Tier-B local `Evm2ReplaySession::static_view_call` using
    /// an optional known `asset_hint` and explicit `pause_state` (`D1-18`).
    ///
    /// `max_deposit` is probed against [`ERC4626_PROBE_RECEIVER`] (non-zero) and clamped to `0`
    /// when deposits are paused. `max_redeem` is computed vault-wide from
    /// `asset.balanceOf(vault)` via [`vault_wide_max_redeem_shares`] instead of calling
    /// `maxRedeem(address(0))` (which returns `0` for any ERC-4626 vault whose zero address holds
    /// zero shares).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Simulation`] or
    /// [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] if static view calls or exact share
    /// conversion fail.
    pub fn materialize_erc4626_tier_b_with_context<B: SimStateRead>(
        session: &mut Evm2ReplaySession<'_, B>,
        vault: Address,
        asset_hint: Option<Address>,
        pause_state: VaultPauseState,
    ) -> Result<DecodedErc4626State, ExExIndexerError> {
        let total_assets_raw = session
            .static_view_call(
                vault,
                Bytes::from_static(&view_sol::totalAssetsCall::SELECTOR),
            )?
            .output;
        let total_assets = view_sol::totalAssetsCall::abi_decode_returns(total_assets_raw.as_ref())
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        let total_supply_raw = session
            .static_view_call(
                vault,
                Bytes::from_static(&view_sol::totalSupplyCall::SELECTOR),
            )?
            .output;
        let total_supply = view_sol::totalSupplyCall::abi_decode_returns(total_supply_raw.as_ref())
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        let max_deposit = if matches!(
            pause_state,
            VaultPauseState::FullyPaused | VaultPauseState::DepositsPaused
        ) {
            U256::ZERO
        } else {
            let max_deposit_raw = session
                .static_view_call(vault, Bytes::from_static(&MAX_DEPOSIT_PROBE_CALLDATA))?
                .output;
            view_sol::maxDepositCall::abi_decode_returns(max_deposit_raw.as_ref())
                .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?
        };

        let max_redeem = if matches!(
            pause_state,
            VaultPauseState::FullyPaused | VaultPauseState::RedemptionsPaused
        ) || total_supply.is_zero()
            || total_assets.is_zero()
        {
            U256::ZERO
        } else {
            let underlying_asset = if let Some(addr) = asset_hint.filter(|addr| !addr.is_zero()) {
                addr
            } else {
                let asset_raw = session
                    .static_view_call(vault, Bytes::from_static(&view_sol::assetCall::SELECTOR))?
                    .output;
                view_sol::assetCall::abi_decode_returns(asset_raw.as_ref()).map_err(|e| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                        "ERC-4626 asset() decode failed: {e}"
                    ))
                })?
            };
            let liquid_balance_raw = session
                .static_view_call(
                    underlying_asset,
                    Bytes::from(view_sol::balanceOfCall { account: vault }.abi_encode()),
                )?
                .output;
            let liquid_balance = view_sol::balanceOfCall::abi_decode_returns(
                liquid_balance_raw.as_ref(),
            )
            .map_err(|e| {
                ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                    "ERC-4626 underlying balanceOf(vault) decode failed: {e}"
                ))
            })?;
            vault_wide_max_redeem_shares(liquid_balance, total_assets, total_supply, pause_state)
                .map_err(|e| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                        "ERC-4626 vault_wide_max_redeem_shares overflow: {e}"
                    ))
                })?
        };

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

    /// Hydrates missing venue parameters (`token0_decimals`, `token1_decimals`, `fee_ppm`,
    /// `tick_spacing`, `is_stable`) on a newly discovered AMM pool record using local Tier-B
    /// `Evm2ReplaySession::static_view_call` reads against post-block state (`D1-12`).
    ///
    /// Any view call that reverts or returns out-of-range data leaves the corresponding field
    /// `None` so admission fails closed rather than publishing fabricated routing parameters.
    #[expect(
        clippy::too_many_lines,
        reason = "closed protocol parameter hydrator covering ERC-20 decimals, CLMM fee/tickSpacing, and Solidly metadata/getFee"
    )]
    pub fn hydrate_discovered_pool_params<B: SimStateRead>(
        snapshot: &PoolSnapshot,
        record: &mut DiscoveredEntityRecord,
        session: &mut Evm2ReplaySession<'_, B>,
    ) {
        let hpm_exex_core::DiscoveredEntityKind::AmmPool {
            address,
            pool_kind_tag,
            tokens,
            ..
        } = &record.entity
        else {
            return;
        };
        let Some(kind) = pool_kind_from_u8(*pool_kind_tag) else {
            return;
        };
        if !is_supported_amm_admission_kind(kind) {
            return;
        }
        let (Some(&tok0_bytes), Some(&tok1_bytes)) = (tokens.first(), tokens.get(1)) else {
            return;
        };
        let pool_addr = address.to_address();

        if record.pool_params.token0_decimals.is_none() {
            record.pool_params.token0_decimals =
                hydrate_token_decimals(snapshot, tok0_bytes, session);
        }
        if record.pool_params.token1_decimals.is_none() {
            record.pool_params.token1_decimals =
                hydrate_token_decimals(snapshot, tok1_bytes, session);
        }

        match kind {
            PoolKindTag::UniV2 => {
                if record.pool_params.fee_ppm.is_none()
                    && let Some(fee) = query_pool_fee_ppm(session, pool_addr)
                {
                    record.pool_params.fee_ppm = Some(fee);
                }
            }
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                if record.pool_params.fee_ppm.is_none()
                    && let Some(fee) = query_pool_fee_ppm(session, pool_addr)
                {
                    record.pool_params.fee_ppm = Some(fee);
                }
                if record.pool_params.tick_spacing.is_none()
                    && let Ok(res) = session.static_view_call(
                        pool_addr,
                        Bytes::from_static(&view_sol::tickSpacingCall::SELECTOR),
                    )
                    && let Ok(ts) =
                        view_sol::tickSpacingCall::abi_decode_returns(res.output.as_ref())
                {
                    let ts_i32 = ts.as_i32();
                    if ts_i32 > 0 {
                        record.pool_params.tick_spacing = Some(ts_i32);
                    }
                }
            }
            PoolKindTag::AeroV2 => {
                if (record.pool_params.is_stable.is_none()
                    || record.pool_params.token0_decimals.is_none()
                    || record.pool_params.token1_decimals.is_none())
                    && let Ok(res) = session.static_view_call(
                        pool_addr,
                        Bytes::from_static(&view_sol::metadataCall::SELECTOR),
                    )
                    && let Ok(meta) =
                        view_sol::metadataCall::abi_decode_returns(res.output.as_ref())
                {
                    if record.pool_params.is_stable.is_none() {
                        record.pool_params.is_stable = Some(meta.st);
                    }
                    if record.pool_params.token0_decimals.is_none() {
                        record.pool_params.token0_decimals = decimals_from_pow10(meta.dec0);
                    }
                    if record.pool_params.token1_decimals.is_none() {
                        record.pool_params.token1_decimals = decimals_from_pow10(meta.dec1);
                    }
                }

                if record.pool_params.is_stable.is_none()
                    && let Ok(res) = session.static_view_call(
                        pool_addr,
                        Bytes::from_static(&view_sol::stableCall::SELECTOR),
                    )
                    && let Ok(st) = view_sol::stableCall::abi_decode_returns(res.output.as_ref())
                {
                    record.pool_params.is_stable = Some(st);
                }

                if record.pool_params.fee_ppm.is_none() {
                    let factory = record
                        .pool_params
                        .factory_address
                        .map(AddressBytes::to_address)
                        .filter(|addr| !addr.is_zero());
                    if let (Some(factory_addr), Some(is_stable)) =
                        (factory, record.pool_params.is_stable)
                    {
                        let curve_kind = if is_stable {
                            SolidlyCurveKind::Stable
                        } else {
                            SolidlyCurveKind::Volatile
                        };
                        record.pool_params.fee_ppm = query_solidly_factory_fee_ppm(
                            session,
                            factory_addr,
                            pool_addr,
                            curve_kind,
                        );
                    }
                    if record.pool_params.fee_ppm.is_none() {
                        record.pool_params.fee_ppm = query_pool_fee_ppm(session, pool_addr);
                    }
                }
            }
            _ => {}
        }
    }

    /// Structurally appends a newly discovered AMM pool (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`)
    /// into `snapshot`, rebuilding CSR and [`PoolBitmaps`] while strictly enforcing anti-honeypot
    /// quarantine (`UnverifiedHeuristic` NEVER enters `PoolBitmaps::active_pools`!), pre-checking
    /// supported pool kinds before touching `snapshot.tokens` (`D1-11`), and refusing incomplete
    /// venue parameters rather than fabricating defaults (`D1-12`).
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
        // D1-11: Check supported pool kind strictly BEFORE touching `snapshot.tokens`.
        if !is_supported_amm_admission_kind(kind) {
            return Ok(None);
        }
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

        // D1-12: Require authentic venue parameters & decimals BEFORE mutating `snapshot.tokens`.
        // Resolve both existing tokens (ID + decimals) in ONE pass instead of four O(T) scans.
        if !has_admissible_kind_params(kind, &record.pool_params) {
            return Ok(None);
        }
        let (existing0, existing1) = find_two_existing_tokens(snapshot, tok0_bytes, tok1_bytes);
        let Some(resolved) = resolve_admissible_pool_params_with_known(
            kind,
            tok0_bytes,
            tok1_bytes,
            existing0.map(|(_, d)| d),
            existing1.map(|(_, d)| d),
            &record.pool_params,
        ) else {
            return Ok(None);
        };

        let t0 = match existing0 {
            Some((id, _)) => id,
            None => push_new_token_with_decimals(snapshot, tok0_bytes, resolved.dec0)?,
        };
        let t1 = match existing1 {
            Some((id, _)) => id,
            None => push_new_token_with_decimals(snapshot, tok1_bytes, resolved.dec1)?,
        };

        let new_pid = PoolId(snapshot.csr.num_pools);
        let flags = record.to_pool_flags(initial_liquidity);

        let row_index = match resolved.kind_params {
            ResolvedPoolKindParams::UniV2 { fee_bps } => {
                let row = u32::try_from(snapshot.uni_v2.pool_ids.len()).map_err(|_| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(
                        "uni_v2 capacity exceeded".to_owned(),
                    )
                })?;
                snapshot.uni_v2.pool_ids.push(new_pid);
                snapshot.uni_v2.addresses.push(*address);
                snapshot.uni_v2.reserve0.push(0);
                snapshot.uni_v2.reserve1.push(0);
                snapshot.uni_v2.fee_bps.push(fee_bps);
                snapshot.uni_v2.gas_overhead.push(105_000);
                row
            }
            ResolvedPoolKindParams::AeroV2 {
                curve_kind,
                dec0_scale,
                dec1_scale,
                fee_ppm,
            } => {
                let row = u32::try_from(snapshot.aero_v2.pool_ids.len()).map_err(|_| {
                    ExExIndexerError::PoolSnapshotV8InvariantViolation(
                        "aero_v2 capacity exceeded".to_owned(),
                    )
                })?;
                snapshot.aero_v2.pool_ids.push(new_pid);
                snapshot.aero_v2.addresses.push(*address);
                snapshot.aero_v2.curve_kind.push(curve_kind);
                snapshot.aero_v2.reserve0.push(U256Bytes::default());
                snapshot.aero_v2.reserve1.push(U256Bytes::default());
                snapshot
                    .aero_v2
                    .dec0_scale
                    .push(U256Bytes::from(dec0_scale));
                snapshot
                    .aero_v2
                    .dec1_scale
                    .push(U256Bytes::from(dec1_scale));
                snapshot.aero_v2.fee_ppm.push(fee_ppm);
                if !snapshot.aero_v2.fee_cap_ppm.is_empty() {
                    snapshot.aero_v2.fee_cap_ppm.push(fee_ppm);
                }
                row
            }
            ResolvedPoolKindParams::Clmm {
                fee_ppm,
                tick_spacing,
            } => {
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
                clmm.fee_ppm.push(fee_ppm);
                if !clmm.fee_cap_ppm.is_empty() {
                    clmm.fee_cap_ppm.push(fee_ppm);
                }
                clmm.tick_spacing.push(tick_spacing);
                clmm.tick_page_range.push(RangeU32::default());
                clmm.hydrated_word_bounds.push(TickWordCoverage::None);
                row
            }
        };

        // Append directly into CSR via contiguous slice merge and update bitmaps incrementally.
        let new_pair = [t0, t1];
        let new_locator = PoolLocator {
            protocol_tag: kind,
            flags,
            row_index,
        };
        let old_num_pools = snapshot.csr.num_pools;
        let num_tokens = u32::try_from(snapshot.tokens.len()).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(
                "token table exceeds u32::MAX".to_owned(),
            )
        })?;
        snapshot
            .csr
            .append_pools(num_tokens, &[new_pair.as_slice()], &[new_locator])
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        if !snapshot.venue_meta.is_empty()
            && let Some(meta) = venue_meta
        {
            snapshot.venue_meta.push(meta);
        }

        update_bitmaps_after_append(
            &mut snapshot.bitmaps,
            &snapshot.csr,
            old_num_pools,
            &[new_locator],
        );
        snapshot
            .validate_invariants()
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
        Ok(Some(new_pid))
    }

    /// Returns `true` iff at least one discovered record is a newly seen AMM pool of a
    /// structurally admissible kind (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`) with two distinct
    /// tokens that is not already indexed in `pool_addr_index`.
    ///
    /// Used before hydration/structural admission so unsupported kinds (`UniV4`, `Balancer`,
    /// `CurveNg`, `Pendle`, `DiscreteBin`) and duplicate discoveries bypass the 3 MiB pre-block
    /// `.rkyv` snapshot & full-graph invariant rebuild completely.
    #[must_use]
    pub(crate) fn has_admissible_amm_candidate(
        records: &[(B256, DiscoveredEntityRecord)],
        pool_addr_index: &HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>,
    ) -> bool {
        records.iter().any(|(_, record)| {
            let hpm_exex_core::DiscoveredEntityKind::AmmPool {
                address,
                pool_kind_tag,
                tokens,
                ..
            } = &record.entity
            else {
                return false;
            };
            let Some(kind) = pool_kind_from_u8(*pool_kind_tag) else {
                return false;
            };
            if !is_supported_amm_admission_kind(kind) || tokens.len() < 2 {
                return false;
            }
            let (Some(&tok0), Some(&tok1)) = (tokens.first(), tokens.get(1)) else {
                return false;
            };
            tok0 != tok1 && !pool_addr_index.contains_key(address)
        })
    }

    /// Returns `true` iff at least one discovered record will actually be admitted by
    /// [`Self::admit_discovered_amm_pools_batch`] against `snapshot` after venue parameter
    /// hydration (`D1-11`, `D1-12`).
    #[must_use]
    pub(crate) fn has_resolved_admissible_amm_pool(
        snapshot: &PoolSnapshot,
        records: &[(B256, DiscoveredEntityRecord)],
        pool_addr_index: &HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>,
    ) -> bool {
        struct PendingCandidate {
            tok0: AddressBytes,
            tok1: AddressBytes,
            fallback0: Option<u8>,
            fallback1: Option<u8>,
            require_pow10: bool,
        }

        let mut pending: SmallVec<[PendingCandidate; SMALL_TOKEN_RESOLVE_BATCH_LIMIT]> =
            SmallVec::new();
        let mut needed = BatchTokenDecimalsLookup::new();

        for (rec_idx, (_, record)) in records.iter().enumerate() {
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
            if !is_supported_amm_admission_kind(kind) || tokens.len() < 2 {
                continue;
            }
            let (Some(&tok0), Some(&tok1)) = (tokens.first(), tokens.get(1)) else {
                continue;
            };
            if tok0 == tok1
                || pool_addr_index.contains_key(address)
                || !has_admissible_kind_params(kind, &record.pool_params)
            {
                continue;
            }
            let fallback0 = token_fallback_decimals(tok0, record.pool_params.token0_decimals);
            let fallback1 = token_fallback_decimals(tok1, record.pool_params.token1_decimals);
            let require_pow10 = kind == PoolKindTag::AeroV2;
            // For UniV2/UniV3/AeroCl, valid fallback decimals on both sides guarantee admission
            // regardless of whether the tokens already appear in `snapshot.tokens`.
            if !require_pow10 && fallback0.is_some() && fallback1.is_some() {
                return true;
            }
            let remaining_records = records.len().saturating_sub(rec_idx);
            if require_pow10 || fallback0.is_none() {
                needed.record(tok0, remaining_records);
            }
            if require_pow10 || fallback1.is_none() {
                needed.record(tok1, remaining_records);
            }
            if pending.len() == SMALL_TOKEN_RESOLVE_BATCH_LIMIT {
                pending.reserve(remaining_records);
            }
            pending.push(PendingCandidate {
                tok0,
                tok1,
                fallback0,
                fallback1,
                require_pow10,
            });
        }

        if pending.is_empty() {
            return false;
        }

        needed.resolve_from_snapshot(snapshot);

        for cand in &pending {
            let dec0 = needed.get(cand.tok0).or(cand.fallback0);
            let dec1 = needed.get(cand.tok1).or(cand.fallback1);
            let (Some(d0), Some(d1)) = (dec0, dec1) else {
                continue;
            };
            if !cand.require_pow10
                || (d0 <= MAX_SUPPORTED_TOKEN_DECIMALS && d1 <= MAX_SUPPORTED_TOKEN_DECIMALS)
            {
                return true;
            }
        }
        false
    }

    /// Structurally admits a batch of newly discovered AMM pools (`UniV2`, `AeroV2`, `UniV3`,
    /// `AeroCl`) in ONE incremental CSR append, ONE incremental [`PoolBitmaps`] update, and ONE
    /// [`PoolSnapshot::validate_invariants`] check, pre-filtering unadmissible/duplicate records
    /// with zero heap allocations before resolving referenced tokens.
    ///
    /// Unsupported pool kinds (e.g. `UniV4`) and pools with unhydrated venue parameters or token
    /// decimals are skipped BEFORE mutating `snapshot.tokens` (`D1-11`, `D1-12`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if capacity limits
    /// or snapshot invariants fail.
    #[expect(
        clippy::too_many_lines,
        reason = "batched atomic structural insertion performing pre-filter, incremental CSR append, bitmap update, and invariant validation"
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

        // Pre-filter structurally admissible, non-duplicate AMM records BEFORE building any token
        // lookup table so unadmissible / UniV4 / duplicate batches exit with zero heap allocations.
        let mut candidates: SmallVec<[usize; SMALL_TOKEN_RESOLVE_BATCH_LIMIT]> = SmallVec::new();
        for (idx, &(record, _)) in records.iter().enumerate() {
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
            // D1-11: Filter unsupported pool kinds strictly BEFORE touching `snapshot.tokens`!
            if !is_supported_amm_admission_kind(kind) {
                continue;
            }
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
            if !has_admissible_kind_params(kind, &record.pool_params) {
                continue;
            }
            candidates.push(idx);
        }

        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let mut token_lookup = build_batch_token_lookup(snapshot, records, &candidates);

        let mut admitted_ids: Vec<PoolId> = Vec::new();
        let mut new_pairs: SmallVec<[[TokenId; 2]; SMALL_TOKEN_RESOLVE_BATCH_LIMIT]> =
            SmallVec::new();
        let mut new_locators: SmallVec<[PoolLocator; SMALL_TOKEN_RESOLVE_BATCH_LIMIT]> =
            SmallVec::new();
        let old_num_pools = snapshot.csr.num_pools;
        let mut next_pid_raw = old_num_pools;

        for &rec_idx in &candidates {
            let Some(&(record, ref venue_meta)) = records.get(rec_idx) else {
                continue;
            };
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
            let (Some(&tok0_bytes), Some(&tok1_bytes)) = (tokens.first(), tokens.get(1)) else {
                continue;
            };
            // Re-check for duplicate pool addresses appearing multiple times in the same batch.
            if pool_addr_index.contains_key(address) {
                continue;
            }

            // D1-12: Validate real venue parameters & token decimals BEFORE mutating `snapshot.tokens`!
            let Some(resolved) = resolve_admissible_pool_params(
                snapshot,
                Some(&token_lookup),
                kind,
                tok0_bytes,
                tok1_bytes,
                &record.pool_params,
            ) else {
                continue;
            };

            let t0 = ensure_token_indexed_with_decimals(
                snapshot,
                &mut token_lookup,
                tok0_bytes,
                resolved.dec0,
            )?;
            let t1 = ensure_token_indexed_with_decimals(
                snapshot,
                &mut token_lookup,
                tok1_bytes,
                resolved.dec1,
            )?;

            let new_pid = PoolId(next_pid_raw);
            let flags = record.to_pool_flags(initial_liquidity);

            let row_index = match resolved.kind_params {
                ResolvedPoolKindParams::UniV2 { fee_bps } => {
                    let row = u32::try_from(snapshot.uni_v2.pool_ids.len()).map_err(|_| {
                        ExExIndexerError::PoolSnapshotV8InvariantViolation(
                            "uni_v2 capacity exceeded".to_owned(),
                        )
                    })?;
                    snapshot.uni_v2.pool_ids.push(new_pid);
                    snapshot.uni_v2.addresses.push(*address);
                    snapshot.uni_v2.reserve0.push(0);
                    snapshot.uni_v2.reserve1.push(0);
                    snapshot.uni_v2.fee_bps.push(fee_bps);
                    snapshot.uni_v2.gas_overhead.push(105_000);
                    row
                }
                ResolvedPoolKindParams::AeroV2 {
                    curve_kind,
                    dec0_scale,
                    dec1_scale,
                    fee_ppm,
                } => {
                    let row = u32::try_from(snapshot.aero_v2.pool_ids.len()).map_err(|_| {
                        ExExIndexerError::PoolSnapshotV8InvariantViolation(
                            "aero_v2 capacity exceeded".to_owned(),
                        )
                    })?;
                    snapshot.aero_v2.pool_ids.push(new_pid);
                    snapshot.aero_v2.addresses.push(*address);
                    snapshot.aero_v2.curve_kind.push(curve_kind);
                    snapshot.aero_v2.reserve0.push(U256Bytes::default());
                    snapshot.aero_v2.reserve1.push(U256Bytes::default());
                    snapshot
                        .aero_v2
                        .dec0_scale
                        .push(U256Bytes::from(dec0_scale));
                    snapshot
                        .aero_v2
                        .dec1_scale
                        .push(U256Bytes::from(dec1_scale));
                    snapshot.aero_v2.fee_ppm.push(fee_ppm);
                    if !snapshot.aero_v2.fee_cap_ppm.is_empty() {
                        snapshot.aero_v2.fee_cap_ppm.push(fee_ppm);
                    }
                    row
                }
                ResolvedPoolKindParams::Clmm {
                    fee_ppm,
                    tick_spacing,
                } => {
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
                    clmm.fee_ppm.push(fee_ppm);
                    if !clmm.fee_cap_ppm.is_empty() {
                        clmm.fee_cap_ppm.push(fee_ppm);
                    }
                    clmm.tick_spacing.push(tick_spacing);
                    clmm.tick_page_range.push(RangeU32::default());
                    clmm.hydrated_word_bounds.push(TickWordCoverage::None);
                    row
                }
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
            if admitted_ids.is_empty() {
                admitted_ids.reserve(candidates.len());
            }
            admitted_ids.push(new_pid);
        }

        if admitted_ids.is_empty() {
            return Ok(admitted_ids);
        }

        let mut new_pair_slices: SmallVec<[&[TokenId]; SMALL_TOKEN_RESOLVE_BATCH_LIMIT]> =
            SmallVec::with_capacity(new_pairs.len());
        for pair in &new_pairs {
            new_pair_slices.push(pair.as_slice());
        }
        let num_tokens = u32::try_from(snapshot.tokens.len()).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(
                "token table exceeds u32::MAX".to_owned(),
            )
        })?;
        snapshot
            .csr
            .append_pools(num_tokens, &new_pair_slices, &new_locators)
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
        update_bitmaps_after_append(
            &mut snapshot.bitmaps,
            &snapshot.csr,
            old_num_pools,
            &new_locators,
        );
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

#[derive(Clone, Copy, Debug)]
enum ResolvedPoolKindParams {
    UniV2 {
        fee_bps: u16,
    },
    AeroV2 {
        curve_kind: SolidlyCurveKind,
        dec0_scale: U256,
        dec1_scale: U256,
        fee_ppm: u32,
    },
    Clmm {
        fee_ppm: u32,
        tick_spacing: i32,
    },
}

#[derive(Clone, Copy, Debug)]
struct ResolvedAmmAdmissionParams {
    dec0: u8,
    dec1: u8,
    kind_params: ResolvedPoolKindParams,
}

/// Up to 16 two-token pools fit in the inline lookup.
const SMALL_TOKEN_RESOLVE_BATCH_LIMIT: usize = 16;

struct BatchTokenLookup {
    small: SmallVec<[(AddressBytes, TokenId); 2 * SMALL_TOKEN_RESOLVE_BATCH_LIMIT]>,
    // Only the first two addresses of each candidate can be queried. A missing
    // token stays unresolved until admission supplies its metadata and ID.
    large: Option<HashMap<AddressBytes, Option<TokenId>>>,
}

impl BatchTokenLookup {
    fn get(&self, target: AddressBytes) -> Option<TokenId> {
        if let Some(map) = self.large.as_ref() {
            return map.get(&target).copied().flatten();
        }
        self.small
            .iter()
            .find(|&&(addr, _)| addr == target)
            .map(|&(_, id)| id)
    }

    fn insert(&mut self, target: AddressBytes, id: TokenId) {
        if let Some(map) = self.large.as_mut() {
            map.insert(target, Some(id));
            return;
        }
        if !self.small.iter().any(|&(addr, _)| addr == target) {
            self.small.push((target, id));
        }
    }
}

// A 2 KiB stack bitset of the low 14 address bits (16,384 bits) rejects ~94% of unrelated rows
// even at 512-pool (1,024-token) batches while staying L1d-resident. A set bit only permits a
// full address comparison, including on collisions.
#[inline]
fn token_suffix_bit(address: AddressBytes) -> (usize, u64) {
    let b = &address.0;
    let word = usize::from(b[19] ^ b[17]);
    let bit_idx = (b[18] ^ b[16] ^ b[0]) & 63;
    (word, 1u64 << bit_idx)
}

fn build_batch_token_lookup(
    snapshot: &PoolSnapshot,
    records: &[(&DiscoveredEntityRecord, Option<PoolVenueMeta>)],
    candidates: &[usize],
) -> BatchTokenLookup {
    let mut pending: SmallVec<[AddressBytes; 2 * SMALL_TOKEN_RESOLVE_BATCH_LIMIT]> =
        SmallVec::new();
    let mut lookup = BatchTokenLookup {
        small: SmallVec::new(),
        large: (candidates.len() > SMALL_TOKEN_RESOLVE_BATCH_LIMIT)
            .then(|| HashMap::with_capacity(candidates.len().saturating_mul(2))),
    };
    let mut suffixes = [0u64; 256];
    for &rec_idx in candidates {
        if let Some(&(record, _)) = records.get(rec_idx)
            && let hpm_exex_core::DiscoveredEntityKind::AmmPool { tokens, .. } = &record.entity
            && let [t0, t1, ..] = tokens.as_slice()
        {
            for &token in [t0, t1] {
                let (word, bit) = token_suffix_bit(token);
                if let Some(mask) = suffixes.get_mut(word) {
                    *mask |= bit;
                }
                if let Some(map) = &mut lookup.large {
                    map.insert(token, None);
                } else if !pending.contains(&token) {
                    pending.push(token);
                }
            }
        }
    }

    // Scan in snapshot order. Resolve each requested address exactly once,
    // even if the snapshot contains duplicates or its load-time index is stale.
    let mut remaining = lookup.large.as_ref().map_or(pending.len(), HashMap::len);
    for (idx, meta) in snapshot.tokens.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let (word, bit) = token_suffix_bit(meta.address);
        if suffixes.get(word).is_some_and(|mask| mask & bit == 0) {
            continue;
        }
        let Ok(id) = u32::try_from(idx) else { break };
        if let Some(map) = &mut lookup.large {
            let Some(slot @ None) = map.get_mut(&meta.address) else {
                continue;
            };
            *slot = Some(TokenId(id));
        } else {
            let Some(pos) = pending.iter().position(|&addr| addr == meta.address) else {
                continue;
            };
            lookup.small.push((pending.swap_remove(pos), TokenId(id)));
        }
        remaining = remaining.saturating_sub(1);
    }
    lookup
}

fn update_bitmaps_after_append(
    bitmaps: &mut PoolBitmaps,
    csr: &PoolGraphCsr,
    old_num_pools: u32,
    new_locators: &[PoolLocator],
) {
    let mut existing_indexed: u64 = 0;
    for bm in &bitmaps.by_protocol {
        existing_indexed = existing_indexed.saturating_add(bm.len());
    }
    if existing_indexed != u64::from(old_num_pools) {
        *bitmaps = PoolBitmaps::from_csr(csr);
        return;
    }

    // Match `PoolBitmaps::from_csr` bit-for-bit: base CSR bitmaps leave liquid_tier_pools and
    // touching_hubs empty while incrementally updating by_protocol, active_pools, and hook_safe.
    bitmaps.liquid_tier_pools.clear();
    bitmaps.touching_hubs.clear();

    for (offset, locator) in new_locators.iter().enumerate() {
        let Ok(offset_u32) = u32::try_from(offset) else {
            break;
        };
        let Some(pid) = old_num_pools.checked_add(offset_u32) else {
            break;
        };
        if let Some(proto_bm) = bitmaps.by_protocol.get_mut(locator.protocol_tag.index()) {
            proto_bm.insert(pid);
        }
        if locator.flags.contains(PoolFlags::ACTIVE)
            && locator.flags.contains(PoolFlags::VERIFIED_CODEHASH)
            && !locator.flags.contains(PoolFlags::PAUSED)
        {
            bitmaps.active_pools.insert(pid);
        }
        if locator.flags.contains(PoolFlags::HOOK_SAFE) {
            bitmaps.hook_safe_pools.insert(pid);
        }
    }
}

#[inline]
const fn is_supported_amm_admission_kind(kind: PoolKindTag) -> bool {
    matches!(
        kind,
        PoolKindTag::UniV2 | PoolKindTag::AeroV2 | PoolKindTag::UniV3 | PoolKindTag::AeroCl
    )
}

#[inline]
fn has_admissible_kind_params(kind: PoolKindTag, params: &DiscoveredPoolParams) -> bool {
    match kind {
        PoolKindTag::UniV2 => params.fee_ppm.is_some_and(|f| f < PPM_DENOMINATOR),
        PoolKindTag::AeroV2 => {
            params.is_stable.is_some() && params.fee_ppm.is_some_and(|f| f < PPM_DENOMINATOR)
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            params.fee_ppm.is_some_and(|f| f < PPM_DENOMINATOR)
                && params.tick_spacing.is_some_and(|ts| ts > 0)
        }
        _ => false,
    }
}

#[inline]
fn pow10_u256(decimals: u8) -> Option<U256> {
    POW10_U256.get(usize::from(decimals)).copied()
}

#[inline]
fn decimals_from_pow10(scale: U256) -> Option<u8> {
    POW10_U256
        .binary_search(&scale)
        .ok()
        .and_then(|idx| u8::try_from(idx).ok())
}

#[inline]
fn token_fallback_decimals(target: AddressBytes, param_decimals: Option<u8>) -> Option<u8> {
    target
        .to_address()
        .is_zero()
        .then_some(18)
        .or_else(|| param_decimals.filter(|&d| d <= MAX_SUPPORTED_TOKEN_DECIMALS))
}

struct BatchTokenDecimalsLookup {
    small: SmallVec<[(AddressBytes, Option<u8>); 2 * SMALL_TOKEN_RESOLVE_BATCH_LIMIT]>,
    large: Option<HashMap<AddressBytes, Option<u8>>>,
    suffixes: [u64; 256],
}

impl BatchTokenDecimalsLookup {
    fn new() -> Self {
        Self {
            small: SmallVec::new(),
            large: None,
            suffixes: [0u64; 256],
        }
    }

    fn record(&mut self, token: AddressBytes, remaining_records: usize) {
        let (word, bit) = token_suffix_bit(token);
        if let Some(mask) = self.suffixes.get_mut(word) {
            *mask |= bit;
        }
        if let Some(map) = self.large.as_mut() {
            map.entry(token).or_insert(None);
            return;
        }
        if self.small.iter().any(|&(addr, _)| addr == token) {
            return;
        }
        if self.small.len() < 2 * SMALL_TOKEN_RESOLVE_BATCH_LIMIT {
            self.small.push((token, None));
            return;
        }
        let est = self
            .small
            .len()
            .saturating_add(remaining_records.saturating_mul(2));
        let mut map = HashMap::with_capacity(est);
        for &(addr, dec) in &self.small {
            map.insert(addr, dec);
        }
        map.insert(token, None);
        self.small.clear();
        self.large = Some(map);
    }

    /// Resolves every recorded token in ONE snapshot-order scan (first-match semantics).
    fn resolve_from_snapshot(&mut self, snapshot: &PoolSnapshot) {
        let mut remaining = self.large.as_ref().map_or(self.small.len(), HashMap::len);
        for meta in &snapshot.tokens {
            if remaining == 0 {
                break;
            }
            let (word, bit) = token_suffix_bit(meta.address);
            if self.suffixes.get(word).is_some_and(|mask| mask & bit == 0) {
                continue;
            }
            if let Some(map) = self.large.as_mut() {
                let Some(slot @ None) = map.get_mut(&meta.address) else {
                    continue;
                };
                *slot = Some(meta.decimals);
            } else {
                let Some(slot) = self
                    .small
                    .iter_mut()
                    .find(|(addr, dec)| *addr == meta.address && dec.is_none())
                else {
                    continue;
                };
                slot.1 = Some(meta.decimals);
            }
            remaining = remaining.saturating_sub(1);
        }
    }

    fn get(&self, target: AddressBytes) -> Option<u8> {
        if let Some(map) = self.large.as_ref() {
            return map.get(&target).copied().flatten();
        }
        self.small
            .iter()
            .find(|&&(addr, _)| addr == target)
            .and_then(|&(_, dec)| dec)
    }
}

type ExistingTokenInfo = Option<(TokenId, u8)>;

fn find_two_existing_tokens(
    snapshot: &PoolSnapshot,
    tok0: AddressBytes,
    tok1: AddressBytes,
) -> (ExistingTokenInfo, ExistingTokenInfo) {
    let mut found0 = None;
    let mut found1 = None;
    for (idx, meta) in snapshot.tokens.iter().enumerate() {
        if found0.is_none() && meta.address == tok0 {
            if let Ok(id) = u32::try_from(idx) {
                found0 = Some((TokenId(id), meta.decimals));
            }
            if found1.is_some() {
                break;
            }
        }
        if found1.is_none() && meta.address == tok1 {
            if let Ok(id) = u32::try_from(idx) {
                found1 = Some((TokenId(id), meta.decimals));
            }
            if found0.is_some() {
                break;
            }
        }
    }
    (found0, found1)
}

fn lookup_existing_token_decimals(
    snapshot: &PoolSnapshot,
    token_lookup: Option<&BatchTokenLookup>,
    target: AddressBytes,
) -> Option<u8> {
    if let Some(index) = token_lookup {
        let id = index.get(target)?;
        let pos = usize::try_from(id.0).ok()?;
        return snapshot.tokens.get(pos).map(|meta| meta.decimals);
    }
    snapshot
        .tokens
        .iter()
        .find(|meta| meta.address == target)
        .map(|meta| meta.decimals)
}

fn hydrate_token_decimals<B: SimStateRead>(
    snapshot: &PoolSnapshot,
    target: AddressBytes,
    session: &mut Evm2ReplaySession<'_, B>,
) -> Option<u8> {
    if let Some(dec) = lookup_existing_token_decimals(snapshot, None, target) {
        return Some(dec);
    }
    let addr = target.to_address();
    if addr.is_zero() {
        return Some(18);
    }
    let res = session
        .static_view_call(addr, Bytes::from_static(&view_sol::decimalsCall::SELECTOR))
        .ok()?;
    let dec = view_sol::decimalsCall::abi_decode_returns(res.output.as_ref()).ok()?;
    (dec <= MAX_SUPPORTED_TOKEN_DECIMALS).then_some(dec)
}

fn query_pool_fee_ppm<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Option<u32> {
    let res = session
        .static_view_call(pool, Bytes::from_static(&view_sol::feeCall::SELECTOR))
        .ok()?;
    let fee = view_sol::feeCall::abi_decode_returns(res.output.as_ref()).ok()?;
    let fee_u32 = fee.to::<u32>();
    (fee_u32 < PPM_DENOMINATOR).then_some(fee_u32)
}

fn query_solidly_factory_fee_ppm<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    factory: Address,
    pool: Address,
    curve_kind: SolidlyCurveKind,
) -> Option<u32> {
    let stable = matches!(curve_kind, SolidlyCurveKind::Stable);
    if let Ok(res) = session.static_view_call(
        factory,
        Bytes::from(view_sol::getFeeCall { pool, stable }.abi_encode()),
    ) && let Ok(bps) = view_sol::getFeeCall::abi_decode_returns(res.output.as_ref())
        && let Ok(bps_u32) = u32::try_from(bps)
        && let Some(ppm) = bps_u32.checked_mul(100)
        && ppm < PPM_DENOMINATOR
    {
        return Some(ppm);
    }
    if let Ok(res) = session.static_view_call(
        factory,
        Bytes::from(solidly_single_fee_sol::getFeeCall { pool }.abi_encode()),
    ) && let Ok(bps) =
        solidly_single_fee_sol::getFeeCall::abi_decode_returns(res.output.as_ref())
        && let Ok(bps_u32) = u32::try_from(bps)
        && let Some(ppm) = bps_u32.checked_mul(100)
        && ppm < PPM_DENOMINATOR
    {
        return Some(ppm);
    }
    None
}

fn resolve_admissible_pool_params(
    snapshot: &PoolSnapshot,
    token_lookup: Option<&BatchTokenLookup>,
    kind: PoolKindTag,
    tok0: AddressBytes,
    tok1: AddressBytes,
    params: &DiscoveredPoolParams,
) -> Option<ResolvedAmmAdmissionParams> {
    if !is_supported_amm_admission_kind(kind) {
        return None;
    }
    let existing0 = lookup_existing_token_decimals(snapshot, token_lookup, tok0);
    let existing1 = lookup_existing_token_decimals(snapshot, token_lookup, tok1);
    resolve_admissible_pool_params_with_known(kind, tok0, tok1, existing0, existing1, params)
}

fn resolve_admissible_pool_params_with_known(
    kind: PoolKindTag,
    tok0: AddressBytes,
    tok1: AddressBytes,
    existing_dec0: Option<u8>,
    existing_dec1: Option<u8>,
    params: &DiscoveredPoolParams,
) -> Option<ResolvedAmmAdmissionParams> {
    if !is_supported_amm_admission_kind(kind) {
        return None;
    }

    let dec0 = existing_dec0.or_else(|| token_fallback_decimals(tok0, params.token0_decimals))?;
    let dec1 = existing_dec1.or_else(|| token_fallback_decimals(tok1, params.token1_decimals))?;

    let kind_params = match kind {
        PoolKindTag::UniV2 => {
            let fee_ppm = params.fee_ppm.filter(|&f| f < PPM_DENOMINATOR)?;
            let fee_bps = u16::try_from(fee_ppm / 100).ok()?;
            ResolvedPoolKindParams::UniV2 { fee_bps }
        }
        PoolKindTag::AeroV2 => {
            let is_stable = params.is_stable?;
            let fee_ppm = params.fee_ppm.filter(|&f| f < PPM_DENOMINATOR)?;
            let dec0_scale = pow10_u256(dec0)?;
            let dec1_scale = pow10_u256(dec1)?;
            let curve_kind = if is_stable {
                SolidlyCurveKind::Stable
            } else {
                SolidlyCurveKind::Volatile
            };
            ResolvedPoolKindParams::AeroV2 {
                curve_kind,
                dec0_scale,
                dec1_scale,
                fee_ppm,
            }
        }
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            let fee_ppm = params.fee_ppm.filter(|&f| f < PPM_DENOMINATOR)?;
            let tick_spacing = params.tick_spacing.filter(|&ts| ts > 0)?;
            ResolvedPoolKindParams::Clmm {
                fee_ppm,
                tick_spacing,
            }
        }
        _ => return None,
    };

    Some(ResolvedAmmAdmissionParams {
        dec0,
        dec1,
        kind_params,
    })
}

fn ensure_token_indexed_with_decimals(
    snapshot: &mut PoolSnapshot,
    token_lookup: &mut BatchTokenLookup,
    target: AddressBytes,
    decimals: u8,
) -> Result<TokenId, ExExIndexerError> {
    if let Some(id) = token_lookup.get(target) {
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
        decimals,
        flags: TokenFlags::NONE,
        custody_kind: if target.to_address().is_zero() {
            CustodyKind::Native
        } else {
            CustodyKind::FungibleErc20
        },
        base_price_hint_e18: 0,
    });
    token_lookup.insert(target, tok_id);
    Ok(tok_id)
}

fn push_new_token_with_decimals(
    snapshot: &mut PoolSnapshot,
    target: AddressBytes,
    decimals: u8,
) -> Result<TokenId, ExExIndexerError> {
    let next_id = u32::try_from(snapshot.tokens.len()).map_err(|_| {
        ExExIndexerError::PoolSnapshotV8InvariantViolation(
            "token table exceeds u32::MAX".to_owned(),
        )
    })?;
    snapshot.tokens.push(TokenMeta {
        address: target,
        decimals,
        flags: TokenFlags::NONE,
        custody_kind: if target.to_address().is_zero() {
            CustodyKind::Native
        } else {
            CustodyKind::FungibleErc20
        },
        base_price_hint_e18: 0,
    });
    Ok(TokenId(next_id))
}

fn fetch_solidly_v2_reserves_tier_b<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Result<DecodedSolidlyV2Reserves, ExExIndexerError> {
    let raw = session
        .static_view_call(
            pool,
            Bytes::from_static(&solidly_v2_abi::getReservesCall::SELECTOR),
        )?
        .output;
    let decoded = solidly_v2_abi::getReservesCall::abi_decode_returns(raw.as_ref())
        .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
    let ts =
        u32::try_from(decoded.blockTimestampLast.as_limbs()[0] & u64::from(u32::MAX)).unwrap_or(0);
    Ok(DecodedSolidlyV2Reserves {
        reserve0: decoded.reserve0,
        reserve1: decoded.reserve1,
        block_timestamp_last: ts,
    })
}

fn fetch_univ2_reserves_tier_b<B: SimStateRead>(
    session: &mut Evm2ReplaySession<'_, B>,
    pool: Address,
) -> Result<DecodedUniV2Reserves, ExExIndexerError> {
    let raw = session
        .static_view_call(
            pool,
            Bytes::from_static(&view_sol::getReservesCall::SELECTOR),
        )?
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
        .static_view_call(pool, Bytes::from_static(&view_sol::slot0Call::SELECTOR))?
        .output;
    let s0 = view_sol::slot0Call::abi_decode_returns(slot0_raw.as_ref())
        .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
    let liq_raw = session
        .static_view_call(pool, Bytes::from_static(&view_sol::liquidityCall::SELECTOR))?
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
    let [l0, l1, _, _] = *word.as_limbs();
    u128::from(l0) | (u128::from(l1) << 64)
}

#[inline]
fn u256_high_u128(word: U256) -> u128 {
    let [_, _, l2, l3] = *word.as_limbs();
    u128::from(l2) | (u128::from(l3) << 64)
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
    use hashbrown::HashSet;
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

    /// Builds a real executable EVM runtime contract dispatching 4-byte selectors to static
    /// ABI-encoded return payloads (reverts on unknown selectors).
    fn build_selector_return_runtime(entries: &[([u8; 4], Vec<u8>)]) -> Bytes {
        let mut code = Vec::new();
        // PUSH1 0, CALLDATALOAD, PUSH1 224, SHR -> [selector]
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xE0, 0x1C]);
        let mut patch_positions = Vec::with_capacity(entries.len());
        for (sel, _) in entries {
            code.push(0x80); // DUP1
            code.push(0x63); // PUSH4
            code.extend_from_slice(sel);
            code.push(0x14); // EQ
            code.push(0x61); // PUSH2 <target_pc>
            let pos = code.len();
            code.extend_from_slice(&[0x00, 0x00]);
            code.push(0x57); // JUMPI
            patch_positions.push(pos);
        }
        // Fallback: REVERT(0, 0)
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xFD]);

        for ((_, ret_bytes), patch_pos) in entries.iter().zip(patch_positions) {
            let target_pc = u16::try_from(code.len()).expect("code len fits u16");
            let target_be = target_pc.to_be_bytes();
            if let Some(slot) = code.get_mut(patch_pos..patch_pos.saturating_add(2)) {
                slot.copy_from_slice(&target_be);
            }

            code.push(0x5B); // JUMPDEST
            for (chunk_idx, chunk) in ret_bytes.chunks(32).enumerate() {
                let mut word = [0u8; 32];
                if let Some(dst) = word.get_mut(..chunk.len()) {
                    dst.copy_from_slice(chunk);
                }
                code.push(0x7F); // PUSH32
                code.extend_from_slice(&word);
                let offset = u16::try_from(chunk_idx.saturating_mul(32)).expect("offset u16");
                code.push(0x61); // PUSH2
                code.extend_from_slice(&offset.to_be_bytes());
                code.push(0x52); // MSTORE
            }
            let ret_len = u16::try_from(ret_bytes.len()).expect("ret len u16");
            code.push(0x61); // PUSH2 len
            code.extend_from_slice(&ret_len.to_be_bytes());
            code.extend_from_slice(&[0x60, 0x00, 0xF3]); // PUSH1 0, RETURN
        }
        Bytes::from(code)
    }

    fn base_empty_snapshot() -> PoolSnapshot {
        use hpm_domain::BlockRef;
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(0x10),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x20),
            timestamp: 1_750_000_000,
        });
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr");
        PoolSnapshot::new(header, Vec::new(), csr, PoolBitmaps::default())
    }

    #[test]
    fn d1_11_unsupported_v4_pool_with_unseen_token_never_mutates_token_table() {
        use hpm_exex_core::{DiscoveredEntityKind, DiscoveryTrustTier};
        use hpm_pool_state::B256Bytes;

        let mut snap = base_empty_snapshot();
        let mut addr_index = build_pool_addr_index(&snap);
        let unseen_tok0 = Address::repeat_byte(0xE1);
        let unseen_tok1 = Address::repeat_byte(0xE2);

        let v4_record = DiscoveredEntityRecord {
            chain_id: Chain::Base.chain_id().0,
            block_number: 101,
            block_hash: B256Bytes([0x11; 32]),
            tx_hash: B256Bytes([0x22; 32]),
            codehash: B256Bytes([0x33; 32]),
            impl_address: None,
            impl_codehash: None,
            safety_flags: crate::discovery::SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT
                | crate::discovery::SAFETY_FLAG_NON_7702,
            entity: DiscoveredEntityKind::AmmPool {
                address: AddressBytes::from(Address::repeat_byte(0xF4)),
                pool_kind_tag: crate::discovery::pool_kind_to_u8(PoolKindTag::UniV4),
                singleton_pool_id: None,
                tokens: vec![
                    AddressBytes::from(unseen_tok0),
                    AddressBytes::from(unseen_tok1),
                ],
                wire_abi: 0,
                trust_tier: DiscoveryTrustTier::RegistryVerified,
            },
            pool_params: DiscoveredPoolParams {
                fee_ppm: Some(500),
                tick_spacing: Some(10),
                token0_decimals: Some(6),
                token1_decimals: Some(18),
                ..DiscoveredPoolParams::default()
            },
        };

        // Single admission must skip unsupported UniV4 without adding tokens.
        let single_res = PoolSnapshotMutator::admit_discovered_amm_pool(
            &mut snap,
            &v4_record,
            None,
            InitialLiquidity::Empty,
        )
        .expect("single admission must not fail");
        assert!(single_res.is_none());
        assert_eq!(snap.tokens.len(), 0);
        assert_eq!(snap.csr.num_tokens, 0);
        snap.validate_invariants()
            .expect("snapshot invariants remain valid after skipped UniV4");

        // Batch admission must also skip unsupported UniV4 without leaving tokens.len() > csr.num_tokens.
        let batch_res = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            &mut snap,
            &[(&v4_record, None)],
            InitialLiquidity::Empty,
            &mut addr_index,
        )
        .expect("batch admission must not fail");
        assert_eq!(batch_res.len(), 0);
        assert_eq!(snap.tokens.len(), 0);
        assert_eq!(snap.csr.num_tokens, 0);
        snap.validate_invariants()
            .expect("snapshot invariants remain valid after batch skipped UniV4");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "hydrates real 5-bps V3 and 6-dec/18-dec stable Solidly contracts via evm2 and verifies admission"
    )]
    fn d1_12_materializes_real_5bps_v3_and_6dec_stable_solidly_params_and_refuses_incomplete() {
        use alloy_primitives::aliases::{I24, U24};
        use hpm_exex_core::{DiscoveredEntityKind, DiscoveryTrustTier};
        use hpm_pool_state::B256Bytes;

        let usdc = Address::repeat_byte(0xC6);
        let weth = Address::repeat_byte(0xC8);
        let v3_pool = Address::repeat_byte(0xD3);
        let solidly_pool = Address::repeat_byte(0xD2);
        let solidly_factory = Address::repeat_byte(0xDF);

        // Mock EVM contracts for USDC (6 decimals), WETH (18 decimals), 5-bps V3 pool (ts=10),
        // and a 6-dec/18-dec stable Solidly pool (4 bps = 400 ppm via factory.getFee).
        let usdc_code = build_selector_return_runtime(&[(
            view_sol::decimalsCall::SELECTOR,
            view_sol::decimalsCall::abi_encode_returns(&6u8),
        )]);
        let weth_code = build_selector_return_runtime(&[(
            view_sol::decimalsCall::SELECTOR,
            view_sol::decimalsCall::abi_encode_returns(&18u8),
        )]);
        let v3_code = build_selector_return_runtime(&[
            (
                view_sol::feeCall::SELECTOR,
                view_sol::feeCall::abi_encode_returns(&U24::from(500u32)),
            ),
            (
                view_sol::tickSpacingCall::SELECTOR,
                view_sol::tickSpacingCall::abi_encode_returns(&I24::try_from(10i32).expect("i24")),
            ),
        ]);
        let solidly_pool_code = build_selector_return_runtime(&[(
            view_sol::metadataCall::SELECTOR,
            view_sol::metadataCall::abi_encode_returns(&view_sol::metadataReturn {
                dec0: U256::from(1_000_000u64),
                dec1: U256::from(1_000_000_000_000_000_000u64),
                r0: U256::from(5_000_000u64),
                r1: U256::from(2_000_000_000_000_000_000u64),
                st: true,
                t0: usdc,
                t1: weth,
            }),
        )]);
        let solidly_factory_code = build_selector_return_runtime(&[(
            view_sol::getFeeCall::SELECTOR,
            view_sol::getFeeCall::abi_encode_returns(&U256::from(4u64)), // 4 bps = 400 ppm
        )]);

        let mut witness = OfflineWitnessSnapshot::new();
        witness.insert_contract(usdc, usdc_code.as_ref(), U256::ZERO, 1);
        witness.insert_contract(weth, weth_code.as_ref(), U256::ZERO, 1);
        witness.insert_contract(v3_pool, v3_code.as_ref(), U256::ZERO, 1);
        witness.insert_contract(solidly_pool, solidly_pool_code.as_ref(), U256::ZERO, 1);
        witness.insert_contract(
            solidly_factory,
            solidly_factory_code.as_ref(),
            U256::ZERO,
            1,
        );
        let db = OfflineWitnessDb::new(witness, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mut session = Evm2ReplaySession::new(test_chain_sim(), &db);

        let mut snap = base_empty_snapshot();
        let mut addr_index = build_pool_addr_index(&snap);

        // 1. Unhydrated incomplete record MUST be refused without mutating snapshot.tokens!
        let mut v3_rec = DiscoveredEntityRecord {
            chain_id: Chain::Base.chain_id().0,
            block_number: 101,
            block_hash: B256Bytes([0x11; 32]),
            tx_hash: B256Bytes([0x21; 32]),
            codehash: B256Bytes(keccak256(&v3_code).0),
            impl_address: None,
            impl_codehash: None,
            safety_flags: crate::discovery::SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT
                | crate::discovery::SAFETY_FLAG_NON_7702,
            entity: DiscoveredEntityKind::AmmPool {
                address: AddressBytes::from(v3_pool),
                pool_kind_tag: crate::discovery::pool_kind_to_u8(PoolKindTag::UniV3),
                singleton_pool_id: None,
                tokens: vec![AddressBytes::from(usdc), AddressBytes::from(weth)],
                wire_abi: 0,
                trust_tier: DiscoveryTrustTier::RegistryVerified,
            },
            pool_params: DiscoveredPoolParams::default(),
        };
        let refused = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            &mut snap,
            &[(&v3_rec, None)],
            InitialLiquidity::Empty,
            &mut addr_index,
        )
        .expect("incomplete pool refused cleanly");
        assert!(
            refused.is_empty(),
            "incomplete V3 params must not fabricate 30bps/ts60"
        );
        assert_eq!(snap.tokens.len(), 0);

        // 2. Hydrate V3 + Stable Solidly records from on-chain state and admit both!
        let mut solidly_rec = DiscoveredEntityRecord {
            chain_id: Chain::Base.chain_id().0,
            block_number: 101,
            block_hash: B256Bytes([0x11; 32]),
            tx_hash: B256Bytes([0x22; 32]),
            codehash: B256Bytes(keccak256(&solidly_pool_code).0),
            impl_address: None,
            impl_codehash: None,
            safety_flags: crate::discovery::SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT
                | crate::discovery::SAFETY_FLAG_NON_7702,
            entity: DiscoveredEntityKind::AmmPool {
                address: AddressBytes::from(solidly_pool),
                pool_kind_tag: crate::discovery::pool_kind_to_u8(PoolKindTag::AeroV2),
                singleton_pool_id: None,
                tokens: vec![AddressBytes::from(usdc), AddressBytes::from(weth)],
                wire_abi: 0,
                trust_tier: DiscoveryTrustTier::RegistryVerified,
            },
            pool_params: DiscoveredPoolParams {
                factory_address: Some(AddressBytes::from(solidly_factory)),
                ..DiscoveredPoolParams::default()
            },
        };

        PoolSnapshotMutator::hydrate_discovered_pool_params(&snap, &mut v3_rec, &mut session);
        PoolSnapshotMutator::hydrate_discovered_pool_params(&snap, &mut solidly_rec, &mut session);

        let admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            &mut snap,
            &[(&v3_rec, None), (&solidly_rec, None)],
            InitialLiquidity::Empty,
            &mut addr_index,
        )
        .expect("hydrated admission");
        assert_eq!(admitted.len(), 2);

        // Verify exact 5-bps V3 parameters (NOT fabricated 3_000 / 60!)
        assert_eq!(snap.uni_v3.fee_ppm.first().copied(), Some(500));
        assert_eq!(snap.uni_v3.tick_spacing.first().copied(), Some(10));

        // Verify exact 6-dec/18-dec stable Solidly parameters (NOT Volatile / 1e18 / 3_000!)
        assert_eq!(
            snap.aero_v2.curve_kind.first().copied(),
            Some(SolidlyCurveKind::Stable)
        );
        assert_eq!(
            snap.aero_v2
                .dec0_scale
                .first()
                .copied()
                .map(U256Bytes::to_u256),
            Some(U256::from(1_000_000u64))
        );
        assert_eq!(
            snap.aero_v2
                .dec1_scale
                .first()
                .copied()
                .map(U256Bytes::to_u256),
            Some(U256::from(1_000_000_000_000_000_000u64))
        );
        assert_eq!(snap.aero_v2.fee_ppm.first().copied(), Some(400));

        // Verify USDC recorded as 6 decimals and WETH as 18 decimals in `snapshot.tokens`.
        let usdc_meta = snap
            .tokens
            .iter()
            .find(|t| t.address == AddressBytes::from(usdc))
            .expect("usdc token meta");
        let weth_meta = snap
            .tokens
            .iter()
            .find(|t| t.address == AddressBytes::from(weth))
            .expect("weth token meta");
        assert_eq!(usdc_meta.decimals, 6);
        assert_eq!(weth_meta.decimals, 18);
    }

    #[test]
    fn d1_17_solidly_v2_gates_slot_reads_behind_pinned_layout_and_fails_over_on_drift() {
        let pool_unpinned = Address::repeat_byte(0xB1);
        let pool_drifting = Address::repeat_byte(0xB2);

        let true_r0 = U256::from(7_777_000_000u64);
        let true_r1 = U256::from(8_888_000_000u64);
        let true_ts = U256::from(1_793_901_700u64);
        let get_reserves_code = build_selector_return_runtime(&[(
            solidly_v2_abi::getReservesCall::SELECTOR,
            solidly_v2_abi::getReservesCall::abi_encode_returns(
                &solidly_v2_abi::getReservesReturn {
                    reserve0: true_r0,
                    reserve1: true_r1,
                    blockTimestampLast: true_ts,
                },
            ),
        )]);
        let codehash = keccak256(&get_reserves_code);

        // Put WRONG decoy data in slots 8 & 9 on both pools to prove blind slot reads never happen!
        let mut witness = OfflineWitnessSnapshot::new();
        for addr in [pool_unpinned, pool_drifting] {
            witness.insert_contract(addr, get_reserves_code.as_ref(), U256::ZERO, 1);
            witness.insert_storage(
                addr,
                U256::from(SOLIDLY_V2_RESERVE0_SLOT),
                U256::from(111u64),
            );
            witness.insert_storage(
                addr,
                U256::from(SOLIDLY_V2_RESERVE1_SLOT),
                U256::from(222u64),
            );
            witness.insert_storage(addr, U256::from(SOLIDLY_V2_TIMESTAMP_SLOT), true_ts);
        }

        let db = OfflineWitnessDb::new(witness, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mut session = Evm2ReplaySession::new(test_chain_sim(), &db);
        let mut reg = SlotDecoderRegistry::new();

        // 1. Unpinned Solidly pool MUST NOT blindly read slots 8/9: requires Tier-B session and returns truth.
        assert!(reg.needs_solidly_v2_session(pool_unpinned, codehash, 100));
        assert!(
            reg.materialize_solidly_v2_reserves(pool_unpinned, codehash, 100, &db, None)
                .is_err(),
            "unpinned Solidly pool without Tier-B session must fail closed"
        );
        let unpinned_res = reg
            .materialize_solidly_v2_reserves(pool_unpinned, codehash, 100, &db, Some(&mut session))
            .expect("unpinned Tier-B fallback");
        assert!(!unpinned_res.used_tier_a);
        assert_eq!(unpinned_res.value.reserve0, true_r0);
        assert_eq!(unpinned_res.value.reserve1, true_r1);

        // 2. Pinned Solidly pool with wrong slot 8/9 layout triggers E9201 failover and returns Tier-B truth!
        reg.pin_binding(pool_drifting, codehash, SlotLayoutKind::SolidlyV2Pinned);
        let drift_res = reg
            .materialize_solidly_v2_reserves(pool_drifting, codehash, 100, &db, Some(&mut session))
            .expect("pinned drift cross-check");
        assert!(!drift_res.used_tier_a);
        assert_eq!(
            drift_res
                .drift_error
                .as_ref()
                .map(ExExIndexerError::diag_code),
            Some(DiagCode::E9201)
        );
        assert_eq!(drift_res.value.reserve0, true_r0);
        assert_eq!(drift_res.value.reserve1, true_r1);
        assert!(reg.is_failed_over(pool_drifting, codehash));
    }

    #[test]
    fn d1_18_erc4626_computes_vault_wide_redeem_capacity_without_max_redeem_zero() {
        let vault = Address::repeat_byte(0x46);
        let underlying = Address::repeat_byte(0xA5);

        // Vault has totalAssets = 10_000, totalSupply = 5_000 (share price = 2.0),
        // underlying.balanceOf(vault) = 6_000 => vault-wide max_redeem = floor(6_000 * 5_000 / 10_000) = 3_000!
        // Notice `maxRedeem` is NOT even needed and returning 0 for address(0) never clamps it!
        let vault_code = build_selector_return_runtime(&[
            (
                view_sol::totalAssetsCall::SELECTOR,
                view_sol::totalAssetsCall::abi_encode_returns(&U256::from(10_000u64)),
            ),
            (
                view_sol::totalSupplyCall::SELECTOR,
                view_sol::totalSupplyCall::abi_encode_returns(&U256::from(5_000u64)),
            ),
            (
                view_sol::maxDepositCall::SELECTOR,
                view_sol::maxDepositCall::abi_encode_returns(&U256::from(1_000_000u64)),
            ),
            (
                view_sol::assetCall::SELECTOR,
                view_sol::assetCall::abi_encode_returns(&underlying),
            ),
        ]);
        let underlying_code = build_selector_return_runtime(&[(
            view_sol::balanceOfCall::SELECTOR,
            view_sol::balanceOfCall::abi_encode_returns(&U256::from(6_000u64)),
        )]);

        let mut witness = OfflineWitnessSnapshot::new();
        witness.insert_contract(vault, vault_code.as_ref(), U256::ZERO, 1);
        witness.insert_contract(underlying, underlying_code.as_ref(), U256::ZERO, 1);
        let db = OfflineWitnessDb::new(witness, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mut session = Evm2ReplaySession::new(test_chain_sim(), &db);

        let active = SlotDecoderRegistry::materialize_erc4626_tier_b(&mut session, vault)
            .expect("healthy ERC-4626 materialization");
        assert_eq!(active.total_assets, U256::from(10_000u64));
        assert_eq!(active.total_supply, U256::from(5_000u64));
        assert_eq!(active.max_deposit, U256::from(1_000_000u64));
        assert_eq!(
            active.max_redeem,
            U256::from(3_000u64),
            "vault-wide max_redeem must reflect liquid underlying balance, not maxRedeem(address(0)) == 0"
        );

        let paused = SlotDecoderRegistry::materialize_erc4626_tier_b_with_context(
            &mut session,
            vault,
            Some(underlying),
            VaultPauseState::RedemptionsPaused,
        )
        .expect("paused ERC-4626 materialization");
        assert_eq!(paused.max_redeem, U256::ZERO);
        assert_eq!(paused.max_deposit, U256::from(1_000_000u64));
    }

    #[test]
    fn slot_decoder_registry_reverse_index_invalidate_overwrite_failover_parity() {
        let mut reg = SlotDecoderRegistry::new();
        let addr_a = Address::repeat_byte(0x1A);
        let addr_b = Address::repeat_byte(0x1B);
        let addr_c = Address::repeat_byte(0x1C);
        let h1 = B256::repeat_byte(0x01);
        let h2 = B256::repeat_byte(0x02);
        let h3 = B256::repeat_byte(0x03);
        let h4 = B256::repeat_byte(0x04);

        // Pin multiple codehashes for addr_a (spilling SmallVec<[B256; 1]>) + overwrite h1.
        reg.pin_binding(addr_a, h1, SlotLayoutKind::UniV2PackedSlot8);
        reg.pin_binding(addr_a, h1, SlotLayoutKind::UniV3Canonical);
        reg.pin_binding(addr_a, h2, SlotLayoutKind::SolidlyV2Pinned);
        reg.pin_binding(addr_a, h3, SlotLayoutKind::SlipstreamClPinned);
        reg.pin_binding(addr_b, h1, SlotLayoutKind::MorphoBlueSlot3);
        assert_eq!(
            reg.resolve_layout(addr_a, h1),
            SlotLayoutKind::UniV3Canonical
        );
        assert_eq!(
            reg.resolve_layout(addr_a, h2),
            SlotLayoutKind::SolidlyV2Pinned
        );
        assert_eq!(
            reg.resolve_layout(addr_a, h3),
            SlotLayoutKind::SlipstreamClPinned
        );
        assert_eq!(
            reg.resolve_layout(addr_b, h1),
            SlotLayoutKind::MorphoBlueSlot3
        );

        // Force permanent failover on both a pinned binding (addr_a, h2) and an unpinned one (addr_c, h4).
        reg.force_permanent_failover(addr_a, h2);
        reg.force_permanent_failover(addr_c, h4);
        assert_eq!(
            reg.resolve_layout(addr_a, h2),
            SlotLayoutKind::LocalViewFallback
        );
        assert!(reg.is_failed_over(addr_a, h2));
        assert!(reg.is_failed_over(addr_c, h4));

        // Invalidate addr_a: clears all 3 codehashes for addr_a, leaves addr_b intact, preserves failover.
        reg.invalidate_address(addr_a);
        assert_eq!(
            reg.resolve_layout(addr_a, h1),
            SlotLayoutKind::LocalViewFallback
        );
        assert_eq!(
            reg.resolve_layout(addr_a, h2),
            SlotLayoutKind::LocalViewFallback
        );
        assert_eq!(
            reg.resolve_layout(addr_a, h3),
            SlotLayoutKind::LocalViewFallback
        );
        assert_eq!(
            reg.resolve_layout(addr_b, h1),
            SlotLayoutKind::MorphoBlueSlot3
        );
        assert!(reg.is_failed_over(addr_a, h2));

        // Idempotent second invalidation + invalidating addr_c clears bindings while keeping failover.
        reg.invalidate_address(addr_a);
        reg.invalidate_address(addr_c);
        assert!(reg.is_failed_over(addr_c, h4));
        assert!(
            reg.entries
                .get(&(addr_c, h4))
                .is_none_or(|e| e.layout.is_none())
        );

        // Re-pinning non-failed-over (addr_a, h1) succeeds; re-pinning failed-over (addr_a, h2) stays locked!
        reg.pin_binding(addr_a, h1, SlotLayoutKind::UniV2PackedSlot8);
        reg.pin_binding(addr_a, h2, SlotLayoutKind::SolidlyV2Pinned);
        assert_eq!(
            reg.resolve_layout(addr_a, h1),
            SlotLayoutKind::UniV2PackedSlot8
        );
        assert_eq!(
            reg.resolve_layout(addr_a, h2),
            SlotLayoutKind::LocalViewFallback
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies admit_batch unadmissible, small (<=16), large (>16), duplicate, heuristic quarantine, and CSR/bitmap parity"
    )]
    fn admit_batch_parity_unadmissible_small_large_duplicates_and_csr_invariants() {
        use hpm_exex_core::{DiscoveredEntityKind, DiscoveryTrustTier};
        use hpm_pool_state::B256Bytes;

        let make_addr = |tag: u8, id: u32| -> Address {
            let mut b = [0u8; 20];
            if let Some(first) = b.first_mut() {
                *first = tag;
            }
            let be = id.to_be_bytes();
            if let Some(tail) = b.get_mut(16..20) {
                tail.copy_from_slice(&be);
            }
            Address::new(b)
        };
        let make_rec = |pool: Address,
                        kind: PoolKindTag,
                        t0: Address,
                        t1: Address,
                        tier: DiscoveryTrustTier,
                        params: DiscoveredPoolParams| {
            DiscoveredEntityRecord {
                chain_id: Chain::Base.chain_id().0,
                block_number: 101,
                block_hash: B256Bytes([0x11; 32]),
                tx_hash: B256Bytes([0x22; 32]),
                codehash: B256Bytes([0x33; 32]),
                impl_address: None,
                impl_codehash: None,
                safety_flags: crate::discovery::SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT
                    | crate::discovery::SAFETY_FLAG_HOOK_SAFE
                    | crate::discovery::SAFETY_FLAG_NON_7702,
                entity: DiscoveredEntityKind::AmmPool {
                    address: AddressBytes::from(pool),
                    pool_kind_tag: crate::discovery::pool_kind_to_u8(kind),
                    singleton_pool_id: None,
                    tokens: vec![AddressBytes::from(t0), AddressBytes::from(t1)],
                    wire_abi: 0,
                    trust_tier: tier,
                },
                pool_params: params,
            }
        };

        let mut snap = base_empty_snapshot();
        let t_usdc = make_addr(0x20, 1);
        let t_weth = make_addr(0x20, 2);

        // Seed 1 initial UniV2 pool via single admission so base snapshot is non-empty.
        let seed_pool = make_addr(0x70, 1);
        let seed_rec = make_rec(
            seed_pool,
            PoolKindTag::UniV2,
            t_usdc,
            t_weth,
            DiscoveryTrustTier::ManifestPinned,
            DiscoveredPoolParams {
                fee_ppm: Some(3_000),
                token0_decimals: Some(6),
                token1_decimals: Some(18),
                ..DiscoveredPoolParams::default()
            },
        );
        let seed_pid = PoolSnapshotMutator::admit_discovered_amm_pool(
            &mut snap,
            &seed_rec,
            None,
            InitialLiquidity::NonZero,
        )
        .expect("seed admit")
        .expect("seed pid");
        assert_eq!(seed_pid, PoolId(0));
        let mut addr_index = build_pool_addr_index(&snap);
        // Populate auxiliary bitmaps to verify exact `from_csr` reset parity.
        snap.bitmaps.liquid_tier_pools.insert(0);
        snap.bitmaps.touching_hubs.insert(0);

        // 1. Unadmissible / UniV4 / duplicate batch exits early without mutating snapshot or bitmaps.
        let v4_rec = make_rec(
            make_addr(0x80, 1),
            PoolKindTag::UniV4,
            t_usdc,
            make_addr(0x20, 99),
            DiscoveryTrustTier::RegistryVerified,
            DiscoveredPoolParams {
                fee_ppm: Some(500),
                tick_spacing: Some(10),
                token0_decimals: Some(6),
                token1_decimals: Some(18),
                ..DiscoveredPoolParams::default()
            },
        );
        let dup_seed = make_rec(
            seed_pool,
            PoolKindTag::UniV2,
            t_usdc,
            t_weth,
            DiscoveryTrustTier::RegistryVerified,
            DiscoveredPoolParams {
                fee_ppm: Some(3_000),
                ..DiscoveredPoolParams::default()
            },
        );
        let skipped = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            &mut snap,
            &[(&v4_rec, None), (&dup_seed, None)],
            InitialLiquidity::NonZero,
            &mut addr_index,
        )
        .expect("unadmissible batch");
        assert_eq!(skipped, Vec::new());
        assert_eq!(snap.tokens.len(), 2);
        assert_eq!(snap.csr.num_pools, 1);

        // 2. Small batch (<= 16) with existing + brand-new tokens, intra-batch duplicate, and
        //    UnverifiedHeuristic quarantine check.
        let t_new_a = make_addr(0x20, 3);
        let p_v3 = make_addr(0x71, 1);
        let p_aero = make_addr(0x71, 2);
        let p_heur = make_addr(0x71, 3);
        let r_v3 = make_rec(
            p_v3,
            PoolKindTag::UniV3,
            t_usdc,
            t_new_a,
            DiscoveryTrustTier::RegistryVerified,
            DiscoveredPoolParams {
                fee_ppm: Some(500),
                tick_spacing: Some(10),
                token1_decimals: Some(8),
                ..DiscoveredPoolParams::default()
            },
        );
        let r_v3_dup = make_rec(
            p_v3,
            PoolKindTag::UniV3,
            t_usdc,
            t_new_a,
            DiscoveryTrustTier::RegistryVerified,
            DiscoveredPoolParams {
                fee_ppm: Some(500),
                tick_spacing: Some(10),
                token1_decimals: Some(8),
                ..DiscoveredPoolParams::default()
            },
        );
        let r_aero = make_rec(
            p_aero,
            PoolKindTag::AeroV2,
            t_new_a,
            t_weth,
            DiscoveryTrustTier::ManifestPinned,
            DiscoveredPoolParams {
                fee_ppm: Some(400),
                is_stable: Some(true),
                ..DiscoveredPoolParams::default()
            },
        );
        let r_heur = make_rec(
            p_heur,
            PoolKindTag::AeroCl,
            t_usdc,
            t_weth,
            DiscoveryTrustTier::UnverifiedHeuristic,
            DiscoveredPoolParams {
                fee_ppm: Some(1_000),
                tick_spacing: Some(20),
                ..DiscoveredPoolParams::default()
            },
        );

        let small_admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            &mut snap,
            &[
                (&r_v3, None),
                (&r_v3_dup, None),
                (&r_aero, None),
                (&r_heur, None),
            ],
            InitialLiquidity::NonZero,
            &mut addr_index,
        )
        .expect("small batch");
        assert_eq!(small_admitted, vec![PoolId(1), PoolId(2), PoolId(3)]);
        assert!(snap.bitmaps.active_pools.contains(1));
        assert!(snap.bitmaps.active_pools.contains(2));
        assert!(
            !snap.bitmaps.active_pools.contains(3),
            "UnverifiedHeuristic pool must stay quarantined from active_pools"
        );
        assert_eq!(snap.bitmaps, PoolBitmaps::from_csr(&snap.csr));
        snap.validate_invariants().expect("small batch invariants");

        // 3. Large batch (> 16 -> candidate HashMap token lookup + heap edge sort in CSR append).
        let mut large_owned = Vec::new();
        for k in 0u32..22 {
            let tok_extra = make_addr(0x21, k);
            large_owned.push(make_rec(
                make_addr(0x72, k),
                if (k & 1) == 0 {
                    PoolKindTag::UniV2
                } else {
                    PoolKindTag::UniV3
                },
                t_usdc,
                tok_extra,
                DiscoveryTrustTier::RegistryVerified,
                DiscoveredPoolParams {
                    fee_ppm: Some(3_000),
                    tick_spacing: Some(60),
                    token1_decimals: Some(18),
                    ..DiscoveredPoolParams::default()
                },
            ));
        }
        let large_refs: Vec<(&DiscoveredEntityRecord, Option<PoolVenueMeta>)> =
            large_owned.iter().map(|r| (r, None)).collect();
        let large_admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
            &mut snap,
            &large_refs,
            InitialLiquidity::NonZero,
            &mut addr_index,
        )
        .expect("large batch");
        assert_eq!(large_admitted.len(), 22);
        assert_eq!(snap.csr.num_pools, 26);

        // Verify bit-exact CSR & PoolBitmaps equivalence against from-scratch build().
        let mut rebuilt_slices: Vec<&[TokenId]> = Vec::new();
        for pid in 0..snap.csr.num_pools {
            rebuilt_slices.push(snap.csr.tokens_for_pool(PoolId(pid)).unwrap_or(&[]));
        }
        let ref_csr = PoolGraphCsr::build(
            snap.csr.num_tokens,
            &rebuilt_slices,
            snap.csr.pool_locator.clone(),
        )
        .expect("ref build");
        assert_eq!(snap.csr, ref_csr);
        assert_eq!(snap.bitmaps, PoolBitmaps::from_csr(&ref_csr));
        snap.validate_invariants().expect("large batch invariants");
    }

    struct RefDecoderRegistry {
        bindings: HashMap<(Address, B256), SlotLayoutKind>,
        last_verified_block: HashMap<(Address, B256), u64>,
        failed_over_bindings: HashSet<(Address, B256)>,
        cross_verify_interval: u64,
    }

    impl RefDecoderRegistry {
        fn new(interval: u64) -> Self {
            Self {
                bindings: HashMap::new(),
                last_verified_block: HashMap::new(),
                failed_over_bindings: HashSet::new(),
                cross_verify_interval: interval,
            }
        }

        fn pin_binding(&mut self, addr: Address, hash: B256, layout: SlotLayoutKind) {
            let key = (addr, hash);
            if self.failed_over_bindings.contains(&key) {
                self.bindings.insert(key, SlotLayoutKind::LocalViewFallback);
            } else {
                self.bindings.insert(key, layout);
            }
        }

        fn invalidate_address(&mut self, addr: Address) {
            self.bindings.retain(|&(a, _), _| a != addr);
            self.last_verified_block.retain(|&(a, _), _| a != addr);
        }

        fn force_permanent_failover(&mut self, addr: Address, hash: B256) {
            let key = (addr, hash);
            self.failed_over_bindings.insert(key);
            self.bindings.insert(key, SlotLayoutKind::LocalViewFallback);
        }

        fn mark_verified(&mut self, addr: Address, hash: B256, block: u64) {
            self.last_verified_block.insert((addr, hash), block);
        }

        fn resolve_layout(&self, addr: Address, hash: B256) -> SlotLayoutKind {
            let key = (addr, hash);
            if self.failed_over_bindings.contains(&key) {
                return SlotLayoutKind::LocalViewFallback;
            }
            self.bindings
                .get(&key)
                .copied()
                .unwrap_or(SlotLayoutKind::LocalViewFallback)
        }

        fn needs_univ2_session(&self, addr: Address, hash: B256, block: u64) -> bool {
            if self.resolve_layout(addr, hash) != SlotLayoutKind::UniV2PackedSlot8 {
                return true;
            }
            match self.last_verified_block.get(&(addr, hash)) {
                None => true,
                Some(&last) => block.saturating_sub(last) >= self.cross_verify_interval,
            }
        }
    }

    #[test]
    fn slot_decoder_invalidation_differential_set_equality_across_proxy_upgrades_and_failovers() {
        let mut reg = SlotDecoderRegistry::new().with_cross_verify_interval(100);
        let mut ref_reg = RefDecoderRegistry::new(100);

        let addrs: Vec<Address> = (1u8..=12)
            .map(|i| Address::repeat_byte(0x10u8.saturating_add(i)))
            .collect();
        let hashes: Vec<B256> = (1u8..=6)
            .map(|i| B256::repeat_byte(0xA0u8.saturating_add(i)))
            .collect();
        let layouts = [
            SlotLayoutKind::UniV2PackedSlot8,
            SlotLayoutKind::SolidlyV2Pinned,
            SlotLayoutKind::UniV3Canonical,
            SlotLayoutKind::SlipstreamClPinned,
            SlotLayoutKind::MorphoBlueSlot3,
            SlotLayoutKind::LocalViewFallback,
        ];

        let mut seed: u64 = 0x8851_07DE_C0DE_0001;
        let mut next_u64 = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for step in 1u64..=300 {
            let a_idx = usize::try_from(next_u64() % 12).unwrap_or(0);
            let h_idx = usize::try_from(next_u64() % 6).unwrap_or(0);
            let l_idx = usize::try_from(next_u64() % 6).unwrap_or(0);
            let (Some(&addr), Some(&hash), Some(&layout)) =
                (addrs.get(a_idx), hashes.get(h_idx), layouts.get(l_idx))
            else {
                continue;
            };

            match next_u64() % 5 {
                0 | 1 => {
                    reg.pin_binding(addr, hash, layout);
                    ref_reg.pin_binding(addr, hash, layout);
                }
                2 => {
                    // Simulate recording a Tier-B cross-verify timestamp on a currently pinned key.
                    if reg.resolve_layout(addr, hash) == SlotLayoutKind::UniV2PackedSlot8 {
                        reg.record_verified_block((addr, hash), step);
                        ref_reg.mark_verified(addr, hash, step);
                    }
                }
                3 => {
                    reg.force_permanent_failover(addr, hash);
                    ref_reg.force_permanent_failover(addr, hash);
                }
                _ => {
                    // Proxy or beacon upgrade invalidation of `addr` (and an adjacent sibling).
                    reg.invalidate_address(addr);
                    ref_reg.invalidate_address(addr);
                }
            }

            // Assert 100% set-equality across all (addr, hash) pairs after EVERY step!
            let actual_bindings: HashMap<(Address, B256), SlotLayoutKind> = reg
                .entries
                .iter()
                .filter_map(|(&k, e)| e.layout.map(|l| (k, l)))
                .collect();
            let actual_verified: HashMap<(Address, B256), u64> = reg
                .entries
                .iter()
                .filter_map(|(&k, e)| e.last_verified_block.map(|b| (k, b)))
                .collect();
            let actual_failed: HashSet<(Address, B256)> = reg
                .entries
                .iter()
                .filter_map(|(&k, e)| e.failed_over.then_some(k))
                .collect();
            assert_eq!(
                actual_bindings, ref_reg.bindings,
                "step {step}: bindings drifted"
            );
            assert_eq!(
                actual_verified, ref_reg.last_verified_block,
                "step {step}: last_verified_block drifted"
            );
            assert_eq!(
                actual_failed, ref_reg.failed_over_bindings,
                "step {step}: failed_over_bindings drifted"
            );
            for &a in &addrs {
                for &h in &hashes {
                    assert_eq!(reg.resolve_layout(a, h), ref_reg.resolve_layout(a, h));
                    assert_eq!(
                        reg.needs_univ2_session(a, h, step.saturating_add(50)),
                        ref_reg.needs_univ2_session(a, h, step.saturating_add(50))
                    );
                }
            }
        }
    }

    fn diff_test_addr(tag: u8, n: u32) -> Address {
        let mut raw = [0u8; 20];
        if let Some(first) = raw.first_mut() {
            *first = tag;
        }
        if let Some(tail) = raw.get_mut(16..20) {
            tail.copy_from_slice(&n.to_be_bytes());
        }
        Address::from(raw)
    }

    fn diff_test_amm_record(
        pool: Address,
        kind: PoolKindTag,
        t0: Address,
        t1: Address,
        tier: hpm_exex_core::DiscoveryTrustTier,
        params: DiscoveredPoolParams,
    ) -> DiscoveredEntityRecord {
        use crate::discovery::{SAFETY_FLAGS_ALL_CLEAN, pool_kind_to_u8};
        use hpm_exex_core::DiscoveredEntityKind;
        use hpm_pool_state::B256Bytes;

        DiscoveredEntityRecord {
            chain_id: 8453,
            block_number: 500,
            block_hash: B256Bytes([0x22; 32]),
            tx_hash: B256Bytes([0x33; 32]),
            codehash: B256Bytes([0x44; 32]),
            impl_address: None,
            impl_codehash: None,
            safety_flags: SAFETY_FLAGS_ALL_CLEAN,
            entity: DiscoveredEntityKind::AmmPool {
                address: AddressBytes::from(pool),
                singleton_pool_id: None,
                pool_kind_tag: pool_kind_to_u8(kind),
                wire_abi: 1,
                tokens: vec![AddressBytes::from(t0), AddressBytes::from(t1)],
                trust_tier: tier,
            },
            pool_params: params,
        }
    }

    #[test]
    fn batch_token_lookup_resolves_first_exact_match_and_reuses_insertions() {
        use hpm_exex_core::{DiscoveredEntityKind, DiscoveryTrustTier};

        // These addresses share all 11 suffix bits. The first row is a
        // collision, the second and third disagree, and the last was appended
        // after the snapshot's address index was built.
        let decoy = diff_test_addr(0x10, 0);
        let first = diff_test_addr(0x20, 0);
        let late = diff_test_addr(0x30, 0);
        let token = |addr: Address, decimals| TokenMeta {
            address: addr.into(),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 123,
        };
        let record = |a, b| {
            diff_test_amm_record(
                diff_test_addr(0x70, 1),
                PoolKindTag::UniV2,
                a,
                b,
                DiscoveryTrustTier::RegistryVerified,
                DiscoveredPoolParams::default(),
            )
        };
        let mut pair = record(first, Address::ZERO);
        let mut short = record(decoy, late);
        let mut other = record(decoy, first);
        if let DiscoveredEntityKind::AmmPool { tokens, .. } = &mut pair.entity {
            tokens.push(decoy.into());
        }
        if let DiscoveredEntityKind::AmmPool { tokens, .. } = &mut short.entity {
            tokens.truncate(1);
        }
        other.entity = DiscoveredEntityKind::GovernanceOrTimelock {
            address: decoy.into(),
            min_delay_secs: 0,
        };
        let shared = record(late, first);
        let refs = [
            (&pair, None),
            (&short, None),
            (&other, None),
            (&shared, None),
        ];

        for count in [16, 17] {
            let mut snapshot = PoolSnapshot::new(
                base_empty_snapshot().header,
                vec![token(decoy, 12), token(first, 6), token(first, 9)],
                PoolGraphCsr::default(),
                PoolBitmaps::default(),
            );
            snapshot.tokens.push(token(late, 8));
            // Include an out-of-range record index and repeated references.
            let candidates: Vec<_> = (0..=refs.len()).cycle().take(count).collect();
            let mut lookup = build_batch_token_lookup(&snapshot, &refs, &candidates);
            assert_eq!(
                lookup.large.as_ref().map(HashMap::len),
                (count > 16).then_some(3)
            );
            assert!(!lookup.small.spilled(), "small batches must stay inline");
            assert_eq!(lookup.get(first.into()), Some(TokenId(1)));
            assert_eq!(lookup.get(late.into()), Some(TokenId(3)));
            assert_eq!(lookup.get(decoy.into()), None);
            assert_eq!(lookup.get(Address::ZERO.into()), None);
            assert_eq!(
                lookup_existing_token_decimals(&snapshot, Some(&lookup), first.into()),
                Some(6)
            );
            for decimals in [18, 7] {
                let id = ensure_token_indexed_with_decimals(
                    &mut snapshot,
                    &mut lookup,
                    Address::ZERO.into(),
                    decimals,
                )
                .expect("insert or reuse native token");
                assert_eq!(id, TokenId(4));
            }
            assert_eq!(snapshot.tokens.len(), 5);
            let native = snapshot.tokens.last().expect("native token");
            assert_eq!(native.custody_kind, CustodyKind::Native);
            assert_eq!(native.decimals, 18);
        }
    }

    #[test]
    fn admit_discovered_amm_pools_batch_differential_parity_against_sequential_reference() {
        use hpm_exex_core::DiscoveryTrustTier;

        let mut snap_batch = base_empty_snapshot();
        let mut snap_seq = snap_batch.clone();
        let mut addr_index = build_pool_addr_index(&snap_batch);

        let token_universe: Vec<Address> = (1u32..=24).map(|i| diff_test_addr(0xAA, i)).collect();
        let kinds = [
            PoolKindTag::UniV2,
            PoolKindTag::AeroV2,
            PoolKindTag::UniV3,
            PoolKindTag::AeroCl,
            PoolKindTag::UniV4,
        ];

        let mut seed: u64 = 0x88BA_7C40_5EED_0001;
        let mut next_u64 = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for (batch_idx, batch_len) in [0usize, 1, 5, 16, 17, 28].into_iter().enumerate() {
            let mut records = Vec::with_capacity(batch_len);
            for j in 0..batch_len {
                let pool_num =
                    u32::try_from(batch_idx.saturating_mul(10).saturating_add(j) % 35).unwrap_or(0);
                let pool_addr = diff_test_addr(0x70, pool_num);
                let kind = kinds
                    .get(usize::try_from(next_u64() % 5).unwrap_or(0))
                    .copied()
                    .unwrap_or(PoolKindTag::UniV2);
                let t0 = token_universe
                    .get(usize::try_from(next_u64() % 24).unwrap_or(0))
                    .copied()
                    .unwrap_or(Address::ZERO);
                let t1 = token_universe
                    .get(usize::try_from(next_u64() % 24).unwrap_or(0))
                    .copied()
                    .unwrap_or(Address::ZERO);
                let tier = if next_u64().is_multiple_of(4) {
                    DiscoveryTrustTier::UnverifiedHeuristic
                } else {
                    DiscoveryTrustTier::RegistryVerified
                };
                let valid_params = !next_u64().is_multiple_of(5);
                let params = DiscoveredPoolParams {
                    fee_ppm: valid_params.then_some(3_000),
                    tick_spacing: valid_params.then_some(60),
                    is_stable: valid_params.then_some(j.is_multiple_of(2)),
                    token0_decimals: valid_params.then_some(6),
                    token1_decimals: valid_params.then_some(18),
                    ..DiscoveredPoolParams::default()
                };
                records.push(diff_test_amm_record(pool_addr, kind, t0, t1, tier, params));
            }

            let refs: Vec<(&DiscoveredEntityRecord, Option<PoolVenueMeta>)> =
                records.iter().map(|r| (r, None)).collect();
            let batch_ids = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
                &mut snap_batch,
                &refs,
                InitialLiquidity::NonZero,
                &mut addr_index,
            )
            .expect("batch admit");

            let mut seq_ids = Vec::new();
            for rec in &records {
                if let Some(pid) = PoolSnapshotMutator::admit_discovered_amm_pool(
                    &mut snap_seq,
                    rec,
                    None,
                    InitialLiquidity::NonZero,
                )
                .expect("sequential admit")
                {
                    seq_ids.push(pid);
                }
            }

            assert_eq!(batch_ids, seq_ids, "batch {batch_idx}: PoolIds diverged");
            assert_eq!(
                snap_batch.tokens, snap_seq.tokens,
                "batch {batch_idx}: tokens diverged"
            );
            assert_eq!(
                snap_batch.csr, snap_seq.csr,
                "batch {batch_idx}: CSR diverged"
            );
            assert_eq!(
                snap_batch.bitmaps,
                PoolBitmaps::from_csr(&snap_seq.csr),
                "batch {batch_idx}: bitmaps diverged"
            );
            assert_eq!(
                addr_index,
                build_pool_addr_index(&snap_seq),
                "batch {batch_idx}: pool_addr_index diverged"
            );
            snap_batch.validate_invariants().expect("batch invariants");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity matrix across AeroV2/UniV3/UniV2, bad decimals, duplicate tokens, and large-batch spill"
    )]
    fn has_resolved_admissible_amm_pool_matches_naive_oracle_across_edge_cases() {
        use hpm_exex_core::{DiscoveredEntityKind, DiscoveryTrustTier};
        use hpm_pool_state::B256Bytes;

        let naive_has_resolved =
            |snapshot: &PoolSnapshot,
             records: &[(B256, DiscoveredEntityRecord)],
             pool_addr_index: &HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>|
             -> bool {
                records.iter().any(|(_, record)| {
                    let DiscoveredEntityKind::AmmPool {
                        address,
                        pool_kind_tag,
                        tokens,
                        ..
                    } = &record.entity
                    else {
                        return false;
                    };
                    let Some(kind) = pool_kind_from_u8(*pool_kind_tag) else {
                        return false;
                    };
                    if !is_supported_amm_admission_kind(kind) || tokens.len() < 2 {
                        return false;
                    }
                    let (Some(&tok0), Some(&tok1)) = (tokens.first(), tokens.get(1)) else {
                        return false;
                    };
                    if tok0 == tok1
                        || pool_addr_index.contains_key(address)
                        || !has_admissible_kind_params(kind, &record.pool_params)
                    {
                        return false;
                    }
                    resolve_admissible_pool_params(
                        snapshot,
                        None,
                        kind,
                        tok0,
                        tok1,
                        &record.pool_params,
                    )
                    .is_some()
                })
            };

        let make_rec =
            |id: u32, kind: PoolKindTag, t0: Address, t1: Address, params: DiscoveredPoolParams| {
                let rec = DiscoveredEntityRecord {
                    chain_id: Chain::Base.chain_id().0,
                    block_number: 200,
                    block_hash: B256Bytes([0x11; 32]),
                    tx_hash: B256Bytes([0x22; 32]),
                    codehash: B256Bytes([0x33; 32]),
                    impl_address: None,
                    impl_codehash: None,
                    safety_flags: crate::discovery::SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT
                        | crate::discovery::SAFETY_FLAG_NON_7702,
                    entity: DiscoveredEntityKind::AmmPool {
                        address: AddressBytes::from(diff_test_addr(0x50, id)),
                        pool_kind_tag: crate::discovery::pool_kind_to_u8(kind),
                        singleton_pool_id: None,
                        tokens: vec![AddressBytes::from(t0), AddressBytes::from(t1)],
                        wire_abi: 0,
                        trust_tier: DiscoveryTrustTier::RegistryVerified,
                    },
                    pool_params: params,
                };
                (B256::from(U256::from(id)), rec)
            };

        let tok_good = diff_test_addr(0x10, 1);
        let tok_bad_dec = diff_test_addr(0x10, 2);
        let tok_dup = diff_test_addr(0x10, 3);
        let tok_unseen = diff_test_addr(0x10, 999);
        let make_tok = |addr: Address, decimals: u8| TokenMeta {
            address: AddressBytes::from(addr),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: if addr.is_zero() {
                CustodyKind::Native
            } else {
                CustodyKind::FungibleErc20
            },
            base_price_hint_e18: 0,
        };
        let snap = PoolSnapshot::new(
            base_empty_snapshot().header,
            vec![
                make_tok(tok_good, 18),
                make_tok(tok_bad_dec, 40),
                make_tok(Address::ZERO, 40),
                make_tok(tok_dup, 40),
                make_tok(tok_dup, 18),
            ],
            PoolGraphCsr::default(),
            PoolBitmaps::default(),
        );
        let empty_idx: HashMap<AddressBytes, (PoolKindTag, u32, PoolId)> = HashMap::new();

        // 1. AeroV2 with existing bad-decimals token (>36) and valid params MUST return false.
        let aero_bad = vec![make_rec(
            1,
            PoolKindTag::AeroV2,
            tok_good,
            tok_bad_dec,
            DiscoveredPoolParams {
                fee_ppm: Some(200),
                is_stable: Some(true),
                token0_decimals: Some(18),
                token1_decimals: Some(18),
                ..DiscoveredPoolParams::default()
            },
        )];
        assert_eq!(
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(&snap, &aero_bad, &empty_idx),
            naive_has_resolved(&snap, &aero_bad, &empty_idx)
        );
        assert!(!PoolSnapshotMutator::has_resolved_admissible_amm_pool(
            &snap, &aero_bad, &empty_idx
        ));

        // 2. AeroV2 with zero-address token overridden by snapshot bad decimals (>36) MUST return false.
        let aero_zero_bad = vec![make_rec(
            2,
            PoolKindTag::AeroV2,
            Address::ZERO,
            tok_good,
            DiscoveredPoolParams {
                fee_ppm: Some(200),
                is_stable: Some(false),
                token0_decimals: Some(18),
                token1_decimals: Some(18),
                ..DiscoveredPoolParams::default()
            },
        )];
        assert_eq!(
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(
                &snap,
                &aero_zero_bad,
                &empty_idx
            ),
            naive_has_resolved(&snap, &aero_zero_bad, &empty_idx)
        );

        // 3. AeroV2 with duplicate token (first=40, second=18) MUST respect first-match (false).
        let aero_dup = vec![make_rec(
            3,
            PoolKindTag::AeroV2,
            tok_dup,
            tok_good,
            DiscoveredPoolParams {
                fee_ppm: Some(200),
                is_stable: Some(true),
                token0_decimals: Some(18),
                token1_decimals: Some(18),
                ..DiscoveredPoolParams::default()
            },
        )];
        assert_eq!(
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(&snap, &aero_dup, &empty_idx),
            naive_has_resolved(&snap, &aero_dup, &empty_idx)
        );
        assert!(!PoolSnapshotMutator::has_resolved_admissible_amm_pool(
            &snap, &aero_dup, &empty_idx
        ));

        // 4. UniV3 with bad-decimals existing token + valid params returns true (matches naive).
        let v3_good = vec![make_rec(
            4,
            PoolKindTag::UniV3,
            tok_bad_dec,
            tok_unseen,
            DiscoveredPoolParams {
                fee_ppm: Some(500),
                tick_spacing: Some(10),
                token0_decimals: Some(18),
                token1_decimals: Some(6),
                ..DiscoveredPoolParams::default()
            },
        )];
        assert_eq!(
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(&snap, &v3_good, &empty_idx),
            naive_has_resolved(&snap, &v3_good, &empty_idx)
        );
        assert!(PoolSnapshotMutator::has_resolved_admissible_amm_pool(
            &snap, &v3_good, &empty_idx
        ));

        // 5. Large batch (>32 distinct tokens) spilling needed_small -> needed_large matches naive.
        let mut large_batch: Vec<(B256, DiscoveredEntityRecord)> = (0..64u32)
            .map(|i| {
                make_rec(
                    100 + i,
                    PoolKindTag::UniV3,
                    diff_test_addr(0x60, i * 2),
                    diff_test_addr(0x60, i * 2 + 1),
                    DiscoveredPoolParams {
                        fee_ppm: Some(3000),
                        tick_spacing: Some(60),
                        ..DiscoveredPoolParams::default()
                    },
                )
            })
            .collect();
        assert_eq!(
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(&snap, &large_batch, &empty_idx),
            naive_has_resolved(&snap, &large_batch, &empty_idx)
        );
        large_batch.push(make_rec(
            200,
            PoolKindTag::UniV2,
            tok_good,
            Address::ZERO,
            DiscoveredPoolParams {
                fee_ppm: Some(3000),
                ..DiscoveredPoolParams::default()
            },
        ));
        assert_eq!(
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(&snap, &large_batch, &empty_idx),
            naive_has_resolved(&snap, &large_batch, &empty_idx)
        );
        assert!(PoolSnapshotMutator::has_resolved_admissible_amm_pool(
            &snap,
            &large_batch,
            &empty_idx
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "bit-for-bit reference parity sweep across POW10, MAX_DEPOSIT calldata, UniV4 slots, and all 8 limb-direct decoders"
    )]
    fn limb_direct_decoders_pow10_and_univ4_slots_match_reference_bit_for_bit() {
        use hpm_protocols::math::univ4::pool_liquidity_slot as ref_univ4_liquidity_slot;

        // 1. POW10_U256 table and binary-search inverse across all 0..=37.
        let mut expected = U256::from(1u64);
        for d in 0..=MAX_SUPPORTED_TOKEN_DECIMALS {
            assert_eq!(pow10_u256(d), Some(expected));
            assert_eq!(decimals_from_pow10(expected), Some(d));
            if d > 0 {
                assert_eq!(decimals_from_pow10(expected - U256::from(1u64)), None);
            }
            expected = expected.wrapping_mul(U256::from(10u64));
        }
        assert_eq!(pow10_u256(MAX_SUPPORTED_TOKEN_DECIMALS + 1), None);
        assert_eq!(decimals_from_pow10(U256::ZERO), None);
        assert_eq!(decimals_from_pow10(U256::MAX), None);

        // 2. MAX_DEPOSIT_PROBE_CALLDATA matches alloy abi_encode bit-for-bit.
        assert_eq!(
            MAX_DEPOSIT_PROBE_CALLDATA.as_slice(),
            view_sol::maxDepositCall {
                receiver: ERC4626_PROBE_RECEIVER
            }
            .abi_encode()
            .as_slice()
        );

        // 3. UniV4PoolSlots::derive matches ref_univ4_liquidity_slot bit-for-bit.
        for i in 0..16u64 {
            let pid = B256::from(U256::from(i).wrapping_mul(U256::from(0x9e37_79b9_7f4a_7c15u64)));
            let derived = UniV4PoolSlots::derive(pid);
            assert_eq!(
                derived.liquidity,
                U256::from_be_bytes(ref_univ4_liquidity_slot(pid).0)
            );
        }

        // 4. Exhaustive pseudo-random bit-pattern parity across all limb-direct slot decoders.
        let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let ref_low_u128 = |w: U256| -> u128 {
            let bytes = w.to_be_bytes::<32>();
            let mut low = [0u8; 16];
            low.copy_from_slice(&bytes[16..32]);
            u128::from_be_bytes(low)
        };
        let sqrt_mask = U256::from(1u64)
            .wrapping_shl(160)
            .wrapping_sub(U256::from(1u64));
        let mask_112 = (1u128 << 112).wrapping_sub(1);

        for _ in 0..256 {
            let w0 = U256::from_limbs([next_u64(), next_u64(), next_u64(), next_u64()]);
            let w1 = U256::from_limbs([next_u64(), next_u64(), next_u64(), next_u64()]);
            let w2 = U256::from_limbs([next_u64(), next_u64(), next_u64(), next_u64()]);

            let v2 = decode_univ2_slot8(w0);
            assert_eq!(v2.reserve0, ref_low_u128(w0) & mask_112);
            assert_eq!(v2.reserve1, ref_low_u128(w0.wrapping_shr(112)) & mask_112);
            assert_eq!(
                v2.block_timestamp_last,
                u32::try_from(ref_low_u128(w0.wrapping_shr(224)) & u128::from(u32::MAX))
                    .unwrap_or(0)
            );

            let s3 = decode_univ3_slot0(w0);
            assert_eq!(s3.sqrt_price_x96, w0 & sqrt_mask);
            assert_eq!(
                s3.tick,
                decode_int24(
                    u32::try_from(ref_low_u128(w0.wrapping_shr(160)) & 0x00FF_FFFF).unwrap_or(0)
                )
            );
            assert_eq!(
                s3.observation_index,
                u16::try_from(ref_low_u128(w0.wrapping_shr(184)) & 0xFFFF).unwrap_or(0)
            );
            assert_eq!(
                s3.observation_cardinality,
                u16::try_from(ref_low_u128(w0.wrapping_shr(200)) & 0xFFFF).unwrap_or(0)
            );
            assert_eq!(
                s3.observation_cardinality_next,
                u16::try_from(ref_low_u128(w0.wrapping_shr(216)) & 0xFFFF).unwrap_or(0)
            );
            assert_eq!(
                s3.fee_protocol,
                u8::try_from(ref_low_u128(w0.wrapping_shr(232)) & 0xFF).unwrap_or(0)
            );
            assert_eq!(
                s3.unlocked,
                (ref_low_u128(w0.wrapping_shr(240)) & 0xFF) != 0
            );

            let ss = decode_slipstream_slot0(w0);
            assert_eq!(ss.sqrt_price_x96, s3.sqrt_price_x96);
            assert_eq!(ss.tick, s3.tick);
            assert_eq!(ss.observation_index, s3.observation_index);
            assert_eq!(ss.observation_cardinality, s3.observation_cardinality);
            assert_eq!(
                ss.observation_cardinality_next,
                s3.observation_cardinality_next
            );
            assert_eq!(ss.fee_protocol, 0);
            assert_eq!(
                ss.unlocked,
                (ref_low_u128(w0.wrapping_shr(232)) & 0xFF) != 0
            );

            let v4 = decode_univ4_slot0(w0);
            assert_eq!(v4.sqrt_price_x96, s3.sqrt_price_x96);
            assert_eq!(v4.tick, s3.tick);
            assert_eq!(
                v4.protocol_fee,
                u32::try_from(ref_low_u128(w0.wrapping_shr(184)) & 0x00FF_FFFF).unwrap_or(0)
            );
            assert_eq!(
                v4.lp_fee,
                u32::try_from(ref_low_u128(w0.wrapping_shr(208)) & 0x00FF_FFFF).unwrap_or(0)
            );

            let tk = decode_clmm_tick_words(w0, w1);
            assert_eq!(tk.liquidity_gross, ref_low_u128(w0));
            assert_eq!(
                tk.liquidity_net,
                i128::from_be_bytes(ref_low_u128(w0.wrapping_shr(128)).to_be_bytes())
            );
            assert_eq!(
                tk.initialized,
                (ref_low_u128(w1.wrapping_shr(248)) & 0xFF) != 0
            );

            assert_eq!(
                decode_lb_active_id(w0),
                u32::try_from(ref_low_u128(w0.wrapping_shr(232)) & 0x00FF_FFFF).unwrap_or(0)
            );
            assert_eq!(
                decode_lb_bin_reserves(w0),
                (ref_low_u128(w0), ref_low_u128(w0.wrapping_shr(128)))
            );
            let bv3 = decode_balancer_v3_packed_balance(w0);
            assert_eq!(bv3.raw_balance, ref_low_u128(w0));
            assert_eq!(bv3.scaled_balance, ref_low_u128(w0.wrapping_shr(128)));
            let mm = decode_morpho_blue_market(w0, w1, w2);
            assert_eq!(mm.total_supply_assets, ref_low_u128(w0));
            assert_eq!(mm.total_supply_shares, ref_low_u128(w0.wrapping_shr(128)));
            assert_eq!(mm.total_borrow_assets, ref_low_u128(w1));
            assert_eq!(mm.total_borrow_shares, ref_low_u128(w1.wrapping_shr(128)));
            assert_eq!(mm.last_update, ref_low_u128(w2));
            assert_eq!(mm.fee, ref_low_u128(w2.wrapping_shr(128)));
        }
    }
}
