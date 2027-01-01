//! Universal Exchange, Bridge & Protocol Discovery Engine with Anti-Honeypot Quarantine
//! (`SPEC-15 §3.1`, `ADR-030`).
//!
//! Covers all **29 HPM AMM wire ABIs (`14` `PoolKindTag` partitions)** plus dynamic child-factory
//! expansion (`FactoryRegistry.Approve`, Curve `AddressProviderNG.AddressModified`) and Tier-2
//! unknown `CREATE`/`CREATE2` bytecode fingerprinting (`SelectorFingerprint(u128)`).
//!
//! Enforces strict fail-closed safety invariants:
//! - **`E3033` (`SELFDESTRUCT` scan):** Every newly discovered contract AND its resolved
//!   proxy/clone implementation MUST pass [`scan_evm_bytecode_for_selfdestruct`].
//! - **`E3034` (EIP-7702 guard):** Rejects any 23-byte `0xef0100` EOA designator masquerading as
//!   a pool or vault contract.
//! - **`HOOK_SAFE` gating:** Uniswap v4 / `PancakeSwap` Infinity pools with unknown non-zero hooks
//!   receive [`HookPolicy::Denied`] (`SAFETY_FLAG_HOOK_SAFE` cleared, excluded from
//!   `PoolBitmaps::hook_safe_pools`).
//! - **Anti-Honeypot Quarantine (`W9250`):** Unknown Tier-2 heuristic discoveries enter
//!   [`DiscoveryTrustTier::UnverifiedHeuristic`] and are **NEVER** admitted to
//!   `PoolBitmaps::active_pools` without explicit pin/allowlist!

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, keccak256};
use alloy_sol_types::{SolCall, SolEvent, sol};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_exex_core::{
    AccountDiff, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader, CommittedReceiptLog,
    DiscoveredEntityEvent, DiscoveredEntityKind, DiscoveryTrustTier, ProtocolRiskKind,
    ProtocolRiskSignal, RiskSeverity,
};
use hpm_indexer::ComposedDiscoveryVenue;
use hpm_pool_state::{
    AddressBytes, B256Bytes, HookPolicy, PoolFlags, PoolKindTag, PoolVenueMeta, UniV4PoolKey,
};
use hpm_protocols::abi::{
    pendle as pendle_abi, solidly_cl as solidly_cl_abi, solidly_v2 as solidly_v2_abi,
    tier2 as tier2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi,
};
use hpm_protocols::amm_registry::{
    AMM_VENUES, AmmVenueDescriptor, DiscoveryAdapterKind, SINGLETON_GROUP_NONE,
    gas_profile_for_wire_abi,
};
use hpm_protocols::math::univ4::{
    AllowlistedHookEntry, HookBytecodeStatus, classify_hook_policy, compute_pool_id,
};
use hpm_registry::{
    ContractRegistry, extract_eip1167_clone_target, extract_eip7702_delegate,
    scan_evm_bytecode_for_selfdestruct,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, Evm2ReplaySession, SimStateRead, SimulationBlockMode,
};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use smallvec::SmallVec;

use crate::error::{ExExIndexerError, ExExIndexerWarning};
use crate::extract::{
    BlockExtractionResult, Channel1LogKind, CreatedContractSignal, factory_registry_approve_topic,
};

/// Maximum number of unknown Tier-2 `CREATE`/`CREATE2` contracts probed per block (`SPEC-15 §3.1`).
pub const MAX_UNKNOWN_PROBES_PER_BLOCK: usize = 16;

/// Bounded gas limit for Tier-2 local-MDBX `STATICCALL` selector probes (`SPEC-15 §3.1`).
pub const TIER2_PROBE_GAS_LIMIT: u64 = 200_000;

/// Safety flag bit 0: contract and resolved implementation passed `E3033` `SELFDESTRUCT` scan.
pub const SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT: u8 = 1 << 0;

/// Safety flag bit 1: pool is hookless or uses an allowlisted deterministic hook (`HOOK_SAFE`).
pub const SAFETY_FLAG_HOOK_SAFE: u8 = 1 << 1;

/// Safety flag bit 2: contract bytecode is NOT an EIP-7702 delegated EOA (`E3034`).
pub const SAFETY_FLAG_NON_7702: u8 = 1 << 2;

/// Combined clean non-hook-restricted safety bitmask.
pub const SAFETY_FLAGS_ALL_CLEAN: u8 =
    SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT | SAFETY_FLAG_HOOK_SAFE | SAFETY_FLAG_NON_7702;

/// Domain separator for deterministic 32-byte discovered entity keys.
const ENTITY_KEY_DOMAIN: &[u8] = b"hpm.exex.entity_key.v1";

#[expect(
    clippy::struct_field_names,
    reason = "Solidity ABI event field names match canonical on-chain contract event signatures verbatim"
)]
mod disc_sol {
    use super::sol;

    sol! {
        // Dynamic child-factory approval (Solidly / Aero.xyz FactoryRegistry)
        event Approve(address indexed poolFactory, address indexed votingRewardsFactory, address indexed gaugeFactory);
        // Curve AddressProviderNG dynamic registry update
        event AddressModified(uint256 indexed id, address newAddress, uint256 version);
        // Algebra pool creation
        event Pool(address indexed token0, address indexed token1, address pool);
        // Balancer V2/V3 & CoW AMM pool creation
        event PoolRegistered(bytes32 indexed poolId, address indexed poolAddress, uint8 specialization);
        event PoolInitialized(address indexed pool);
        event LOG_NEW_POOL(address indexed caller, address indexed pool);
        // Trader Joe / LFJ Liquidity Book v2.1/v2.2
        event LBPairCreated(address indexed tokenX, address indexed tokenY, uint256 indexed binStep, address LBPair, uint256 pid);
        // Curve MetaPool
        event MetaPoolDeployed(address coin, address base_pool, uint256 A, uint256 fee, address deployer);

        // Tier-2 local-MDBX bounded STATICCALL view probes
        function token0() external view returns (address);
        function token1() external view returns (address);
        function asset() external view returns (address);
    }
}

/// Static bytecode function-selector bitmask extracted in a single opcode scan (`SPEC-15 §3.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SelectorFingerprint(pub u128);

impl SelectorFingerprint {
    // Constant-product pair selectors
    /// `getReserves()` (`0x0902f1ac`)
    pub const BIT_GET_RESERVES: u128 = 1 << 0;
    /// `token0()` (`0x0dfe1681`)
    pub const BIT_TOKEN0: u128 = 1 << 1;
    /// `token1()` (`0xd21220a7`)
    pub const BIT_TOKEN1: u128 = 1 << 2;
    /// `swap(uint256,uint256,address,bytes)` (`0x022c0d9f`)
    pub const BIT_V2_SWAP: u128 = 1 << 3;
    /// `stable()` (`0x22be3de1`)
    pub const BIT_SOLIDLY_STABLE: u128 = 1 << 4;

    // CLMM pool selectors
    /// `slot0()` (`0x3850c7bd`)
    pub const BIT_SLOT0: u128 = 1 << 5;
    /// `liquidity()` (`0x1a686502`)
    pub const BIT_LIQUIDITY: u128 = 1 << 6;
    /// `tickSpacing()` (`0xd0c93a7c`)
    pub const BIT_TICK_SPACING: u128 = 1 << 7;
    /// `ticks(int24)` (`0xf30dba93`)
    pub const BIT_TICKS: u128 = 1 << 8;
    /// `tickBitmap(int16)` (`0x5339c296`)
    pub const BIT_TICK_BITMAP: u128 = 1 << 9;

    // ERC-4626 vault selectors
    /// `asset()` (`0x38d52e0f`)
    pub const BIT_ASSET: u128 = 1 << 10;
    /// `totalAssets()` (`0x01e1d114`)
    pub const BIT_TOTAL_ASSETS: u128 = 1 << 11;
    /// `convertToAssets(uint256)` (`0x07a2d13a`)
    pub const BIT_CONVERT_TO_ASSETS: u128 = 1 << 12;
    /// `previewDeposit(uint256)` (`0xef8b30f7`)
    pub const BIT_PREVIEW_DEPOSIT: u128 = 1 << 13;
    /// `previewRedeem(uint256)` (`0x4cdad506`)
    pub const BIT_PREVIEW_REDEEM: u128 = 1 << 14;

    // Curve-compatible selectors
    /// `coins(uint256)` (`0xc6610657`)
    pub const BIT_CURVE_COINS: u128 = 1 << 15;
    /// `balances(uint256)` (`0x4903b0d1`)
    pub const BIT_CURVE_BALANCES: u128 = 1 << 16;
    /// `A()` (`0xf446c1d0`)
    pub const BIT_CURVE_A: u128 = 1 << 17;

    // Discrete-bin (Liquidity Book) selectors
    /// `getActiveId()` (`0x7b4c9b2e` / LB v2.1 `0x052882f9`)
    pub const BIT_LB_ACTIVE_ID: u128 = 1 << 18;
    /// `getBinStep()` (`0x3f4384e0`)
    pub const BIT_LB_BIN_STEP: u128 = 1 << 19;
    /// `getBin(uint24)` (`0x0b79d6c0`)
    pub const BIT_LB_GET_BIN: u128 = 1 << 20;

    /// Returns `true` iff every bit in `mask` is set in this fingerprint.
    #[must_use]
    pub const fn contains(self, mask: u128) -> bool {
        (self.0 & mask) == mask
    }

    /// Classifies an unknown contract's static selector fingerprint into its heuristic
    /// `(PoolKindTag, SwapWireAbi)` pair, or `None` if it does not match a known AMM/vault family.
    #[must_use]
    pub const fn classify_heuristic_pool_kind(self) -> Option<(PoolKindTag, SwapWireAbi)> {
        let clmm_mask: u128 = Self::BIT_SLOT0 | Self::BIT_LIQUIDITY | Self::BIT_TICK_SPACING;
        let v2_mask: u128 = Self::BIT_GET_RESERVES | Self::BIT_TOKEN0 | Self::BIT_TOKEN1;
        let erc4626_mask: u128 =
            Self::BIT_ASSET | Self::BIT_TOTAL_ASSETS | Self::BIT_CONVERT_TO_ASSETS;
        let curve_mask: u128 = Self::BIT_CURVE_COINS | Self::BIT_CURVE_BALANCES | Self::BIT_CURVE_A;
        let lb_mask: u128 = Self::BIT_LB_ACTIVE_ID | Self::BIT_LB_BIN_STEP | Self::BIT_LB_GET_BIN;

        if self.contains(clmm_mask) {
            return Some((PoolKindTag::UniV3, SwapWireAbi::UniV3Router02));
        }
        if self.contains(v2_mask) {
            if self.contains(Self::BIT_SOLIDLY_STABLE) {
                return Some((PoolKindTag::AeroV2, SwapWireAbi::SolidlyV2));
            }
            return Some((PoolKindTag::UniV2, SwapWireAbi::UniV2));
        }
        if self.contains(erc4626_mask) {
            return Some((PoolKindTag::Erc4626, SwapWireAbi::Erc4626Vault));
        }
        if self.contains(curve_mask) {
            return Some((PoolKindTag::CurveNg, SwapWireAbi::CurveNgReceiver));
        }
        if self.contains(lb_mask) {
            return Some((PoolKindTag::DiscreteBin, SwapWireAbi::LiquidityBook));
        }
        None
    }
}

const SWAR_ONES_64: u64 = 0x0101_0101_0101_0101;
const SWAR_HIGHS_64: u64 = 0x8080_8080_8080_8080;
const SWAR_PUSH4_BYTES_64: u64 = 0x6363_6363_6363_6363;

/// Collision-free multiplicative hash multiplier mapping all 22 known 4-byte selectors into 32
/// slots via `(sel.wrapping_mul(SELECTOR_HASH_MAGIC) >> 27)`.
const SELECTOR_HASH_MAGIC: u32 = 0xE55D_32B1;

/// 32-slot direct-mapped `(selector_u32_be, fingerprint_bit_u32)` LUT (256 bytes, L1-resident).
const SELECTOR_LUT: [(u32, u32); 32] = [
    (0xF30D_BA93, 0x0000_0100), // 0:  ticks(int24)
    (0xD212_20A7, 0x0000_0004), // 1:  token1()
    (0x38D5_2E0F, 0x0000_0400), // 2:  asset()
    (0x0000_0000, 0x0000_0000), // 3
    (0x1A68_6502, 0x0000_0040), // 4:  liquidity()
    (0xF446_C1D0, 0x0002_0000), // 5:  A()
    (0x0000_0000, 0x0000_0000), // 6
    (0xC661_0657, 0x0000_8000), // 7:  coins(uint256)
    (0x01E1_D114, 0x0000_0800), // 8:  totalAssets()
    (0x022C_0D9F, 0x0000_0008), // 9:  swap(uint256,uint256,address,bytes)
    (0x3850_C7BD, 0x0000_0020), // 10: slot0()
    (0x0000_0000, 0x0000_0000), // 11
    (0x4903_B0D1, 0x0001_0000), // 12: balances(uint256)
    (0x0000_0000, 0x0000_0000), // 13
    (0x0902_F1AC, 0x0000_0001), // 14: getReserves()
    (0x0B79_D6C0, 0x0010_0000), // 15: getBin(uint24)
    (0x0000_0000, 0x0000_0000), // 16
    (0xEF8B_30F7, 0x0000_2000), // 17: previewDeposit(uint256)
    (0x3F43_84E0, 0x0008_0000), // 18: getBinStep()
    (0x0000_0000, 0x0000_0000), // 19
    (0x4CDA_D506, 0x0000_4000), // 20: previewRedeem(uint256)
    (0x0000_0000, 0x0000_0000), // 21
    (0x5339_C296, 0x0000_0200), // 22: tickBitmap(int16)
    (0x7B4C_9B2E, 0x0004_0000), // 23: getActiveId() (LB v2.2)
    (0x0000_0000, 0x0000_0000), // 24
    (0x0528_82F9, 0x0004_0000), // 25: getActiveId() (LB v2.1)
    (0xD0C9_3A7C, 0x0000_0080), // 26: tickSpacing()
    (0x0DFE_1681, 0x0000_0002), // 27: token0()
    (0x0000_0000, 0x0000_0000), // 28
    (0x22BE_3DE1, 0x0000_0010), // 29: stable()
    (0x0000_0000, 0x0000_0000), // 30
    (0x07A2_D13A, 0x0000_1000), // 31: convertToAssets(uint256)
];

/// Returns a bitmask with bit `8 * i + 7` set iff `arr[i] == 0x63` (`PUSH4`).
#[inline]
const fn push4_mask_8(arr: [u8; 8]) -> u64 {
    let x = u64::from_le_bytes(arr) ^ SWAR_PUSH4_BYTES_64;
    x.wrapping_sub(SWAR_ONES_64) & !x & SWAR_HIGHS_64
}

#[inline]
fn evm_opcode_step(opcode: u8) -> usize {
    if (0x60..=0x7F).contains(&opcode) {
        usize::from(opcode.wrapping_sub(0x60)).saturating_add(2)
    } else {
        1
    }
}

#[inline]
fn selector_to_bit_u32(sel: u32) -> u32 {
    let idx = usize::try_from(sel.wrapping_mul(SELECTOR_HASH_MAGIC) >> 27).unwrap_or(0);
    match SELECTOR_LUT.get(idx) {
        Some(&(key, mask)) if key == sel => mask,
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoundaryVerdict {
    Real,
    Immediate,
    Ambiguous,
}

/// Checks in O(1) time whether `pos` is a genuine EVM opcode boundary (not an interior byte of an
/// earlier `PUSH1..PUSH32` immediate).
///
/// Tracks all 33 possible incoming opcode-boundary phases across a local backward window (`128`
/// bytes) in a single `u64` reachability bitset: because max instruction length is 33 bytes
/// (`PUSH32`), the true opcode stream from `pc = 0` must land inside `[start..start + 33)`.
/// Returns [`BoundaryVerdict::Ambiguous`] only on adversarial periodic PUSH streams that never
/// synchronize within the local window, causing the caller to switch once to a single O(N) exact
/// forward pass (eliminating any quadratic `DoS` vector).
fn check_local_opcode_boundary(bytecode: &[u8], pos: usize) -> BoundaryVerdict {
    const LOCAL_WINDOW: usize = 128;

    let start = pos.saturating_sub(LOCAL_WINDOW);
    if start == 0 {
        let mut pc = 0usize;
        while pc < pos {
            let Some(&op) = bytecode.get(pc) else {
                return BoundaryVerdict::Immediate;
            };
            pc = pc.saturating_add(evm_opcode_step(op));
        }
        return if pc == pos {
            BoundaryVerdict::Real
        } else {
            BoundaryVerdict::Immediate
        };
    }

    // All 33 candidate phases `start..start + 33` are initially active (`bits 0..=32`).
    let mut reach: u64 = (1_u64 << 33) - 1;
    let mut i = start;
    while i < pos {
        if reach.is_power_of_two() {
            // All 33 incoming phases have converged onto a single exact opcode boundary.
            let mut pc = i.saturating_add(usize::try_from(reach.trailing_zeros()).unwrap_or(0));
            while pc < pos {
                let Some(&op) = bytecode.get(pc) else {
                    return BoundaryVerdict::Immediate;
                };
                pc = pc.saturating_add(evm_opcode_step(op));
            }
            return if pc == pos {
                BoundaryVerdict::Real
            } else {
                BoundaryVerdict::Immediate
            };
        }
        if (reach & 1) != 0 {
            let Some(&op) = bytecode.get(i) else {
                return BoundaryVerdict::Immediate;
            };
            let step = u32::try_from(evm_opcode_step(op)).unwrap_or(1);
            reach |= 1_u64.wrapping_shl(step);
        }
        reach >>= 1;
        i = i.saturating_add(1);
    }

    if (reach & 1) == 0 {
        BoundaryVerdict::Immediate
    } else if reach == 1 {
        BoundaryVerdict::Real
    } else {
        BoundaryVerdict::Ambiguous
    }
}

/// Exact single-pass linear fallback used for tiny bytecodes (< 64 bytes) or adversarial
/// non-converging periodic PUSH streams (guarantees strict O(N) worst-case runtime).
fn scan_bytecode_selectors_exact(runtime_bytecode: &[u8]) -> SelectorFingerprint {
    let mut bits: u32 = 0;
    let mut pc: usize = 0;
    while let Some(&opcode) = runtime_bytecode.get(pc) {
        if opcode == 0x63 {
            if let Some(sel_slice) =
                runtime_bytecode.get(pc.saturating_add(1)..pc.saturating_add(5))
                && let Ok(sel) = <[u8; 4]>::try_from(sel_slice)
            {
                bits |= selector_to_bit_u32(u32::from_be_bytes(sel));
            }
            pc = pc.saturating_add(5);
            continue;
        }
        pc = pc.saturating_add(evm_opcode_step(opcode));
    }
    SelectorFingerprint(u128::from(bits))
}

#[inline]
fn check_push4_candidate(bytecode: &[u8], pos: usize, bits: &mut u32) -> bool {
    if let Some(sel_slice) = bytecode.get(pos.saturating_add(1)..pos.saturating_add(5))
        && let Ok(sel) = <[u8; 4]>::try_from(sel_slice)
    {
        let bit = selector_to_bit_u32(u32::from_be_bytes(sel));
        if bit != 0 && (*bits & bit) == 0 {
            match check_local_opcode_boundary(bytecode, pos) {
                BoundaryVerdict::Real => *bits |= bit,
                BoundaryVerdict::Immediate => {}
                BoundaryVerdict::Ambiguous => return false,
            }
        }
    }
    true
}

#[inline]
fn scan_push4_mask_8(bytecode: &[u8], base: usize, mut mask: u64, bits: &mut u32) -> bool {
    while mask != 0 {
        let off = usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0);
        if !check_push4_candidate(bytecode, base.saturating_add(off), bits) {
            return false;
        }
        mask &= mask.wrapping_sub(1);
    }
    true
}

/// Scans EVM runtime bytecode and extracts known `PUSH4 <4-byte selector>` dispatch selectors into
/// a [`SelectorFingerprint`].
///
/// Uses a 4× unrolled 8-byte `u64` SWAR scan (32 bytes/iter) for `0x63` (`PUSH4`), a 32-slot
/// collision-free perfect hash LUT to reject non-matching `PUSH4` immediates in O(1), and local
/// 33-phase opcode-boundary convergence to prove exactness with zero `unsafe` and strict O(N)
/// worst-case bounds.
#[must_use]
pub fn scan_bytecode_selectors(runtime_bytecode: &[u8]) -> SelectorFingerprint {
    if runtime_bytecode.len() < 64 {
        return scan_bytecode_selectors_exact(runtime_bytecode);
    }

    let mut bits: u32 = 0;
    // Only bytes with at least 4 trailing selector bytes can form a valid `PUSH4 <sel4>`.
    let scan_end = runtime_bytecode.len().saturating_sub(4);
    let scan_slice = runtime_bytecode.get(..scan_end).unwrap_or_default();

    let (chunks32, rem32) = scan_slice.as_chunks::<32>();
    let mut base = 0usize;
    for blk in chunks32 {
        let (lanes, _) = blk.as_chunks::<8>();
        if let [c0, c1, c2, c3] = lanes {
            let m0 = push4_mask_8(*c0);
            let m1 = push4_mask_8(*c1);
            let m2 = push4_mask_8(*c2);
            let m3 = push4_mask_8(*c3);
            if (m0 | m1 | m2 | m3) != 0
                && ((m0 != 0 && !scan_push4_mask_8(runtime_bytecode, base, m0, &mut bits))
                    || (m1 != 0
                        && !scan_push4_mask_8(
                            runtime_bytecode,
                            base.saturating_add(8),
                            m1,
                            &mut bits,
                        ))
                    || (m2 != 0
                        && !scan_push4_mask_8(
                            runtime_bytecode,
                            base.saturating_add(16),
                            m2,
                            &mut bits,
                        ))
                    || (m3 != 0
                        && !scan_push4_mask_8(
                            runtime_bytecode,
                            base.saturating_add(24),
                            m3,
                            &mut bits,
                        )))
            {
                return scan_bytecode_selectors_exact(runtime_bytecode);
            }
        }
        base = base.saturating_add(32);
    }

    let (chunks8, rem8) = rem32.as_chunks::<8>();
    for chunk in chunks8 {
        let m = push4_mask_8(*chunk);
        if m != 0 && !scan_push4_mask_8(runtime_bytecode, base, m, &mut bits) {
            return scan_bytecode_selectors_exact(runtime_bytecode);
        }
        base = base.saturating_add(8);
    }

    for (i, &b) in rem8.iter().enumerate() {
        if b == 0x63 && !check_push4_candidate(runtime_bytecode, base.saturating_add(i), &mut bits)
        {
            return scan_bytecode_selectors_exact(runtime_bytecode);
        }
    }

    SelectorFingerprint(u128::from(bits))
}

/// Venue-specific pool parameters extracted from Tier-1 creation logs or hydrated from post-block
/// on-chain contract views (`SPEC-15 §3.1 & §4.2`).
///
/// Missing fields stay `None` rather than fabricating default fees, tick spacings, curve kinds, or
/// 18-decimal scales.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredPoolParams {
    /// Swap fee in parts-per-million (`500` = 5 bps, `3_000` = 30 bps), if observed/hydrated.
    pub fee_ppm: Option<u32>,
    /// CLMM tick spacing (`10`, `60`, `200`, ...), if observed/hydrated.
    pub tick_spacing: Option<i32>,
    /// Solidly v2 stable-curve flag (`Some(true)` = Stable, `Some(false)` = Volatile).
    pub is_stable: Option<bool>,
    /// Token 0 ERC-20 decimals (`6` for USDC, `18` for WETH), if hydrated.
    pub token0_decimals: Option<u8>,
    /// Token 1 ERC-20 decimals, if hydrated.
    pub token1_decimals: Option<u8>,
    /// Originating factory contract address (for factory-level fee queries such as Solidly
    /// `getFee(pool, stable)`).
    pub factory_address: Option<AddressBytes>,
}

/// Durable provenance record stored for every discovered entity (`SPEC-15 §5.3`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredEntityRecord {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number where the entity was discovered.
    pub block_number: u64,
    /// Block hash where the entity was discovered.
    pub block_hash: B256Bytes,
    /// Transaction hash that created or registered the entity.
    pub tx_hash: B256Bytes,
    /// Runtime bytecode keccak256 hash of the entity address.
    pub codehash: B256Bytes,
    /// Resolved proxy or EIP-1167 clone implementation address, if applicable.
    pub impl_address: Option<AddressBytes>,
    /// Resolved implementation runtime bytecode hash, if applicable.
    pub impl_codehash: Option<B256Bytes>,
    /// Bit 0: clean no `SELFDESTRUCT` (`E3033`), bit 1: `HOOK_SAFE`, bit 2: non-EIP-7702 (`E3034`).
    pub safety_flags: u8,
    /// Structured entity metadata.
    pub entity: DiscoveredEntityKind,
    /// Venue-specific pool parameters extracted from the creation event or hydrated from state.
    pub pool_params: DiscoveredPoolParams,
}

/// Initial liquidity observation used when computing [`PoolFlags`] for a newly discovered pool.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state initial liquidity flag avoiding bool function parameters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InitialLiquidity {
    /// Pool currently has zero observed liquidity (`PoolFlags::ACTIVE` left unset).
    Empty,
    /// Pool has observed non-zero liquidity (`PoolFlags::ACTIVE` set iff trust & safety pass).
    NonZero,
}

impl DiscoveredEntityRecord {
    /// Returns `true` iff this entity is permitted to enter `PoolBitmaps::active_pools`
    /// (requires verified provenance, zero `SELFDESTRUCT`, and non-EIP-7702 code).
    #[must_use]
    pub const fn is_active_pool_eligible(&self) -> bool {
        let clean = (self.safety_flags & SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT) != 0
            && (self.safety_flags & SAFETY_FLAG_NON_7702) != 0;
        if !clean {
            return false;
        }
        match &self.entity {
            DiscoveredEntityKind::AmmPool { trust_tier, .. } => trust_tier.is_routing_eligible(),
            _ => false,
        }
    }

    /// Derives [`PoolFlags`] for inserting this discovered AMM pool into `PoolSnapshot` v8.
    ///
    /// Enforces:
    /// - `UnverifiedHeuristic` pools NEVER receive `PoolFlags::ACTIVE` or
    ///   `PoolFlags::VERIFIED_CODEHASH` (quarantined from `PoolBitmaps::active_pools`!).
    /// - Pools failing `HOOK_SAFE` (`HookPolicy::Denied` or unknown hook) NEVER receive
    ///   `PoolFlags::HOOK_SAFE` (excluded from `PoolBitmaps::hook_safe_pools`!).
    #[must_use]
    pub const fn to_pool_flags(&self, liquidity: InitialLiquidity) -> PoolFlags {
        let mut bits: u8 = 0;
        let eligible = self.is_active_pool_eligible();
        if eligible {
            bits |= PoolFlags::VERIFIED_CODEHASH;
            if matches!(liquidity, InitialLiquidity::NonZero) {
                bits |= PoolFlags::ACTIVE;
            }
        }
        if (self.safety_flags & SAFETY_FLAG_HOOK_SAFE) != 0 && eligible {
            bits |= PoolFlags::HOOK_SAFE;
        }
        PoolFlags::new(bits)
    }
}

/// Fail-closed rejected contract record (`E3033` `SELFDESTRUCT` or `E3034` EIP-7702).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct RejectedContractRecord {
    /// Rejected contract address.
    pub address: AddressBytes,
    /// Rejected runtime bytecode hash.
    pub codehash: B256Bytes,
    /// Numeric diagnostic code (`3033` or `3034`).
    pub diag_code_u16: u16,
    /// Human-readable rejection reason.
    pub reason: String,
}

/// Registered factory / singleton watch record powering Tier-1 discovery across all 29 wire ABIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct FactoryWatchRecord {
    /// Factory, registry, vault, or singleton manager address.
    pub address: AddressBytes,
    /// Target `PoolKindTag` discriminant.
    pub pool_kind_tag: u8,
    /// Target `SwapWireAbi` discriminant.
    pub wire_abi: u8,
    /// Originating `ProtocolId` discriminant.
    pub protocol_id: u8,
    /// Originating `ProtocolVersion` discriminant.
    pub version: u8,
    /// Singleton vault group (`0` = standalone).
    pub singleton_group: u16,
    /// Trust tier (`ManifestPinned` vs `RegistryVerified`).
    pub trust_tier: DiscoveryTrustTier,
}

impl FactoryWatchRecord {
    /// Converts a static [`AmmVenueDescriptor`] from `hpm-protocols` into a [`FactoryWatchRecord`].
    #[must_use]
    pub const fn from_amm_venue(venue: &AmmVenueDescriptor) -> Self {
        Self {
            address: AddressBytes(venue.factory_or_vault.0.0),
            pool_kind_tag: pool_kind_to_u8(venue.pool_kind),
            wire_abi: venue.wire_abi.as_u8(),
            protocol_id: venue.protocol_id.as_u8(),
            version: venue.version.as_u8(),
            singleton_group: venue.singleton_group,
            trust_tier: if venue.manifest_pinned {
                DiscoveryTrustTier::ManifestPinned
            } else {
                DiscoveryTrustTier::RegistryVerified
            },
        }
    }

    /// Converts a [`ComposedDiscoveryVenue`] from `hpm-indexer` into a [`FactoryWatchRecord`].
    #[must_use]
    pub const fn from_composed_venue(venue: &ComposedDiscoveryVenue) -> Self {
        Self {
            address: AddressBytes(venue.factory_or_vault.0.0),
            pool_kind_tag: pool_kind_to_u8(venue.pool_kind),
            wire_abi: venue.wire_abi.as_u8(),
            protocol_id: venue.protocol_id.as_u8(),
            version: venue.version.as_u8(),
            singleton_group: venue.singleton_group,
            trust_tier: if venue.manifest_pinned {
                DiscoveryTrustTier::ManifestPinned
            } else {
                DiscoveryTrustTier::RegistryVerified
            },
        }
    }

    /// Builds the compact 32-byte [`PoolVenueMeta`] row for pools emitted by this factory.
    #[must_use]
    pub const fn to_pool_venue_meta(&self) -> PoolVenueMeta {
        let protocol_id = match ProtocolId::from_u8(self.protocol_id) {
            Some(id) => id,
            None => ProtocolId::UniswapV2,
        };
        let version = match ProtocolVersion::from_u8(self.version) {
            Some(ver) => ver,
            None => ProtocolVersion::V2,
        };
        let wire_abi = match SwapWireAbi::from_u8(self.wire_abi) {
            Some(abi) => abi,
            None => SwapWireAbi::UniV2,
        };
        let gas = gas_profile_for_wire_abi(wire_abi);
        PoolVenueMeta {
            protocol_id,
            version,
            wire_abi,
            venue_anchor: self.address,
            base_gas_units: gas.base_gas_units,
            per_step_gas_units: gas.per_step_gas_units,
            singleton_group: self.singleton_group,
        }
    }
}

/// Reversible per-block discovery undo record committed atomically inside `exex_discovery_undo`
/// (`SPEC-15 §4.3.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveryBlockUndo {
    /// Block number this undo record reverses.
    pub block_number: u64,
    /// Entity keys newly inserted during this block (removed on unwind).
    pub inserted_entity_keys: Vec<B256Bytes>,
    /// Prior entity records overwritten during this block (`(entity_key, old_record)`).
    pub overwritten_entities: Vec<(B256Bytes, DiscoveredEntityRecord)>,
    /// Dynamic child factories newly registered during this block (removed on unwind).
    pub inserted_factories: Vec<AddressBytes>,
    /// Addresses newly inserted into `rejected_contracts` during this block (removed on unwind).
    pub inserted_rejections: Vec<AddressBytes>,
    /// Proxy implementation bindings overwritten during this block:
    /// `(proxy, prev_binding: Option<(impl_addr, impl_codehash)>)`.
    pub overwritten_proxy_bindings: Vec<(AddressBytes, Option<(AddressBytes, B256Bytes)>)>,
}

/// Output of one block's discovery pass.
#[derive(Clone, Debug, Default)]
pub struct DiscoveryBlockOutcome {
    /// Newly discovered entities to publish on IPC `lane_id = 1`.
    pub events: Vec<DiscoveredEntityEvent>,
    /// Newly discovered full provenance records (including AMM pools for `PoolSnapshot` admission).
    pub records: Vec<(B256, DiscoveredEntityRecord)>,
    /// High-priority `lane_id = 0` security signals (`E3033` `SELFDESTRUCT`, `E3034` EIP-7702).
    pub risk_signals: Vec<ProtocolRiskSignal>,
    /// Non-blocking discovery warnings (`W9250` heuristic quarantine).
    pub warnings: Vec<ExExIndexerWarning>,
    /// Exact undo record for `exex_discovery_undo`.
    pub undo: DiscoveryBlockUndo,
}

/// Bounded capacity of the `(has_selfdestruct, SelectorFingerprint)` memoization cache keyed by
/// effective bytecode keccak256 hash.
const CODE_ANALYSIS_CACHE_CAPACITY: usize = 16_384;

/// Child count per beacon at which [`UniversalDiscoveryEngine`] promotes an O(1) spillover
/// `HashSet<Address>` alongside the insertion-ordered [`SmallVec`] in `beacon_reverse_index`.
const BEACON_CHILDREN_SET_PROMOTION_THRESHOLD: usize = 16;

/// Work threshold (`lookups * account_diffs.len()`) at which [`AccountCodehashIndex`] builds a
/// `HashMap<Address, B256>` inside [`UniversalDiscoveryEngine::process_block`].
const ACCOUNT_CODEHASH_INDEX_WORK_THRESHOLD: usize = 16_384;

/// Serializable full-state snapshot of [`UniversalDiscoveryEngine`] (`D1-05`).
///
/// Persisted atomically alongside the `redb` WAL checkpoint so dynamic factories, discovered
/// entities, rejected contracts, proxy bindings, and verified codehashes survive warm restarts
/// intact (`SPEC-15 §4.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveryStateSnapshot {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// All watched factories (seed + dynamically approved child factories).
    pub factories: Vec<FactoryWatchRecord>,
    /// All discovered entity records keyed by deterministic 32-byte entity key.
    pub entities: Vec<(B256Bytes, DiscoveredEntityRecord)>,
    /// All fail-closed rejected contracts (`E3033` / `E3034`).
    pub rejected: Vec<RejectedContractRecord>,
    /// Tracked proxy implementation bindings `(proxy, impl_addr, impl_codehash)`.
    pub proxy_impl_bindings: Vec<(AddressBytes, AddressBytes, B256Bytes)>,
    /// Reverse beacon-to-children index `(beacon, children)`.
    pub beacon_reverse_index: Vec<(AddressBytes, Vec<AddressBytes>)>,
    /// Explicitly allowlisted pool addresses and trust tiers.
    pub explicitly_allowlisted_pools: Vec<(AddressBytes, DiscoveryTrustTier)>,
    /// Authenticated Solidly / Aero.xyz `FactoryRegistry` emitters.
    pub authorized_solidly_registries: Vec<(AddressBytes, DiscoveryTrustTier)>,
    /// Authenticated Curve `AddressProviderNG` emitters.
    pub authorized_curve_registries: Vec<(AddressBytes, DiscoveryTrustTier)>,
    /// Bytecode-verified non-7702, non-SELFDESTRUCT runtime codehashes.
    pub verified_codehashes: Vec<(B256Bytes, u8)>,
}

impl DiscoveryStateSnapshot {
    /// Serializes this discovery state snapshot into aligned `rkyv 0.8.18` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExIndexerError> {
        rkyv::to_bytes::<RkyvError>(self).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("serialize discovery snapshot: {e}"))
        })
    }

    /// Validates (`bytecheck`) and deserializes a [`DiscoveryStateSnapshot`] from raw `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] if `bytecheck` or deserialization fails.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExIndexerError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExIndexerError> {
        let archived =
            rkyv::access::<ArchivedDiscoveryStateSnapshot, RkyvError>(bytes).map_err(|e| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "discovery snapshot bytecheck: {e}"
                ))
            })?;
        rkyv::deserialize::<Self, RkyvError>(archived).map_err(|e| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("discovery snapshot deserialize: {e}"))
        })
    }
}

/// Universal 2-tier exchange, bridge, and protocol discovery engine with anti-honeypot quarantine.
#[derive(Clone, Debug)]
pub struct UniversalDiscoveryEngine {
    chain: Chain,
    factories: BTreeMap<Address, FactoryWatchRecord>,
    authorized_solidly_registries: BTreeMap<Address, DiscoveryTrustTier>,
    authorized_curve_registries: BTreeMap<Address, DiscoveryTrustTier>,
    entities: BTreeMap<B256, DiscoveredEntityRecord>,
    rejected: BTreeMap<Address, RejectedContractRecord>,
    proxy_impl_bindings: BTreeMap<Address, (Address, B256)>,
    beacon_reverse_index: BTreeMap<Address, SmallVec<[Address; 8]>>,
    beacon_children_sets: HashMap<Address, HashSet<Address>>,
    allowlisted_v4_hooks: Vec<AllowlistedHookEntry>,
    explicitly_allowlisted_pools: HashMap<Address, DiscoveryTrustTier>,
    verified_codehashes: HashMap<B256, u8>,
    code_analysis_cache: HashMap<B256, (bool, SelectorFingerprint)>,
    state_epoch: u64,
}

impl UniversalDiscoveryEngine {
    /// Initializes the discovery engine for `chain`, loading all verified venues across all 29
    /// HPM AMM wire ABIs from [`AMM_VENUES`].
    #[must_use]
    pub fn for_chain(chain: Chain) -> Self {
        let mut factories = BTreeMap::new();
        let mut authorized_solidly_registries = BTreeMap::new();
        let mut authorized_curve_registries = BTreeMap::new();
        for venue in AMM_VENUES {
            if venue.chain == chain {
                let rec = FactoryWatchRecord::from_amm_venue(venue);
                factories.entry(venue.factory_or_vault).or_insert(rec);
                match venue.discovery_adapter {
                    DiscoveryAdapterKind::SolidlyFactoryRegistry => {
                        authorized_solidly_registries
                            .entry(venue.factory_or_vault)
                            .or_insert(rec.trust_tier);
                    }
                    DiscoveryAdapterKind::CurveAddressProvider => {
                        authorized_curve_registries
                            .entry(venue.factory_or_vault)
                            .or_insert(rec.trust_tier);
                    }
                    _ => {}
                }
            }
        }
        Self {
            chain,
            factories,
            authorized_solidly_registries,
            authorized_curve_registries,
            entities: BTreeMap::new(),
            rejected: BTreeMap::new(),
            proxy_impl_bindings: BTreeMap::new(),
            beacon_reverse_index: BTreeMap::new(),
            beacon_children_sets: HashMap::new(),
            allowlisted_v4_hooks: Vec::new(),
            explicitly_allowlisted_pools: HashMap::new(),
            verified_codehashes: HashMap::new(),
            code_analysis_cache: HashMap::new(),
            state_epoch: 0,
        }
    }

    /// Composes additional manifest-pinned venues from [`ContractRegistry`] via
    /// [`hpm_indexer::composed_venues_for_chain`].
    #[must_use]
    pub fn with_contract_registry(mut self, registry: &ContractRegistry) -> Self {
        for venue in hpm_indexer::composed_venues_for_chain(registry, self.chain) {
            let rec = FactoryWatchRecord::from_composed_venue(&venue);
            self.factories.entry(venue.factory_or_vault).or_insert(rec);
            match venue.discovery_adapter {
                DiscoveryAdapterKind::SolidlyFactoryRegistry => {
                    self.authorized_solidly_registries
                        .entry(venue.factory_or_vault)
                        .or_insert(rec.trust_tier);
                }
                DiscoveryAdapterKind::CurveAddressProvider => {
                    self.authorized_curve_registries
                        .entry(venue.factory_or_vault)
                        .or_insert(rec.trust_tier);
                }
                _ => {}
            }
        }
        self.state_epoch = self.state_epoch.saturating_add(1);
        self
    }

    /// Configures explicitly allowlisted Uniswap v4 / `PancakeSwap` Infinity hooks (`HOOK_SAFE`).
    #[must_use]
    pub fn with_allowlisted_v4_hooks(mut self, hooks: Vec<AllowlistedHookEntry>) -> Self {
        self.allowlisted_v4_hooks = hooks;
        self
    }

    /// Explicitly pins/allowlists an address (promoting it out of `UnverifiedHeuristic` quarantine).
    pub fn allowlist_pool(&mut self, pool: Address, tier: DiscoveryTrustTier) {
        self.explicitly_allowlisted_pools.insert(pool, tier);
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Registers a custom verified factory/singleton watch record (useful for tests & new deploys).
    pub fn register_factory(&mut self, record: FactoryWatchRecord) {
        self.factories.insert(record.address.to_address(), record);
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Authorizes an authentic Solidly / Aero.xyz `FactoryRegistry` address whose `Approve` logs
    /// may dynamically register `RegistryVerified` child factories.
    pub fn register_solidly_factory_registry(
        &mut self,
        address: Address,
        trust_tier: DiscoveryTrustTier,
    ) {
        self.authorized_solidly_registries
            .insert(address, trust_tier);
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Authorizes an authentic Curve `AddressProviderNG` address whose `AddressModified` logs may
    /// dynamically register `RegistryVerified` child Curve factories.
    pub fn register_curve_address_provider(
        &mut self,
        address: Address,
        trust_tier: DiscoveryTrustTier,
    ) {
        self.authorized_curve_registries.insert(address, trust_tier);
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    fn insert_beacon_proxy_inner(&mut self, beacon: Address, proxy: Address) -> bool {
        let children = self.beacon_reverse_index.entry(beacon).or_default();
        if let Some(set) = self.beacon_children_sets.get_mut(&beacon) {
            if !set.insert(proxy) {
                return false;
            }
            children.push(proxy);
            return true;
        }
        if children.contains(&proxy) {
            return false;
        }
        children.push(proxy);
        if children.len() >= BEACON_CHILDREN_SET_PROMOTION_THRESHOLD {
            let mut set = HashSet::with_capacity(children.len().saturating_mul(2));
            for &child in children.iter() {
                set.insert(child);
            }
            self.beacon_children_sets.insert(beacon, set);
        }
        true
    }

    /// Registers a Beacon -> child proxy relationship in the O(k) reverse beacon index.
    pub fn register_beacon_proxy(&mut self, beacon: Address, proxy: Address) {
        if self.insert_beacon_proxy_inner(beacon, proxy) {
            self.state_epoch = self.state_epoch.saturating_add(1);
        }
    }

    /// Monotonic state mutation counter used to persist dirty discovery state alongside WAL commits.
    #[must_use]
    pub const fn state_epoch(&self) -> u64 {
        self.state_epoch
    }

    /// Captures a complete serializable [`DiscoveryStateSnapshot`] of this engine.
    #[must_use]
    pub fn state_snapshot(&self) -> DiscoveryStateSnapshot {
        DiscoveryStateSnapshot {
            chain_id: self.chain.chain_id().0,
            factories: self.factories.values().copied().collect(),
            entities: self
                .entities
                .iter()
                .map(|(&k, rec)| (B256Bytes::from(k), copy_discovered_record(rec)))
                .collect(),
            rejected: self.rejected.values().map(copy_rejected_record).collect(),
            proxy_impl_bindings: self
                .proxy_impl_bindings
                .iter()
                .map(|(&proxy, &(impl_addr, codehash))| {
                    (
                        AddressBytes::from(proxy),
                        AddressBytes::from(impl_addr),
                        B256Bytes::from(codehash),
                    )
                })
                .collect(),
            beacon_reverse_index: self
                .beacon_reverse_index
                .iter()
                .map(|(&beacon, children)| {
                    (
                        AddressBytes::from(beacon),
                        children.iter().copied().map(AddressBytes::from).collect(),
                    )
                })
                .collect(),
            explicitly_allowlisted_pools: self
                .explicitly_allowlisted_pools
                .iter()
                .map(|(&addr, &tier)| (AddressBytes::from(addr), tier))
                .collect(),
            authorized_solidly_registries: self
                .authorized_solidly_registries
                .iter()
                .map(|(&addr, &tier)| (AddressBytes::from(addr), tier))
                .collect(),
            authorized_curve_registries: self
                .authorized_curve_registries
                .iter()
                .map(|(&addr, &tier)| (AddressBytes::from(addr), tier))
                .collect(),
            verified_codehashes: self
                .verified_codehashes
                .iter()
                .map(|(&hash, &flags)| (B256Bytes::from(hash), flags))
                .collect(),
        }
    }

    /// Restores full persisted discovery state from a [`DiscoveryStateSnapshot`] (used on warm
    /// restart and crash-atomic reorg recovery).
    pub fn restore_from_state_snapshot(&mut self, snap: DiscoveryStateSnapshot) {
        self.factories.clear();
        for rec in snap.factories {
            self.factories.insert(rec.address.to_address(), rec);
        }
        self.entities.clear();
        for (key, rec) in snap.entities {
            self.entities.insert(key.to_b256(), rec);
        }
        self.rejected.clear();
        for rec in snap.rejected {
            self.rejected.insert(rec.address.to_address(), rec);
        }
        self.proxy_impl_bindings.clear();
        for (proxy, impl_addr, codehash) in snap.proxy_impl_bindings {
            self.proxy_impl_bindings.insert(
                proxy.to_address(),
                (impl_addr.to_address(), codehash.to_b256()),
            );
        }
        self.beacon_reverse_index.clear();
        self.beacon_children_sets.clear();
        for (beacon, children) in snap.beacon_reverse_index {
            let beacon_addr = beacon.to_address();
            for child in children {
                let _ = self.insert_beacon_proxy_inner(beacon_addr, child.to_address());
            }
        }
        self.explicitly_allowlisted_pools.clear();
        for (addr, tier) in snap.explicitly_allowlisted_pools {
            self.explicitly_allowlisted_pools
                .insert(addr.to_address(), tier);
        }
        self.authorized_solidly_registries.clear();
        for (addr, tier) in snap.authorized_solidly_registries {
            self.authorized_solidly_registries
                .insert(addr.to_address(), tier);
        }
        self.authorized_curve_registries.clear();
        for (addr, tier) in snap.authorized_curve_registries {
            self.authorized_curve_registries
                .insert(addr.to_address(), tier);
        }
        self.verified_codehashes.clear();
        for (hash, flags) in snap.verified_codehashes {
            self.verified_codehashes.insert(hash.to_b256(), flags);
        }
        self.state_epoch = self.state_epoch.saturating_add(1);
    }

    /// Returns all currently watched factory/singleton addresses.
    #[must_use]
    pub const fn factories(&self) -> &BTreeMap<Address, FactoryWatchRecord> {
        &self.factories
    }

    /// Returns all currently discovered entities keyed by deterministic 32-byte entity key.
    #[must_use]
    pub const fn entities(&self) -> &BTreeMap<B256, DiscoveredEntityRecord> {
        &self.entities
    }

    /// Returns all fail-closed rejected contracts (`E3033` / `E3034`).
    #[must_use]
    pub const fn rejected_contracts(&self) -> &BTreeMap<Address, RejectedContractRecord> {
        &self.rejected
    }

    /// Returns the currently tracked proxy implementation binding for `proxy`, if any.
    #[must_use]
    pub fn proxy_impl_binding(&self, proxy: Address) -> Option<(Address, B256)> {
        self.proxy_impl_bindings.get(&proxy).copied()
    }

    /// Returns the dependent child proxies of `beacon`, if any.
    #[must_use]
    pub fn beacon_children(&self, beacon: Address) -> &[Address] {
        self.beacon_reverse_index
            .get(&beacon)
            .map_or(&[], SmallVec::as_slice)
    }

    /// Runs Tier-1 verified factory/singleton log discovery AND Tier-2 unknown `CREATE`/`CREATE2`
    /// bytecode fingerprinting for one canonical block, producing a reversible
    /// [`DiscoveryBlockUndo`] record.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::FactoryCreationLogCorrupt`] (`E9203`) if a known verified
    /// factory emits a structurally malformed pool-creation log payload.
    #[expect(
        clippy::too_many_lines,
        reason = "unified Tier-1 factory/singleton log decoder + Tier-2 CREATE/CREATE2 bytecode classifier + safety gate"
    )]
    pub fn process_block(
        &mut self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
        extracted: &BlockExtractionResult,
        post_state: Option<&CanonicalStateReader>,
    ) -> Result<DiscoveryBlockOutcome, ExExIndexerError> {
        let chain_id = self.chain.chain_id().0;
        let block_number = frame.header.number;
        let block_hash = B256Bytes::from(frame.header.hash);

        let mut outcome = DiscoveryBlockOutcome {
            undo: DiscoveryBlockUndo {
                block_number,
                ..DiscoveryBlockUndo::default()
            },
            ..DiscoveryBlockOutcome::default()
        };

        let mut codehash_index = AccountCodehashIndex::new(&diff.account_diffs);

        // Update tracked proxy bindings from Channel-2 slot mutations (reversible).
        for mutation in &extracted.ch2.proxy_slot_mutations {
            let prev = self.proxy_impl_bindings.get(&mutation.address).copied();
            outcome.undo.overwritten_proxy_bindings.push((
                AddressBytes::from(mutation.address),
                prev.map(|(a, h)| (AddressBytes::from(a), B256Bytes::from(h))),
            ));
            let new_codehash = resolve_codehash_for_address(
                mutation.new_target,
                &extracted.ch2.deployed_code_by_hash,
                &mut codehash_index,
                post_state,
            );
            self.proxy_impl_bindings
                .insert(mutation.address, (mutation.new_target, new_codehash));
        }

        let mut claimed_addresses: HashMap<Address, ()> = HashMap::new();

        // === Tier 1: Verified Factory, Registry & Singleton Log Listeners ===
        for sig in &extracted.ch1_signals {
            if sig.kind != Channel1LogKind::FactoryPoolCreation {
                continue;
            }
            let Some(log) = diff.receipt_logs.get(sig.receipt_log_idx) else {
                continue;
            };

            // Dynamic child-factory expansion: ONLY authenticated configured/manifest registries
            // (`SolidlyFactoryRegistry` / `CurveAddressProvider`) may introduce `RegistryVerified`
            // child factories (never accept spoofed topic-only emitters!).
            if sig.topic0 == factory_registry_approve_topic() {
                if let Some(&registry_tier) = self.authorized_solidly_registries.get(&log.address)
                    && registry_tier.is_routing_eligible()
                    && let Some(child_factory) = decode_topic_address(log.topics.get(1).copied())
                    && !child_factory.is_zero()
                    && !self.factories.contains_key(&child_factory)
                {
                    let parent_meta = self.factories.get(&log.address).copied();
                    let child_record = FactoryWatchRecord {
                        address: AddressBytes::from(child_factory),
                        pool_kind_tag: pool_kind_to_u8(PoolKindTag::AeroV2),
                        wire_abi: SwapWireAbi::SolidlyV2.as_u8(),
                        protocol_id: parent_meta
                            .map_or(ProtocolId::AeroMetaDex.as_u8(), |f| f.protocol_id),
                        version: parent_meta
                            .map_or(ProtocolVersion::MetaDex.as_u8(), |f| f.version),
                        singleton_group: SINGLETON_GROUP_NONE,
                        trust_tier: DiscoveryTrustTier::RegistryVerified,
                    };
                    self.factories.insert(child_factory, child_record);
                    outcome
                        .undo
                        .inserted_factories
                        .push(AddressBytes::from(child_factory));
                }
                continue;
            }
            if sig.topic0 == disc_sol::AddressModified::SIGNATURE_HASH {
                if let Some(&registry_tier) = self.authorized_curve_registries.get(&log.address)
                    && registry_tier.is_routing_eligible()
                    && let Ok(decoded) = disc_sol::AddressModified::decode_raw_log(
                        log.topics.iter().copied(),
                        log.data.as_ref(),
                    )
                    && !decoded.newAddress.is_zero()
                    && !self.factories.contains_key(&decoded.newAddress)
                {
                    let child_record = FactoryWatchRecord {
                        address: AddressBytes::from(decoded.newAddress),
                        pool_kind_tag: pool_kind_to_u8(PoolKindTag::CurveNg),
                        wire_abi: SwapWireAbi::CurveNgReceiver.as_u8(),
                        protocol_id: ProtocolId::CurveStableSwapNg.as_u8(),
                        version: ProtocolVersion::Ng.as_u8(),
                        singleton_group: SINGLETON_GROUP_NONE,
                        trust_tier: DiscoveryTrustTier::RegistryVerified,
                    };
                    self.factories.insert(decoded.newAddress, child_record);
                    outcome
                        .undo
                        .inserted_factories
                        .push(AddressBytes::from(decoded.newAddress));
                }
                continue;
            }

            let Some(&factory_rec) = self.factories.get(&log.address) else {
                continue;
            };

            let parsed = decode_tier1_creation_log(log, factory_rec)?;
            if let Some(parsed_pool) = parsed {
                claimed_addresses.insert(parsed_pool.pool_address, ());
                let (codehash, impl_address, impl_codehash, safety_flags, reject_opt) = self
                    .verify_candidate_safety(
                        parsed_pool.pool_address,
                        parsed_pool.v4_pool_key.as_ref(),
                        &extracted.ch2.deployed_code_by_hash,
                        &mut codehash_index,
                        post_state,
                    );

                if let Some((diag_code_u16, reason, risk_kind)) = reject_opt {
                    self.record_rejection(
                        parsed_pool.pool_address,
                        codehash,
                        diag_code_u16,
                        reason,
                        &mut outcome,
                        block_number,
                        block_hash,
                        log.tx_hash,
                        log.tx_index,
                        risk_kind,
                    );
                    continue;
                }

                let trust_tier = self
                    .explicitly_allowlisted_pools
                    .get(&parsed_pool.pool_address)
                    .copied()
                    .unwrap_or(factory_rec.trust_tier);

                let entity = DiscoveredEntityKind::AmmPool {
                    address: AddressBytes::from(parsed_pool.pool_address),
                    singleton_pool_id: parsed_pool.singleton_pool_id.map(B256Bytes::from),
                    pool_kind_tag: parsed_pool.pool_kind_tag,
                    wire_abi: factory_rec.wire_abi,
                    tokens: parsed_pool
                        .tokens
                        .iter()
                        .copied()
                        .map(AddressBytes::from)
                        .collect(),
                    trust_tier,
                };
                let entity_key = compute_entity_key(
                    self.chain,
                    parsed_pool.pool_address,
                    parsed_pool.singleton_pool_id,
                    entity.kind_tag(),
                );
                let record = DiscoveredEntityRecord {
                    chain_id,
                    block_number,
                    block_hash,
                    tx_hash: B256Bytes::from(log.tx_hash),
                    codehash: B256Bytes::from(codehash),
                    impl_address: impl_address.map(AddressBytes::from),
                    impl_codehash: impl_codehash.map(B256Bytes::from),
                    safety_flags,
                    entity,
                    pool_params: parsed_pool.pool_params,
                };
                self.insert_entity_reversible(entity_key, record, &mut outcome);
            }
        }

        // === Tier 2: Unknown CREATE / CREATE2 Bytecode Fingerprinting & Quarantine ===
        let mut probed_count: usize = 0;
        // Lazily initialized ONLY if a newly created unknown contract actually requires a Tier-2
        // STATICCALL view probe (avoids per-block Evm2ReplaySession + 32 KiB StackBacking churn!).
        let mut view_session_opt: Option<Evm2ReplaySession<'_, CanonicalStateReader>> = None;
        let mut view_session_init_attempted = false;

        for created in &extracted.ch2.created_contracts {
            if claimed_addresses.contains_key(&created.address) {
                continue;
            }
            if created.is_base_b20_precompile {
                continue;
            }
            if probed_count >= MAX_UNKNOWN_PROBES_PER_BLOCK {
                break;
            }

            // Fail-closed E3034 EIP-7702 check
            if let Some(delegate) = created.eip7702_delegate {
                self.record_rejection(
                    created.address,
                    created.codehash,
                    3034,
                    format!("EIP-7702 designator delegating to {delegate} rejected as pool/vault"),
                    &mut outcome,
                    block_number,
                    block_hash,
                    B256::ZERO,
                    0,
                    ProtocolRiskKind::UnexpectedEip7702Delegation {
                        account: AddressBytes::from(created.address),
                        delegate: AddressBytes::from(delegate),
                    },
                );
                continue;
            }

            // Resolve EIP-1167 clone target bytecode if applicable
            let (effective_code, impl_addr, impl_hash) = resolve_created_effective_code(
                created,
                &extracted.ch2.deployed_code_by_hash,
                post_state,
            );
            let effective_codehash = impl_hash.unwrap_or(created.codehash);

            // Memoize `(has_selfdestruct, SelectorFingerprint)` by `effective_codehash`.
            let (effective_has_sd, fp) =
                if let Some(&cached) = self.code_analysis_cache.get(&effective_codehash) {
                    cached
                } else {
                    let has_sd = scan_evm_bytecode_for_selfdestruct(effective_code.as_ref());
                    let scanned_fp = if has_sd {
                        SelectorFingerprint::default()
                    } else {
                        scan_bytecode_selectors(effective_code.as_ref())
                    };
                    if effective_codehash != KECCAK256_EMPTY && !effective_codehash.is_zero() {
                        if self.code_analysis_cache.len() >= CODE_ANALYSIS_CACHE_CAPACITY {
                            self.code_analysis_cache.clear();
                        }
                        self.code_analysis_cache
                            .insert(effective_codehash, (has_sd, scanned_fp));
                    }
                    (has_sd, scanned_fp)
                };

            // Fail-closed E3033 SELFDESTRUCT check on both proxy and resolved implementation
            if created.has_selfdestruct || effective_has_sd {
                self.record_rejection(
                    created.address,
                    effective_codehash,
                    3033,
                    "executable SELFDESTRUCT (0xFF) opcode detected in newly deployed bytecode"
                        .to_owned(),
                    &mut outcome,
                    block_number,
                    block_hash,
                    B256::ZERO,
                    0,
                    ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                        contract: AddressBytes::from(created.address),
                        codehash: B256Bytes::from(effective_codehash),
                    },
                );
                continue;
            }

            let Some((pool_kind, wire_abi)) = fp.classify_heuristic_pool_kind() else {
                continue;
            };
            probed_count = probed_count.saturating_add(1);

            // Lazily construct bounded local-MDBX STATICCALL view session ONLY on Tier-2 hit!
            if !view_session_init_attempted {
                view_session_init_attempted = true;
                view_session_opt = post_state.and_then(|reader| {
                    ChainSimulator::for_header(
                        frame.to_snapshot_header(),
                        SimulationBlockMode::HistoricalReplay,
                        Address::ZERO,
                        BaseL1FeeConfig::LoadFromPredeploy,
                    )
                    .ok()
                    .map(|sim| Evm2ReplaySession::new(sim, reader))
                });
            }

            // Optional bounded local-MDBX STATICCALL view probe (`gas_limit = 200_000`)
            let mut tokens: Vec<AddressBytes> = Vec::new();
            if let Some(session) = view_session_opt.as_mut() {
                if pool_kind == PoolKindTag::Erc4626 {
                    if let Some(asset) = probe_address_view(
                        session,
                        created.address,
                        Bytes::from(disc_sol::assetCall {}.abi_encode()),
                    ) {
                        tokens.push(AddressBytes::from(asset));
                        tokens.push(AddressBytes::from(created.address));
                    }
                } else {
                    if let Some(t0) = probe_address_view(
                        session,
                        created.address,
                        Bytes::from(disc_sol::token0Call {}.abi_encode()),
                    ) {
                        tokens.push(AddressBytes::from(t0));
                    }
                    if let Some(t1) = probe_address_view(
                        session,
                        created.address,
                        Bytes::from(disc_sol::token1Call {}.abi_encode()),
                    ) {
                        tokens.push(AddressBytes::from(t1));
                    }
                }
            }

            // Anti-Honeypot Quarantine: unknown deployments default to UnverifiedHeuristic unless
            // explicitly allowlisted by operator policy!
            let trust_tier = self
                .explicitly_allowlisted_pools
                .get(&created.address)
                .copied()
                .unwrap_or(DiscoveryTrustTier::UnverifiedHeuristic);

            if trust_tier == DiscoveryTrustTier::UnverifiedHeuristic {
                outcome
                    .warnings
                    .push(ExExIndexerWarning::UnknownContractQuarantinedHeuristic {
                        address: created.address,
                        codehash: created.codehash,
                    });
            }

            let entity = if pool_kind == PoolKindTag::Erc4626 {
                let underlying = tokens.first().copied().unwrap_or_default();
                DiscoveredEntityKind::VaultContract {
                    address: AddressBytes::from(created.address),
                    underlying_asset: underlying,
                    share_token: AddressBytes::from(created.address),
                }
            } else {
                DiscoveredEntityKind::AmmPool {
                    address: AddressBytes::from(created.address),
                    singleton_pool_id: None,
                    pool_kind_tag: pool_kind_to_u8(pool_kind),
                    wire_abi: wire_abi.as_u8(),
                    tokens,
                    trust_tier,
                }
            };

            let entity_key =
                compute_entity_key(self.chain, created.address, None, entity.kind_tag());
            let tier2_safety_flags = if created.eip1167_target.is_some() && impl_hash.is_none() {
                // Clone implementation bytecode could not be resolved -> leave unverified!
                0
            } else {
                SAFETY_FLAGS_ALL_CLEAN
            };
            let record = DiscoveredEntityRecord {
                chain_id,
                block_number,
                block_hash,
                tx_hash: B256Bytes::default(),
                codehash: B256Bytes::from(created.codehash),
                impl_address: impl_addr.map(AddressBytes::from),
                impl_codehash: impl_hash.map(B256Bytes::from),
                safety_flags: tier2_safety_flags,
                entity,
                pool_params: DiscoveredPoolParams::default(),
            };
            self.insert_entity_reversible(entity_key, record, &mut outcome);
        }

        if !outcome.undo.inserted_entity_keys.is_empty()
            || !outcome.undo.overwritten_entities.is_empty()
            || !outcome.undo.inserted_factories.is_empty()
            || !outcome.undo.inserted_rejections.is_empty()
            || !outcome.undo.overwritten_proxy_bindings.is_empty()
        {
            self.state_epoch = self.state_epoch.saturating_add(1);
        }

        Ok(outcome)
    }

    /// Reverses one [`DiscoveryBlockUndo`] record bit-for-bit during `ChainReverted` /
    /// `ChainReorged`, returning the affected entity keys for `IndexerIpcEvent::EntityReorged`.
    pub fn apply_undo(&mut self, undo: &DiscoveryBlockUndo) -> Vec<B256Bytes> {
        let mut affected_keys = Vec::with_capacity(
            undo.inserted_entity_keys
                .len()
                .saturating_add(undo.overwritten_entities.len()),
        );
        for key in &undo.inserted_entity_keys {
            self.entities.remove(&key.to_b256());
            affected_keys.push(*key);
        }
        for (key, old_record) in undo.overwritten_entities.iter().rev() {
            self.entities
                .insert(key.to_b256(), copy_discovered_record(old_record));
            affected_keys.push(*key);
        }
        for factory in &undo.inserted_factories {
            self.factories.remove(&factory.to_address());
        }
        for rejected_addr in &undo.inserted_rejections {
            self.rejected.remove(&rejected_addr.to_address());
        }
        for (proxy, prev_binding) in undo.overwritten_proxy_bindings.iter().rev() {
            let proxy_addr = proxy.to_address();
            match prev_binding {
                Some((old_impl, old_hash)) => {
                    self.proxy_impl_bindings
                        .insert(proxy_addr, (old_impl.to_address(), old_hash.to_b256()));
                }
                None => {
                    self.proxy_impl_bindings.remove(&proxy_addr);
                }
            }
        }
        if !undo.inserted_entity_keys.is_empty()
            || !undo.overwritten_entities.is_empty()
            || !undo.inserted_factories.is_empty()
            || !undo.inserted_rejections.is_empty()
            || !undo.overwritten_proxy_bindings.is_empty()
        {
            self.state_epoch = self.state_epoch.saturating_add(1);
        }
        affected_keys
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper recording fail-closed E3033/E3034 rejection and undo entry together"
    )]
    fn record_rejection(
        &mut self,
        address: Address,
        codehash: B256,
        diag_code_u16: u16,
        reason: String,
        outcome: &mut DiscoveryBlockOutcome,
        block_number: u64,
        block_hash: B256Bytes,
        tx_hash: B256,
        tx_index: u32,
        risk_kind: ProtocolRiskKind,
    ) {
        let rec = RejectedContractRecord {
            address: AddressBytes::from(address),
            codehash: B256Bytes::from(codehash),
            diag_code_u16,
            reason,
        };
        if self.rejected.insert(address, rec).is_none() {
            outcome
                .undo
                .inserted_rejections
                .push(AddressBytes::from(address));
        }
        outcome.risk_signals.push(ProtocolRiskSignal {
            chain_id: self.chain.chain_id().0,
            block_number,
            block_hash,
            tx_hash: B256Bytes::from(tx_hash),
            tx_index,
            severity: RiskSeverity::Critical,
            kind: risk_kind,
        });
    }

    fn insert_entity_reversible(
        &mut self,
        entity_key: B256,
        record: DiscoveredEntityRecord,
        outcome: &mut DiscoveryBlockOutcome,
    ) {
        let trust_tier = match &record.entity {
            DiscoveredEntityKind::AmmPool { trust_tier, .. } => *trust_tier,
            _ => DiscoveryTrustTier::RegistryVerified,
        };
        let address = primary_entity_address(&record.entity);
        let event = DiscoveredEntityEvent {
            chain_id: record.chain_id,
            block_number: record.block_number,
            block_hash: record.block_hash,
            entity_key: B256Bytes::from(entity_key),
            address,
            kind_tag: record.entity.kind_tag(),
            trust_tier,
        };

        if let Some(prev) = self
            .entities
            .insert(entity_key, copy_discovered_record(&record))
        {
            outcome
                .undo
                .overwritten_entities
                .push((B256Bytes::from(entity_key), prev));
        } else {
            outcome
                .undo
                .inserted_entity_keys
                .push(B256Bytes::from(entity_key));
        }

        outcome.events.push(event);
        outcome.records.push((entity_key, record));
    }

    #[expect(
        clippy::type_complexity,
        clippy::too_many_lines,
        reason = "single-pass E3033 SELFDESTRUCT, E3034 EIP-7702, proxy impl resolution, and HOOK_SAFE verification"
    )]
    fn verify_candidate_safety(
        &mut self,
        address: Address,
        v4_key: Option<&UniV4PoolKey>,
        deployed_codes: &HashMap<B256, Bytes>,
        codehash_index: &mut AccountCodehashIndex<'_>,
        post_state: Option<&CanonicalStateReader>,
    ) -> (
        B256,
        Option<Address>,
        Option<B256>,
        u8,
        Option<(u16, String, ProtocolRiskKind)>,
    ) {
        let codehash =
            resolve_codehash_for_address(address, deployed_codes, codehash_index, post_state);
        let bytecode_opt =
            resolve_bytecode_for_address(address, codehash, deployed_codes, post_state);

        let mut impl_address: Option<Address> = None;
        let mut impl_codehash: Option<B256> = None;
        // Fail closed: require actual runtime bytecode (and resolved clone implementation
        // bytecode) evidence before setting NON_7702 / CLEAN_NO_SELFDESTRUCT!
        let mut safety_flags: u8 = 0;

        if let Some(ref code) = bytecode_opt
            && !code.is_empty()
        {
            if let Some(delegate) = extract_eip7702_delegate(code.as_ref()) {
                return (
                    codehash,
                    Some(delegate),
                    None,
                    0,
                    Some((
                        3034,
                        format!("pool address {address} carries EIP-7702 designator -> {delegate}"),
                        ProtocolRiskKind::UnexpectedEip7702Delegation {
                            account: AddressBytes::from(address),
                            delegate: AddressBytes::from(delegate),
                        },
                    )),
                );
            }

            if let Some(clone_target) = extract_eip1167_clone_target(code.as_ref()) {
                impl_address = Some(clone_target);
                let clone_hash = resolve_codehash_for_address(
                    clone_target,
                    deployed_codes,
                    codehash_index,
                    post_state,
                );
                impl_codehash = Some(clone_hash);
                if let Some(clone_code) = resolve_bytecode_for_address(
                    clone_target,
                    clone_hash,
                    deployed_codes,
                    post_state,
                ) && !clone_code.is_empty()
                {
                    if let Some(delegate) = extract_eip7702_delegate(clone_code.as_ref()) {
                        return (
                            codehash,
                            Some(delegate),
                            impl_codehash,
                            0,
                            Some((
                                3034,
                                format!(
                                    "EIP-1167 clone target {clone_target} carries EIP-7702 designator -> {delegate}"
                                ),
                                ProtocolRiskKind::UnexpectedEip7702Delegation {
                                    account: AddressBytes::from(clone_target),
                                    delegate: AddressBytes::from(delegate),
                                },
                            )),
                        );
                    }
                    if !self.verified_codehashes.contains_key(&clone_hash) {
                        if scan_evm_bytecode_for_selfdestruct(clone_code.as_ref()) {
                            return (
                                codehash,
                                impl_address,
                                impl_codehash,
                                0,
                                Some((
                                    3033,
                                    format!(
                                        "EIP-1167 clone target {clone_target} contains SELFDESTRUCT (0xFF)"
                                    ),
                                    ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                                        contract: AddressBytes::from(clone_target),
                                        codehash: B256Bytes::from(clone_hash),
                                    },
                                )),
                            );
                        }
                        if clone_hash != KECCAK256_EMPTY && !clone_hash.is_zero() {
                            self.verified_codehashes.insert(
                                clone_hash,
                                SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT | SAFETY_FLAG_NON_7702,
                            );
                        }
                    }
                    safety_flags |= SAFETY_FLAG_NON_7702 | SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT;
                }
            } else {
                if !self.verified_codehashes.contains_key(&codehash) {
                    if scan_evm_bytecode_for_selfdestruct(code.as_ref()) {
                        return (
                            codehash,
                            None,
                            None,
                            0,
                            Some((
                                3033,
                                format!(
                                    "pool {address} runtime bytecode contains SELFDESTRUCT (0xFF)"
                                ),
                                ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                                    contract: AddressBytes::from(address),
                                    codehash: B256Bytes::from(codehash),
                                },
                            )),
                        );
                    }
                    if codehash != KECCAK256_EMPTY && !codehash.is_zero() {
                        self.verified_codehashes.insert(
                            codehash,
                            SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT | SAFETY_FLAG_NON_7702,
                        );
                    }
                }
                safety_flags |= SAFETY_FLAG_NON_7702 | SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT;
            }
        } else if codehash != KECCAK256_EMPTY
            && !codehash.is_zero()
            && self.verified_codehashes.contains_key(&codehash)
        {
            safety_flags |= SAFETY_FLAG_NON_7702 | SAFETY_FLAG_CLEAN_NO_SELFDESTRUCT;
        }

        // Hook Policy classification for Uniswap v4 / PancakeSwap Infinity
        let hook_safe = if let Some(key) = v4_key {
            let hooks_addr = key.hooks.to_address();
            let hook_codehash = if hooks_addr.is_zero() {
                None
            } else {
                Some(resolve_codehash_for_address(
                    hooks_addr,
                    deployed_codes,
                    codehash_index,
                    post_state,
                ))
            };
            let status = if hook_codehash.is_some_and(|h| !h.is_zero() && h != KECCAK256_EMPTY) {
                HookBytecodeStatus::Verified
            } else {
                HookBytecodeStatus::Unverified
            };
            let policy =
                classify_hook_policy(key, hook_codehash, status, &self.allowlisted_v4_hooks);
            matches!(
                policy,
                HookPolicy::Hookless | HookPolicy::AllowlistedDeterministic(_)
            )
        } else {
            true
        };

        if hook_safe {
            safety_flags |= SAFETY_FLAG_HOOK_SAFE;
        }

        (codehash, impl_address, impl_codehash, safety_flags, None)
    }
}

struct ParsedTier1Pool {
    pool_address: Address,
    singleton_pool_id: Option<B256>,
    pool_kind_tag: u8,
    tokens: Vec<Address>,
    v4_pool_key: Option<UniV4PoolKey>,
    pool_params: DiscoveredPoolParams,
}

#[expect(
    clippy::too_many_lines,
    reason = "closed dispatch over all 29 HPM AMM factory creation event ABIs"
)]
fn decode_tier1_creation_log(
    log: &CommittedReceiptLog,
    factory: FactoryWatchRecord,
) -> Result<Option<ParsedTier1Pool>, ExExIndexerError> {
    let Some(&topic0) = log.topics.first() else {
        return Ok(None);
    };

    let map_corrupt = |label: &str, detail: String| ExExIndexerError::FactoryCreationLogCorrupt {
        address: log.address,
        tx_hash: log.tx_hash,
        detail: format!("{label}: {detail}"),
    };
    let factory_address = Some(AddressBytes::from(log.address));

    if topic0 == uni_v2_abi::PairCreated::SIGNATURE_HASH {
        let ev =
            uni_v2_abi::PairCreated::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("UniV2 PairCreated", e.to_string()))?;
        let fee_ppm = if factory.protocol_id == ProtocolId::PancakeSwapV2.as_u8() {
            Some(2_500u32)
        } else {
            Some(3_000u32)
        };
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pair,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV2),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                fee_ppm,
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == solidly_v2_abi::PoolCreated::SIGNATURE_HASH {
        let ev = solidly_v2_abi::PoolCreated::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("SolidlyV2 PoolCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::AeroV2),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                is_stable: Some(ev.stable),
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == uni_v3_abi::PoolCreated::SIGNATURE_HASH {
        let ev =
            uni_v3_abi::PoolCreated::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("UniV3 PoolCreated", e.to_string()))?;
        let fee_ppm = u32::try_from(ev.fee)
            .map_err(|_| map_corrupt("UniV3 PoolCreated", "fee overflows u32".to_owned()))?;
        let tick_spacing = ev.tickSpacing.as_i32();
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV3),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                fee_ppm: Some(fee_ppm),
                tick_spacing: Some(tick_spacing),
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == solidly_cl_abi::PoolCreated::SIGNATURE_HASH {
        let ev = solidly_cl_abi::PoolCreated::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("Slipstream PoolCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::AeroCl),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                tick_spacing: Some(ev.tickSpacing.as_i32()),
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == uni_v4_abi::Initialize::SIGNATURE_HASH {
        let ev =
            uni_v4_abi::Initialize::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("UniV4 Initialize", e.to_string()))?;
        let fee_u32 = u32::try_from(ev.fee)
            .map_err(|_| map_corrupt("UniV4 Initialize", "fee overflows u32".to_owned()))?;
        let ts_i32 = ev.tickSpacing.as_i32();
        let key = UniV4PoolKey {
            currency0: AddressBytes::from(ev.currency0),
            currency1: AddressBytes::from(ev.currency1),
            fee: fee_u32,
            tick_spacing: ts_i32,
            hooks: AddressBytes::from(ev.hooks),
        };
        let computed_id = compute_pool_id(&key).unwrap_or(ev.id);
        return Ok(Some(ParsedTier1Pool {
            pool_address: log.address,
            singleton_pool_id: Some(computed_id),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV4),
            tokens: vec![ev.currency0, ev.currency1],
            v4_pool_key: Some(key),
            pool_params: DiscoveredPoolParams {
                fee_ppm: Some(fee_u32),
                tick_spacing: Some(ts_i32),
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == disc_sol::Pool::SIGNATURE_HASH {
        let ev = disc_sol::Pool::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
            .map_err(|e| map_corrupt("Algebra Pool", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV3),
            tokens: vec![ev.token0, ev.token1],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == disc_sol::PoolRegistered::SIGNATURE_HASH {
        let ev =
            disc_sol::PoolRegistered::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("BalancerV2 PoolRegistered", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.poolAddress,
            singleton_pool_id: Some(ev.poolId),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Balancer),
            tokens: Vec::new(),
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == disc_sol::PoolInitialized::SIGNATURE_HASH {
        let ev = disc_sol::PoolInitialized::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("BalancerV3 PoolInitialized", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Balancer),
            tokens: Vec::new(),
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == disc_sol::LOG_NEW_POOL::SIGNATURE_HASH {
        let ev =
            disc_sol::LOG_NEW_POOL::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("CoW LOG_NEW_POOL", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.pool,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Balancer),
            tokens: Vec::new(),
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == pendle_abi::CreateNewMarket::SIGNATURE_HASH {
        let ev = pendle_abi::CreateNewMarket::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("Pendle CreateNewMarket", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.market,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::Pendle),
            tokens: vec![ev.pt],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == tier2_abi::PlainPoolDeployed::SIGNATURE_HASH {
        let ev = tier2_abi::PlainPoolDeployed::decode_raw_log(
            log.topics.iter().copied(),
            log.data.as_ref(),
        )
        .map_err(|e| map_corrupt("Curve PlainPoolDeployed", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: log.address,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::CurveNg),
            tokens: ev.coins,
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    if topic0 == disc_sol::LBPairCreated::SIGNATURE_HASH {
        let ev =
            disc_sol::LBPairCreated::decode_raw_log(log.topics.iter().copied(), log.data.as_ref())
                .map_err(|e| map_corrupt("LiquidityBook LBPairCreated", e.to_string()))?;
        return Ok(Some(ParsedTier1Pool {
            pool_address: ev.LBPair,
            singleton_pool_id: None,
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::DiscreteBin),
            tokens: vec![ev.tokenX, ev.tokenY],
            v4_pool_key: None,
            pool_params: DiscoveredPoolParams {
                factory_address,
                ..DiscoveredPoolParams::default()
            },
        }));
    }

    let _ = factory;
    Ok(None)
}

/// Computes the deterministic 32-byte unique key for a discovered entity.
#[must_use]
pub fn compute_entity_key(
    chain: Chain,
    address: Address,
    singleton_id: Option<B256>,
    kind_tag: u16,
) -> B256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ENTITY_KEY_DOMAIN);
    hasher.update(&chain.chain_id().0.to_le_bytes());
    hasher.update(&kind_tag.to_le_bytes());
    hasher.update(address.as_slice());
    if let Some(id) = singleton_id {
        hasher.update(&[1u8]);
        hasher.update(id.as_slice());
    } else {
        hasher.update(&[0u8]);
    }
    B256::new(*hasher.finalize().as_bytes())
}

/// Converts [`PoolKindTag`] into its compact `u8` discriminant without `as` casts.
#[must_use]
pub const fn pool_kind_to_u8(tag: PoolKindTag) -> u8 {
    match tag {
        PoolKindTag::UniV2 => 0,
        PoolKindTag::AeroV2 => 1,
        PoolKindTag::UniV3 => 2,
        PoolKindTag::AeroCl => 3,
        PoolKindTag::UniV4 => 4,
        PoolKindTag::CurveNg => 5,
        PoolKindTag::Balancer => 6,
        PoolKindTag::Pendle => 7,
        PoolKindTag::Erc4626 => 8,
        PoolKindTag::CurveCrypto => 9,
        PoolKindTag::GyroElliptic => 10,
        PoolKindTag::DiscreteBin => 11,
        PoolKindTag::ProactivePmm => 12,
        PoolKindTag::ShiftedCp => 13,
    }
}

/// Converts a compact `u8` discriminant back into [`PoolKindTag`].
#[must_use]
pub const fn pool_kind_from_u8(val: u8) -> Option<PoolKindTag> {
    match val {
        0 => Some(PoolKindTag::UniV2),
        1 => Some(PoolKindTag::AeroV2),
        2 => Some(PoolKindTag::UniV3),
        3 => Some(PoolKindTag::AeroCl),
        4 => Some(PoolKindTag::UniV4),
        5 => Some(PoolKindTag::CurveNg),
        6 => Some(PoolKindTag::Balancer),
        7 => Some(PoolKindTag::Pendle),
        8 => Some(PoolKindTag::Erc4626),
        9 => Some(PoolKindTag::CurveCrypto),
        10 => Some(PoolKindTag::GyroElliptic),
        11 => Some(PoolKindTag::DiscreteBin),
        12 => Some(PoolKindTag::ProactivePmm),
        13 => Some(PoolKindTag::ShiftedCp),
        _ => None,
    }
}

const fn primary_entity_address(entity: &DiscoveredEntityKind) -> AddressBytes {
    match entity {
        DiscoveredEntityKind::AmmPool { address, .. }
        | DiscoveredEntityKind::BridgeContract { address, .. }
        | DiscoveredEntityKind::VaultContract { address, .. }
        | DiscoveredEntityKind::OracleFeed { address, .. }
        | DiscoveredEntityKind::GovernanceOrTimelock { address, .. } => *address,
        DiscoveredEntityKind::LendingMarket { market_address, .. } => *market_address,
    }
}

fn decode_topic_address(topic: Option<B256>) -> Option<Address> {
    let t = topic?;
    let tail = t.as_slice().get(12..32)?;
    Some(Address::from_slice(tail))
}

struct AccountCodehashIndex<'a> {
    account_diffs: &'a [AccountDiff],
    lookups: usize,
    by_address: Option<HashMap<Address, B256>>,
}

impl<'a> AccountCodehashIndex<'a> {
    const fn new(account_diffs: &'a [AccountDiff]) -> Self {
        Self {
            account_diffs,
            lookups: 0,
            by_address: None,
        }
    }

    #[inline]
    fn lookup(&mut self, address: Address) -> Option<B256> {
        if self.account_diffs.is_empty() {
            return None;
        }
        if let Some(map) = self.by_address.as_ref() {
            return map.get(&address).copied().filter(|h| !h.is_zero());
        }
        self.lookups = self.lookups.saturating_add(1);
        if self.lookups >= 2
            && self.lookups.saturating_mul(self.account_diffs.len())
                >= ACCOUNT_CODEHASH_INDEX_WORK_THRESHOLD
        {
            let mut map = HashMap::with_capacity(self.account_diffs.len());
            for acct in self.account_diffs {
                map.entry(acct.address).or_insert(acct.next_codehash);
            }
            let found = map.get(&address).copied().filter(|h| !h.is_zero());
            self.by_address = Some(map);
            return found;
        }
        self.account_diffs
            .iter()
            .find(|a| a.address == address)
            .map(|a| a.next_codehash)
            .filter(|h| !h.is_zero())
    }
}

fn resolve_codehash_for_address(
    address: Address,
    deployed_codes: &HashMap<B256, Bytes>,
    codehash_index: &mut AccountCodehashIndex<'_>,
    post_state: Option<&CanonicalStateReader>,
) -> B256 {
    if let Some(codehash) = codehash_index.lookup(address) {
        return codehash;
    }
    if let Some(reader) = post_state
        && let Ok(Some(info)) = reader.basic_account(address)
    {
        return info.normalized_code_hash();
    }
    let _ = deployed_codes;
    KECCAK256_EMPTY
}

fn resolve_bytecode_for_address(
    address: Address,
    codehash: B256,
    deployed_codes: &HashMap<B256, Bytes>,
    post_state: Option<&CanonicalStateReader>,
) -> Option<Bytes> {
    if let Some(code) = deployed_codes.get(&codehash) {
        return Some(Bytes::clone(code));
    }
    if codehash != KECCAK256_EMPTY
        && !codehash.is_zero()
        && let Some(reader) = post_state
        && let Ok(code) = reader.code_by_hash(codehash)
    {
        return Some(code.original_bytes());
    }
    let _ = address;
    None
}

fn resolve_created_effective_code(
    created: &CreatedContractSignal,
    deployed_codes: &HashMap<B256, Bytes>,
    post_state: Option<&CanonicalStateReader>,
) -> (Bytes, Option<Address>, Option<B256>) {
    if let Some(target) = created.eip1167_target {
        if let Some(reader) = post_state
            && let Ok(Some(info)) = reader.basic_account(target)
        {
            let h = info.normalized_code_hash();
            if let Some(code) = deployed_codes.get(&h) {
                return (Bytes::clone(code), Some(target), Some(h));
            }
            if let Ok(sim_code) = reader.code_by_hash(h) {
                return (sim_code.original_bytes(), Some(target), Some(h));
            }
        }
        return (Bytes::clone(&created.bytecode), Some(target), None);
    }
    (Bytes::clone(&created.bytecode), None, None)
}

fn probe_address_view(
    session: &mut Evm2ReplaySession<'_, CanonicalStateReader>,
    target: Address,
    calldata: Bytes,
) -> Option<Address> {
    let out = session
        .static_view_call_with_caller(
            hpm_sim::DEFAULT_VIEW_CALLER,
            target,
            calldata,
            TIER2_PROBE_GAS_LIMIT,
        )
        .ok()?;
    let bytes = out.output.as_ref();
    if bytes.len() < 32 {
        return None;
    }
    let addr_slice = bytes.get(12..32)?;
    let addr = Address::from_slice(addr_slice);
    if addr.is_zero() { None } else { Some(addr) }
}

fn copy_discovered_entity_kind(entity: &DiscoveredEntityKind) -> DiscoveredEntityKind {
    match entity {
        DiscoveredEntityKind::AmmPool {
            address,
            singleton_pool_id,
            pool_kind_tag,
            wire_abi,
            tokens,
            trust_tier,
        } => DiscoveredEntityKind::AmmPool {
            address: *address,
            singleton_pool_id: *singleton_pool_id,
            pool_kind_tag: *pool_kind_tag,
            wire_abi: *wire_abi,
            tokens: {
                let mut copy = Vec::with_capacity(tokens.len());
                copy.extend_from_slice(tokens);
                copy
            },
            trust_tier: *trust_tier,
        },
        DiscoveredEntityKind::BridgeContract {
            protocol_tag,
            address,
            role,
        } => DiscoveredEntityKind::BridgeContract {
            protocol_tag: *protocol_tag,
            address: *address,
            role: *role,
        },
        DiscoveredEntityKind::LendingMarket {
            protocol_id,
            market_address,
            market_id,
            collateral_asset,
            debt_asset,
        } => DiscoveredEntityKind::LendingMarket {
            protocol_id: *protocol_id,
            market_address: *market_address,
            market_id: *market_id,
            collateral_asset: *collateral_asset,
            debt_asset: *debt_asset,
        },
        DiscoveredEntityKind::VaultContract {
            address,
            underlying_asset,
            share_token,
        } => DiscoveredEntityKind::VaultContract {
            address: *address,
            underlying_asset: *underlying_asset,
            share_token: *share_token,
        },
        DiscoveredEntityKind::OracleFeed {
            address,
            feed_id,
            base_asset,
            quote_asset,
        } => DiscoveredEntityKind::OracleFeed {
            address: *address,
            feed_id: *feed_id,
            base_asset: *base_asset,
            quote_asset: *quote_asset,
        },
        DiscoveredEntityKind::GovernanceOrTimelock {
            address,
            min_delay_secs,
        } => DiscoveredEntityKind::GovernanceOrTimelock {
            address: *address,
            min_delay_secs: *min_delay_secs,
        },
    }
}

fn copy_discovered_record(rec: &DiscoveredEntityRecord) -> DiscoveredEntityRecord {
    DiscoveredEntityRecord {
        chain_id: rec.chain_id,
        block_number: rec.block_number,
        block_hash: rec.block_hash,
        tx_hash: rec.tx_hash,
        codehash: rec.codehash,
        impl_address: rec.impl_address,
        impl_codehash: rec.impl_codehash,
        safety_flags: rec.safety_flags,
        entity: copy_discovered_entity_kind(&rec.entity),
        pool_params: rec.pool_params,
    }
}

fn copy_rejected_record(rec: &RejectedContractRecord) -> RejectedContractRecord {
    RejectedContractRecord {
        address: rec.address,
        codehash: rec.codehash,
        diag_code_u16: rec.diag_code_u16,
        reason: String::from(rec.reason.as_str()),
    }
}

/// Computes `keccak256` of `bytes` (re-exported convenience for bytecode pinning).
#[must_use]
pub fn bytecode_keccak256(bytes: &[u8]) -> B256 {
    keccak256(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{ExtractionWatchSets, ThreeChannelExtractor};
    use alloy_primitives::LogData;
    use alloy_primitives::U256;
    use hpm_domain::BlockRef;
    use hpm_exex_core::{AccountDiff, AccountTransitionKind, DeployedCodeDiff};

    fn make_frame(chain: Chain, block_number: u64) -> CanonicalBlockFrame {
        CanonicalBlockFrame {
            header: BlockRef {
                chain,
                number: block_number,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0x99),
                state_root: B256::repeat_byte(0xBB),
                timestamp: 1_793_901_700,
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: B256::repeat_byte(0xCC),
            timestamp_ms: None,
            transactions: Vec::new(),
        }
    }

    #[test]
    fn unknown_heuristic_pool_is_quarantined_and_never_active_pool_eligible() {
        // Synthetic bytecode containing PUSH4 getReserves, PUSH4 token0, PUSH4 token1, STOP.
        let mut code = Vec::new();
        code.extend_from_slice(&[0x63, 0x09, 0x02, 0xf1, 0xac]); // getReserves()
        code.extend_from_slice(&[0x63, 0x0d, 0xfe, 0x16, 0x81]); // token0()
        code.extend_from_slice(&[0x63, 0xd2, 0x12, 0x20, 0xa7]); // token1()
        code.push(0x00); // STOP
        let bytes = Bytes::from(code);
        let codehash = keccak256(&bytes);
        let pool_addr = Address::repeat_byte(0x77);

        let fp = scan_bytecode_selectors(bytes.as_ref());
        assert_eq!(
            fp.classify_heuristic_pool_kind(),
            Some((PoolKindTag::UniV2, SwapWireAbi::UniV2))
        );

        let frame = make_frame(Chain::Base, 100);
        let diff = BundleDiffView {
            first_block: 100,
            account_diffs: vec![AccountDiff {
                address: pool_addr,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: codehash,
            }],
            storage_diffs: Vec::new(),
            deployed_codes: vec![DeployedCodeDiff {
                codehash,
                bytecode: Bytes::clone(&bytes),
            }],
            receipt_logs: Vec::new(),
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let extracted = extractor
            .extract_block(
                &frame,
                &diff,
                &ExtractionWatchSets::for_chain(Chain::Base),
                None,
            )
            .expect("extract");

        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("discover");

        assert_eq!(outcome.records.len(), 1);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.diag_code() == hpm_domain::DiagCode::W9250),
            "must emit W9250 quarantine warning"
        );
        let (_, rec) = outcome.records.first().expect("one heuristic record");
        assert!(
            !rec.is_active_pool_eligible(),
            "UnverifiedHeuristic MUST NEVER be admitted to PoolBitmaps::active_pools"
        );
        assert!(
            !rec.to_pool_flags(InitialLiquidity::NonZero)
                .contains(PoolFlags::ACTIVE)
        );
        assert!(
            !rec.to_pool_flags(InitialLiquidity::NonZero)
                .contains(PoolFlags::VERIFIED_CODEHASH)
        );
    }

    #[test]
    fn selfdestruct_and_eip7702_and_unknown_v4_hook_enforce_fail_closed_guards() {
        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let v4_manager = Address::repeat_byte(0x44);
        engine.register_factory(FactoryWatchRecord {
            address: AddressBytes::from(v4_manager),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV4),
            wire_abi: SwapWireAbi::UniV4Singleton.as_u8(),
            protocol_id: ProtocolId::UniswapV4.as_u8(),
            version: ProtocolVersion::V4.as_u8(),
            singleton_group: 1,
            trust_tier: DiscoveryTrustTier::ManifestPinned,
        });

        let c0 = Address::repeat_byte(0x01);
        let c1 = Address::repeat_byte(0x02);
        // Hook with BEFORE_SWAP_RETURNS_DELTA bit set (0x0008), not in allowlist -> Denied!
        let bad_hook = Address::new([
            0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x08,
        ]);
        let init_ev = uni_v4_abi::Initialize {
            id: B256::repeat_byte(0x55),
            currency0: c0,
            currency1: c1,
            fee: alloy_primitives::Uint::<24, 1>::from(3000u32),
            tickSpacing: alloy_primitives::Signed::<24, 1>::try_from(60i32).expect("i24"),
            hooks: bad_hook,
            sqrtPriceX96: alloy_primitives::Uint::<160, 3>::from(1u128 << 96),
            tick: alloy_primitives::Signed::<24, 1>::try_from(0i32).expect("i24"),
        };
        let log_data: LogData = init_ev.encode_log_data();
        let receipt_log = CommittedReceiptLog {
            block_number: 200,
            tx_index: 0,
            tx_hash: B256::repeat_byte(0x91),
            log_index: 0,
            address: v4_manager,
            topics: log_data.topics().iter().copied().collect(),
            data: log_data.data,
        };

        let trap_pool = Address::repeat_byte(0x88);
        let trap_code = Bytes::from_static(&[0x63, 0x09, 0x02, 0xf1, 0xac, 0xff]); // SELFDESTRUCT
        let trap_hash = keccak256(&trap_code);

        let frame = make_frame(Chain::Base, 200);
        let diff = BundleDiffView {
            first_block: 200,
            account_diffs: vec![AccountDiff {
                address: trap_pool,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: trap_hash,
            }],
            storage_diffs: Vec::new(),
            deployed_codes: vec![DeployedCodeDiff {
                codehash: trap_hash,
                bytecode: Bytes::clone(&trap_code),
            }],
            receipt_logs: vec![receipt_log],
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.known_factories.insert(v4_manager);
        let extracted = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");

        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("discover");

        // Trap pool rejected with E3033
        assert!(engine.rejected_contracts().contains_key(&trap_pool));
        assert_eq!(engine.rejected_contracts()[&trap_pool].diag_code_u16, 3033);

        // UniV4 pool discovered with HOOK_SAFE cleared!
        assert_eq!(outcome.records.len(), 1);
        let (_, v4_rec) = outcome.records.first().expect("one v4 record");
        assert_eq!(v4_rec.safety_flags & SAFETY_FLAG_HOOK_SAFE, 0);
        assert!(
            !v4_rec
                .to_pool_flags(InitialLiquidity::NonZero)
                .contains(PoolFlags::HOOK_SAFE)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies spoofed vs authentic Solidly and Curve registry emitters"
    )]
    fn d1_01_spoofed_registry_emitters_cannot_register_verified_child_factories() {
        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let attacker_contract = Address::repeat_byte(0xEE);
        let evil_solidly_factory = Address::repeat_byte(0xE1);
        let evil_curve_factory = Address::repeat_byte(0xE2);

        let approve_data: LogData = disc_sol::Approve {
            poolFactory: evil_solidly_factory,
            votingRewardsFactory: Address::repeat_byte(0x11),
            gaugeFactory: Address::repeat_byte(0x12),
        }
        .encode_log_data();
        let addr_mod_data: LogData = disc_sol::AddressModified {
            id: U256::from(1u64),
            newAddress: evil_curve_factory,
            version: U256::from(1u64),
        }
        .encode_log_data();

        // Also test authentic Curve AddressProviderNG & authentic SolidlyFactoryRegistry!
        let authentic_solidly_registry = Address::repeat_byte(0x71);
        engine.register_solidly_factory_registry(
            authentic_solidly_registry,
            DiscoveryTrustTier::ManifestPinned,
        );
        let legit_solidly_factory = Address::repeat_byte(0x72);
        let legit_approve_data: LogData = disc_sol::Approve {
            poolFactory: legit_solidly_factory,
            votingRewardsFactory: Address::repeat_byte(0x21),
            gaugeFactory: Address::repeat_byte(0x22),
        }
        .encode_log_data();

        let legit_curve_factory = Address::repeat_byte(0x73);
        let legit_curve_data: LogData = disc_sol::AddressModified {
            id: U256::from(3u64),
            newAddress: legit_curve_factory,
            version: U256::from(2u64),
        }
        .encode_log_data();

        let frame = make_frame(Chain::Base, 300);
        let diff = BundleDiffView {
            first_block: 300,
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 300,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0xA1),
                    log_index: 0,
                    address: attacker_contract,
                    topics: approve_data.topics().iter().copied().collect(),
                    data: approve_data.data,
                },
                CommittedReceiptLog {
                    block_number: 300,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0xA1),
                    log_index: 1,
                    address: attacker_contract,
                    topics: addr_mod_data.topics().iter().copied().collect(),
                    data: addr_mod_data.data,
                },
                CommittedReceiptLog {
                    block_number: 300,
                    tx_index: 1,
                    tx_hash: B256::repeat_byte(0xA2),
                    log_index: 2,
                    address: authentic_solidly_registry,
                    topics: legit_approve_data.topics().iter().copied().collect(),
                    data: legit_approve_data.data,
                },
                CommittedReceiptLog {
                    block_number: 300,
                    tx_index: 2,
                    tx_hash: B256::repeat_byte(0xA3),
                    log_index: 3,
                    address: hpm_protocols::amm_registry::CURVE_ADDRESS_PROVIDER_NG,
                    topics: legit_curve_data.topics().iter().copied().collect(),
                    data: legit_curve_data.data,
                },
            ],
            ..BundleDiffView::default()
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let watch = ExtractionWatchSets::for_chain(Chain::Base);
        let extracted = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");
        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("process");

        assert!(
            !engine.factories().contains_key(&evil_solidly_factory),
            "spoofed Approve emitter MUST NOT register a child factory"
        );
        assert!(
            !engine.factories().contains_key(&evil_curve_factory),
            "spoofed AddressModified emitter MUST NOT register a child factory"
        );
        assert_eq!(
            engine
                .factories()
                .get(&legit_solidly_factory)
                .map(|f| f.trust_tier),
            Some(DiscoveryTrustTier::RegistryVerified)
        );
        assert_eq!(
            engine
                .factories()
                .get(&legit_curve_factory)
                .map(|f| f.trust_tier),
            Some(DiscoveryTrustTier::RegistryVerified)
        );
        assert_eq!(outcome.undo.inserted_factories.len(), 2);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies missing bytecode, unresolved clone, and verified bytecode safety gates"
    )]
    fn d1_10_missing_pool_or_clone_bytecode_stays_unverified_and_inactive() {
        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let factory = Address::repeat_byte(0x51);
        engine.register_factory(FactoryWatchRecord {
            address: AddressBytes::from(factory),
            pool_kind_tag: pool_kind_to_u8(PoolKindTag::UniV2),
            wire_abi: SwapWireAbi::UniV2.as_u8(),
            protocol_id: ProtocolId::UniswapV2.as_u8(),
            version: ProtocolVersion::V2.as_u8(),
            singleton_group: SINGLETON_GROUP_NONE,
            trust_tier: DiscoveryTrustTier::ManifestPinned,
        });

        let tok0 = Address::repeat_byte(0x01);
        let tok1 = Address::repeat_byte(0x02);
        let pool_no_code = Address::repeat_byte(0x61);
        let pool_unresolved_clone = Address::repeat_byte(0x62);
        let pool_verified_clean = Address::repeat_byte(0x63);
        let missing_clone_impl = Address::repeat_byte(0x64);

        // EIP-1167 minimal proxy pointing to `missing_clone_impl` whose runtime code is absent!
        let mut eip1167_code = Vec::with_capacity(45);
        eip1167_code
            .extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
        eip1167_code.extend_from_slice(missing_clone_impl.as_slice());
        eip1167_code.extend_from_slice(&[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3,
        ]);
        let clone_bytes = Bytes::from(eip1167_code);
        let clone_hash = keccak256(&clone_bytes);

        let clean_bytes = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let clean_hash = keccak256(&clean_bytes);

        let log_no_code: LogData = uni_v2_abi::PairCreated {
            token0: tok0,
            token1: tok1,
            pair: pool_no_code,
            _3: U256::from(1u64),
        }
        .encode_log_data();
        let log_clone: LogData = uni_v2_abi::PairCreated {
            token0: tok0,
            token1: tok1,
            pair: pool_unresolved_clone,
            _3: U256::from(2u64),
        }
        .encode_log_data();
        let log_clean: LogData = uni_v2_abi::PairCreated {
            token0: tok0,
            token1: tok1,
            pair: pool_verified_clean,
            _3: U256::from(3u64),
        }
        .encode_log_data();

        let frame = make_frame(Chain::Base, 400);
        let diff = BundleDiffView {
            first_block: 400,
            account_diffs: vec![
                AccountDiff {
                    address: pool_unresolved_clone,
                    status: AccountTransitionKind::Created,
                    prev_nonce: 0,
                    next_nonce: 1,
                    prev_balance: U256::ZERO,
                    next_balance: U256::ZERO,
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: clone_hash,
                },
                AccountDiff {
                    address: pool_verified_clean,
                    status: AccountTransitionKind::Created,
                    prev_nonce: 0,
                    next_nonce: 1,
                    prev_balance: U256::ZERO,
                    next_balance: U256::ZERO,
                    prev_codehash: KECCAK256_EMPTY,
                    next_codehash: clean_hash,
                },
            ],
            deployed_codes: vec![
                DeployedCodeDiff {
                    codehash: clone_hash,
                    bytecode: Bytes::clone(&clone_bytes),
                },
                DeployedCodeDiff {
                    codehash: clean_hash,
                    bytecode: Bytes::clone(&clean_bytes),
                },
            ],
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 400,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0xB1),
                    log_index: 0,
                    address: factory,
                    topics: log_no_code.topics().iter().copied().collect(),
                    data: log_no_code.data,
                },
                CommittedReceiptLog {
                    block_number: 400,
                    tx_index: 1,
                    tx_hash: B256::repeat_byte(0xB2),
                    log_index: 1,
                    address: factory,
                    topics: log_clone.topics().iter().copied().collect(),
                    data: log_clone.data,
                },
                CommittedReceiptLog {
                    block_number: 400,
                    tx_index: 2,
                    tx_hash: B256::repeat_byte(0xB3),
                    log_index: 2,
                    address: factory,
                    topics: log_clean.topics().iter().copied().collect(),
                    data: log_clean.data,
                },
            ],
            ..BundleDiffView::default()
        };

        let extractor = ThreeChannelExtractor::new(Chain::Base);
        let mut watch = ExtractionWatchSets::for_chain(Chain::Base);
        watch.known_factories.insert(factory);
        let extracted = extractor
            .extract_block(&frame, &diff, &watch, None)
            .expect("extract");
        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("discover");

        assert_eq!(outcome.records.len(), 3);
        let (_, rec_no_code) = outcome.records.first().expect("no_code");
        let (_, rec_clone) = outcome.records.get(1).expect("clone");
        let (_, rec_clean) = outcome.records.get(2).expect("clean");

        // Missing runtime bytecode -> MUST stay unverified and inactive!
        assert!(!rec_no_code.is_active_pool_eligible());
        let flags_no_code = rec_no_code.to_pool_flags(InitialLiquidity::NonZero);
        assert!(!flags_no_code.contains(PoolFlags::VERIFIED_CODEHASH));
        assert!(!flags_no_code.contains(PoolFlags::ACTIVE));

        // EIP-1167 clone whose implementation bytecode could not be read -> MUST stay unverified!
        assert!(!rec_clone.is_active_pool_eligible());
        let flags_clone = rec_clone.to_pool_flags(InitialLiquidity::NonZero);
        assert!(!flags_clone.contains(PoolFlags::VERIFIED_CODEHASH));
        assert!(!flags_clone.contains(PoolFlags::ACTIVE));

        // Pool with verified clean bytecode -> eligible, VERIFIED_CODEHASH + ACTIVE set!
        assert!(rec_clean.is_active_pool_eligible());
        let flags_clean = rec_clean.to_pool_flags(InitialLiquidity::NonZero);
        assert!(flags_clean.contains(PoolFlags::VERIFIED_CODEHASH));
        assert!(flags_clean.contains(PoolFlags::ACTIVE));
    }

    #[test]
    fn beacon_reverse_index_spillover_below_and_above_threshold_preserves_order_and_restore_parity()
    {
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

        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let beacon_small = make_addr(0xB1, 1);
        let beacon_large = make_addr(0xB2, 2);

        // < 16 children: stays inline without promoting HashSet.
        let mut expected_small = Vec::new();
        for i in 1u32..=10 {
            let child = make_addr(0xC1, i);
            expected_small.push(child);
            engine.register_beacon_proxy(beacon_small, child);
        }
        let epoch_small = engine.state_epoch();
        engine.register_beacon_proxy(beacon_small, make_addr(0xC1, 5));
        assert_eq!(
            engine.state_epoch(),
            epoch_small,
            "duplicate child below threshold must not increment state_epoch"
        );
        assert_eq!(
            engine.beacon_children(beacon_small),
            expected_small.as_slice()
        );
        assert!(!engine.beacon_children_sets.contains_key(&beacon_small));

        // >= 16 children: promotes spillover HashSet while preserving exact insertion order.
        let mut expected_large = Vec::new();
        for i in 1u32..=40 {
            let child = make_addr(0xC2, i);
            expected_large.push(child);
            engine.register_beacon_proxy(beacon_large, child);
            if i == 15 || i == 16 || i == 25 {
                // Inject duplicates right before, at, and after the promotion threshold.
                let epoch_before = engine.state_epoch();
                engine.register_beacon_proxy(beacon_large, make_addr(0xC2, 1));
                engine.register_beacon_proxy(beacon_large, child);
                assert_eq!(engine.state_epoch(), epoch_before);
            }
        }
        assert_eq!(
            engine.beacon_children(beacon_large),
            expected_large.as_slice()
        );
        assert!(engine.beacon_children_sets.contains_key(&beacon_large));

        // Round-trip through DiscoveryStateSnapshot and confirm post-restore dedup & ordering.
        let snap = engine.state_snapshot();
        let mut restored = UniversalDiscoveryEngine::for_chain(Chain::Base);
        restored.restore_from_state_snapshot(snap);
        assert!(!restored.beacon_children_sets.contains_key(&beacon_small));
        assert!(restored.beacon_children_sets.contains_key(&beacon_large));

        let epoch_restored = restored.state_epoch();
        restored.register_beacon_proxy(beacon_large, make_addr(0xC2, 16));
        assert_eq!(restored.state_epoch(), epoch_restored);

        let extra_child = make_addr(0xC2, 99);
        expected_large.push(extra_child);
        restored.register_beacon_proxy(beacon_large, extra_child);
        assert_eq!(
            restored.beacon_children(beacon_large),
            expected_large.as_slice()
        );
        assert_eq!(
            restored.beacon_children(beacon_small),
            expected_small.as_slice()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies AccountCodehashIndex below/above threshold, duplicate first-entry-wins parity, and process_block unwind"
    )]
    fn account_codehash_index_work_threshold_and_duplicate_account_diff_parity() {
        use crate::extract::{BlockExtractionResult, ProxySlotMutation, ProxySlotMutationKind};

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
        let make_hash = |tag: u8, id: u32| -> B256 {
            let mut b = [0u8; 32];
            if let Some(first) = b.first_mut() {
                *first = tag;
            }
            let be = id.to_be_bytes();
            if let Some(tail) = b.get_mut(28..32) {
                tail.copy_from_slice(&be);
            }
            B256::new(b)
        };

        // 1. Direct unit check of duplicate-address first-entry-wins semantics both below & above threshold.
        let dup_zero_addr = make_addr(0x50, 1);
        let dup_nonzero_addr = make_addr(0x50, 2);
        let mut diffs = Vec::with_capacity(1_004);
        diffs.push(AccountDiff {
            address: dup_zero_addr,
            status: AccountTransitionKind::Changed,
            prev_nonce: 0,
            next_nonce: 1,
            prev_balance: U256::ZERO,
            next_balance: U256::ZERO,
            prev_codehash: KECCAK256_EMPTY,
            next_codehash: B256::ZERO,
        });
        diffs.push(AccountDiff {
            address: dup_zero_addr,
            status: AccountTransitionKind::Changed,
            prev_nonce: 1,
            next_nonce: 2,
            prev_balance: U256::ZERO,
            next_balance: U256::ZERO,
            prev_codehash: KECCAK256_EMPTY,
            next_codehash: make_hash(0x99, 1),
        });
        diffs.push(AccountDiff {
            address: dup_nonzero_addr,
            status: AccountTransitionKind::Changed,
            prev_nonce: 0,
            next_nonce: 1,
            prev_balance: U256::ZERO,
            next_balance: U256::ZERO,
            prev_codehash: KECCAK256_EMPTY,
            next_codehash: make_hash(0xAA, 1),
        });
        diffs.push(AccountDiff {
            address: dup_nonzero_addr,
            status: AccountTransitionKind::Changed,
            prev_nonce: 1,
            next_nonce: 2,
            prev_balance: U256::ZERO,
            next_balance: U256::ZERO,
            prev_codehash: KECCAK256_EMPTY,
            next_codehash: make_hash(0xBB, 2),
        });
        for i in 3u32..1_003 {
            diffs.push(AccountDiff {
                address: make_addr(0x50, i),
                status: AccountTransitionKind::Changed,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: KECCAK256_EMPTY,
                next_codehash: make_hash(0x51, i),
            });
        }

        // Below threshold: `by_address` stays None.
        let mut idx = AccountCodehashIndex::new(&diffs);
        assert_eq!(idx.lookup(dup_zero_addr), None);
        assert_eq!(idx.lookup(dup_nonzero_addr), Some(make_hash(0xAA, 1)));
        assert!(idx.by_address.is_none());

        // Cross threshold (`lookups * 1_004 >= 16_384` -> at lookup 17): `by_address` materializes
        // and preserves exact first-entry-wins parity.
        for i in 3u32..30 {
            assert_eq!(idx.lookup(make_addr(0x50, i)), Some(make_hash(0x51, i)));
        }
        assert!(idx.by_address.is_some());
        assert_eq!(idx.lookup(dup_zero_addr), None);
        assert_eq!(idx.lookup(dup_nonzero_addr), Some(make_hash(0xAA, 1)));
        assert_eq!(idx.lookup(make_addr(0x50, 999)), Some(make_hash(0x51, 999)));
        assert_eq!(idx.lookup(make_addr(0xEE, 1)), None);

        // 2. End-to-end `process_block` proxy scan parity + exact `apply_undo` unwind.
        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let baseline = engine.state_snapshot();
        let frame = make_frame(Chain::Base, 501);
        let diff = BundleDiffView {
            first_block: 501,
            account_diffs: diffs,
            ..BundleDiffView::default()
        };
        let mut extracted = BlockExtractionResult::default();
        for i in 1u32..=30 {
            extracted.ch2.proxy_slot_mutations.push(ProxySlotMutation {
                address: make_addr(0x60, i),
                kind: ProxySlotMutationKind::Eip1967Impl,
                slot: U256::from(1u64),
                old_target: Address::ZERO,
                new_target: make_addr(0x50, i),
                silent_without_logs: false,
            });
        }
        let outcome = engine
            .process_block(&frame, &diff, &extracted, None)
            .expect("process_block");
        // Proxy 1 targeted dup_zero_addr -> first entry had B256::ZERO -> falls through to KECCAK256_EMPTY.
        assert_eq!(
            engine.proxy_impl_binding(make_addr(0x60, 1)),
            Some((dup_zero_addr, KECCAK256_EMPTY))
        );
        // Proxy 2 targeted dup_nonzero_addr -> first entry had 0xAA..01.
        assert_eq!(
            engine.proxy_impl_binding(make_addr(0x60, 2)),
            Some((dup_nonzero_addr, make_hash(0xAA, 1)))
        );
        assert_eq!(
            engine.proxy_impl_binding(make_addr(0x60, 30)),
            Some((make_addr(0x50, 30), make_hash(0x51, 30)))
        );

        let _ = engine.apply_undo(&outcome.undo);
        assert_eq!(engine.state_snapshot(), baseline);
    }

    #[test]
    fn beacon_reverse_index_matches_bruteforce_across_duplicates_upgrades_and_snapshot_restore() {
        use std::collections::BTreeSet;

        let make_addr = |tag: u8, n: u32| {
            let mut raw = [0u8; 20];
            if let Some(first) = raw.first_mut() {
                *first = tag;
            }
            if let Some(tail) = raw.get_mut(16..20) {
                tail.copy_from_slice(&n.to_be_bytes());
            }
            Address::from(raw)
        };

        let mut engine = UniversalDiscoveryEngine::for_chain(Chain::Base);
        let mut ref_index: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
        let beacon_a = make_addr(0xB0, 1);
        let beacon_b = make_addr(0xB0, 2);
        let beacon_c = make_addr(0xB0, 3);

        let register_both = |eng: &mut UniversalDiscoveryEngine,
                             ref_map: &mut BTreeMap<Address, Vec<Address>>,
                             b: Address,
                             p: Address| {
            eng.register_beacon_proxy(b, p);
            let entry = ref_map.entry(b).or_default();
            if !entry.contains(&p) {
                entry.push(p);
            }
        };

        // 1. Register across promotion boundary (< 16 and >= 16) with duplicates interleaved.
        for i in 0u32..24 {
            register_both(&mut engine, &mut ref_index, beacon_a, make_addr(0xD1, i));
            if i.is_multiple_of(3) {
                register_both(&mut engine, &mut ref_index, beacon_a, make_addr(0xD1, 0));
                register_both(&mut engine, &mut ref_index, beacon_a, make_addr(0xD1, i));
            }
        }
        for i in 0u32..10 {
            register_both(&mut engine, &mut ref_index, beacon_b, make_addr(0xD2, i));
            register_both(&mut engine, &mut ref_index, beacon_b, make_addr(0xD2, i));
        }

        for b in [beacon_a, beacon_b, beacon_c] {
            let expected = ref_index.get(&b).map_or(&[][..], Vec::as_slice);
            assert_eq!(engine.beacon_children(b), expected);
            let actual_set: BTreeSet<Address> = engine.beacon_children(b).iter().copied().collect();
            let expected_set: BTreeSet<Address> = expected.iter().copied().collect();
            assert_eq!(actual_set, expected_set);
        }

        // 2. Adversarial snapshot containing DUPLICATE beacon keys (first >= 16 children, second
        //    < 16 children) AND duplicate child addresses within a single beacon list.
        //    Restoring must merge + deduplicate without desyncing `beacon_children_sets`!
        let mut adversarial_snap = engine.state_snapshot();
        let extra_a = make_addr(0xD1, 99);
        let dup_a = make_addr(0xD1, 5);
        adversarial_snap.beacon_reverse_index.push((
            AddressBytes::from(beacon_a),
            vec![
                AddressBytes::from(dup_a),
                AddressBytes::from(extra_a),
                AddressBytes::from(extra_a),
            ],
        ));
        let dup_c_child = make_addr(0xD3, 1);
        adversarial_snap.beacon_reverse_index.push((
            AddressBytes::from(beacon_c),
            vec![AddressBytes::from(dup_c_child); 20],
        ));

        let mut restored = UniversalDiscoveryEngine::for_chain(Chain::Base);
        restored.restore_from_state_snapshot(adversarial_snap);

        ref_index.entry(beacon_a).or_default().push(extra_a);
        ref_index.entry(beacon_c).or_default().push(dup_c_child);

        // Beacon C had 20 copies of 1 address -> deduplicated count is 1 (< 16), NOT promoted.
        assert_eq!(restored.beacon_children(beacon_c), &[dup_c_child]);
        assert!(!restored.beacon_children_sets.contains_key(&beacon_c));

        // Beacon A merged both snapshot entries cleanly and stays promoted in `beacon_children_sets`.
        assert!(restored.beacon_children_sets.contains_key(&beacon_a));
        let post_restore_child = make_addr(0xD1, 100);
        register_both(&mut restored, &mut ref_index, beacon_a, dup_a);
        register_both(&mut restored, &mut ref_index, beacon_a, post_restore_child);

        for b in [beacon_a, beacon_b, beacon_c] {
            let expected = ref_index.get(&b).map_or(&[][..], Vec::as_slice);
            assert_eq!(restored.beacon_children(b), expected);
            let actual_set: BTreeSet<Address> =
                restored.beacon_children(b).iter().copied().collect();
            let expected_set: BTreeSet<Address> = expected.iter().copied().collect();
            assert_eq!(actual_set, expected_set);
        }
    }

    const REF_SELECTORS: [([u8; 4], u128); 22] = [
        (
            [0x09, 0x02, 0xf1, 0xac],
            SelectorFingerprint::BIT_GET_RESERVES,
        ),
        ([0x0d, 0xfe, 0x16, 0x81], SelectorFingerprint::BIT_TOKEN0),
        ([0xd2, 0x12, 0x20, 0xa7], SelectorFingerprint::BIT_TOKEN1),
        ([0x02, 0x2c, 0x0d, 0x9f], SelectorFingerprint::BIT_V2_SWAP),
        (
            [0x22, 0xbe, 0x3d, 0xe1],
            SelectorFingerprint::BIT_SOLIDLY_STABLE,
        ),
        ([0x38, 0x50, 0xc7, 0xbd], SelectorFingerprint::BIT_SLOT0),
        ([0x1a, 0x68, 0x65, 0x02], SelectorFingerprint::BIT_LIQUIDITY),
        (
            [0xd0, 0xc9, 0x3a, 0x7c],
            SelectorFingerprint::BIT_TICK_SPACING,
        ),
        ([0xf3, 0x0d, 0xba, 0x93], SelectorFingerprint::BIT_TICKS),
        (
            [0x53, 0x39, 0xc2, 0x96],
            SelectorFingerprint::BIT_TICK_BITMAP,
        ),
        ([0x38, 0xd5, 0x2e, 0x0f], SelectorFingerprint::BIT_ASSET),
        (
            [0x01, 0xe1, 0xd1, 0x14],
            SelectorFingerprint::BIT_TOTAL_ASSETS,
        ),
        (
            [0x07, 0xa2, 0xd1, 0x3a],
            SelectorFingerprint::BIT_CONVERT_TO_ASSETS,
        ),
        (
            [0xef, 0x8b, 0x30, 0xf7],
            SelectorFingerprint::BIT_PREVIEW_DEPOSIT,
        ),
        (
            [0x4c, 0xda, 0xd5, 0x06],
            SelectorFingerprint::BIT_PREVIEW_REDEEM,
        ),
        (
            [0xc6, 0x61, 0x06, 0x57],
            SelectorFingerprint::BIT_CURVE_COINS,
        ),
        (
            [0x49, 0x03, 0xb0, 0xd1],
            SelectorFingerprint::BIT_CURVE_BALANCES,
        ),
        ([0xf4, 0x46, 0xc1, 0xd0], SelectorFingerprint::BIT_CURVE_A),
        (
            [0x7b, 0x4c, 0x9b, 0x2e],
            SelectorFingerprint::BIT_LB_ACTIVE_ID,
        ),
        (
            [0x05, 0x28, 0x82, 0xf9],
            SelectorFingerprint::BIT_LB_ACTIVE_ID,
        ),
        (
            [0x3f, 0x43, 0x84, 0xe0],
            SelectorFingerprint::BIT_LB_BIN_STEP,
        ),
        (
            [0x0b, 0x79, 0xd6, 0xc0],
            SelectorFingerprint::BIT_LB_GET_BIN,
        ),
    ];

    fn ref_scan_bytecode_selectors(runtime_bytecode: &[u8]) -> SelectorFingerprint {
        let mut bits: u128 = 0;
        let mut pc = 0usize;
        while let Some(&opcode) = runtime_bytecode.get(pc) {
            if opcode == 0x63 {
                if let Some(sel_slice) =
                    runtime_bytecode.get(pc.saturating_add(1)..pc.saturating_add(5))
                    && let Ok(sel) = <[u8; 4]>::try_from(sel_slice)
                {
                    for &(known, bit) in &REF_SELECTORS {
                        if known == sel {
                            bits |= bit;
                            break;
                        }
                    }
                }
                pc = pc.saturating_add(5);
                continue;
            }
            let step = if (0x60..=0x7F).contains(&opcode) {
                usize::from(opcode.wrapping_sub(0x60)).saturating_add(2)
            } else {
                1
            };
            pc = pc.saturating_add(step);
        }
        SelectorFingerprint(bits)
    }

    #[test]
    fn selector_lut_matches_reference_all_22_selectors_and_rejects_unknowns() {
        let populated = SELECTOR_LUT.iter().filter(|&&(k, _)| k != 0).count();
        assert_eq!(populated, REF_SELECTORS.len());

        for (slot_idx, &(key, mask)) in SELECTOR_LUT.iter().enumerate() {
            if key != 0 {
                let hashed = usize::try_from(key.wrapping_mul(SELECTOR_HASH_MAGIC) >> 27)
                    .expect("5-bit slot index");
                assert_eq!(hashed, slot_idx);
                assert_ne!(mask, 0);
            } else {
                assert_eq!(mask, 0);
            }
        }

        for &(sel, expected_bit) in &REF_SELECTORS {
            let sel_u32 = u32::from_be_bytes(sel);
            assert_eq!(u128::from(selector_to_bit_u32(sel_u32)), expected_bit);

            // Check across every alignment offset 0..=40 (crossing 8-byte, 32-byte, and tail lanes).
            for pad in [0usize, 1, 7, 8, 15, 31, 32, 59, 60, 64, 140] {
                let mut code = vec![0x5b_u8; pad]; // JUMPDEST prefix
                code.push(0x63);
                code.extend_from_slice(&sel);
                code.resize(pad.saturating_add(96), 0x00);
                assert_eq!(
                    scan_bytecode_selectors(&code),
                    SelectorFingerprint(expected_bit)
                );
            }
        }

        assert_eq!(selector_to_bit_u32(0), 0);
        assert_eq!(selector_to_bit_u32(u32::MAX), 0);

        let mut rng = 0x1234_5678_9ABC_DEF0_u64;
        for _ in 0..10_000 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let sel_u32 = u32::try_from(rng >> 32).expect("upper 32 bits");
            let sel_bytes = sel_u32.to_be_bytes();
            let expected = REF_SELECTORS
                .iter()
                .find_map(|&(k, b)| (k == sel_bytes).then_some(b))
                .unwrap_or(0);
            assert_eq!(u128::from(selector_to_bit_u32(sel_u32)), expected);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive parity suite covering short/tail boundaries, PUSH1..PUSH32 immediate spoofing, periodic Ambiguous fallback, and deterministic fuzzing"
    )]
    fn scan_bytecode_selectors_swar_parity_boundaries_immediates_and_fuzz() {
        let slot0 = [0x38_u8, 0x50, 0xc7, 0xbd];

        // 1. Short lengths and truncated trailing PUSH4 across the 64-byte SWAR threshold.
        for len in 0..=96 {
            let empty = vec![0x5b_u8; len];
            assert_eq!(
                scan_bytecode_selectors(&empty),
                ref_scan_bytecode_selectors(&empty)
            );

            if len >= 1 {
                let mut trunc = vec![0x5b_u8; len];
                for tail in 1..=5.min(len) {
                    let pos = len.saturating_sub(tail);
                    if let Some(slot) = trunc.get_mut(pos) {
                        *slot = 0x63;
                    }
                    for (j, &b) in slot0.iter().enumerate() {
                        if let Some(dst) = trunc.get_mut(pos.saturating_add(1).saturating_add(j)) {
                            *dst = b;
                        }
                    }
                    assert_eq!(
                        scan_bytecode_selectors(&trunc),
                        ref_scan_bytecode_selectors(&trunc),
                        "length={len} tail={tail}"
                    );
                }
            }
        }

        // 2. Spoofed `0x63 <slot0>` inside EVERY PUSH1..PUSH32 immediate at both start==0 and
        //    LOCAL_WINDOW (> 128 bytes) positions, plus a real PUSH4 immediately following.
        for push_op in 0x60_u8..=0x7F {
            let imm_len = usize::from(push_op.wrapping_sub(0x60)).saturating_add(1);
            for prefix_len in [20usize, 180, 191, 192, 223, 224] {
                for spoof_off in 0..imm_len {
                    let mut code = vec![0x5b_u8; prefix_len];
                    code.push(push_op);
                    let imm_start = code.len();
                    code.resize(imm_start.saturating_add(imm_len), 0xAA);
                    if let Some(p) = code.get_mut(imm_start.saturating_add(spoof_off)) {
                        *p = 0x63;
                    }
                    for (j, &b) in slot0.iter().enumerate() {
                        let idx = imm_start
                            .saturating_add(spoof_off)
                            .saturating_add(1)
                            .saturating_add(j);
                        if idx < imm_start.saturating_add(imm_len)
                            && let Some(p) = code.get_mut(idx)
                        {
                            *p = b;
                        }
                    }
                    code.extend_from_slice(&[0x5b; 40]);
                    assert_eq!(
                        scan_bytecode_selectors(&code),
                        ref_scan_bytecode_selectors(&code),
                        "spoof push_op={push_op:#x} prefix={prefix_len} off={spoof_off}"
                    );

                    // Now append a genuine PUSH4 right after the PUSH immediate.
                    let mut with_real = code;
                    with_real.insert(imm_start.saturating_add(imm_len), 0x63);
                    with_real.splice(
                        imm_start.saturating_add(imm_len).saturating_add(1)
                            ..imm_start.saturating_add(imm_len).saturating_add(1),
                        slot0,
                    );
                    assert_eq!(
                        scan_bytecode_selectors(&with_real),
                        ref_scan_bytecode_selectors(&with_real),
                        "real-after-push push_op={push_op:#x} prefix={prefix_len} off={spoof_off}"
                    );
                }
            }
        }

        // 3. Adversarial periodic PUSH streams exercising `BoundaryVerdict::Ambiguous` fallback.
        for (fill_op, repeat_counts) in [
            (0x60_u8, &[200usize, 201, 256, 257][..]),
            (0x61_u8, &[240usize, 241, 242][..]),
            (0x7F_u8, &[264usize, 265, 297, 330][..]),
        ] {
            for &count in repeat_counts {
                let mut code = vec![fill_op; count];
                let candidate_pos = code.len();
                code.push(0x63);
                code.extend_from_slice(&slot0);
                code.extend_from_slice(&[0x00; 32]);
                if fill_op == 0x60 && count >= 200 {
                    assert_eq!(
                        check_local_opcode_boundary(&code, candidate_pos),
                        BoundaryVerdict::Ambiguous
                    );
                }
                assert_eq!(
                    scan_bytecode_selectors(&code),
                    ref_scan_bytecode_selectors(&code),
                    "periodic fill={fill_op:#x} count={count}"
                );
            }
        }

        // 4. Deterministic randomized fuzzing across 1,000 bytecodes (sizes 0..=2048).
        let mut rng = 0xCAFE_BABE_DEAD_BEEF_u64;
        let next = |s: &mut u64| -> u64 {
            *s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *s
        };
        for case in 0..1_000_u32 {
            let len = usize::try_from(next(&mut rng) % 2_049).expect("bounded len");
            let mut buf = Vec::with_capacity(len.saturating_add(64));
            for _ in 0..len {
                let r = next(&mut rng);
                // Mix normal opcodes, PUSH1..PUSH32, and frequent 0x63 bytes.
                let b = if r.trailing_zeros() >= 4 {
                    0x63
                } else {
                    u8::try_from((r >> 8) & 0xFF).expect("byte")
                };
                buf.push(b);
            }
            // Inject several real/spoofed known selectors at pseudo-random offsets.
            let inject_count = usize::try_from(next(&mut rng) % 6).expect("bounded");
            for _ in 0..inject_count {
                let sel_idx = usize::try_from(next(&mut rng) % 22).expect("bounded");
                if let Some(&(sel, _)) = REF_SELECTORS.get(sel_idx) {
                    if buf.len() >= 5 {
                        let off = usize::try_from(next(&mut rng)).unwrap_or(0)
                            % buf.len().saturating_sub(4);
                        if let Some(dst) = buf.get_mut(off..off.saturating_add(5))
                            && let Some((first, tail)) = dst.split_first_mut()
                        {
                            *first = 0x63;
                            tail.copy_from_slice(&sel);
                        }
                    } else {
                        buf.push(0x63);
                        buf.extend_from_slice(&sel);
                    }
                }
            }
            assert_eq!(
                scan_bytecode_selectors(&buf),
                ref_scan_bytecode_selectors(&buf),
                "fuzz case={case} len={}",
                buf.len()
            );
        }
    }
}
