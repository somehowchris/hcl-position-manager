//! Live RPC-Only Pool State Hydration across all 9 `PoolKindTag` families (`SPEC-06 §4`,
//! `SPEC-08 §3`).
//!
//! Strictly obeys:
//! - 100% RPC-only via [`hpm_rpc::ErpcClient`] pinned to an EIP-1898 [`SnapshotHeader`]
//!   (`requireCanonical: true`) — ZERO third-party indexer HTTP APIs (`ADR-001`).
//! - Bytecode & codehash verification via `eth_getCode` pinned to `header`, rejecting empty
//!   bytecode, metamorphic `SELFDESTRUCT` (`E3033`), unexpected EIP-7702 delegated EOAs (`E3034`),
//!   and any codehash mismatch against [`hpm_registry::ContractRegistry`] or caller-expected hashes.
//! - Zero `dyn`, zero `unsafe`, zero `f32`/`f64`, zero silent zero-fill on reverted view calls.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, FixedBytes, I256, Signed, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use bytes::Bytes;
use hashbrown::HashMap;
use hpm_domain::{CanonicalWriter, Chain, DiagCode, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::soa::{
    CURVE_FEE_DENOMINATOR, FeeCapViolation, FeeCaps, PPM_DENOMINATOR, WAD_FEE_DENOMINATOR,
    bps_to_ppm, curve_fee_to_ppm_ceil, wad_fee_to_ppm_ceil,
};
use hpm_pool_state::{
    AddressBytes, AeroV2SoA, B256Bytes, BalancerFlavor, BalancerSoA, BinFlavor, CarbonOrder,
    ClmmFlavor, ClmmSoA, CurveCryptoSoA, CurveNgSoA, CurveStableFlavor, CustodyKind,
    DiscreteBinSoA, Erc4626EdgeSoA, FluidDualCurve, GyroFlavor, GyroSoA, HookPolicy, I256Bytes,
    NO_LINKED_POOL, PancakeInfinityPoolKey, PendleLogitSoA, PmmFlavor, PoolBitmaps, PoolFlags,
    PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader,
    PoolVenueMeta, ProactivePmmSoA, RangeU32, ShiftedCpSoA, ShiftedFlavor, SolidlyCurveKind,
    TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2Flavor, UniV2SoA,
    UniV4PoolKey, UniV4SoA, VaultPauseState, WooFiSecondBase, WrapperMode,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi, smardex as smardex_abi,
    solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi,
};
use hpm_protocols::amm_registry::{
    AERO_DYNAMIC_SWAP_FEE_HOOK_BASE, clmm_tick_lens_for_chain, gas_profile_for_wire_abi,
    venue_by_factory_indexed, venues_for_pool_kind,
};
use hpm_registry::{
    ContractRegistry, extract_eip7702_delegate, is_empty_or_zero_codehash,
    scan_evm_bytecode_for_selfdestruct,
};
use hpm_rpc::{
    DEFAULT_CODE_BATCH_CONCURRENCY, ErpcClient, MAX_MULTICALL_CONCURRENCY, MulticallFailurePolicy,
    MulticallRequest, SnapshotHeader,
};
use parking_lot::Mutex;

use crate::abi_ext::singleton_ext;
use crate::abi_ext::{
    balancer_ext, convex_ext, curve_crypto_ext, curve_ng_ext, discrete_bin_ext, pendle_ext,
    pmm_ext, shifted_cp_ext, slipstream_ext, solidly_v2_ext, univ2_ext, univ3_ext,
};
use crate::error::IndexerError;
use crate::store::{IndexerStore, PersistedCodehashRecord};

pub(crate) mod curve;
pub(crate) mod eligibility;
pub(crate) mod native;
pub(crate) mod refresh;
pub(crate) mod singleton;
pub use refresh::ExtendedPoolDelta;
pub(crate) use singleton::infinity_pool_key;
use singleton::{ClmmIdentity, ambient_pool_key, ekubo_pool_key};

/// Uniswap v4 `PoolKey.fee` dynamic-fee flag bit (`0x800000`).
pub const UNIV4_DYNAMIC_FEE_FLAG: u32 = 0x80_0000;

/// Default half-width in `tickBitmap` words hydrated around the active tick for CLMM pools
/// (`±4` words = `2,304` tick-spacing slots around spot).
pub const DEFAULT_ACTIVE_TICK_WINDOW_WORDS: u16 = 4;

/// Default half-width in discrete bins hydrated around `active_id` (`±32` bins).
pub const DEFAULT_ACTIVE_BIN_WINDOW: u16 = 32;

/// Bounded concurrency for `ErpcClient::multicall3_pinned_concurrent` hydration chunks.
const HYDRATION_MULTICALL_CONCURRENCY: usize = 16;

/// Conservative `TickLens.getPopulatedTicksInWord` word count per `Multicall3` batch.
///
/// Dense CLMM pools can hold 100–200+ initialized ticks per 256-bit word (~400k–650k EVM gas per
/// `TickLens` subcall); chunking by 36 words keeps each `eth_call` comfortably below typical node
/// gas caps while executing up to `HYDRATION_MULTICALL_CONCURRENCY` chunks concurrently in 1 RTT.
const TICK_LENS_WORDS_PER_BATCH: usize = 36;

/// EIP-1167 minimal proxy prefix (`363d3d373d3d3d363d73`, 10 bytes).
const EIP1167_PREFIX: [u8; 10] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
/// EIP-1167 minimal proxy suffix (`5af43d82803e903d91602b57fd5bf3`, 15 bytes).
const EIP1167_SUFFIX: [u8; 15] = [
    0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
];

/// Extracts the 20-byte implementation address if `code` is a canonical 45-byte EIP-1167 minimal
/// proxy clone (`363d3d373d3d3d363d73<20-byte-impl>5af43d82803e903d91602b57fd5bf3`).
#[must_use]
pub fn extract_eip1167_implementation(code: &[u8]) -> Option<Address> {
    if code.len() != 45 {
        return None;
    }
    if code.get(..10)? != EIP1167_PREFIX || code.get(30..45)? != EIP1167_SUFFIX {
        return None;
    }
    let impl_slice = code.get(10..30)?;
    let mut raw = [0u8; 20];
    raw.copy_from_slice(impl_slice);
    let addr = Address::new(raw);
    (!addr.is_zero()).then_some(addr)
}

/// Typed per-pool fee-cap lookup key spanning all 9 `PoolKindTag` families.
///
/// Single-contract pools are keyed by their contract address, while singleton Uniswap v4 pools
/// (which share one `PoolManager` / `StateView`) are keyed by their 32-byte `PoolId`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant fee-cap key separating single-contract pools from singleton UniV4 PoolIds"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PoolFeeCapKey {
    /// Single-contract pool (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`, `CurveNg`, `Balancer`,
    /// `Pendle`, `Erc4626`).
    Contract(Address),
    /// Singleton Uniswap v4 pool identified by `keccak256(abi.encode(PoolKey))`.
    UniV4PoolId(B256),
}

impl PoolFeeCapKey {
    /// Maps this typed key to the canonical [`Address`] slot used in [`HydrationRequest::fee_caps`].
    ///
    /// For [`Self::Contract`], returns the contract address unchanged. For [`Self::UniV4PoolId`],
    /// derives a domain-separated 20-byte key from `pool_id` so distinct pools on the same
    /// singleton `PoolManager` never collide.
    #[must_use]
    pub fn to_fee_cap_address(self) -> Address {
        match self {
            Self::Contract(addr) => addr,
            Self::UniV4PoolId(pool_id) => univ4_pool_id_fee_cap_address(pool_id),
        }
    }
}

/// Derives the deterministic domain-separated [`Address`] fee-cap key for a Uniswap v4 `pool_id`.
#[must_use]
pub fn univ4_pool_id_fee_cap_address(pool_id: B256) -> Address {
    let mut w = CanonicalWriter::new("hpm.dev/v1/univ4-fee-cap-key");
    w.write_b256(pool_id);
    let digest = w.finalize();
    let mut bytes = [0u8; 20];
    if let Some(tail) = digest.as_slice().get(12..32) {
        bytes.copy_from_slice(tail);
    }
    Address::new(bytes)
}

/// Derives the canonical [`HydrationRequest::fee_caps`] lookup key for a Uniswap v4 [`UniV4PoolKey`].
///
/// # Errors
///
/// Returns [`IndexerError::Overflow`] if `pool_key` fields exceed `uint24`/`int24` bounds.
pub fn univ4_fee_cap_address(pool_key: &UniV4PoolKey) -> Result<Address, IndexerError> {
    let pool_id = compute_univ4_pool_id(pool_key)?;
    Ok(univ4_pool_id_fee_cap_address(pool_id))
}

/// Hub-token classification for `PoolBitmaps::touching_hubs` (zero bool fields).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary hub-token classification avoiding bool struct fields"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HubTokenClass {
    /// Chain hub token (e.g., `WETH`, `USDC`, `USDT`, `DAI`, `wstETH`, `cbBTC`, `WBTC`).
    Hub,
    /// Non-hub standard token.
    #[default]
    Standard,
}

/// Token metadata seed used when constructing dense [`TokenId`] tables during hydration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokenSeed {
    /// Contract address (`Address::ZERO` for native ETH).
    pub address: Address,
    /// ERC-20 decimals.
    pub decimals: u8,
    /// Hazard flags (`FEE_ON_TRANSFER | REBASING | PAUSABLE`).
    pub flags: TokenFlags,
    /// Custody classification.
    pub custody_kind: CustodyKind,
    /// Approximate base-currency price hint scaled by `1e18` for `liquid_tier_pools` pruning ONLY.
    pub base_price_hint_e18: u128,
    /// Whether pools touching this token belong to `touching_hubs`.
    pub hub_class: HubTokenClass,
}

/// Controls whether CLMM initialized tick pages (`tickBitmap` + `ticks` / `getTickInfo`) and
/// `DiscreteBin` active bin windows (`±32` bins) are hydrated during live pool snapshotting.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed tick/bin page hydration mode ontology avoiding bool config flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TickHydrationMode {
    /// Hydrate active tick window (`[-tick_window_words ..= +tick_window_words]`) and active
    /// discrete bin pages (`±bin_window`) via batched `Multicall3` probes.
    #[default]
    HydrateActiveWindow,
    /// Tier-1 header-only hydration: hydrates compact pool headers across all 14 `PoolKindTag`
    /// partitions without fetching tick bitmap or discrete bin pages (deferring them to Tier-2
    /// [`hydrate_candidate_pages`]).
    HeaderOnly,
    /// Full Tier-1 + Tier-2 upfront hydration of all active CLMM tick pages and discrete bin pages.
    Full,
}

impl TickHydrationMode {
    /// Returns `true` iff Pass-2 tick & discrete-bin pages should be hydrated eagerly.
    #[must_use]
    pub const fn hydrates_pages(self) -> bool {
        !matches!(self, Self::HeaderOnly)
    }
}

/// Controls bytecode codehash verification policy during pool hydration.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed bytecode verification policy avoiding bool config flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BytecodeCheckPolicy {
    /// Always fetch `eth_getCode`, reject empty/SELFDESTRUCT/EIP-7702 bytecode, and verify
    /// against `ContractRegistry` and/or `seed.expected_codehash` whenever supplied.
    #[default]
    VerifyNonEmptyAndPinned,
    /// Strictly require EVERY hydrated pool address to have an explicit pinned codehash in
    /// either `ContractRegistry` or `seed.expected_codehash`.
    RequireExplicitPinForAll,
}

/// Configuration for [`hydrate_pool_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HydrationConfig {
    /// Target EVM network.
    pub chain: Chain,
    /// Bytecode verification strictness.
    pub bytecode_policy: BytecodeCheckPolicy,
    /// Whether to hydrate sparse initialized tick pages for CLMM pools.
    pub tick_mode: TickHydrationMode,
    /// Minimum approximate base-currency TVL (`1e18` scaled units, computed strictly in integer
    /// arithmetic using [`TokenSeed::base_price_hint_e18`]) required for `liquid_tier_pools`.
    /// Set to `0` to include every active non-zero-liquidity pool in `liquid_tier_pools`.
    ///
    /// Only the first read of a pool checks this value. Afterwards a pool that is switched off leaves
    /// the tier, and one that is switched on enters it whatever its value.
    pub min_liquid_tier_e18: u128,
}

impl HydrationConfig {
    /// Creates a production default [`HydrationConfig`] for `chain`.
    #[must_use]
    pub const fn new(chain: Chain) -> Self {
        Self {
            chain,
            bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
            tick_mode: TickHydrationMode::HydrateActiveWindow,
            min_liquid_tier_e18: 0,
        }
    }
}

/// How hydration treats a pool parameter that its pinned read did not return.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-mode hydration strictness avoiding a bool flag"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HydrationStrictness {
    /// Desired-state hydration: no seed fallbacks. A pool whose fee, tick spacing or curve kind
    /// cannot be read at the pinned block, or reads as an invalid value, is left out (`E6001`),
    /// and so is every pool without a supplied fee cap; only kinds with a
    /// [`PoolSeed::fee_cap_address`] can be hydrated.
    ///
    /// A Solidly v2 pool has no fee getter, so its row records its supplied cap as its fee too.
    /// No read checks that cap: the caller's `fee_cap_ppm` read must return the pool's highest
    /// total fee, in ppm, or the replay undercharges.
    FailClosed,
    /// Schema-1.x hydration: a fee, tick spacing or curve kind whose read fails comes from the
    /// seed, a Solidly v2 pool charges its seed fee, and a pool without a supplied fee cap is
    /// capped at its own fee (and left out, `E6001`, when that fee is 100 % or more, such as a
    /// v4 dynamic-fee flag).
    SeedFallback,
}

/// The inputs of one hydration besides the client and the pinned header.
///
/// A query struct: the inputs exceed the seven-parameter limit (design §4, "Lint-shaped types").
#[derive(Clone, Copy, Debug)]
pub struct HydrationRequest<'a> {
    /// Chain, bytecode policy, tick mode and liquid-tier floor.
    pub config: HydrationConfig,
    /// Treatment of unreadable pool parameters and of pools without a fee cap.
    pub strictness: HydrationStrictness,
    /// Token metadata seeds.
    pub tokens: &'a [TokenSeed],
    /// Pool seeds.
    pub pools: &'a [PoolSeed],
    /// Fee caps in ppm keyed by [`PoolSeed::fee_cap_address`]: the highest fee each pool can
    /// charge, read by the caller at the same header through the `fee_cap_ppm` template of the
    /// provider venue that names the pool's kind. Hydration reads no fee-cap selector itself;
    /// caps under any other key are ignored.
    pub fee_caps: &'a BTreeMap<Address, u32>,
    /// Registry whose codehashes pin pool bytecode, when supplied.
    pub registry: Option<&'a ContractRegistry>,
}

/// Vault interface binding for hydrating live Balancer pool balances (`M16`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-version Balancer Vault balance-getter ontology (V2 IVault vs V3 IVaultExtension)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BalancerVaultBinding {
    /// Balancer V2: queries canonical `IVault.getPoolTokens(poolId)`.
    V2 {
        /// Balancer V2 `Vault` contract address.
        vault: Address,
        /// 32-byte Balancer V2 `poolId`.
        pool_id: B256,
    },
    /// Balancer V3: queries canonical `IVaultExtension.getPoolTokenInfo(pool)`.
    V3 {
        /// Balancer V3 `Vault` / `VaultExtension` contract address.
        vault: Address,
    },
}

impl BalancerVaultBinding {
    /// Returns the underlying Vault contract address queried for pool balances.
    #[must_use]
    pub const fn vault_address(self) -> Address {
        match self {
            Self::V2 { vault, .. } | Self::V3 { vault } => vault,
        }
    }
}

/// Closed seed enum enumerating all 14 `PoolKindTag` families supported by RPC-only hydration.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 14-family pool hydration seed matching hpm_pool_state::PoolKindTag 1:1"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolSeed {
    /// Uniswap v2 / Sushi v2 constant-product pair.
    UniV2 {
        /// Pair contract address.
        address: Address,
        /// Token 0 address.
        token0: Address,
        /// Token 1 address.
        token1: Address,
        /// Swap fee in basis points (e.g. `30`).
        fee_bps: u16,
        /// Estimated swap gas overhead.
        gas_overhead: u32,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Aerodrome / Velodrome Solidly v2 pool (volatile or stable).
    AeroV2 {
        /// Pool contract address.
        address: Address,
        /// Token 0 address.
        token0: Address,
        /// Token 1 address.
        token1: Address,
        /// Default curve kind (overridden onchain by `stable()` probe when returned).
        curve_kind: SolidlyCurveKind,
        /// Fee in parts per million (`1_000_000 = 100%`).
        fee_ppm: u32,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Uniswap v3 / `PancakeSwap` v3 concentrated-liquidity pool.
    UniV3 {
        /// Pool contract address.
        address: Address,
        /// Token 0 address.
        token0: Address,
        /// Token 1 address.
        token1: Address,
        /// Fallback fee in ppm (overridden by onchain `fee()` when returned).
        fee_ppm: u32,
        /// Fallback tick spacing (overridden by onchain `tickSpacing()` when returned).
        tick_spacing: i32,
        /// Half-width in `tickBitmap` words around active tick to hydrate (`0` = none).
        tick_window_words: u16,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Aerodrome / Velodrome Slipstream CL pool.
    AeroCl {
        /// Pool contract address.
        address: Address,
        /// Token 0 address.
        token0: Address,
        /// Token 1 address.
        token1: Address,
        /// Fallback fee in ppm.
        fee_ppm: u32,
        /// Fallback tick spacing.
        tick_spacing: i32,
        /// Half-width in `tickBitmap` words around active tick to hydrate.
        tick_window_words: u16,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Uniswap v4 singleton pool hydrated via `StateView`.
    UniV4 {
        /// `StateView` lens contract address.
        state_view: Address,
        /// Singleton `PoolManager` contract address stored in `ClmmSoA::addresses`.
        pool_manager: Address,
        /// Canonical 5-field `PoolKey`.
        pool_key: UniV4PoolKey,
        /// Mandatory hook safety classification.
        hook_policy: HookPolicy,
        /// Half-width in `tickBitmap` words around active tick to hydrate.
        tick_window_words: u16,
        /// Optional pinned runtime bytecode `keccak256` for `state_view`.
        expected_codehash: Option<B256>,
    },
    /// Curve `StableSwap`-NG / `CryptoSwap` multi-coin pool.
    CurveNg {
        /// Pool contract address.
        address: Address,
        /// Ordered coin addresses (`index 0..n`).
        coins: Vec<Address>,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Balancer v2 / v3 weighted or stable pool.
    Balancer {
        /// Pool contract address.
        address: Address,
        /// Vault binding specifying canonical V2 `IVault.getPoolTokens(poolId)` or V3
        /// `IVaultExtension.getPoolTokenInfo(pool)` balance retrieval (`M16`).
        vault_binding: BalancerVaultBinding,
        /// Ordered pool token addresses.
        tokens: Vec<Address>,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Finalized native `CoW` AMM `BPool`.
    CowBPool {
        /// Pool contract address.
        address: Address,
        /// Ordered final tokens.
        tokens: Vec<Address>,
    },
    /// Pendle v3/v4 logit AMM market.
    Pendle {
        /// Pendle market address.
        market: Address,
        /// Standardized Yield (SY) token address.
        sy: Address,
        /// Principal Token (PT) address.
        pt: Address,
        /// Router address passed to `PendleMarketV3.readState(router)`.
        router: Address,
        /// Initial anchor parameter (`1e18` fixed-point, e.g. from `CreateNewMarket` event).
        initial_anchor: i128,
        /// Optional pinned runtime bytecode `keccak256` for `market`.
        expected_codehash: Option<B256>,
    },
    /// ERC-4626 / LST directed vault conversion edge.
    Erc4626 {
        /// Vault contract address.
        vault: Address,
        /// Underlying asset token address.
        asset: Address,
        /// Receipt share token address (typically equal to `vault`).
        share: Address,
        /// Entry fee in bps.
        entry_fee_bps: u16,
        /// Exit fee in bps.
        exit_fee_bps: u16,
        /// Operational pause state.
        pause_state: VaultPauseState,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG volatile pool.
    CurveCrypto {
        /// Pool contract address.
        address: Address,
        /// Ordered coin addresses (`2` or `3`).
        coins: Vec<Address>,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Gyroscope 2-CLP / 3-CLP / E-CLP pool backed by Balancer v2/v3 Vault.
    GyroElliptic {
        /// Pool contract address.
        address: Address,
        /// Vault binding (`V2` or `V3`).
        vault_binding: BalancerVaultBinding,
        /// Gyroscope curve flavor (`Gyro2`, `Gyro3`, or `GyroE`).
        flavor: GyroFlavor,
        /// Ordered token addresses (`2` or `3`).
        tokens: Vec<Address>,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Discrete constant-sum bin AMM (Liquidity Book v2.1/v2.2, Maverick v1/v2, Infinity Bin).
    DiscreteBin {
        /// Pool contract address (or `BinPoolManager`).
        address: Address,
        /// Token 0 (`tokenX` / `tokenA`).
        token0: Address,
        /// Token 1 (`tokenY` / `tokenB`).
        token1: Address,
        /// Discrete bin flavor.
        flavor: BinFlavor,
        /// Bin step in bps (LB) or tick spacing (Maverick).
        bin_step: u16,
        /// Optional 32-byte pool key ID (zero for standalone pools).
        pool_key_id: B256,
        /// Half-width in bins around `active_id` hydrated in `Full`/`HydrateActiveWindow` mode.
        bin_window: u16,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Proactive / oracle-guided market maker (DODO DVM/DSP, `WOOFi` sPMM v2.1).
    ProactivePmm {
        /// Pool or `WooPPV2` contract address.
        address: Address,
        /// Base token (token 0).
        token0: Address,
        /// Quote token (token 1).
        token1: Address,
        /// PMM curve flavor (`Dodo` vs. `WooFiSpmm`).
        flavor: PmmFlavor,
        /// Oracle contract address (`WooracleV2` for `WOOFi`, `Address::ZERO` for DODO).
        oracle: Address,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Shifted / virtual-reserve constant product (Fluid DEX, Kyber DMM, `SmarDex`, Bancor, Carbon).
    ShiftedCp {
        /// Pool or controller contract address.
        address: Address,
        /// Token 0 address.
        token0: Address,
        /// Token 1 address.
        token1: Address,
        /// Shifted constant-product flavor.
        flavor: ShiftedFlavor,
        /// Fallback `0 -> 1` swap fee in ppm.
        fee_ppm_01: u32,
        /// Fallback `1 -> 0` swap fee in ppm.
        fee_ppm_10: u32,
        /// Optional pinned runtime bytecode `keccak256`.
        expected_codehash: Option<B256>,
    },
    /// Convex Booster wrapper backed by a Curve LP token.
    ConvexBooster {
        /// Convex Booster contract.
        booster: Address,
        /// Booster pool ID.
        pid: u32,
        /// Underlying Curve LP token.
        lp_token: Address,
        /// Convex deposit token.
        deposit_token: Address,
        /// Verified Curve pool address, or zero if unavailable.
        underlying_curve_pool: Address,
    },
    /// `WooFi` proactive market maker with one or two base tokens.
    WooFi {
        /// `WooPPV2` pool contract.
        address: Address,
        /// First base token.
        base: Address,
        /// Quote token.
        quote: Address,
        /// Optional second base token.
        second_base: Option<Address>,
        /// `WooracleV2` contract.
        oracle: Address,
    },
    /// Ambient singleton liquidity curve.
    Ambient {
        /// `CrocSwapDex` singleton.
        dex: Address,
        /// `CrocQuery` lens for this singleton.
        query: Address,
        /// Base token.
        base: Address,
        /// Quote token.
        quote: Address,
        /// Ambient pool index.
        pool_idx: u128,
    },
    /// Ekubo singleton concentrated-liquidity pool.
    Ekubo {
        /// Ekubo Core singleton.
        core: Address,
        /// First currency.
        token0: Address,
        /// Second currency.
        token1: Address,
        /// Raw Q0.64 swap fee.
        fee: u64,
        /// Native tick spacing.
        tick_spacing: u32,
        /// Pool extension contract.
        extension: Address,
    },
    /// `PancakeSwap` Infinity concentrated-liquidity pool.
    PancakeInfinityCl {
        /// Native Infinity CL pool key.
        key: PancakeInfinityPoolKey,
    },
    /// `PancakeSwap` Infinity bin pool.
    PancakeInfinityBin {
        /// Native Infinity Bin pool key.
        key: PancakeInfinityPoolKey,
        /// Half-width in bins around the active bin.
        bin_window: u16,
    },
}

impl PoolSeed {
    /// Returns the [`PoolKindTag`] corresponding to this seed.
    #[must_use]
    pub const fn kind_tag(&self) -> PoolKindTag {
        match self {
            Self::UniV2 { .. } => PoolKindTag::UniV2,
            Self::AeroV2 { .. } => PoolKindTag::AeroV2,
            Self::UniV3 { .. }
            | Self::Ambient { .. }
            | Self::Ekubo { .. }
            | Self::PancakeInfinityCl { .. } => PoolKindTag::UniV3,
            Self::AeroCl { .. } => PoolKindTag::AeroCl,
            Self::UniV4 { .. } => PoolKindTag::UniV4,
            Self::CurveNg { .. } => PoolKindTag::CurveNg,
            Self::Balancer { .. } | Self::CowBPool { .. } => PoolKindTag::Balancer,
            Self::Pendle { .. } => PoolKindTag::Pendle,
            Self::Erc4626 { .. } | Self::ConvexBooster { .. } => PoolKindTag::Erc4626,
            Self::CurveCrypto { .. } => PoolKindTag::CurveCrypto,
            Self::GyroElliptic { .. } => PoolKindTag::GyroElliptic,
            Self::DiscreteBin { .. } | Self::PancakeInfinityBin { .. } => PoolKindTag::DiscreteBin,
            Self::ProactivePmm { .. } | Self::WooFi { .. } => PoolKindTag::ProactivePmm,
            Self::ShiftedCp { .. } => PoolKindTag::ShiftedCp,
        }
    }

    /// Returns the primary onchain contract address whose runtime bytecode is verified.
    #[must_use]
    pub const fn verification_address(&self) -> Address {
        match self {
            Self::ConvexBooster { booster, .. } => *booster,
            Self::Ambient { dex, .. } => *dex,
            Self::Ekubo { core, .. } => *core,
            Self::PancakeInfinityCl { key } | Self::PancakeInfinityBin { key, .. } => {
                key.pool_manager.to_address()
            }
            Self::WooFi { address, .. }
            | Self::UniV2 { address, .. }
            | Self::AeroV2 { address, .. }
            | Self::UniV3 { address, .. }
            | Self::AeroCl { address, .. }
            | Self::CurveNg { address, .. }
            | Self::Balancer { address, .. }
            | Self::CowBPool { address, .. }
            | Self::CurveCrypto { address, .. }
            | Self::GyroElliptic { address, .. }
            | Self::DiscreteBin { address, .. }
            | Self::ProactivePmm { address, .. }
            | Self::ShiftedCp { address, .. } => *address,
            Self::UniV4 { state_view, .. } => *state_view,
            Self::Pendle { market, .. } => *market,
            Self::Erc4626 { vault, .. } => *vault,
        }
    }

    /// Returns the typed [`PoolFeeCapKey`] uniquely identifying this pool across all 14 families.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Overflow`] only if a `UniV4` seed's `fee` or `tick_spacing`
    /// exceeds Solidity `uint24`/`int24` bounds.
    pub fn fee_cap_key(&self) -> Result<PoolFeeCapKey, IndexerError> {
        match self {
            Self::ConvexBooster { booster, pid, .. } => Ok(PoolFeeCapKey::UniV4PoolId(keccak256(
                (*booster, U256::from(*pid)).abi_encode(),
            ))),
            Self::WooFi {
                address,
                base,
                quote,
                second_base,
                ..
            } => Ok(PoolFeeCapKey::UniV4PoolId(keccak256(
                (*address, *base, *quote, second_base.unwrap_or_default()).abi_encode(),
            ))),
            Self::Ambient {
                base,
                quote,
                pool_idx,
                ..
            } => Ok(PoolFeeCapKey::UniV4PoolId(ambient_pool_key(
                *base, *quote, *pool_idx,
            ))),
            Self::Ekubo {
                token0,
                token1,
                fee,
                tick_spacing,
                extension,
                ..
            } => Ok(PoolFeeCapKey::UniV4PoolId(ekubo_pool_key(
                *token0,
                *token1,
                *fee,
                *tick_spacing,
                *extension,
            ))),
            Self::PancakeInfinityCl { key } | Self::PancakeInfinityBin { key, .. } => {
                Ok(PoolFeeCapKey::UniV4PoolId(infinity_pool_key(key)?))
            }
            Self::UniV2 { address, .. }
            | Self::AeroV2 { address, .. }
            | Self::UniV3 { address, .. }
            | Self::AeroCl { address, .. }
            | Self::CurveNg { address, .. }
            | Self::Balancer { address, .. }
            | Self::CowBPool { address, .. }
            | Self::CurveCrypto { address, .. }
            | Self::GyroElliptic { address, .. }
            | Self::ProactivePmm { address, .. }
            | Self::ShiftedCp { address, .. } => Ok(PoolFeeCapKey::Contract(*address)),
            Self::DiscreteBin {
                address,
                pool_key_id,
                ..
            } => {
                if pool_key_id.is_zero() {
                    Ok(PoolFeeCapKey::Contract(*address))
                } else {
                    Ok(PoolFeeCapKey::UniV4PoolId(*pool_key_id))
                }
            }
            Self::UniV4 { pool_key, .. } => {
                Ok(PoolFeeCapKey::UniV4PoolId(compute_univ4_pool_id(pool_key)?))
            }
            Self::Pendle { market, .. } => Ok(PoolFeeCapKey::Contract(*market)),
            Self::Erc4626 { vault, .. } => Ok(PoolFeeCapKey::Contract(*vault)),
        }
    }

    /// Returns the [`HydrationRequest::fee_caps`] lookup address for ALL 14 `PoolKindTag` families.
    ///
    /// Single-contract pools use their own contract address (`address` / `market` / `vault`);
    /// singleton Uniswap v4 pools use the deterministic domain-separated address derived from
    /// their 32-byte `PoolId` via [`univ4_fee_cap_address`] (`None` only if `pool_key` overflows
    /// `uint24`/`int24`).
    #[must_use]
    pub fn fee_cap_address(&self) -> Option<Address> {
        self.fee_cap_key()
            .ok()
            .map(PoolFeeCapKey::to_fee_cap_address)
    }

    /// Returns any caller-pinned runtime bytecode hash.
    #[must_use]
    pub const fn expected_codehash(&self) -> Option<B256> {
        match self {
            Self::ConvexBooster { .. }
            | Self::WooFi { .. }
            | Self::Ambient { .. }
            | Self::Ekubo { .. }
            | Self::PancakeInfinityCl { .. }
            | Self::PancakeInfinityBin { .. }
            | Self::CowBPool { .. } => None,
            Self::UniV2 {
                expected_codehash, ..
            }
            | Self::AeroV2 {
                expected_codehash, ..
            }
            | Self::UniV3 {
                expected_codehash, ..
            }
            | Self::AeroCl {
                expected_codehash, ..
            }
            | Self::UniV4 {
                expected_codehash, ..
            }
            | Self::CurveNg {
                expected_codehash, ..
            }
            | Self::Balancer {
                expected_codehash, ..
            }
            | Self::Pendle {
                expected_codehash, ..
            }
            | Self::Erc4626 {
                expected_codehash, ..
            }
            | Self::CurveCrypto {
                expected_codehash, ..
            }
            | Self::GyroElliptic {
                expected_codehash, ..
            }
            | Self::DiscreteBin {
                expected_codehash, ..
            }
            | Self::ProactivePmm {
                expected_codehash, ..
            }
            | Self::ShiftedCp {
                expected_codehash, ..
            } => *expected_codehash,
        }
    }
}

#[cfg(test)]
mod remediation_tests;

/// Record explaining why a candidate [`PoolSeed`] was excluded during hydration (never silently
/// zero-filled).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedPoolRecord {
    /// Pool family tag.
    pub protocol_tag: PoolKindTag,
    /// Pool / lens contract address.
    pub address: Address,
    /// The rejection's diagnostic code: `E3031`, `E3033` or `E3034` for a bytecode check, and
    /// `E6001` for a pool refused for its fee cap or whose required pinned reads failed, did not
    /// decode or gave values hydration refuses, in either mode. `None` for a bytecode problem
    /// that names no code and for a pool naming a token missing from the token seeds.
    pub code: Option<DiagCode>,
    /// Human-readable rejection reason.
    pub reason: Cow<'static, str>,
}

/// Result of live RPC-only pool hydration pinned to an EIP-1898 [`SnapshotHeader`].
#[derive(Clone, Debug)]
pub struct HydrationReport {
    /// Immutable validated [`PoolSnapshot`] ready for `hpm-routing` and `rkyv` publication.
    pub snapshot: Arc<PoolSnapshot>,
    /// Canonical pinned block header at which all reads executed.
    pub header: SnapshotHeader,
    /// Number of pools successfully hydrated into `snapshot`.
    pub hydrated_pools: usize,
    /// Pools rejected due to bytecode/codehash mismatch, security checks, or reverted reads.
    pub rejected_pools: Vec<RejectedPoolRecord>,
}

const UNIV4_MAX_UINT24: u32 = 0x00FF_FFFF;
const UNIV4_MIN_INT24: i32 = -8_388_608;
const UNIV4_MAX_INT24: i32 = 8_388_607;

/// Computes the canonical Uniswap v4 32-byte `PoolId = keccak256(abi.encode(PoolKey))`.
///
/// Encodes the fixed 5-word static Solidity tuple `(address, address, uint24, int24, address)`
/// directly into a 160-byte stack buffer with zero heap allocations.
///
/// # Errors
///
/// Returns [`IndexerError::Overflow`] if `key.fee` exceeds `uint24` or `key.tick_spacing`
/// exceeds `int24`.
pub fn compute_univ4_pool_id(key: &UniV4PoolKey) -> Result<B256, IndexerError> {
    if key.fee > UNIV4_MAX_UINT24 {
        return Err(IndexerError::Overflow("UniV4 fee exceeds uint24"));
    }
    if !(UNIV4_MIN_INT24..=UNIV4_MAX_INT24).contains(&key.tick_spacing) {
        return Err(IndexerError::Overflow("UniV4 tick_spacing exceeds int24"));
    }
    let mut buf = [0u8; 160];
    if let Some(dst) = buf.get_mut(12..32) {
        dst.copy_from_slice(&key.currency0.0);
    }
    if let Some(dst) = buf.get_mut(44..64) {
        dst.copy_from_slice(&key.currency1.0);
    }
    if let Some(dst) = buf.get_mut(92..96) {
        dst.copy_from_slice(&key.fee.to_be_bytes());
    }
    if key.tick_spacing < 0
        && let Some(sign_ext) = buf.get_mut(96..124)
    {
        sign_ext.fill(0xFF);
    }
    if let Some(dst) = buf.get_mut(124..128) {
        dst.copy_from_slice(&key.tick_spacing.to_be_bytes());
    }
    if let Some(dst) = buf.get_mut(140..160) {
        dst.copy_from_slice(&key.hooks.0);
    }
    Ok(keccak256(buf))
}

/// Convenience wrapper pinning the latest head block via [`ErpcClient::fetch_snapshot_header`]
/// and hydrating all pools via [`hydrate_pool_snapshot`].
///
/// # Errors
///
/// Returns [`IndexerError`] on RPC transport, canonicality, or snapshot invariant failure.
pub async fn hydrate_latest_pool_snapshot(
    client: &ErpcClient,
    config: &HydrationConfig,
    tokens: &[TokenSeed],
    pools: &[PoolSeed],
    registry: Option<&ContractRegistry>,
) -> Result<HydrationReport, IndexerError> {
    let header = client
        .fetch_snapshot_header(config.chain, BlockNumberOrTag::Latest)
        .await?;
    hydrate_pool_snapshot(client, &header, config, tokens, pools, registry).await
}

/// Hydrates live pool state across all 9 `PoolKindTag` families at a pinned [`SnapshotHeader`]
/// with [`HydrationStrictness::SeedFallback`] and no supplied fee caps (the schema-1.x path).
///
/// Validates runtime bytecode against `registry` when supplied (rejecting empty, `SELFDESTRUCT`,
/// and EIP-7702 code) and returns an immutable validated `Arc<PoolSnapshot>`.
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs, transport failures, or snapshot invariant errors.
pub async fn hydrate_pool_snapshot(
    client: &ErpcClient,
    header: &SnapshotHeader,
    config: &HydrationConfig,
    tokens: &[TokenSeed],
    pools: &[PoolSeed],
    registry: Option<&ContractRegistry>,
) -> Result<HydrationReport, IndexerError> {
    let no_fee_caps = BTreeMap::new();
    let request = HydrationRequest {
        config: *config,
        strictness: HydrationStrictness::SeedFallback,
        tokens,
        pools,
        fee_caps: &no_fee_caps,
        registry,
    };
    hydrate_pool_snapshot_with(client, header, &request).await
}

/// Converts a typed [`PoolFeeCapKey`] map into the canonical [`HydrationRequest::fee_caps`] map.
#[must_use]
pub fn fee_caps_from_keys(
    fee_caps_by_key: &BTreeMap<PoolFeeCapKey, u32>,
) -> BTreeMap<Address, u32> {
    fee_caps_by_key
        .iter()
        .map(|(&key, &cap)| (key.to_fee_cap_address(), cap))
        .collect()
}

/// Convenience wrapper around [`hydrate_pool_snapshot_with`] accepting typed [`PoolFeeCapKey`]
/// entries (covering both single-contract pool addresses and 32-byte Uniswap v4 `PoolId`s).
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs, transport failures, or snapshot invariant errors.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors hydrate_pool_snapshot flat signature with explicit strictness and typed fee-cap map"
)]
pub async fn hydrate_pool_snapshot_with_fee_cap_keys(
    client: &ErpcClient,
    header: &SnapshotHeader,
    config: HydrationConfig,
    strictness: HydrationStrictness,
    tokens: &[TokenSeed],
    pools: &[PoolSeed],
    fee_caps_by_key: &BTreeMap<PoolFeeCapKey, u32>,
    registry: Option<&ContractRegistry>,
) -> Result<HydrationReport, IndexerError> {
    let fee_caps = fee_caps_from_keys(fee_caps_by_key);
    let request = HydrationRequest {
        config,
        strictness,
        tokens,
        pools,
        fee_caps: &fee_caps,
        registry,
    };
    hydrate_pool_snapshot_with(client, header, &request).await
}

/// Hydrates `request.pools` at a pinned [`SnapshotHeader`] under `request.strictness`, storing
/// each pool's fee cap from `request.fee_caps` in the snapshot.
///
/// A pool is left out, with a [`RejectedPoolRecord`], when it has no fee cap under
/// [`HydrationStrictness::FailClosed`] (before any read of it), when its bytecode fails
/// verification, when a read it needs fails or reads an invalid value (under `FailClosed`; seed
/// values fill in under [`HydrationStrictness::SeedFallback`]), or when its fee cap breaks
/// [`FeeCaps::check_cap`]: not below 100 %, or below the fee the pool charges at the pinned block.
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs, transport failures, or snapshot invariant errors.
pub async fn hydrate_pool_snapshot_with(
    client: &ErpcClient,
    header: &SnapshotHeader,
    request: &HydrationRequest<'_>,
) -> Result<HydrationReport, IndexerError> {
    hydrate_pool_snapshot_with_store(client, header, request, None, None).await
}

/// Hydrates `request.pools` with optional [`IndexerStore`] codehash caching and [`PoolVenueMeta`]
/// overrides.
///
/// Uses [`ErpcClient::get_codes_pinned_batch`] with EIP-1167 minimal-proxy clone deduplication and
/// [`ErpcClient::multicall3_pinned_concurrent`] across all 14 [`PoolKindTag`] partitions,
/// populating [`PoolSnapshot::venue_meta`] 1:1 with `csr.pool_locator`.
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs, transport failures, store failures, or snapshot
/// invariant errors.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates batched bytecode verification, fee-cap admission, concurrent pass-1/pass-2 Multicall3 hydration, fail-closed tick/bin eviction, and 14-partition CSR/SoA + PoolVenueMeta assembly"
)]
pub async fn hydrate_pool_snapshot_with_store(
    client: &ErpcClient,
    header: &SnapshotHeader,
    request: &HydrationRequest<'_>,
    store: Option<&IndexerStore>,
    venue_meta_overrides: Option<&BTreeMap<Address, PoolVenueMeta>>,
) -> Result<HydrationReport, IndexerError> {
    let config = &request.config;
    let pools = request.pools;
    if header.chain != config.chain {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "SnapshotHeader chain disagrees with HydrationConfig chain",
        )));
    }

    // 1. Build dense TokenId registry from caller seeds (deduplicating defensively).
    let TokenTableBundle {
        metas: token_metas,
        map: token_map,
        hubs: hub_tokens,
    } = build_token_table(request.tokens)?;

    // 2. Admit each pool for its pinned reads; under `FailClosed` a pool without a fee cap is
    //    refused here, before any read.
    let mut rejected_pools = Vec::new();
    let mut admitted = Vec::with_capacity(pools.len());
    for seed in pools {
        match PoolAdmission::admit(seed, request) {
            Ok(admission) => admitted.push((seed, admission)),
            Err(rejection) => rejected_pools.push(rejection.record(seed)),
        }
    }

    // 3. Batch-verify live runtime bytecode for every distinct admitted pool target pinned at
    //    `header` via `get_codes_pinned_batch` + EIP-1167 dedup + persistent `IndexerStore` cache.
    let admitted_seeds: Vec<&PoolSeed> = admitted.iter().map(|&(seed, _)| seed).collect();
    let verified_codes = verify_pool_bytecodes(
        client,
        header,
        config.bytecode_policy,
        request.strictness,
        &admitted_seeds,
        request.registry,
        store,
        &mut rejected_pools,
    )
    .await?;

    // 4. Build Pass 1 batched Multicall3 requests for the bytecode-verified pools whose tokens are
    //    all in `token_map`.
    let mut requests = Vec::new();
    let mut spans = Vec::with_capacity(admitted.len());
    for (seed, admission) in admitted {
        let address = seed.verification_address();
        if !all_seed_bytecode_targets_verified(seed, request.strictness, &verified_codes) {
            continue;
        }
        if !seed_tokens_present(seed, &token_map) {
            rejected_pools.push(RejectedPoolRecord {
                protocol_tag: seed.kind_tag(),
                address,
                code: None,
                reason: Cow::Borrowed("pool references token address missing from TokenSeed table"),
            });
            continue;
        }
        let start = requests.len();
        let meta = resolve_pool_venue_meta(config.chain, seed, venue_meta_overrides);
        let protocol = meta.map(|meta| meta.protocol_id);
        let codehash = verified_codes.get(&address).copied();
        let native = native::append_pool_calls(seed, protocol, header.timestamp, &mut requests);
        let mut slim_curve_ng = false;
        if !native {
            if let PoolSeed::CurveNg {
                address: pool_addr,
                coins,
                ..
            } = seed
                && let Some(ch) = codehash
                && is_known_curve_stable_ng(header.chain, *pool_addr, ch)
            {
                append_curve_ng_slim_calls(*pool_addr, coins.len(), &mut requests);
                slim_curve_ng = true;
            } else {
                append_pass1_calls(seed, config.chain, request.strictness, &mut requests)?;
            }
        }
        if !native
            && let PoolSeed::Erc4626 {
                vault,
                asset,
                share,
                ..
            } = seed
        {
            let decimals = |token| {
                token_map
                    .get(token)
                    .and_then(|&id| token_meta_for(&token_metas, id))
                    .map_or(18, |meta| meta.decimals)
            };
            native::append_vault_spread_calls(
                *vault,
                decimals(asset),
                decimals(share),
                &mut requests,
            );
        }
        spans.push(PassOneSpan {
            meta,
            native,
            slim_curve_ng,
            codehash,
            seed,
            admission,
            start,
            end: requests.len(),
        });
    }

    let (hint_hook_meta, hint_hook_reqs) = collect_balancer_surge_hook_hints(header.chain, &spans);

    let ((pass1_results, hook_reads), bancor, solidly_fees, curve_metadata) = tokio::try_join!(
        async {
            let (pass1_results, hint_hook_results) = tokio::try_join!(
                async {
                    client
                        .multicall3_pinned_concurrent(
                            header,
                            &requests,
                            HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
                        )
                        .await
                        .map_err(IndexerError::Rpc)
                },
                async {
                    if hint_hook_reqs.is_empty() {
                        Ok(Vec::new())
                    } else {
                        client
                            .multicall3_pinned_concurrent(
                                header,
                                &hint_hook_reqs,
                                HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
                            )
                            .await
                            .map_err(IndexerError::Rpc)
                    }
                },
            )?;
            let hook_reads = hydrate_balancer_hooks(
                client,
                header,
                &spans,
                &pass1_results,
                &hint_hook_meta,
                &hint_hook_results,
            )
            .await?;
            Ok::<_, IndexerError>((pass1_results, hook_reads))
        },
        native::read_bancor_states(
            client,
            header,
            spans
                .iter()
                .filter_map(|span| native::bancor_key(span.seed)),
        ),
        native::read_solidly_fees(
            client,
            header,
            spans.iter().filter_map(|span| {
                let PoolSeed::AeroV2 {
                    address,
                    curve_kind,
                    ..
                } = span.seed
                else {
                    return None;
                };
                let factory = span.meta?.venue_anchor.to_address();
                Some((
                    span.start,
                    factory,
                    *address,
                    *curve_kind == SolidlyCurveKind::Stable,
                ))
            }),
        ),
        curve::read_curve_metadata(
            client,
            header,
            spans.iter().filter_map(|span| {
                let PoolSeed::CurveNg { address, .. } = span.seed else {
                    return None;
                };
                Some((
                    *address,
                    span.meta.map(|meta| meta.venue_anchor.to_address()),
                ))
            }),
        ),
    )?;

    // Fail-closed automatic fallback if any slim-probed CurveNg pool reverted on `balances(uint256)`
    // or `stored_rates()` (e.g., an upgraded proxy whose implementation changed ABI shape).
    let mut curve_fallback_reqs = Vec::new();
    let mut curve_fallback_spans = Vec::new();
    for (span_idx, span) in spans.iter().enumerate() {
        if !span.slim_curve_ng {
            continue;
        }
        let PoolSeed::CurveNg { address, coins, .. } = span.seed else {
            continue;
        };
        let slice = pass1_results.get(span.start..span.end).unwrap_or_default();
        let slim_ok = slice
            .get(..=coins.len())
            .is_some_and(|head| head.iter().all(|r| r.succeeded));
        if !slim_ok {
            if let Some(ch) = span.codehash {
                forget_curve_stable_ng(header.chain, *address, ch);
            }
            let fb_start = curve_fallback_reqs.len();
            append_pass1_calls(
                span.seed,
                config.chain,
                request.strictness,
                &mut curve_fallback_reqs,
            )?;
            curve_fallback_spans.push((span_idx, fb_start..curve_fallback_reqs.len()));
        }
    }
    let curve_fallback_results = if curve_fallback_reqs.is_empty() {
        Vec::new()
    } else {
        client
            .multicall3_pinned_concurrent(
                header,
                &curve_fallback_reqs,
                HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
            )
            .await?
    };
    let curve_fallback_ranges: HashMap<usize, std::ops::Range<usize>> =
        curve_fallback_spans.into_iter().collect();

    // 5. Decode Pass 1 responses into intermediate hydrated pool records + orthogonal PoolVenueMeta.
    let tables = TokenTables {
        map: &token_map,
        metas: &token_metas,
    };
    let mut hydrated = Vec::with_capacity(spans.len());
    let mut hydrated_venue_metas = Vec::with_capacity(spans.len());
    for (span_idx, span) in spans.into_iter().enumerate() {
        if let PoolSeed::ShiftedCp {
            flavor: ShiftedFlavor::CarbonAsym,
            token0,
            token1,
            ..
        } = span.seed
        {
            let records = pass1_results
                .get(span.start..span.end)
                .ok_or(Cow::Borrowed("Carbon Multicall3 response slice truncated"))
                .and_then(|results| carbon_candidates(results, [*token0, *token1]));
            match records {
                Ok(rows) if venue_meta_overrides.is_none() || span.meta.is_some() => {
                    for results in rows {
                        match decode_pass1_pool(
                            span.seed,
                            &results,
                            tables,
                            span.admission,
                            header.timestamp,
                        ) {
                            Ok(record) => {
                                hydrated.push(record);
                                hydrated_venue_metas.push(span.meta);
                            }
                            Err(error) => rejected_pools.push(error.record(span.seed)),
                        }
                    }
                }
                Ok(_) => rejected_pools.push(
                    PassOneFailure::Failed(Cow::Borrowed(
                        "Carbon has no verified venue provenance",
                    ))
                    .record(span.seed),
                ),
                Err(reason) => {
                    rejected_pools.push(PassOneFailure::Failed(reason).record(span.seed));
                }
            }
            continue;
        }
        let raw_slice = curve_fallback_ranges.get(&span_idx).map_or_else(
            || pass1_results.get(span.start..span.end),
            |fb_range| curve_fallback_results.get(fb_range.start..fb_range.end),
        );
        let decoded = raw_slice
            .ok_or(PassOneFailure::Failed(Cow::Borrowed(
                "Multicall3 response slice truncated",
            )))
            .and_then(|results| {
                let mut record = if let Some(key) = native::bancor_key(span.seed) {
                    let state = bancor
                        .get(&key)
                        .copied()
                        .ok_or(Cow::Borrowed("unavailable live Bancor PoolCollection"))?;
                    native::decode_bancor(key, state, tables, span.admission)?
                } else if span.native {
                    native::decode_pool(
                        span.seed,
                        span.meta.map(|meta| meta.protocol_id),
                        results,
                        tables,
                        span.admission,
                    )?
                } else {
                    decode_pass1_pool(span.seed, results, tables, span.admission, header.timestamp)?
                };
                if !span.slim_curve_ng
                    && let HydratedPoolData::CurveNg {
                        address,
                        flavor: CurveStableFlavor::StableNg,
                        ..
                    } = record
                    && let Some(ch) = span.codehash
                {
                    record_curve_stable_ng(header.chain, address, ch);
                }
                if let Some(meta) = curve_metadata.get(&span.seed.verification_address()) {
                    curve::apply_curve_metadata(&mut record, meta, tables)?;
                }
                if let HydratedPoolData::AeroV2 {
                    fee_ppm,
                    fee_cap_ppm,
                    ..
                } = &mut record
                    && span.meta.is_some()
                {
                    let live = solidly_fees.get(&span.start).copied();
                    if let Some(live) = live {
                        *fee_ppm = live;
                        *fee_cap_ppm = span.admission.checked_fee_cap_ppm(live)?;
                    } else if request.strictness == HydrationStrictness::FailClosed {
                        return Err(Cow::Borrowed("unavailable live Solidly factory fee").into());
                    }
                }
                if let HydratedPoolData::Erc4626 {
                    mode: WrapperMode::Standard4626,
                    entry_fee_bps,
                    exit_fee_bps,
                    ..
                } = &mut record
                {
                    match native::decode_vault_spreads(results.get(4..).unwrap_or_default()) {
                        Ok([entry, exit]) => {
                            *entry_fee_bps = entry;
                            *exit_fee_bps = exit;
                            let _ = span
                                .admission
                                .checked_fee_cap_ppm(bps_to_ppm(entry.max(exit)))?;
                        }
                        Err(reason) if request.strictness == HydrationStrictness::FailClosed => {
                            return Err(reason.into());
                        }
                        Err(_) => {}
                    }
                }
                if let Some((dynamic, fees)) = hook_reads.get(&span.start) {
                    record.apply_balancer_hook(*dynamic, *fees, span.admission)?;
                }
                Ok(record)
            });
        match decoded {
            Ok(record) => {
                let meta = span.meta.map(|meta| record.with_verified_wire(meta));
                if venue_meta_overrides.is_some() && meta.is_none() {
                    rejected_pools.push(
                        PassOneFailure::Failed(Cow::Borrowed(
                            "pool has no verified executable venue provenance",
                        ))
                        .record(span.seed),
                    );
                    continue;
                }
                hydrated.push(record);
                hydrated_venue_metas.push(meta);
            }
            Err(failure) => {
                if span.slim_curve_ng
                    && let Some(ch) = span.codehash
                {
                    forget_curve_stable_ng(header.chain, span.seed.verification_address(), ch);
                }
                rejected_pools.push(failure.record(span.seed));
            }
        }
    }

    // 6. Optional Pass 2: parallel batched Ekubo || CLMM tick-page || DiscreteBin active bin-page
    //    hydration (skipped in `TickHydrationMode::HeaderOnly`, deferred to Tier-2 lazy cache).
    if config.tick_mode.hydrates_pages() {
        let mut failed_tick_pools =
            hydrate_pass2_pages(client, header, &mut hydrated, false).await?;
        if !failed_tick_pools.is_empty() {
            let mut kept = Vec::with_capacity(hydrated.len());
            let mut kept_metas = Vec::with_capacity(hydrated_venue_metas.len());
            for (idx, (record, meta)) in hydrated.into_iter().zip(hydrated_venue_metas).enumerate()
            {
                if let Some(reason) = failed_tick_pools.remove(&idx) {
                    let (protocol_tag, address) = record.protocol_and_address();
                    rejected_pools.push(RejectedPoolRecord {
                        protocol_tag,
                        address,
                        code: Some(DiagCode::E6001),
                        reason,
                    });
                } else {
                    kept.push(record);
                    kept_metas.push(meta);
                }
            }
            hydrated = kept;
            hydrated_venue_metas = kept_metas;
        }
    }

    // 7. Assemble CSR + all 14 SoA tables + 1:1 PoolVenueMeta + Roaring bitmaps + validate.
    let hydrated_pools = hydrated.len();
    let snapshot = assemble_pool_snapshot(
        header,
        token_metas,
        &hub_tokens,
        hydrated,
        hydrated_venue_metas
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default(),
        config.min_liquid_tier_e18,
    )?;

    Ok(HydrationReport {
        snapshot: Arc::new(snapshot),
        header: *header,
        hydrated_pools,
        rejected_pools,
    })
}

/// A pool's slot in the pass-1 Multicall3 batch: its seed, its admission and its calls.
#[derive(Clone, Copy, Debug)]
struct PassOneSpan<'a> {
    meta: Option<PoolVenueMeta>,
    native: bool,
    slim_curve_ng: bool,
    codehash: Option<B256>,
    seed: &'a PoolSeed,
    admission: PoolAdmission,
    /// The first of the pool's calls in the batch.
    start: usize,
    /// One past the pool's last call in the batch.
    end: usize,
}

/// A pool admitted for its pinned reads: the request's strictness and the fee cap supplied for
/// the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PoolAdmission {
    strictness: HydrationStrictness,
    fee_cap_ppm: Option<u32>,
}

impl PoolAdmission {
    /// Looks up `seed`'s fee cap and admits the pool for its pinned reads across ALL 9 families.
    ///
    /// Under [`HydrationStrictness::FailClosed`], rejects before issuing any RPC read if:
    /// - `seed.fee_cap_address()` cannot be derived (`InvalidFeeCapKey`),
    /// - no fee cap was supplied (`MissingFeeCap`),
    /// - the supplied fee cap is `>= PPM_DENOMINATOR`,
    /// - a `UniV4` seed carries a disallowed or inconsistent `HookPolicy` or unpermitted dynamic
    ///   fee flag,
    /// - a `UniV2` or `Erc4626` seed's static fee exceeds the cap or an `Erc4626` vault is
    ///   `FullyPaused`.
    fn admit(seed: &PoolSeed, request: &HydrationRequest<'_>) -> Result<Self, PoolRejection> {
        let key = seed.fee_cap_address();
        let fee_cap_ppm = key.and_then(|address| request.fee_caps.get(&address).copied());
        let admission = match (request.strictness, key, fee_cap_ppm) {
            (HydrationStrictness::FailClosed, None, _) => {
                return Err(PoolRejection::InvalidFeeCapKey);
            }
            (HydrationStrictness::FailClosed, Some(_), None) => {
                return Err(PoolRejection::MissingFeeCap);
            }
            (HydrationStrictness::FailClosed, Some(_), Some(cap)) if cap >= PPM_DENOMINATOR => {
                return Err(PoolRejection::FeeCapOutOfRange { fee_cap_ppm: cap });
            }
            (strictness, _, fee_cap_ppm) => Self {
                strictness,
                fee_cap_ppm,
            },
        };
        if admission.strictness == HydrationStrictness::FailClosed {
            match seed {
                PoolSeed::UniV2 { fee_bps, .. } => {
                    let _ = admission.checked_fee_cap_ppm(bps_to_ppm(*fee_bps))?;
                }
                PoolSeed::UniV4 {
                    pool_key,
                    hook_policy,
                    ..
                } => {
                    if pool_key.tick_spacing <= 0 {
                        return Err(PoolRejection::NonPositiveTickSpacing(pool_key.tick_spacing));
                    }
                    let hooks_addr = pool_key.hooks.to_address();
                    match hook_policy {
                        HookPolicy::Denied | HookPolicy::SimulationBounded => {
                            return Err(PoolRejection::UniV4HookRejected(*hook_policy));
                        }
                        HookPolicy::Hookless if !hooks_addr.is_zero() => {
                            return Err(PoolRejection::UniV4HookPolicyMismatch);
                        }
                        HookPolicy::AllowlistedDeterministic(_) if hooks_addr.is_zero() => {
                            return Err(PoolRejection::UniV4HookPolicyMismatch);
                        }
                        HookPolicy::Hookless | HookPolicy::AllowlistedDeterministic(_) => {}
                    }
                    if (pool_key.fee & UNIV4_DYNAMIC_FEE_FLAG) != 0
                        && !matches!(hook_policy, HookPolicy::AllowlistedDeterministic(_))
                    {
                        return Err(PoolRejection::UniV4DynamicFeeUnpermitted);
                    }
                }
                PoolSeed::Erc4626 {
                    entry_fee_bps,
                    exit_fee_bps,
                    pause_state,
                    ..
                } => {
                    if *pause_state == VaultPauseState::FullyPaused {
                        return Err(PoolRejection::Erc4626Paused(*pause_state));
                    }
                    let _ = admission
                        .checked_fee_cap_ppm(bps_to_ppm((*entry_fee_bps).max(*exit_fee_bps)))?;
                }
                PoolSeed::ConvexBooster { .. }
                | PoolSeed::WooFi { .. }
                | PoolSeed::Ambient { .. }
                | PoolSeed::Ekubo { .. }
                | PoolSeed::PancakeInfinityCl { .. }
                | PoolSeed::PancakeInfinityBin { .. }
                | PoolSeed::AeroV2 { .. }
                | PoolSeed::UniV3 { .. }
                | PoolSeed::AeroCl { .. }
                | PoolSeed::CurveNg { .. }
                | PoolSeed::Balancer { .. }
                | PoolSeed::CowBPool { .. }
                | PoolSeed::Pendle { .. }
                | PoolSeed::CurveCrypto { .. }
                | PoolSeed::GyroElliptic { .. }
                | PoolSeed::DiscreteBin { .. }
                | PoolSeed::ProactivePmm { .. }
                | PoolSeed::ShiftedCp { .. } => {}
            }
        }
        Ok(admission)
    }

    /// A value a pinned read returned, else the seed's value under `SeedFallback`.
    ///
    /// # Errors
    ///
    /// [`PoolRejection::ReadUnavailable`] under `FailClosed` when the read returned nothing.
    fn read_or_seed<T>(
        self,
        read: Option<T>,
        seed: T,
        parameter: PoolParameter,
    ) -> Result<T, PoolRejection> {
        match (read, self.strictness) {
            (Some(value), _) => Ok(value),
            (None, HydrationStrictness::SeedFallback) => Ok(seed),
            (None, HydrationStrictness::FailClosed) => {
                Err(PoolRejection::ReadUnavailable(parameter))
            }
        }
    }

    /// A CLMM pool's tick spacing, which must be positive. Under `FailClosed` it is always a read,
    /// so a non-positive one is a refused read (`E6001`); under `SeedFallback` the schema-1.x
    /// refusal `schema_1_reason` stands.
    fn positive_tick_spacing(
        self,
        tick_spacing: i32,
        schema_1_reason: &'static str,
    ) -> Result<i32, PassOneFailure> {
        match self.strictness {
            _ if tick_spacing > 0 => Ok(tick_spacing),
            HydrationStrictness::FailClosed => {
                Err(PoolRejection::NonPositiveTickSpacing(tick_spacing).into())
            }
            HydrationStrictness::SeedFallback => {
                Err(PassOneFailure::Failed(Cow::Borrowed(schema_1_reason)))
            }
        }
    }

    /// The fee of a Solidly v2 pool, which has no fee getter of its own (its factory prices each
    /// swap): the seed's fee under `SeedFallback`, the supplied cap under `FailClosed`.
    fn solidly_fee_ppm(self, seed_fee_ppm: u32) -> Result<u32, PoolRejection> {
        match self.strictness {
            HydrationStrictness::SeedFallback => Ok(seed_fee_ppm),
            HydrationStrictness::FailClosed => self.fee_cap_ppm.ok_or(PoolRejection::MissingFeeCap),
        }
    }

    /// The cap stored beside a pool's `fee_ppm`, checked by [`FeeCaps::check_cap`], the rule the
    /// snapshot's tables obey: the supplied cap, or the fee itself when none was supplied under
    /// `SeedFallback` (a static-fee pool charges at most its fee).
    ///
    /// # Errors
    ///
    /// [`PoolRejection::FeeCapOutOfRange`] for a supplied cap of 100 % or more,
    /// [`PoolRejection::FeeCapBelowFee`] for a supplied cap below `fee_ppm`,
    /// [`PoolRejection::FeeOutOfRange`] for an uncapped pool whose fee is 100 % or more, and
    /// [`PoolRejection::MissingFeeCap`] for no cap under `FailClosed`.
    const fn checked_fee_cap_ppm(self, fee_ppm: u32) -> Result<u32, PoolRejection> {
        match (self.fee_cap_ppm, self.strictness) {
            (Some(fee_cap_ppm), _) => match FeeCaps::check_cap(fee_ppm, fee_cap_ppm) {
                Ok(fee_cap_ppm) => Ok(fee_cap_ppm),
                Err(FeeCapViolation::OutOfRange) => {
                    Err(PoolRejection::FeeCapOutOfRange { fee_cap_ppm })
                }
                Err(FeeCapViolation::BelowFee) => Err(PoolRejection::FeeCapBelowFee {
                    fee_cap_ppm,
                    fee_ppm,
                }),
            },
            (None, HydrationStrictness::SeedFallback) => {
                match FeeCaps::check_cap(fee_ppm, fee_ppm) {
                    Ok(fee_cap_ppm) => Ok(fee_cap_ppm),
                    Err(_) => Err(PoolRejection::FeeOutOfRange { fee_ppm }),
                }
            }
            (None, HydrationStrictness::FailClosed) => Err(PoolRejection::MissingFeeCap),
        }
    }
}

/// A pool parameter that hydration reads at the pinned block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolParameter {
    /// The swap fee (`fee()`).
    Fee,
    /// The tick spacing (`tickSpacing()`).
    TickSpacing,
    /// The Solidly curve kind (`POOL_TYPE()`, else `stable()`).
    CurveKind,
}

impl fmt::Display for PoolParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fee => "fee()",
            Self::TickSpacing => "tickSpacing()",
            Self::CurveKind => "POOL_TYPE() and stable()",
        })
    }
}

/// Why hydration leaves a pool out besides bytecode checks; recorded in
/// [`RejectedPoolRecord::reason`] behind its diagnostic code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolRejection {
    /// `FailClosed`: a read the pool needs failed or did not decode.
    ReadUnavailable(PoolParameter),
    /// `FailClosed`: `tickSpacing()` read a spacing that is not positive.
    NonPositiveTickSpacing(i32),
    /// `FailClosed`: the pool's fee-cap key could not be derived (e.g. out-of-range `UniV4PoolKey`).
    InvalidFeeCapKey,
    /// `FailClosed`: no fee cap was supplied for the pool.
    MissingFeeCap,
    /// The supplied fee cap is 100 % or more.
    FeeCapOutOfRange {
        /// The supplied cap.
        fee_cap_ppm: u32,
    },
    /// `SeedFallback`: a pool without a supplied cap charges a fee of 100 % or more, which no
    /// cap can stand beside.
    FeeOutOfRange {
        /// The pool's fee.
        fee_ppm: u32,
    },
    /// The supplied fee cap is below the fee the pool charges at the pinned block.
    FeeCapBelowFee {
        /// The supplied cap.
        fee_cap_ppm: u32,
        /// The pool's fee at the pinned block.
        fee_ppm: u32,
    },
    /// `POOL_TYPE()` labels the pool as something other than a Solidly v2 pool.
    NotSolidlyPool {
        /// The label `POOL_TYPE()` returned.
        pool_type: B256,
    },
    /// `POOL_TYPE()` and `stable()` disagree on the curve kind.
    CurveKindDisagrees,
    /// `FailClosed`: `UniV4` hook policy is denied or unverified (`Denied` / `SimulationBounded`).
    UniV4HookRejected(HookPolicy),
    /// `FailClosed`: `UniV4` `HookPolicy` contradicts `pool_key.hooks` (`Hookless` with non-zero
    /// hook or `AllowlistedDeterministic` with zero hook).
    UniV4HookPolicyMismatch,
    /// `FailClosed`: `UniV4` dynamic-fee flag requires an explicitly allowlisted deterministic hook.
    UniV4DynamicFeeUnpermitted,
    /// `FailClosed`: `Pendle` market has already reached or passed maturity (`expiry <= block_timestamp`).
    PendleExpired {
        /// Onchain market expiry timestamp.
        expiry: u64,
        /// Pinned block timestamp.
        block_timestamp: u64,
    },
    /// `FailClosed`: `ERC-4626` vault is paused.
    Erc4626Paused(VaultPauseState),
    /// `FailClosed`: an onchain invariant failed validation (e.g. `UniV2` token mismatch, zero Curve
    /// `A`/rate, bad Balancer weights, insolvent ERC-4626, or uninitialized `UniV4` `sqrtPriceX96`).
    InvalidOnchainParameter(&'static str),
}

impl PoolRejection {
    /// Every rejection is a required observation the snapshot cannot accept.
    const fn diag_code(self) -> DiagCode {
        match self {
            Self::ReadUnavailable(_)
            | Self::NonPositiveTickSpacing(_)
            | Self::InvalidFeeCapKey
            | Self::MissingFeeCap
            | Self::FeeCapOutOfRange { .. }
            | Self::FeeOutOfRange { .. }
            | Self::FeeCapBelowFee { .. }
            | Self::NotSolidlyPool { .. }
            | Self::CurveKindDisagrees
            | Self::UniV4HookRejected(_)
            | Self::UniV4HookPolicyMismatch
            | Self::UniV4DynamicFeeUnpermitted
            | Self::PendleExpired { .. }
            | Self::Erc4626Paused(_)
            | Self::InvalidOnchainParameter(_) => DiagCode::E6001,
        }
    }
}

impl fmt::Display for PoolRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.diag_code();
        match self {
            Self::ReadUnavailable(parameter) => write!(
                f,
                "{code} {parameter} returned nothing at the pinned block and fail-closed hydration takes no seed value"
            ),
            Self::NonPositiveTickSpacing(tick_spacing) => write!(
                f,
                "{code} tickSpacing() read {tick_spacing}, which is not a positive tick spacing"
            ),
            Self::InvalidFeeCapKey => write!(
                f,
                "{code} fail-closed hydration could not derive a valid per-pool fee-cap key"
            ),
            Self::MissingFeeCap => write!(
                f,
                "{code} no fee cap supplied and fail-closed hydration leaves an uncapped pool out"
            ),
            Self::FeeCapOutOfRange { fee_cap_ppm } => write!(
                f,
                "{code} fee cap {fee_cap_ppm} ppm is not below {PPM_DENOMINATOR} ppm"
            ),
            Self::FeeOutOfRange { fee_ppm } => write!(
                f,
                "{code} the pool's fee {fee_ppm} ppm is not below {PPM_DENOMINATOR} ppm, so no fee cap can stand beside it"
            ),
            Self::FeeCapBelowFee {
                fee_cap_ppm,
                fee_ppm,
            } => write!(
                f,
                "{code} fee cap {fee_cap_ppm} ppm is below the fee {fee_ppm} ppm the pool charges at the pinned block"
            ),
            Self::NotSolidlyPool { pool_type } => write!(
                f,
                "{code} POOL_TYPE() is {}, not a V2 pool type",
                pool_type_label(*pool_type)
            ),
            Self::CurveKindDisagrees => write!(
                f,
                "{code} POOL_TYPE() and stable() disagree on the curve kind"
            ),
            Self::UniV4HookRejected(policy) => write!(
                f,
                "{code} UniV4 hook policy {policy:?} is refused under fail-closed hydration"
            ),
            Self::UniV4HookPolicyMismatch => write!(
                f,
                "{code} UniV4 hook_policy disagrees with pool_key.hooks address"
            ),
            Self::UniV4DynamicFeeUnpermitted => write!(
                f,
                "{code} UniV4 dynamic-fee pool requires an allowlisted deterministic hook and explicit fee cap under fail-closed hydration"
            ),
            Self::PendleExpired {
                expiry,
                block_timestamp,
            } => write!(
                f,
                "{code} Pendle market expired at {expiry} <= pinned block timestamp {block_timestamp}"
            ),
            Self::Erc4626Paused(state) => write!(
                f,
                "{code} ERC-4626 vault is paused ({state:?}) under fail-closed hydration"
            ),
            Self::InvalidOnchainParameter(detail) => write!(f, "{code} {detail}"),
        }
    }
}

impl PoolRejection {
    /// The record that leaves `seed` out of the snapshot for this rejection.
    fn record(self, seed: &PoolSeed) -> RejectedPoolRecord {
        PassOneFailure::Rejected(self).record(seed)
    }
}

/// Why pass 1 left an admitted pool out.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PassOneFailure {
    /// A typed rejection.
    Rejected(PoolRejection),
    /// Any other failure: a required read reverted, is missing or did not decode, or a seed
    /// value cannot be used.
    Failed(Cow<'static, str>),
}

impl PassOneFailure {
    /// Every pass-1 failure leaves a required observation of the pool unusable (`E6001`).
    const fn diag_code(&self) -> DiagCode {
        match self {
            Self::Rejected(rejection) => rejection.diag_code(),
            Self::Failed(_) => DiagCode::E6001,
        }
    }

    /// The record that leaves `seed` out of the snapshot for this failure.
    fn record(self, seed: &PoolSeed) -> RejectedPoolRecord {
        let code = Some(self.diag_code());
        let reason = match self {
            Self::Rejected(rejection) => Cow::Owned(rejection.to_string()),
            Self::Failed(reason) => reason,
        };
        RejectedPoolRecord {
            protocol_tag: seed.kind_tag(),
            address: seed.verification_address(),
            code,
            reason,
        }
    }
}

impl From<PoolRejection> for PassOneFailure {
    fn from(rejection: PoolRejection) -> Self {
        Self::Rejected(rejection)
    }
}

impl From<Cow<'static, str>> for PassOneFailure {
    fn from(reason: Cow<'static, str>) -> Self {
        Self::Failed(reason)
    }
}

/// Renders a `POOL_TYPE()` label: its ASCII text, quoted, or its hex when it is empty or not
/// ASCII.
fn pool_type_label(pool_type: B256) -> String {
    let text = pool_type.as_slice();
    let end = text
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |last| last.saturating_add(1));
    match text.get(..end) {
        Some(label) if !label.is_empty() && label.iter().all(u8::is_ascii_graphic) => {
            format!("'{}'", String::from_utf8_lossy(label))
        }
        _ => format!("{pool_type}"),
    }
}

/// The `POOL_TYPE()` label of a stable Solidly v2 pool (`'V2_STABLE'`, left-aligned).
const V2_STABLE_POOL_TYPE: B256 =
    FixedBytes::new(*b"V2_STABLE").concat_const(FixedBytes::<23>::ZERO);
/// The `POOL_TYPE()` label of a volatile Solidly v2 pool (`'V2_VOLATILE'`, left-aligned).
const V2_VOLATILE_POOL_TYPE: B256 =
    FixedBytes::new(*b"V2_VOLATILE").concat_const(FixedBytes::<21>::ZERO);

/// What `POOL_TYPE()` said about a pool seeded as Solidly v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolTypeRead {
    /// The call reverted or returned no `bytes32` (a pool that predates the label).
    Unavailable,
    /// A Solidly v2 label.
    Solidly(SolidlyCurveKind),
    /// Any other label (`CL` or unknown).
    Other(B256),
}

impl PoolTypeRead {
    fn decode(result: Option<&hpm_rpc::MulticallResult>) -> Self {
        let label = result.filter(|r| r.succeeded).and_then(|r| {
            solidly_v2_ext::POOL_TYPECall::abi_decode_returns_validate(&r.return_data).ok()
        });
        match label {
            None => Self::Unavailable,
            Some(label) if label == V2_STABLE_POOL_TYPE => Self::Solidly(SolidlyCurveKind::Stable),
            Some(label) if label == V2_VOLATILE_POOL_TYPE => {
                Self::Solidly(SolidlyCurveKind::Volatile)
            }
            Some(label) => Self::Other(label),
        }
    }
}

/// The curve kind of a Solidly v2 pool: `POOL_TYPE()` when the pool reports one, else `stable()`
/// (pools that predate the label), else the seed's under `SeedFallback`.
///
/// # Errors
///
/// [`PoolRejection::NotSolidlyPool`] when `POOL_TYPE()` names another kind,
/// [`PoolRejection::CurveKindDisagrees`] when the two reads disagree, and
/// [`PoolRejection::ReadUnavailable`] under `FailClosed` when neither read answered.
fn solidly_curve_kind(
    pool_type: PoolTypeRead,
    stable: Option<SolidlyCurveKind>,
    seed: SolidlyCurveKind,
    admission: PoolAdmission,
) -> Result<SolidlyCurveKind, PoolRejection> {
    let read = match (pool_type, stable) {
        (PoolTypeRead::Other(pool_type), _) => {
            return Err(PoolRejection::NotSolidlyPool { pool_type });
        }
        (PoolTypeRead::Solidly(labelled), Some(flagged)) if labelled != flagged => {
            return Err(PoolRejection::CurveKindDisagrees);
        }
        (PoolTypeRead::Solidly(labelled), _) => Some(labelled),
        (PoolTypeRead::Unavailable, flagged) => flagged,
    };
    admission.read_or_seed(read, seed, PoolParameter::CurveKind)
}

/// The dense token tables that pass-1 decoding resolves pool tokens against.
#[derive(Clone, Copy, Debug)]
struct TokenTables<'a> {
    map: &'a HashMap<Address, TokenId>,
    metas: &'a [TokenMeta],
}

struct TokenTableBundle {
    metas: Vec<TokenMeta>,
    map: HashMap<Address, TokenId>,
    hubs: HashMap<TokenId, ()>,
}

fn build_token_table(seeds: &[TokenSeed]) -> Result<TokenTableBundle, IndexerError> {
    let mut metas = Vec::with_capacity(seeds.len());
    let mut map = HashMap::with_capacity(seeds.len());
    let mut hubs = HashMap::new();

    for seed in seeds {
        if map.contains_key(&seed.address) {
            return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                "duplicate TokenSeed address {}",
                seed.address
            ))));
        }
        let tid = TokenId(
            u32::try_from(metas.len())
                .map_err(|_| IndexerError::Overflow("TokenSeed count exceeded u32::MAX"))?,
        );
        map.insert(seed.address, tid);
        if seed.hub_class == HubTokenClass::Hub {
            hubs.insert(tid, ());
        }
        metas.push(TokenMeta {
            address: AddressBytes::from(seed.address),
            decimals: seed.decimals,
            flags: seed.flags,
            custody_kind: seed.custody_kind,
            base_price_hint_e18: seed.base_price_hint_e18,
        });
    }
    Ok(TokenTableBundle { metas, map, hubs })
}

fn all_seed_bytecode_targets_verified(
    seed: &PoolSeed,
    strictness: HydrationStrictness,
    verified_codes: &HashMap<Address, B256>,
) -> bool {
    if !verified_codes.contains_key(&seed.verification_address()) {
        return false;
    }
    if strictness == HydrationStrictness::FailClosed
        && let PoolSeed::UniV4 {
            pool_manager,
            pool_key,
            ..
        } = seed
    {
        if !verified_codes.contains_key(pool_manager) {
            return false;
        }
        let hooks = pool_key.hooks.to_address();
        if !hooks.is_zero() && !verified_codes.contains_key(&hooks) {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BytecodeSafetyCheck {
    Empty,
    Eip7702Delegated,
    SelfDestruct,
    Clean(B256),
}

const PARALLEL_BYTECODE_MIN_UNIQUE: usize = 8;
const PARALLEL_BYTECODE_MIN_BYTES: usize = 64 * 1024;
const MAX_BYTECODE_WORKERS: usize = 8;

fn check_single_bytecode_safety(code: &[u8]) -> BytecodeSafetyCheck {
    if code.is_empty() {
        return BytecodeSafetyCheck::Empty;
    }
    if extract_eip7702_delegate(code).is_some() {
        return BytecodeSafetyCheck::Eip7702Delegated;
    }
    if scan_evm_bytecode_for_selfdestruct(code) {
        return BytecodeSafetyCheck::SelfDestruct;
    }
    BytecodeSafetyCheck::Clean(keccak256(code))
}

type FetchedBytecodeChecks = (
    Vec<(Address, BytecodeSafetyCheck)>,
    HashMap<Address, BytecodeSafetyCheck>,
);

fn evaluate_unique_bytecodes_parallel(unique_codes: &[Bytes]) -> Option<Vec<BytecodeSafetyCheck>> {
    static CACHED_CPUS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let cpus = *CACHED_CPUS.get_or_init(|| {
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
    });
    let workers = cpus.clamp(1, MAX_BYTECODE_WORKERS).min(unique_codes.len());
    if workers <= 1 {
        return Some(
            unique_codes
                .iter()
                .map(|code| check_single_bytecode_safety(code.as_ref()))
                .collect(),
        );
    }

    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let run_worker = || -> Vec<(usize, BytecodeSafetyCheck)> {
        let mut local = Vec::new();
        loop {
            let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(code) = unique_codes.get(idx) else {
                break;
            };
            local.push((idx, check_single_bytecode_safety(code.as_ref())));
        }
        local
    };

    let worker_results: Option<Vec<Vec<(usize, BytecodeSafetyCheck)>>> =
        std::thread::scope(|scope| {
            let spawn_count = workers.saturating_sub(1);
            let mut handles = Vec::with_capacity(spawn_count);
            for _ in 0..spawn_count {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                } else {
                    break;
                }
            }
            let mut all = Vec::with_capacity(handles.len().saturating_add(1));
            all.push(run_worker());
            for handle in handles {
                let Ok(local) = handle.join() else {
                    return None;
                };
                all.push(local);
            }
            Some(all)
        });

    let worker_results = worker_results?;
    let mut out = vec![BytecodeSafetyCheck::Empty; unique_codes.len()];
    for local in worker_results {
        for (idx, check) in local {
            if let Some(slot) = out.get_mut(idx) {
                *slot = check;
            }
        }
    }
    Some(out)
}

async fn evaluate_fetched_bytecodes_dedup_parallel(
    fetched_codes: BTreeMap<Address, Bytes>,
    impl_codes: BTreeMap<Address, Bytes>,
) -> Result<FetchedBytecodeChecks, IndexerError> {
    use core::hash::BuildHasher;

    let total_entries = impl_codes.len().saturating_add(fetched_codes.len());
    let mut unique_codes: Vec<Bytes> = Vec::new();
    let hasher = hashbrown::DefaultHashBuilder::default();
    let mut unique_table: hashbrown::HashTable<usize> =
        hashbrown::HashTable::with_capacity(total_entries.min(256));
    let mut total_unique_bytes: usize = 0;

    let mut intern = |code: Bytes| -> Option<usize> {
        if code.is_empty() {
            return None;
        }
        let h = hasher.hash_one(code.as_ref());
        if let Some(&existing) = unique_table.find(h, |&idx| {
            unique_codes
                .get(idx)
                .is_some_and(|existing_code| existing_code.as_ref() == code.as_ref())
        }) {
            return Some(existing);
        }
        let new_idx = unique_codes.len();
        total_unique_bytes = total_unique_bytes.saturating_add(code.len());
        unique_codes.push(code);
        unique_table.insert_unique(h, new_idx, |&idx| {
            unique_codes
                .get(idx)
                .map_or(0, |c| hasher.hash_one(c.as_ref()))
        });
        Some(new_idx)
    };

    let mut impl_indices: Vec<(Address, Option<usize>)> = Vec::with_capacity(impl_codes.len());
    for (addr, code) in impl_codes {
        impl_indices.push((addr, intern(code)));
    }

    let mut fetched_indices: Vec<(Address, Option<usize>)> =
        Vec::with_capacity(fetched_codes.len());
    for (addr, code) in fetched_codes {
        fetched_indices.push((addr, intern(code)));
    }
    drop(unique_table);

    let unique_results = if unique_codes.len() >= PARALLEL_BYTECODE_MIN_UNIQUE
        && total_unique_bytes >= PARALLEL_BYTECODE_MIN_BYTES
    {
        tokio::task::spawn_blocking(move || evaluate_unique_bytecodes_parallel(&unique_codes))
            .await
            .map_err(|_| {
                IndexerError::InvalidInput(Cow::Borrowed("bytecode verification worker failed"))
            })?
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "bytecode verification worker panicked",
            )))?
    } else {
        unique_codes
            .iter()
            .map(|code| check_single_bytecode_safety(code.as_ref()))
            .collect()
    };

    let resolve = |opt_idx: Option<usize>| -> BytecodeSafetyCheck {
        opt_idx
            .and_then(|idx| unique_results.get(idx).copied())
            .unwrap_or(BytecodeSafetyCheck::Empty)
    };

    let impl_results: Vec<(Address, BytecodeSafetyCheck)> = impl_indices
        .into_iter()
        .map(|(addr, opt_idx)| (addr, resolve(opt_idx)))
        .collect();
    let mut fetched_results: HashMap<Address, BytecodeSafetyCheck> =
        HashMap::with_capacity(fetched_indices.len());
    for (addr, opt_idx) in fetched_indices {
        fetched_results.insert(addr, resolve(opt_idx));
    }
    Ok((impl_results, fetched_results))
}

#[expect(
    clippy::too_many_arguments,
    reason = "verifies batched eth_getCode, EIP-1167 clone dedup, persistent IndexerStore codehash cache, SELFDESTRUCT, EIP-7702, and registry/seed parity"
)]
#[expect(
    clippy::too_many_lines,
    reason = "verifies batched pinned eth_getCode with EIP-1167 implementation deduplication and IndexerStore persistence across all 14 PoolKindTag families"
)]
async fn verify_pool_bytecodes(
    client: &ErpcClient,
    header: &SnapshotHeader,
    policy: BytecodeCheckPolicy,
    strictness: HydrationStrictness,
    pools: &[&PoolSeed],
    registry: Option<&ContractRegistry>,
    store: Option<&IndexerStore>,
    rejected: &mut Vec<RejectedPoolRecord>,
) -> Result<HashMap<Address, B256>, IndexerError> {
    // Deduplicate addresses while preserving deterministic order.
    let mut unique_targets: BTreeMap<Address, (PoolKindTag, Option<B256>)> = BTreeMap::new();
    for seed in pools {
        let addr = seed.verification_address();
        let entry = unique_targets
            .entry(addr)
            .or_insert_with(|| (seed.kind_tag(), seed.expected_codehash()));
        if entry.1.is_none() && seed.expected_codehash().is_some() {
            entry.1 = seed.expected_codehash();
        }
        if strictness == HydrationStrictness::FailClosed
            && let PoolSeed::UniV4 {
                pool_manager,
                pool_key,
                ..
            } = seed
        {
            unique_targets
                .entry(*pool_manager)
                .or_insert((PoolKindTag::UniV4, None));
            let hooks = pool_key.hooks.to_address();
            if !hooks.is_zero() {
                unique_targets
                    .entry(hooks)
                    .or_insert((PoolKindTag::UniV4, None));
            }
        }
    }

    if unique_targets.is_empty() {
        return Ok(HashMap::new());
    }

    let all_addrs: Vec<Address> = unique_targets.keys().copied().collect();
    let cached_records = if let Some(st) = store {
        st.get_verified_codehashes_batch(header.chain, &all_addrs)?
    } else {
        BTreeMap::new()
    };

    let uncached_addrs: Vec<Address> = all_addrs
        .iter()
        .copied()
        .filter(|addr| {
            cached_records.get(addr).is_none_or(|rec| {
                (rec.safety_flags & PersistedCodehashRecord::SAFETY_VERIFIED_CLEAN) == 0
            })
        })
        .collect();

    // Batched concurrent EIP-1898 `eth_getCode` fetch with once-per-pass canonical check (#800).
    let fetched_codes = if uncached_addrs.is_empty() {
        BTreeMap::new()
    } else {
        client
            .get_codes_pinned_batch(header, &uncached_addrs, DEFAULT_CODE_BATCH_CONCURRENCY)
            .await?
    };

    // Deduplicate EIP-1167 minimal proxy clone implementations and batch-verify each unique
    // implementation contract ONCE!
    let mut proxy_impl_by_target: BTreeMap<Address, Address> = BTreeMap::new();
    let mut unique_impl_targets: BTreeSet<Address> = BTreeSet::new();
    for (&addr, code) in &fetched_codes {
        if let Some(impl_addr) = extract_eip1167_implementation(code) {
            proxy_impl_by_target.insert(addr, impl_addr);
            if !fetched_codes.contains_key(&impl_addr)
                && cached_records.get(&impl_addr).is_none_or(|rec| {
                    (rec.safety_flags & PersistedCodehashRecord::SAFETY_VERIFIED_CLEAN) == 0
                })
            {
                unique_impl_targets.insert(impl_addr);
            }
        }
    }

    let impl_codes = if unique_impl_targets.is_empty() {
        BTreeMap::new()
    } else {
        let impl_vec: Vec<Address> = unique_impl_targets.into_iter().collect();
        client
            .get_codes_pinned_batch(header, &impl_vec, DEFAULT_CODE_BATCH_CONCURRENCY)
            .await?
    };

    let (impl_results, fetched_results) =
        evaluate_fetched_bytecodes_dedup_parallel(fetched_codes, impl_codes).await?;

    let mut verified_impls: BTreeMap<Address, B256> = BTreeMap::new();
    let mut newly_persisted: Vec<(Address, PersistedCodehashRecord)> = Vec::new();
    for (impl_addr, check) in impl_results {
        if let BytecodeSafetyCheck::Clean(h) = check {
            verified_impls.insert(impl_addr, h);
            newly_persisted.push((
                impl_addr,
                PersistedCodehashRecord {
                    codehash: B256Bytes::from(h),
                    eip1167_impl: None,
                    safety_flags: PersistedCodehashRecord::SAFETY_VERIFIED_CLEAN,
                },
            ));
        }
    }

    let mut verified = HashMap::with_capacity(unique_targets.len());
    for (addr, (kind_tag, explicit_hash)) in unique_targets {
        let refuse = |code: Option<DiagCode>, reason: Cow<'static, str>| RejectedPoolRecord {
            protocol_tag: kind_tag,
            address: addr,
            code,
            reason,
        };

        let observed_hash = if let Some(rec) = cached_records
            .get(&addr)
            .filter(|r| (r.safety_flags & PersistedCodehashRecord::SAFETY_VERIFIED_CLEAN) != 0)
        {
            rec.codehash.to_b256()
        } else {
            let h = match fetched_results
                .get(&addr)
                .copied()
                .unwrap_or(BytecodeSafetyCheck::Empty)
            {
                BytecodeSafetyCheck::Empty => {
                    rejected.push(refuse(
                        None,
                        Cow::Borrowed("empty runtime bytecode at pinned block"),
                    ));
                    continue;
                }
                BytecodeSafetyCheck::Eip7702Delegated => {
                    rejected.push(refuse(
                        Some(DiagCode::E3034),
                        Cow::Borrowed("E3034 unexpected EIP-7702 delegated EOA bytecode"),
                    ));
                    continue;
                }
                BytecodeSafetyCheck::SelfDestruct => {
                    rejected.push(refuse(
                        Some(DiagCode::E3033),
                        Cow::Borrowed("E3033 metamorphic SELFDESTRUCT opcode in bytecode"),
                    ));
                    continue;
                }
                BytecodeSafetyCheck::Clean(h) => h,
            };
            if let Some(&impl_addr) = proxy_impl_by_target.get(&addr) {
                let impl_safe = verified_impls.contains_key(&impl_addr)
                    || cached_records.get(&impl_addr).is_some_and(|r| {
                        (r.safety_flags & PersistedCodehashRecord::SAFETY_VERIFIED_CLEAN) != 0
                    })
                    || matches!(
                        fetched_results.get(&impl_addr),
                        Some(BytecodeSafetyCheck::Clean(_))
                    );
                if !impl_safe {
                    rejected.push(refuse(
                        Some(DiagCode::E3033),
                        Cow::Borrowed(
                            "EIP-1167 minimal-proxy implementation failed bytecode safety checks",
                        ),
                    ));
                    continue;
                }
            }
            newly_persisted.push((
                addr,
                PersistedCodehashRecord {
                    codehash: B256Bytes::from(h),
                    eip1167_impl: proxy_impl_by_target
                        .get(&addr)
                        .copied()
                        .map(AddressBytes::from),
                    safety_flags: PersistedCodehashRecord::SAFETY_VERIFIED_CLEAN,
                },
            ));
            h
        };

        let registry_hash = registry
            .and_then(|reg| reg.get_by_address(header.chain.chain_id(), addr))
            .map(|vc| vc.codehash)
            .filter(|h| !is_empty_or_zero_codehash(*h));

        let pinned_hash = match (registry_hash, explicit_hash) {
            (Some(reg_h), Some(exp_h)) if reg_h != exp_h => {
                rejected.push(refuse(
                    None,
                    Cow::Owned(format!(
                        "contradictory expected codehash {exp_h} vs registry codehash {reg_h}"
                    )),
                ));
                continue;
            }
            (Some(reg_h), _) => Some(reg_h),
            (None, Some(exp_h)) => Some(exp_h),
            (None, None) => None,
        };

        if policy == BytecodeCheckPolicy::RequireExplicitPinForAll && pinned_hash.is_none() {
            rejected.push(refuse(
                None,
                Cow::Borrowed("missing pinned codehash under RequireExplicitPinForAll"),
            ));
            continue;
        }

        if let Some(expected) = pinned_hash
            && observed_hash != expected
        {
            rejected.push(refuse(
                Some(DiagCode::E3031),
                Cow::Owned(format!(
                    "E3031 runtime bytecode hash mismatch: expected {expected}, observed {observed_hash}"
                )),
            ));
            continue;
        }

        verified.insert(addr, observed_hash);
    }

    if let Some(st) = store
        && !newly_persisted.is_empty()
    {
        st.upsert_verified_codehashes(header.chain, &newly_persisted)?;
    }

    // Re-check per-seed expected_codehash if two seeds shared an address with distinct expectations.
    for seed in pools {
        let addr = seed.verification_address();
        if let (Some(&observed), Some(expected)) = (verified.get(&addr), seed.expected_codehash())
            && observed != expected
        {
            verified.remove(&addr);
            rejected.push(RejectedPoolRecord {
                protocol_tag: seed.kind_tag(),
                address: addr,
                code: Some(DiagCode::E3031),
                reason: Cow::Owned(format!(
                    "E3031 runtime bytecode hash mismatch: expected {expected}, observed {observed}"
                )),
            });
        }
    }

    Ok(verified)
}

fn seed_tokens_present(seed: &PoolSeed, token_map: &HashMap<Address, TokenId>) -> bool {
    match seed {
        PoolSeed::Ambient { base, quote, .. } => {
            token_map.contains_key(base) && token_map.contains_key(quote)
        }
        PoolSeed::WooFi {
            base,
            quote,
            second_base,
            ..
        } => {
            token_map.contains_key(base)
                && token_map.contains_key(quote)
                && second_base.is_none_or(|token| {
                    token != *base && token != *quote && token_map.contains_key(&token)
                })
        }
        PoolSeed::ConvexBooster {
            lp_token,
            deposit_token,
            ..
        } => token_map.contains_key(lp_token) && token_map.contains_key(deposit_token),
        PoolSeed::PancakeInfinityCl { key } | PoolSeed::PancakeInfinityBin { key, .. } => {
            token_map.contains_key(&key.currency0.to_address())
                && token_map.contains_key(&key.currency1.to_address())
        }
        PoolSeed::Ekubo { token0, token1, .. }
        | PoolSeed::UniV2 { token0, token1, .. }
        | PoolSeed::AeroV2 { token0, token1, .. }
        | PoolSeed::UniV3 { token0, token1, .. }
        | PoolSeed::AeroCl { token0, token1, .. }
        | PoolSeed::DiscreteBin { token0, token1, .. }
        | PoolSeed::ProactivePmm { token0, token1, .. }
        | PoolSeed::ShiftedCp { token0, token1, .. } => {
            token_map.contains_key(token0) && token_map.contains_key(token1)
        }
        PoolSeed::UniV4 { pool_key, .. } => {
            token_map.contains_key(&pool_key.currency0.to_address())
                && token_map.contains_key(&pool_key.currency1.to_address())
        }
        PoolSeed::CurveNg { coins, .. } => {
            coins.len() >= 2 && coins.iter().all(|c| token_map.contains_key(c))
        }
        PoolSeed::CurveCrypto { coins, .. } => {
            (coins.len() == 2 || coins.len() == 3)
                && coins.iter().all(|c| token_map.contains_key(c))
        }
        PoolSeed::Balancer { tokens, .. } | PoolSeed::CowBPool { tokens, .. } => {
            tokens.len() >= 2 && tokens.iter().all(|t| token_map.contains_key(t))
        }
        PoolSeed::GyroElliptic { tokens, flavor, .. } => {
            u32::try_from(tokens.len()).ok() == Some(flavor.expected_token_count())
                && tokens.iter().all(|t| token_map.contains_key(t))
        }
        PoolSeed::Pendle { sy, pt, .. } => token_map.contains_key(sy) && token_map.contains_key(pt),
        PoolSeed::Erc4626 { asset, share, .. } => {
            token_map.contains_key(asset) && token_map.contains_key(share)
        }
    }
}

fn mc_allow(target: Address, data: Vec<u8>) -> MulticallRequest {
    MulticallRequest {
        target,
        call_data: Bytes::from(data),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }
}

const fn mc_allow_static(target: Address, call_data: &'static [u8]) -> MulticallRequest {
    MulticallRequest {
        target,
        call_data: Bytes::from_static(call_data),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }
}

const fn encode_static_u8_word(selector: [u8; 4], byte31: u8) -> [u8; 36] {
    let [s0, s1, s2, s3] = selector;
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, byte31,
    ]
}

const fn encode_sel_address(selector: [u8; 4], addr: Address) -> [u8; 36] {
    let [s0, s1, s2, s3] = selector;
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
    ] = addr.0.0;
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9,
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
    ]
}

const fn encode_sel_b256(selector: [u8; 4], word: B256) -> [u8; 36] {
    let [s0, s1, s2, s3] = selector;
    let [
        w0,
        w1,
        w2,
        w3,
        w4,
        w5,
        w6,
        w7,
        w8,
        w9,
        w10,
        w11,
        w12,
        w13,
        w14,
        w15,
        w16,
        w17,
        w18,
        w19,
        w20,
        w21,
        w22,
        w23,
        w24,
        w25,
        w26,
        w27,
        w28,
        w29,
        w30,
        w31,
    ] = word.0;
    [
        s0, s1, s2, s3, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16,
        w17, w18, w19, w20, w21, w22, w23, w24, w25, w26, w27, w28, w29, w30, w31,
    ]
}

const fn encode_sel_u32(selector: [u8; 4], v: u32) -> [u8; 36] {
    let [s0, s1, s2, s3] = selector;
    let [b0, b1, b2, b3] = v.to_be_bytes();
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, b0, b1, b2, b3,
    ]
}

fn mc_allow_address(target: Address, selector: [u8; 4], addr: Address) -> MulticallRequest {
    MulticallRequest {
        target,
        call_data: Bytes::copy_from_slice(&encode_sel_address(selector, addr)),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }
}

fn mc_allow_b256(target: Address, selector: [u8; 4], word: B256) -> MulticallRequest {
    MulticallRequest {
        target,
        call_data: Bytes::copy_from_slice(&encode_sel_b256(selector, word)),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }
}

/// Contiguous byte slab for batching fixed-size ABI calldatas into one shared `Bytes` allocation.
struct CalldataSlab {
    buf: Vec<u8>,
    entries: Vec<(Address, u16)>,
}

impl CalldataSlab {
    fn with_capacity(calls: usize, bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            entries: Vec::with_capacity(calls),
        }
    }

    #[inline]
    fn push_address(&mut self, target: Address, selector: [u8; 4], addr: Address) {
        self.buf
            .extend_from_slice(&encode_sel_address(selector, addr));
        self.entries.push((target, 36));
    }

    #[inline]
    fn push_b256(&mut self, target: Address, selector: [u8; 4], word: B256) {
        self.buf.extend_from_slice(&encode_sel_b256(selector, word));
        self.entries.push((target, 36));
    }

    #[inline]
    fn push_i16(&mut self, target: Address, selector: [u8; 4], word_pos: i16) {
        let fill = if word_pos < 0 { 0xFF } else { 0x00 };
        let [b0, b1] = word_pos.to_be_bytes();
        self.buf.extend_from_slice(&selector);
        self.buf.extend_from_slice(&[fill; 30]);
        self.buf.extend_from_slice(&[b0, b1]);
        self.entries.push((target, 36));
    }

    #[inline]
    fn push_u24(&mut self, target: Address, selector: [u8; 4], id: u32) {
        let [_, b1, b2, b3] = id.to_be_bytes();
        self.buf.extend_from_slice(&selector);
        self.buf.extend_from_slice(&[0u8; 29]);
        self.buf.extend_from_slice(&[b1, b2, b3]);
        self.entries.push((target, 36));
    }

    #[inline]
    fn push_i32(&mut self, target: Address, selector: [u8; 4], v: i32) {
        let fill = if v < 0 { 0xFF } else { 0x00 };
        self.buf.extend_from_slice(&selector);
        self.buf.extend_from_slice(&[fill; 28]);
        self.buf.extend_from_slice(&v.to_be_bytes());
        self.entries.push((target, 36));
    }

    #[inline]
    fn push_addr_i16(&mut self, target: Address, selector: [u8; 4], addr: Address, word: i16) {
        let fill = if word < 0 { 0xFF } else { 0x00 };
        let [b0, b1] = word.to_be_bytes();
        self.buf
            .extend_from_slice(&encode_sel_address(selector, addr));
        self.buf.extend_from_slice(&[fill; 30]);
        self.buf.extend_from_slice(&[b0, b1]);
        self.entries.push((target, 68));
    }

    #[inline]
    fn push_b256_i16(&mut self, target: Address, selector: [u8; 4], id: B256, word: i16) {
        let fill = if word < 0 { 0xFF } else { 0x00 };
        let [b0, b1] = word.to_be_bytes();
        self.buf.extend_from_slice(&encode_sel_b256(selector, id));
        self.buf.extend_from_slice(&[fill; 30]);
        self.buf.extend_from_slice(&[b0, b1]);
        self.entries.push((target, 68));
    }

    #[inline]
    fn push_b256_u24(&mut self, target: Address, selector: [u8; 4], id: B256, bin_id: u32) {
        let [_, b1, b2, b3] = bin_id.to_be_bytes();
        self.buf.extend_from_slice(&encode_sel_b256(selector, id));
        self.buf.extend_from_slice(&[0u8; 29]);
        self.buf.extend_from_slice(&[b1, b2, b3]);
        self.entries.push((target, 68));
    }

    #[inline]
    fn push_pair(&mut self, target: Address, selector: [u8; 4], a: Address, b: Address) {
        self.buf.extend_from_slice(&encode_sel_address(selector, a));
        self.buf.extend_from_slice(&[0u8; 12]);
        self.buf.extend_from_slice(b.as_slice());
        self.entries.push((target, 68));
    }

    #[inline]
    fn push_pair_u8_u8(
        &mut self,
        target: Address,
        selector: [u8; 4],
        a: Address,
        b: Address,
        start: u8,
        end: u8,
    ) {
        self.buf.extend_from_slice(&encode_sel_address(selector, a));
        self.buf.extend_from_slice(&[0u8; 12]);
        self.buf.extend_from_slice(b.as_slice());
        self.buf.extend_from_slice(&[0u8; 31]);
        self.buf.push(start);
        self.buf.extend_from_slice(&[0u8; 31]);
        self.buf.push(end);
        self.entries.push((target, 132));
    }

    fn flush_into(self, out: &mut Vec<MulticallRequest>) {
        if self.entries.is_empty() {
            return;
        }
        let slab = Bytes::from(self.buf);
        out.reserve(self.entries.len());
        let mut offset = 0usize;
        for (target, len) in self.entries {
            let end = offset.saturating_add(usize::from(len));
            out.push(MulticallRequest {
                target,
                call_data: slab.slice(offset..end),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            });
            offset = end;
        }
    }
}

const CURVE_BALANCES_STATIC: [[u8; 36]; 8] = [
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 0),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 1),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 2),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 3),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 4),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 5),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 6),
    encode_static_u8_word(curve_ng_ext::balancesCall::SELECTOR, 7),
];
const CURVE_SIGNED_BALANCES_STATIC: [[u8; 36]; 8] = [
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 0),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 1),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 2),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 3),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 4),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 5),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 6),
    encode_static_u8_word(crate::abi_ext::curve_legacy::balancesCall::SELECTOR, 7),
];
const CURVE_PRICE_SCALE_STATIC: [[u8; 36]; 8] = [
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        0,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        1,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        2,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        3,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        4,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        5,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        6,
    ),
    encode_static_u8_word(
        curve_crypto_ext::indexed_price_scale::price_scaleCall::SELECTOR,
        7,
    ),
];
const ERC4626_MAX_DEPOSIT_ZERO: [u8; 36] =
    encode_static_u8_word(erc4626_abi::maxDepositCall::SELECTOR, 0);
const MAVERICK_FEE_TRUE: [u8; 36] = encode_static_u8_word(discrete_bin_ext::feeCall::SELECTOR, 1);
const MAVERICK_FEE_FALSE: [u8; 36] = encode_static_u8_word(discrete_bin_ext::feeCall::SELECTOR, 0);
const DODO_USER_FEE_RATE_ZERO: [u8; 36] =
    encode_static_u8_word(pmm_ext::getUserFeeRateCall::SELECTOR, 0);
const FLUID_READ_STORAGE_SLOT_1: [u8; 36] =
    encode_static_u8_word(shifted_cp_ext::readFromStorageCall::SELECTOR, 1);

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive Pass 1 Multicall3 request builder across all 14 PoolKindTag families"
)]
fn append_pass1_calls(
    seed: &PoolSeed,
    chain: Chain,
    strictness: HydrationStrictness,
    out: &mut Vec<MulticallRequest>,
) -> Result<(), IndexerError> {
    match seed {
        PoolSeed::Ambient { .. }
        | PoolSeed::Ekubo { .. }
        | PoolSeed::PancakeInfinityCl { .. }
        | PoolSeed::PancakeInfinityBin { .. } => singleton::append_calls(seed, out)?,
        PoolSeed::ConvexBooster {
            booster,
            pid,
            deposit_token,
            ..
        } => {
            append_convex_calls(*booster, *pid, *deposit_token, out);
        }
        PoolSeed::WooFi {
            address,
            base,
            quote,
            second_base,
            oracle,
        } => {
            append_woofi_calls(*address, *oracle, *base, *quote, *second_base, out);
        }
        PoolSeed::UniV2 { address, .. } => {
            out.push(mc_allow_static(
                *address,
                &uni_v2_abi::getReservesCall::SELECTOR,
            ));
            if strictness == HydrationStrictness::FailClosed {
                out.push(mc_allow_static(*address, &univ2_ext::token0Call::SELECTOR));
                out.push(mc_allow_static(*address, &univ2_ext::token1Call::SELECTOR));
            }
        }
        PoolSeed::AeroV2 { address, .. } => {
            out.extend([
                mc_allow_static(*address, &solidly_v2_abi::getReservesCall::SELECTOR),
                mc_allow_static(*address, &solidly_v2_ext::stableCall::SELECTOR),
                mc_allow_static(*address, &solidly_v2_ext::POOL_TYPECall::SELECTOR),
            ]);
        }
        PoolSeed::UniV3 { address, .. } => {
            out.extend([
                mc_allow_static(*address, &uni_v3_abi::slot0Call::SELECTOR),
                mc_allow_static(*address, &univ3_ext::liquidityCall::SELECTOR),
                mc_allow_static(*address, &univ3_ext::feeCall::SELECTOR),
                mc_allow_static(*address, &univ3_ext::tickSpacingCall::SELECTOR),
            ]);
        }
        PoolSeed::AeroCl { address, .. } => {
            out.extend([
                mc_allow_static(*address, &slipstream_ext::slot0Call::SELECTOR),
                mc_allow_static(*address, &univ3_ext::liquidityCall::SELECTOR),
                mc_allow_static(*address, &univ3_ext::feeCall::SELECTOR),
                mc_allow_static(*address, &univ3_ext::tickSpacingCall::SELECTOR),
            ]);
            if chain == Chain::Base {
                out.push(mc_allow_address(
                    AERO_DYNAMIC_SWAP_FEE_HOOK_BASE,
                    solidly_v2_ext::dynamicFeeConfigCall::SELECTOR,
                    *address,
                ));
            }
        }
        PoolSeed::UniV4 {
            state_view,
            pool_key,
            ..
        } => {
            let pool_id = compute_univ4_pool_id(pool_key)?;
            let mut slab = CalldataSlab::with_capacity(2, 72);
            slab.push_b256(*state_view, uni_v4_abi::getSlot0Call::SELECTOR, pool_id);
            slab.push_b256(*state_view, uni_v4_abi::getLiquidityCall::SELECTOR, pool_id);
            slab.flush_into(out);
        }
        PoolSeed::CurveNg { address, coins, .. } => {
            append_curve_ng_slim_calls(*address, coins.len(), out);
            append_curve_legacy_probes(*address, out);
            append_curve_signed_balances(*address, coins.len(), out);
        }
        PoolSeed::CowBPool { address, tokens } => {
            out.extend([
                mc_allow_static(*address, &balancer_ext::isFinalizedCall::SELECTOR),
                mc_allow_static(*address, &balancer_ext::getFinalTokensCall::SELECTOR),
                mc_allow_static(*address, &balancer_ext::getSwapFeeCall::SELECTOR),
            ]);
            let mut slab = CalldataSlab::with_capacity(
                tokens.len().saturating_mul(2),
                tokens.len().saturating_mul(72),
            );
            for &token in tokens {
                slab.push_address(*address, balancer_ext::getBalanceCall::SELECTOR, token);
                slab.push_address(
                    *address,
                    balancer_ext::getNormalizedWeightCall::SELECTOR,
                    token,
                );
            }
            slab.flush_into(out);
        }
        PoolSeed::Balancer {
            address,
            vault_binding,
            ..
        } => match *vault_binding {
            BalancerVaultBinding::V2 { vault, pool_id } => {
                out.extend([
                    mc_allow_b256(vault, balancer_ext::getPoolTokensCall::SELECTOR, pool_id),
                    mc_allow_static(*address, &balancer_ext::getNormalizedWeightsCall::SELECTOR),
                    mc_allow_static(*address, &balancer_ext::getScalingFactorsCall::SELECTOR),
                    mc_allow_static(*address, &balancer_ext::getSwapFeePercentageCall::SELECTOR),
                    mc_allow_static(
                        *address,
                        &balancer_ext::getAmplificationParameterCall::SELECTOR,
                    ),
                    mc_allow_static(
                        *address,
                        &balancer_ext::computeCurrentVirtualBalancesCall::SELECTOR,
                    ),
                ]);
            }
            BalancerVaultBinding::V3 { vault } => {
                let mut buf = Vec::with_capacity(144);
                buf.extend_from_slice(&encode_sel_address(
                    balancer_ext::getPoolTokenInfoCall::SELECTOR,
                    *address,
                ));
                buf.extend_from_slice(&encode_sel_address(
                    balancer_ext::getPoolTokenRatesCall::SELECTOR,
                    *address,
                ));
                buf.extend_from_slice(&encode_sel_address(
                    balancer_ext::getStaticSwapFeePercentageCall::SELECTOR,
                    *address,
                ));
                buf.extend_from_slice(&encode_sel_address(
                    balancer_ext::getHooksConfigCall::SELECTOR,
                    *address,
                ));
                let slab = Bytes::from(buf);
                out.extend([
                    MulticallRequest {
                        target: vault,
                        call_data: slab.slice(0..36),
                        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                    },
                    mc_allow_static(*address, &balancer_ext::getNormalizedWeightsCall::SELECTOR),
                    MulticallRequest {
                        target: vault,
                        call_data: slab.slice(36..72),
                        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                    },
                    MulticallRequest {
                        target: vault,
                        call_data: slab.slice(72..108),
                        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                    },
                    mc_allow_static(
                        *address,
                        &balancer_ext::getAmplificationParameterCall::SELECTOR,
                    ),
                    mc_allow_static(
                        *address,
                        &balancer_ext::computeCurrentVirtualBalancesCall::SELECTOR,
                    ),
                    MulticallRequest {
                        target: vault,
                        call_data: slab.slice(108..144),
                        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                    },
                ]);
            }
        },
        PoolSeed::Pendle {
            market, sy, router, ..
        } => {
            out.extend([
                mc_allow_address(*market, pendle_ext::readStateCall::SELECTOR, *router),
                mc_allow_static(*sy, &pendle_abi::exchangeRateCall::SELECTOR),
            ]);
        }
        PoolSeed::Erc4626 { vault, asset, .. } => {
            // Measure real vault-wide redemption liquidity via underlying balance held by `vault`
            // (NEVER `maxRedeem(address(0))`, which standard ERC-4626 vaults return `0` for!).
            out.extend([
                mc_allow_static(*vault, &erc4626_abi::totalAssetsCall::SELECTOR),
                mc_allow_static(*vault, &erc20_abi::totalSupplyCall::SELECTOR),
                mc_allow_static(*vault, &ERC4626_MAX_DEPOSIT_ZERO),
                mc_allow_address(*asset, erc20_abi::balanceOfCall::SELECTOR, *vault),
            ]);
        }
        PoolSeed::CurveCrypto { address, coins, .. } => {
            for idx in 0..coins.len() {
                if let Some(static_call) = CURVE_BALANCES_STATIC.get(idx) {
                    out.push(mc_allow_static(*address, static_call));
                } else {
                    out.push(mc_allow(
                        *address,
                        curve_ng_ext::balancesCall { i: U256::from(idx) }.abi_encode(),
                    ));
                }
            }
            out.extend([
                mc_allow_static(*address, &curve_ng_ext::ACall::SELECTOR),
                mc_allow_static(*address, &curve_crypto_ext::gammaCall::SELECTOR),
                mc_allow_static(*address, &curve_crypto_ext::DCall::SELECTOR),
                mc_allow_static(*address, &curve_crypto_ext::mid_feeCall::SELECTOR),
                mc_allow_static(*address, &curve_crypto_ext::out_feeCall::SELECTOR),
                mc_allow_static(*address, &curve_crypto_ext::fee_gammaCall::SELECTOR),
                mc_allow_static(*address, &curve_crypto_ext::ADMIN_FEECall::SELECTOR),
            ]);
            if coins.len() == 2 {
                out.push(mc_allow_static(
                    *address,
                    &curve_crypto_ext::price_scaleCall::SELECTOR,
                ));
            } else {
                for k in 0..coins.len().saturating_sub(1) {
                    if let Some(static_call) = CURVE_PRICE_SCALE_STATIC.get(k) {
                        out.push(mc_allow_static(*address, static_call));
                    } else {
                        out.push(mc_allow(
                            *address,
                            curve_crypto_ext::indexed_price_scale::price_scaleCall {
                                k: U256::from(k),
                            }
                            .abi_encode(),
                        ));
                    }
                }
            }
            out.extend([
                mc_allow_static(*address, &curve_ng_ext::admin_feeCall::SELECTOR),
                mc_allow_static(
                    *address,
                    &curve_crypto_ext::future_A_gamma_timeCall::SELECTOR,
                ),
            ]);
        }
        PoolSeed::GyroElliptic {
            address,
            vault_binding,
            flavor,
            ..
        } => {
            let flavor_sel: &'static [u8] = match flavor {
                GyroFlavor::Gyro2 => &balancer_ext::getSqrtParametersCall::SELECTOR,
                GyroFlavor::Gyro3 => &balancer_ext::getRoot3AlphaCall::SELECTOR,
                GyroFlavor::GyroE => &balancer_ext::getECLPParamsCall::SELECTOR,
            };
            match *vault_binding {
                BalancerVaultBinding::V2 { vault, pool_id } => {
                    out.extend([
                        mc_allow_b256(vault, balancer_ext::getPoolTokensCall::SELECTOR, pool_id),
                        mc_allow_static(*address, &balancer_ext::getScalingFactorsCall::SELECTOR),
                        mc_allow_static(
                            *address,
                            &balancer_ext::getSwapFeePercentageCall::SELECTOR,
                        ),
                        mc_allow_static(*address, flavor_sel),
                    ]);
                }
                BalancerVaultBinding::V3 { vault } => {
                    let mut buf = Vec::with_capacity(144);
                    buf.extend_from_slice(&encode_sel_address(
                        balancer_ext::getPoolTokenInfoCall::SELECTOR,
                        *address,
                    ));
                    buf.extend_from_slice(&encode_sel_address(
                        balancer_ext::getPoolTokenRatesCall::SELECTOR,
                        *address,
                    ));
                    buf.extend_from_slice(&encode_sel_address(
                        balancer_ext::getStaticSwapFeePercentageCall::SELECTOR,
                        *address,
                    ));
                    buf.extend_from_slice(&encode_sel_address(
                        balancer_ext::getHooksConfigCall::SELECTOR,
                        *address,
                    ));
                    let slab = Bytes::from(buf);
                    out.extend([
                        MulticallRequest {
                            target: vault,
                            call_data: slab.slice(0..36),
                            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                        },
                        MulticallRequest {
                            target: vault,
                            call_data: slab.slice(36..72),
                            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                        },
                        MulticallRequest {
                            target: vault,
                            call_data: slab.slice(72..108),
                            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                        },
                        mc_allow_static(*address, flavor_sel),
                        MulticallRequest {
                            target: vault,
                            call_data: slab.slice(108..144),
                            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
                        },
                    ]);
                }
            }
        }
        PoolSeed::DiscreteBin {
            address, flavor, ..
        } => match flavor {
            BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin => {
                out.extend([
                    mc_allow_static(*address, &discrete_bin_ext::getActiveIdCall::SELECTOR),
                    mc_allow_static(*address, &discrete_bin_ext::getBinStepCall::SELECTOR),
                    mc_allow_static(
                        *address,
                        &discrete_bin_ext::getStaticFeeParametersCall::SELECTOR,
                    ),
                    mc_allow_static(
                        *address,
                        &discrete_bin_ext::getVariableFeeParametersCall::SELECTOR,
                    ),
                ]);
            }
            BinFlavor::MaverickV1V2 => {
                out.extend([
                    mc_allow_static(*address, &discrete_bin_ext::getStateCall::SELECTOR),
                    mc_allow_static(*address, &MAVERICK_FEE_TRUE),
                    mc_allow_static(*address, &MAVERICK_FEE_FALSE),
                ]);
            }
        },
        PoolSeed::ProactivePmm {
            address,
            token0,
            token1,
            flavor,
            oracle,
            ..
        } => match flavor {
            PmmFlavor::Dodo => {
                out.extend([
                    mc_allow_static(*address, &pmm_ext::getPMMStateForCallCall::SELECTOR),
                    mc_allow_static(*address, &DODO_USER_FEE_RATE_ZERO),
                ]);
            }
            PmmFlavor::WooFiSpmm => {
                append_woofi_calls(*address, *oracle, *token0, *token1, None, out);
            }
        },
        PoolSeed::ShiftedCp {
            address,
            token0,
            token1,
            flavor,
            ..
        } => match flavor {
            ShiftedFlavor::KyberDmm => {
                out.push(mc_allow_static(
                    *address,
                    &shifted_cp_ext::getTradeInfoCall::SELECTOR,
                ));
            }
            ShiftedFlavor::SmardexFictitious => {
                out.extend([
                    mc_allow_static(*address, &smardex_abi::getReservesCall::SELECTOR),
                    mc_allow_static(*address, &smardex_abi::getFictiveReservesCall::SELECTOR),
                    mc_allow_static(*address, &smardex_abi::getPairFeesCall::SELECTOR),
                    // The factory can list legacy pairs with fixed rates and the accrued-fees view.
                    mc_allow_static(*address, &smardex_abi::getFeesCall::SELECTOR),
                ]);
            }
            ShiftedFlavor::BancorV3 => {}
            ShiftedFlavor::FluidDex => {
                if matches!(
                    chain,
                    Chain::EthereumMainnet | Chain::Base | Chain::ArbitrumOne
                ) {
                    out.extend([
                        mc_allow_address(
                            FLUID_DEX_RESERVES_RESOLVER,
                            shifted_cp_ext::getPoolReservesAdjustedCall::SELECTOR,
                            *address,
                        ),
                        mc_allow_static(*address, &FLUID_READ_STORAGE_SLOT_1),
                    ]);
                }
            }
            ShiftedFlavor::CarbonAsym => {
                let mut slab = CalldataSlab::with_capacity(2, 200);
                slab.push_pair_u8_u8(
                    *address,
                    shifted_cp_ext::strategiesByPairCall::SELECTOR,
                    *token0,
                    *token1,
                    0,
                    32,
                );
                slab.push_pair(
                    *address,
                    shifted_cp_ext::pairTradingFeePPMCall::SELECTOR,
                    *token0,
                    *token1,
                );
                slab.flush_into(out);
            }
        },
    }
    Ok(())
}

const MAX_CURVE_ABI_SHAPE_HINTS: usize = 8_192;
const MAX_BALANCER_SURGE_HOOK_HINTS: usize = 4_096;

fn curve_stable_ng_hints() -> &'static scc::HashMap<(Chain, Address, B256), ()> {
    static HINTS: std::sync::OnceLock<scc::HashMap<(Chain, Address, B256), ()>> =
        std::sync::OnceLock::new();
    HINTS.get_or_init(scc::HashMap::new)
}

fn is_known_curve_stable_ng(chain: Chain, address: Address, codehash: B256) -> bool {
    curve_stable_ng_hints().contains_sync(&(chain, address, codehash))
}

fn record_curve_stable_ng(chain: Chain, address: Address, codehash: B256) {
    let hints = curve_stable_ng_hints();
    if hints.len() < MAX_CURVE_ABI_SHAPE_HINTS || hints.contains_sync(&(chain, address, codehash)) {
        let _ = hints.upsert_sync((chain, address, codehash), ());
    }
}

fn forget_curve_stable_ng(chain: Chain, address: Address, codehash: B256) {
    let _ = curve_stable_ng_hints().remove_sync(&(chain, address, codehash));
}

fn append_curve_ng_slim_calls(address: Address, n: usize, out: &mut Vec<MulticallRequest>) {
    for idx in 0..n {
        if let Some(static_call) = CURVE_BALANCES_STATIC.get(idx) {
            out.push(mc_allow_static(address, static_call));
        } else {
            out.push(mc_allow(
                address,
                curve_ng_ext::balancesCall { i: U256::from(idx) }.abi_encode(),
            ));
        }
    }
    out.extend([
        mc_allow_static(address, &curve_ng_ext::stored_ratesCall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::initial_ACall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::future_ACall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::initial_A_timeCall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::future_A_timeCall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::feeCall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::offpeg_fee_multiplierCall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::admin_feeCall::SELECTOR),
    ]);
}

fn balancer_surge_hook_hints() -> &'static scc::HashMap<(Chain, Address, Address), Address> {
    static HINTS: std::sync::OnceLock<scc::HashMap<(Chain, Address, Address), Address>> =
        std::sync::OnceLock::new();
    HINTS.get_or_init(scc::HashMap::new)
}

fn collect_balancer_surge_hook_hints(
    chain: Chain,
    spans: &[PassOneSpan<'_>],
) -> (Vec<(usize, Address, usize)>, Vec<MulticallRequest>) {
    let hints = balancer_surge_hook_hints();
    let mut meta = Vec::new();
    let mut reqs = Vec::new();
    for span in spans {
        let PoolSeed::Balancer {
            address,
            vault_binding: BalancerVaultBinding::V3 { vault },
            ..
        } = span.seed
        else {
            continue;
        };
        if let Some(hook_contract) = hints
            .read_sync(&(chain, *vault, *address), |_, &hook| hook)
            .filter(|hook| !hook.is_zero())
        {
            let offset = reqs.len();
            reqs.extend([
                mc_allow(
                    hook_contract,
                    balancer_ext::getMaxSurgeFeePercentageCall { pool: *address }.abi_encode(),
                ),
                mc_allow(
                    hook_contract,
                    balancer_ext::getSurgeThresholdPercentageCall { pool: *address }.abi_encode(),
                ),
            ]);
            meta.push((span.start, hook_contract, offset));
        }
    }
    (meta, reqs)
}

fn decode_balancer_surge_pair(
    fee: &hpm_rpc::MulticallResult,
    threshold: &hpm_rpc::MulticallResult,
) -> Option<(u64, u64)> {
    if !fee.succeeded || !threshold.succeeded {
        return None;
    }
    let fee = balancer_ext::getMaxSurgeFeePercentageCall::abi_decode_returns(&fee.return_data)
        .ok()
        .and_then(|v| u64::try_from(v).ok())?;
    let threshold =
        balancer_ext::getSurgeThresholdPercentageCall::abi_decode_returns(&threshold.return_data)
            .ok()
            .and_then(|v| u64::try_from(v).ok())?;
    Some((fee, threshold))
}

async fn hydrate_balancer_hooks(
    client: &ErpcClient,
    header: &SnapshotHeader,
    spans: &[PassOneSpan<'_>],
    pass1: &[hpm_rpc::MulticallResult],
    hint_meta: &[(usize, Address, usize)],
    hint_results: &[hpm_rpc::MulticallResult],
) -> Result<BTreeMap<usize, (bool, Option<(u64, u64)>)>, IndexerError> {
    let hints = balancer_surge_hook_hints();
    let hint_by_span: HashMap<usize, (Address, usize)> = hint_meta
        .iter()
        .map(|&(start, hook, offset)| (start, (hook, offset)))
        .collect();
    let mut hooks = BTreeMap::new();
    let mut requests = Vec::new();
    let mut spans_with_hooks = Vec::new();
    for span in spans {
        let PoolSeed::Balancer {
            address,
            vault_binding: BalancerVaultBinding::V3 { vault },
            ..
        } = span.seed
        else {
            continue;
        };
        let config = pass1
            .get(span.start + 6)
            .filter(|result| result.succeeded)
            .and_then(|result| {
                balancer_ext::getHooksConfigCall::abi_decode_returns(&result.return_data).ok()
            });
        let Some(config) = config else {
            let _ = hints.remove_sync(&(header.chain, *vault, *address));
            hooks.insert(span.start, (true, None));
            continue;
        };
        if config.shouldCallBeforeSwap || config.shouldCallAfterSwap {
            let _ = hints.remove_sync(&(header.chain, *vault, *address));
            hooks.insert(span.start, (true, None));
            continue;
        }
        hooks.insert(span.start, (config.shouldCallComputeDynamicSwapFee, None));
        if !config.shouldCallComputeDynamicSwapFee || config.hooksContract.is_zero() {
            let _ = hints.remove_sync(&(header.chain, *vault, *address));
            continue;
        }
        if let Some(&(hint_hook, offset)) = hint_by_span.get(&span.start)
            && hint_hook == config.hooksContract
        {
            if let (Some(fee), Some(threshold)) = (
                hint_results.get(offset),
                hint_results.get(offset.saturating_add(1)),
            ) && let Some(decoded) = decode_balancer_surge_pair(fee, threshold)
                && let Some((_, fees)) = hooks.get_mut(&span.start)
            {
                *fees = Some(decoded);
            } else {
                let _ = hints.remove_sync(&(header.chain, *vault, *address));
            }
            continue;
        }
        spans_with_hooks.push((span.start, *vault, *address, config.hooksContract));
        requests.extend([
            mc_allow(
                config.hooksContract,
                balancer_ext::getMaxSurgeFeePercentageCall { pool: *address }.abi_encode(),
            ),
            mc_allow(
                config.hooksContract,
                balancer_ext::getSurgeThresholdPercentageCall { pool: *address }.abi_encode(),
            ),
        ]);
    }
    if requests.is_empty() {
        return Ok(hooks);
    }
    let responses = client
        .multicall3_pinned_concurrent(
            header,
            &requests,
            HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    for ((start, vault, address, hook_contract), [fee, threshold]) in spans_with_hooks
        .into_iter()
        .zip(responses.as_chunks::<2>().0)
    {
        if let Some(decoded) = decode_balancer_surge_pair(fee, threshold)
            && let Some((_, fees)) = hooks.get_mut(&start)
        {
            *fees = Some(decoded);
            if hints.len() < MAX_BALANCER_SURGE_HOOK_HINTS
                || hints.contains_sync(&(header.chain, vault, address))
            {
                let _ = hints.upsert_sync((header.chain, vault, address), hook_contract);
            }
        } else {
            let _ = hints.remove_sync(&(header.chain, vault, address));
        }
    }
    Ok(hooks)
}

pub(crate) fn append_convex_calls(
    booster: Address,
    pid: u32,
    deposit_token: Address,
    out: &mut Vec<MulticallRequest>,
) {
    out.extend([
        MulticallRequest {
            target: booster,
            call_data: Bytes::copy_from_slice(&encode_sel_u32(
                convex_ext::poolInfoCall::SELECTOR,
                pid,
            )),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        },
        mc_allow_static(deposit_token, &erc20_abi::totalSupplyCall::SELECTOR),
    ]);
}

fn decode_convex(
    booster: Address,
    pid: u32,
    lp: Address,
    deposit: Address,
    underlying_curve_pool: Address,
    results: &[hpm_rpc::MulticallResult],
    tables: TokenTables<'_>,
) -> Result<HydratedPoolData, PassOneFailure> {
    let state = decode_convex_state(lp, deposit, results)?;
    let asset_token = *tables
        .map
        .get(&lp)
        .ok_or(Cow::Borrowed("missing Convex LP token"))?;
    let share_token = *tables
        .map
        .get(&deposit)
        .ok_or(Cow::Borrowed("missing Convex deposit token"))?;
    Ok(HydratedPoolData::Erc4626 {
        vault: booster,
        asset_token,
        share_token,
        total_assets: state,
        total_supply: state,
        max_deposit: U256::MAX,
        max_redeem: state,
        entry_fee_bps: 0,
        exit_fee_bps: 0,
        pause_state: VaultPauseState::Active,
        mode: WrapperMode::ConvexCurveBooster,
        booster_pid: pid,
        underlying_curve_pool,
        tvl_e18: approx_token_value_e18(state, token_meta_for(tables.metas, asset_token)),
    })
}

pub(crate) fn decode_convex_pool_info(raw: &[u8]) -> Option<(Address, Address, bool)> {
    match raw.len() {
        160 => convex_ext::sidechain::poolInfoCall::abi_decode_returns_validate(raw)
            .ok()
            .map(|info| (info.lptoken, info.crvRewards, info.shutdown)),
        192 => convex_ext::poolInfoCall::abi_decode_returns_validate(raw)
            .ok()
            .map(|info| (info.lptoken, info.token, info.shutdown)),
        _ => None,
    }
}

pub(crate) fn decode_convex_state(
    lp: Address,
    deposit: Address,
    results: &[hpm_rpc::MulticallResult],
) -> Result<U256, Cow<'static, str>> {
    let (lptoken, receipt, shutdown) =
        decode_convex_pool_info(require_ok_bytes(results, 0, "Booster.poolInfo")?)
            .ok_or(Cow::Borrowed("invalid Convex poolInfo tuple"))?;
    if shutdown || lptoken != lp || receipt != deposit {
        return Err(Cow::Borrowed(
            "Convex pool is shut down or its token identity changed",
        ));
    }
    erc20_abi::totalSupplyCall::abi_decode_returns(
        require_ok_bytes(results, 1, "Convex deposit token totalSupply")
            .map_err(|_| Cow::Borrowed("Convex deposit token totalSupply reverted"))?,
    )
    .map_err(|e| Cow::Owned(format!("Convex deposit token totalSupply decode: {e}")))
}

fn append_woofi_calls(
    pool: Address,
    oracle: Address,
    base: Address,
    quote: Address,
    second_base: Option<Address>,
    out: &mut Vec<MulticallRequest>,
) {
    let call_count = if second_base.is_some() { 7 } else { 4 };
    let mut slab = CalldataSlab::with_capacity(call_count, call_count.saturating_mul(36));
    slab.push_address(pool, pmm_ext::tokenInfosCall::SELECTOR, quote);
    for base in [Some(base), second_base].into_iter().flatten() {
        slab.push_address(pool, pmm_ext::tokenInfosCall::SELECTOR, base);
        slab.push_address(oracle, pmm_ext::stateCall::SELECTOR, base);
        slab.push_address(oracle, pmm_ext::decimalsCall::SELECTOR, base);
    }
    slab.flush_into(out);
}

fn decode_woofi_base(
    results: &[hpm_rpc::MulticallResult],
    start: usize,
    admission: PoolAdmission,
) -> Result<WooFiSecondBase, PassOneFailure> {
    let info = pmm_ext::tokenInfosCall::abi_decode_returns(require_ok_bytes(
        results,
        start,
        "WooPPV2.tokenInfos(base)",
    )?)
    .map_err(|e| Cow::Owned(format!("WooPPV2.tokenInfos(base) decode: {e}")))?;
    let state = pmm_ext::stateCall::abi_decode_returns(require_ok_bytes(
        results,
        start + 1,
        "WooracleV2.state",
    )?)
    .map_err(|e| Cow::Owned(format!("WooracleV2.state decode: {e}")))?;
    let oracle_decimals = pmm_ext::decimalsCall::abi_decode_returns(require_ok_bytes(
        results,
        start + 2,
        "WooracleV2.decimals",
    )?)
    .map_err(|e| Cow::Owned(format!("WooracleV2.decimals decode: {e}")))?;
    let max_gamma_e18 =
        u64::try_from(info.maxGamma).map_err(|_| Cow::Borrowed("WooPPV2 maxGamma exceeds u64"))?;
    if !state.woFeasible || state.price == 0 || oracle_decimals > 77 {
        return Err(PoolRejection::InvalidOnchainParameter("invalid WooFi oracle state").into());
    }
    let _ = admission.checked_fee_cap_ppm(u32::from(info.feeRate) * 10)?;
    Ok(WooFiSecondBase {
        reserve: U256Bytes::from(U256::from(info.reserve)),
        oracle_price: U256Bytes::from(U256::from(state.price)),
        oracle_decimals,
        fee_rate_e5: info.feeRate,
        spread_e18: state.spread,
        coeff_e18: state.coeff,
        max_gamma_e18,
        max_notional_swap: U256Bytes::from(U256::from(info.maxNotionalSwap)),
    })
}

fn decode_woofi(
    address: Address,
    base: Address,
    quote: Address,
    second_base: Option<Address>,
    results: &[hpm_rpc::MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let quote_info = pmm_ext::tokenInfosCall::abi_decode_returns(require_ok_bytes(
        results,
        0,
        "WooPPV2.tokenInfos(quote)",
    )?)
    .map_err(|e| Cow::Owned(format!("WooPPV2.tokenInfos(quote) decode: {e}")))?;
    let first = decode_woofi_base(results, 1, admission)?;
    let second = second_base
        .map(|_| decode_woofi_base(results, 4, admission))
        .transpose()?;
    let mut tokens = Vec::with_capacity(2 + usize::from(second.is_some()));
    for token in [Some(base), Some(quote), second_base].into_iter().flatten() {
        tokens.push(
            *tables
                .map
                .get(&token)
                .ok_or(Cow::Borrowed("missing WooFi token"))?,
        );
    }
    let reserve0 = first.reserve.to_u256();
    let reserve1 = U256::from(quote_info.reserve);
    let priced_amounts = [
        Some(reserve0),
        Some(reserve1),
        second.map(|base| base.reserve.to_u256()),
    ];
    let tvl_e18 = tokens
        .iter()
        .zip(priced_amounts.into_iter().flatten())
        .fold(0u128, |sum, (&id, reserve)| {
            sum.saturating_add(approx_token_value_e18(
                reserve,
                token_meta_for(tables.metas, id),
            ))
        });
    Ok(HydratedPoolData::ProactivePmm {
        address,
        flavor: PmmFlavor::WooFiSpmm,
        tokens,
        reserve0,
        reserve1,
        guide_price_e18: first.oracle_price.to_u256(),
        k_e18: U256::ZERO,
        b0: U256::ZERO,
        q0: U256::ZERO,
        r_state: 0,
        lp_fee_e18: u64::from(first.fee_rate_e5) * 10_000_000_000_000,
        mt_fee_e18: 0,
        spread_e18: first.spread_e18,
        coeff_e18: first.coeff_e18,
        max_gamma_e18: first.max_gamma_e18,
        oracle_decimals: first.oracle_decimals,
        fee_rate_e5: first.fee_rate_e5,
        max_notional_swap: first.max_notional_swap,
        woofi_second_base: second,
        tvl_e18,
    })
}

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "native reserve and rate fields are held inline during hydration"
)]
enum HydratedPoolData {
    UniV2 {
        address: Address,
        tokens: [TokenId; 2],
        reserve0: u128,
        reserve1: u128,
        fee_bps: u16,
        fees: [u32; 2],
        flavor: UniV2Flavor,
        curve_supported: bool,
        gas_overhead: u32,
        tvl_e18: u128,
    },
    AeroV2 {
        address: Address,
        tokens: [TokenId; 2],
        curve_kind: SolidlyCurveKind,
        reserve0: U256,
        reserve1: U256,
        dec0_scale: U256,
        dec1_scale: U256,
        fee_ppm: u32,
        fee_cap_ppm: u32,
        tvl_e18: u128,
    },
    Clmm {
        tag: PoolKindTag,
        identity: ClmmIdentity,
        address: Address,
        tokens: [TokenId; 2],
        sqrt_price_x96: U256,
        tick: i32,
        liquidity: u128,
        fee_ppm: u32,
        fee_cap_ppm: u32,
        tick_spacing: i32,
        tick_window_words: u16,
        hydrated_word_bounds: TickWordCoverage,
        ticks: Vec<(i32, i128, u128)>,
        tvl_e18: u128,
    },
    UniV4 {
        state_view: Address,
        pool_manager: Address,
        pool_id: B256,
        pool_key: UniV4PoolKey,
        hook_policy: HookPolicy,
        tokens: [TokenId; 2],
        sqrt_price_x96: U256,
        tick: i32,
        liquidity: u128,
        fee_ppm: u32,
        fee_cap_ppm: u32,
        protocol_fees: [u32; 2],
        tick_spacing: i32,
        tick_window_words: u16,
        hydrated_word_bounds: TickWordCoverage,
        ticks: Vec<(i32, i128, u128)>,
        tvl_e18: u128,
    },
    CurveNg {
        address: Address,
        tokens: Vec<TokenId>,
        balances: Vec<U256>,
        stored_rates: Vec<U256>,
        flavor: CurveStableFlavor,
        legacy: bool,
        base_pool: Address,
        base_virtual_price: U256,
        lp_total_supply: U256,
        underlying_tokens: Option<Vec<TokenId>>,
        a_precision: u64,
        initial_a: u64,
        future_a: u64,
        initial_a_time: u64,
        future_a_time: u64,
        fee: u64,
        offpeg_fee_multiplier: u64,
        admin_fee: u64,
        tvl_e18: u128,
    },
    Balancer {
        address: Address,
        tokens: Vec<TokenId>,
        balances: Vec<U256>,
        weights_wad: Vec<U256>,
        scaling_factors: Vec<U256>,
        swap_fee_wad: u64,
        amplification: u64,
        amp_precision: u64,
        flavor: BalancerFlavor,
        vault_version: u8,
        v2_pool_id: B256,
        virtual_balance_0: U256,
        virtual_balance_1: U256,
        max_surge_fee_wad: u64,
        surge_threshold_wad: u64,
        tvl_e18: u128,
    },
    Pendle {
        market: Address,
        tokens: [TokenId; 2],
        total_pt: i128,
        total_sy: i128,
        total_lp: i128,
        expiry: u64,
        scalar_root: i128,
        initial_anchor: i128,
        ln_fee_rate_root: u64,
        reserve_fee_percent: u8,
        last_ln_implied_rate: u64,
        py_index_stored: U256,
        tvl_e18: u128,
    },
    Erc4626 {
        vault: Address,
        asset_token: TokenId,
        share_token: TokenId,
        total_assets: U256,
        total_supply: U256,
        max_deposit: U256,
        max_redeem: U256,
        entry_fee_bps: u16,
        exit_fee_bps: u16,
        pause_state: VaultPauseState,
        mode: WrapperMode,
        booster_pid: u32,
        underlying_curve_pool: Address,
        tvl_e18: u128,
    },
    CurveCrypto {
        address: Address,
        tokens: Vec<TokenId>,
        balances: Vec<U256>,
        price_scale: Vec<U256>,
        receiver: bool,
        precisions: Vec<U256>,
        a: U256,
        gamma: U256,
        d: U256,
        mid_fee: u64,
        out_fee: u64,
        fee_gamma: U256,
        admin_fee: u64,
        future_a_gamma_time: u64,
        tvl_e18: u128,
    },
    GyroElliptic {
        address: Address,
        flavor: GyroFlavor,
        tokens: Vec<TokenId>,
        balances: Vec<U256>,
        scaling_factors: Vec<U256>,
        swap_fee_wad: u64,
        vault_version: u8,
        v2_pool_id: B256,
        c: I256,
        s: I256,
        alpha: I256,
        beta: I256,
        lambda: I256,
        tau_alpha_x: I256,
        tau_alpha_y: I256,
        tau_beta_x: I256,
        tau_beta_y: I256,
        u: I256,
        v: I256,
        w: I256,
        z: I256,
        d_sq: I256,
        tvl_e18: u128,
    },
    DiscreteBin {
        address: Address,
        pool_key_id: B256,
        pancake_infinity_key: Option<PancakeInfinityPoolKey>,
        flavor: BinFlavor,
        tokens: [TokenId; 2],
        active_id: i32,
        bin_step: u16,
        base_factor: u16,
        var_fee_ctl: u32,
        vol_accum: u32,
        id_reference: i32,
        volatility_reference: u32,
        max_volatility_accumulator: u32,
        filter_period: u16,
        decay_period: u16,
        reduction_factor: u16,
        time_of_last_update: u64,
        fee_a_in_ppm: u32,
        fee_b_in_ppm: u32,
        protocol_fees: [u32; 2],
        protocol_share_bps: u16,
        bin_window: u16,
        bins: Vec<(i32, u128, u128)>,
        tvl_e18: u128,
    },
    ProactivePmm {
        address: Address,
        flavor: PmmFlavor,
        tokens: Vec<TokenId>,
        reserve0: U256,
        reserve1: U256,
        guide_price_e18: U256,
        k_e18: U256,
        b0: U256,
        q0: U256,
        r_state: u8,
        lp_fee_e18: u64,
        mt_fee_e18: u64,
        spread_e18: u64,
        coeff_e18: u64,
        max_gamma_e18: u64,
        oracle_decimals: u8,
        fee_rate_e5: u16,
        max_notional_swap: U256Bytes,
        woofi_second_base: Option<WooFiSecondBase>,
        tvl_e18: u128,
    },
    ShiftedCp {
        address: Address,
        flavor: ShiftedFlavor,
        tokens: [TokenId; 2],
        real_r0: U256,
        real_r1: U256,
        virtual_r0: U256,
        virtual_r1: U256,
        fee_ppm_01: u32,
        fee_ppm_10: u32,
        strategy_id: U256,
        max_out_0: U256,
        max_out_1: U256,
        carbon_orders: Option<[CarbonOrder; 2]>,
        fluid_curves: Option<FluidDualCurve>,
        smardex_fictitious: Option<[U256Bytes; 2]>,
        tvl_e18: u128,
    },
}

impl HydratedPoolData {
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "forwards the ABI's dynamic swap fee flag"
    )]
    fn apply_balancer_hook(
        &mut self,
        dynamic: bool,
        fees: Option<(u64, u64)>,
        admission: PoolAdmission,
    ) -> Result<(), PassOneFailure> {
        if let Self::Balancer {
            flavor,
            swap_fee_wad,
            max_surge_fee_wad,
            surge_threshold_wad,
            ..
        } = self
        {
            if let Some((fee, threshold)) = fees
                && *flavor == BalancerFlavor::Stable
                && fee >= *swap_fee_wad
                && threshold <= WAD_FEE_DENOMINATOR
            {
                let ppm = wad_fee_to_ppm_ceil(fee)
                    .ok_or(Cow::Borrowed("invalid StableSurge maximum fee"))?;
                let _ = admission.checked_fee_cap_ppm(ppm)?;
                *flavor = BalancerFlavor::StableSurge;
                *max_surge_fee_wad = fee;
                *surge_threshold_wad = threshold;
            } else if dynamic {
                return Err(
                    Cow::Borrowed("unmodeled Balancer V3 swap hook or dynamic swap fee").into(),
                );
            }
        }
        Ok(())
    }

    const fn with_verified_wire(&self, mut meta: PoolVenueMeta) -> PoolVenueMeta {
        let wire_abi = match self {
            Self::CurveNg {
                legacy,
                underlying_tokens,
                ..
            } => {
                if *legacy
                    && matches!(
                        meta.protocol_id,
                        ProtocolId::CurveStableSwapNg | ProtocolId::CurveStableV1
                    )
                {
                    meta.protocol_id = ProtocolId::CurveStableV1;
                    meta.version = ProtocolVersion::V1;
                }
                if underlying_tokens.is_some() {
                    SwapWireAbi::CurveUnderlying
                } else if *legacy {
                    SwapWireAbi::CurveV1Int128
                } else {
                    SwapWireAbi::CurveNgReceiver
                }
            }
            Self::CurveCrypto { receiver: true, .. } => SwapWireAbi::CurveCryptoReceiver,
            Self::CurveCrypto { .. } => SwapWireAbi::CurveV2Uint256,
            _ => return meta,
        };
        meta.wire_abi = wire_abi;
        let gas = gas_profile_for_wire_abi(wire_abi);
        meta.base_gas_units = gas.base_gas_units;
        meta.per_step_gas_units = gas.per_step_gas_units;
        meta
    }

    const fn protocol_and_address(&self) -> (PoolKindTag, Address) {
        match self {
            Self::UniV2 { address, .. } => (PoolKindTag::UniV2, *address),
            Self::AeroV2 { address, .. } => (PoolKindTag::AeroV2, *address),
            Self::Clmm { tag, address, .. } => (*tag, *address),
            Self::UniV4 { state_view, .. } => (PoolKindTag::UniV4, *state_view),
            Self::CurveNg { address, .. } => (PoolKindTag::CurveNg, *address),
            Self::Balancer { address, .. } => (PoolKindTag::Balancer, *address),
            Self::Pendle { market, .. } => (PoolKindTag::Pendle, *market),
            Self::Erc4626 { vault, .. } => (PoolKindTag::Erc4626, *vault),
            Self::CurveCrypto { address, .. } => (PoolKindTag::CurveCrypto, *address),
            Self::GyroElliptic { address, .. } => (PoolKindTag::GyroElliptic, *address),
            Self::DiscreteBin { address, .. } => (PoolKindTag::DiscreteBin, *address),
            Self::ProactivePmm { address, .. } => (PoolKindTag::ProactivePmm, *address),
            Self::ShiftedCp { address, .. } => (PoolKindTag::ShiftedCp, *address),
        }
    }
}

/// Computes vault-wide ERC-4626 redeemable share capacity (`M17` / `R2-M5`) from liquid underlying
/// balance held by the vault (`min(vault_underlying_balance, total_assets)`), delegating directly
/// to [`hpm_protocols::math::erc4626::vault_wide_max_redeem_shares`].
///
/// Fails closed to `U256::ZERO` whenever `asset.balanceOf(vault)` failed or returned malformed
/// data — NEVER optimistically assumes `totalAssets` is liquid!
pub(crate) fn compute_erc4626_max_redeem(
    total_assets: U256,
    total_supply: U256,
    vault_underlying_balance: Option<U256>,
    pause_state: VaultPauseState,
) -> U256 {
    let Some(liquid_balance) = vault_underlying_balance else {
        return U256::ZERO;
    };
    hpm_protocols::math::erc4626::vault_wide_max_redeem_shares(
        liquid_balance,
        total_assets,
        total_supply,
        pause_state,
    )
    .unwrap_or(U256::ZERO)
}

fn require_ok_bytes<'a>(
    results: &'a [hpm_rpc::MulticallResult],
    idx: usize,
    label: &'static str,
) -> Result<&'a [u8], Cow<'static, str>> {
    let res = results
        .get(idx)
        .ok_or_else(|| Cow::Owned(format!("missing Multicall3 result index {idx} for {label}")))?;
    if !res.succeeded {
        return Err(Cow::Owned(format!("Multicall3 probe {label} reverted")));
    }
    Ok(res.return_data.as_ref())
}

fn pow10_u256(decimals: u8) -> U256 {
    let exp = u32::from(decimals.min(38));
    U256::from(10u64).pow(U256::from(exp))
}

fn approx_token_value_e18(amount: U256, meta: Option<&TokenMeta>) -> u128 {
    let Some(m) = meta else {
        return 0;
    };
    if amount.is_zero() || m.base_price_hint_e18 == 0 {
        return 0;
    }
    let scale = pow10_u256(m.decimals);
    let price = U256::from(m.base_price_hint_e18);
    let prod = amount.saturating_mul(price);
    let val = prod.checked_div(scale).unwrap_or(U256::ZERO);
    u128::try_from(val).unwrap_or(u128::MAX)
}

/// Estimates active in-range CLMM TVL in `1e18` base units from virtual liquidity `L` and
/// `sqrtPriceX96` via exact integer virtual reserves `amount0 = floor(L * 2^96 / sqrtP)` and
/// `amount1 = floor(L * sqrtP / 2^96)`, normalized by token decimals and price hints.
fn approx_clmm_in_range_tvl_e18(
    liquidity: u128,
    sqrt_price_x96: U256,
    meta0: Option<&TokenMeta>,
    meta1: Option<&TokenMeta>,
) -> u128 {
    if liquidity == 0 || sqrt_price_x96.is_zero() {
        return 0;
    }
    let liq = U256::from(liquidity);
    let amount0 = liq
        .checked_shl(96)
        .and_then(|num| num.checked_div(sqrt_price_x96))
        .unwrap_or(U256::ZERO);
    let amount1 = liq
        .checked_mul(sqrt_price_x96)
        .map_or(U256::ZERO, |prod| prod >> 96);
    approx_token_value_e18(amount0, meta0).saturating_add(approx_token_value_e18(amount1, meta1))
}

fn token_meta_for(metas: &[TokenMeta], id: TokenId) -> Option<&TokenMeta> {
    usize::try_from(id.0).ok().and_then(|i| metas.get(i))
}

fn decode_v4_fees(
    key: &UniV4PoolKey,
    slot: &uni_v4_abi::getSlot0Return,
    admission: PoolAdmission,
) -> Result<(u32, [u32; 2]), PassOneFailure> {
    let fee_ppm = slot.lpFee.to::<u32>();
    let is_dynamic = (key.fee & UNIV4_DYNAMIC_FEE_FLAG) != 0;
    // Dynamic-fee UniV4 pools carry `0x800000` in `key.fee`: ALWAYS use live
    // `slot.lpFee` (even when `0`), NEVER fall back to the `0x800000` flag bit!
    let effective_fee = if is_dynamic {
        fee_ppm
    } else if admission.strictness == HydrationStrictness::FailClosed {
        if fee_ppm != key.fee {
            return Err(PoolRejection::InvalidOnchainParameter(
                "UniV4 static-fee slot0.lpFee disagrees with key.fee",
            )
            .into());
        }
        fee_ppm
    } else if fee_ppm == 0 {
        key.fee
    } else {
        fee_ppm
    };
    let protocol_fees = singleton::unpack_protocol_fees(slot.protocolFee);
    if protocol_fees.iter().any(|&fee| fee > 1_000) {
        return Err(Cow::Borrowed("invalid UniV4 protocol fee").into());
    }
    let _ = singleton::max_composed_fee(effective_fee, protocol_fees)?;
    let _ = admission.checked_fee_cap_ppm(effective_fee)?;
    Ok((effective_fee, protocol_fees))
}

/// A CLMM pool's `fee()` read, when it succeeded and decoded as a `uint24` (a wider word is no
/// fee, never a truncated one).
fn read_clmm_fee(result: Option<&hpm_rpc::MulticallResult>) -> Option<u32> {
    result
        .filter(|r| r.succeeded)
        .and_then(|r| univ3_ext::feeCall::abi_decode_returns_validate(&r.return_data).ok())
        .map(|fee| fee.to::<u32>())
}

/// A CLMM pool's `tickSpacing()` read, when it succeeded and decoded as an `int24` (a wider word
/// is no spacing, never a truncated one).
fn read_clmm_tick_spacing(result: Option<&hpm_rpc::MulticallResult>) -> Option<i32> {
    result
        .filter(|r| r.succeeded)
        .and_then(|r| univ3_ext::tickSpacingCall::abi_decode_returns_validate(&r.return_data).ok())
        .map(|spacing| spacing.as_i32())
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive Pass 1 Multicall3 response decoder across all 9 PoolKindTag families"
)]
fn decode_pass1_pool(
    seed: &PoolSeed,
    results: &[hpm_rpc::MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
    block_timestamp: u64,
) -> Result<HydratedPoolData, PassOneFailure> {
    let TokenTables {
        map: token_map,
        metas: token_metas,
    } = tables;
    match seed {
        PoolSeed::Ambient { .. }
        | PoolSeed::Ekubo { .. }
        | PoolSeed::PancakeInfinityCl { .. }
        | PoolSeed::PancakeInfinityBin { .. } => {
            singleton::decode(seed, results, tables, admission)
        }
        PoolSeed::ConvexBooster {
            booster,
            pid,
            lp_token,
            deposit_token,
            underlying_curve_pool,
        } => decode_convex(
            *booster,
            *pid,
            *lp_token,
            *deposit_token,
            *underlying_curve_pool,
            results,
            tables,
        ),
        PoolSeed::WooFi {
            address,
            base,
            quote,
            second_base,
            ..
        } => decode_woofi(
            *address,
            *base,
            *quote,
            *second_base,
            results,
            tables,
            admission,
        ),
        PoolSeed::UniV2 {
            address,
            token0,
            token1,
            fee_bps,
            gas_overhead,
            ..
        } => {
            let t0 = *token_map
                .get(token0)
                .ok_or(Cow::Borrowed("missing token0"))?;
            let t1 = *token_map
                .get(token1)
                .ok_or(Cow::Borrowed("missing token1"))?;
            let raw = require_ok_bytes(results, 0, "UniV2.getReserves")?;
            let dec = uni_v2_abi::getReservesCall::abi_decode_returns(raw)
                .map_err(|e| Cow::Owned(format!("UniV2.getReserves decode: {e}")))?;
            if admission.strictness == HydrationStrictness::FailClosed {
                let raw_t0 = require_ok_bytes(results, 1, "UniV2.token0")?;
                let onchain_t0 = univ2_ext::token0Call::abi_decode_returns(raw_t0)
                    .map_err(|e| Cow::Owned(format!("UniV2.token0 decode: {e}")))?;
                let raw_t1 = require_ok_bytes(results, 2, "UniV2.token1")?;
                let onchain_t1 = univ2_ext::token1Call::abi_decode_returns(raw_t1)
                    .map_err(|e| Cow::Owned(format!("UniV2.token1 decode: {e}")))?;
                if onchain_t0 != *token0 || onchain_t1 != *token1 {
                    return Err(PoolRejection::InvalidOnchainParameter(
                        "UniV2 onchain token0/token1 disagrees with PoolSeed",
                    )
                    .into());
                }
                let _ = admission.checked_fee_cap_ppm(bps_to_ppm(*fee_bps))?;
            }
            let r0 = dec.reserve0.to::<u128>();
            let r1 = dec.reserve1.to::<u128>();
            let tvl = approx_token_value_e18(U256::from(r0), token_meta_for(token_metas, t0))
                .saturating_add(approx_token_value_e18(
                    U256::from(r1),
                    token_meta_for(token_metas, t1),
                ));
            Ok(HydratedPoolData::UniV2 {
                address: *address,
                tokens: [t0, t1],
                reserve0: r0,
                reserve1: r1,
                fee_bps: *fee_bps,
                fees: [bps_to_ppm(*fee_bps); 2],
                flavor: UniV2Flavor::Standard,
                curve_supported: true,
                gas_overhead: *gas_overhead,
                tvl_e18: tvl,
            })
        }
        PoolSeed::AeroV2 {
            address,
            token0,
            token1,
            curve_kind,
            fee_ppm,
            ..
        } => {
            let t0 = *token_map
                .get(token0)
                .ok_or(Cow::Borrowed("missing token0"))?;
            let t1 = *token_map
                .get(token1)
                .ok_or(Cow::Borrowed("missing token1"))?;
            let raw_res = require_ok_bytes(results, 0, "SolidlyV2.getReserves")?;
            let dec = solidly_v2_abi::getReservesCall::abi_decode_returns(raw_res)
                .map_err(|e| Cow::Owned(format!("SolidlyV2.getReserves decode: {e}")))?;
            let stable = results
                .get(1)
                .filter(|r| r.succeeded)
                .and_then(|r| {
                    solidly_v2_ext::stableCall::abi_decode_returns_validate(&r.return_data).ok()
                })
                .map(|is_stable| {
                    if is_stable {
                        SolidlyCurveKind::Stable
                    } else {
                        SolidlyCurveKind::Volatile
                    }
                });
            let resolved_curve = solidly_curve_kind(
                PoolTypeRead::decode(results.get(2)),
                stable,
                *curve_kind,
                admission,
            )?;
            let fee_ppm = admission.solidly_fee_ppm(*fee_ppm)?;
            let fee_cap_ppm = admission.checked_fee_cap_ppm(fee_ppm)?;
            let d0 = token_meta_for(token_metas, t0)
                .ok_or(Cow::Borrowed("missing token0 meta"))?
                .decimals;
            let d1 = token_meta_for(token_metas, t1)
                .ok_or(Cow::Borrowed("missing token1 meta"))?
                .decimals;
            let tvl = approx_token_value_e18(dec.reserve0, token_meta_for(token_metas, t0))
                .saturating_add(approx_token_value_e18(
                    dec.reserve1,
                    token_meta_for(token_metas, t1),
                ));
            Ok(HydratedPoolData::AeroV2 {
                address: *address,
                tokens: [t0, t1],
                curve_kind: resolved_curve,
                reserve0: dec.reserve0,
                reserve1: dec.reserve1,
                dec0_scale: pow10_u256(d0),
                dec1_scale: pow10_u256(d1),
                fee_ppm,
                fee_cap_ppm,
                tvl_e18: tvl,
            })
        }
        PoolSeed::UniV3 {
            address,
            token0,
            token1,
            fee_ppm,
            tick_spacing,
            tick_window_words,
            ..
        } => {
            let t0 = *token_map
                .get(token0)
                .ok_or(Cow::Borrowed("missing token0"))?;
            let t1 = *token_map
                .get(token1)
                .ok_or(Cow::Borrowed("missing token1"))?;
            let raw_slot0 = require_ok_bytes(results, 0, "UniV3.slot0")?;
            let s0 = uni_v3_abi::slot0Call::abi_decode_returns(raw_slot0)
                .map_err(|e| Cow::Owned(format!("UniV3.slot0 decode: {e}")))?;
            let raw_liq = require_ok_bytes(results, 1, "UniV3.liquidity")?;
            let liq = univ3_ext::liquidityCall::abi_decode_returns(raw_liq)
                .map_err(|e| Cow::Owned(format!("UniV3.liquidity decode: {e}")))?;
            let live_fee = admission.read_or_seed(
                read_clmm_fee(results.get(2)),
                *fee_ppm,
                PoolParameter::Fee,
            )?;
            let live_ts = admission.read_or_seed(
                read_clmm_tick_spacing(results.get(3)),
                *tick_spacing,
                PoolParameter::TickSpacing,
            )?;
            let live_ts =
                admission.positive_tick_spacing(live_ts, "UniV3 tickSpacing must be > 0")?;
            let fee_cap_ppm = admission.checked_fee_cap_ppm(live_fee)?;
            let sqrt_price_x96 = U256::from(s0.sqrtPriceX96);
            let tvl_e18 = approx_clmm_in_range_tvl_e18(
                liq,
                sqrt_price_x96,
                token_meta_for(token_metas, t0),
                token_meta_for(token_metas, t1),
            );
            Ok(HydratedPoolData::Clmm {
                identity: ClmmIdentity::default(),
                tag: PoolKindTag::UniV3,
                address: *address,
                tokens: [t0, t1],
                sqrt_price_x96,
                tick: s0.tick.as_i32(),
                liquidity: liq,
                fee_ppm: live_fee,
                fee_cap_ppm,
                tick_spacing: live_ts,
                tick_window_words: *tick_window_words,
                hydrated_word_bounds: TickWordCoverage::None,
                ticks: Vec::new(),
                tvl_e18,
            })
        }
        PoolSeed::AeroCl {
            address,
            token0,
            token1,
            fee_ppm,
            tick_spacing,
            tick_window_words,
            ..
        } => {
            let t0 = *token_map
                .get(token0)
                .ok_or(Cow::Borrowed("missing token0"))?;
            let t1 = *token_map
                .get(token1)
                .ok_or(Cow::Borrowed("missing token1"))?;
            let raw_slot0 = require_ok_bytes(results, 0, "AeroCL.slot0")?;
            let s0 = slipstream_ext::slot0Call::abi_decode_returns(raw_slot0)
                .map_err(|e| Cow::Owned(format!("AeroCL.slot0 decode: {e}")))?;
            let raw_liq = require_ok_bytes(results, 1, "AeroCL.liquidity")?;
            let liq = univ3_ext::liquidityCall::abi_decode_returns(raw_liq)
                .map_err(|e| Cow::Owned(format!("AeroCL.liquidity decode: {e}")))?;
            let live_fee = admission.read_or_seed(
                read_clmm_fee(results.get(2)),
                *fee_ppm,
                PoolParameter::Fee,
            )?;
            let live_ts = admission.read_or_seed(
                read_clmm_tick_spacing(results.get(3)),
                *tick_spacing,
                PoolParameter::TickSpacing,
            )?;
            let live_ts =
                admission.positive_tick_spacing(live_ts, "AeroCL tickSpacing must be > 0")?;
            let mut fee_cap_ppm = admission.checked_fee_cap_ppm(live_fee)?;
            if let Some(dyn_res) = results.get(4).filter(|r| r.succeeded)
                && let Ok(cfg) = solidly_v2_ext::dynamicFeeConfigCall::abi_decode_returns_validate(
                    &dyn_res.return_data,
                )
            {
                let hook_cap = cfg._feeCap.to::<u32>();
                if hook_cap > 0 && hook_cap < PPM_DENOMINATOR {
                    fee_cap_ppm = fee_cap_ppm.max(hook_cap);
                }
            }
            let sqrt_price_x96 = U256::from(s0.sqrtPriceX96);
            let tvl_e18 = approx_clmm_in_range_tvl_e18(
                liq,
                sqrt_price_x96,
                token_meta_for(token_metas, t0),
                token_meta_for(token_metas, t1),
            );
            Ok(HydratedPoolData::Clmm {
                identity: ClmmIdentity::default(),
                tag: PoolKindTag::AeroCl,
                address: *address,
                tokens: [t0, t1],
                sqrt_price_x96,
                tick: s0.tick.as_i32(),
                liquidity: liq,
                fee_ppm: live_fee,
                fee_cap_ppm,
                tick_spacing: live_ts,
                tick_window_words: *tick_window_words,
                hydrated_word_bounds: TickWordCoverage::None,
                ticks: Vec::new(),
                tvl_e18,
            })
        }
        PoolSeed::UniV4 {
            state_view,
            pool_manager,
            pool_key,
            hook_policy,
            tick_window_words,
            ..
        } => {
            let live_ts = admission
                .positive_tick_spacing(pool_key.tick_spacing, "UniV4 tick_spacing must be > 0")?;
            let t0 = *token_map
                .get(&pool_key.currency0.to_address())
                .ok_or(Cow::Borrowed("missing currency0"))?;
            let t1 = *token_map
                .get(&pool_key.currency1.to_address())
                .ok_or(Cow::Borrowed("missing currency1"))?;
            let pool_id = compute_univ4_pool_id(pool_key)
                .map_err(|e| Cow::Owned(format!("UniV4 pool_id: {e}")))?;
            let raw_slot0 = require_ok_bytes(results, 0, "UniV4.StateView.getSlot0")?;
            let s0 = uni_v4_abi::getSlot0Call::abi_decode_returns(raw_slot0)
                .map_err(|e| Cow::Owned(format!("UniV4.getSlot0 decode: {e}")))?;
            let raw_liq = require_ok_bytes(results, 1, "UniV4.StateView.getLiquidity")?;
            let liq = uni_v4_abi::getLiquidityCall::abi_decode_returns(raw_liq)
                .map_err(|e| Cow::Owned(format!("UniV4.getLiquidity decode: {e}")))?;
            let sqrt_price_x96 = U256::from(s0.sqrtPriceX96);
            if admission.strictness == HydrationStrictness::FailClosed && sqrt_price_x96.is_zero() {
                return Err(PoolRejection::InvalidOnchainParameter(
                    "UniV4 pool is uninitialized (sqrtPriceX96 == 0)",
                )
                .into());
            }
            let (effective_fee, protocol_fees) = decode_v4_fees(pool_key, &s0, admission)?;
            let fee_cap_ppm = admission.checked_fee_cap_ppm(effective_fee)?;
            let tvl_e18 = approx_clmm_in_range_tvl_e18(
                liq,
                sqrt_price_x96,
                token_meta_for(token_metas, t0),
                token_meta_for(token_metas, t1),
            );
            Ok(HydratedPoolData::UniV4 {
                state_view: *state_view,
                pool_manager: *pool_manager,
                pool_id,
                pool_key: *pool_key,
                hook_policy: *hook_policy,
                tokens: [t0, t1],
                sqrt_price_x96,
                tick: s0.tick.as_i32(),
                liquidity: liq,
                fee_ppm: effective_fee,
                fee_cap_ppm,
                protocol_fees,
                tick_spacing: live_ts,
                tick_window_words: *tick_window_words,
                hydrated_word_bounds: TickWordCoverage::None,
                ticks: Vec::new(),
                tvl_e18,
            })
        }
        PoolSeed::CurveNg { address, coins, .. } => {
            decode_pass1_curve_ng(*address, coins, results, token_map, token_metas, admission)
        }
        PoolSeed::CowBPool { address, tokens } => {
            native::decode_cow_bpool(*address, tokens, results, tables, admission)
        }
        PoolSeed::Balancer {
            address,
            vault_binding,
            tokens,
            ..
        } => decode_pass1_balancer(
            *address,
            *vault_binding,
            tokens,
            results,
            token_map,
            token_metas,
            admission,
        ),
        PoolSeed::Pendle {
            market,
            sy,
            pt,
            initial_anchor,
            ..
        } => {
            let t_sy = *token_map.get(sy).ok_or(Cow::Borrowed("missing SY token"))?;
            let t_pt = *token_map.get(pt).ok_or(Cow::Borrowed("missing PT token"))?;
            let raw_state = require_ok_bytes(results, 0, "Pendle.readState")?;
            let st = pendle_ext::readStateCall::abi_decode_returns(raw_state)
                .map_err(|e| Cow::Owned(format!("Pendle.readState decode: {e}")))?;
            let raw_rate = require_ok_bytes(results, 1, "Pendle.SY.exchangeRate")?;
            let py_index = pendle_abi::exchangeRateCall::abi_decode_returns(raw_rate)
                .map_err(|e| Cow::Owned(format!("Pendle.exchangeRate decode: {e}")))?;
            let total_pt =
                i128::try_from(st.totalPt).map_err(|_| Cow::Borrowed("Pendle totalPt overflow"))?;
            let total_sy =
                i128::try_from(st.totalSy).map_err(|_| Cow::Borrowed("Pendle totalSy overflow"))?;
            let total_lp =
                i128::try_from(st.totalLp).map_err(|_| Cow::Borrowed("Pendle totalLp overflow"))?;
            let scalar_root = i128::try_from(st.scalarRoot)
                .map_err(|_| Cow::Borrowed("Pendle scalarRoot overflow"))?;
            let expiry =
                u64::try_from(st.expiry).map_err(|_| Cow::Borrowed("Pendle expiry overflow"))?;
            let ln_fee_rate_root = u64::try_from(st.lnFeeRateRoot)
                .map_err(|_| Cow::Borrowed("Pendle lnFeeRateRoot overflow"))?;
            let reserve_fee_percent = u8::try_from(st.reserveFeePercent)
                .map_err(|_| Cow::Borrowed("Pendle reserveFeePercent exceeds u8"))?;
            if reserve_fee_percent > 100 {
                return Err(Cow::Borrowed("Pendle reserveFeePercent exceeds 100").into());
            }
            let last_ln_implied_rate = u64::try_from(st.lastLnImpliedRate)
                .map_err(|_| Cow::Borrowed("Pendle lastLnImpliedRate overflow"))?;
            if admission.strictness == HydrationStrictness::FailClosed {
                if expiry <= block_timestamp {
                    return Err(PoolRejection::PendleExpired {
                        expiry,
                        block_timestamp,
                    }
                    .into());
                }
                if total_pt <= 0 || total_sy <= 0 || total_lp <= 0 {
                    return Err(PoolRejection::InvalidOnchainParameter(
                        "Pendle market has non-positive reserves or LP supply",
                    )
                    .into());
                }
                if scalar_root <= 0 || *initial_anchor <= 0 || py_index.is_zero() {
                    return Err(PoolRejection::InvalidOnchainParameter(
                        "Pendle market has non-positive scalarRoot, initialAnchor, or SY exchangeRate",
                    )
                    .into());
                }
                let fee_ppm = wad_fee_to_ppm_ceil(ln_fee_rate_root).ok_or(
                    PoolRejection::InvalidOnchainParameter(
                        "Pendle lnFeeRateRoot >= 1e18 WAD denominator",
                    ),
                )?;
                let _ = admission.checked_fee_cap_ppm(fee_ppm)?;
            }
            let sy_u128 = u128::try_from(total_sy).unwrap_or(0);
            let pt_u128 = u128::try_from(total_pt).unwrap_or(0);
            let tvl =
                approx_token_value_e18(U256::from(sy_u128), token_meta_for(token_metas, t_sy))
                    .saturating_add(approx_token_value_e18(
                        U256::from(pt_u128),
                        token_meta_for(token_metas, t_pt),
                    ));
            // Canonical Pendle token order `[PT, SY]` matching `hpm-protocols::math` (`M14` / `R2-M5`).
            Ok(HydratedPoolData::Pendle {
                market: *market,
                tokens: [t_pt, t_sy],
                total_pt,
                total_sy,
                total_lp,
                expiry,
                scalar_root,
                initial_anchor: *initial_anchor,
                ln_fee_rate_root,
                reserve_fee_percent,
                last_ln_implied_rate,
                py_index_stored: py_index,
                tvl_e18: tvl,
            })
        }
        PoolSeed::Erc4626 {
            vault,
            asset,
            share,
            entry_fee_bps,
            exit_fee_bps,
            pause_state,
            ..
        } => {
            let t_asset = *token_map
                .get(asset)
                .ok_or(Cow::Borrowed("missing ERC4626 asset"))?;
            let t_share = *token_map
                .get(share)
                .ok_or(Cow::Borrowed("missing ERC4626 share"))?;
            let total_assets = erc4626_abi::totalAssetsCall::abi_decode_returns(require_ok_bytes(
                results,
                0,
                "ERC4626.totalAssets",
            )?)
            .map_err(|e| Cow::Owned(format!("ERC4626.totalAssets decode: {e}")))?;
            let total_supply = erc20_abi::totalSupplyCall::abi_decode_returns(require_ok_bytes(
                results,
                1,
                "ERC4626.totalSupply",
            )?)
            .map_err(|e| Cow::Owned(format!("ERC4626.totalSupply decode: {e}")))?;
            if admission.strictness == HydrationStrictness::FailClosed {
                if *pause_state == VaultPauseState::FullyPaused {
                    return Err(PoolRejection::Erc4626Paused(*pause_state).into());
                }
                if total_assets.is_zero() != total_supply.is_zero() {
                    return Err(PoolRejection::InvalidOnchainParameter(
                        "ERC-4626 vault has degenerate zero/non-zero assets-to-supply ratio",
                    )
                    .into());
                }
                let _ = admission
                    .checked_fee_cap_ppm(bps_to_ppm((*entry_fee_bps).max(*exit_fee_bps)))?;
            }
            let max_deposit = if matches!(
                pause_state,
                VaultPauseState::DepositsPaused | VaultPauseState::FullyPaused
            ) {
                U256::ZERO
            } else if admission.strictness == HydrationStrictness::FailClosed {
                erc4626_abi::maxDepositCall::abi_decode_returns(require_ok_bytes(
                    results,
                    2,
                    "ERC4626.maxDeposit",
                )?)
                .map_err(|e| Cow::Owned(format!("ERC4626.maxDeposit decode: {e}")))?
            } else {
                // Fail closed to `U256::ZERO` on revert/decode error so paused/capped vaults are
                // NEVER advertised with unlimited `U256::MAX` deposit capacity!
                results
                    .get(2)
                    .filter(|r| r.succeeded)
                    .and_then(|r| {
                        erc4626_abi::maxDepositCall::abi_decode_returns(r.return_data.as_ref()).ok()
                    })
                    .unwrap_or(U256::ZERO)
            };
            let vault_underlying_bal = if admission.strictness == HydrationStrictness::FailClosed {
                Some(
                    erc20_abi::balanceOfCall::abi_decode_returns(require_ok_bytes(
                        results,
                        3,
                        "ERC4626.asset.balanceOf",
                    )?)
                    .map_err(|e| Cow::Owned(format!("ERC4626.asset.balanceOf decode: {e}")))?,
                )
            } else {
                results.get(3).filter(|r| r.succeeded).and_then(|r| {
                    erc20_abi::balanceOfCall::abi_decode_returns(r.return_data.as_ref()).ok()
                })
            };
            let max_redeem = compute_erc4626_max_redeem(
                total_assets,
                total_supply,
                vault_underlying_bal,
                *pause_state,
            );
            let tvl = approx_token_value_e18(total_assets, token_meta_for(token_metas, t_asset));
            Ok(HydratedPoolData::Erc4626 {
                vault: *vault,
                asset_token: t_asset,
                share_token: t_share,
                total_assets,
                total_supply,
                max_deposit,
                max_redeem,
                entry_fee_bps: *entry_fee_bps,
                exit_fee_bps: *exit_fee_bps,
                pause_state: *pause_state,
                mode: WrapperMode::Standard4626,
                booster_pid: u32::MAX,
                underlying_curve_pool: Address::ZERO,
                tvl_e18: tvl,
            })
        }
        PoolSeed::CurveCrypto { address, coins, .. } => {
            decode_pass1_curve_crypto(*address, coins, results, token_map, token_metas, admission)
        }
        PoolSeed::GyroElliptic {
            address,
            vault_binding,
            flavor,
            tokens,
            ..
        } => decode_pass1_gyro(
            *address,
            *vault_binding,
            *flavor,
            tokens,
            results,
            token_map,
            token_metas,
            admission,
        ),
        PoolSeed::DiscreteBin {
            address,
            token0,
            token1,
            flavor,
            bin_step,
            pool_key_id,
            bin_window,
            ..
        } => decode_pass1_discrete_bin(
            *address,
            *token0,
            *token1,
            *flavor,
            *bin_step,
            *pool_key_id,
            *bin_window,
            results,
            token_map,
            token_metas,
            admission,
        ),
        PoolSeed::ProactivePmm {
            address,
            token0,
            token1,
            flavor,
            ..
        } => decode_pass1_pmm(
            *address,
            *token0,
            *token1,
            *flavor,
            results,
            token_map,
            token_metas,
            admission,
        ),
        PoolSeed::ShiftedCp {
            address,
            token0,
            token1,
            flavor,
            fee_ppm_01,
            ..
        } => decode_pass1_shifted_cp(
            *address,
            *token0,
            *token1,
            *flavor,
            *fee_ppm_01,
            results,
            token_map,
            token_metas,
            admission,
        ),
    }
}

pub(crate) fn append_curve_legacy_probes(address: Address, out: &mut Vec<MulticallRequest>) {
    out.extend([
        mc_allow_static(address, &curve_ng_ext::ACall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::A_preciseCall::SELECTOR),
        mc_allow_static(address, &curve_ng_ext::get_virtual_priceCall::SELECTOR),
        mc_allow_static(address, &curve_crypto_ext::gammaCall::SELECTOR),
    ]);
}

pub(crate) fn append_curve_signed_balances(
    address: Address,
    n: usize,
    out: &mut Vec<MulticallRequest>,
) {
    for index in 0..n {
        if let Some(static_call) = CURVE_SIGNED_BALANCES_STATIC.get(index) {
            out.push(mc_allow_static(address, static_call));
        } else if let Ok(index) = i128::try_from(index) {
            out.push(mc_allow(
                address,
                crate::abi_ext::curve_legacy::balancesCall { index }.abi_encode(),
            ));
        }
    }
}

fn legacy_curve_rates(ids: &[TokenId], metas: &[TokenMeta]) -> Result<Vec<U256>, PassOneFailure> {
    ids.iter()
        .map(|&id| {
            let decimals = token_meta_for(metas, id)
                .and_then(|meta| 36u8.checked_sub(meta.decimals))
                .ok_or(Cow::Borrowed("unsupported legacy Curve coin decimals"))?;
            Ok(pow10_u256(decimals))
        })
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps legacy and NG Curve ABI requirements together"
)]
fn decode_pass1_curve_ng(
    address: Address,
    coins: &[Address],
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let n = coins.len();
    let mut token_ids = Vec::with_capacity(n);
    let mut balances = Vec::with_capacity(n);
    let mut tvl: u128 = 0;

    for (idx, addr) in coins.iter().enumerate() {
        let tid = *token_map
            .get(addr)
            .ok_or(Cow::Borrowed("missing Curve coin token"))?;
        let raw_bal = require_ok_bytes(results, idx, "Curve.balances(uint256)")
            .or_else(|_| require_ok_bytes(results, n + 12 + idx, "Curve.balances(int128)"))?;
        let bal = curve_ng_ext::balancesCall::abi_decode_returns(raw_bal)
            .map_err(|e| Cow::Owned(format!("CurveNg.balances decode: {e}")))?;
        tvl = tvl.saturating_add(approx_token_value_e18(
            bal,
            token_meta_for(token_metas, tid),
        ));
        token_ids.push(tid);
        balances.push(bal);
    }

    let decode_u64_slot = |offset: usize, name: &'static str| -> Result<u64, Cow<'static, str>> {
        let raw = require_ok_bytes(results, n.saturating_add(offset), name)?;
        let val = curve_ng_ext::feeCall::abi_decode_returns(raw)
            .map_err(|e| Cow::Owned(format!("{name} decode: {e}")))?;
        u64::try_from(val).map_err(|_| Cow::Owned(format!("{name} exceeds u64")))
    };
    let fee = decode_u64_slot(5, "Curve.fee")?;
    let admin_fee = decode_u64_slot(7, "Curve.admin_fee")?;
    let (stored_rates, flavor, a_precision, offpeg_fee_multiplier, ramp) = if let Some(result) =
        results.get(n).filter(|r| r.succeeded)
    {
        let rates = curve_ng_ext::stored_ratesCall::abi_decode_returns(&result.return_data)
            .map_err(|e| Cow::Owned(format!("CurveNg.stored_rates decode: {e}")))?;
        if rates.len() != n {
            return Err(Cow::Borrowed("CurveNg.stored_rates length mismatch").into());
        }
        (
            rates,
            CurveStableFlavor::StableNg,
            100,
            decode_u64_slot(6, "CurveNg.offpeg_fee_multiplier")?,
            [
                decode_u64_slot(1, "CurveNg.initial_A")?,
                decode_u64_slot(2, "CurveNg.future_A")?,
                decode_u64_slot(3, "CurveNg.initial_A_time")?,
                decode_u64_slot(4, "CurveNg.future_A_time")?,
            ],
        )
    } else {
        if results.get(n + 11).is_some_and(|result| {
            result.succeeded
                && curve_crypto_ext::gammaCall::abi_decode_returns(&result.return_data)
                    .is_ok_and(|gamma| !gamma.is_zero())
        }) {
            return Err(Cow::Borrowed("Curve pool exposes CryptoSwap gamma").into());
        }
        let a = decode_u64_slot(8, "CurveV1.A")?;
        let (scaled_a, precision) = match results.get(n + 9).filter(|r| r.succeeded) {
            Some(_) => {
                let precise = decode_u64_slot(9, "CurveV1.A_precise")?;
                if precise / 100 != a {
                    return Err(Cow::Borrowed("CurveV1 A_precise is inconsistent with A").into());
                }
                (precise, 100)
            }
            None => (a, 1),
        };
        let virtual_price = curve_ng_ext::get_virtual_priceCall::abi_decode_returns(
            require_ok_bytes(results, n + 10, "CurveV1.get_virtual_price")?,
        )
        .map_err(|e| Cow::Owned(format!("CurveV1.get_virtual_price decode: {e}")))?;
        if virtual_price.is_zero() {
            return Err(Cow::Borrowed("CurveV1 virtual price is zero").into());
        }
        (
            legacy_curve_rates(&token_ids, token_metas)?,
            CurveStableFlavor::V1Plain,
            precision,
            0,
            [scaled_a, scaled_a, 0, 0],
        )
    };
    let [initial_a, future_a, initial_a_time, future_a_time] = ramp;

    if admission.strictness == HydrationStrictness::FailClosed {
        if initial_a == 0 || future_a == 0 {
            return Err(PoolRejection::InvalidOnchainParameter(
                "CurveNg initial_A and future_A must be > 0",
            )
            .into());
        }
        if stored_rates.iter().any(U256::is_zero) {
            return Err(PoolRejection::InvalidOnchainParameter(
                "CurveNg stored_rates contains zero multiplier",
            )
            .into());
        }
        if admin_fee > CURVE_FEE_DENOMINATOR {
            return Err(PoolRejection::InvalidOnchainParameter(
                "CurveNg admin_fee exceeds 1e10 denominator",
            )
            .into());
        }
        let effective_fee_ppm = curve_fee_to_ppm_ceil(fee, offpeg_fee_multiplier).ok_or(
            PoolRejection::InvalidOnchainParameter(
                "CurveNg fee / offpeg_fee_multiplier out of valid range",
            ),
        )?;
        let _ = admission.checked_fee_cap_ppm(effective_fee_ppm)?;
    }

    Ok(HydratedPoolData::CurveNg {
        address,
        tokens: token_ids,
        balances,
        stored_rates,
        flavor,
        legacy: flavor == CurveStableFlavor::V1Plain,
        base_pool: Address::ZERO,
        base_virtual_price: U256::ZERO,
        lp_total_supply: U256::ZERO,
        underlying_tokens: None,
        a_precision,
        initial_a,
        future_a,
        initial_a_time,
        future_a_time,
        fee,
        offpeg_fee_multiplier,
        admin_fee,
        tvl_e18: tvl,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes canonical Balancer V2 and V3 vault token balances, scaling factors, and swap fees"
)]
fn decode_balancer_balances_and_scaling(
    address: Address,
    vault_binding: BalancerVaultBinding,
    tokens: &[Address],
    results: &[hpm_rpc::MulticallResult],
) -> Result<(Vec<U256>, Vec<U256>, u64), Cow<'static, str>> {
    let n = tokens.len();
    let (mut returned_tokens, mut balances) = match vault_binding {
        BalancerVaultBinding::V2 { .. } => {
            let ret = balancer_ext::getPoolTokensCall::abi_decode_returns(require_ok_bytes(
                results,
                0,
                "BalancerV2.Vault.getPoolTokens",
            )?)
            .map_err(|e| Cow::Owned(format!("BalancerV2.Vault.getPoolTokens decode: {e}")))?;
            (ret.tokens, ret.balances)
        }
        BalancerVaultBinding::V3 { .. } => {
            let ret = balancer_ext::getPoolTokenInfoCall::abi_decode_returns(require_ok_bytes(
                results,
                0,
                "BalancerV3.VaultExtension.getPoolTokenInfo",
            )?)
            .map_err(|e| {
                Cow::Owned(format!(
                    "BalancerV3.VaultExtension.getPoolTokenInfo decode: {e}"
                ))
            })?;
            if ret.tokenInfo.len() != n {
                return Err(Cow::Borrowed(
                    "BalancerV3 VaultExtension tokenInfo length mismatch",
                ));
            }
            (ret.tokens, ret.balancesRaw)
        }
    };

    let phantom_index = if matches!(vault_binding, BalancerVaultBinding::V2 { .. }) {
        native::remove_phantom_bpt(address, &mut returned_tokens, &mut balances)?
    } else {
        None
    };
    if returned_tokens.len() != n || balances.len() != n {
        return Err(Cow::Borrowed(
            "Balancer vault token/balance length mismatch",
        ));
    }
    if returned_tokens.as_slice() != tokens {
        return Err(Cow::Borrowed(
            "Balancer vault token list does not match PoolSeed token order",
        ));
    }

    // BOTH Balancer V2 (`getScalingFactors`) and Balancer V3 (`VaultExtension.getPoolTokenRates`)
    // MUST succeed with non-zero pinned scaling factors (fail closed / evict — NEVER silently
    // substitute decimal-only scaling for potentially rate-bearing pools!) (`R2-M5` / `R3-M5`).
    let scaling_factors = match vault_binding {
        BalancerVaultBinding::V3 { .. } => {
            let raw_rates =
                require_ok_bytes(results, 2, "BalancerV3.VaultExtension.getPoolTokenRates")?;
            let rates = balancer_ext::getPoolTokenRatesCall::abi_decode_returns(raw_rates)
                .map_err(|e| {
                    Cow::Owned(format!(
                        "BalancerV3.VaultExtension.getPoolTokenRates decode: {e}"
                    ))
                })?;
            if rates.decimalScalingFactors.len() != n || rates.tokenRates.len() != n {
                return Err(Cow::Borrowed(
                    "BalancerV3.getPoolTokenRates length mismatch",
                ));
            }
            let mut combined = Vec::with_capacity(n);
            for (dec_scale, rate) in rates
                .decimalScalingFactors
                .iter()
                .zip(rates.tokenRates.iter())
            {
                if dec_scale.is_zero() || rate.is_zero() {
                    return Err(Cow::Borrowed(
                        "BalancerV3.getPoolTokenRates returned zero scale or rate",
                    ));
                }
                let eff = dec_scale
                    .checked_mul(*rate)
                    .ok_or(Cow::Borrowed("BalancerV3 scaling factor overflow"))?;
                combined.push(eff);
            }
            combined
        }
        BalancerVaultBinding::V2 { .. } => {
            let raw_sf = require_ok_bytes(results, 2, "BalancerV2.getScalingFactors")?;
            let mut s = balancer_ext::getScalingFactorsCall::abi_decode_returns(raw_sf)
                .map_err(|e| Cow::Owned(format!("BalancerV2.getScalingFactors decode: {e}")))?;
            native::remove_phantom_scale(&mut s, phantom_index, n)?;
            if s.len() != n {
                return Err(Cow::Borrowed(
                    "BalancerV2.getScalingFactors length mismatch",
                ));
            }
            if s.iter().any(U256::is_zero) {
                return Err(Cow::Borrowed(
                    "BalancerV2.getScalingFactors returned zero scaling factor",
                ));
            }
            s
        }
    };

    let swap_fee_raw = match vault_binding {
        BalancerVaultBinding::V2 { .. } => {
            balancer_ext::getSwapFeePercentageCall::abi_decode_returns(require_ok_bytes(
                results,
                3,
                "BalancerV2.getSwapFeePercentage",
            )?)
            .map_err(|e| Cow::Owned(format!("BalancerV2.getSwapFeePercentage decode: {e}")))?
        }
        BalancerVaultBinding::V3 { .. } => {
            balancer_ext::getStaticSwapFeePercentageCall::abi_decode_returns(require_ok_bytes(
                results,
                3,
                "BalancerV3.VaultExtension.getStaticSwapFeePercentage",
            )?)
            .map_err(|e| {
                Cow::Owned(format!(
                    "BalancerV3.VaultExtension.getStaticSwapFeePercentage decode: {e}"
                ))
            })?
        }
    };
    let swap_fee_wad = u64::try_from(swap_fee_raw)
        .map_err(|_| Cow::Borrowed("Balancer swapFeePercentage exceeds u64"))?;

    Ok((balances, scaling_factors, swap_fee_wad))
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes Balancer V2/V3 pool weights, amplification, scaling factors, and fail-closed fee-cap invariants"
)]
fn decode_pass1_balancer(
    address: Address,
    vault_binding: BalancerVaultBinding,
    tokens: &[Address],
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let n = tokens.len();
    let mut token_ids = Vec::with_capacity(n);
    for addr in tokens {
        let tid = *token_map
            .get(addr)
            .ok_or(Cow::Borrowed("missing Balancer token"))?;
        token_ids.push(tid);
    }

    let (balances, scaling_factors, swap_fee_wad) =
        decode_balancer_balances_and_scaling(address, vault_binding, tokens, results)?;

    let mut weights_ok = false;
    let weights_wad = match results.get(1) {
        Some(r) if r.succeeded => {
            let w =
                balancer_ext::getNormalizedWeightsCall::abi_decode_returns(r.return_data.as_ref())
                    .map_err(|e| {
                        Cow::Owned(format!("Balancer.getNormalizedWeights decode: {e}"))
                    })?;
            if w.len() != n {
                return Err(Cow::Borrowed("Balancer.getNormalizedWeights length mismatch").into());
            }
            weights_ok = true;
            w
        }
        _ => {
            let n_u128 = u128::try_from(n).unwrap_or(1).max(1);
            let equal = 1_000_000_000_000_000_000u128 / n_u128;
            vec![U256::from(equal); n]
        }
    };

    let mut amp_ok = false;
    let (amplification, amp_precision) = match results.get(4) {
        Some(r) if r.succeeded => {
            let amp = balancer_ext::getAmplificationParameterCall::abi_decode_returns(
                r.return_data.as_ref(),
            )
            .map_err(|e| Cow::Owned(format!("Balancer.getAmplificationParameter decode: {e}")))?;
            if amp.precision.is_zero() {
                return Err(Cow::Borrowed("Balancer amplification precision is zero").into());
            }
            let remainder = amp.value.checked_rem(amp.precision).unwrap_or(U256::ZERO);
            if remainder.is_zero() {
                let normalized = amp
                    .value
                    .checked_div(amp.precision)
                    .ok_or(Cow::Borrowed("Balancer amplification division error"))?;
                let val = u64::try_from(normalized)
                    .map_err(|_| Cow::Borrowed("Balancer amplification exceeds u64"))?;
                amp_ok = val > 0;
                (val, 1u64)
            } else {
                let raw_val = u64::try_from(amp.value)
                    .map_err(|_| Cow::Borrowed("Balancer amplification exceeds u64"))?;
                let raw_prec = u64::try_from(amp.precision)
                    .map_err(|_| Cow::Borrowed("Balancer amplification precision exceeds u64"))?;
                amp_ok = raw_val > 0;
                (raw_val, raw_prec.max(1))
            }
        }
        _ => (0, 1),
    };

    let (virtual_balance_0, virtual_balance_1, reclamm_ok) = if let Some(vb_res) =
        results.get(5).filter(|r| r.succeeded)
        && let Ok(vb) = balancer_ext::computeCurrentVirtualBalancesCall::abi_decode_returns(
            vb_res.return_data.as_ref(),
        )
        && (!vb.currentVirtualBalanceA.is_zero() || !vb.currentVirtualBalanceB.is_zero())
    {
        (vb.currentVirtualBalanceA, vb.currentVirtualBalanceB, true)
    } else {
        (U256::ZERO, U256::ZERO, false)
    };

    // Fail closed if ALL of `getNormalizedWeights`, `getAmplificationParameter`, and `ReClamm`
    // failed/zeroed: never silently downgrade a StablePool (or broken pool) to WeightedPool!
    if !weights_ok && !amp_ok && !reclamm_ok {
        return Err(Cow::Borrowed(
            "Balancer pool failed both getNormalizedWeights and getAmplificationParameter",
        )
        .into());
    }

    let flavor = if reclamm_ok {
        BalancerFlavor::ReClamm
    } else if amp_ok {
        BalancerFlavor::Stable
    } else {
        BalancerFlavor::Weighted
    };

    let (vault_version, v2_pool_id) = match vault_binding {
        BalancerVaultBinding::V2 { pool_id, .. } => (2u8, pool_id),
        BalancerVaultBinding::V3 { .. } => (3u8, B256::ZERO),
    };

    if admission.strictness == HydrationStrictness::FailClosed {
        if weights_ok {
            let mut weight_sum = U256::ZERO;
            for w in &weights_wad {
                if w.is_zero() {
                    return Err(PoolRejection::InvalidOnchainParameter(
                        "Balancer normalized weight must be > 0",
                    )
                    .into());
                }
                weight_sum =
                    weight_sum
                        .checked_add(*w)
                        .ok_or(PoolRejection::InvalidOnchainParameter(
                            "Balancer weight sum overflow",
                        ))?;
            }
            if weight_sum != U256::from(WAD_FEE_DENOMINATOR) {
                return Err(PoolRejection::InvalidOnchainParameter(
                    "Balancer normalized weights do not sum to 1e18",
                )
                .into());
            }
        }
        let fee_ppm =
            wad_fee_to_ppm_ceil(swap_fee_wad).ok_or(PoolRejection::InvalidOnchainParameter(
                "Balancer swapFeePercentage >= 1e18 WAD denominator",
            ))?;
        let _ = admission.checked_fee_cap_ppm(fee_ppm)?;
    }

    let mut tvl: u128 = 0;
    for (tid, bal) in token_ids.iter().zip(balances.iter()) {
        tvl = tvl.saturating_add(approx_token_value_e18(
            *bal,
            token_meta_for(token_metas, *tid),
        ));
    }

    Ok(HydratedPoolData::Balancer {
        address,
        tokens: token_ids,
        balances,
        weights_wad,
        scaling_factors,
        swap_fee_wad,
        amplification,
        amp_precision,
        flavor,
        vault_version,
        v2_pool_id,
        virtual_balance_0,
        virtual_balance_1,
        max_surge_fee_wad: 0,
        surge_threshold_wad: 0,
        tvl_e18: tvl,
    })
}

fn decode_pass1_curve_crypto(
    address: Address,
    coins: &[Address],
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let n = coins.len();
    if n != 2 && n != 3 {
        return Err(Cow::Borrowed("CurveCrypto pool must have 2 or 3 coins").into());
    }
    let mut token_ids = Vec::with_capacity(n);
    let mut balances = Vec::with_capacity(n);
    let mut precisions = Vec::with_capacity(n);
    let mut tvl: u128 = 0;

    for (idx, addr) in coins.iter().enumerate() {
        let tid = *token_map
            .get(addr)
            .ok_or(Cow::Borrowed("missing CurveCrypto coin token"))?;
        let raw_bal = require_ok_bytes(results, idx, "CurveCrypto.balances")?;
        let bal = curve_ng_ext::balancesCall::abi_decode_returns(raw_bal)
            .map_err(|e| Cow::Owned(format!("CurveCrypto.balances decode: {e}")))?;
        let meta = token_meta_for(token_metas, tid);
        let decimals = meta.map_or(18u8, |m| m.decimals);
        precisions.push(pow10_u256(18u8.saturating_sub(decimals)));
        tvl = tvl.saturating_add(approx_token_value_e18(bal, meta));
        token_ids.push(tid);
        balances.push(bal);
    }

    let decode_u256_slot = |offset: usize, name: &'static str| -> Result<U256, Cow<'static, str>> {
        let raw = require_ok_bytes(results, n.saturating_add(offset), name)?;
        curve_ng_ext::ACall::abi_decode_returns(raw)
            .map_err(|e| Cow::Owned(format!("{name} decode: {e}")))
    };

    let a = decode_u256_slot(0, "CurveCrypto.A")?;
    let gamma = decode_u256_slot(1, "CurveCrypto.gamma")?;
    let d = decode_u256_slot(2, "CurveCrypto.D")?;
    let mid_fee = u64::try_from(decode_u256_slot(3, "CurveCrypto.mid_fee")?)
        .map_err(|_| Cow::Borrowed("CurveCrypto mid_fee exceeds u64"))?;
    let out_fee = u64::try_from(decode_u256_slot(4, "CurveCrypto.out_fee")?)
        .map_err(|_| Cow::Borrowed("CurveCrypto out_fee exceeds u64"))?;
    let fee_gamma = decode_u256_slot(5, "CurveCrypto.fee_gamma")?;
    let future_a_gamma_time =
        u64::try_from(decode_u256_slot(7 + n, "CurveCrypto.future_A_gamma_time")?)
            .map_err(|_| Cow::Borrowed("CurveCrypto ramp timestamp exceeds u64"))?;
    let ng_admin_fee = decode_u256_slot(6, "CurveCrypto.ADMIN_FEE");
    let receiver = ng_admin_fee.is_ok();
    let admin_fee =
        u64::try_from(ng_admin_fee.or_else(|_| decode_u256_slot(6 + n, "CurveCrypto.admin_fee"))?)
            .map_err(|_| Cow::Borrowed("CurveCrypto admin_fee exceeds u64"))?;

    let mut price_scale = Vec::with_capacity(n);
    price_scale.push(U256::from(WAD_FEE_DENOMINATOR));
    if n == 2 {
        price_scale.push(decode_u256_slot(7, "CurveCrypto.price_scale")?);
    } else {
        for k in 0..n.saturating_sub(1) {
            price_scale.push(decode_u256_slot(
                7usize.saturating_add(k),
                "CurveCrypto.price_scale(k)",
            )?);
        }
    }

    if mid_fee >= CURVE_FEE_DENOMINATOR
        || out_fee >= CURVE_FEE_DENOMINATOR
        || admin_fee > CURVE_FEE_DENOMINATOR
    {
        return Err(PoolRejection::InvalidOnchainParameter(
            "CurveCrypto fee outside 1e10 denominator",
        )
        .into());
    }
    if admission.strictness == HydrationStrictness::FailClosed {
        if a.is_zero() || gamma.is_zero() || price_scale.iter().any(U256::is_zero) {
            return Err(PoolRejection::InvalidOnchainParameter(
                "CurveCrypto A, gamma, and price_scale must be > 0",
            )
            .into());
        }
        let eff_ppm = curve_fee_to_ppm_ceil(mid_fee.max(out_fee), 0).ok_or(
            PoolRejection::InvalidOnchainParameter("CurveCrypto fee out of valid range"),
        )?;
        let _ = admission.checked_fee_cap_ppm(eff_ppm)?;
    }

    Ok(HydratedPoolData::CurveCrypto {
        address,
        tokens: token_ids,
        balances,
        price_scale,
        receiver,
        precisions,
        a,
        gamma,
        d,
        mid_fee,
        out_fee,
        fee_gamma,
        admin_fee,
        future_a_gamma_time,
        tvl_e18: tvl,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "decodes Gyroscope 2-CLP / 3-CLP / E-CLP Vault balances, scaling factors, swap fee, and elliptic curve parameters"
)]
#[expect(
    clippy::too_many_lines,
    reason = "handles Balancer V2/V3 Vault bindings and all 3 GyroFlavor parameter layouts cleanly"
)]
fn decode_pass1_gyro(
    address: Address,
    vault_binding: BalancerVaultBinding,
    flavor: GyroFlavor,
    tokens: &[Address],
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let expected_n = usize::try_from(flavor.expected_token_count()).unwrap_or(2);
    if tokens.len() != expected_n {
        return Err(Cow::Borrowed("GyroElliptic token count disagrees with GyroFlavor").into());
    }
    let mut token_ids = Vec::with_capacity(expected_n);
    for t in tokens {
        let tid = *token_map
            .get(t)
            .ok_or(Cow::Borrowed("missing GyroElliptic token"))?;
        token_ids.push(tid);
    }

    let (vault_version, v2_pool_id, balances, scaling_factors, swap_fee_wad) = match vault_binding {
        BalancerVaultBinding::V2 { pool_id, .. } => {
            let raw_pt = require_ok_bytes(results, 0, "GyroV2.Vault.getPoolTokens")?;
            let pt = balancer_ext::getPoolTokensCall::abi_decode_returns(raw_pt)
                .map_err(|e| Cow::Owned(format!("GyroV2.getPoolTokens decode: {e}")))?;
            if pt.tokens.as_slice() != tokens || pt.balances.len() != expected_n {
                return Err(Cow::Borrowed("GyroV2 Vault tokens mismatch seed").into());
            }
            let sf = match results.get(1) {
                Some(r) if r.succeeded => {
                    let s = balancer_ext::getScalingFactorsCall::abi_decode_returns(&r.return_data)
                        .map_err(|e| Cow::Owned(format!("GyroV2.getScalingFactors decode: {e}")))?;
                    if s.len() == expected_n {
                        s
                    } else {
                        vec![U256::from(WAD_FEE_DENOMINATOR); expected_n]
                    }
                }
                _ => vec![U256::from(WAD_FEE_DENOMINATOR); expected_n],
            };
            let raw_fee = require_ok_bytes(results, 2, "GyroV2.getSwapFeePercentage")?;
            let fee_u256 = balancer_ext::getSwapFeePercentageCall::abi_decode_returns(raw_fee)
                .map_err(|e| Cow::Owned(format!("GyroV2.getSwapFeePercentage decode: {e}")))?;
            let fee =
                u64::try_from(fee_u256).map_err(|_| Cow::Borrowed("Gyro swap fee exceeds u64"))?;
            (2u8, pool_id, pt.balances, sf, fee)
        }
        BalancerVaultBinding::V3 { .. } => {
            let hooks = balancer_ext::getHooksConfigCall::abi_decode_returns(require_ok_bytes(
                results,
                4,
                "GyroV3.Vault.getHooksConfig",
            )?)
            .map_err(|e| Cow::Owned(format!("GyroV3.getHooksConfig decode: {e}")))?;
            if hooks.shouldCallComputeDynamicSwapFee {
                return Err(Cow::Borrowed("unmodeled Gyro V3 dynamic swap fee hook").into());
            }
            if hooks.shouldCallBeforeSwap || hooks.shouldCallAfterSwap {
                return Err(Cow::Borrowed("unmodeled Gyro V3 beforeSwap or afterSwap hook").into());
            }
            let raw_info = require_ok_bytes(results, 0, "GyroV3.Vault.getPoolTokenInfo")?;
            let info = balancer_ext::getPoolTokenInfoCall::abi_decode_returns(raw_info)
                .map_err(|e| Cow::Owned(format!("GyroV3.getPoolTokenInfo decode: {e}")))?;
            if info.tokens.as_slice() != tokens || info.balancesRaw.len() != expected_n {
                return Err(Cow::Borrowed("GyroV3 Vault tokens mismatch seed").into());
            }
            let sf = match results.get(1) {
                Some(r) if r.succeeded => {
                    let rates =
                        balancer_ext::getPoolTokenRatesCall::abi_decode_returns(&r.return_data)
                            .map_err(|e| {
                                Cow::Owned(format!("GyroV3.getPoolTokenRates decode: {e}"))
                            })?;
                    if rates.decimalScalingFactors.len() == expected_n {
                        rates.decimalScalingFactors
                    } else {
                        vec![U256::from(WAD_FEE_DENOMINATOR); expected_n]
                    }
                }
                _ => vec![U256::from(WAD_FEE_DENOMINATOR); expected_n],
            };
            let raw_fee = require_ok_bytes(results, 2, "GyroV3.Vault.getStaticSwapFeePercentage")?;
            let fee_u256 = balancer_ext::getStaticSwapFeePercentageCall::abi_decode_returns(
                raw_fee,
            )
            .map_err(|e| Cow::Owned(format!("GyroV3.getStaticSwapFeePercentage decode: {e}")))?;
            let fee =
                u64::try_from(fee_u256).map_err(|_| Cow::Borrowed("Gyro swap fee exceeds u64"))?;
            (3u8, B256::ZERO, info.balancesRaw, sf, fee)
        }
    };

    if swap_fee_wad >= WAD_FEE_DENOMINATOR {
        return Err(PoolRejection::InvalidOnchainParameter(
            "GyroElliptic swapFeePercentage >= 1e18",
        )
        .into());
    }
    if admission.strictness == HydrationStrictness::FailClosed {
        let fee_ppm = wad_fee_to_ppm_ceil(swap_fee_wad).ok_or(
            PoolRejection::InvalidOnchainParameter("GyroElliptic swapFeePercentage invalid"),
        )?;
        let _ = admission.checked_fee_cap_ppm(fee_ppm)?;
    }

    let raw_params = require_ok_bytes(results, 3, "Gyro.params")?;
    let mut cos_c = I256::ZERO;
    let mut sin_s = I256::ZERO;
    let param_alpha;
    let mut param_beta = I256::ZERO;
    let mut param_lambda = I256::ZERO;
    let mut tau_alpha_x = I256::ZERO;
    let mut tau_alpha_y = I256::ZERO;
    let mut tau_beta_x = I256::ZERO;
    let mut tau_beta_y = I256::ZERO;
    let mut derived_u = I256::ZERO;
    let mut derived_v = I256::ZERO;
    let mut derived_w = I256::ZERO;
    let mut derived_z = I256::ZERO;
    let mut derived_d_sq = I256::ZERO;

    match flavor {
        GyroFlavor::Gyro2 => {
            let sqrt_params =
                balancer_ext::getSqrtParametersCall::abi_decode_returns(raw_params)
                    .map_err(|e| Cow::Owned(format!("Gyro2.getSqrtParameters decode: {e}")))?;
            param_alpha = I256::try_from(sqrt_params.sqrtAlpha)
                .map_err(|_| Cow::Borrowed("Gyro2 sqrtAlpha overflow"))?;
            param_beta = I256::try_from(sqrt_params.sqrtBeta)
                .map_err(|_| Cow::Borrowed("Gyro2 sqrtBeta overflow"))?;
        }
        GyroFlavor::Gyro3 => {
            let root3 = balancer_ext::getRoot3AlphaCall::abi_decode_returns(raw_params)
                .map_err(|e| Cow::Owned(format!("Gyro3.getRoot3Alpha decode: {e}")))?;
            param_alpha =
                I256::try_from(root3).map_err(|_| Cow::Borrowed("Gyro3 root3Alpha overflow"))?;
        }
        GyroFlavor::GyroE => {
            let eclp = balancer_ext::getECLPParamsCall::abi_decode_returns(raw_params)
                .map_err(|e| Cow::Owned(format!("GyroE.getECLPParams decode: {e}")))?;
            cos_c = eclp.params.c;
            sin_s = eclp.params.s;
            param_alpha = eclp.params.alpha;
            param_beta = eclp.params.beta;
            param_lambda = eclp.params.lambda;
            tau_alpha_x = eclp.d.tauAlphaX;
            tau_alpha_y = eclp.d.tauAlphaY;
            tau_beta_x = eclp.d.tauBetaX;
            tau_beta_y = eclp.d.tauBetaY;
            derived_u = eclp.d.u;
            derived_v = eclp.d.v;
            derived_w = eclp.d.w;
            derived_z = eclp.d.z;
            derived_d_sq = eclp.d.dSq;
        }
    }

    let mut tvl: u128 = 0;
    for (tid, bal) in token_ids.iter().zip(balances.iter()) {
        tvl = tvl.saturating_add(approx_token_value_e18(
            *bal,
            token_meta_for(token_metas, *tid),
        ));
    }

    Ok(HydratedPoolData::GyroElliptic {
        address,
        flavor,
        tokens: token_ids,
        balances,
        scaling_factors,
        swap_fee_wad,
        vault_version,
        v2_pool_id,
        c: cos_c,
        s: sin_s,
        alpha: param_alpha,
        beta: param_beta,
        lambda: param_lambda,
        tau_alpha_x,
        tau_alpha_y,
        tau_beta_x,
        tau_beta_y,
        u: derived_u,
        v: derived_v,
        w: derived_w,
        z: derived_z,
        d_sq: derived_d_sq,
        tvl_e18: tvl,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "decodes Trader Joe / LFJ Liquidity Book or Maverick V2 discrete-bin header state"
)]
#[expect(
    clippy::too_many_lines,
    reason = "decodes both LiquidityBook and MaverickV1V2 discrete-bin header tuples"
)]
fn decode_pass1_discrete_bin(
    address: Address,
    token0: Address,
    token1: Address,
    flavor: BinFlavor,
    seed_bin_step: u16,
    pool_key_id: B256,
    bin_window: u16,
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let t0 = *token_map
        .get(&token0)
        .ok_or(Cow::Borrowed("missing DiscreteBin token0"))?;
    let t1 = *token_map
        .get(&token1)
        .ok_or(Cow::Borrowed("missing DiscreteBin token1"))?;

    match flavor {
        BinFlavor::PancakeInfinityBin => {
            Err(Cow::Borrowed("Infinity Bin requires its native pool key").into())
        }
        BinFlavor::LiquidityBook => {
            let active_u24 = discrete_bin_ext::getActiveIdCall::abi_decode_returns(
                require_ok_bytes(results, 0, "DiscreteBin.getActiveId")?,
            )
            .map_err(|e| Cow::Owned(format!("DiscreteBin.getActiveId decode: {e}")))?;
            let active_id = i32::try_from(active_u24.to::<u32>())
                .map_err(|_| Cow::Borrowed("DiscreteBin active_id overflow"))?;
            let bin_step = results
                .get(1)
                .filter(|r| r.succeeded)
                .and_then(|r| {
                    discrete_bin_ext::getBinStepCall::abi_decode_returns(&r.return_data).ok()
                })
                .filter(|&s| s > 0)
                .unwrap_or(seed_bin_step);
            if bin_step == 0 {
                return Err(PoolRejection::InvalidOnchainParameter(
                    "DiscreteBin bin_step must be > 0",
                )
                .into());
            }
            let static_fee = discrete_bin_ext::getStaticFeeParametersCall::abi_decode_returns(
                require_ok_bytes(results, 2, "LBPair.getStaticFeeParameters")?,
            )
            .map_err(|e| Cow::Owned(format!("LBPair.getStaticFeeParameters decode: {e}")))?;
            let variable_fee = discrete_bin_ext::getVariableFeeParametersCall::abi_decode_returns(
                require_ok_bytes(results, 3, "LBPair.getVariableFeeParameters")?,
            )
            .map_err(|e| Cow::Owned(format!("LBPair.getVariableFeeParameters decode: {e}")))?;
            if static_fee.protocolShare > 10_000 {
                return Err(Cow::Borrowed("invalid LBPair protocol share").into());
            }
            let base_factor = static_fee.baseFactor;
            let var_fee_ctl = static_fee.variableFeeControl.to::<u32>();
            let vol_accum = variable_fee.volatilityAccumulator.to::<u32>();
            let id_reference = i32::try_from(variable_fee.idReference.to::<u32>())
                .map_err(|_| Cow::Borrowed("LBPair idReference overflow"))?;
            let volatility_reference = variable_fee.volatilityReference.to::<u32>();
            let max_volatility_accumulator = static_fee.maxVolatilityAccumulator.to::<u32>();

            // Conservative base fee in ppm: `baseFactor * binStep / 10_000` (LB 1e18 WAD -> ppm).
            let base_fee_ppm = u32::try_from(
                u64::from(base_factor)
                    .saturating_mul(u64::from(bin_step))
                    .div_ceil(100),
            )
            .unwrap_or(3_000)
            .min(PPM_DENOMINATOR.saturating_sub(1));
            let checked_cap = admission.checked_fee_cap_ppm(base_fee_ppm)?;
            let eff_fee = base_fee_ppm.min(checked_cap);

            Ok(HydratedPoolData::DiscreteBin {
                address,
                pool_key_id,
                pancake_infinity_key: None,
                flavor,
                tokens: [t0, t1],
                active_id,
                bin_step,
                base_factor,
                var_fee_ctl,
                vol_accum,
                id_reference,
                volatility_reference,
                max_volatility_accumulator,
                filter_period: static_fee.filterPeriod,
                decay_period: static_fee.decayPeriod,
                reduction_factor: static_fee.reductionFactor,
                time_of_last_update: variable_fee.timeOfLastUpdate.to::<u64>(),
                fee_a_in_ppm: eff_fee,
                fee_b_in_ppm: eff_fee,
                protocol_fees: [0; 2],
                protocol_share_bps: static_fee.protocolShare,
                bin_window,
                bins: Vec::new(),
                tvl_e18: 0,
            })
        }
        BinFlavor::MaverickV1V2 => {
            let st = discrete_bin_ext::getStateCall::abi_decode_returns(require_ok_bytes(
                results,
                0,
                "MaverickV2.getState",
            )?)
            .map_err(|e| Cow::Owned(format!("MaverickV2.getState decode: {e}")))?;
            let a_in_wad = results
                .get(1)
                .filter(|r| r.succeeded)
                .and_then(|r| discrete_bin_ext::feeCall::abi_decode_returns(&r.return_data).ok())
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0);
            let b_in_wad = results
                .get(2)
                .filter(|r| r.succeeded)
                .and_then(|r| discrete_bin_ext::feeCall::abi_decode_returns(&r.return_data).ok())
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(a_in_wad);
            let a_in_ppm = wad_fee_to_ppm_ceil(a_in_wad).unwrap_or(3_000);
            let b_in_ppm = wad_fee_to_ppm_ceil(b_in_wad).unwrap_or(a_in_ppm);
            let _ = admission.checked_fee_cap_ppm(a_in_ppm.max(b_in_ppm))?;
            let tvl =
                approx_token_value_e18(U256::from(st.reserveA), token_meta_for(token_metas, t0))
                    .saturating_add(approx_token_value_e18(
                        U256::from(st.reserveB),
                        token_meta_for(token_metas, t1),
                    ));
            Ok(HydratedPoolData::DiscreteBin {
                address,
                pool_key_id,
                pancake_infinity_key: None,
                flavor,
                tokens: [t0, t1],
                active_id: st.activeTick,
                bin_step: seed_bin_step.max(1),
                base_factor: 0,
                var_fee_ctl: 0,
                vol_accum: 0,
                id_reference: 0,
                volatility_reference: 0,
                max_volatility_accumulator: 0,
                filter_period: 0,
                decay_period: 0,
                reduction_factor: 0,
                time_of_last_update: 0,
                fee_a_in_ppm: a_in_ppm,
                fee_b_in_ppm: b_in_ppm,
                protocol_fees: [0; 2],
                protocol_share_bps: u16::from(st.protocolFeeRatioD3) * 10,
                bin_window,
                bins: Vec::new(),
                tvl_e18: tvl,
            })
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "decodes DODO v1/v2 PMM state or WOOFi sPMM oracle state into ProactivePmm"
)]
fn decode_pass1_pmm(
    address: Address,
    token0: Address,
    token1: Address,
    flavor: PmmFlavor,
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let t0 = *token_map
        .get(&token0)
        .ok_or(Cow::Borrowed("missing ProactivePmm token0"))?;
    let t1 = *token_map
        .get(&token1)
        .ok_or(Cow::Borrowed("missing ProactivePmm token1"))?;

    match flavor {
        PmmFlavor::Dodo => {
            let st = native::read::<pmm_ext::getPMMStateForCallCall>(
                results,
                0,
                "DODO.getPMMStateForCall",
            )?;
            let fees =
                native::read::<pmm_ext::getUserFeeRateCall>(results, 1, "DODO.getUserFeeRate")?;
            let lp_fee = u64::try_from(fees.lpFeeRate)
                .map_err(|_| Cow::Borrowed("DODO LP fee exceeds u64"))?;
            let mt_fee = u64::try_from(fees.mtFeeRate)
                .map_err(|_| Cow::Borrowed("DODO maintainer fee exceeds u64"))?;
            let total_fee_wad = lp_fee
                .checked_add(mt_fee)
                .ok_or(Cow::Borrowed("Dodo fee overflow"))?;
            let fee_ppm = wad_fee_to_ppm_ceil(total_fee_wad).ok_or(
                PoolRejection::InvalidOnchainParameter("Dodo total fee >= 1e18"),
            )?;
            let _ = admission.checked_fee_cap_ppm(fee_ppm)?;
            let r_state = u8::try_from(st.R)
                .ok()
                .filter(|&r| r <= 2)
                .ok_or(Cow::Borrowed("invalid DODO reserve state"))?;
            let tvl = approx_token_value_e18(st.B, token_meta_for(token_metas, t0)).saturating_add(
                approx_token_value_e18(st.Q, token_meta_for(token_metas, t1)),
            );
            Ok(HydratedPoolData::ProactivePmm {
                address,
                flavor,
                tokens: vec![t0, t1],
                reserve0: st.B,
                reserve1: st.Q,
                guide_price_e18: st.i,
                k_e18: st.K,
                b0: st.B0,
                q0: st.Q0,
                r_state,
                lp_fee_e18: lp_fee,
                mt_fee_e18: mt_fee,
                spread_e18: 0,
                coeff_e18: 0,
                max_gamma_e18: 0,
                oracle_decimals: 0,
                fee_rate_e5: 0,
                max_notional_swap: U256Bytes::default(),
                woofi_second_base: None,
                tvl_e18: tvl,
            })
        }
        PmmFlavor::WooFiSpmm => decode_woofi(
            address,
            token0,
            token1,
            None,
            results,
            TokenTables {
                map: token_map,
                metas: token_metas,
            },
            admission,
        ),
    }
}

// Instadapp's published DexReservesResolver deployment on Ethereum, Base and Arbitrum.
pub(crate) const FLUID_DEX_RESERVES_RESOLVER: Address =
    address!("05Bd8269A20C472b148246De20E6852091BF16Ff");

pub(crate) fn fluid_token(token: Address) -> Address {
    if token == address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE") {
        Address::ZERO
    } else {
        token
    }
}

fn decode_fluid_curves(
    pool: &shifted_cp_ext::FluidPoolReserves,
    config: U256,
    decimals: [u8; 2],
) -> Result<FluidDualCurve, PassOneFailure> {
    use hpm_protocols::math::shifted_cp::adjust_fluid_t1_reserve;
    let flags = (config & U256::from(3u8)).to::<u8>();
    let revenue_cut_percent = ((config >> 19usize) & U256::from(127u8)).to::<u8>();
    let fee = (config >> 2usize) & U256::from(0x1_ffffu32);
    if config.bit(255) || flags == 0 || revenue_cut_percent > 100 || fee != pool.fee {
        return Err(Cow::Borrowed("invalid or paused Fluid DEX configuration").into());
    }
    let cap = |available, real: U256, decimals| {
        adjust_fluid_t1_reserve(available, decimals)
            .map(|value| U256Bytes::from(value.min(real)))
            .map_err(|e| Cow::Owned(format!("Fluid swap limit conversion: {e}")))
    };
    let (col, debt, limits) = (&pool.collateral, &pool.debt, &pool.limits);
    if (flags & FluidDualCurve::COLLATERAL_ENABLED != 0
        && (col.imaginary0.is_zero() || col.imaginary1.is_zero()))
        || (flags & FluidDualCurve::DEBT_ENABLED != 0
            && (debt.imaginary0.is_zero() || debt.imaginary1.is_zero()))
    {
        return Err(Cow::Borrowed("missing enabled Fluid DEX curve").into());
    }
    Ok(FluidDualCurve {
        col_r0: col.imaginary0.into(),
        col_r1: col.imaginary1.into(),
        col_max_out_0: cap(limits.withdrawable0.available, col.real0, decimals[0])?,
        col_max_out_1: cap(limits.withdrawable1.available, col.real1, decimals[1])?,
        debt_r0: debt.imaginary0.into(),
        debt_r1: debt.imaginary1.into(),
        debt_max_out_0: cap(limits.borrowable0.available, debt.real0, decimals[0])?,
        debt_max_out_1: cap(limits.borrowable1.available, debt.real1, decimals[1])?,
        flags,
        revenue_cut_percent,
    })
}

fn carbon_candidates(
    results: &[hpm_rpc::MulticallResult],
    [token0, token1]: [Address; 2],
) -> Result<Vec<[hpm_rpc::MulticallResult; 2]>, Cow<'static, str>> {
    const MAX_STRATEGIES: usize = 8;
    let mut strategies = shifted_cp_ext::strategiesByPairCall::abi_decode_returns_validate(
        require_ok_bytes(results, 0, "Carbon.strategiesByPair")?,
    )
    .map_err(|e| Cow::Owned(format!("Carbon strategy page decode: {e}")))?;
    let fee = require_ok_bytes(results, 1, "Carbon.pairTradingFeePPM")?;
    strategies.retain(|s| {
        !s.id.is_zero()
            && (s.tokens == [token0, token1] || s.tokens == [token1, token0])
            && s.orders.iter().any(|order| order.y > 0)
            && s.orders
                .iter()
                .all(|order| decode_carbon_order(order).is_ok())
    });
    strategies.sort_unstable_by(|a, b| {
        let inventory =
            |s: &shifted_cp_ext::CarbonStrategy| s.orders[0].y.saturating_add(s.orders[1].y);
        inventory(b)
            .cmp(&inventory(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut seen = BTreeSet::new();
    let rows: Vec<_> = strategies
        .into_iter()
        .filter(|s| seen.insert(s.id))
        .take(MAX_STRATEGIES)
        .map(|strategy| {
            [
                hpm_rpc::MulticallResult {
                    succeeded: true,
                    return_data: vec![strategy].abi_encode().into(),
                },
                hpm_rpc::MulticallResult {
                    succeeded: true,
                    return_data: Bytes::copy_from_slice(fee),
                },
            ]
        })
        .collect();
    if rows.is_empty() {
        return Err(Cow::Borrowed("Carbon pair has no eligible strategies"));
    }
    Ok(rows)
}

fn decode_carbon_order(order: &shifted_cp_ext::CarbonOrder) -> Result<CarbonOrder, PassOneFailure> {
    use hpm_protocols::math::shifted_cp::decode_carbon_rate;
    let decode = |rate| {
        decode_carbon_rate(rate).map_err(|e| Cow::Owned(format!("invalid Carbon rate: {e}")))
    };
    let (a, b) = (decode(order.A)?, decode(order.B)?);
    if order.z < order.y || (order.y > 0 && a == 0 && b == 0) {
        return Err(Cow::Borrowed("invalid Carbon order inventory or price").into());
    }
    Ok(CarbonOrder {
        y: order.y,
        z: order.z,
        a,
        b,
    })
}

fn shifted_cp_is_liquid(
    real_r0: U256,
    real_r1: U256,
    orders: Option<[CarbonOrder; 2]>,
    curves: Option<&FluidDualCurve>,
) -> bool {
    match (orders, curves) {
        (Some(orders), _) => orders.iter().any(|order| order.y > 0),
        (_, Some(curves)) => [
            (
                FluidDualCurve::COLLATERAL_ENABLED,
                curves.col_max_out_0,
                curves.col_max_out_1,
            ),
            (
                FluidDualCurve::DEBT_ENABLED,
                curves.debt_max_out_0,
                curves.debt_max_out_1,
            ),
        ]
        .into_iter()
        .any(|(flag, cap0, cap1)| {
            curves.flags & flag != 0 && (!cap0.to_u256().is_zero() || !cap1.to_u256().is_zero())
        }),
        _ => !real_r0.is_zero() && !real_r1.is_zero(),
    }
}

/// Fee of a `SmarDex` V1 pair, which has no getter for it: (5 LP + 2 protocol) / 10,000.
const LEGACY_SMARDEX_FEE_PPM: u32 = 700;

fn decode_smardex_fee(results: &[hpm_rpc::MulticallResult]) -> Result<u32, PassOneFailure> {
    if let Some(result) = results.get(2).filter(|result| result.succeeded) {
        let fees = smardex_abi::getPairFeesCall::abi_decode_returns_validate(&result.return_data)
            .map_err(|err| Cow::Owned(format!("SmarDex.getPairFees decode: {err}")))?;
        let total = fees.feesLP.saturating_add(fees.feesPool);
        return u32::try_from(total)
            .ok()
            .filter(|&total| fees.feesLP != 0 && total <= 100_000)
            .ok_or_else(|| Cow::Borrowed("invalid SmarDex fee numerators").into());
    }

    smardex_abi::getFeesCall::abi_decode_returns_validate(require_ok_bytes(
        results,
        3,
        "legacy SmarDex.getFees",
    )?)
    .map_err(|err| Cow::Owned(format!("legacy SmarDex.getFees decode: {err}")))?;
    // getFees returns accrued token balances, so only the fixed fee is known.
    Ok(LEGACY_SMARDEX_FEE_PPM)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "decodes Fluid DEX / Kyber DMM / SmarDex / Bancor V3 / Carbon shifted constant-product state"
)]
fn decode_pass1_shifted_cp(
    address: Address,
    token0: Address,
    token1: Address,
    flavor: ShiftedFlavor,
    seed_fee_01: u32,
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let t0 = *token_map
        .get(&token0)
        .ok_or(Cow::Borrowed("missing ShiftedCp token0"))?;
    let t1 = *token_map
        .get(&token1)
        .ok_or(Cow::Borrowed("missing ShiftedCp token1"))?;

    let mut max_out_0 = U256::ZERO;
    let mut max_out_1 = U256::ZERO;
    let mut strategy_id = U256::ZERO;
    let mut carbon_orders = None;
    let mut fluid_curves = None;
    let mut smardex_fictitious = None;
    let (real_r0, real_r1, virtual_r0, virtual_r1, fee_ppm_01, fee_ppm_10) =
        match flavor {
            ShiftedFlavor::KyberDmm => {
                let ti = shifted_cp_ext::getTradeInfoCall::abi_decode_returns(require_ok_bytes(
                    results,
                    0,
                    "KyberDmm.getTradeInfo",
                )?)
                .map_err(|e| Cow::Owned(format!("KyberDmm.getTradeInfo decode: {e}")))?;
                let r0 = U256::from(ti.reserve0);
                let r1 = U256::from(ti.reserve1);
                let v0 = U256::from(ti._vReserve0).saturating_sub(r0);
                let v1 = U256::from(ti._vReserve1).saturating_sub(r1);
                let fee_wad = u64::try_from(ti.feeInPrecision).unwrap_or(0);
                let fee_ppm = wad_fee_to_ppm_ceil(fee_wad).unwrap_or(seed_fee_01);
                (r0, r1, v0, v1, fee_ppm, fee_ppm)
            }
            ShiftedFlavor::SmardexFictitious => {
                let real = smardex_abi::getReservesCall::abi_decode_returns_validate(
                    require_ok_bytes(results, 0, "SmarDex.getReserves")?,
                )
                .map_err(|e| Cow::Owned(format!("SmarDex.getReserves decode: {e}")))?;
                let fictitious = smardex_abi::getFictiveReservesCall::abi_decode_returns_validate(
                    require_ok_bytes(results, 1, "SmarDex.getFictiveReserves")?,
                )
                .map_err(|e| Cow::Owned(format!("SmarDex.getFictiveReserves decode: {e}")))?;
                if fictitious.reserve0.is_zero() || fictitious.reserve1.is_zero() {
                    return Err(Cow::Borrowed("zero SmarDex fictitious reserve").into());
                }
                smardex_fictitious = Some([fictitious.reserve0.into(), fictitious.reserve1.into()]);
                let fee = decode_smardex_fee(results)?;
                (
                    real.reserve0,
                    real.reserve1,
                    U256::ZERO,
                    U256::ZERO,
                    fee,
                    fee,
                )
            }
            ShiftedFlavor::BancorV3 => {
                return Err(Cow::Borrowed("missing native Bancor PoolCollection state").into());
            }
            ShiftedFlavor::FluidDex => {
                let pool = shifted_cp_ext::getPoolReservesAdjustedCall::abi_decode_returns(
                    require_ok_bytes(
                        results,
                        0,
                        "Fluid DexReservesResolver.getPoolReservesAdjusted",
                    )?,
                )
                .map_err(|e| Cow::Owned(format!("Fluid reserves decode: {e}")))?;
                if pool.pool != address
                    || fluid_token(pool.token0) != token0
                    || fluid_token(pool.token1) != token1
                {
                    return Err(
                        Cow::Borrowed("Fluid resolver pool or token identity mismatch").into(),
                    );
                }
                let d0 = token_meta_for(token_metas, t0)
                    .ok_or(Cow::Borrowed("missing Fluid token0 decimals"))?
                    .decimals;
                let d1 = token_meta_for(token_metas, t1)
                    .ok_or(Cow::Borrowed("missing Fluid token1 decimals"))?
                    .decimals;
                let config = shifted_cp_ext::readFromStorageCall::abi_decode_returns(
                    require_ok_bytes(results, 1, "Fluid DEX.readFromStorage")?,
                )
                .map_err(|e| Cow::Owned(format!("Fluid configuration decode: {e}")))?;
                let curves = decode_fluid_curves(&pool, config, [d0, d1])?;
                fluid_curves = Some(curves);
                let raw = |value, decimals| {
                    hpm_protocols::math::shifted_cp::normalize_fluid_t1_reserve(value, decimals)
                        .map_err(|e| Cow::Owned(format!("Fluid inventory conversion: {e}")))
                };
                let r0 = raw(pool.collateral.real0.saturating_add(pool.debt.real0), d0)?;
                let r1 = raw(pool.collateral.real1.saturating_add(pool.debt.real1), d1)?;
                let fee =
                    u32::try_from(pool.fee).map_err(|_| Cow::Borrowed("Fluid fee exceeds u32"))?;
                (r0, r1, U256::ZERO, U256::ZERO, fee, fee)
            }
            ShiftedFlavor::CarbonAsym => {
                let strategies = shifted_cp_ext::strategiesByPairCall::abi_decode_returns(
                    require_ok_bytes(results, 0, "Carbon.strategiesByPair")?,
                )
                .map_err(|e| Cow::Owned(format!("Carbon.strategiesByPair decode: {e}")))?;
                let fee = shifted_cp_ext::pairTradingFeePPMCall::abi_decode_returns(
                    require_ok_bytes(results, 1, "Carbon.pairTradingFeePPM")?,
                )
                .map_err(|e| Cow::Owned(format!("Carbon pair fee decode: {e}")))?;
                let strategy = strategies
                    .into_iter()
                    .filter(|strategy| {
                        !strategy.id.is_zero()
                            && (strategy.tokens == [token0, token1]
                                || strategy.tokens == [token1, token0])
                            && strategy.orders.iter().any(|order| order.y > 0)
                            && strategy
                                .orders
                                .iter()
                                .all(|order| decode_carbon_order(order).is_ok())
                    })
                    .min_by_key(|strategy| strategy.id)
                    .ok_or(Cow::Borrowed(
                        "Carbon pair has no verified active strategy with a nonzero ID",
                    ))?;
                strategy_id = strategy.id;
                let [order0, order1] = strategy.orders;
                let (order0, order1) = if strategy.tokens[0] == token0 {
                    (order0, order1)
                } else {
                    (order1, order0)
                };
                let r0 = U256::from(order0.y);
                let r1 = U256::from(order1.y);
                max_out_0 = r0;
                max_out_1 = r1;
                carbon_orders =
                    Some([decode_carbon_order(&order0)?, decode_carbon_order(&order1)?]);
                (r0, r1, U256::ZERO, U256::ZERO, fee, fee)
            }
        };

    let _ = admission.checked_fee_cap_ppm(fee_ppm_01.max(fee_ppm_10))?;
    let tvl = approx_token_value_e18(real_r0, token_meta_for(token_metas, t0)).saturating_add(
        approx_token_value_e18(real_r1, token_meta_for(token_metas, t1)),
    );

    Ok(HydratedPoolData::ShiftedCp {
        address,
        flavor,
        tokens: [t0, t1],
        real_r0,
        real_r1,
        virtual_r0,
        virtual_r1,
        fee_ppm_01,
        fee_ppm_10,
        strategy_id,
        max_out_0,
        max_out_1,
        carbon_orders,
        fluid_curves,
        smardex_fictitious,
        tvl_e18: tvl,
    })
}

pub(crate) fn is_native_clmm(table: &ClmmSoA, row: usize) -> bool {
    matches!(
        table.flavor_at(row),
        Some(ClmmFlavor::AmbientL | ClmmFlavor::EkuboQ128)
    ) || table
        .pancake_infinity_key
        .get(row)
        .is_some_and(Option::is_some)
}

#[derive(Clone, Copy, Debug)]
struct ClmmPageTarget {
    tag: PoolKindTag,
    flavor: ClmmFlavor,
    address: Address,
    uni_v4_pool_id: Option<B256>,
    infinity_pool_id: Option<B256>,
    tick: i32,
    tick_spacing: i32,
    tick_window_words: u16,
}

enum ClmmPageOutcome {
    Hydrated {
        coverage: TickWordCoverage,
        ticks: Vec<(i32, i128, u128)>,
    },
    Failed(Cow<'static, str>),
}

#[derive(Clone, Copy, Debug)]
struct TickLensWordMeta {
    target_idx: usize,
    pool_address: Address,
    word_pos: i16,
    tick_spacing: i32,
}

#[derive(Clone, Copy, Debug)]
struct BitmapCallMeta {
    target_idx: usize,
    word_pos: i16,
    tick_spacing: i32,
}

#[derive(Clone, Copy, Debug)]
struct TickCallMeta {
    target_idx: usize,
    tick_idx: i32,
    tag: PoolKindTag,
    infinity: bool,
}

/// Checks whether every tick bit `0..=255` in `word_pos` maps to a non-wrapping Solidity `int24`
/// inside `TickLens.sol` (`((int24(word_pos) << 8) + int24(bit)) * tick_spacing`).
fn word_fits_in_int24(word_pos: i16, tick_spacing: i32) -> bool {
    let lo_compressed = i32::from(word_pos).saturating_mul(256);
    let hi_compressed = lo_compressed.saturating_add(255);
    lo_compressed
        .checked_mul(tick_spacing)
        .is_some_and(|t| Signed::<24, 1>::try_from(t).is_ok())
        && hi_compressed
            .checked_mul(tick_spacing)
            .is_some_and(|t| Signed::<24, 1>::try_from(t).is_ok())
}

#[inline]
fn read_abi_offset(word: &[u8; 32]) -> Option<usize> {
    let (prefix, tail) = word.split_at(24);
    if prefix != [0u8; 24] {
        return None;
    }
    let bytes = <[u8; 8]>::try_from(tail).ok()?;
    usize::try_from(u64::from_be_bytes(bytes)).ok()
}

#[inline]
fn decode_word_u128_i128_pair(raw: &[u8], min_len: usize) -> Option<(i128, u128)> {
    if raw.len() < min_len {
        return None;
    }
    let (head, _) = raw.split_first_chunk::<64>()?;
    let (w0, w1) = head.split_at(32);
    let (_, gross_tail) = w0.split_at(16);
    let (_, net_tail) = w1.split_at(16);
    let gross = u128::from_be_bytes(<[u8; 16]>::try_from(gross_tail).ok()?);
    let net = i128::from_be_bytes(<[u8; 16]>::try_from(net_tail).ok()?);
    Some((net, gross))
}

#[inline]
fn decode_tick_liquidity(meta: &TickCallMeta, raw: &[u8]) -> Option<(i128, u128)> {
    let min_len = match meta.tag {
        PoolKindTag::UniV3 if meta.infinity => 128,
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => 256,
        PoolKindTag::UniV4 => 128,
        _ => return None,
    };
    decode_word_u128_i128_pair(raw, min_len)
}

#[inline]
fn decode_bin_reserves(flavor: BinFlavor, raw: &[u8]) -> Option<(u128, u128)> {
    let min_len = match flavor {
        BinFlavor::LiquidityBook => 64,
        BinFlavor::PancakeInfinityBin => 128,
        BinFlavor::MaverickV1V2 => 224,
    };
    if raw.len() < min_len {
        return None;
    }
    let (head, _) = raw.split_first_chunk::<64>()?;
    let (w0, w1) = head.split_at(32);
    let (_, first_reserve_tail) = w0.split_at(16);
    let (_, second_reserve_tail) = w1.split_at(16);
    let rx = u128::from_be_bytes(<[u8; 16]>::try_from(first_reserve_tail).ok()?);
    let ry = u128::from_be_bytes(<[u8; 16]>::try_from(second_reserve_tail).ok()?);
    Some((rx, ry))
}

/// Decodes and validates a `TickLens.getPopulatedTicksInWord(pool, word_pos)` return payload
/// directly into `out`, truncating back to `out`'s entry length on any failure.
///
/// Returns `false` on ABI decode failure (including empty 0-byte returns from an undeployed
/// address), excessive tick count (`> 256`), or any tick misaligned with `(word_pos, tick_spacing)`,
/// signaling automatic fallback to the canonical 2-pass `tickBitmap + ticks` path.
fn decode_tick_lens_word_into(
    return_data: &[u8],
    word_pos: i16,
    tick_spacing: i32,
    out: &mut Vec<(i32, i128, u128)>,
) -> bool {
    if tick_spacing <= 0 {
        return false;
    }
    let Some((head_word, _)) = return_data.split_first_chunk::<32>() else {
        return false;
    };
    let Some(offset) = read_abi_offset(head_word) else {
        return false;
    };
    let Some(tail) = return_data.get(offset..) else {
        return false;
    };
    let Some((len_word, rest)) = tail.split_first_chunk::<32>() else {
        return false;
    };
    let Some(len) = read_abi_offset(len_word) else {
        return false;
    };
    if len > 256 {
        return false;
    }
    let Some(body_bytes) = len.checked_mul(96) else {
        return false;
    };
    let Some(body) = rest.get(..body_bytes) else {
        return false;
    };

    let start_len = out.len();
    out.reserve(len);
    let signed_spacing = i64::from(tick_spacing);
    let unsigned_spacing = u64::try_from(tick_spacing).unwrap_or(1);
    let lo_i64 = i64::from(word_pos)
        .wrapping_mul(256)
        .wrapping_mul(signed_spacing);
    let max_delta_u64 = 255u64.wrapping_mul(unsigned_spacing);
    let (entries, _) = body.as_chunks::<96>();
    for entry in entries {
        let (w0, after0) = entry.split_at(32);
        let (w1, w2) = after0.split_at(32);
        let (_, tick_tail) = w0.split_at(29);
        let Ok([b0, b1, b2]) = <[u8; 3]>::try_from(tick_tail) else {
            out.truncate(start_len);
            return false;
        };
        let sign = if (b0 & 0x80) != 0 { 0xFF } else { 0x00 };
        let tick_idx = i32::from_be_bytes([sign, b0, b1, b2]);
        let delta = i64::from(tick_idx).wrapping_sub(lo_i64);
        let Ok(delta_u64) = u64::try_from(delta) else {
            out.truncate(start_len);
            return false;
        };
        let aligned = delta_u64 <= max_delta_u64
            && match tick_spacing {
                1 => true,
                10 => delta_u64.rem_euclid(10) == 0,
                50 => delta_u64.rem_euclid(50) == 0,
                60 => delta_u64.rem_euclid(60) == 0,
                100 => delta_u64.rem_euclid(100) == 0,
                200 => delta_u64.rem_euclid(200) == 0,
                _ => delta_u64.rem_euclid(unsigned_spacing) == 0,
            };
        if !aligned {
            out.truncate(start_len);
            return false;
        }
        let (_, gross_tail) = w2.split_at(16);
        let Ok(gross_bytes) = <[u8; 16]>::try_from(gross_tail) else {
            out.truncate(start_len);
            return false;
        };
        let liquidity_gross = u128::from_be_bytes(gross_bytes);
        if liquidity_gross > 0 {
            let (_, net_tail) = w1.split_at(16);
            let Ok(net_bytes) = <[u8; 16]>::try_from(net_tail) else {
                out.truncate(start_len);
                return false;
            };
            let liquidity_net = i128::from_be_bytes(net_bytes);
            out.push((tick_idx, liquidity_net, liquidity_gross));
        }
    }
    true
}

async fn run_opt_tick_lens_chunk(
    client: &ErpcClient,
    header: &SnapshotHeader,
    chunk: Option<&[MulticallRequest]>,
) -> Result<Vec<hpm_rpc::MulticallResult>, IndexerError> {
    match chunk {
        Some(slice) if !slice.is_empty() => Ok(client.multicall3_pinned(header, slice).await?),
        _ => Ok(Vec::new()),
    }
}

const TICK_LENS_WAVE_SLOTS: usize = 16;

async fn run_tick_lens_octa_wave(
    client: &ErpcClient,
    header: &SnapshotHeader,
    wave: &[&[MulticallRequest]],
) -> Result<[Vec<hpm_rpc::MulticallResult>; 8], IndexerError> {
    if wave.is_empty() {
        return Ok(core::array::from_fn(|_| Vec::new()));
    }
    let batches = tokio::try_join!(
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.first().copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(1).copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(2).copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(3).copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(4).copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(5).copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(6).copied()
        )),
        Box::pin(run_opt_tick_lens_chunk(
            client,
            header,
            wave.get(7).copied()
        )),
    )?;
    Ok(<[Vec<hpm_rpc::MulticallResult>; 8]>::from(batches))
}

/// Executes `TickLens` subcalls in conservative [`TICK_LENS_WORDS_PER_BATCH`]-word `Multicall3`
/// chunks with bounded wave concurrency (`min(HYDRATION_MULTICALL_CONCURRENCY, MAX_MULTICALL_CONCURRENCY, 16)`),
/// preserving exact 1:1 deterministic result ordering and `ErpcClient`'s automatic
/// split-on-gas-limit behavior.
async fn execute_tick_lens_batches(
    client: &ErpcClient,
    header: &SnapshotHeader,
    reqs: &[MulticallRequest],
) -> Result<(Vec<hpm_rpc::MulticallResult>, usize), IndexerError> {
    if reqs.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let chunks: Vec<&[MulticallRequest]> = reqs.chunks(TICK_LENS_WORDS_PER_BATCH).collect();
    let batch_count = chunks.len();
    if let [only] = chunks.as_slice() {
        let outputs = client.multicall3_pinned(header, only).await?;
        return Ok((outputs, 1));
    }

    let wave_width = HYDRATION_MULTICALL_CONCURRENCY
        .min(MAX_MULTICALL_CONCURRENCY)
        .clamp(1, TICK_LENS_WAVE_SLOTS);
    let mut all_outputs = Vec::with_capacity(reqs.len());
    for wave in chunks.chunks(wave_width) {
        let (lo, hi) = wave.split_at(wave.len().min(8));
        if hi.is_empty() {
            for mut batch in run_tick_lens_octa_wave(client, header, lo).await? {
                all_outputs.append(&mut batch);
            }
        } else {
            let (first_half, second_half) = tokio::try_join!(
                Box::pin(run_tick_lens_octa_wave(client, header, lo)),
                Box::pin(run_tick_lens_octa_wave(client, header, hi)),
            )?;
            for mut batch in first_half.into_iter().chain(second_half) {
                all_outputs.append(&mut batch);
            }
        }
    }
    Ok((all_outputs, batch_count))
}

#[inline]
fn push_tick_call_to_slab(
    target: &ClmmPageTarget,
    target_idx: usize,
    tick_idx: i32,
    slab_buf: &mut Vec<u8>,
    tick_meta: &mut Vec<TickCallMeta>,
) {
    let fill = if tick_idx < 0 { 0xFF } else { 0x00 };
    let [_, b1, b2, b3] = tick_idx.to_be_bytes();
    if let Some(id) = target.infinity_pool_id {
        slab_buf.extend_from_slice(&encode_sel_b256(
            singleton_ext::getPoolTickInfoCall::SELECTOR,
            id,
        ));
        slab_buf.extend_from_slice(&[fill; 29]);
        slab_buf.extend_from_slice(&[b1, b2, b3]);
        tick_meta.push(TickCallMeta {
            target_idx,
            tick_idx,
            tag: target.tag,
            infinity: true,
        });
    } else if let Some(v4_pid) = target.uni_v4_pool_id {
        slab_buf.extend_from_slice(&encode_sel_b256(
            uni_v4_abi::getTickInfoCall::SELECTOR,
            v4_pid,
        ));
        slab_buf.extend_from_slice(&[fill; 29]);
        slab_buf.extend_from_slice(&[b1, b2, b3]);
        tick_meta.push(TickCallMeta {
            target_idx,
            tick_idx,
            tag: PoolKindTag::UniV4,
            infinity: false,
        });
    } else {
        slab_buf.extend_from_slice(&univ3_ext::ticksCall::SELECTOR);
        slab_buf.extend_from_slice(&[fill; 29]);
        slab_buf.extend_from_slice(&[b1, b2, b3]);
        tick_meta.push(TickCallMeta {
            target_idx,
            tick_idx,
            tag: target.tag,
            infinity: false,
        });
    }
}

fn enqueue_ticks_from_bitmap_outputs(
    targets: &[ClmmPageTarget],
    bitmap_meta: &[BitmapCallMeta],
    bitmap_outputs: &[hpm_rpc::MulticallResult],
    pool_errors: &mut [Option<Cow<'static, str>>],
    tick_reqs: &mut Vec<MulticallRequest>,
    tick_meta: &mut Vec<TickCallMeta>,
) -> Result<(), IndexerError> {
    if bitmap_outputs.len() != bitmap_meta.len() {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "Multicall3 tickBitmap response count mismatch",
        )));
    }
    let meta_start = tick_meta.len();
    let mut slab_buf = Vec::with_capacity(bitmap_meta.len().saturating_mul(160));
    tick_meta.reserve(bitmap_meta.len().saturating_mul(4));

    for (meta, res) in bitmap_meta.iter().zip(bitmap_outputs.iter()) {
        if pool_errors
            .get(meta.target_idx)
            .is_some_and(Option::is_some)
        {
            continue;
        }
        if !res.succeeded {
            if let Some(slot) = pool_errors.get_mut(meta.target_idx) {
                *slot = Some(Cow::Borrowed(
                    "CLMM tickBitmap read failed — refusing partial tick window",
                ));
            }
            continue;
        }
        let Some((word_bytes, _)) = res.return_data.as_ref().split_first_chunk::<32>() else {
            if let Some(slot) = pool_errors.get_mut(meta.target_idx) {
                *slot = Some(Cow::Borrowed(
                    "CLMM tickBitmap ABI decode failed — refusing partial tick window",
                ));
            }
            continue;
        };
        let ([w3, w2, w1, w0], _) = word_bytes.as_chunks::<8>() else {
            continue;
        };
        let limbs = [
            u64::from_be_bytes(*w0),
            u64::from_be_bytes(*w1),
            u64::from_be_bytes(*w2),
            u64::from_be_bytes(*w3),
        ];
        if (limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0 {
            continue;
        }
        let Some(target) = targets.get(meta.target_idx) else {
            continue;
        };
        let base_compressed = i32::from(meta.word_pos).saturating_mul(256);
        for (limb_idx, mut bits) in limbs.into_iter().enumerate() {
            let limb_base = i32::try_from(limb_idx.saturating_mul(64)).unwrap_or(0);
            while bits != 0 {
                let tz = bits.trailing_zeros();
                bits &= bits.wrapping_sub(1);
                let bit_i32 = limb_base.saturating_add(i32::try_from(tz).unwrap_or(0));
                let compressed = base_compressed.saturating_add(bit_i32);
                let Some(tick_idx) = compressed.checked_mul(meta.tick_spacing) else {
                    continue;
                };
                if !(-8_388_608..=8_388_607).contains(&tick_idx) {
                    continue;
                }
                push_tick_call_to_slab(target, meta.target_idx, tick_idx, &mut slab_buf, tick_meta);
            }
        }
    }

    if let Some(new_metas) = tick_meta.get(meta_start..)
        && !new_metas.is_empty()
    {
        let slab = Bytes::from(slab_buf);
        tick_reqs.reserve(new_metas.len());
        let mut offset = 0usize;
        for m in new_metas {
            let Some(target) = targets.get(m.target_idx) else {
                continue;
            };
            let call_len = if m.infinity || target.uni_v4_pool_id.is_some() {
                68usize
            } else {
                36usize
            };
            let end = offset.saturating_add(call_len);
            tick_reqs.push(MulticallRequest {
                target: target.address,
                call_data: slab.slice(offset..end),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            });
            offset = end;
        }
    }
    Ok(())
}

fn decode_tick_outputs(
    tick_meta: &[TickCallMeta],
    tick_outputs: &[hpm_rpc::MulticallResult],
    pool_errors: &mut [Option<Cow<'static, str>>],
    per_pool_ticks: &mut [Vec<(i32, i128, u128)>],
) -> Result<(), IndexerError> {
    if tick_outputs.len() != tick_meta.len() {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "Multicall3 ticks response count mismatch",
        )));
    }
    for (meta, res) in tick_meta.iter().zip(tick_outputs.iter()) {
        if pool_errors
            .get(meta.target_idx)
            .is_some_and(Option::is_some)
        {
            continue;
        }
        if !res.succeeded {
            if let Some(slot) = pool_errors.get_mut(meta.target_idx) {
                *slot = Some(Cow::Borrowed(
                    "CLMM tick read failed — refusing partial tick window",
                ));
            }
            continue;
        }
        let Some((liq_net, liq_gross)) = decode_tick_liquidity(meta, res.return_data.as_ref())
        else {
            if let Some(slot) = pool_errors.get_mut(meta.target_idx) {
                *slot = Some(Cow::Borrowed(
                    "CLMM tick ABI decode failed — refusing partial tick window",
                ));
            }
            continue;
        };
        if liq_gross == 0 {
            continue;
        }
        if let Some(ticks) = per_pool_ticks.get_mut(meta.target_idx) {
            ticks.push((meta.tick_idx, liq_net, liq_gross));
        }
    }
    Ok(())
}

fn apply_tick_lens_outputs(
    tick_lens_meta: &[TickLensWordMeta],
    tick_lens_outputs: &[hpm_rpc::MulticallResult],
    per_pool_ticks: &mut [Vec<(i32, i128, u128)>],
    fallback_bitmap_reqs: &mut Vec<MulticallRequest>,
    fallback_bitmap_meta: &mut Vec<BitmapCallMeta>,
) {
    let mut fallback_bitmap_slab = CalldataSlab::with_capacity(0, 0);
    for (meta, res) in tick_lens_meta.iter().zip(tick_lens_outputs.iter()) {
        if res.succeeded
            && let Some(pool_ticks) = per_pool_ticks.get_mut(meta.target_idx)
            && decode_tick_lens_word_into(
                res.return_data.as_ref(),
                meta.word_pos,
                meta.tick_spacing,
                pool_ticks,
            )
        {
            continue;
        }
        // Automatic graceful fallback: queue only the failed word onto canonical tickBitmap + ticks.
        fallback_bitmap_slab.push_i16(
            meta.pool_address,
            univ3_ext::tickBitmapCall::SELECTOR,
            meta.word_pos,
        );
        fallback_bitmap_meta.push(BitmapCallMeta {
            target_idx: meta.target_idx,
            word_pos: meta.word_pos,
            tick_spacing: meta.tick_spacing,
        });
    }
    fallback_bitmap_slab.flush_into(fallback_bitmap_reqs);
}

/// Hydrates initialized tick pages across `UniV3`, `AeroCL`, `PancakeInfinity` CL, and `UniV4`
/// targets.
///
/// Uses single-pass `TickLens.getPopulatedTicksInWord(pool, word)` word-batching (chunked by
/// [`TICK_LENS_WORDS_PER_BATCH`] words per `Multicall3` call) for compatible `PoolKindTag::UniV3`
/// pools whenever a canonical `TickLens` is configured for `header.chain`, automatically falling
/// back per failed word to the canonical 2-pass `tickBitmap(int16)` + `ticks(int24)` path and
/// sorting ticks ascending for 100% bit-exact parity.
#[expect(
    clippy::too_many_lines,
    reason = "coordinates single-pass TickLens word-batching, concurrent direct tickBitmap reads, automatic per-word fallback, and fail-closed gap rejection"
)]
async fn fetch_clmm_tick_pages_batch(
    client: &ErpcClient,
    header: &SnapshotHeader,
    targets: &[ClmmPageTarget],
) -> Result<(Vec<ClmmPageOutcome>, usize), IndexerError> {
    if targets.is_empty() {
        return Ok((Vec::new(), 0));
    }

    let mut coverages = vec![TickWordCoverage::None; targets.len()];
    let mut per_pool_ticks: Vec<Vec<(i32, i128, u128)>> = vec![Vec::new(); targets.len()];
    let mut pool_errors: Vec<Option<Cow<'static, str>>> = vec![None; targets.len()];

    let mut tick_lens_slab = CalldataSlab::with_capacity(0, 0);
    let mut tick_lens_meta = Vec::new();
    let mut direct_bitmap_slab = CalldataSlab::with_capacity(0, 0);
    let mut direct_bitmap_meta = Vec::new();

    for (t_idx, target) in targets.iter().enumerate() {
        if target.tick_window_words == 0 || target.tick_spacing <= 0 {
            continue;
        }
        let tick_lens_addr = (target.tag == PoolKindTag::UniV3
            && target.flavor == ClmmFlavor::UniV3Q96
            && target.infinity_pool_id.is_none()
            && target.uni_v4_pool_id.is_none())
        .then(|| clmm_tick_lens_for_chain(header.chain, target.tag))
        .flatten();

        let center_word = tick_to_word_pos(target.tick, target.tick_spacing);
        let half = i32::from(target.tick_window_words);
        let mut min_w = i32::MAX;
        let mut max_w = i32::MIN;
        for offset in -half..=half {
            let Some(word_i32) = center_word.checked_add(offset) else {
                continue;
            };
            let Ok(word_i16) = i16::try_from(word_i32) else {
                continue;
            };
            min_w = min_w.min(word_i32);
            max_w = max_w.max(word_i32);

            if let Some(lens_addr) = tick_lens_addr
                && word_fits_in_int24(word_i16, target.tick_spacing)
            {
                tick_lens_slab.push_addr_i16(
                    lens_addr,
                    univ3_ext::getPopulatedTicksInWordCall::SELECTOR,
                    target.address,
                    word_i16,
                );
                tick_lens_meta.push(TickLensWordMeta {
                    target_idx: t_idx,
                    pool_address: target.address,
                    word_pos: word_i16,
                    tick_spacing: target.tick_spacing,
                });
            } else {
                if let Some(id) = target.infinity_pool_id {
                    direct_bitmap_slab.push_b256_i16(
                        target.address,
                        singleton_ext::getPoolBitmapInfoCall::SELECTOR,
                        id,
                        word_i16,
                    );
                } else if let Some(v4_pid) = target.uni_v4_pool_id {
                    direct_bitmap_slab.push_b256_i16(
                        target.address,
                        uni_v4_abi::getTickBitmapCall::SELECTOR,
                        v4_pid,
                        word_i16,
                    );
                } else {
                    direct_bitmap_slab.push_i16(
                        target.address,
                        univ3_ext::tickBitmapCall::SELECTOR,
                        word_i16,
                    );
                }
                direct_bitmap_meta.push(BitmapCallMeta {
                    target_idx: t_idx,
                    word_pos: word_i16,
                    tick_spacing: target.tick_spacing,
                });
            }
        }
        if min_w <= max_w
            && let Some(slot) = coverages.get_mut(t_idx)
        {
            *slot = TickWordCoverage::inclusive(min_w, max_w);
        }
    }
    let mut tick_lens_reqs = Vec::new();
    tick_lens_slab.flush_into(&mut tick_lens_reqs);
    let mut direct_bitmap_reqs = Vec::new();
    direct_bitmap_slab.flush_into(&mut direct_bitmap_reqs);

    let concurrency = HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY);
    let ((tick_lens_outputs, tick_lens_batches), direct_bitmap_outputs) = tokio::try_join!(
        execute_tick_lens_batches(client, header, &tick_lens_reqs),
        async {
            if direct_bitmap_reqs.is_empty() {
                Ok(Vec::new())
            } else {
                client
                    .multicall3_pinned_concurrent(header, &direct_bitmap_reqs, concurrency)
                    .await
                    .map_err(IndexerError::Rpc)
            }
        },
    )?;

    let mut multicalls =
        tick_lens_batches.saturating_add(usize::from(!direct_bitmap_reqs.is_empty()));

    if tick_lens_outputs.len() != tick_lens_meta.len() {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "Multicall3 TickLens response count mismatch",
        )));
    }

    let mut fallback_bitmap_reqs = Vec::new();
    let mut fallback_bitmap_meta = Vec::new();
    apply_tick_lens_outputs(
        &tick_lens_meta,
        &tick_lens_outputs,
        &mut per_pool_ticks,
        &mut fallback_bitmap_reqs,
        &mut fallback_bitmap_meta,
    );

    let mut direct_tick_reqs = Vec::new();
    let mut direct_tick_meta = Vec::new();
    enqueue_ticks_from_bitmap_outputs(
        targets,
        &direct_bitmap_meta,
        &direct_bitmap_outputs,
        &mut pool_errors,
        &mut direct_tick_reqs,
        &mut direct_tick_meta,
    )?;

    if !direct_tick_reqs.is_empty() || !fallback_bitmap_reqs.is_empty() {
        let (direct_tick_outputs, fallback_bitmap_outputs) = tokio::try_join!(
            async {
                if direct_tick_reqs.is_empty() {
                    Ok(Vec::new())
                } else {
                    client
                        .multicall3_pinned_concurrent(header, &direct_tick_reqs, concurrency)
                        .await
                        .map_err(IndexerError::Rpc)
                }
            },
            async {
                if fallback_bitmap_reqs.is_empty() {
                    Ok(Vec::new())
                } else {
                    client
                        .multicall3_pinned_concurrent(header, &fallback_bitmap_reqs, concurrency)
                        .await
                        .map_err(IndexerError::Rpc)
                }
            },
        )?;
        multicalls = multicalls
            .saturating_add(usize::from(!direct_tick_reqs.is_empty()))
            .saturating_add(usize::from(!fallback_bitmap_reqs.is_empty()));

        if !direct_tick_reqs.is_empty() {
            decode_tick_outputs(
                &direct_tick_meta,
                &direct_tick_outputs,
                &mut pool_errors,
                &mut per_pool_ticks,
            )?;
        }

        if !fallback_bitmap_reqs.is_empty() {
            let mut fallback_tick_reqs = Vec::new();
            let mut fallback_tick_meta = Vec::new();
            enqueue_ticks_from_bitmap_outputs(
                targets,
                &fallback_bitmap_meta,
                &fallback_bitmap_outputs,
                &mut pool_errors,
                &mut fallback_tick_reqs,
                &mut fallback_tick_meta,
            )?;
            if !fallback_tick_reqs.is_empty() {
                let fallback_tick_outputs = client
                    .multicall3_pinned_concurrent(header, &fallback_tick_reqs, concurrency)
                    .await?;
                multicalls = multicalls.saturating_add(1);
                decode_tick_outputs(
                    &fallback_tick_meta,
                    &fallback_tick_outputs,
                    &mut pool_errors,
                    &mut per_pool_ticks,
                )?;
            }
        }
    }

    let mut outcomes = Vec::with_capacity(targets.len());
    for ((cov, mut ticks), err) in coverages.into_iter().zip(per_pool_ticks).zip(pool_errors) {
        if let Some(reason) = err {
            outcomes.push(ClmmPageOutcome::Failed(reason));
        } else {
            ticks.sort_unstable_by_key(|&(t, _, _)| t);
            ticks.dedup_by_key(|(t, _, _)| *t);
            outcomes.push(ClmmPageOutcome::Hydrated {
                coverage: cov,
                ticks,
            });
        }
    }

    Ok((outcomes, multicalls))
}

#[expect(
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools,
    reason = "runs independent Pass-2 Ekubo, CLMM TickLens/bitmap+ticks, and DiscreteBin Multicall3 hydration phases concurrently via tokio::try_join! with deterministic apply and fail-closed gap rejection"
)]
async fn hydrate_pass2_pages(
    client: &ErpcClient,
    header: &SnapshotHeader,
    hydrated: &mut [HydratedPoolData],
    require_complete_bins: bool,
) -> Result<BTreeMap<usize, Cow<'static, str>>, IndexerError> {
    struct BinCallMeta {
        hydrated_idx: usize,
        bin_id: i32,
        flavor: BinFlavor,
    }

    let mut ekubo_pages = Vec::new();
    let mut ekubo_indices = Vec::new();
    let mut clmm_targets = Vec::new();
    let mut clmm_indices = Vec::new();
    let mut bin_slab = CalldataSlab::with_capacity(0, 0);
    let mut bin_meta = Vec::new();

    for (idx, item) in hydrated.iter().enumerate() {
        match item {
            HydratedPoolData::Clmm {
                tag,
                address,
                identity,
                tick,
                tick_spacing,
                tick_window_words,
                ..
            } if *tick_window_words > 0 && *tick_spacing > 0 => {
                if identity.flavor == ClmmFlavor::EkuboQ128 {
                    ekubo_indices.push(idx);
                    ekubo_pages.push(singleton::EkuboPageRequest {
                        core: *address,
                        id: identity.pool_id,
                        tick: *tick,
                        spacing: *tick_spacing,
                        radius: *tick_window_words,
                    });
                } else {
                    clmm_indices.push(idx);
                    clmm_targets.push(ClmmPageTarget {
                        tag: *tag,
                        flavor: identity.flavor,
                        address: *address,
                        uni_v4_pool_id: None,
                        infinity_pool_id: identity
                            .infinity_key
                            .is_some()
                            .then_some(identity.pool_id),
                        tick: *tick,
                        tick_spacing: *tick_spacing,
                        tick_window_words: *tick_window_words,
                    });
                }
            }
            HydratedPoolData::UniV4 {
                state_view,
                pool_id,
                tick,
                tick_spacing,
                tick_window_words,
                ..
            } if *tick_window_words > 0 && *tick_spacing > 0 => {
                clmm_indices.push(idx);
                clmm_targets.push(ClmmPageTarget {
                    tag: PoolKindTag::UniV4,
                    flavor: ClmmFlavor::UniV3Q96,
                    address: *state_view,
                    uni_v4_pool_id: Some(*pool_id),
                    infinity_pool_id: None,
                    tick: *tick,
                    tick_spacing: *tick_spacing,
                    tick_window_words: *tick_window_words,
                });
            }
            HydratedPoolData::DiscreteBin {
                address,
                flavor,
                active_id,
                pool_key_id,
                bin_step,
                bin_window,
                ..
            } if *bin_window > 0 => {
                let half = i32::from(*bin_window);
                match flavor {
                    BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin => {
                        for offset in -half..=half {
                            let Some(bid) = active_id.checked_add(offset) else {
                                continue;
                            };
                            let Ok(bid_u32) = u32::try_from(bid) else {
                                continue;
                            };
                            if bid_u32 > 0x00FF_FFFF {
                                continue;
                            }
                            if *flavor == BinFlavor::PancakeInfinityBin {
                                bin_slab.push_b256_u24(
                                    *address,
                                    singleton_ext::getBinCall::SELECTOR,
                                    *pool_key_id,
                                    bid_u32,
                                );
                            } else {
                                bin_slab.push_u24(
                                    *address,
                                    discrete_bin_ext::getBinCall::SELECTOR,
                                    bid_u32,
                                );
                            }
                            bin_meta.push(BinCallMeta {
                                hydrated_idx: idx,
                                bin_id: bid,
                                flavor: *flavor,
                            });
                        }
                    }
                    BinFlavor::MaverickV1V2 => {
                        let step = i32::from((*bin_step).max(1));
                        for offset in -half..=half {
                            let Some(delta) = offset.checked_mul(step) else {
                                continue;
                            };
                            let Some(tick_id) = active_id.checked_add(delta) else {
                                continue;
                            };
                            bin_slab.push_i32(
                                *address,
                                discrete_bin_ext::getTickCall::SELECTOR,
                                tick_id,
                            );
                            bin_meta.push(BinCallMeta {
                                hydrated_idx: idx,
                                bin_id: tick_id,
                                flavor: *flavor,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut bin_reqs = Vec::new();
    bin_slab.flush_into(&mut bin_reqs);

    let concurrency = HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY);

    let bin_fut = async {
        let mut failed_bins: BTreeMap<usize, Cow<'static, str>> = BTreeMap::new();
        let mut bins_by_idx: Vec<Vec<(i32, u128, u128)>> = Vec::new();
        if bin_reqs.is_empty() {
            return Ok::<_, IndexerError>((bins_by_idx, failed_bins));
        }
        let outputs = client
            .multicall3_pinned_concurrent(header, &bin_reqs, concurrency)
            .await?;
        if outputs.len() != bin_meta.len() {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "Multicall3 discrete-bin response count mismatch",
            )));
        }
        bins_by_idx.resize_with(hydrated.len(), Vec::new);
        for (m, res) in bin_meta.iter().zip(outputs.iter()) {
            let parsed = if res.succeeded {
                decode_bin_reserves(m.flavor, res.return_data.as_ref())
            } else {
                None
            };
            let Some((rx, ry)) = parsed else {
                if require_complete_bins {
                    failed_bins.insert(m.hydrated_idx, Cow::Borrowed("incomplete pinned bin page"));
                }
                continue;
            };
            if rx == 0 && ry == 0 {
                continue;
            }
            if let Some(bucket) = bins_by_idx.get_mut(m.hydrated_idx) {
                bucket.push((m.bin_id, rx, ry));
            }
        }
        Ok((bins_by_idx, failed_bins))
    };

    let ((native_pages, _), (clmm_outcomes, _), (bins_by_idx, failed_bins)) = tokio::try_join!(
        Box::pin(async {
            if ekubo_pages.is_empty() {
                Ok((Vec::new(), 0usize))
            } else {
                singleton::hydrate_ekubo_pages(client, header, &ekubo_pages).await
            }
        }),
        Box::pin(fetch_clmm_tick_pages_batch(client, header, &clmm_targets)),
        Box::pin(bin_fut),
    )?;

    // Deterministic apply phase across Ekubo, CLMM (TickLens + fallback), and DiscreteBin.
    let mut failed_pools: BTreeMap<usize, Cow<'static, str>> = BTreeMap::new();
    apply_clmm_page_outcomes(
        hydrated,
        ekubo_indices,
        native_pages,
        clmm_indices,
        clmm_outcomes,
        &mut failed_pools,
    );

    for (idx, mut fetched) in bins_by_idx.into_iter().enumerate() {
        if !fetched.is_empty()
            && let Some(HydratedPoolData::DiscreteBin { bins, .. }) = hydrated.get_mut(idx)
        {
            bins.append(&mut fetched);
        }
    }
    for item in hydrated.iter_mut() {
        if let HydratedPoolData::DiscreteBin { bins, .. } = item {
            bins.sort_unstable_by_key(|&(id, _, _)| id);
            bins.dedup_by_key(|(id, _, _)| *id);
        }
    }
    for (idx, reason) in failed_bins {
        failed_pools.entry(idx).or_insert(reason);
    }

    Ok(failed_pools)
}

fn apply_clmm_page_outcomes(
    hydrated: &mut [HydratedPoolData],
    ekubo_indices: Vec<usize>,
    native_pages: Vec<Option<singleton::ClmmPage>>,
    clmm_indices: Vec<usize>,
    clmm_outcomes: Vec<ClmmPageOutcome>,
    failed_pools: &mut BTreeMap<usize, Cow<'static, str>>,
) {
    for (idx, result) in ekubo_indices.into_iter().zip(native_pages) {
        if let Some((coverage, page)) = result {
            if let Some(HydratedPoolData::Clmm {
                hydrated_word_bounds,
                ticks,
                ..
            }) = hydrated.get_mut(idx)
            {
                *hydrated_word_bounds = coverage;
                *ticks = page;
            }
        } else {
            failed_pools.insert(idx, Cow::Borrowed("Ekubo native tick page read failed"));
        }
    }

    for (idx, outcome) in clmm_indices.into_iter().zip(clmm_outcomes) {
        match outcome {
            ClmmPageOutcome::Hydrated { coverage, ticks } => {
                if let Some(
                    HydratedPoolData::Clmm {
                        hydrated_word_bounds,
                        ticks: slot_ticks,
                        ..
                    }
                    | HydratedPoolData::UniV4 {
                        hydrated_word_bounds,
                        ticks: slot_ticks,
                        ..
                    },
                ) = hydrated.get_mut(idx)
                {
                    *hydrated_word_bounds = coverage;
                    *slot_ticks = ticks;
                }
            }
            ClmmPageOutcome::Failed(reason) => {
                failed_pools.insert(idx, reason);
            }
        }
    }
}

/// Resolves the orthogonal [`PoolVenueMeta`] for `seed` on `chain` using:
/// 1. Caller-supplied `venue_meta_overrides` (keyed by `fee_cap_address()` or `verification_address()`),
/// 2. Exact `hpm_protocols::amm_registry::venue_by_factory(chain, anchor)` lookup,
///
/// Unidentified seeds have no venue metadata.
#[must_use]
pub(crate) fn resolve_pool_venue_meta(
    chain: Chain,
    seed: &PoolSeed,
    overrides: Option<&BTreeMap<Address, PoolVenueMeta>>,
) -> Option<PoolVenueMeta> {
    if let Some(map) = overrides {
        if let Some(cap_addr) = seed.fee_cap_address()
            && let Some(&meta) = map.get(&cap_addr)
        {
            return Some(meta);
        }
        if let Some(&meta) = map.get(&seed.verification_address()) {
            return Some(meta);
        }
    }

    let anchor_opt = match seed {
        PoolSeed::ConvexBooster { booster, .. } => Some(*booster),
        PoolSeed::Ambient { dex, .. } => Some(*dex),
        PoolSeed::Ekubo { core, .. } => Some(*core),
        PoolSeed::UniV4 { pool_manager, .. } => Some(*pool_manager),
        PoolSeed::PancakeInfinityCl { key } | PoolSeed::PancakeInfinityBin { key, .. } => {
            Some(key.pool_manager.to_address())
        }
        PoolSeed::WooFi { address, .. }
        | PoolSeed::ProactivePmm { address, .. }
        | PoolSeed::ShiftedCp { address, .. }
        | PoolSeed::DiscreteBin { address, .. } => Some(*address),
        PoolSeed::Erc4626 { vault, .. } => Some(*vault),
        _ => None,
    };
    if let Some(anchor) = anchor_opt
        && let Some(desc) = venue_by_factory_indexed(chain, anchor)
        && desc.pool_kind == seed.kind_tag()
    {
        return Some(desc.to_pool_venue_meta());
    }

    None
}

pub(crate) const fn tick_to_word_pos(tick: i32, tick_spacing: i32) -> i32 {
    let compressed = tick.div_euclid(tick_spacing);
    compressed >> 8
}

#[expect(
    clippy::too_many_lines,
    reason = "populates all 14 PoolKindTag SoA partitions, 1:1 PoolVenueMeta, CSR hypergraph, and Roaring bitmaps atomically"
)]
fn assemble_pool_snapshot(
    header: &SnapshotHeader,
    token_metas: Vec<TokenMeta>,
    hub_tokens: &HashMap<TokenId, ()>,
    hydrated: Vec<HydratedPoolData>,
    mut venue_metas: Vec<PoolVenueMeta>,
    min_liquid_tier_e18: u128,
) -> Result<PoolSnapshot, IndexerError> {
    enum PoolTokens {
        Pair([TokenId; 2]),
        Multi(Vec<TokenId>),
    }

    let mut uni_v2 = UniV2SoA::default();
    let mut aero_v2 = AeroV2SoA::default();
    let mut uni_v3 = ClmmSoA::default();
    let mut aero_cl = ClmmSoA::default();
    let mut uni_v4 = UniV4SoA::default();
    let mut curve_ids = BTreeMap::new();
    let mut curve_pool_ids: BTreeMap<Address, u32> = BTreeMap::new();
    for (i, record) in hydrated.iter().enumerate() {
        match record {
            HydratedPoolData::CurveNg {
                address,
                tokens,
                lp_total_supply,
                ..
            } => {
                let pool_id =
                    u32::try_from(i).map_err(|_| IndexerError::Overflow("Curve pool id"))?;
                curve_ids.insert(
                    *address,
                    (pool_id, Vec::from(tokens.as_slice()), *lp_total_supply),
                );
                curve_pool_ids.insert(*address, pool_id);
            }
            HydratedPoolData::CurveCrypto { address, .. } => {
                if let Ok(pool_id) = u32::try_from(i) {
                    curve_pool_ids.insert(*address, pool_id);
                }
            }
            _ => {}
        }
    }
    let mut curve_ng = CurveNgSoA::default();
    let mut balancer = BalancerSoA::default();
    let mut pendle = PendleLogitSoA::default();
    let mut erc4626 = Erc4626EdgeSoA::default();
    let mut curve_crypto = CurveCryptoSoA::default();
    let mut gyro = GyroSoA::default();
    let mut discrete_bin = DiscreteBinSoA::default();
    let mut proactive_pmm = ProactivePmmSoA::default();
    let mut shifted_cp = ShiftedCpSoA::default();

    let mut pool_tokens_flat: Vec<TokenId> = Vec::with_capacity(hydrated.len().saturating_mul(2));
    let mut pool_token_ranges: Vec<(usize, usize)> = Vec::with_capacity(hydrated.len());
    let mut locators: Vec<PoolLocator> = Vec::with_capacity(hydrated.len());
    let mut liquid_pids: Vec<u32> = Vec::new();
    let mut hub_pids: Vec<u32> = Vec::new();

    for (idx, item) in hydrated.into_iter().enumerate() {
        let pid_u32 = u32::try_from(idx)
            .map_err(|_| IndexerError::Overflow("hydrated pool count exceeded u32::MAX"))?;
        let pid = PoolId(pid_u32);

        let (locator, pool_tokens, tvl_e18, is_active) = match item {
            HydratedPoolData::UniV2 {
                address,
                tokens,
                reserve0,
                reserve1,
                fee_bps,
                fees,
                flavor,
                curve_supported,
                gas_overhead,
                tvl_e18,
            } => {
                let row = u32::try_from(uni_v2.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("uni_v2 row overflow"))?;
                uni_v2.pool_ids.push(pid);
                uni_v2.addresses.push(AddressBytes::from(address));
                uni_v2.reserve0.push(reserve0);
                uni_v2.reserve1.push(reserve1);
                uni_v2.fee_bps.push(fee_bps);
                uni_v2.fee_ppm_01.push(fees[0]);
                uni_v2.fee_ppm_10.push(fees[1]);
                uni_v2.flavor.push(flavor);
                uni_v2.gas_overhead.push(gas_overhead);
                let active = curve_supported && eligibility::is_pair_funded(reserve0, reserve1);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::UniV2,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::AeroV2 {
                address,
                tokens,
                curve_kind,
                reserve0,
                reserve1,
                dec0_scale,
                dec1_scale,
                fee_ppm,
                fee_cap_ppm,
                tvl_e18,
            } => {
                let row = u32::try_from(aero_v2.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("aero_v2 row overflow"))?;
                aero_v2.pool_ids.push(pid);
                aero_v2.addresses.push(AddressBytes::from(address));
                aero_v2.curve_kind.push(curve_kind);
                aero_v2.reserve0.push(U256Bytes::from(reserve0));
                aero_v2.reserve1.push(U256Bytes::from(reserve1));
                aero_v2.dec0_scale.push(U256Bytes::from(dec0_scale));
                aero_v2.dec1_scale.push(U256Bytes::from(dec1_scale));
                aero_v2.fee_ppm.push(fee_ppm);
                aero_v2.fee_cap_ppm.push(fee_cap_ppm);
                let active = !reserve0.is_zero() && !reserve1.is_zero();
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::AeroV2,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::Clmm {
                tag,
                identity,
                address,
                tokens,
                sqrt_price_x96,
                tick,
                liquidity,
                fee_ppm,
                fee_cap_ppm,
                tick_spacing,
                hydrated_word_bounds,
                ticks,
                tvl_e18,
                ..
            } => {
                let table = match tag {
                    PoolKindTag::UniV3 => &mut uni_v3,
                    _ => &mut aero_cl,
                };
                let row = u32::try_from(table.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("clmm row overflow"))?;
                let range = table
                    .ticks
                    .push_page_with_gross(&ticks)
                    .ok_or(IndexerError::Overflow("clmm tick store overflow"))?;
                table.pool_ids.push(pid);
                table.addresses.push(AddressBytes::from(address));
                table.sqrt_price_x96.push(U256Bytes::from(sqrt_price_x96));
                table.tick.push(tick);
                table.liquidity.push(liquidity);
                table.fee_ppm.push(fee_ppm);
                table.fee_cap_ppm.push(fee_cap_ppm);
                table.tick_spacing.push(tick_spacing);
                table.tick_page_range.push(range);
                table.hydrated_word_bounds.push(hydrated_word_bounds);
                table.flavor.push(identity.flavor);
                table
                    .fee_otz_ppm
                    .push(identity.fee_otz_ppm.unwrap_or(fee_ppm));
                table.protocol_fee_01_ppm.push(identity.protocol_fees[0]);
                table.protocol_fee_10_ppm.push(identity.protocol_fees[1]);
                table.protocol_take.push(identity.protocol_take);
                table.ambient_liq.push(identity.ambient_liq);
                table
                    .tick_spacing_ext
                    .push(u32::try_from(tick_spacing).unwrap_or_default());
                table.pool_key_id.push(B256Bytes::from(identity.pool_id));
                table.ambient_pool_idx.push(identity.ambient_pool_idx);
                table.ambient_query.push(identity.ambient_query.into());
                table.ekubo_fee_q64.push(identity.ekubo_fee_q64);
                table
                    .ekubo_extension
                    .push(AddressBytes::from(identity.ekubo_extension));
                table.pancake_infinity_key.push(identity.infinity_key);
                let funded = (eligibility::is_clmm_funded(sqrt_price_x96, liquidity)
                    || eligibility::is_clmm_funded(sqrt_price_x96, identity.ambient_liq))
                    && identity.ekubo_extension.is_zero();
                let active = funded
                    && (identity.flavor != ClmmFlavor::EkuboQ128
                        || (identity.ekubo_fee_q64.is_some()
                            && (tick_spacing == 0 || hydrated_word_bounds.bounds().is_some())));
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: tag,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    funded,
                )
            }
            HydratedPoolData::UniV4 {
                pool_manager,
                pool_key,
                hook_policy,
                tokens,
                sqrt_price_x96,
                tick,
                liquidity,
                fee_ppm,
                fee_cap_ppm,
                protocol_fees,
                tick_spacing,
                hydrated_word_bounds,
                ticks,
                tvl_e18,
                ..
            } => {
                let row = u32::try_from(uni_v4.clmm.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("uni_v4 row overflow"))?;
                let range = uni_v4
                    .clmm
                    .ticks
                    .push_page_with_gross(&ticks)
                    .ok_or(IndexerError::Overflow("uni_v4 tick store overflow"))?;
                uni_v4.pool_keys.push(pool_key);
                uni_v4.hook_policy.push(hook_policy);
                uni_v4.clmm.pool_ids.push(pid);
                uni_v4.clmm.addresses.push(AddressBytes::from(pool_manager));
                uni_v4
                    .clmm
                    .sqrt_price_x96
                    .push(U256Bytes::from(sqrt_price_x96));
                uni_v4.clmm.tick.push(tick);
                uni_v4.clmm.liquidity.push(liquidity);
                uni_v4.clmm.fee_ppm.push(fee_ppm);
                uni_v4.clmm.fee_cap_ppm.push(fee_cap_ppm);
                uni_v4.clmm.tick_spacing.push(tick_spacing);
                uni_v4.clmm.tick_page_range.push(range);
                uni_v4.clmm.hydrated_word_bounds.push(hydrated_word_bounds);
                uni_v4.dynamic_lp_fee_ppm.push(fee_ppm);
                uni_v4.protocol_fee_01_ppm.push(protocol_fees[0]);
                uni_v4.protocol_fee_10_ppm.push(protocol_fees[1]);
                uni_v4.fee_cap_ppm.push(fee_cap_ppm);
                let active = !sqrt_price_x96.is_zero() && liquidity > 0;
                let hook_safe = hook_policy != HookPolicy::Denied;
                let flags = build_pool_flags(active, hook_safe, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::UniV4,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::CurveNg {
                address,
                tokens,
                balances,
                stored_rates,
                flavor,
                legacy,
                base_pool,
                base_virtual_price,
                lp_total_supply,
                underlying_tokens,
                a_precision,
                initial_a,
                future_a,
                initial_a_time,
                future_a_time,
                fee,
                offpeg_fee_multiplier,
                admin_fee,
                tvl_e18,
            } => {
                let row = u32::try_from(curve_ng.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("curve_ng row overflow"))?;
                let start = u32::try_from(curve_ng.balances.len())
                    .map_err(|_| IndexerError::Overflow("curve_ng coin start overflow"))?;
                let len = u32::try_from(balances.len())
                    .map_err(|_| IndexerError::Overflow("curve_ng coin len overflow"))?;
                curve_ng.pool_ids.push(pid);
                curve_ng.addresses.push(AddressBytes::from(address));
                curve_ng.coin_range.push(RangeU32 { start, len });
                let active = balances.iter().all(|b| !b.is_zero());
                for bal in balances {
                    curve_ng.balances.push(U256Bytes::from(bal));
                }
                for rate in stored_rates {
                    curve_ng.stored_rates.push(U256Bytes::from(rate));
                }
                curve_ng.initial_a.push(initial_a);
                curve_ng.future_a.push(future_a);
                curve_ng.initial_a_time.push(initial_a_time);
                curve_ng.future_a_time.push(future_a_time);
                curve_ng.fee.push(fee);
                curve_ng.offpeg_fee_multiplier.push(offpeg_fee_multiplier);
                curve_ng.admin_fee.push(admin_fee);
                curve_ng.flavor.push(flavor);
                curve_ng.a_precision.push(a_precision);
                curve_ng.base_virtual_price.push(base_virtual_price.into());
                curve_ng.lp_total_supply.push(lp_total_supply.into());
                let linked = curve_ids.get(&base_pool);
                curve_ng
                    .base_pool_id
                    .push(linked.map_or(NO_LINKED_POOL, |(id, ..)| *id));
                let underlying = underlying_tokens.filter(|underlying| {
                    linked.is_some_and(|(_, base_tokens, supply)| {
                        !supply.is_zero() && underlying.get(1..) == Some(base_tokens.as_slice())
                    })
                });
                if underlying.is_none()
                    && let Some(meta) = venue_metas.get_mut(idx)
                    && meta.wire_abi == SwapWireAbi::CurveUnderlying
                {
                    meta.wire_abi = if legacy {
                        SwapWireAbi::CurveV1Int128
                    } else {
                        SwapWireAbi::CurveNgReceiver
                    };
                    let gas = gas_profile_for_wire_abi(meta.wire_abi);
                    meta.base_gas_units = gas.base_gas_units;
                    meta.per_step_gas_units = gas.per_step_gas_units;
                }
                let tokens = underlying.unwrap_or(tokens);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::CurveNg,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Multi(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::Balancer {
                address,
                tokens,
                balances,
                weights_wad,
                scaling_factors,
                swap_fee_wad,
                amplification,
                amp_precision,
                flavor,
                vault_version,
                v2_pool_id,
                virtual_balance_0,
                virtual_balance_1,
                max_surge_fee_wad,
                surge_threshold_wad,
                tvl_e18,
            } => {
                let row = u32::try_from(balancer.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("balancer row overflow"))?;
                let start = u32::try_from(balancer.balances.len())
                    .map_err(|_| IndexerError::Overflow("balancer start overflow"))?;
                let len = u32::try_from(balances.len())
                    .map_err(|_| IndexerError::Overflow("balancer len overflow"))?;
                balancer.pool_ids.push(pid);
                balancer.addresses.push(AddressBytes::from(address));
                balancer.token_range.push(RangeU32 { start, len });
                let active = balances.iter().all(|b| !b.is_zero());
                for bal in balances {
                    balancer.balances.push(U256Bytes::from(bal));
                }
                for w in weights_wad {
                    balancer.weights_wad.push(U256Bytes::from(w));
                }
                for sf in scaling_factors {
                    balancer.scaling_factors.push(U256Bytes::from(sf));
                }
                balancer.swap_fee_wad.push(swap_fee_wad);
                balancer.amplification.push(amplification);
                balancer.flavor.push(flavor);
                balancer.vault_version.push(vault_version);
                balancer.v2_pool_id.push(B256Bytes::from(v2_pool_id));
                balancer.amp_precision.push(amp_precision);
                balancer
                    .virtual_balance_0
                    .push(U256Bytes::from(virtual_balance_0));
                balancer
                    .virtual_balance_1
                    .push(U256Bytes::from(virtual_balance_1));
                balancer.max_surge_fee_wad.push(max_surge_fee_wad);
                balancer.surge_threshold_wad.push(surge_threshold_wad);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::Balancer,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Multi(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::Pendle {
                market,
                tokens,
                total_pt,
                total_sy,
                total_lp,
                expiry,
                scalar_root,
                initial_anchor,
                ln_fee_rate_root,
                reserve_fee_percent,
                last_ln_implied_rate,
                py_index_stored,
                tvl_e18,
            } => {
                let row = u32::try_from(pendle.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("pendle row overflow"))?;
                pendle.pool_ids.push(pid);
                pendle.addresses.push(AddressBytes::from(market));
                pendle.total_pt.push(total_pt);
                pendle.total_sy.push(total_sy);
                pendle.total_lp.push(total_lp);
                pendle.expiry.push(expiry);
                pendle.scalar_root.push(scalar_root);
                pendle.initial_anchor.push(initial_anchor);
                pendle.ln_fee_rate_root.push(ln_fee_rate_root);
                pendle.reserve_fee_percent.push(reserve_fee_percent);
                pendle.last_ln_implied_rate.push(last_ln_implied_rate);
                pendle
                    .py_index_stored
                    .push(U256Bytes::from(py_index_stored));
                pendle.py_index_last_updated.push(header.timestamp);
                let active = eligibility::is_pendle_funded(total_pt, total_sy, total_lp);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::Pendle,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::Erc4626 {
                vault,
                asset_token,
                share_token,
                total_assets,
                total_supply,
                max_deposit,
                max_redeem,
                entry_fee_bps,
                exit_fee_bps,
                pause_state,
                mode,
                booster_pid,
                underlying_curve_pool,
                tvl_e18,
            } => {
                let row = u32::try_from(erc4626.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("erc4626 row overflow"))?;
                erc4626.pool_ids.push(pid);
                erc4626.vault_addresses.push(AddressBytes::from(vault));
                erc4626.asset_token.push(asset_token);
                erc4626.share_token.push(share_token);
                erc4626.total_assets.push(U256Bytes::from(total_assets));
                erc4626.total_supply.push(U256Bytes::from(total_supply));
                erc4626.max_deposit.push(U256Bytes::from(max_deposit));
                erc4626.max_redeem.push(U256Bytes::from(max_redeem));
                erc4626.entry_fee_bps.push(entry_fee_bps);
                erc4626.exit_fee_bps.push(exit_fee_bps);
                erc4626.pause_state.push(pause_state);
                erc4626.mode.push(mode);
                erc4626.booster_pid.push(booster_pid);
                erc4626.linked_pool_id.push(
                    curve_pool_ids
                        .get(&underlying_curve_pool)
                        .copied()
                        .unwrap_or(NO_LINKED_POOL),
                );
                let paused = pause_state == VaultPauseState::FullyPaused;
                let active = !paused && !total_assets.is_zero() && !total_supply.is_zero();
                let flags = build_pool_flags(active, true, paused);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::Erc4626,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair([asset_token, share_token]),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::CurveCrypto {
                address,
                tokens,
                balances,
                price_scale,
                receiver: _,
                precisions,
                a,
                gamma,
                d,
                mid_fee,
                out_fee,
                fee_gamma,
                admin_fee,
                future_a_gamma_time,
                tvl_e18,
            } => {
                let row = u32::try_from(curve_crypto.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("curve_crypto row overflow"))?;
                let start = u32::try_from(curve_crypto.balances.len())
                    .map_err(|_| IndexerError::Overflow("curve_crypto start overflow"))?;
                let len = u32::try_from(balances.len())
                    .map_err(|_| IndexerError::Overflow("curve_crypto len overflow"))?;
                let count_u8 = u8::try_from(balances.len())
                    .map_err(|_| IndexerError::Overflow("curve_crypto token_count overflow"))?;
                let active = balances.iter().all(|b| !b.is_zero());
                curve_crypto.pool_ids.push(pid);
                curve_crypto.addresses.push(AddressBytes::from(address));
                curve_crypto.token_count.push(count_u8);
                curve_crypto.coin_range.push(RangeU32 { start, len });
                for bal in balances {
                    curve_crypto.balances.push(U256Bytes::from(bal));
                }
                for ps in price_scale {
                    curve_crypto.price_scale.push(U256Bytes::from(ps));
                }
                for prec in precisions {
                    curve_crypto.precisions.push(U256Bytes::from(prec));
                }
                curve_crypto.a.push(U256Bytes::from(a));
                curve_crypto.gamma.push(U256Bytes::from(gamma));
                curve_crypto.d.push(U256Bytes::from(d));
                curve_crypto.mid_fee.push(mid_fee);
                curve_crypto.out_fee.push(out_fee);
                curve_crypto.fee_gamma.push(U256Bytes::from(fee_gamma));
                curve_crypto.admin_fee.push(admin_fee);
                curve_crypto.future_a_gamma_time.push(future_a_gamma_time);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::CurveCrypto,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Multi(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::GyroElliptic {
                address,
                flavor,
                tokens,
                balances,
                scaling_factors,
                swap_fee_wad,
                vault_version,
                v2_pool_id,
                c,
                s,
                alpha,
                beta,
                lambda,
                tau_alpha_x,
                tau_alpha_y,
                tau_beta_x,
                tau_beta_y,
                u,
                v,
                w,
                z,
                d_sq,
                tvl_e18,
            } => {
                let row = u32::try_from(gyro.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("gyro row overflow"))?;
                let start = u32::try_from(gyro.balances.len())
                    .map_err(|_| IndexerError::Overflow("gyro start overflow"))?;
                let len = u32::try_from(balances.len())
                    .map_err(|_| IndexerError::Overflow("gyro len overflow"))?;
                let active = balances.iter().all(|b| !b.is_zero());
                gyro.pool_ids.push(pid);
                gyro.addresses.push(AddressBytes::from(address));
                gyro.flavor.push(flavor);
                gyro.token_range.push(RangeU32 { start, len });
                for bal in balances {
                    gyro.balances.push(U256Bytes::from(bal));
                }
                for sf in scaling_factors {
                    gyro.scaling_factors.push(U256Bytes::from(sf));
                }
                gyro.swap_fee_wad.push(swap_fee_wad);
                gyro.vault_version.push(vault_version);
                gyro.v2_pool_id.push(B256Bytes::from(v2_pool_id));
                gyro.c.push(I256Bytes::from(c));
                gyro.s.push(I256Bytes::from(s));
                gyro.alpha.push(I256Bytes::from(alpha));
                gyro.beta.push(I256Bytes::from(beta));
                gyro.lambda.push(I256Bytes::from(lambda));
                gyro.tau_alpha_x.push(I256Bytes::from(tau_alpha_x));
                gyro.tau_alpha_y.push(I256Bytes::from(tau_alpha_y));
                gyro.tau_beta_x.push(I256Bytes::from(tau_beta_x));
                gyro.tau_beta_y.push(I256Bytes::from(tau_beta_y));
                gyro.u.push(I256Bytes::from(u));
                gyro.v.push(I256Bytes::from(v));
                gyro.w.push(I256Bytes::from(w));
                gyro.z.push(I256Bytes::from(z));
                gyro.d_sq.push(I256Bytes::from(d_sq));
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::GyroElliptic,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Multi(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::DiscreteBin {
                address,
                pool_key_id,
                pancake_infinity_key,
                flavor,
                tokens,
                active_id,
                bin_step,
                base_factor,
                var_fee_ctl,
                vol_accum,
                id_reference,
                volatility_reference,
                max_volatility_accumulator,
                filter_period,
                decay_period,
                reduction_factor,
                time_of_last_update,
                fee_a_in_ppm,
                fee_b_in_ppm,
                protocol_fees,
                protocol_share_bps,
                bins,
                tvl_e18,
                ..
            } => {
                let row = u32::try_from(discrete_bin.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("discrete_bin row overflow"))?;
                let range = discrete_bin
                    .bins
                    .push_page(&bins)
                    .ok_or(IndexerError::Overflow("discrete_bin page store overflow"))?;
                discrete_bin.pool_ids.push(pid);
                discrete_bin.addresses.push(AddressBytes::from(address));
                discrete_bin.pool_key_id.push(B256Bytes::from(pool_key_id));
                discrete_bin.flavor.push(flavor);
                discrete_bin.pancake_infinity_key.push(pancake_infinity_key);
                discrete_bin.active_id.push(active_id);
                discrete_bin.bin_step.push(bin_step);
                discrete_bin.base_factor.push(base_factor);
                discrete_bin.var_fee_ctl.push(var_fee_ctl);
                discrete_bin.vol_accum.push(vol_accum);
                discrete_bin.id_reference.push(id_reference);
                discrete_bin.volatility_reference.push(volatility_reference);
                discrete_bin
                    .max_volatility_accumulator
                    .push(max_volatility_accumulator);
                discrete_bin.filter_period.push(filter_period);
                discrete_bin.decay_period.push(decay_period);
                discrete_bin.reduction_factor.push(reduction_factor);
                discrete_bin.time_of_last_update.push(time_of_last_update);
                discrete_bin.fee_a_in_ppm.push(fee_a_in_ppm);
                discrete_bin.fee_b_in_ppm.push(fee_b_in_ppm);
                discrete_bin.protocol_fee_01_ppm.push(protocol_fees[0]);
                discrete_bin.protocol_fee_10_ppm.push(protocol_fees[1]);
                discrete_bin.protocol_share_bps.push(protocol_share_bps);
                discrete_bin.bin_page_range.push(range);
                let active = active_id != 0 || !bins.is_empty();
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::DiscreteBin,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::ProactivePmm {
                address,
                flavor,
                tokens,
                reserve0,
                reserve1,
                guide_price_e18,
                k_e18,
                b0,
                q0,
                r_state,
                lp_fee_e18,
                mt_fee_e18,
                spread_e18,
                coeff_e18,
                max_gamma_e18,
                oracle_decimals,
                fee_rate_e5,
                max_notional_swap,
                woofi_second_base,
                tvl_e18,
            } => {
                let row = u32::try_from(proactive_pmm.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("proactive_pmm row overflow"))?;
                let active =
                    !reserve0.is_zero() && !reserve1.is_zero() && !guide_price_e18.is_zero();
                proactive_pmm.pool_ids.push(pid);
                proactive_pmm.addresses.push(AddressBytes::from(address));
                proactive_pmm.flavor.push(flavor);
                proactive_pmm.reserve0.push(U256Bytes::from(reserve0));
                proactive_pmm.reserve1.push(U256Bytes::from(reserve1));
                proactive_pmm
                    .guide_price_e18
                    .push(U256Bytes::from(guide_price_e18));
                proactive_pmm.k_e18.push(U256Bytes::from(k_e18));
                proactive_pmm.b0.push(U256Bytes::from(b0));
                proactive_pmm.q0.push(U256Bytes::from(q0));
                proactive_pmm.r_state.push(r_state);
                proactive_pmm.lp_fee_e18.push(lp_fee_e18);
                proactive_pmm.mt_fee_e18.push(mt_fee_e18);
                proactive_pmm.spread_e18.push(spread_e18);
                proactive_pmm.coeff_e18.push(coeff_e18);
                proactive_pmm.max_gamma_e18.push(max_gamma_e18);
                proactive_pmm.oracle_decimals.push(oracle_decimals);
                proactive_pmm.fee_rate_e5.push(fee_rate_e5);
                proactive_pmm.max_notional_swap.push(max_notional_swap);
                proactive_pmm.woofi_second_base.push(woofi_second_base);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::ProactivePmm,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Multi(tokens),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::ShiftedCp {
                address,
                flavor,
                tokens,
                real_r0,
                real_r1,
                virtual_r0,
                virtual_r1,
                fee_ppm_01,
                fee_ppm_10,
                strategy_id,
                max_out_0,
                max_out_1,
                carbon_orders,
                fluid_curves,
                smardex_fictitious,
                tvl_e18,
            } => {
                let row = u32::try_from(shifted_cp.pool_ids.len())
                    .map_err(|_| IndexerError::Overflow("shifted_cp row overflow"))?;
                let active =
                    shifted_cp_is_liquid(real_r0, real_r1, carbon_orders, fluid_curves.as_ref());
                shifted_cp.pool_ids.push(pid);
                shifted_cp.addresses.push(AddressBytes::from(address));
                shifted_cp.flavor.push(flavor);
                shifted_cp.real_r0.push(U256Bytes::from(real_r0));
                shifted_cp.real_r1.push(U256Bytes::from(real_r1));
                shifted_cp.virtual_r0.push(U256Bytes::from(virtual_r0));
                shifted_cp.virtual_r1.push(U256Bytes::from(virtual_r1));
                shifted_cp.fee_ppm_01.push(fee_ppm_01);
                shifted_cp.fee_ppm_10.push(fee_ppm_10);
                shifted_cp.strategy_id.push(strategy_id.as_limbs()[0]);
                shifted_cp
                    .carbon_strategy_id
                    .push(U256Bytes::from(strategy_id));
                shifted_cp.max_out_0.push(U256Bytes::from(max_out_0));
                shifted_cp.max_out_1.push(U256Bytes::from(max_out_1));
                shifted_cp.carbon_orders.push(carbon_orders);
                shifted_cp.fluid_curves.push(fluid_curves);
                shifted_cp.smardex_fictitious.push(smardex_fictitious);
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::ShiftedCp,
                        flags,
                        row_index: row,
                    },
                    PoolTokens::Pair(tokens),
                    tvl_e18,
                    active,
                )
            }
        };

        if is_active && tvl_e18 >= min_liquid_tier_e18 {
            liquid_pids.push(pid_u32);
        }
        let tok_start = pool_tokens_flat.len();
        match pool_tokens {
            PoolTokens::Pair(pair) => pool_tokens_flat.extend_from_slice(&pair),
            PoolTokens::Multi(vec) => pool_tokens_flat.extend(vec),
        }
        let tok_end = pool_tokens_flat.len();
        if pool_tokens_flat
            .get(tok_start..tok_end)
            .is_some_and(|toks| toks.iter().any(|t| hub_tokens.contains_key(t)))
        {
            hub_pids.push(pid_u32);
        }
        pool_token_ranges.push((tok_start, tok_end));
        locators.push(locator);
    }

    let num_tokens = u32::try_from(token_metas.len())
        .map_err(|_| IndexerError::Overflow("token count exceeded u32::MAX"))?;
    let pool_token_slices: Vec<&[TokenId]> = pool_token_ranges
        .iter()
        .map(|&(start, end)| pool_tokens_flat.get(start..end).unwrap_or_default())
        .collect();
    let csr = PoolGraphCsr::build(num_tokens, &pool_token_slices, locators)?;

    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    for pid in liquid_pids {
        bitmaps.liquid_tier_pools.insert(pid);
    }
    for pid in hub_pids {
        bitmaps.touching_hubs.insert(pid);
    }

    let snap_hdr = PoolSnapshotHeader::from_block_ref(header.to_block_ref());
    let mut snapshot = PoolSnapshot::new(snap_hdr, token_metas, csr, bitmaps);
    snapshot.set_venue_meta(venue_metas)?;
    snapshot.uni_v2 = uni_v2;
    snapshot.aero_v2 = aero_v2;
    snapshot.uni_v3 = uni_v3;
    snapshot.aero_cl = aero_cl;
    snapshot.uni_v4 = uni_v4;
    snapshot.curve_ng = curve_ng;
    snapshot.balancer = balancer;
    snapshot.pendle = pendle;
    snapshot.erc4626 = erc4626;
    snapshot.curve_crypto = curve_crypto;
    snapshot.gyro = gyro;
    snapshot.discrete_bin = discrete_bin;
    snapshot.proactive_pmm = proactive_pmm;
    snapshot.shifted_cp = shifted_cp;
    snapshot.validate_invariants()?;
    Ok(snapshot)
}

/// Canonical address and singleton key of a pool, independent of snapshot row order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalPoolCacheKey {
    /// Pool contract or singleton manager address.
    pub pool_address: Address,
    /// On-chain pool key hash, or zero for a standalone pool contract.
    pub pool_key_id: B256,
}

/// Page shape required by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PageCoverageKey {
    /// The partition and its page encoding.
    pub kind: PoolKindTag,
    /// Requested half-width in bitmap words or bins.
    pub window_radius: u16,
}

type LazyPageKey = (Chain, u64, B256, CanonicalPoolCacheKey, PageCoverageKey);

/// Cached Tier-2 page at a canonical block and coverage.
#[derive(Debug)]
enum CachedPoolPage {
    Clmm {
        coverage: TickWordCoverage,
        ticks: Vec<(i32, i128, u128)>,
    },
    DiscreteBin {
        bins: Vec<(i32, u128, u128)>,
    },
}

/// Block-hash-pinned Tier-2 lazy page cache for candidate CLMM ticks
/// and `DiscreteBin` active bin pages (`±32` bins).
///
/// Automatically evicts entries belonging to any superseded `block_hash` on chain head advance or
/// L1/L2 reorg so stale pages can never leak across blocks.
#[derive(Debug, Default)]
pub struct LazyPageCache {
    pages: scc::HashMap<LazyPageKey, CachedPoolPage>,
    chains: Mutex<BTreeMap<Chain, ChainPageEpoch>>,
}

/// Maximum reorged `(expected, observed)` block-hash tombstones retained per chain in
/// [`LazyPageCache`] so already-detected reorgs immediately reject resident snapshots fail-closed.
const MAX_REORGED_BLOCK_TOMBSTONES: usize = 64;

#[derive(Debug, Default)]
struct ChainPageEpoch {
    block: Option<(u64, B256)>,
    generation: u64,
    reorged_blocks: VecDeque<(B256, B256)>,
}

struct PageCacheWrite<'a> {
    cache: &'a LazyPageCache,
    generation: Option<u64>,
}

impl PageCacheWrite<'_> {
    fn insert(&self, key: LazyPageKey, page: CachedPoolPage) {
        // Hold the same lock as eviction across the generation check and insert.
        let chains = self.cache.chains.lock();
        if let Some(state) = chains.get(&key.0)
            && self.generation == Some(state.generation)
            && state.block == Some((key.1, key.2))
        {
            let _ = self.cache.pages.upsert_sync(key, page);
        }
    }
}

impl LazyPageCache {
    /// Creates an empty block-hash-pinned [`LazyPageCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of cached pool pages across all chains.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pages.len()
    }

    /// Returns `true` iff the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// Evicts all cached pages for `(chain, block_hash)` (e.g. upon reorg rollback).
    pub fn invalidate_block(&self, chain: Chain, block_hash: B256) {
        let mut chains = self.chains.lock();
        let state = chains.entry(chain).or_default();
        if state.block.is_some_and(|(_, hash)| hash == block_hash) {
            state.block = None;
        }
        state.generation = state.generation.wrapping_add(1);
        self.pages
            .retain_sync(|&(c, _, bh, _, _), _| !(c == chain && bh == block_hash));
    }

    /// Evicts all cached pages for `(chain, expected)` and records a bounded reorg tombstone so
    /// subsequent calls referencing the orphaned block fail closed immediately even when pages
    /// are already resident in a caller's [`PoolSnapshot`].
    fn record_reorg(&self, chain: Chain, expected: B256, observed: B256) {
        let mut chains = self.chains.lock();
        let state = chains.entry(chain).or_default();
        if state.block.is_some_and(|(_, hash)| hash == expected) {
            state.block = None;
        }
        state.generation = state.generation.wrapping_add(1);
        self.pages
            .retain_sync(|&(c, _, bh, _, _), _| !(c == chain && bh == expected));
        if !state
            .reorged_blocks
            .iter()
            .any(|&(orphaned, _)| orphaned == expected)
        {
            if state.reorged_blocks.len() >= MAX_REORGED_BLOCK_TOMBSTONES {
                let _ = state.reorged_blocks.pop_front();
            }
            state.reorged_blocks.push_back((expected, observed));
        }
    }

    /// Returns the observed canonical hash if `(chain, block_hash)` was previously tombstoned as
    /// reorged out of the canonical chain.
    fn reorg_observed(&self, chain: Chain, block_hash: B256) -> Option<B256> {
        self.chains.lock().get(&chain).and_then(|state| {
            state
                .reorged_blocks
                .iter()
                .find_map(|&(orphaned, observed)| (orphaned == block_hash).then_some(observed))
        })
    }

    /// Evicts all cached pages on `chain` whose pinned `block_hash != current_block_hash`.
    pub fn evict_other_blocks(&self, chain: Chain, current_block_hash: B256) {
        let mut chains = self.chains.lock();
        let state = chains.entry(chain).or_default();
        state.generation = state.generation.wrapping_add(1);
        if state
            .block
            .is_some_and(|(_, hash)| hash != current_block_hash)
        {
            state.block = None;
        }
        self.pages
            .retain_sync(|&(c, _, bh, _, _), _| c != chain || bh == current_block_hash);
    }

    /// Clears all cached pages on `chain`.
    pub fn clear_chain(&self, chain: Chain) {
        let mut chains = self.chains.lock();
        let state = chains.entry(chain).or_default();
        state.generation = state.generation.wrapping_add(1);
        state.block = None;
        state.reorged_blocks.clear();
        self.pages.retain_sync(|&(c, _, _, _, _), _| c != chain);
    }

    /// Advances the cached head after a live canonicality check succeeds on the snapshot-resident
    /// warm path so stale pages from an older or same-height reorged block are evicted immediately.
    fn confirm_canonical_head(&self, header: &SnapshotHeader) {
        let mut chains = self.chains.lock();
        let state = chains.entry(header.chain).or_default();
        let requested = (header.block_number, header.block_hash);
        if state.block == Some(requested)
            || state.block.is_some_and(|(number, _)| number > requested.0)
            || state
                .reorged_blocks
                .iter()
                .any(|&(orphaned, _)| orphaned == requested.1)
        {
            return;
        }
        state.block = Some(requested);
        state.generation = state.generation.wrapping_add(1);
        self.pages.retain_sync(|&(chain, num, hash, _, _), _| {
            chain != header.chain || (num, hash) == requested
        });
    }

    fn generation(&self, chain: Chain) -> u64 {
        self.chains
            .lock()
            .get(&chain)
            .map_or(0, |state| state.generation)
    }

    fn begin_pages(&self, header: &SnapshotHeader, checked_generation: u64) -> PageCacheWrite<'_> {
        let mut chains = self.chains.lock();
        let state = chains.entry(header.chain).or_default();
        let requested = (header.block_number, header.block_hash);
        let generation = if state.generation != checked_generation
            || state.block.is_some_and(|(number, _)| number > requested.0)
            || state
                .reorged_blocks
                .iter()
                .any(|&(orphaned, _)| orphaned == requested.1)
        {
            // A superseded check or historical read may hydrate without moving the cache head.
            None
        } else {
            if state.block != Some(requested) {
                state.block = Some(requested);
                state.generation = state.generation.wrapping_add(1);
                self.pages.retain_sync(|&(chain, num, hash, _, _), _| {
                    chain != header.chain || (num, hash) == requested
                });
            }
            Some(state.generation)
        };
        PageCacheWrite {
            cache: self,
            generation,
        }
    }
}

/// Telemetry returned by [`hydrate_candidate_pages`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LazyPageHydrationReport {
    /// Candidate pools satisfied from [`LazyPageCache`] after the canonicality check.
    pub cache_hits: usize,
    /// Candidate CLMM pools (`UniV3`/`AeroCl`/`UniV4`) freshly hydrated via RPC.
    pub hydrated_clmm_pools: usize,
    /// Candidate `DiscreteBin` pools freshly hydrated via RPC.
    pub hydrated_bin_pools: usize,
    /// Number of `Multicall3` passes executed (`0` when every candidate hit cache).
    pub rpc_multicalls: usize,
}

struct PendingClmm {
    pid: PoolId,
    key: LazyPageKey,
    tag: PoolKindTag,
    flavor: ClmmFlavor,
    row: usize,
    address: Address,
    uni_v4_pool_id: Option<B256>,
    infinity_pool_id: Option<B256>,
    tick: i32,
    tick_spacing: i32,
}
struct PendingBin {
    pid: PoolId,
    key: LazyPageKey,
    row: usize,
    address: Address,
    flavor: BinFlavor,
    active_id: i32,
    bin_step: u16,
}

enum CachedCandidateHit {
    Clmm {
        pid: PoolId,
        tag: PoolKindTag,
        row: usize,
        coverage: TickWordCoverage,
        ticks: Vec<(i32, i128, u128)>,
    },
    Bin {
        pid: PoolId,
        row: usize,
        bins: Vec<(i32, u128, u128)>,
    },
}

enum BinCacheLookup {
    AlreadyInSnapshot,
    CacheHit(Vec<(i32, u128, u128)>),
    Miss,
}

/// Tier-2 subgraph-scoped lazy page hydration for candidate CLMM & `DiscreteBin` pools.
///
/// Hydrates CLMM `tickBitmap` + initialized `ticks` (`UniV3`/`AeroCl`/`UniV4`) and active
/// `DiscreteBin` pages (`±bin_window` bins around `active_id`) ONLY for `candidate_pool_ids`
/// surviving Stage-1 screening. Pages are cached in `cache` pinned strictly to
/// `(header.chain, header.block_hash, canonical pool identity, coverage)`, automatically evicting
/// entries from superseded blocks on chain advance or reorg.
///
/// Fast paths & concurrency:
/// - **Bounded reorg tombstone:** Rejects any block already proven reorged by an earlier request
///   immediately fail-closed with [`hpm_rpc::RpcError::ReorgDetected`], even if pages are already
///   resident in `snapshot`.
/// - **Snapshot-resident warm path:** When every candidate pool is already hydrated in `snapshot`
///   at `header` (zero `LazyPageCache` splices and zero `Multicall3` fetches needed), still
///   verifies live canonicality fail-closed (evicting and tombstoning `cache` on reorg), avoids
///   all `Multicall3` RPCs, and validates touched rows incrementally in O(k).
/// - **`LazyPageCache` hit:** Verifies canonicality fail-closed before splicing cross-block cached
///   pages (evicting and tombstoning `cache` on reorg), then validates mutated pools incrementally.
/// - **Cold miss:** Overlaps `verify_header_canonical` with parallel `Ekubo || CLMM || DiscreteBin`
///   read-only `Multicall3` probes via `tokio::try_join!` (`6 -> 2` RTTs), discarding all fetched
///   results fail-closed if the canonicality check fails.
///
/// # Errors
///
/// Returns [`IndexerError`] on header/snapshot mismatch, RPC transport failure, or invariant check
/// failure.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates fail-closed canonicality and reorg-tombstone checks, zero-Multicall3 resident warm path, parallel cold waterfall, deterministic splicing, and O(mutated) incremental invariant validation"
)]
pub async fn hydrate_candidate_pages(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &mut PoolSnapshot,
    candidate_pool_ids: &[PoolId],
    cache: &LazyPageCache,
    tick_window_words: u16,
    bin_window: u16,
) -> Result<LazyPageHydrationReport, IndexerError> {
    if snapshot.header.chain_id != header.chain.chain_id().0
        || snapshot.header.block_number != header.block_number
        || snapshot.header.block_hash != B256Bytes::from(header.block_hash)
        || snapshot.header.parent_hash != B256Bytes::from(header.parent_hash)
        || snapshot.header.state_root != B256Bytes::from(header.state_root)
        || snapshot.header.timestamp != header.timestamp
    {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "hydrate_candidate_pages snapshot header does not match pinned SnapshotHeader",
        )));
    }

    if let Some(observed) = cache.reorg_observed(header.chain, header.block_hash) {
        return Err(hpm_rpc::RpcError::ReorgDetected {
            chain: header.chain,
            expected: header.block_hash,
            observed,
        }
        .into());
    }

    let mut seen = BTreeSet::new();
    let mut existing_pids: Vec<PoolId> = Vec::new();
    let mut existing_rows: Vec<(PoolKindTag, usize)> = Vec::new();
    let mut cached_hits: Vec<CachedCandidateHit> = Vec::new();
    let mut pending_clmm: Vec<PendingClmm> = Vec::new();
    let mut pending_ekubo: Vec<(PoolId, LazyPageKey, usize, singleton::EkuboPageRequest)> =
        Vec::new();
    let mut pending_bin: Vec<PendingBin> = Vec::new();

    // 1. Pre-classify candidates without mutating `snapshot` or issuing any RPC.
    for &pid in candidate_pool_ids {
        if !seen.insert(pid) {
            continue;
        }
        let Ok(pid_idx) = usize::try_from(pid.0) else {
            continue;
        };
        let Some(&loc) = snapshot.csr.pool_locator.get(pid_idx) else {
            continue;
        };
        let Ok(row) = usize::try_from(loc.row_index) else {
            continue;
        };

        let Some(identity) = canonical_page_pool(snapshot, loc.protocol_tag, row) else {
            continue;
        };
        let cache_key = (
            header.chain,
            header.block_number,
            header.block_hash,
            identity,
            PageCoverageKey {
                kind: loc.protocol_tag,
                window_radius: if loc.protocol_tag == PoolKindTag::DiscreteBin {
                    bin_window
                } else {
                    tick_window_words
                },
            },
        );
        match loc.protocol_tag {
            PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4 => {
                if tick_window_words == 0 {
                    continue;
                }
                let table = match loc.protocol_tag {
                    PoolKindTag::UniV3 => &snapshot.uni_v3,
                    PoolKindTag::AeroCl => &snapshot.aero_cl,
                    _ => &snapshot.uni_v4.clmm,
                };
                let ekubo = table.flavor_at(row) == Some(ClmmFlavor::EkuboQ128);
                if table.flavor_at(row) == Some(ClmmFlavor::AmbientL)
                    || (ekubo && !snapshot.needs_route_pages(pid))
                {
                    existing_pids.push(pid);
                    existing_rows.push((loc.protocol_tag, row));
                    continue;
                }
                if let Some(&TickWordCoverage::InclusiveWords(min_word, max_word)) =
                    table.hydrated_word_bounds.get(row)
                    && min_word > max_word
                {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{:?} hydrated_word_bounds invalid: min_word {min_word} > max_word {max_word}",
                        loc.protocol_tag
                    ))
                    .into());
                }
                let already_hydrated = table
                    .hydrated_word_bounds
                    .get(row)
                    .and_then(|coverage| coverage.bounds())
                    .zip(table.tick.get(row).zip(table.tick_spacing.get(row)))
                    .is_some_and(|((first, last), (&tick, &spacing))| {
                        if spacing <= 0 {
                            return false;
                        }
                        let word = tick_to_word_pos(tick, spacing);
                        let window = i32::from(tick_window_words);
                        first <= word.saturating_sub(window) && last >= word.saturating_add(window)
                    });
                if already_hydrated {
                    existing_pids.push(pid);
                    existing_rows.push((loc.protocol_tag, row));
                    continue;
                }
                let hit = cache.pages.read_sync(&cache_key, |_, v| match v {
                    CachedPoolPage::Clmm { coverage, ticks } => {
                        Some((*coverage, ticks.as_slice().to_vec()))
                    }
                    CachedPoolPage::DiscreteBin { .. } => None,
                });
                if let Some(Some((coverage, ticks))) = hit {
                    cached_hits.push(CachedCandidateHit::Clmm {
                        pid,
                        tag: loc.protocol_tag,
                        row,
                        coverage,
                        ticks,
                    });
                    continue;
                }
                match loc.protocol_tag {
                    PoolKindTag::UniV3 => {
                        if let (Some(&addr), Some(&tick), Some(&ts)) = (
                            snapshot.uni_v3.addresses.get(row),
                            snapshot.uni_v3.tick.get(row),
                            snapshot.uni_v3.tick_spacing.get(row),
                        ) && ts > 0
                        {
                            if ekubo {
                                pending_ekubo.push((
                                    pid,
                                    cache_key,
                                    row,
                                    singleton::EkuboPageRequest {
                                        core: addr.to_address(),
                                        id: identity.pool_key_id,
                                        tick,
                                        spacing: ts,
                                        radius: tick_window_words,
                                    },
                                ));
                                continue;
                            }
                            pending_clmm.push(PendingClmm {
                                pid,
                                key: cache_key,
                                tag: PoolKindTag::UniV3,
                                flavor: table.flavor_at(row).unwrap_or_default(),
                                row,
                                address: addr.to_address(),
                                uni_v4_pool_id: None,
                                infinity_pool_id: table
                                    .pancake_infinity_key
                                    .get(row)
                                    .and_then(Option::as_ref)
                                    .map(|_| identity.pool_key_id),
                                tick,
                                tick_spacing: ts,
                            });
                        }
                    }
                    PoolKindTag::AeroCl => {
                        if let (Some(&addr), Some(&tick), Some(&ts)) = (
                            snapshot.aero_cl.addresses.get(row),
                            snapshot.aero_cl.tick.get(row),
                            snapshot.aero_cl.tick_spacing.get(row),
                        ) && ts > 0
                        {
                            pending_clmm.push(PendingClmm {
                                pid,
                                key: cache_key,
                                tag: PoolKindTag::AeroCl,
                                flavor: ClmmFlavor::UniV3Q96,
                                row,
                                address: addr.to_address(),
                                uni_v4_pool_id: None,
                                infinity_pool_id: None,
                                tick,
                                tick_spacing: ts,
                            });
                        }
                    }
                    PoolKindTag::UniV4 => {
                        if let (Some(&key), Some(&tick), Some(&ts)) = (
                            snapshot.uni_v4.pool_keys.get(row),
                            snapshot.uni_v4.clmm.tick.get(row),
                            snapshot.uni_v4.clmm.tick_spacing.get(row),
                        ) && ts > 0
                            && let Ok(v4_pid) = compute_univ4_pool_id(&key)
                            && let Some(sv) = venues_for_pool_kind(header.chain, PoolKindTag::UniV4)
                                .filter(|venue| venue.factory_or_vault == identity.pool_address)
                                .find_map(|v| v.lens_or_quoter)
                        {
                            pending_clmm.push(PendingClmm {
                                pid,
                                key: cache_key,
                                tag: PoolKindTag::UniV4,
                                flavor: ClmmFlavor::UniV3Q96,
                                row,
                                address: sv,
                                uni_v4_pool_id: Some(v4_pid),
                                infinity_pool_id: None,
                                tick,
                                tick_spacing: ts,
                            });
                        }
                    }
                    _ => {}
                }
            }
            PoolKindTag::DiscreteBin => {
                if bin_window == 0 {
                    continue;
                }
                let existing_bins = match snapshot.discrete_bin.bin_page_range.get(row) {
                    Some(&bounds) if bounds.len > 0 => {
                        let Some(page) = snapshot.discrete_bin.bins.page(bounds) else {
                            return Err(hpm_pool_state::PoolStateError::Archive(format!(
                                "DiscreteBin bin_page_range row {row} out of BinPageStore bounds"
                            ))
                            .into());
                        };
                        if page.0.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
                            return Err(hpm_pool_state::PoolStateError::Archive(format!(
                                "DiscreteBin bin page row {row} is not strictly ascending"
                            ))
                            .into());
                        }
                        Some(page)
                    }
                    _ => None,
                };
                let lookup = cache
                    .pages
                    .read_sync(&cache_key, |_, v| match v {
                        CachedPoolPage::DiscreteBin { bins } => {
                            if let Some((ids, rx, ry)) = existing_bins
                                && ids.len() == bins.len()
                                && ids
                                    .iter()
                                    .zip(rx)
                                    .zip(ry)
                                    .zip(bins)
                                    .all(|(((&id, &x), &y), &bin)| (id, x, y) == bin)
                            {
                                BinCacheLookup::AlreadyInSnapshot
                            } else {
                                BinCacheLookup::CacheHit(bins.as_slice().to_vec())
                            }
                        }
                        CachedPoolPage::Clmm { .. } => BinCacheLookup::Miss,
                    })
                    .unwrap_or(BinCacheLookup::Miss);
                match lookup {
                    BinCacheLookup::AlreadyInSnapshot => {
                        existing_pids.push(pid);
                        existing_rows.push((PoolKindTag::DiscreteBin, row));
                        continue;
                    }
                    BinCacheLookup::CacheHit(bins) => {
                        cached_hits.push(CachedCandidateHit::Bin { pid, row, bins });
                        continue;
                    }
                    BinCacheLookup::Miss => {}
                }
                if let (Some(&addr), Some(&flavor), Some(&active_id), Some(&bin_step)) = (
                    snapshot.discrete_bin.addresses.get(row),
                    snapshot.discrete_bin.flavor.get(row),
                    snapshot.discrete_bin.active_id.get(row),
                    snapshot.discrete_bin.bin_step.get(row),
                ) {
                    pending_bin.push(PendingBin {
                        pid,
                        key: cache_key,
                        row,
                        address: addr.to_address(),
                        flavor,
                        active_id,
                        bin_step,
                    });
                }
            }
            _ => {}
        }
    }

    // 2. Snapshot-resident warm path: every candidate is already hydrated in `snapshot` at
    //    `header` — skip all Multicall3 RPCs, still verify live canonicality fail-closed (since
    //    `SnapshotHeader` carries no finality proof), and validate touched rows in O(k).
    if cached_hits.is_empty()
        && pending_ekubo.is_empty()
        && pending_clmm.is_empty()
        && pending_bin.is_empty()
    {
        verify_header_canonical_or_invalidate(client, header, cache).await?;
        cache.confirm_canonical_head(header);
        snapshot.validate_incremental_reserve_mutation(&existing_pids)?;
        validate_mutated_candidate_pages(snapshot, &existing_rows)?;
        return Ok(LazyPageHydrationReport::default());
    }

    // 3. Overlap `verify_header_canonical` with parallel `Ekubo || CLMM (TickLens+fallback) || DiscreteBin`
    //    read-only Multicall3 fetches. Any canonicality failure invalidates `cache` and discards
    //    all fetched results fail-closed without mutating `snapshot`.
    let checked_generation = cache.generation(header.chain);
    let ekubo_requests: Vec<_> = pending_ekubo
        .iter()
        .map(|&(_, _, _, request)| request)
        .collect();

    let (
        (ekubo_pages, ekubo_multicalls),
        (clmm_results, clmm_multicalls),
        (bin_results, bin_multicalls),
    ) = Box::pin(fetch_candidate_pages_parallel(
        client,
        header,
        cache,
        &ekubo_requests,
        &pending_clmm,
        &pending_bin,
        tick_window_words,
        bin_window,
    ))
    .await?;

    // 4. Re-check reorg tombstones in case another concurrent request observed a reorg while
    //    Multicall3 was in flight, evict stale entries, then apply cached and freshly fetched
    //    pages in exact deterministic order.
    if let Some(observed) = cache.reorg_observed(header.chain, header.block_hash) {
        return Err(hpm_rpc::RpcError::ReorgDetected {
            chain: header.chain,
            expected: header.block_hash,
            observed,
        }
        .into());
    }
    let cache_write = cache.begin_pages(header, checked_generation);
    let mut report = LazyPageHydrationReport {
        cache_hits: 0,
        hydrated_clmm_pools: 0,
        hydrated_bin_pools: 0,
        rpc_multicalls: ekubo_multicalls
            .saturating_add(clmm_multicalls)
            .saturating_add(bin_multicalls),
    };
    let mut mutated_pids: Vec<PoolId> = Vec::with_capacity(
        cached_hits
            .len()
            .saturating_add(pending_ekubo.len())
            .saturating_add(pending_clmm.len())
            .saturating_add(pending_bin.len()),
    );
    let mut mutated_rows: Vec<(PoolKindTag, usize)> = Vec::with_capacity(mutated_pids.capacity());

    for hit in cached_hits {
        match hit {
            CachedCandidateHit::Clmm {
                pid,
                tag,
                row,
                coverage,
                ticks,
            } => {
                splice_clmm_page_into_snapshot(snapshot, tag, row, coverage, &ticks)?;
                report.cache_hits = report.cache_hits.saturating_add(1);
                mutated_pids.push(pid);
                mutated_rows.push((tag, row));
            }
            CachedCandidateHit::Bin { pid, row, bins } => {
                splice_bin_page_into_snapshot(snapshot, row, &bins)?;
                report.cache_hits = report.cache_hits.saturating_add(1);
                mutated_pids.push(pid);
                mutated_rows.push((PoolKindTag::DiscreteBin, row));
            }
        }
    }

    for ((pid, key, row, _), page) in pending_ekubo.into_iter().zip(ekubo_pages) {
        if let Some((coverage, ticks)) = page {
            splice_clmm_page_into_snapshot(snapshot, PoolKindTag::UniV3, row, coverage, &ticks)?;
            cache_write.insert(key, CachedPoolPage::Clmm { coverage, ticks });
            report.hydrated_clmm_pools = report.hydrated_clmm_pools.saturating_add(1);
            mutated_pids.push(pid);
            mutated_rows.push((PoolKindTag::UniV3, row));
        }
    }

    for (p, maybe_page) in pending_clmm.into_iter().zip(clmm_results) {
        if let Some((cov, ticks)) = maybe_page {
            splice_clmm_page_into_snapshot(snapshot, p.tag, p.row, cov, &ticks)?;
            cache_write.insert(
                p.key,
                CachedPoolPage::Clmm {
                    coverage: cov,
                    ticks,
                },
            );
            report.hydrated_clmm_pools = report.hydrated_clmm_pools.saturating_add(1);
            mutated_pids.push(p.pid);
            mutated_rows.push((p.tag, p.row));
        }
    }

    for (b, maybe_bins) in pending_bin.into_iter().zip(bin_results) {
        if let Some(bins) = maybe_bins {
            splice_bin_page_into_snapshot(snapshot, b.row, &bins)?;
            cache_write.insert(b.key, CachedPoolPage::DiscreteBin { bins });
            report.hydrated_bin_pools = report.hydrated_bin_pools.saturating_add(1);
            mutated_pids.push(b.pid);
            mutated_rows.push((PoolKindTag::DiscreteBin, b.row));
        }
    }

    // 5. O(k) incremental validation across all touched (mutated + resident) candidate pools
    //    instead of a full-snapshot O(N) re-scan.
    mutated_pids.extend(existing_pids);
    mutated_rows.extend(existing_rows);
    snapshot.validate_incremental_reserve_mutation(&mutated_pids)?;
    validate_mutated_candidate_pages(snapshot, &mutated_rows)?;
    Ok(report)
}

type LazyClmmPageResult = Option<(TickWordCoverage, Vec<(i32, i128, u128)>)>;
type LazyBinPageResult = Option<Vec<(i32, u128, u128)>>;
type ParallelCandidateFetch = (
    (Vec<Option<singleton::ClmmPage>>, usize),
    (Vec<LazyClmmPageResult>, usize),
    (Vec<LazyBinPageResult>, usize),
);

async fn verify_header_canonical_or_invalidate(
    client: &ErpcClient,
    header: &SnapshotHeader,
    cache: &LazyPageCache,
) -> Result<(), IndexerError> {
    if let Err(error) = client.verify_header_canonical(header).await {
        if let hpm_rpc::RpcError::ReorgDetected {
            chain,
            expected,
            observed,
        } = error
        {
            cache.record_reorg(chain, expected, observed);
        } else {
            cache.invalidate_block(header.chain, header.block_hash);
        }
        return Err(error.into());
    }
    Ok(())
}

fn record_rpc_reorg_if_detected(cache: &LazyPageCache, err: &IndexerError) {
    if let IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
        chain,
        expected,
        observed,
    }) = err
    {
        cache.record_reorg(*chain, *expected, *observed);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "isolates the 4-way candidate-page try_join! future off the caller's stack frame"
)]
async fn fetch_candidate_pages_parallel(
    client: &ErpcClient,
    header: &SnapshotHeader,
    cache: &LazyPageCache,
    ekubo_requests: &[singleton::EkuboPageRequest],
    pending_clmm: &[PendingClmm],
    pending_bin: &[PendingBin],
    tick_window_words: u16,
    bin_window: u16,
) -> Result<ParallelCandidateFetch, IndexerError> {
    let canonical_fut = verify_header_canonical_or_invalidate(client, header, cache);
    let ekubo_fut = async {
        if ekubo_requests.is_empty() {
            return Ok::<_, IndexerError>((Vec::new(), 0usize));
        }
        singleton::hydrate_ekubo_pages(client, header, ekubo_requests)
            .await
            .inspect_err(|err| record_rpc_reorg_if_detected(cache, err))
    };
    let clmm_targets: Vec<ClmmPageTarget> = pending_clmm
        .iter()
        .map(|p| ClmmPageTarget {
            tag: p.tag,
            flavor: p.flavor,
            address: p.address,
            uni_v4_pool_id: p.uni_v4_pool_id,
            infinity_pool_id: p.infinity_pool_id,
            tick: p.tick,
            tick_spacing: p.tick_spacing,
            tick_window_words,
        })
        .collect();
    let clmm_fut = async {
        let (outcomes, multicalls) = fetch_clmm_tick_pages_batch(client, header, &clmm_targets)
            .await
            .inspect_err(|err| record_rpc_reorg_if_detected(cache, err))?;
        let pages = outcomes
            .into_iter()
            .map(|outcome| match outcome {
                ClmmPageOutcome::Hydrated { coverage, ticks } => Some((coverage, ticks)),
                ClmmPageOutcome::Failed(_) => None,
            })
            .collect();
        Ok::<_, IndexerError>((pages, multicalls))
    };
    let bin_fut = async {
        fetch_lazy_bin_pages(client, header, pending_bin, bin_window)
            .await
            .inspect_err(|err| record_rpc_reorg_if_detected(cache, err))
    };
    let ((), ekubo, clmm, bin) = tokio::try_join!(
        canonical_fut,
        Box::pin(ekubo_fut),
        Box::pin(clmm_fut),
        Box::pin(bin_fut),
    )?;
    Ok((ekubo, clmm, bin))
}

#[expect(
    clippy::too_many_lines,
    reason = "fetches active-bin pages across three ABI families without mutating snapshot so it can overlap with Ekubo, CLMM, and canonicality check"
)]
async fn fetch_lazy_bin_pages(
    client: &ErpcClient,
    header: &SnapshotHeader,
    pending: &[PendingBin],
    bin_window: u16,
) -> Result<(Vec<LazyBinPageResult>, usize), IndexerError> {
    if pending.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut bin_slab = CalldataSlab::with_capacity(
        pending
            .len()
            .saturating_mul(usize::from(bin_window).saturating_mul(2).saturating_add(1)),
        pending
            .len()
            .saturating_mul(usize::from(bin_window).saturating_mul(2).saturating_add(1))
            .saturating_mul(36),
    );
    let mut bin_meta: Vec<(usize, i32, BinFlavor)> = Vec::new();
    let half = i32::from(bin_window);
    for (b_idx, b) in pending.iter().enumerate() {
        match b.flavor {
            BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin => {
                for offset in -half..=half {
                    let Some(bid) = b.active_id.checked_add(offset) else {
                        continue;
                    };
                    let Ok(bid_u32) = u32::try_from(bid) else {
                        continue;
                    };
                    if bid_u32 > 0x00FF_FFFF {
                        continue;
                    }
                    if b.flavor == BinFlavor::PancakeInfinityBin {
                        bin_slab.push_b256_u24(
                            b.address,
                            singleton_ext::getBinCall::SELECTOR,
                            b.key.3.pool_key_id,
                            bid_u32,
                        );
                    } else {
                        bin_slab.push_u24(
                            b.address,
                            discrete_bin_ext::getBinCall::SELECTOR,
                            bid_u32,
                        );
                    }
                    bin_meta.push((b_idx, bid, b.flavor));
                }
            }
            BinFlavor::MaverickV1V2 => {
                let step = i32::from(b.bin_step.max(1));
                for offset in -half..=half {
                    let Some(delta) = offset.checked_mul(step) else {
                        continue;
                    };
                    let Some(tid) = b.active_id.checked_add(delta) else {
                        continue;
                    };
                    bin_slab.push_i32(b.address, discrete_bin_ext::getTickCall::SELECTOR, tid);
                    bin_meta.push((b_idx, tid, b.flavor));
                }
            }
        }
    }
    let mut bin_reqs = Vec::new();
    bin_slab.flush_into(&mut bin_reqs);
    if bin_reqs.is_empty() {
        return Ok((vec![None; pending.len()], 0));
    }
    let bin_out = client
        .multicall3_pinned_concurrent(
            header,
            &bin_reqs,
            HYDRATION_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut per_pool_bins: Vec<Vec<(i32, u128, u128)>> = vec![Vec::new(); pending.len()];
    let mut failed = vec![false; pending.len()];
    for (&(b_idx, bin_id, flavor), res) in bin_meta.iter().zip(bin_out.iter()) {
        if !res.succeeded {
            if let Some(flag) = failed.get_mut(b_idx) {
                *flag = true;
            }
            continue;
        }
        let parsed = decode_bin_reserves(flavor, res.return_data.as_ref());
        let Some((rx, ry)) = parsed else {
            if let Some(flag) = failed.get_mut(b_idx) {
                *flag = true;
            }
            continue;
        };
        if (rx > 0 || ry > 0)
            && let Some(vec_ref) = per_pool_bins.get_mut(b_idx)
        {
            vec_ref.push((bin_id, rx, ry));
        }
    }
    let pages = per_pool_bins
        .into_iter()
        .zip(failed)
        .map(|(mut bins, is_failed)| {
            if is_failed {
                return None;
            }
            bins.sort_unstable_by_key(|&(id, _, _)| id);
            bins.dedup_by_key(|(id, _, _)| *id);
            Some(bins)
        })
        .collect();
    Ok((pages, 1))
}

fn validate_mutated_candidate_pages(
    snapshot: &PoolSnapshot,
    mutated_rows: &[(PoolKindTag, usize)],
) -> Result<(), IndexerError> {
    for &(tag, row) in mutated_rows {
        match tag {
            PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4 => {
                let table = match tag {
                    PoolKindTag::UniV3 => &snapshot.uni_v3,
                    PoolKindTag::AeroCl => &snapshot.aero_cl,
                    _ => &snapshot.uni_v4.clmm,
                };
                if table.ticks.tick_idx.len() != table.ticks.liquidity_net.len()
                    || table.ticks.tick_idx.len() != table.ticks.liquidity_gross.len()
                {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} TickPageStore length mismatch"
                    ))
                    .into());
                }
                let Some(&cov) = table.hydrated_word_bounds.get(row) else {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} hydrated_word_bounds row {row} out of bounds"
                    ))
                    .into());
                };
                if let TickWordCoverage::InclusiveWords(min_word, max_word) = cov
                    && min_word > max_word
                {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} hydrated_word_bounds invalid: min_word {min_word} > max_word {max_word}"
                    ))
                    .into());
                }
                let Some(&range) = table.tick_page_range.get(row) else {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} tick_page_range row {row} out of bounds"
                    ))
                    .into());
                };
                let Some((ticks, _, gross)) = table.ticks.page_with_gross(range) else {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} tick_page_range row {row} out of TickPageStore bounds"
                    ))
                    .into());
                };
                for pair in ticks.windows(2) {
                    if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1))
                        && a >= b
                    {
                        return Err(hpm_pool_state::PoolStateError::Archive(format!(
                            "{tag:?} tick page is not strictly ascending: {a} >= {b}"
                        ))
                        .into());
                    }
                }
                if gross.contains(&0) {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} TickPageStore contains uninitialized tick with liquidity_gross == 0"
                    ))
                    .into());
                }
            }
            PoolKindTag::DiscreteBin => {
                let db = &snapshot.discrete_bin;
                if db.bins.bin_id.len() != db.bins.reserve_x.len()
                    || db.bins.bin_id.len() != db.bins.reserve_y.len()
                {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} BinPageStore length mismatch"
                    ))
                    .into());
                }
                let Some(&range) = db.bin_page_range.get(row) else {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} bin_page_range row {row} out of bounds"
                    ))
                    .into());
                };
                let Some((bin_ids, _, _)) = db.bins.page(range) else {
                    return Err(hpm_pool_state::PoolStateError::Archive(format!(
                        "{tag:?} bin_page_range row {row} out of BinPageStore bounds"
                    ))
                    .into());
                };
                for pair in bin_ids.windows(2) {
                    if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1))
                        && a >= b
                    {
                        return Err(hpm_pool_state::PoolStateError::Archive(format!(
                            "{tag:?} bin page is not strictly ascending: {a} >= {b}"
                        ))
                        .into());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Hydrates candidate pages using the block header carried by a routing snapshot.
///
/// # Errors
///
/// Returns an error if the chain ID is unsupported or the pinned hydration fails.
pub async fn hydrate_candidate_pages_for_snapshot(
    client: &ErpcClient,
    snapshot: &mut PoolSnapshot,
    candidate_pool_ids: &[PoolId],
    cache: &LazyPageCache,
    tick_window_words: u16,
    bin_window: u16,
) -> Result<LazyPageHydrationReport, IndexerError> {
    let stored = &snapshot.header;
    let chain = Chain::from_chain_id(stored.chain_id)
        .map_err(|_| IndexerError::InvalidInput(Cow::Borrowed("unsupported snapshot chain ID")))?;
    let header = SnapshotHeader {
        chain,
        block_number: stored.block_number,
        block_hash: stored.block_hash.to_b256(),
        parent_hash: stored.parent_hash.to_b256(),
        state_root: stored.state_root.to_b256(),
        timestamp: stored.timestamp,
        base_fee_per_gas: 0,
        excess_blob_gas: None,
        prevrandao: None,
    };
    hydrate_candidate_pages(
        client,
        &header,
        snapshot,
        candidate_pool_ids,
        cache,
        tick_window_words,
        bin_window,
    )
    .await
}

fn canonical_page_pool(
    snapshot: &PoolSnapshot,
    kind: PoolKindTag,
    row: usize,
) -> Option<CanonicalPoolCacheKey> {
    let (pool_address, pool_key_id) = match kind {
        PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
            let table = if kind == PoolKindTag::UniV3 {
                &snapshot.uni_v3
            } else {
                &snapshot.aero_cl
            };
            let key = table
                .pool_key_id
                .get(row)
                .map_or(B256::ZERO, |id| id.to_b256());
            (table.addresses.get(row)?.to_address(), key)
        }
        PoolKindTag::UniV4 => (
            snapshot.uni_v4.clmm.addresses.get(row)?.to_address(),
            compute_univ4_pool_id(snapshot.uni_v4.pool_keys.get(row)?).ok()?,
        ),
        PoolKindTag::DiscreteBin => (
            snapshot.discrete_bin.addresses.get(row)?.to_address(),
            snapshot.discrete_bin.pool_key_id.get(row)?.to_b256(),
        ),
        _ => return None,
    };
    Some(CanonicalPoolCacheKey {
        pool_address,
        pool_key_id,
    })
}

fn splice_clmm_page_into_snapshot(
    snapshot: &mut PoolSnapshot,
    tag: PoolKindTag,
    row: usize,
    coverage: TickWordCoverage,
    ticks: &[(i32, i128, u128)],
) -> Result<(), IndexerError> {
    let table = match tag {
        PoolKindTag::UniV3 => &mut snapshot.uni_v3,
        PoolKindTag::AeroCl => &mut snapshot.aero_cl,
        PoolKindTag::UniV4 => &mut snapshot.uni_v4.clmm,
        _ => return Ok(()),
    };
    let range = table
        .ticks
        .push_page_with_gross(ticks)
        .ok_or(IndexerError::Overflow("lazy clmm tick store overflow"))?;
    if let Some(r_slot) = table.tick_page_range.get_mut(row) {
        *r_slot = range;
    }
    if let Some(cov_slot) = table.hydrated_word_bounds.get_mut(row) {
        *cov_slot = coverage;
    }
    if table.flavor_at(row) == Some(ClmmFlavor::EkuboQ128)
        && let Some(&pid) = table.pool_ids.get(row)
    {
        if coverage.bounds().is_some() && table.ekubo_fee_q64_at(row).is_some() {
            snapshot.bitmaps.active_pools.insert(pid.0);
        } else {
            snapshot.bitmaps.active_pools.remove(pid.0);
        }
    }
    snapshot.bump_state_revision();
    Ok(())
}

fn splice_bin_page_into_snapshot(
    snapshot: &mut PoolSnapshot,
    row: usize,
    bins: &[(i32, u128, u128)],
) -> Result<(), IndexerError> {
    if let Some(existing) = snapshot
        .discrete_bin
        .bin_page_range
        .get(row)
        .and_then(|&bounds| snapshot.discrete_bin.bins.page(bounds))
        && existing.0.len() == bins.len()
        && existing
            .0
            .iter()
            .zip(existing.1)
            .zip(existing.2)
            .zip(bins)
            .all(|(((&id, &x), &y), &bin)| (id, x, y) == bin)
    {
        return Ok(());
    }
    let range = snapshot
        .discrete_bin
        .bins
        .push_page(bins)
        .ok_or(IndexerError::Overflow("lazy discrete_bin store overflow"))?;
    if let Some(r_slot) = snapshot.discrete_bin.bin_page_range.get_mut(row) {
        *r_slot = range;
    }
    snapshot.bump_state_revision();
    Ok(())
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "private internal bitflag packing helper; public APIs use typed enums"
)]
const fn build_pool_flags(active: bool, hook_safe: bool, paused: bool) -> PoolFlags {
    let mut bits = PoolFlags::VERIFIED_CODEHASH;
    if active {
        bits |= PoolFlags::ACTIVE;
    }
    if hook_safe {
        bits |= PoolFlags::HOOK_SAFE;
    }
    if paused {
        bits |= PoolFlags::PAUSED;
    }
    PoolFlags::new(bits)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256};
    use alloy_sol_types::{SolCall, SolValue};
    use bytes::Bytes;
    use hashbrown::HashMap;
    use hpm_domain::{Chain, DiagCode};
    use hpm_pool_state::{
        AddressBytes, CustodyKind, HookPolicy, PoolKindTag, SolidlyCurveKind, TokenFlags, TokenId,
        TokenMeta, UniV4PoolKey, VaultPauseState,
    };
    use hpm_rpc::multicall::{Result3, aggregate3Call};
    use hpm_rpc::{
        ErpcClient, ErpcConfig, ErpcEndpointPolicy, MulticallResult, PathValidationMode,
        SnapshotHeader,
    };
    use parking_lot::Mutex;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{
        BalancerVaultBinding, HubTokenClass, HydratedPoolData, HydrationConfig, HydrationRequest,
        HydrationStrictness, PassOneFailure, PoolAdmission, PoolFeeCapKey, PoolParameter,
        PoolRejection, PoolSeed, PoolTypeRead, TickHydrationMode, TokenSeed, TokenTables,
        UNIV4_DYNAMIC_FEE_FLAG, V2_STABLE_POOL_TYPE, V2_VOLATILE_POOL_TYPE, compute_univ4_pool_id,
        decode_pass1_pool, hydrate_pool_snapshot, hydrate_pool_snapshot_with,
        hydrate_pool_snapshot_with_fee_cap_keys, pool_type_label, solidly_curve_kind,
        univ4_fee_cap_address,
    };
    use crate::abi_ext::{
        balancer_ext, curve_ng_ext, pendle_ext, slipstream_ext, solidly_v2_ext, univ2_ext,
        univ3_ext,
    };
    use hpm_protocols::abi::{
        erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi,
        solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
        uniswap_v4 as uni_v4_abi,
    };

    const FAIL_CLOSED: HydrationStrictness = HydrationStrictness::FailClosed;
    const SEED_FALLBACK: HydrationStrictness = HydrationStrictness::SeedFallback;

    pub(super) const T0: Address = Address::repeat_byte(0x11);
    pub(super) const T1: Address = Address::repeat_byte(0x22);

    const fn policy(strictness: HydrationStrictness, fee_cap_ppm: Option<u32>) -> PoolAdmission {
        PoolAdmission {
            strictness,
            fee_cap_ppm,
        }
    }

    #[test]
    fn lazy_page_cache_discards_superseded_canonicality_checks_per_chain() {
        use super::{CachedPoolPage, CanonicalPoolCacheKey, LazyPageCache, PageCoverageKey};

        let cache = LazyPageCache::new();
        let old = header();
        let replacement = SnapshotHeader {
            block_hash: B256::repeat_byte(0x77),
            ..old
        };
        let other = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            ..old
        };
        let key = |header: SnapshotHeader| {
            (
                header.chain,
                header.block_number,
                header.block_hash,
                CanonicalPoolCacheKey {
                    pool_address: Address::ZERO,
                    pool_key_id: B256::ZERO,
                },
                PageCoverageKey {
                    kind: PoolKindTag::DiscreteBin,
                    window_radius: 1,
                },
            )
        };
        let page = || CachedPoolPage::DiscreteBin { bins: Vec::new() };
        let before_reorg = cache.generation(old.chain);
        let in_flight = cache.begin_pages(&old, before_reorg);
        let late_check = cache.generation(old.chain);
        let other_check = cache.generation(other.chain);

        cache.invalidate_block(old.chain, old.block_hash);
        let current = cache.begin_pages(&replacement, cache.generation(old.chain));
        cache.begin_pages(&old, late_check).insert(key(old), page());
        in_flight.insert(key(old), page());
        current.insert(key(replacement), page());
        cache
            .begin_pages(&other, other_check)
            .insert(key(other), page());

        assert_ne!(old.chain, other.chain);
        assert!(!cache.pages.contains_sync(&key(old)));
        assert!(cache.pages.contains_sync(&key(replacement)));
        assert!(cache.pages.contains_sync(&key(other)));
    }

    fn ok(data: Vec<u8>) -> MulticallResult {
        MulticallResult {
            succeeded: true,
            return_data: Bytes::from(data),
        }
    }

    fn reverted() -> MulticallResult {
        MulticallResult {
            succeeded: false,
            return_data: Bytes::new(),
        }
    }

    fn pool_type_word(label: &[u8]) -> Vec<u8> {
        B256::right_padding_from(label).abi_encode()
    }

    fn cl_seed(address: Address) -> PoolSeed {
        PoolSeed::AeroCl {
            address,
            token0: T0,
            token1: T1,
            fee_ppm: 400,
            tick_spacing: 50,
            tick_window_words: 0,
            expected_codehash: None,
        }
    }

    fn v3_seed(address: Address) -> PoolSeed {
        PoolSeed::UniV3 {
            address,
            token0: T0,
            token1: T1,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 0,
            expected_codehash: None,
        }
    }

    fn solidly_seed(address: Address, curve_kind: SolidlyCurveKind) -> PoolSeed {
        PoolSeed::AeroV2 {
            address,
            token0: T0,
            token1: T1,
            curve_kind,
            fee_ppm: 3_000,
            expected_codehash: None,
        }
    }

    fn v2_seed(address: Address) -> PoolSeed {
        PoolSeed::UniV2 {
            address,
            token0: T0,
            token1: T1,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        }
    }

    fn token_seeds() -> Vec<TokenSeed> {
        [(T0, 18), (T1, 6)]
            .into_iter()
            .map(|(address, decimals)| TokenSeed {
                address,
                decimals,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
                hub_class: HubTokenClass::Standard,
            })
            .collect()
    }

    /// A six-field CL `slot0()` return at price 1, tick 0.
    fn cl_slot0() -> Vec<u8> {
        (
            U256::from(1u128 << 96),
            alloy_primitives::I256::ZERO,
            U256::ZERO,
            U256::from(1u64),
            U256::from(1u64),
            true,
        )
            .abi_encode()
    }

    /// A seven-field `UniV3` `slot0()` return at price 1, tick 0.
    fn v3_slot0() -> Vec<u8> {
        (
            U256::from(1u128 << 96),
            alloy_primitives::I256::ZERO,
            U256::ZERO,
            U256::from(1u64),
            U256::from(1u64),
            U256::ZERO,
            true,
        )
            .abi_encode()
    }

    /// The four pass-1 answers of a CLMM pool: `slot0`, `liquidity`, `fee`, `tickSpacing`.
    fn clmm_results(
        slot0: Vec<u8>,
        fee: Option<u32>,
        tick_spacing: Option<i32>,
    ) -> Vec<MulticallResult> {
        vec![
            ok(slot0),
            ok(1_000_000u128.abi_encode()),
            fee.map_or_else(reverted, |fee| ok(U256::from(fee).abi_encode())),
            tick_spacing.map_or_else(reverted, |spacing| {
                ok(alloy_primitives::I256::try_from(spacing)
                    .unwrap()
                    .abi_encode())
            }),
        ]
    }

    /// The three pass-1 answers of a Solidly pool: `getReserves`, `stable`, `POOL_TYPE`.
    fn solidly_results(stable: Option<bool>, pool_type: Option<&[u8]>) -> Vec<MulticallResult> {
        vec![
            ok((
                U256::from(5_000_000u64),
                U256::from(7_000_000u64),
                U256::from(1u64),
            )
                .abi_encode()),
            stable.map_or_else(reverted, |flag| ok(flag.abi_encode())),
            pool_type.map_or_else(reverted, |label| ok(pool_type_word(label))),
        ]
    }

    const TEST_BLOCK_TIMESTAMP: u64 = 1_795_000_000;

    /// Decodes `seed`'s pass-1 `results`; a failure is its record's reason, after checking that
    /// the record carries `E6001`.
    pub(super) fn decode(
        seed: &PoolSeed,
        results: &[MulticallResult],
        admission: PoolAdmission,
    ) -> Result<HydratedPoolData, Cow<'static, str>> {
        decode_at(seed, results, admission, TEST_BLOCK_TIMESTAMP)
    }

    #[expect(
        clippy::panic_in_result_fn,
        reason = "test helper: every pass-1 failure must carry E6001"
    )]
    fn decode_at(
        seed: &PoolSeed,
        results: &[MulticallResult],
        admission: PoolAdmission,
        block_timestamp: u64,
    ) -> Result<HydratedPoolData, Cow<'static, str>> {
        let map: HashMap<Address, TokenId> =
            [(T0, TokenId(0)), (T1, TokenId(1))].into_iter().collect();
        let metas: Vec<TokenMeta> = [(T0, 18), (T1, 6)]
            .into_iter()
            .map(|(address, decimals)| TokenMeta {
                address: AddressBytes::from(address),
                decimals,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            })
            .collect();
        let tables = TokenTables {
            map: &map,
            metas: &metas,
        };
        decode_pass1_pool(seed, results, tables, admission, block_timestamp).map_err(|failure| {
            let record = failure.record(seed);
            assert_eq!(record.code, Some(DiagCode::E6001), "{}", record.reason);
            record.reason
        })
    }

    /// `(fee_ppm, fee_cap_ppm, tick_spacing)` of a decoded CLMM record.
    fn clmm_terms(record: &HydratedPoolData) -> Option<(u32, u32, i32)> {
        match record {
            HydratedPoolData::Clmm {
                fee_ppm,
                fee_cap_ppm,
                tick_spacing,
                ..
            } => Some((*fee_ppm, *fee_cap_ppm, *tick_spacing)),
            _ => None,
        }
    }

    /// `(curve_kind, fee_ppm, fee_cap_ppm)` of a decoded Solidly record.
    fn solidly_terms(record: &HydratedPoolData) -> Option<(SolidlyCurveKind, u32, u32)> {
        match record {
            HydratedPoolData::AeroV2 {
                curve_kind,
                fee_ppm,
                fee_cap_ppm,
                ..
            } => Some((*curve_kind, *fee_ppm, *fee_cap_ppm)),
            _ => None,
        }
    }

    // --- Pure policy rules ---------------------------------------------------------------

    #[test]
    fn pool_type_labels_are_left_aligned_ascii() {
        assert_eq!(V2_STABLE_POOL_TYPE, B256::right_padding_from(b"V2_STABLE"));
        assert_eq!(
            V2_VOLATILE_POOL_TYPE,
            B256::right_padding_from(b"V2_VOLATILE")
        );
        assert_eq!(pool_type_label(B256::right_padding_from(b"CL")), "'CL'");
        assert_eq!(
            pool_type_label(B256::ZERO),
            B256::ZERO.to_string(),
            "an all-zero word is no label and renders as hex"
        );
    }

    #[test]
    fn pool_type_read_decodes_v2_labels_and_keeps_others() {
        assert_eq!(
            PoolTypeRead::decode(Some(&ok(pool_type_word(b"V2_STABLE")))),
            PoolTypeRead::Solidly(SolidlyCurveKind::Stable)
        );
        assert_eq!(
            PoolTypeRead::decode(Some(&ok(pool_type_word(b"V2_VOLATILE")))),
            PoolTypeRead::Solidly(SolidlyCurveKind::Volatile)
        );
        assert_eq!(
            PoolTypeRead::decode(Some(&ok(pool_type_word(b"CL")))),
            PoolTypeRead::Other(B256::right_padding_from(b"CL"))
        );
        assert_eq!(
            PoolTypeRead::decode(Some(&reverted())),
            PoolTypeRead::Unavailable
        );
        assert_eq!(
            PoolTypeRead::decode(Some(&ok(vec![0u8; 31]))),
            PoolTypeRead::Unavailable,
            "a short return is not a label"
        );
        assert_eq!(PoolTypeRead::decode(None), PoolTypeRead::Unavailable);
    }

    #[test]
    fn curve_kind_prefers_pool_type_then_stable_then_seed_only_when_falling_back() {
        use SolidlyCurveKind::{Stable, Volatile};
        let labelled = PoolTypeRead::Solidly(Stable);
        for strictness in [SEED_FALLBACK, FAIL_CLOSED] {
            let rule = policy(strictness, None);
            assert_eq!(
                solidly_curve_kind(labelled, None, Volatile, rule),
                Ok(Stable)
            );
            assert_eq!(
                solidly_curve_kind(labelled, Some(Stable), Volatile, rule),
                Ok(Stable)
            );
            assert_eq!(
                solidly_curve_kind(PoolTypeRead::Unavailable, Some(Volatile), Stable, rule),
                Ok(Volatile),
                "pools that predate POOL_TYPE() answer stable()"
            );
            assert_eq!(
                solidly_curve_kind(labelled, Some(Volatile), Stable, rule),
                Err(PoolRejection::CurveKindDisagrees)
            );
            let cl = B256::right_padding_from(b"CL");
            assert_eq!(
                solidly_curve_kind(PoolTypeRead::Other(cl), None, Stable, rule),
                Err(PoolRejection::NotSolidlyPool { pool_type: cl })
            );
        }
        assert_eq!(
            solidly_curve_kind(
                PoolTypeRead::Unavailable,
                None,
                Stable,
                policy(SEED_FALLBACK, None)
            ),
            Ok(Stable)
        );
        assert_eq!(
            solidly_curve_kind(
                PoolTypeRead::Unavailable,
                None,
                Stable,
                policy(FAIL_CLOSED, Some(1))
            ),
            Err(PoolRejection::ReadUnavailable(PoolParameter::CurveKind))
        );
    }

    #[test]
    fn read_or_seed_falls_back_only_under_seed_fallback() {
        assert_eq!(
            policy(SEED_FALLBACK, None).read_or_seed(Some(7), 9, PoolParameter::Fee),
            Ok(7)
        );
        assert_eq!(
            policy(FAIL_CLOSED, None).read_or_seed(Some(7), 9, PoolParameter::Fee),
            Ok(7)
        );
        assert_eq!(
            policy(SEED_FALLBACK, None).read_or_seed(None, 9, PoolParameter::Fee),
            Ok(9)
        );
        assert_eq!(
            policy(FAIL_CLOSED, None).read_or_seed(None, 9, PoolParameter::TickSpacing),
            Err(PoolRejection::ReadUnavailable(PoolParameter::TickSpacing))
        );
    }

    #[test]
    fn fee_cap_is_validated_and_defaults_to_the_fee_only_when_falling_back() {
        assert_eq!(
            policy(SEED_FALLBACK, None).checked_fee_cap_ppm(500),
            Ok(500)
        );
        assert_eq!(
            policy(FAIL_CLOSED, None).checked_fee_cap_ppm(500),
            Err(PoolRejection::MissingFeeCap)
        );
        assert_eq!(
            policy(SEED_FALLBACK, None).checked_fee_cap_ppm(999_999),
            Ok(999_999)
        );
        for fee_ppm in [1_000_000, 0x0080_0000] {
            assert_eq!(
                policy(SEED_FALLBACK, None).checked_fee_cap_ppm(fee_ppm),
                Err(PoolRejection::FeeOutOfRange { fee_ppm }),
                "an uncapped fee of 100 % or more (a v4 dynamic-fee flag) is refused, never stored"
            );
        }
        for strictness in [SEED_FALLBACK, FAIL_CLOSED] {
            assert_eq!(
                policy(strictness, Some(500)).checked_fee_cap_ppm(500),
                Ok(500)
            );
            assert_eq!(
                policy(strictness, Some(3_000)).checked_fee_cap_ppm(500),
                Ok(3_000)
            );
            assert_eq!(
                policy(strictness, Some(499)).checked_fee_cap_ppm(500),
                Err(PoolRejection::FeeCapBelowFee {
                    fee_cap_ppm: 499,
                    fee_ppm: 500
                })
            );
            assert_eq!(
                policy(strictness, Some(999_999)).checked_fee_cap_ppm(0),
                Ok(999_999)
            );
            assert_eq!(
                policy(strictness, Some(1_000_000)).checked_fee_cap_ppm(0),
                Err(PoolRejection::FeeCapOutOfRange {
                    fee_cap_ppm: 1_000_000
                })
            );
        }
    }

    #[test]
    fn solidly_fee_is_the_seed_fee_or_the_cap_never_both() {
        assert_eq!(
            policy(SEED_FALLBACK, Some(5_000)).solidly_fee_ppm(30_000),
            Ok(30_000)
        );
        assert_eq!(
            policy(FAIL_CLOSED, Some(5_000)).solidly_fee_ppm(30_000),
            Ok(5_000)
        );
        assert_eq!(
            policy(FAIL_CLOSED, None).solidly_fee_ppm(30_000),
            Err(PoolRejection::MissingFeeCap)
        );
    }

    fn v4_seed(fee: u32, hooks: Address, hook_policy: HookPolicy) -> PoolSeed {
        PoolSeed::UniV4 {
            pool_manager: Address::repeat_byte(0x40),
            state_view: Address::repeat_byte(0x41),
            pool_key: UniV4PoolKey {
                currency0: AddressBytes::from(T0),
                currency1: AddressBytes::from(T1),
                fee,
                tick_spacing: 60,
                hooks: AddressBytes::from(hooks),
            },
            hook_policy,
            tick_window_words: 0,
            expected_codehash: None,
        }
    }

    fn curve_seed(address: Address) -> PoolSeed {
        PoolSeed::CurveNg {
            address,
            coins: vec![T0, T1],
            expected_codehash: None,
        }
    }

    fn balancer_seed(address: Address) -> PoolSeed {
        PoolSeed::Balancer {
            address,
            vault_binding: BalancerVaultBinding::V3 {
                vault: Address::repeat_byte(0xB0),
            },
            tokens: vec![T0, T1],
            expected_codehash: None,
        }
    }

    fn pendle_seed(market: Address) -> PoolSeed {
        PoolSeed::Pendle {
            market,
            sy: T0,
            pt: T1,
            router: Address::repeat_byte(0xD0),
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        }
    }

    fn erc4626_seed(vault: Address) -> PoolSeed {
        PoolSeed::Erc4626 {
            vault,
            asset: T0,
            share: T1,
            entry_fee_bps: 10,
            exit_fee_bps: 15,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        }
    }

    #[test]
    fn fee_cap_keys_cover_all_nine_pool_families() {
        let at = Address::repeat_byte(0xA1);
        assert_eq!(v2_seed(at).fee_cap_address(), Some(at));
        assert_eq!(
            solidly_seed(at, SolidlyCurveKind::Stable).fee_cap_address(),
            Some(at)
        );
        assert_eq!(v3_seed(at).fee_cap_address(), Some(at));
        assert_eq!(cl_seed(at).fee_cap_address(), Some(at));
        assert_eq!(curve_seed(at).fee_cap_address(), Some(at));
        assert_eq!(balancer_seed(at).fee_cap_address(), Some(at));
        assert_eq!(pendle_seed(at).fee_cap_address(), Some(at));
        assert_eq!(erc4626_seed(at).fee_cap_address(), Some(at));

        let v4_a = v4_seed(3_000, Address::ZERO, HookPolicy::Hookless);
        let v4_b = v4_seed(500, Address::ZERO, HookPolicy::Hookless);
        let key_a = v4_a.fee_cap_address().unwrap();
        let key_b = v4_b.fee_cap_address().unwrap();
        assert_ne!(
            key_a, key_b,
            "distinct UniV4 pool keys derive distinct fee-cap addresses"
        );
        if let PoolSeed::UniV4 { pool_key, .. } = &v4_a {
            assert_eq!(key_a, univ4_fee_cap_address(pool_key).unwrap());
        }
    }

    #[test]
    fn admission_under_fail_closed_needs_a_keyed_and_supplied_cap() {
        let capped = Address::repeat_byte(0xA1);
        let uncapped = Address::repeat_byte(0xA2);
        let fee_caps = BTreeMap::from([(capped, 3_000), (Address::repeat_byte(0xA3), 1)]);
        let tokens = token_seeds();
        let request = |strictness| HydrationRequest {
            config: HydrationConfig::new(Chain::Base),
            strictness,
            tokens: &tokens,
            pools: &[],
            fee_caps: &fee_caps,
            registry: None,
        };
        let fail_closed = request(FAIL_CLOSED);
        let seed_fallback = request(SEED_FALLBACK);

        assert_eq!(
            PoolAdmission::admit(&cl_seed(capped), &fail_closed),
            Ok(policy(FAIL_CLOSED, Some(3_000)))
        );
        assert_eq!(
            PoolAdmission::admit(&cl_seed(uncapped), &fail_closed),
            Err(PoolRejection::MissingFeeCap)
        );
        assert_eq!(
            PoolAdmission::admit(&v2_seed(capped), &fail_closed),
            Ok(policy(FAIL_CLOSED, Some(3_000))),
            "UniV2 with supplied cap >= static fee is admitted under FailClosed"
        );
        assert_eq!(
            PoolAdmission::admit(&v2_seed(uncapped), &fail_closed),
            Err(PoolRejection::MissingFeeCap)
        );
        let overflowing_v4 = v4_seed(0x0100_0000, Address::ZERO, HookPolicy::Hookless);
        assert_eq!(
            PoolAdmission::admit(&overflowing_v4, &fail_closed),
            Err(PoolRejection::InvalidFeeCapKey),
            "invalid UniV4 PoolKey whose fee overflows uint24 cannot derive a fee-cap key"
        );
        assert_eq!(
            PoolAdmission::admit(&cl_seed(uncapped), &seed_fallback),
            Ok(policy(SEED_FALLBACK, None))
        );
        assert_eq!(
            PoolAdmission::admit(&v2_seed(capped), &seed_fallback),
            Ok(policy(SEED_FALLBACK, Some(3_000)))
        );
    }

    #[test]
    fn rejection_reasons_carry_e6001_and_name_the_read() {
        let reason = PoolRejection::ReadUnavailable(PoolParameter::Fee).to_string();
        assert!(
            reason.starts_with("E6001 fee() returned nothing"),
            "{reason}"
        );
        let reason = PoolRejection::NotSolidlyPool {
            pool_type: B256::right_padding_from(b"CL"),
        }
        .to_string();
        assert_eq!(reason, "E6001 POOL_TYPE() is 'CL', not a V2 pool type");
        let reason = PoolRejection::NotSolidlyPool {
            pool_type: B256::repeat_byte(0x01),
        }
        .to_string();
        assert!(
            reason.contains("0x0101"),
            "non-ASCII labels render as hex: {reason}"
        );
        let reason = PoolRejection::FeeCapBelowFee {
            fee_cap_ppm: 100,
            fee_ppm: 500,
        }
        .to_string();
        assert_eq!(
            reason,
            "E6001 fee cap 100 ppm is below the fee 500 ppm the pool charges at the pinned block"
        );
        assert_eq!(
            PoolRejection::NonPositiveTickSpacing(0).to_string(),
            "E6001 tickSpacing() read 0, which is not a positive tick spacing"
        );
    }

    #[test]
    fn records_carry_their_code_beside_the_reason() {
        let seed = cl_seed(Address::repeat_byte(0xA1));
        let record = PoolRejection::MissingFeeCap.record(&seed);
        assert_eq!(record.code, Some(DiagCode::E6001));
        assert_eq!(record.protocol_tag, PoolKindTag::AeroCl);
        assert_eq!(record.address, Address::repeat_byte(0xA1));
        assert!(
            record.reason.starts_with("E6001 no fee cap"),
            "{}",
            record.reason
        );
        let record = PassOneFailure::from(Cow::Borrowed("Multicall3 probe AeroCL.slot0 reverted"))
            .record(&seed);
        assert_eq!(
            (record.code, record.reason.as_ref()),
            (
                Some(DiagCode::E6001),
                "Multicall3 probe AeroCL.slot0 reverted"
            ),
            "a required read that reverted is an unavailable observation"
        );
    }

    // --- Pass-1 decoding -----------------------------------------------------------------

    #[test]
    fn missing_fee_is_an_error_under_fail_closed() {
        let seed = cl_seed(Address::repeat_byte(0xA1));
        let err = decode(
            &seed,
            &clmm_results(cl_slot0(), None, Some(100)),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.starts_with("E6001 fee()"), "{err}");
        let seed = v3_seed(Address::repeat_byte(0xA1));
        let err = decode(
            &seed,
            &clmm_results(v3_slot0(), None, Some(10)),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.starts_with("E6001 fee()"), "{err}");
    }

    #[test]
    fn missing_tick_spacing_is_an_error_under_fail_closed() {
        for (seed, slot0) in [
            (cl_seed(Address::repeat_byte(0xA1)), cl_slot0()),
            (v3_seed(Address::repeat_byte(0xA1)), v3_slot0()),
        ] {
            let err = decode(
                &seed,
                &clmm_results(slot0, Some(500), None),
                policy(FAIL_CLOSED, Some(3_000)),
            )
            .unwrap_err();
            assert!(err.starts_with("E6001 tickSpacing()"), "{err}");
        }
    }

    #[test]
    fn missing_curve_kind_is_an_error_under_fail_closed() {
        let seed = solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Volatile);
        let err = decode(
            &seed,
            &solidly_results(None, None),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap_err();
        assert!(err.starts_with("E6001 POOL_TYPE() and stable()"), "{err}");
    }

    /// A `fee()` word that is no `uint24` and a `tickSpacing()` word that is no `int24`.
    fn oversized_words() -> (Vec<u8>, Vec<u8>) {
        (
            U256::from(0x0100_0064_u64).abi_encode(),
            U256::from((1_u64 << 24) + 60).abi_encode(),
        )
    }

    /// CLMM pass-1 results whose `fee()` and `tickSpacing()` return the raw words given.
    fn clmm_raw_results(fee_word: Vec<u8>, tick_spacing_word: Vec<u8>) -> Vec<MulticallResult> {
        let mut results = clmm_results(cl_slot0(), Some(500), Some(100));
        if let Some(fee) = results.get_mut(2) {
            *fee = ok(fee_word);
        }
        if let Some(tick_spacing) = results.get_mut(3) {
            *tick_spacing = ok(tick_spacing_word);
        }
        results
    }

    #[test]
    fn oversized_fee_and_tick_spacing_words_are_no_reads() {
        let seed = cl_seed(Address::repeat_byte(0xA1));
        let (fee_word, tick_spacing_word) = oversized_words();
        let good_tick_spacing = 100_i32.abi_encode();
        let err = decode(
            &seed,
            &clmm_raw_results(fee_word.clone(), good_tick_spacing),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(
            err.starts_with("E6001 fee()"),
            "never a truncated fee: {err}"
        );
        let err = decode(
            &seed,
            &clmm_raw_results(500_u32.abi_encode(), tick_spacing_word.clone()),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(
            err.starts_with("E6001 tickSpacing()"),
            "never a truncated spacing: {err}"
        );
        let record = decode(
            &seed,
            &clmm_raw_results(fee_word, tick_spacing_word),
            policy(SEED_FALLBACK, None),
        )
        .unwrap();
        assert_eq!(
            clmm_terms(&record),
            Some((400, 400, 50)),
            "seed fallback takes the seed's values, not truncated words"
        );
    }

    #[test]
    fn a_non_positive_tick_spacing_read_is_refused_with_e6001_under_fail_closed() {
        let seed = cl_seed(Address::repeat_byte(0xA1));
        for spacing in [0_i32, -10] {
            let results = clmm_raw_results(500_u32.abi_encode(), spacing.abi_encode());
            let err = decode(&seed, &results, policy(FAIL_CLOSED, Some(3_000))).unwrap_err();
            assert_eq!(
                err,
                format!("E6001 tickSpacing() read {spacing}, which is not a positive tick spacing")
            );
            let err = decode(&seed, &results, policy(SEED_FALLBACK, None)).unwrap_err();
            assert_eq!(
                err, "AeroCL tickSpacing must be > 0",
                "the schema-1.x reason"
            );
        }
    }

    #[test]
    fn a_stable_word_that_is_no_bool_is_no_read() {
        let seed = solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Volatile);
        let mut results = solidly_results(None, None);
        if let Some(stable) = results.get_mut(1) {
            *stable = ok(U256::from(2_u8).abi_encode());
        }
        let err = decode(&seed, &results, policy(FAIL_CLOSED, Some(5_000))).unwrap_err();
        assert!(err.starts_with("E6001 POOL_TYPE() and stable()"), "{err}");
    }

    #[test]
    fn seed_fallback_keeps_the_schema_1_defaults() {
        let record = decode(
            &cl_seed(Address::repeat_byte(0xA1)),
            &clmm_results(cl_slot0(), None, None),
            policy(SEED_FALLBACK, None),
        )
        .unwrap();
        assert_eq!(
            clmm_terms(&record),
            Some((400, 400, 50)),
            "seed fee and spacing, capped at the fee"
        );

        let record = decode(
            &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Volatile),
            &solidly_results(None, None),
            policy(SEED_FALLBACK, None),
        )
        .unwrap();
        assert_eq!(
            solidly_terms(&record),
            Some((SolidlyCurveKind::Volatile, 3_000, 3_000))
        );
    }

    #[test]
    fn fail_closed_reads_every_parameter_and_stores_the_cap() {
        let record = decode(
            &cl_seed(Address::repeat_byte(0xA1)),
            &clmm_results(cl_slot0(), Some(500), Some(100)),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap();
        assert_eq!(
            clmm_terms(&record),
            Some((500, 3_000, 100)),
            "pinned reads, never the seed's 400/50"
        );

        let record = decode(
            &v3_seed(Address::repeat_byte(0xA1)),
            &clmm_results(v3_slot0(), Some(500), Some(10)),
            policy(FAIL_CLOSED, Some(500)),
        )
        .unwrap();
        assert_eq!(clmm_terms(&record), Some((500, 500, 10)));
    }

    #[test]
    fn a_cap_below_the_pinned_fee_is_refused_in_both_modes() {
        for strictness in [SEED_FALLBACK, FAIL_CLOSED] {
            let err = decode(
                &cl_seed(Address::repeat_byte(0xA1)),
                &clmm_results(cl_slot0(), Some(500), Some(100)),
                policy(strictness, Some(499)),
            )
            .unwrap_err();
            assert!(
                err.contains("fee cap 499 ppm is below the fee 500 ppm"),
                "{err}"
            );
        }
    }

    #[test]
    fn v2_curve_comes_from_pool_type() {
        for strictness in [SEED_FALLBACK, FAIL_CLOSED] {
            let record = decode(
                &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Volatile),
                &solidly_results(None, Some(b"V2_STABLE")),
                policy(strictness, Some(30_000)),
            )
            .unwrap();
            assert_eq!(
                solidly_terms(&record).map(|terms| terms.0),
                Some(SolidlyCurveKind::Stable),
                "POOL_TYPE() overrides the seed's curve"
            );
            let record = decode(
                &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Stable),
                &solidly_results(None, Some(b"V2_VOLATILE")),
                policy(strictness, Some(30_000)),
            )
            .unwrap();
            assert_eq!(
                solidly_terms(&record).map(|terms| terms.0),
                Some(SolidlyCurveKind::Volatile)
            );
            let err = decode(
                &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Stable),
                &solidly_results(None, Some(b"CL")),
                policy(strictness, Some(30_000)),
            )
            .unwrap_err();
            assert!(err.contains("POOL_TYPE() is 'CL'"), "{err}");
            let err = decode(
                &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Stable),
                &solidly_results(Some(false), Some(b"V2_STABLE")),
                policy(strictness, Some(30_000)),
            )
            .unwrap_err();
            assert!(err.contains("disagree"), "{err}");
        }
    }

    #[test]
    fn a_fail_closed_solidly_pool_charges_its_cap() {
        let record = decode(
            &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Volatile),
            &solidly_results(Some(false), None),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap();
        assert_eq!(
            solidly_terms(&record),
            Some((SolidlyCurveKind::Volatile, 5_000, 5_000)),
            "the seed's 3_000 ppm is never used under FailClosed"
        );
    }

    #[test]
    fn solidly_pass1_reads_pool_type_after_the_schema_1_reads() {
        let mut calls = Vec::new();
        super::append_pass1_calls(
            &solidly_seed(Address::repeat_byte(0xA1), SolidlyCurveKind::Stable),
            Chain::Base,
            FAIL_CLOSED,
            &mut calls,
        )
        .unwrap();
        let selectors: Vec<&[u8]> = calls
            .iter()
            .map(|call| call.call_data.get(..4).unwrap_or_default())
            .collect();
        assert_eq!(
            selectors,
            [
                &solidly_v2_abi::getReservesCall::SELECTOR[..],
                &solidly_v2_ext::stableCall::SELECTOR[..],
                &solidly_v2_ext::POOL_TYPECall::SELECTOR[..],
            ]
        );
    }

    // --- End to end against a loopback eRPC ----------------------------------------------
    //
    // These three tests carry their own small mock eRPC rather than reuse
    // `tests/indexer_integration.rs`'s `spawn_mock_erpc`: that file is not PR-36's to edit (PR-36
    // defect D15). They belong there once it is, beside the other mock-eRPC hydration tests.

    /// Pool code and `(target, calldata) -> return data` answers; any other call reverts.
    #[derive(Default)]
    struct MockChain {
        code: BTreeMap<Address, Vec<u8>>,
        answers: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
        /// Every address whose code was read, in order.
        code_reads: Mutex<Vec<Address>>,
    }

    impl MockChain {
        fn pool(&mut self, address: Address) {
            self.code
                .insert(address, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
        }

        fn answer(&mut self, target: Address, calldata: Vec<u8>, data: Vec<u8>) {
            self.answers.insert((target, calldata), data);
        }

        /// A CLMM pool answering `slot0` (`slot0` to `slot0_call`), `liquidity`, `fee` (unless
        /// `None`) and `tickSpacing`.
        fn clmm(
            &mut self,
            address: Address,
            slot0: (Vec<u8>, Vec<u8>),
            fee: Option<u32>,
            tick_spacing: i32,
        ) {
            self.pool(address);
            let (slot0_call, slot0_return) = slot0;
            let calls = [
                slot0_call,
                univ3_ext::liquidityCall {}.abi_encode(),
                univ3_ext::feeCall {}.abi_encode(),
                univ3_ext::tickSpacingCall {}.abi_encode(),
            ];
            for (call, result) in
                calls
                    .into_iter()
                    .zip(clmm_results(slot0_return, fee, Some(tick_spacing)))
            {
                if result.succeeded {
                    self.answer(address, call, result.return_data.to_vec());
                }
            }
        }

        fn solidly(&mut self, address: Address, pool_type: &[u8]) {
            self.pool(address);
            self.answer(
                address,
                solidly_v2_abi::getReservesCall {}.abi_encode(),
                (
                    U256::from(5_000_000u64),
                    U256::from(7_000_000u64),
                    U256::from(1u64),
                )
                    .abi_encode(),
            );
            self.answer(
                address,
                solidly_v2_ext::POOL_TYPECall {}.abi_encode(),
                pool_type_word(pool_type),
            );
        }

        fn pair(&mut self, address: Address) {
            self.pool(address);
            self.answer(
                address,
                uni_v2_abi::getReservesCall {}.abi_encode(),
                (
                    U256::from(9_000_000u64),
                    U256::from(9_000_000u64),
                    U256::from(1u64),
                )
                    .abi_encode(),
            );
            self.answer(
                address,
                univ2_ext::token0Call {}.abi_encode(),
                T0.abi_encode(),
            );
            self.answer(
                address,
                univ2_ext::token1Call {}.abi_encode(),
                T1.abi_encode(),
            );
        }

        /// The result of `method`, or `None` for a method the mock does not serve.
        fn respond(&self, method: &str, params: &[Value]) -> Option<Value> {
            let first = params.first();
            match method {
                "eth_getBlockByNumber" => {
                    let hdr = header();
                    Some(json!({
                        "number": format!("{:#x}", hdr.block_number),
                        "hash": format!("{:#x}", hdr.block_hash),
                        "parentHash": format!("{:#x}", hdr.parent_hash),
                        "nonce": "0x0000000000000000",
                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "stateRoot": format!("{:#x}", hdr.state_root),
                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "miner": "0x0000000000000000000000000000000000000000",
                        "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
                        "difficulty": "0x0",
                        "extraData": "0x",
                        "gasLimit": "0x1c9c380",
                        "gasUsed": "0x0",
                        "timestamp": format!("{:#x}", hdr.timestamp),
                        "baseFeePerGas": format!("{:#x}", hdr.base_fee_per_gas),
                        "transactions": [],
                        "uncles": []
                    }))
                }
                "eth_getCode" => {
                    let address = first
                        .and_then(Value::as_str)
                        .and_then(|text| text.parse::<Address>().ok())
                        .unwrap_or_default();
                    self.code_reads.lock().push(address);
                    let code = self.code.get(&address).cloned().unwrap_or_default();
                    Some(json!(AlloyBytes::from(code)))
                }
                "eth_call" => {
                    let input = first
                        .and_then(|tx| tx.get("input").or_else(|| tx.get("data")))
                        .and_then(Value::as_str)
                        .and_then(|text| text.parse::<AlloyBytes>().ok())
                        .unwrap_or_default();
                    let calls = aggregate3Call::abi_decode(&input).unwrap().calls;
                    let results: Vec<Result3> = calls
                        .into_iter()
                        .map(|call| {
                            let key = (call.target, call.callData.to_vec());
                            self.answers.get(&key).map_or(
                                Result3 {
                                    success: false,
                                    returnData: AlloyBytes::new(),
                                },
                                |data| Result3 {
                                    success: true,
                                    returnData: AlloyBytes::from(data.clone()),
                                },
                            )
                        })
                        .collect();
                    Some(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                        &results
                    ))))
                }
                _ => None,
            }
        }
    }

    /// Serves `chain` on a loopback port, one JSON-RPC request per connection.
    async fn serve(chain: Arc<MockChain>) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let chain = Arc::clone(&chain);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 8192];
                    let body = loop {
                        let read = stream.read(&mut buf).await.unwrap();
                        request.extend_from_slice(buf.get(..read).unwrap());
                        let text = String::from_utf8_lossy(&request).into_owned();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let length: usize = head
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse().unwrap())
                                })
                                .unwrap();
                            if body.len() >= length {
                                break body.to_owned();
                            }
                        }
                        assert!(read > 0, "connection closed mid-request");
                    };
                    let call: Value = serde_json::from_str(&body).unwrap();
                    let method = call.get("method").and_then(Value::as_str).unwrap();
                    let params = call
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                    let reply = chain.respond(method, &params).map_or_else(
                        || json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": method } }),
                        |result| json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                    )
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                });
            }
        });
        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        ))
        .unwrap();
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        ErpcClient::new(config).unwrap()
    }

    fn header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number: 64_184_800,
            block_hash: B256::repeat_byte(0x10),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x20),
            timestamp: 1_795_000_000,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    /// One pool per hydration outcome, the client, the seeds, the supplied caps and the chain.
    struct Scenario {
        client: ErpcClient,
        seeds: Vec<PoolSeed>,
        fee_caps: BTreeMap<Address, u32>,
        chain: Arc<MockChain>,
    }

    const CAPPED_CL: Address = Address::repeat_byte(0xC1);
    const POST_MERGER_V2: Address = Address::repeat_byte(0xC2);
    const FEELESS_V3: Address = Address::repeat_byte(0xC3);
    const UNCAPPED_CL: Address = Address::repeat_byte(0xC4);
    const PAIR: Address = Address::repeat_byte(0xC5);
    const UNDERCAPPED_CL: Address = Address::repeat_byte(0xC6);

    async fn scenario() -> Scenario {
        let mut chain = MockChain::default();
        let cl = || (slipstream_ext::slot0Call {}.abi_encode(), cl_slot0());
        let v3 = (uni_v3_abi::slot0Call {}.abi_encode(), v3_slot0());
        chain.clmm(CAPPED_CL, cl(), Some(500), 100);
        chain.solidly(POST_MERGER_V2, b"V2_STABLE");
        chain.clmm(FEELESS_V3, v3, None, 10);
        chain.clmm(UNCAPPED_CL, cl(), Some(500), 100);
        chain.pair(PAIR);
        chain.clmm(UNDERCAPPED_CL, cl(), Some(500), 100);
        let seeds = vec![
            cl_seed(CAPPED_CL),
            solidly_seed(POST_MERGER_V2, SolidlyCurveKind::Volatile),
            v3_seed(FEELESS_V3),
            cl_seed(UNCAPPED_CL),
            v2_seed(PAIR),
            cl_seed(UNDERCAPPED_CL),
        ];
        let fee_caps = BTreeMap::from([
            (CAPPED_CL, 3_000),
            (POST_MERGER_V2, 5_000),
            (FEELESS_V3, 3_000),
            (PAIR, 3_000),
            (UNDERCAPPED_CL, 100),
        ]);
        let chain = Arc::new(chain);
        Scenario {
            client: serve(Arc::clone(&chain)).await,
            seeds,
            fee_caps,
            chain,
        }
    }

    fn config() -> HydrationConfig {
        HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..HydrationConfig::new(Chain::Base)
        }
    }

    fn rejection(report: &super::HydrationReport, address: Address) -> Option<&str> {
        report
            .rejected_pools
            .iter()
            .find(|record| record.address == address)
            .map(|record| record.reason.as_ref())
    }

    #[tokio::test]
    async fn fail_closed_hydrates_only_fully_read_capped_pools() {
        let Scenario {
            client,
            seeds,
            fee_caps,
            chain,
        } = scenario().await;
        let tokens = token_seeds();
        let request = HydrationRequest {
            config: config(),
            strictness: FAIL_CLOSED,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };
        let report = hydrate_pool_snapshot_with(&client, &header(), &request)
            .await
            .unwrap();

        assert_eq!(report.hydrated_pools, 3, "{:?}", report.rejected_pools);
        let snap = &report.snapshot;
        assert_eq!(snap.aero_cl.addresses.len(), 1);
        assert_eq!(snap.aero_cl.fee_ppm, vec![500]);
        assert_eq!(snap.aero_cl.fee_cap_ppm, vec![3_000]);
        assert_eq!(snap.aero_cl.tick_spacing, vec![100]);
        assert_eq!(snap.aero_cl.replay_fee_ppm(0), Some(500));
        assert_eq!(snap.aero_v2.curve_kind, vec![SolidlyCurveKind::Stable]);
        assert_eq!(snap.aero_v2.fee_ppm, vec![5_000]);
        assert_eq!(snap.aero_v2.fee_cap_ppm, vec![5_000]);
        assert_eq!(snap.uni_v2.pool_ids.len(), 1);
        assert_eq!(snap.uni_v3.pool_ids.len(), 0);

        assert!(
            rejection(&report, FEELESS_V3).is_some_and(|r| r.starts_with("E6001 fee()")),
            "{:?}",
            report.rejected_pools
        );
        assert!(
            rejection(&report, UNCAPPED_CL).is_some_and(|r| r.contains("no fee cap supplied")),
            "{:?}",
            report.rejected_pools
        );
        assert!(
            rejection(&report, UNDERCAPPED_CL).is_some_and(|r| r.contains("below the fee 500")),
            "{:?}",
            report.rejected_pools
        );
        let mut tags: Vec<PoolKindTag> = report
            .rejected_pools
            .iter()
            .map(|record| record.protocol_tag)
            .collect();
        tags.sort_unstable();
        assert_eq!(
            tags,
            [PoolKindTag::UniV3, PoolKindTag::AeroCl, PoolKindTag::AeroCl],
            "every refused pool is recorded once"
        );
        assert!(
            report
                .rejected_pools
                .iter()
                .all(|record| record.code == Some(DiagCode::E6001)),
            "every fail-closed refusal carries E6001: {:?}",
            report.rejected_pools
        );
        let code_reads = chain.code_reads.lock();
        assert!(
            !code_reads.contains(&UNCAPPED_CL),
            "a pool refused for its fee cap costs no read: {code_reads:?}"
        );
        assert!(code_reads.contains(&CAPPED_CL), "{code_reads:?}");
        assert!(code_reads.contains(&PAIR), "{code_reads:?}");
    }

    #[tokio::test]
    async fn seed_fallback_hydrates_every_pool_and_caps_uncapped_ones_at_their_fee() {
        let Scenario {
            client,
            seeds,
            fee_caps,
            ..
        } = scenario().await;
        let tokens = token_seeds();
        let request = HydrationRequest {
            config: config(),
            strictness: SEED_FALLBACK,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };
        let report = hydrate_pool_snapshot_with(&client, &header(), &request)
            .await
            .unwrap();

        assert_eq!(report.hydrated_pools, 5, "{:?}", report.rejected_pools);
        assert!(
            rejection(&report, UNDERCAPPED_CL).is_some_and(|r| r.contains("below the fee 500")),
            "a cap below the pinned fee is refused in both modes"
        );
        let snap = &report.snapshot;
        assert_eq!(snap.aero_cl.fee_ppm, vec![500, 500]);
        assert_eq!(snap.aero_cl.fee_cap_ppm, vec![3_000, 500]);
        assert_eq!(
            snap.uni_v3.fee_ppm,
            vec![3_000],
            "seed fee fills the failed fee() read"
        );
        assert_eq!(snap.uni_v3.fee_cap_ppm, vec![3_000]);
        assert_eq!(snap.aero_v2.curve_kind, vec![SolidlyCurveKind::Stable]);
        assert_eq!(
            snap.aero_v2.fee_ppm,
            vec![3_000],
            "seed fee under SeedFallback"
        );
        assert_eq!(snap.aero_v2.fee_cap_ppm, vec![5_000]);
        assert_eq!(snap.uni_v2.pool_ids.len(), 1);
    }

    #[tokio::test]
    async fn schema_1_hydration_is_seed_fallback_without_caps() {
        let Scenario { client, seeds, .. } = scenario().await;
        let tokens = token_seeds();
        let report = hydrate_pool_snapshot(&client, &header(), &config(), &tokens, &seeds, None)
            .await
            .unwrap();
        assert_eq!(report.hydrated_pools, 6, "{:?}", report.rejected_pools);
        let snap = &report.snapshot;
        assert_eq!(snap.aero_cl.fee_cap_ppm, snap.aero_cl.fee_ppm);
        assert_eq!(snap.uni_v3.fee_cap_ppm, snap.uni_v3.fee_ppm);
        assert_eq!(snap.aero_v2.fee_cap_ppm, snap.aero_v2.fee_ppm);
        snap.aero_cl.fee_caps().check(PoolKindTag::AeroCl).unwrap();
    }

    // --- 9-Family FailClosed coverage ----------------------------------------------------

    fn v2_results(token0: Option<Address>, token1: Option<Address>) -> Vec<MulticallResult> {
        vec![
            ok((
                U256::from(10_000_000u64),
                U256::from(20_000_000u64),
                U256::from(1u64),
            )
                .abi_encode()),
            token0.map_or_else(reverted, |addr| ok(addr.abi_encode())),
            token1.map_or_else(reverted, |addr| ok(addr.abi_encode())),
        ]
    }

    fn v4_results(sqrt_price_x96: U256, lp_fee: u32, liquidity: u128) -> Vec<MulticallResult> {
        vec![
            ok((
                sqrt_price_x96,
                alloy_primitives::I256::ZERO,
                U256::ZERO,
                U256::from(lp_fee),
            )
                .abi_encode()),
            ok(liquidity.abi_encode()),
        ]
    }

    fn curve_results(
        initial_a: u64,
        rate1: U256,
        fee: u64,
        offpeg_mult: u64,
        admin_fee: u64,
    ) -> Vec<MulticallResult> {
        let wad = U256::from(1_000_000_000_000_000_000u128);
        vec![
            ok(U256::from(5_000_000u64).abi_encode()),
            ok(U256::from(5_000_000u64).abi_encode()),
            ok(vec![wad, rate1].abi_encode()),
            ok(U256::from(initial_a).abi_encode()),
            ok(U256::from(initial_a).abi_encode()),
            ok(U256::from(1_700_000_000u64).abi_encode()),
            ok(U256::from(1_700_000_000u64).abi_encode()),
            ok(U256::from(fee).abi_encode()),
            ok(U256::from(offpeg_mult).abi_encode()),
            ok(U256::from(admin_fee).abi_encode()),
        ]
    }

    fn balancer_v3_weighted_results(weights: &[U256], swap_fee_wad: u64) -> Vec<MulticallResult> {
        let wad = U256::from(1_000_000_000_000_000_000u128);
        let token_infos = vec![
            balancer_ext::TokenInfo {
                tokenType: 0,
                rateProvider: Address::ZERO,
                paysYieldFees: false,
            },
            balancer_ext::TokenInfo {
                tokenType: 0,
                rateProvider: Address::ZERO,
                paysYieldFees: false,
            },
        ];
        vec![
            ok(balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                &balancer_ext::getPoolTokenInfoReturn {
                    tokens: vec![T0, T1],
                    tokenInfo: token_infos,
                    balancesRaw: vec![U256::from(1_000_000u64), U256::from(1_000_000u64)],
                    lastBalancesLiveScaled18: vec![wad, wad],
                },
            )),
            ok(weights.to_vec().abi_encode()),
            ok(balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
                &balancer_ext::getPoolTokenRatesReturn {
                    decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                    tokenRates: vec![wad, wad],
                },
            )),
            ok(U256::from(swap_fee_wad).abi_encode()),
            reverted(),
        ]
    }

    fn pendle_results(expiry: u64, total_pt: i128, ln_fee_rate_root: u64) -> Vec<MulticallResult> {
        let state = pendle_ext::MarketState {
            totalPt: alloy_primitives::I256::try_from(total_pt).unwrap(),
            totalSy: alloy_primitives::I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
            totalLp: alloy_primitives::I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
            treasury: Address::repeat_byte(0xFE),
            scalarRoot: alloy_primitives::I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
            expiry: U256::from(expiry),
            lnFeeRateRoot: U256::from(ln_fee_rate_root),
            reserveFeePercent: U256::from(80u64),
            lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
        };
        vec![
            ok(pendle_ext::readStateCall::abi_encode_returns(&state)),
            ok(U256::from(1_000_000_000_000_000_000u128).abi_encode()),
        ]
    }

    fn erc4626_results(
        total_assets: U256,
        total_supply: U256,
        max_deposit: Option<U256>,
        underlying_balance: Option<U256>,
    ) -> Vec<MulticallResult> {
        vec![
            ok(total_assets.abi_encode()),
            ok(total_supply.abi_encode()),
            max_deposit.map_or_else(reverted, |v| ok(v.abi_encode())),
            underlying_balance.map_or_else(reverted, |v| ok(v.abi_encode())),
        ]
    }

    #[test]
    fn fail_closed_uni_v2_verifies_tokens_and_fee_cap() {
        let seed = v2_seed(Address::repeat_byte(0xE1));
        assert!(
            decode(
                &seed,
                &v2_results(Some(T0), Some(T1)),
                policy(FAIL_CLOSED, Some(3_000))
            )
            .is_ok()
        );

        let err = decode(
            &seed,
            &v2_results(Some(T1), Some(T1)),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.contains("token0/token1"), "{err}");

        let err = decode(
            &seed,
            &v2_results(None, Some(T1)),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.contains("token0"), "{err}");

        let fee_caps = BTreeMap::from([(Address::repeat_byte(0xE1), 2_999)]);
        let tokens = token_seeds();
        let req = HydrationRequest {
            config: HydrationConfig::new(Chain::Base),
            strictness: FAIL_CLOSED,
            tokens: &tokens,
            pools: &[],
            fee_caps: &fee_caps,
            registry: None,
        };
        assert_eq!(
            PoolAdmission::admit(&seed, &req),
            Err(PoolRejection::FeeCapBelowFee {
                fee_cap_ppm: 2_999,
                fee_ppm: 3_000
            })
        );
    }

    #[test]
    fn fail_closed_uni_v4_enforces_hook_policy_dynamic_fee_and_slot0() {
        let hookless = v4_seed(3_000, Address::ZERO, HookPolicy::Hookless);
        let sqrt1 = U256::from(1u128 << 96);
        assert!(
            decode(
                &hookless,
                &v4_results(sqrt1, 3_000, 1_000_000),
                policy(FAIL_CLOSED, Some(3_000))
            )
            .is_ok()
        );

        let err = decode(
            &hookless,
            &v4_results(sqrt1, 500, 1_000_000),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.contains("lpFee"), "{err}");

        let err = decode(
            &hookless,
            &v4_results(U256::ZERO, 3_000, 1_000_000),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.contains("sqrtPriceX96"), "{err}");

        let hook_addr = Address::repeat_byte(0x77);
        let dyn_allowed = v4_seed(
            UNIV4_DYNAMIC_FEE_FLAG,
            hook_addr,
            HookPolicy::AllowlistedDeterministic(1),
        );
        assert!(
            decode(
                &dyn_allowed,
                &v4_results(sqrt1, 2_500, 1_000_000),
                policy(FAIL_CLOSED, Some(3_000))
            )
            .is_ok()
        );
        let err = decode(
            &dyn_allowed,
            &v4_results(sqrt1, 3_500, 1_000_000),
            policy(FAIL_CLOSED, Some(3_000)),
        )
        .unwrap_err();
        assert!(err.contains("below the fee 3500"), "{err}");

        let tokens = token_seeds();
        for (bad_seed, expected) in [
            (
                v4_seed(3_000, hook_addr, HookPolicy::Denied),
                PoolRejection::UniV4HookRejected(HookPolicy::Denied),
            ),
            (
                v4_seed(3_000, hook_addr, HookPolicy::SimulationBounded),
                PoolRejection::UniV4HookRejected(HookPolicy::SimulationBounded),
            ),
            (
                v4_seed(3_000, hook_addr, HookPolicy::Hookless),
                PoolRejection::UniV4HookPolicyMismatch,
            ),
            (
                v4_seed(
                    3_000,
                    Address::ZERO,
                    HookPolicy::AllowlistedDeterministic(1),
                ),
                PoolRejection::UniV4HookPolicyMismatch,
            ),
            (
                v4_seed(UNIV4_DYNAMIC_FEE_FLAG, Address::ZERO, HookPolicy::Hookless),
                PoolRejection::UniV4DynamicFeeUnpermitted,
            ),
        ] {
            let caps = BTreeMap::from([(bad_seed.fee_cap_address().unwrap(), 10_000)]);
            let req = HydrationRequest {
                config: HydrationConfig::new(Chain::Base),
                strictness: FAIL_CLOSED,
                tokens: &tokens,
                pools: &[],
                fee_caps: &caps,
                registry: None,
            };
            assert_eq!(PoolAdmission::admit(&bad_seed, &req), Err(expected));
        }
    }

    #[test]
    fn fail_closed_curve_ng_validates_amp_rates_and_effective_fee_cap() {
        let seed = curve_seed(Address::repeat_byte(0xE2));
        let wad = U256::from(1_000_000_000_000_000_000u128);
        // fee = 4_000_000 (4 bps = 400 ppm), offpeg_mult = 2e10 -> effective = 800 ppm
        assert!(
            decode(
                &seed,
                &curve_results(200, wad, 4_000_000, 20_000_000_000, 5_000_000_000),
                policy(FAIL_CLOSED, Some(800)),
            )
            .is_ok()
        );
        // Effective fee 800 ppm exceeds 799 cap
        let err = decode(
            &seed,
            &curve_results(200, wad, 4_000_000, 20_000_000_000, 5_000_000_000),
            policy(FAIL_CLOSED, Some(799)),
        )
        .unwrap_err();
        assert!(err.contains("below the fee 800"), "{err}");
        // Zero amplification
        let err = decode(
            &seed,
            &curve_results(0, wad, 4_000_000, 10_000_000_000, 0),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap_err();
        assert!(err.contains("initial_A"), "{err}");
        // Zero stored rate
        let err = decode(
            &seed,
            &curve_results(200, U256::ZERO, 4_000_000, 10_000_000_000, 0),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap_err();
        assert!(err.contains("stored_rates"), "{err}");
    }

    #[test]
    fn fail_closed_balancer_validates_weight_sum_and_fee_cap() {
        let seed = balancer_seed(Address::repeat_byte(0xE3));
        let half = U256::from(500_000_000_000_000_000u128);
        let fee_30bps_wad = 3_000_000_000_000_000u64; // 3_000 ppm
        assert!(
            decode(
                &seed,
                &balancer_v3_weighted_results(&[half, half], fee_30bps_wad),
                policy(FAIL_CLOSED, Some(3_000)),
            )
            .is_ok()
        );
        let err = decode(
            &seed,
            &balancer_v3_weighted_results(&[half, half], fee_30bps_wad),
            policy(FAIL_CLOSED, Some(2_999)),
        )
        .unwrap_err();
        assert!(err.contains("below the fee 3000"), "{err}");
        let err = decode(
            &seed,
            &balancer_v3_weighted_results(
                &[half, U256::from(400_000_000_000_000_000u128)],
                fee_30bps_wad,
            ),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap_err();
        assert!(err.contains("sum to 1e18"), "{err}");
    }

    #[test]
    fn fail_closed_pendle_rejects_expired_zero_reserves_and_high_fee() {
        let seed = pendle_seed(Address::repeat_byte(0xE4));
        let future_expiry = TEST_BLOCK_TIMESTAMP + 86_400;
        let ln_fee = 1_000_000_000_000_000u64; // 1_000 ppm
        assert!(
            decode(
                &seed,
                &pendle_results(future_expiry, 1_000_000_000_000_000_000, ln_fee),
                policy(FAIL_CLOSED, Some(1_000)),
            )
            .is_ok()
        );
        // Expired market at pinned timestamp
        let err = decode(
            &seed,
            &pendle_results(TEST_BLOCK_TIMESTAMP, 1_000_000_000_000_000_000, ln_fee),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap_err();
        assert!(err.contains("expired"), "{err}");
        // Zero PT reserves
        let err = decode(
            &seed,
            &pendle_results(future_expiry, 0, ln_fee),
            policy(FAIL_CLOSED, Some(5_000)),
        )
        .unwrap_err();
        assert!(err.contains("non-positive reserves"), "{err}");
        // Fee cap exceeded
        let err = decode(
            &seed,
            &pendle_results(future_expiry, 1_000_000_000_000_000_000, ln_fee),
            policy(FAIL_CLOSED, Some(999)),
        )
        .unwrap_err();
        assert!(err.contains("below the fee 1000"), "{err}");
    }

    #[test]
    fn fail_closed_erc4626_rejects_paused_reverting_limits_degenerate_ratio_and_high_fee() {
        let seed = erc4626_seed(Address::repeat_byte(0xE5));
        let one_e18 = U256::from(1_000_000_000_000_000_000u128);
        assert!(
            decode(
                &seed,
                &erc4626_results(one_e18, one_e18, Some(one_e18), Some(one_e18)),
                policy(FAIL_CLOSED, Some(1_500)),
            )
            .is_ok()
        );
        // Reverting maxDeposit fails closed
        let err = decode(
            &seed,
            &erc4626_results(one_e18, one_e18, None, Some(one_e18)),
            policy(FAIL_CLOSED, Some(1_500)),
        )
        .unwrap_err();
        assert!(err.contains("maxDeposit"), "{err}");
        // Reverting asset.balanceOf(vault) fails closed
        let err = decode(
            &seed,
            &erc4626_results(one_e18, one_e18, Some(one_e18), None),
            policy(FAIL_CLOSED, Some(1_500)),
        )
        .unwrap_err();
        assert!(err.contains("balanceOf"), "{err}");
        // Degenerate zero supply with non-zero assets fails closed
        let err = decode(
            &seed,
            &erc4626_results(one_e18, U256::ZERO, Some(one_e18), Some(one_e18)),
            policy(FAIL_CLOSED, Some(1_500)),
        )
        .unwrap_err();
        assert!(err.contains("degenerate"), "{err}");
        // FullyPaused rejected at admission
        let paused = PoolSeed::Erc4626 {
            vault: Address::repeat_byte(0xE6),
            asset: T0,
            share: T1,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::FullyPaused,
            expected_codehash: None,
        };
        let caps = BTreeMap::from([(Address::repeat_byte(0xE6), 1_000)]);
        let tokens = token_seeds();
        let req = HydrationRequest {
            config: HydrationConfig::new(Chain::Base),
            strictness: FAIL_CLOSED,
            tokens: &tokens,
            pools: &[],
            fee_caps: &caps,
            registry: None,
        };
        assert_eq!(
            PoolAdmission::admit(&paused, &req),
            Err(PoolRejection::Erc4626Paused(VaultPauseState::FullyPaused))
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end 9-family FailClosed hydration fixture wiring all 9 protocol families"
    )]
    #[tokio::test]
    async fn all_nine_families_hydrate_under_fail_closed_with_typed_fee_cap_keys() {
        let mut chain = MockChain::default();
        let p_v2 = Address::repeat_byte(0x91);
        let p_aero_v2 = Address::repeat_byte(0x92);
        let p_v3 = Address::repeat_byte(0x93);
        let p_aero_cl = Address::repeat_byte(0x94);
        let p_v4_mgr = Address::repeat_byte(0x95);
        let p_v4_view = Address::repeat_byte(0x96);
        let p_v4_hook = Address::repeat_byte(0x97);
        let p_curve = Address::repeat_byte(0x98);
        let p_bal = Address::repeat_byte(0x99);
        let p_bal_vault = Address::repeat_byte(0x9A);
        let p_pendle = Address::repeat_byte(0x9B);
        let p_pendle_router = Address::repeat_byte(0x9C);
        let p_vault = Address::repeat_byte(0x9D);

        chain.pair(p_v2);
        chain.solidly(p_aero_v2, b"V2_STABLE");
        chain.clmm(
            p_v3,
            (uni_v3_abi::slot0Call {}.abi_encode(), v3_slot0()),
            Some(500),
            10,
        );
        chain.clmm(
            p_aero_cl,
            (slipstream_ext::slot0Call {}.abi_encode(), cl_slot0()),
            Some(400),
            50,
        );

        // UniV4 (verified StateView, PoolManager, and AllowlistedDeterministic Hook bytecode)
        chain.pool(p_v4_view);
        chain.pool(p_v4_mgr);
        chain.pool(p_v4_hook);
        let v4_key = UniV4PoolKey {
            currency0: AddressBytes::from(T0),
            currency1: AddressBytes::from(T1),
            fee: UNIV4_DYNAMIC_FEE_FLAG,
            tick_spacing: 60,
            hooks: AddressBytes::from(p_v4_hook),
        };
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        chain.answer(
            p_v4_view,
            uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
            (
                U256::from(1u128 << 96),
                alloy_primitives::I256::ZERO,
                U256::ZERO,
                U256::from(2_000u32),
            )
                .abi_encode(),
        );
        chain.answer(
            p_v4_view,
            uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
            1_000_000u128.abi_encode(),
        );

        // CurveNg
        chain.pool(p_curve);
        let wad = U256::from(1_000_000_000_000_000_000u128);
        chain.answer(
            p_curve,
            curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::balancesCall {
                i: U256::from(1u64),
            }
            .abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::stored_ratesCall {}.abi_encode(),
            vec![wad, wad].abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::initial_ACall {}.abi_encode(),
            U256::from(200u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::future_ACall {}.abi_encode(),
            U256::from(200u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::initial_A_timeCall {}.abi_encode(),
            U256::from(1_700_000_000u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::future_A_timeCall {}.abi_encode(),
            U256::from(1_700_000_000u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::feeCall {}.abi_encode(),
            U256::from(4_000_000u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
            U256::from(20_000_000_000u64).abi_encode(),
        );
        chain.answer(
            p_curve,
            curve_ng_ext::admin_feeCall {}.abi_encode(),
            U256::from(5_000_000_000u64).abi_encode(),
        );

        // Balancer V3
        chain.pool(p_bal);
        let half = U256::from(500_000_000_000_000_000u128);
        let bal_answers = balancer_v3_weighted_results(&[half, half], 3_000_000_000_000_000);
        chain.answer(
            p_bal_vault,
            balancer_ext::getHooksConfigCall { pool: p_bal }.abi_encode(),
            (
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                Address::ZERO,
            )
                .abi_encode(),
        );
        chain.answer(
            p_bal_vault,
            balancer_ext::getPoolTokenInfoCall { pool: p_bal }.abi_encode(),
            bal_answers.first().unwrap().return_data.to_vec(),
        );
        chain.answer(
            p_bal,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
            bal_answers.get(1).unwrap().return_data.to_vec(),
        );
        chain.answer(
            p_bal_vault,
            balancer_ext::getPoolTokenRatesCall { pool: p_bal }.abi_encode(),
            bal_answers.get(2).unwrap().return_data.to_vec(),
        );
        chain.answer(
            p_bal_vault,
            balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal }.abi_encode(),
            bal_answers.get(3).unwrap().return_data.to_vec(),
        );

        // Pendle
        chain.pool(p_pendle);
        let p_answers = pendle_results(
            TEST_BLOCK_TIMESTAMP + 86_400,
            1_000_000_000_000_000_000,
            1_000_000_000_000_000,
        );
        chain.answer(
            p_pendle,
            pendle_ext::readStateCall {
                router: p_pendle_router,
            }
            .abi_encode(),
            p_answers.first().unwrap().return_data.to_vec(),
        );
        chain.answer(
            T0,
            pendle_abi::exchangeRateCall {}.abi_encode(),
            p_answers.get(1).unwrap().return_data.to_vec(),
        );

        // ERC-4626
        let mut preview_calls = Vec::new();
        super::native::append_vault_spread_calls(p_vault, 18, 6, &mut preview_calls);
        for (index, call) in preview_calls.into_iter().enumerate() {
            let gross = 100_000_000u64 * if index < 4 { 1 } else { 10 };
            let result = match index % 4 {
                1 => gross * 9_995 / 10_000,
                3 => gross * 9_990 / 10_000,
                _ => gross,
            };
            chain.answer(
                p_vault,
                call.call_data.to_vec(),
                U256::from(result).abi_encode(),
            );
        }
        chain.pool(p_vault);
        chain.answer(
            p_vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            wad.abi_encode(),
        );
        chain.answer(
            p_vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            wad.abi_encode(),
        );
        chain.answer(
            p_vault,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            wad.abi_encode(),
        );
        chain.answer(
            T0,
            erc20_abi::balanceOfCall { account: p_vault }.abi_encode(),
            wad.abi_encode(),
        );

        let seeds = vec![
            v2_seed(p_v2),
            solidly_seed(p_aero_v2, SolidlyCurveKind::Volatile),
            v3_seed(p_v3),
            cl_seed(p_aero_cl),
            PoolSeed::UniV4 {
                state_view: p_v4_view,
                pool_manager: p_v4_mgr,
                pool_key: v4_key,
                hook_policy: HookPolicy::AllowlistedDeterministic(1),
                tick_window_words: 0,
                expected_codehash: None,
            },
            curve_seed(p_curve),
            PoolSeed::Balancer {
                address: p_bal,
                vault_binding: BalancerVaultBinding::V3 { vault: p_bal_vault },
                tokens: vec![T0, T1],
                expected_codehash: None,
            },
            PoolSeed::Pendle {
                market: p_pendle,
                sy: T0,
                pt: T1,
                router: p_pendle_router,
                initial_anchor: 1_000_000_000_000_000_000,
                expected_codehash: None,
            },
            erc4626_seed(p_vault),
        ];

        let fee_caps_by_key = BTreeMap::from([
            (PoolFeeCapKey::Contract(p_v2), 3_000),
            (PoolFeeCapKey::Contract(p_aero_v2), 5_000),
            (PoolFeeCapKey::Contract(p_v3), 500),
            (PoolFeeCapKey::Contract(p_aero_cl), 400),
            (PoolFeeCapKey::UniV4PoolId(v4_id), 2_500),
            (PoolFeeCapKey::Contract(p_curve), 1_000),
            (PoolFeeCapKey::Contract(p_bal), 3_000),
            (PoolFeeCapKey::Contract(p_pendle), 1_000),
            (PoolFeeCapKey::Contract(p_vault), 1_500),
        ]);

        let client = serve(Arc::new(chain)).await;
        let tokens = token_seeds();
        let report = hydrate_pool_snapshot_with_fee_cap_keys(
            &client,
            &header(),
            config(),
            FAIL_CLOSED,
            &tokens,
            &seeds,
            &fee_caps_by_key,
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            report.hydrated_pools, 9,
            "all 9 PoolKindTag families must hydrate under FailClosed: {:?}",
            report.rejected_pools
        );
        assert_eq!(report.rejected_pools.len(), 0);
        let snap = &report.snapshot;
        assert_eq!(snap.uni_v2.pool_ids.len(), 1);
        assert_eq!(snap.aero_v2.pool_ids.len(), 1);
        assert_eq!(snap.uni_v3.pool_ids.len(), 1);
        assert_eq!(snap.aero_cl.pool_ids.len(), 1);
        assert_eq!(snap.uni_v4.clmm.pool_ids.len(), 1);
        assert_eq!(snap.curve_ng.pool_ids.len(), 1);
        assert_eq!(snap.balancer.pool_ids.len(), 1);
        assert_eq!(snap.pendle.pool_ids.len(), 1);
        assert_eq!(snap.erc4626.pool_ids.len(), 1);
        assert_eq!(snap.uni_v4.clmm.fee_cap_ppm, vec![2_500]);
    }

    #[test]
    fn compute_univ4_pool_id_stack_encoding_matches_alloy_abi_encode_across_boundaries() {
        use crate::IndexerError;
        use alloy_primitives::{Signed, Uint, keccak256};

        let fees: [u32; 10] = [
            0,
            1,
            100,
            500,
            3_000,
            10_000,
            0x007F_FFFF,
            UNIV4_DYNAMIC_FEE_FLAG,
            0x00FF_FFFE,
            0x00FF_FFFF,
        ];
        let tick_spacings: [i32; 13] = [
            -8_388_608, -8_388_607, -65_536, -200, -1, 0, 1, 10, 60, 200, 65_536, 8_388_606,
            8_388_607,
        ];
        let address_sets: [(Address, Address, Address); 3] = [
            (Address::ZERO, T0, Address::ZERO),
            (T0, T1, Address::repeat_byte(0x9a)),
            (
                Address::repeat_byte(0xff),
                Address::repeat_byte(0x01),
                Address::repeat_byte(0xde),
            ),
        ];

        let mut verified_count = 0usize;
        for &(currency0, currency1, hooks) in &address_sets {
            for &fee in &fees {
                for &tick_spacing in &tick_spacings {
                    let key = UniV4PoolKey {
                        currency0: AddressBytes::from(currency0),
                        currency1: AddressBytes::from(currency1),
                        fee,
                        tick_spacing,
                        hooks: AddressBytes::from(hooks),
                    };
                    let fast = compute_univ4_pool_id(&key).expect("in-range PoolKey must succeed");
                    let sol_key = uni_v4_abi::PoolKey {
                        currency0,
                        currency1,
                        fee: Uint::<24, 1>::try_from(fee).expect("valid uint24"),
                        tickSpacing: Signed::<24, 1>::try_from(tick_spacing).expect("valid int24"),
                        hooks,
                    };
                    let reference = keccak256(sol_key.abi_encode());
                    assert_eq!(
                        fast, reference,
                        "UniV4 PoolId mismatch for fee={fee:#x}, tick_spacing={tick_spacing}"
                    );
                    verified_count += 1;
                }
            }
        }
        assert_eq!(verified_count, 390);

        // Out-of-range fee and tick_spacing values must fail closed identically with Overflow.
        for bad_fee in [0x0100_0000_u32, 0x0100_0001, u32::MAX] {
            let key = UniV4PoolKey {
                currency0: AddressBytes::from(T0),
                currency1: AddressBytes::from(T1),
                fee: bad_fee,
                tick_spacing: 60,
                hooks: AddressBytes::from(Address::ZERO),
            };
            assert!(
                matches!(compute_univ4_pool_id(&key), Err(IndexerError::Overflow(_))),
                "out-of-range fee {bad_fee:#x} must be rejected"
            );
        }
        for bad_ts in [i32::MIN, -8_388_609, 8_388_608, i32::MAX] {
            let key = UniV4PoolKey {
                currency0: AddressBytes::from(T0),
                currency1: AddressBytes::from(T1),
                fee: 3_000,
                tick_spacing: bad_ts,
                hooks: AddressBytes::from(Address::ZERO),
            };
            assert!(
                matches!(compute_univ4_pool_id(&key), Err(IndexerError::Overflow(_))),
                "out-of-range tick_spacing {bad_ts} must be rejected"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity table covering every Pass-1 PoolSeed variant and >=8 coin fallback"
    )]
    fn pass1_static_and_slab_calldata_matches_sol_abi_encode() {
        use super::*;

        let addr = |b: u8| Address::repeat_byte(b);
        let b256 = |b: u8| B256::repeat_byte(b);
        let coins10: Vec<Address> = (1u8..=10u8).map(addr).collect();

        let cases: Vec<(PoolSeed, Chain, HydrationStrictness, Vec<MulticallRequest>)> = vec![
            (
                PoolSeed::UniV2 {
                    address: addr(0x01),
                    token0: addr(0x10),
                    token1: addr(0x11),
                    fee_bps: 30,
                    gas_overhead: 95_000,
                    expected_codehash: None,
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(addr(0x01), uni_v2_abi::getReservesCall {}.abi_encode()),
                    mc_allow(addr(0x01), univ2_ext::token0Call {}.abi_encode()),
                    mc_allow(addr(0x01), univ2_ext::token1Call {}.abi_encode()),
                ],
            ),
            (
                PoolSeed::AeroCl {
                    address: addr(0x02),
                    token0: addr(0x10),
                    token1: addr(0x11),
                    fee_ppm: 500,
                    tick_spacing: 10,
                    tick_window_words: 4,
                    expected_codehash: None,
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(addr(0x02), slipstream_ext::slot0Call {}.abi_encode()),
                    mc_allow(addr(0x02), univ3_ext::liquidityCall {}.abi_encode()),
                    mc_allow(addr(0x02), univ3_ext::feeCall {}.abi_encode()),
                    mc_allow(addr(0x02), univ3_ext::tickSpacingCall {}.abi_encode()),
                    mc_allow(
                        AERO_DYNAMIC_SWAP_FEE_HOOK_BASE,
                        solidly_v2_ext::dynamicFeeConfigCall { _pool: addr(0x02) }.abi_encode(),
                    ),
                ],
            ),
            (
                PoolSeed::UniV4 {
                    state_view: addr(0x03),
                    pool_manager: addr(0x04),
                    pool_key: UniV4PoolKey {
                        currency0: AddressBytes::from(addr(0x10)),
                        currency1: AddressBytes::from(addr(0x11)),
                        fee: 3_000,
                        tick_spacing: 60,
                        hooks: AddressBytes::from(Address::ZERO),
                    },
                    hook_policy: HookPolicy::Hookless,
                    tick_window_words: 4,
                    expected_codehash: None,
                },
                Chain::EthereumMainnet,
                HydrationStrictness::FailClosed,
                {
                    let pid = compute_univ4_pool_id(&UniV4PoolKey {
                        currency0: AddressBytes::from(addr(0x10)),
                        currency1: AddressBytes::from(addr(0x11)),
                        fee: 3_000,
                        tick_spacing: 60,
                        hooks: AddressBytes::from(Address::ZERO),
                    })
                    .expect("pool_id");
                    vec![
                        mc_allow(
                            addr(0x03),
                            uni_v4_abi::getSlot0Call { poolId: pid }.abi_encode(),
                        ),
                        mc_allow(
                            addr(0x03),
                            uni_v4_abi::getLiquidityCall { poolId: pid }.abi_encode(),
                        ),
                    ]
                },
            ),
            (
                // Exercises both static 0..8 table and >= 8 dynamic fallback for CurveNg + signed balances.
                PoolSeed::CurveNg {
                    address: addr(0x05),
                    coins: coins10.clone(),
                    expected_codehash: None,
                },
                Chain::EthereumMainnet,
                HydrationStrictness::FailClosed,
                {
                    let mut exp = Vec::new();
                    for i in 0..10usize {
                        exp.push(mc_allow(
                            addr(0x05),
                            curve_ng_ext::balancesCall { i: U256::from(i) }.abi_encode(),
                        ));
                    }
                    exp.extend([
                        mc_allow(addr(0x05), curve_ng_ext::stored_ratesCall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::initial_ACall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::future_ACall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::initial_A_timeCall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::future_A_timeCall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::feeCall {}.abi_encode()),
                        mc_allow(
                            addr(0x05),
                            curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
                        ),
                        mc_allow(addr(0x05), curve_ng_ext::admin_feeCall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::ACall {}.abi_encode()),
                        mc_allow(addr(0x05), curve_ng_ext::A_preciseCall {}.abi_encode()),
                        mc_allow(
                            addr(0x05),
                            curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
                        ),
                        mc_allow(addr(0x05), curve_crypto_ext::gammaCall {}.abi_encode()),
                    ]);
                    for i in 0..10i128 {
                        exp.push(mc_allow(
                            addr(0x05),
                            crate::abi_ext::curve_legacy::balancesCall { index: i }.abi_encode(),
                        ));
                    }
                    exp
                },
            ),
            (
                PoolSeed::CurveCrypto {
                    address: addr(0x06),
                    coins: coins10,
                    expected_codehash: None,
                },
                Chain::EthereumMainnet,
                HydrationStrictness::FailClosed,
                {
                    let mut exp = Vec::new();
                    for i in 0..10usize {
                        exp.push(mc_allow(
                            addr(0x06),
                            curve_ng_ext::balancesCall { i: U256::from(i) }.abi_encode(),
                        ));
                    }
                    exp.extend([
                        mc_allow(addr(0x06), curve_ng_ext::ACall {}.abi_encode()),
                        mc_allow(addr(0x06), curve_crypto_ext::gammaCall {}.abi_encode()),
                        mc_allow(addr(0x06), curve_crypto_ext::DCall {}.abi_encode()),
                        mc_allow(addr(0x06), curve_crypto_ext::mid_feeCall {}.abi_encode()),
                        mc_allow(addr(0x06), curve_crypto_ext::out_feeCall {}.abi_encode()),
                        mc_allow(addr(0x06), curve_crypto_ext::fee_gammaCall {}.abi_encode()),
                        mc_allow(addr(0x06), curve_crypto_ext::ADMIN_FEECall {}.abi_encode()),
                    ]);
                    for k in 0..9usize {
                        exp.push(mc_allow(
                            addr(0x06),
                            curve_crypto_ext::indexed_price_scale::price_scaleCall {
                                k: U256::from(k),
                            }
                            .abi_encode(),
                        ));
                    }
                    exp.extend([
                        mc_allow(addr(0x06), curve_ng_ext::admin_feeCall {}.abi_encode()),
                        mc_allow(
                            addr(0x06),
                            curve_crypto_ext::future_A_gamma_timeCall {}.abi_encode(),
                        ),
                    ]);
                    exp
                },
            ),
            (
                PoolSeed::Balancer {
                    address: addr(0x07),
                    vault_binding: BalancerVaultBinding::V3 { vault: addr(0x70) },
                    tokens: vec![addr(0x10), addr(0x11)],
                    expected_codehash: None,
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(
                        addr(0x70),
                        balancer_ext::getPoolTokenInfoCall { pool: addr(0x07) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x07),
                        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x70),
                        balancer_ext::getPoolTokenRatesCall { pool: addr(0x07) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x70),
                        balancer_ext::getStaticSwapFeePercentageCall { pool: addr(0x07) }
                            .abi_encode(),
                    ),
                    mc_allow(
                        addr(0x07),
                        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x07),
                        balancer_ext::computeCurrentVirtualBalancesCall {}.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x70),
                        balancer_ext::getHooksConfigCall { pool: addr(0x07) }.abi_encode(),
                    ),
                ],
            ),
            (
                PoolSeed::Erc4626 {
                    vault: addr(0x08),
                    asset: addr(0x10),
                    share: addr(0x08),
                    entry_fee_bps: 0,
                    exit_fee_bps: 0,
                    pause_state: VaultPauseState::Active,
                    expected_codehash: None,
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(addr(0x08), erc4626_abi::totalAssetsCall {}.abi_encode()),
                    mc_allow(addr(0x08), erc20_abi::totalSupplyCall {}.abi_encode()),
                    mc_allow(
                        addr(0x08),
                        erc4626_abi::maxDepositCall {
                            receiver: Address::ZERO,
                        }
                        .abi_encode(),
                    ),
                    mc_allow(
                        addr(0x10),
                        erc20_abi::balanceOfCall {
                            account: addr(0x08),
                        }
                        .abi_encode(),
                    ),
                ],
            ),
            (
                PoolSeed::DiscreteBin {
                    address: addr(0x09),
                    token0: addr(0x10),
                    token1: addr(0x11),
                    flavor: BinFlavor::MaverickV1V2,
                    bin_step: 10,
                    pool_key_id: b256(0x99),
                    bin_window: 32,
                    expected_codehash: None,
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(addr(0x09), discrete_bin_ext::getStateCall {}.abi_encode()),
                    mc_allow(
                        addr(0x09),
                        discrete_bin_ext::feeCall { tokenAIn: true }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x09),
                        discrete_bin_ext::feeCall { tokenAIn: false }.abi_encode(),
                    ),
                ],
            ),
            (
                PoolSeed::ShiftedCp {
                    address: addr(0x0A),
                    token0: addr(0x10),
                    token1: addr(0x11),
                    flavor: ShiftedFlavor::FluidDex,
                    fee_ppm_01: 100,
                    fee_ppm_10: 100,
                    expected_codehash: None,
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(
                        FLUID_DEX_RESERVES_RESOLVER,
                        shifted_cp_ext::getPoolReservesAdjustedCall { pool: addr(0x0A) }
                            .abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0A),
                        shifted_cp_ext::readFromStorageCall {
                            slot: B256::from(U256::from(1u8).to_be_bytes::<32>()),
                        }
                        .abi_encode(),
                    ),
                ],
            ),
            (
                PoolSeed::ShiftedCp {
                    address: addr(0x0B),
                    token0: addr(0x10),
                    token1: addr(0x11),
                    flavor: ShiftedFlavor::CarbonAsym,
                    fee_ppm_01: 200,
                    fee_ppm_10: 200,
                    expected_codehash: None,
                },
                Chain::EthereumMainnet,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(
                        addr(0x0B),
                        shifted_cp_ext::strategiesByPairCall {
                            token0: addr(0x10),
                            token1: addr(0x11),
                            startIndex: U256::ZERO,
                            endIndex: U256::from(32),
                        }
                        .abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0B),
                        shifted_cp_ext::pairTradingFeePPMCall {
                            token0: addr(0x10),
                            token1: addr(0x11),
                        }
                        .abi_encode(),
                    ),
                ],
            ),
            (
                PoolSeed::ConvexBooster {
                    booster: addr(0x0C),
                    pid: u32::MAX,
                    lp_token: addr(0x10),
                    deposit_token: addr(0x11),
                    underlying_curve_pool: Address::ZERO,
                },
                Chain::EthereumMainnet,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(
                        addr(0x0C),
                        convex_ext::poolInfoCall {
                            pid: U256::from(u32::MAX),
                        }
                        .abi_encode(),
                    ),
                    mc_allow(addr(0x11), erc20_abi::totalSupplyCall {}.abi_encode()),
                ],
            ),
            (
                PoolSeed::WooFi {
                    address: addr(0x0D),
                    base: addr(0x10),
                    quote: addr(0x11),
                    second_base: Some(addr(0x12)),
                    oracle: addr(0x0E),
                },
                Chain::Base,
                HydrationStrictness::FailClosed,
                vec![
                    mc_allow(
                        addr(0x0D),
                        pmm_ext::tokenInfosCall { token: addr(0x11) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0D),
                        pmm_ext::tokenInfosCall { token: addr(0x10) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0E),
                        pmm_ext::stateCall { base: addr(0x10) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0E),
                        pmm_ext::decimalsCall { base: addr(0x10) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0D),
                        pmm_ext::tokenInfosCall { token: addr(0x12) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0E),
                        pmm_ext::stateCall { base: addr(0x12) }.abi_encode(),
                    ),
                    mc_allow(
                        addr(0x0E),
                        pmm_ext::decimalsCall { base: addr(0x12) }.abi_encode(),
                    ),
                ],
            ),
        ];

        for (seed, chain, strictness, expected) in cases {
            let mut actual = Vec::new();
            append_pass1_calls(&seed, chain, strictness, &mut actual).expect("append_pass1_calls");
            assert_eq!(actual.len(), expected.len());
            for (got, want) in actual.iter().zip(expected.iter()) {
                assert_eq!(got.target, want.target);
                assert_eq!(got.call_data, want.call_data);
                assert_eq!(got.failure_policy, want.failure_policy);
            }
        }
    }

    #[test]
    fn tick_lens_decode_into_matches_sol_and_rolls_back_on_adversarial_inputs() {
        use super::*;

        // Valid words across negative, zero, and positive word_pos + spacings (including non-standard 7).
        for &(word_pos, spacing) in &[
            (-100i16, 10i32),
            (-1, 60),
            (0, 1),
            (0, 7),
            (0, 200),
            (42, 50),
            (100, 100),
        ] {
            let lo = i32::from(word_pos) * 256;
            let mut populated = Vec::new();
            for &bit in &[0i32, 1, 63, 64, 127, 128, 254, 255] {
                let tick_idx = (lo + bit) * spacing;
                let Ok(tick_i24) = Signed::<24, 1>::try_from(tick_idx) else {
                    continue;
                };
                populated.push(univ3_ext::PopulatedTick {
                    tick: tick_i24,
                    liquidityNet: if bit % 2 == 0 { i128::MAX } else { i128::MIN },
                    liquidityGross: if bit == 64 {
                        0
                    } else {
                        u128::MAX - u128::try_from(bit).expect("non-negative bit")
                    },
                });
            }
            let encoded = univ3_ext::getPopulatedTicksInWordCall::abi_encode_returns(&populated);
            let mut out = vec![(999_999, 1, 1)];
            assert!(decode_tick_lens_word_into(
                &encoded, word_pos, spacing, &mut out
            ));
            let expected: Vec<(i32, i128, u128)> = populated
                .iter()
                .filter(|p| p.liquidityGross > 0)
                .map(|p| (p.tick.as_i32(), p.liquidityNet, p.liquidityGross))
                .collect();
            assert_eq!(out.first().copied(), Some((999_999, 1, 1)));
            assert_eq!(out.get(1..), Some(expected.as_slice()));
        }

        // Mid-word misaligned tick must fail AND truncate `out` back to pre-call sentinel!
        let bad_populated = vec![
            univ3_ext::PopulatedTick {
                tick: Signed::<24, 1>::try_from(0).expect("0"),
                liquidityNet: 10,
                liquidityGross: 10,
            },
            univ3_ext::PopulatedTick {
                tick: Signed::<24, 1>::try_from(256 * 10).expect("next word"),
                liquidityNet: 20,
                liquidityGross: 20,
            },
        ];
        let bad_encoded =
            univ3_ext::getPopulatedTicksInWordCall::abi_encode_returns(&bad_populated);
        let mut out = vec![(42, 7, 9)];
        assert!(!decode_tick_lens_word_into(&bad_encoded, 0, 10, &mut out));
        assert_eq!(out, vec![(42, 7, 9)]);

        // Empty, truncated, non-zero high offset bytes, >256 len, and non-positive spacing must fail cleanly.
        assert!(!decode_tick_lens_word_into(&[], 0, 10, &mut out));
        assert!(!decode_tick_lens_word_into(&[0u8; 31], 0, 10, &mut out));
        assert!(!decode_tick_lens_word_into(&[0u8; 64], 0, 0, &mut out));
        let mut dirty_offset = vec![0u8; 64];
        if let Some(first) = dirty_offset.first_mut() {
            *first = 1;
        }
        assert!(!decode_tick_lens_word_into(&dirty_offset, 0, 10, &mut out));
        let mut too_many = vec![0u8; 64 + 257 * 96];
        for (idx, val) in [(31usize, 32u8), (62, 1), (63, 1)] {
            if let Some(slot) = too_many.get_mut(idx) {
                *slot = val;
            }
        }
        assert!(!decode_tick_lens_word_into(&too_many, 0, 10, &mut out));
        assert_eq!(out, vec![(42, 7, 9)]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity across all 4 u64 bitmap limbs and exact tick/bin return length boundaries"
    )]
    fn bitmap_enqueue_and_direct_decoders_match_sol_at_limb_and_length_boundaries() {
        use super::*;

        // Exercise bits at every u64 limb boundary (0, 63, 64, 127, 128, 191, 192, 255) across
        // negative & positive word_pos for UniV3, UniV4, and Infinity CL.
        let targets = vec![
            ClmmPageTarget {
                tag: PoolKindTag::UniV3,
                flavor: ClmmFlavor::UniV3Q96,
                address: Address::repeat_byte(0x11),
                uni_v4_pool_id: None,
                infinity_pool_id: None,
                tick: 0,
                tick_spacing: 10,
                tick_window_words: 1,
            },
            ClmmPageTarget {
                tag: PoolKindTag::UniV4,
                flavor: ClmmFlavor::UniV3Q96,
                address: Address::repeat_byte(0x22),
                uni_v4_pool_id: Some(B256::repeat_byte(0x33)),
                infinity_pool_id: None,
                tick: 0,
                tick_spacing: 60,
                tick_window_words: 1,
            },
            ClmmPageTarget {
                tag: PoolKindTag::UniV3,
                flavor: ClmmFlavor::UniV3Q96,
                address: Address::repeat_byte(0x44),
                uni_v4_pool_id: None,
                infinity_pool_id: Some(B256::repeat_byte(0x55)),
                tick: 0,
                tick_spacing: 1,
                tick_window_words: 1,
            },
        ];
        let edge_bits: [usize; 8] = [0, 63, 64, 127, 128, 191, 192, 255];
        let mut word = U256::ZERO;
        for &b in &edge_bits {
            word.set_bit(b, true);
        }
        let word_bytes = Bytes::from(word.to_be_bytes::<32>().to_vec());
        let bitmap_meta = vec![
            BitmapCallMeta {
                target_idx: 0,
                word_pos: -1,
                tick_spacing: 10,
            },
            BitmapCallMeta {
                target_idx: 1,
                word_pos: 0,
                tick_spacing: 60,
            },
            BitmapCallMeta {
                target_idx: 2,
                word_pos: -128,
                tick_spacing: 1,
            },
        ];
        let bitmap_outputs = vec![
            MulticallResult {
                succeeded: true,
                return_data: word_bytes.clone(),
            },
            MulticallResult {
                succeeded: true,
                return_data: word_bytes.clone(),
            },
            MulticallResult {
                succeeded: true,
                return_data: word_bytes,
            },
        ];
        let mut pool_errors = vec![None; 3];
        let mut tick_reqs = Vec::new();
        let mut tick_meta = Vec::new();
        enqueue_ticks_from_bitmap_outputs(
            &targets,
            &bitmap_meta,
            &bitmap_outputs,
            &mut pool_errors,
            &mut tick_reqs,
            &mut tick_meta,
        )
        .expect("enqueue");
        assert!(pool_errors.iter().all(Option::is_none));
        assert_eq!(tick_reqs.len(), 24);
        for (req, meta) in tick_reqs.iter().zip(tick_meta.iter()) {
            let tick_i24 = Signed::<24, 1>::try_from(meta.tick_idx).expect("int24");
            let expected_data = if meta.infinity {
                singleton_ext::getPoolTickInfoCall {
                    id: B256::repeat_byte(0x55),
                    tick: tick_i24,
                }
                .abi_encode()
            } else if meta.tag == PoolKindTag::UniV4 {
                uni_v4_abi::getTickInfoCall {
                    poolId: B256::repeat_byte(0x33),
                    tick: tick_i24,
                }
                .abi_encode()
            } else {
                univ3_ext::ticksCall { tick: tick_i24 }.abi_encode()
            };
            assert_eq!(req.call_data.as_ref(), expected_data.as_slice());
        }

        // Exact length boundary verification for decode_tick_liquidity & decode_bin_reserves.
        let mk_meta = |tag: PoolKindTag, infinity: bool| TickCallMeta {
            target_idx: 0,
            tick_idx: 0,
            tag,
            infinity,
        };
        assert_eq!(
            decode_tick_liquidity(&mk_meta(PoolKindTag::UniV3, false), &[0u8; 255]),
            None
        );
        assert!(decode_tick_liquidity(&mk_meta(PoolKindTag::UniV3, false), &[0u8; 256]).is_some());
        assert_eq!(
            decode_tick_liquidity(&mk_meta(PoolKindTag::AeroCl, false), &[0u8; 255]),
            None
        );
        assert!(decode_tick_liquidity(&mk_meta(PoolKindTag::AeroCl, false), &[0u8; 256]).is_some());
        assert_eq!(
            decode_tick_liquidity(&mk_meta(PoolKindTag::UniV4, false), &[0u8; 127]),
            None
        );
        assert!(decode_tick_liquidity(&mk_meta(PoolKindTag::UniV4, false), &[0u8; 128]).is_some());
        assert_eq!(
            decode_tick_liquidity(&mk_meta(PoolKindTag::UniV3, true), &[0u8; 127]),
            None
        );
        assert!(decode_tick_liquidity(&mk_meta(PoolKindTag::UniV3, true), &[0u8; 128]).is_some());

        assert_eq!(
            decode_bin_reserves(BinFlavor::LiquidityBook, &[0u8; 63]),
            None
        );
        assert!(decode_bin_reserves(BinFlavor::LiquidityBook, &[0u8; 64]).is_some());
        assert_eq!(
            decode_bin_reserves(BinFlavor::PancakeInfinityBin, &[0u8; 127]),
            None
        );
        assert!(decode_bin_reserves(BinFlavor::PancakeInfinityBin, &[0u8; 128]).is_some());
        assert_eq!(
            decode_bin_reserves(BinFlavor::MaverickV1V2, &[0u8; 223]),
            None
        );
        assert!(decode_bin_reserves(BinFlavor::MaverickV1V2, &[0u8; 224]).is_some());

        // Differential check of encoded LiquidityBook / InfinityBin / Maverick bin reserves.
        let lb_raw =
            discrete_bin_ext::getBinCall::abi_encode_returns(&discrete_bin_ext::getBinReturn {
                binReserveX: 123_456_789_012_345_678u128,
                binReserveY: u128::MAX,
            });
        assert_eq!(
            decode_bin_reserves(BinFlavor::LiquidityBook, &lb_raw),
            Some((123_456_789_012_345_678u128, u128::MAX))
        );
        let mav_raw =
            discrete_bin_ext::getTickCall::abi_encode_returns(&discrete_bin_ext::getTickReturn {
                reserveA: 777u128,
                reserveB: 888u128,
                totalSupply: 999u128,
                binIdsByTick: [1, 2, 3, 4],
            });
        assert_eq!(
            decode_bin_reserves(BinFlavor::MaverickV1V2, &mav_raw),
            Some((777u128, 888u128))
        );
    }

    #[tokio::test]
    async fn dedup_parallel_bytecode_verification_matches_sequential_across_all_classes() {
        let mk_addr = |n: u32| -> Address {
            let mut b = [0u8; 20];
            if let Some(tail) = b.get_mut(16..20) {
                tail.copy_from_slice(&n.to_be_bytes());
            }
            Address::from(b)
        };
        let mk_clean_code = |seed: u8, len: usize| -> Bytes {
            // Valid PUSH1 + STOP sequence with varying trailing metadata bytes (no SELFDESTRUCT).
            let mut raw = vec![0x60u8; len];
            for i in (1..len).step_by(2) {
                if let Some(byte) = raw.get_mut(i) {
                    *byte = seed.wrapping_add(u8::try_from(i & 0x7F).unwrap_or(0));
                }
            }
            if let Some(last) = raw.last_mut() {
                *last = 0x00;
            }
            Bytes::from(raw)
        };

        let mut fetched_codes: BTreeMap<Address, Bytes> = BTreeMap::new();
        let mut impl_codes: BTreeMap<Address, Bytes> = BTreeMap::new();
        let shared_v2 = mk_clean_code(0x11, 4_096);
        let mut eip7702 = vec![0xEF, 0x01, 0x00];
        eip7702.extend_from_slice(mk_addr(999).as_slice());
        let eip7702 = Bytes::from(eip7702);
        let selfdestruct_code = Bytes::from(vec![0x60, 0x00, 0xFF]);

        // Duplicate clean factory bytecodes + distinct large bytecodes + empty + EIP-7702 + SELFDESTRUCT.
        for i in 0u32..120 {
            fetched_codes.insert(mk_addr(i), shared_v2.clone());
        }
        for i in 120u32..144 {
            fetched_codes.insert(
                mk_addr(i),
                mk_clean_code(u8::try_from(i & 0xFF).unwrap_or(0), 8_192),
            );
        }
        fetched_codes.insert(mk_addr(200), Bytes::new());
        fetched_codes.insert(mk_addr(201), eip7702.clone());
        fetched_codes.insert(mk_addr(202), selfdestruct_code.clone());
        impl_codes.insert(mk_addr(300), shared_v2.clone());
        impl_codes.insert(mk_addr(301), mk_clean_code(0x77, 12_288));
        impl_codes.insert(mk_addr(302), selfdestruct_code);
        impl_codes.insert(mk_addr(303), eip7702);
        impl_codes.insert(mk_addr(304), Bytes::new());

        let (impl_got, fetched_got) = super::evaluate_fetched_bytecodes_dedup_parallel(
            fetched_codes.clone(),
            impl_codes.clone(),
        )
        .await
        .expect("dedup parallel bytecode verification must succeed");

        let impl_want: Vec<(Address, super::BytecodeSafetyCheck)> = impl_codes
            .iter()
            .map(|(&addr, code)| (addr, super::check_single_bytecode_safety(code.as_ref())))
            .collect();
        assert_eq!(impl_got, impl_want, "impl bytecode check mismatch");

        assert_eq!(fetched_got.len(), fetched_codes.len());
        for (&addr, code) in &fetched_codes {
            let want = super::check_single_bytecode_safety(code.as_ref());
            assert_eq!(
                fetched_got.get(&addr).copied(),
                Some(want),
                "fetched bytecode check mismatch for {addr}"
            );
        }
    }
}
