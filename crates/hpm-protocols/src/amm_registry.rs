//! Zero-clone `const` 29-protocol live-RPC-verified AMM/DEX venue registry across Ethereum (`1`),
//! Base (`8453`), Optimism (`10`), and Arbitrum One (`42161`).
//!
//! Composes orthogonally with `contracts/manifest.toml` (`ContractRegistry`): Tier-1 execution and
//! custody contracts remain bytecode-pinned in `contracts/manifest.toml`, while this static table
//! serves as the single canonical zero-allocation source of truth for pair-directed discovery,
//! `Multicall3` hydration, Stage-3 singleton warm-gas + L1 DA byte modeling, and execution lowering
//! across all 29 verified protocols & versions.
//!
//! Strictly obeys workspace invariants:
//! - ZERO `.clone()` calls (`hpm-protocols` ceiling `0/0`), ZERO heap allocations on lookups
//! - ZERO unverified addresses (every address is manifest-pinned or live-RPC-verified on-chain)
//! - ZERO `dyn`, ZERO `unsafe`, ZERO `as` casts.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

use alloy_primitives::{Address, address};
use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::{AddressBytes, PoolKindTag, PoolVenueMeta};

/// Standalone pool (no shared singleton flash-accounting vault).
pub const SINGLETON_GROUP_NONE: u16 = 0;
/// Uniswap v4 singleton `PoolManager` flash-accounting group.
pub const SINGLETON_GROUP_UNIV4: u16 = 1;
/// Balancer v2 singleton `Vault` internal-balance group.
pub const SINGLETON_GROUP_BALANCER_V2: u16 = 2;
/// Balancer v3 singleton `Vault` transient-accounting group (also hosts Balancer v3 Gyroscope).
pub const SINGLETON_GROUP_BALANCER_V3: u16 = 3;
/// Ambient / `CrocSwap` singleton `CrocSwapDex` group.
pub const SINGLETON_GROUP_AMBIENT: u16 = 4;
/// Ekubo singleton `Core` flash-accounting group.
pub const SINGLETON_GROUP_EKUBO: u16 = 5;
/// `PancakeSwap` Infinity singleton `CLPoolManager` / `BinPoolManager` group.
pub const SINGLETON_GROUP_PANCAKE_INFINITY: u16 = 6;

// === Canonical Multi-Chain & Companion Verified Addresses ===

/// Aero.xyz v1.1.0 `MetaRouter` on Base (manifest-pinned).
pub const AERO_META_ROUTER_BASE: Address = address!("0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98");
/// Aero.xyz v1.1.0 `MetaQuoter` on Base (manifest-pinned).
pub const AERO_META_QUOTER_BASE: Address = address!("0x1dDfeC5058180C207F55BB77D95AcDd0d8227868");
/// Aero.xyz v1.1.0 `DynamicSwapFeeHook` on Base (manifest-pinned).
pub const AERO_DYNAMIC_SWAP_FEE_HOOK_BASE: Address =
    address!("0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434");

/// Curve `AddressProviderNG` canonical address across Ethereum, Base, Optimism, and Arbitrum.
pub const CURVE_ADDRESS_PROVIDER_NG: Address =
    address!("0x5ffe7FB82894076ECB99A30D6A32e969e6e35E98");
/// Curve legacy v1 `AddressProvider` address.
pub const CURVE_ADDRESS_PROVIDER_V1: Address =
    address!("0x0000000022D53366457F9d5E68Ec105046FC4383");

/// Balancer v2 singleton `Vault` across all 4 chains.
pub const BALANCER_V2_VAULT: Address = address!("0xBA12222222228d8Ba445958a75a0704d566BF2C8");
/// Balancer v3 singleton `Vault` across all 4 chains (Eth/Base manifest-pinned).
pub const BALANCER_V3_VAULT: Address = address!("0xbA1333333333a1BA1108E8412f11850A5C319bA9");
/// Balancer v3 Router on Base.
pub const BALANCER_V3_ROUTER_BASE: Address = address!("0x3f170631ed9821Ca51A59D996aB095162438DC10");

/// Pendle `RouterV4` Diamond canonical address across all 4 chains.
pub const PENDLE_ROUTER_V4: Address = address!("0x888888888889758F76e7103c6CbF23ABbF58F946");
/// Spectra v2 Router on Ethereum & Base.
pub const SPECTRA_ROUTER_V2: Address = address!("0xC03309DE321A4D3df734F5609B80cC731ae28e6D");
/// `WOOFi` `WooRouterV2` on Base, Optimism, and Arbitrum.
pub const WOOFI_ROUTER_V2: Address = address!("0x4c4AF8DBc524681930a27b2F1Af5bcC8062E6fB7");
/// `WOOFi` `WooPPV2` pool contract on Base, Optimism, and Arbitrum.
pub const WOOFI_WOO_PP_V2: Address = address!("0x5520385bFcf07Ec87C4c53A7d8d65595Dff69FA4");

/// Canonical Uniswap v3 `TickLens` on Ethereum, Optimism, and Arbitrum One (manifest-pinned;
/// live-verified runtime codehash `0xbf1bb07b...4cf93ff8`, `sourcify-v2:match`).
pub const UNIV3_TICK_LENS_ETH_OP_ARB: Address =
    address!("0xbfd8137f7d1516D3ea5cA83523914859ec47F573");
/// Canonical Uniswap v3 `TickLens` on Base (manifest-pinned; identical runtime codehash
/// `0xbf1bb07b...4cf93ff8`, `sourcify-v2:match`).
pub const UNIV3_TICK_LENS_BASE: Address = address!("0x0CdeE061c75D43c82520eD998C23ac2991c9ac6d");

/// Returns the canonical live-verified `TickLens` lens contract for `(chain, pool_kind)`, if one
/// exists whose `ticks(int24)` return ABI matches the pool family.
///
/// - [`PoolKindTag::UniV3`] (Uniswap v3, `PancakeSwap` v3, `SushiSwap` v3, and compatible 8-field
///   `ticks(int24)` forks) uses the manifest-pinned Uniswap v3 `TickLens` across all 4 chains.
/// - [`PoolKindTag::AeroCl`] (Aerodrome/Velodrome Slipstream) intentionally returns `None`:
///   Slipstream `CLPool.ticks(int24)` returns 10 fields instead of 8 (placing
///   `uint160 secondsPerLiquidityOutsideX128` into word 7 where Uniswap v3 `TickLens` decodes
///   `bool initialized`), so Uniswap v3 `TickLens` reverts on populated Slipstream pools and
///   neither Aerodrome nor Velodrome deploys a Slipstream `TickLens`.
#[must_use]
pub const fn clmm_tick_lens_for_chain(chain: Chain, pool_kind: PoolKindTag) -> Option<Address> {
    match (pool_kind, chain) {
        (PoolKindTag::UniV3, Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne) => {
            Some(UNIV3_TICK_LENS_ETH_OP_ARB)
        }
        (PoolKindTag::UniV3, Chain::Base) => Some(UNIV3_TICK_LENS_BASE),
        _ => None,
    }
}

/// Standard Uniswap v3 / `SushiSwap` v3 / `AlienBase` v3 / Ramses CL fee tiers (ppm).
pub const UNIV3_FEE_TIERS: &[u32] = &[100, 500, 3_000, 10_000];
/// `PancakeSwap` v3 fee tiers (ppm).
pub const PANCAKE_V3_FEE_TIERS: &[u32] = &[100, 500, 2_500, 10_000];
/// `BaseSwap` v3 fee tiers (ppm).
pub const BASESWAP_V3_FEE_TIERS: &[u32] = &[100, 450, 2_500, 10_000];
/// `KyberSwap` Elastic fee tiers (ppm).
pub const KYBER_ELASTIC_FEE_TIERS: &[u32] = &[8, 10, 40, 300, 1_000];
/// Solidly Slipstream CLMM canonical tick spacings (Aerodrome / Velodrome / Aero.xyz).
pub const SLIPSTREAM_TICK_SPACINGS: &[u32] = &[1, 50, 100, 200, 2_000];

/// Closed on-chain discovery & `Multicall3` hydration adapter taxonomy across all 29 verified AMM protocols.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed AMM discovery & hydration adapter taxonomy across all 29 verified protocols"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryAdapterKind {
    /// Uniswap v2 style factory (`allPairsLength` / `allPairs` / `getPair(a,b)` + `PairCreated`).
    UniV2Factory = 0,
    /// Solidly v2 pool factory (`allPoolsLength` / `allPools` / `getPool(a,b,stable)` + `PoolCreated`).
    SolidlyV2Factory = 1,
    /// Solidly `FactoryRegistry` (`poolFactories()` / `targetToFactory(pool)`).
    SolidlyFactoryRegistry = 2,
    /// Uniswap v3 style CLMM factory (`getPool(a,b,fee)` + `PoolCreated`).
    UniV3Factory = 3,
    /// Solidly Slipstream CLMM factory (`allPoolsLength` / `getPool(a,b,tickSpacing)` + `PoolCreated`).
    SlipstreamClFactory = 4,
    /// Algebra v1.9 / Integral dynamic-fee CLMM factory (`poolByPair(a,b)` + `Pool`).
    AlgebraFactory = 5,
    /// Uniswap v4 singleton `PoolManager` (`Initialize` logs + `StateView`).
    UniV4Singleton = 6,
    /// Curve `AddressProviderNG` master directory (`get_address(id)`).
    CurveAddressProvider = 7,
    /// Curve `MetaRegistry` (`find_pools_for_coins(a,b)` / `pool_count` / `pool_list`).
    CurveMetaRegistry = 8,
    /// Curve pool factory / legacy registry (`pool_count()` / `pool_list(i)`).
    CurveFactory = 9,
    /// Convex `Booster` (`poolLength()` / `poolInfo(pid)` -> Curve LP -> `MetaRegistry`).
    ConvexBooster = 10,
    /// Convex `CrvDepositor` irreversible 1-way `CRV -> cvxCRV` edge.
    ConvexCrvDepositor = 11,
    /// Balancer v2 singleton `Vault` (`PoolRegistered` logs + `getPoolTokens(poolId)`).
    BalancerV2Vault = 12,
    /// Balancer v3 singleton `Vault` (`PoolInitialized` logs + `getPoolTokenInfo(pool)`).
    BalancerV3Vault = 13,
    /// Gyroscope 2-CLP / 3-CLP / E-CLP factory (backed by Balancer v2/v3 Vault).
    GyroFactory = 14,
    /// `CoW` AMM `BCoWFactory` (`LOG_NEW_POOL` logs).
    CowAmmFactory = 15,
    /// Maverick v1 factory (`PoolCreated` logs + `getState` / `getBin`).
    MaverickV1Factory = 16,
    /// Maverick v2 factory (`poolCount` / `lookup(start,end)` + `getState` / `getTick` / `getBin`).
    MaverickV2Factory = 17,
    /// Instadapp Fluid DEX factory (`totalDexes` / `getDexAddress(i)` + `DexDeployed`).
    FluidDexFactory = 18,
    /// Trader Joe / LFJ Liquidity Book v2.1/v2.2 factory (`getNumberOfLBPairs` / `getAllLBPairs`).
    LiquidityBookFactory = 19,
    /// `KyberSwap` Classic DMM factory (`allPoolsLength` / `getPools(a,b)`).
    KyberClassicFactory = 20,
    /// `KyberSwap` Elastic CLMM factory (`getPool(a,b,fee)` + `PoolCreated`).
    KyberElasticFactory = 21,
    /// Ambient / `CrocSwap` singleton `CrocSwapDex` (`PoolInit` logs + `readSlot`).
    AmbientSingleton = 22,
    /// DODO v2 DVM / DSP factory (`getDODOPool(base,quote)` + `NewDVM`/`NewDSP`).
    DodoFactory = 23,
    /// Fraxswap v2 TWAMM factory (`allPairsLength` / `getReserveAfterTwamm`).
    FraxswapFactory = 24,
    /// Bancor v3 `BancorNetwork` (`liquidityPools()` + `tradingLiquidity`).
    BancorV3Network = 25,
    /// Bancor Carbon `DeFi` `CarbonController` (`pairs()` / `strategiesByPair`).
    CarbonController = 26,
    /// `WOOFi` v2 sPMM (`WooRouterV2.wooPool()` -> `WooPPV2` + `WooracleV2`).
    WooFiPool = 27,
    /// Ekubo singleton `Core` (`PoolInitialized` / `PositionUpdated` logs).
    EkuboSingleton = 28,
    /// `SmarDex` factory (`allPairsLength` / pair `getFictiveReserves`).
    SmarDexFactory = 29,
    /// Pendle `MarketFactory` (`CreateNewMarket` logs + `readTokens` / `readState`).
    PendleMarketFactory = 30,
    /// Spectra v2 `SpectraRegistry` (pool enumeration -> Curve pool hydration).
    SpectraRegistry = 31,
    /// ERC-4626 / WETH9 / LST direct linear or share conversion edge.
    Erc4626OrLst = 32,
}

impl DiscoveryAdapterKind {
    /// Canonical snake-case identifier for diagnostics and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UniV2Factory => "uni_v2_factory",
            Self::SolidlyV2Factory => "solidly_v2_factory",
            Self::SolidlyFactoryRegistry => "solidly_factory_registry",
            Self::UniV3Factory => "uni_v3_factory",
            Self::SlipstreamClFactory => "slipstream_cl_factory",
            Self::AlgebraFactory => "algebra_factory",
            Self::UniV4Singleton => "uni_v4_singleton",
            Self::CurveAddressProvider => "curve_address_provider",
            Self::CurveMetaRegistry => "curve_meta_registry",
            Self::CurveFactory => "curve_factory",
            Self::ConvexBooster => "convex_booster",
            Self::ConvexCrvDepositor => "convex_crv_depositor",
            Self::BalancerV2Vault => "balancer_v2_vault",
            Self::BalancerV3Vault => "balancer_v3_vault",
            Self::GyroFactory => "gyro_factory",
            Self::CowAmmFactory => "cow_amm_factory",
            Self::MaverickV1Factory => "maverick_v1_factory",
            Self::MaverickV2Factory => "maverick_v2_factory",
            Self::FluidDexFactory => "fluid_dex_factory",
            Self::LiquidityBookFactory => "liquidity_book_factory",
            Self::KyberClassicFactory => "kyber_classic_factory",
            Self::KyberElasticFactory => "kyber_elastic_factory",
            Self::AmbientSingleton => "ambient_singleton",
            Self::DodoFactory => "dodo_factory",
            Self::FraxswapFactory => "fraxswap_factory",
            Self::BancorV3Network => "bancor_v3_network",
            Self::CarbonController => "carbon_controller",
            Self::WooFiPool => "woofi_pool",
            Self::EkuboSingleton => "ekubo_singleton",
            Self::SmarDexFactory => "smardex_factory",
            Self::PendleMarketFactory => "pendle_market_factory",
            Self::SpectraRegistry => "spectra_registry",
            Self::Erc4626OrLst => "erc4626_or_lst",
        }
    }
}

/// Deterministic Stage-3 gas & L1 DA calldata footprint profile for a [`SwapWireAbi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VenueGasProfile {
    /// Cold single-leg execution gas units.
    pub base_gas_units: u32,
    /// Incremental gas units per crossed tick or discrete bin.
    pub per_step_gas_units: u16,
    /// Warm internal-accounting gas units for hops `2..k` sharing a non-zero `singleton_group`.
    pub warm_singleton_gas_units: u32,
    /// Selector-inclusive calldata bytes for the canonical one-hop form. For overloaded
    /// families this is the largest supported one-hop form.
    pub l1_calldata_bytes: u16,
}

const fn gp(
    base_gas_units: u32,
    per_step_gas_units: u16,
    warm_singleton_gas_units: u32,
    l1_calldata_bytes: u16,
) -> VenueGasProfile {
    VenueGasProfile {
        base_gas_units,
        per_step_gas_units,
        warm_singleton_gas_units,
        l1_calldata_bytes,
    }
}

/// Returns the canonical Stage-3 gas & L1 DA calldata profile for any [`SwapWireAbi`].
#[must_use]
pub const fn gas_profile_for_wire_abi(wire_abi: SwapWireAbi) -> VenueGasProfile {
    match wire_abi {
        SwapWireAbi::UniV2 => gp(105_000, 0, 105_000, 260),
        SwapWireAbi::SolidlyV2 => gp(118_000, 0, 118_000, 324),
        SwapWireAbi::UniV3Router02 => gp(115_000, 32_000, 115_000, 228),
        SwapWireAbi::UniV3RouterV1 | SwapWireAbi::SlipstreamCl => gp(120_000, 32_000, 120_000, 260),
        SwapWireAbi::AeroMetaRouter => gp(118_000, 30_000, 118_000, 580),
        SwapWireAbi::AlgebraV3 => gp(122_000, 34_000, 122_000, 228),
        SwapWireAbi::UniV4Singleton => gp(112_000, 30_000, 45_000, 1156),
        SwapWireAbi::PancakeInfinity | SwapWireAbi::PancakeInfinityBin => {
            gp(116_000, 28_000, 48_000, 1188)
        }
        SwapWireAbi::CurveV1Int128 => gp(155_000, 0, 155_000, 132),
        SwapWireAbi::CurveV2Uint256 => gp(205_000, 0, 205_000, 132),
        SwapWireAbi::CurveNgReceiver => gp(165_000, 0, 165_000, 164),
        SwapWireAbi::CurveCryptoReceiver => gp(210_000, 0, 210_000, 164),
        SwapWireAbi::CurveUnderlying => gp(230_000, 0, 230_000, 132),
        SwapWireAbi::BalancerV2Vault => gp(150_000, 0, 55_000, 452),
        SwapWireAbi::BalancerV3Router => gp(145_000, 0, 48_000, 292),
        SwapWireAbi::LiquidityBook => gp(135_000, 24_000, 135_000, 484),
        SwapWireAbi::MaverickV2 => gp(140_000, 26_000, 140_000, 164),
        SwapWireAbi::FluidDex => gp(135_000, 0, 135_000, 132),
        SwapWireAbi::AmbientCroc => gp(105_000, 28_000, 42_000, 420),
        SwapWireAbi::EkuboCore => gp(90_000, 24_000, 38_000, 292),
        SwapWireAbi::DodoProxy => gp(145_000, 0, 145_000, 324),
        SwapWireAbi::WooFiRouter => gp(120_000, 0, 120_000, 196),
        SwapWireAbi::ShiftedDirect => gp(122_000, 0, 122_000, 356),
        SwapWireAbi::PendleV4 => gp(240_000, 0, 240_000, 420),
        SwapWireAbi::Erc4626Vault => gp(95_000, 0, 95_000, 100),
        SwapWireAbi::ConvexBooster => gp(160_000, 0, 160_000, 100),
        SwapWireAbi::CowAmmPool => gp(115_000, 0, 115_000, 164),
    }
}

/// Exact one-hop calldata size for the lowered variant of this wire ABI.
///
/// For Pendle, `asset_to_share` is SY to PT. For vault wrappers it is a deposit.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the lowering direction bit for Pendle and vault wrappers"
)]
pub const fn swap_calldata_bytes(
    wire_abi: SwapWireAbi,
    protocol_id: ProtocolId,
    asset_to_share: bool,
) -> u16 {
    match wire_abi {
        SwapWireAbi::ShiftedDirect => match protocol_id {
            ProtocolId::SmarDex | ProtocolId::CarbonDefi => 260,
            ProtocolId::BancorV3 => 196,
            _ => gas_profile_for_wire_abi(wire_abi).l1_calldata_bytes,
        },
        SwapWireAbi::PendleV4 if asset_to_share => 132,
        SwapWireAbi::Erc4626Vault if asset_to_share => 68,
        SwapWireAbi::ConvexBooster if !asset_to_share => 68,
        _ => gas_profile_for_wire_abi(wire_abi).l1_calldata_bytes,
    }
}

/// Zero-allocation `Copy` static descriptor for one live-RPC-verified AMM venue deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AmmVenueDescriptor {
    /// Canonical protocol brand identifier.
    pub protocol_id: ProtocolId,
    /// Protocol release / curve generation.
    pub version: ProtocolVersion,
    /// Canonical family grouping across the 29 verified protocols (e.g. `"uniswap"`, `"curve"`).
    pub protocol_family: &'static str,
    /// Human-readable venue deployment label.
    pub label: &'static str,
    /// Deployment chain.
    pub chain: Chain,
    /// Owning `hpm-pool-state` `SoA` partition.
    pub pool_kind: PoolKindTag,
    /// Concrete on-chain swap calldata wire ABI.
    pub wire_abi: SwapWireAbi,
    /// On-chain discovery & hydration adapter kind.
    pub discovery_adapter: DiscoveryAdapterKind,
    /// Primary verified factory, registry, vault, or singleton `PoolManager` address.
    pub factory_or_vault: Address,
    /// Optional verified router / execution entrypoint address.
    pub router: Option<Address>,
    /// Optional verified quoter / `StateView` / `MetaRegistry` / pool lens address.
    pub lens_or_quoter: Option<Address>,
    /// Optional verified companion contract (e.g., Aero `DynamicSwapFeeHook`, Convex `cvxCRV`).
    pub aux_address: Option<Address>,
    /// Fee tiers (ppm) or tick spacings for pair-directed view lookups (`&[]` if N/A).
    pub fee_tiers: &'static [u32],
    /// Default swap fee hint in ppm (`0` when per-pool / dynamic).
    pub default_fee_ppm: u32,
    /// Base cold execution gas units for one swap leg.
    pub base_gas_units: u32,
    /// Incremental gas units per crossed tick or bin.
    pub per_step_gas_units: u16,
    /// Non-zero singleton vault/manager group ID (`0` for standalone pools).
    pub singleton_group: u16,
    /// `true` iff `factory_or_vault` is also bytecode-pinned in `contracts/manifest.toml`.
    pub manifest_pinned: bool,
}

impl AmmVenueDescriptor {
    /// Builds the compact 32-byte [`PoolVenueMeta`] row for any pool discovered under this venue.
    #[must_use]
    pub const fn to_pool_venue_meta(&self) -> PoolVenueMeta {
        PoolVenueMeta {
            protocol_id: self.protocol_id,
            version: self.version,
            wire_abi: self.wire_abi,
            venue_anchor: AddressBytes(self.factory_or_vault.0.0),
            base_gas_units: self.base_gas_units,
            per_step_gas_units: self.per_step_gas_units,
            singleton_group: self.singleton_group,
        }
    }

    /// Returns the Stage-3 gas & L1 DA calldata profile for this venue's `wire_abi`.
    #[must_use]
    pub const fn gas_profile(&self) -> VenueGasProfile {
        gas_profile_for_wire_abi(self.wire_abi)
    }
}

/// Helper macro-free `const fn` constructing an [`AmmVenueDescriptor`] using canonical wire-ABI gas.
#[expect(
    clippy::too_many_arguments,
    reason = "const table builder populating all fields of AmmVenueDescriptor without boilerplate"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "const table builder stores manifest_pinned metadata bit directly"
)]
const fn venue(
    protocol_id: ProtocolId,
    version: ProtocolVersion,
    protocol_family: &'static str,
    label: &'static str,
    chain: Chain,
    pool_kind: PoolKindTag,
    wire_abi: SwapWireAbi,
    discovery_adapter: DiscoveryAdapterKind,
    factory_or_vault: Address,
    router: Option<Address>,
    lens_or_quoter: Option<Address>,
    aux_address: Option<Address>,
    fee_tiers: &'static [u32],
    default_fee_ppm: u32,
    singleton_group: u16,
    manifest_pinned: bool,
) -> AmmVenueDescriptor {
    let gas = gas_profile_for_wire_abi(wire_abi);
    AmmVenueDescriptor {
        protocol_id,
        version,
        protocol_family,
        label,
        chain,
        pool_kind,
        wire_abi,
        discovery_adapter,
        factory_or_vault,
        router,
        lens_or_quoter,
        aux_address,
        fee_tiers,
        default_fee_ppm,
        base_gas_units: gas.base_gas_units,
        per_step_gas_units: gas.per_step_gas_units,
        singleton_group,
        manifest_pinned,
    }
}

/// Complete static `const` registry of all **29 live-RPC-verified AMM/DEX protocols & versions**
/// across Ethereum (`1`), Base (`8453`), Optimism (`10`), and Arbitrum One (`42161`).
pub const AMM_VENUES: &[AmmVenueDescriptor] = &[
    // === 1. Aero.xyz (MetaDEX v1.1.0, Base) [Manifest-pinned] ===
    venue(
        ProtocolId::AeroMetaDex,
        ProtocolVersion::MetaDex,
        "aero",
        "Aero.xyz FactoryRegistry v1.1.0",
        Chain::Base,
        PoolKindTag::AeroV2,
        SwapWireAbi::AeroMetaRouter,
        DiscoveryAdapterKind::SolidlyFactoryRegistry,
        address!("0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"),
        Some(AERO_META_ROUTER_BASE),
        Some(AERO_META_QUOTER_BASE),
        Some(AERO_DYNAMIC_SWAP_FEE_HOOK_BASE),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::AeroMetaDex,
        ProtocolVersion::MetaDex,
        "aero",
        "Aero.xyz CLFactory v1.1.0",
        Chain::Base,
        PoolKindTag::AeroCl,
        SwapWireAbi::AeroMetaRouter,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0x9CB220581b91b0C83223012FE69688b92aD07a76"),
        Some(AERO_META_ROUTER_BASE),
        Some(AERO_META_QUOTER_BASE),
        Some(AERO_DYNAMIC_SWAP_FEE_HOOK_BASE),
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::AeroMetaDex,
        ProtocolVersion::MetaDex,
        "aero",
        "Aero.xyz V2VolatileFactory v1.1.0",
        Chain::Base,
        PoolKindTag::AeroV2,
        SwapWireAbi::AeroMetaRouter,
        DiscoveryAdapterKind::SolidlyV2Factory,
        address!("0x8E6a9FCd1d638CC760Ffba397605Fe3355dE76D2"),
        Some(AERO_META_ROUTER_BASE),
        Some(AERO_META_QUOTER_BASE),
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::AeroMetaDex,
        ProtocolVersion::MetaDex,
        "aero",
        "Aero.xyz V2StableFactory v1.1.0",
        Chain::Base,
        PoolKindTag::AeroV2,
        SwapWireAbi::AeroMetaRouter,
        DiscoveryAdapterKind::SolidlyV2Factory,
        address!("0x78589E876edcEbdce72ee3436ab3c9AD3a7cEF2D"),
        Some(AERO_META_ROUTER_BASE),
        Some(AERO_META_QUOTER_BASE),
        None,
        &[],
        500,
        SINGLETON_GROUP_NONE,
        true,
    ),
    // === 2. Aerodrome (Base: v2 + three Slipstream deployments) ===
    venue(
        ProtocolId::AerodromeV2,
        ProtocolVersion::V2,
        "aerodrome",
        "Aerodrome FactoryRegistry",
        Chain::Base,
        PoolKindTag::AeroV2,
        SwapWireAbi::SolidlyV2,
        DiscoveryAdapterKind::SolidlyFactoryRegistry,
        address!("0x5C3F18F06CC09CA1910767A34a20F771039E37C0"),
        Some(address!("0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::AerodromeV2,
        ProtocolVersion::V2,
        "aerodrome",
        "Aerodrome V2PoolFactory",
        Chain::Base,
        PoolKindTag::AeroV2,
        SwapWireAbi::SolidlyV2,
        DiscoveryAdapterKind::SolidlyV2Factory,
        address!("0x420DD381b31aEf6683db6B902084cB0FFECe40Da"),
        Some(address!("0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::AerodromeSlipstream,
        ProtocolVersion::Slipstream,
        "aerodrome",
        "Aerodrome Slipstream CLFactory v1",
        Chain::Base,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0x5e7BB104d84c7CB9B682AaC2F3d509f5F406809A"),
        Some(address!("0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5")),
        Some(address!("0x254cF9E1E6e233aa1AC962CB9B05b2cfeAaE15b0")),
        None,
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::AerodromeSlipstream,
        ProtocolVersion::SlipstreamV2,
        "aerodrome",
        "Aerodrome Slipstream CLFactory Gauge Caps (Base)",
        Chain::Base,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0xaDe65c38CD4849aDBA595a4323a8C7DdfE89716a"),
        Some(address!("0xcbBb8035cAc7D4B3Ca7aBb74cF7BdF900215Ce0D")),
        Some(address!("0x3d4C22254F86f64B7eC90ab8F7aeC1FBFD271c6C")),
        None,
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::AerodromeSlipstream,
        ProtocolVersion::SlipstreamV2,
        "aerodrome",
        "Aerodrome Slipstream CLFactory v2",
        Chain::Base,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0xf8f2eB4940CFE7d13603DDDD87f123820Fc061Ef"),
        Some(address!("0x698Cb2b6dd822994581fEa6eA4Fc755d1363A92F")),
        Some(address!("0x514c8B5f54112481E28028F1166Bd78501089259")),
        None,
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    // === 3. Velodrome (Optimism: v2 + Slipstream) ===
    venue(
        ProtocolId::VelodromeV2,
        ProtocolVersion::V2,
        "velodrome",
        "Velodrome V2PoolFactory",
        Chain::Optimism,
        PoolKindTag::AeroV2,
        SwapWireAbi::SolidlyV2,
        DiscoveryAdapterKind::SolidlyV2Factory,
        address!("0xF1046053aa5682b4F9a81b5481394DA16BE5FF5a"),
        Some(address!("0xa062aE8A9c5e11aaA026fc2670B0D65cCc8B2858")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::VelodromeV2,
        ProtocolVersion::V2,
        "velodrome",
        "Velodrome FactoryRegistry (Optimism)",
        Chain::Optimism,
        PoolKindTag::AeroV2,
        SwapWireAbi::SolidlyV2,
        DiscoveryAdapterKind::SolidlyFactoryRegistry,
        address!("0xF4c67CdEAaB8360370F41514d06e32CcD8aA1d7B"),
        Some(address!("0xa062aE8A9c5e11aaA026fc2670B0D65cCc8B2858")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::VelodromeSlipstream,
        ProtocolVersion::Slipstream,
        "velodrome",
        "Velodrome Slipstream CLFactory",
        Chain::Optimism,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0xCc0bDDB707055e04e497aB22a59c2aF4391cd12F"),
        Some(address!("0x0792a633F0c19c351081CF4B211F68F79bCc9676")),
        Some(address!("0x89D8218ed5fF1e46d8dcd33fb0bbeE3be1621466")),
        None,
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::VelodromeSlipstream,
        ProtocolVersion::SlipstreamV2,
        "velodrome",
        "Velodrome Slipstream CLFactory Gauges V3 (Optimism)",
        Chain::Optimism,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0xe13Dd1fbA721Aa81a1826D9523AC9BC7d260c879"),
        Some(address!("0xbA3aEe516399388C779463183d00bB579f5041Ca")),
        Some(address!("0xAd432b2ca49965266133F2bd4c17dc1Ec12f5DEB")),
        None,
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // Published in velodrome-finance/indexer. The factory has live pools; no router
    // with a proven binding to this factory is registered here.
    venue(
        ProtocolId::VelodromeSlipstream,
        ProtocolVersion::SlipstreamV2,
        "velodrome",
        "Velodrome Slipstream CLFactory 0x5481 (Optimism)",
        Chain::Optimism,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0x548118C7E0B865C2CfA94D15EC86B666468ac758"),
        None,
        None,
        None,
        SLIPSTREAM_TICK_SPACINGS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 4. Uniswap (v2, v3, v4 across Eth, Base, OP, Arb) ===
    venue(
        ProtocolId::UniswapV2,
        ProtocolVersion::V2,
        "uniswap",
        "Uniswap v2 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f"),
        Some(address!("0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::UniswapV2,
        ProtocolVersion::V2,
        "uniswap",
        "Uniswap v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6"),
        Some(address!("0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::UniswapV2,
        ProtocolVersion::V2,
        "uniswap",
        "Uniswap v2 Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x0c3c1c532F1e39EdF36BE9Fe0bE1410313E074Bf"),
        Some(address!("0x4A7b5Da61326A6379179b40d00F57E5bbDC962c2")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::UniswapV2,
        ProtocolVersion::V2,
        "uniswap",
        "Uniswap v2 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0xf1D7CC64Fb4452F05c498126312eBE29f30Fbcf9"),
        Some(address!("0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::UniswapV3,
        ProtocolVersion::V3,
        "uniswap",
        "Uniswap v3 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x1F98431c8aD98523631AE4a59f267346ea31F984"),
        Some(address!("0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45")),
        Some(address!("0x61fFE014bA17989E743c5F6cB21bF9697530B21e")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::UniswapV3,
        ProtocolVersion::V3,
        "uniswap",
        "Uniswap v3 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x33128a8fC17869897dcE68Ed026d694621f6FDfD"),
        Some(address!("0x2626664c2603336E57B271c5C0b26F421741e481")),
        Some(address!("0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::UniswapV3,
        ProtocolVersion::V3,
        "uniswap",
        "Uniswap v3 Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x1F98431c8aD98523631AE4a59f267346ea31F984"),
        Some(address!("0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45")),
        Some(address!("0x61fFE014bA17989E743c5F6cB21bF9697530B21e")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::UniswapV3,
        ProtocolVersion::V3,
        "uniswap",
        "Uniswap v3 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x1F98431c8aD98523631AE4a59f267346ea31F984"),
        Some(address!("0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45")),
        Some(address!("0x61fFE014bA17989E743c5F6cB21bF9697530B21e")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::UniswapV4,
        ProtocolVersion::V4,
        "uniswap",
        "Uniswap v4 PoolManager (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV4,
        SwapWireAbi::UniV4Singleton,
        DiscoveryAdapterKind::UniV4Singleton,
        address!("0x000000000004444c5dc75cB358380D2e3dE08A90"),
        Some(address!("0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af")),
        Some(address!("0x7fFE42C4a5DEeA5b0feC41C94C136Cf115597227")),
        Some(address!("0x52F0E24D1c21C8A0cB1e5a5dD6198556BD9E1203")),
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_UNIV4,
        true,
    ),
    venue(
        ProtocolId::UniswapV4,
        ProtocolVersion::V4,
        "uniswap",
        "Uniswap v4 PoolManager (Base)",
        Chain::Base,
        PoolKindTag::UniV4,
        SwapWireAbi::UniV4Singleton,
        DiscoveryAdapterKind::UniV4Singleton,
        address!("0x498581fF718922c3f8e6A244956aF099B2652b2b"),
        Some(address!("0x6fF5693b99212Da76ad316178A184AB56D299b43")),
        Some(address!("0xA3c0c9b65baD0b08107Aa264b0f3dB444b867A71")),
        Some(address!("0x0d5e0F971ED27FBfF6c2837bf31316121532048D")),
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_UNIV4,
        true,
    ),
    venue(
        ProtocolId::UniswapV4,
        ProtocolVersion::V4,
        "uniswap",
        "Uniswap v4 PoolManager (Optimism)",
        Chain::Optimism,
        PoolKindTag::UniV4,
        SwapWireAbi::UniV4Singleton,
        DiscoveryAdapterKind::UniV4Singleton,
        address!("0x9a13F98Cb987694C9F086b1F5eB990EeA8264Ec3"),
        Some(address!("0x851116D9223fabED8E56C0E6b8Ad0c31d98B3507")),
        Some(address!("0xc18a3169788F4F75A170290584ECA6395C75Ecdb")),
        Some(address!("0x000000000022D473030F116dDEE9F6B43aC78BA3")),
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_UNIV4,
        false,
    ),
    venue(
        ProtocolId::UniswapV4,
        ProtocolVersion::V4,
        "uniswap",
        "Uniswap v4 PoolManager (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV4,
        SwapWireAbi::UniV4Singleton,
        DiscoveryAdapterKind::UniV4Singleton,
        address!("0x360E68faCcca8cA495c1B759Fd9EEe466db9FB32"),
        Some(address!("0xA51afAFe0263b40EdaEf0Df8781eA9aa03E381a3")),
        Some(address!("0x76Fd297e2D437cd7f76d50F01AfE6160f86e9990")),
        Some(address!("0x000000000022D473030F116dDEE9F6B43aC78BA3")),
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_UNIV4,
        false,
    ),
    // === 5. Curve Finance (AddressProviderNG, MetaRegistry, StableSwap-NG, TwoCrypto-NG, TriCrypto-NG, v1 legacy) ===
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve AddressProviderNG (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveAddressProvider,
        CURVE_ADDRESS_PROVIDER_NG,
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        Some(CURVE_ADDRESS_PROVIDER_V1),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve AddressProviderNG (Base)",
        Chain::Base,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveAddressProvider,
        CURVE_ADDRESS_PROVIDER_NG,
        Some(address!("0x4f37A9d177470499A2dD084621020b023fcffc1F")),
        Some(address!("0x87DD13Dd25a1DBde0E1EdcF5B8Fa6cfff7eABCaD")),
        Some(CURVE_ADDRESS_PROVIDER_V1),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve AddressProviderNG (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveAddressProvider,
        CURVE_ADDRESS_PROVIDER_NG,
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        Some(CURVE_ADDRESS_PROVIDER_V1),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve AddressProviderNG (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveAddressProvider,
        CURVE_ADDRESS_PROVIDER_NG,
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        Some(CURVE_ADDRESS_PROVIDER_V1),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve MetaRegistry (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveMetaRegistry,
        address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(CURVE_ADDRESS_PROVIDER_NG),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve MetaRegistry (Base)",
        Chain::Base,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveMetaRegistry,
        address!("0x87DD13Dd25a1DBde0E1EdcF5B8Fa6cfff7eABCaD"),
        Some(address!("0x4f37A9d177470499A2dD084621020b023fcffc1F")),
        Some(CURVE_ADDRESS_PROVIDER_NG),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve MetaRegistry (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveMetaRegistry,
        address!("0xc65CB3156225380BEda366610BaB18D5835A1647"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(CURVE_ADDRESS_PROVIDER_NG),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve MetaRegistry (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveMetaRegistry,
        address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(CURVE_ADDRESS_PROVIDER_NG),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve StableSwap-NG Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x6A8cbed756804B16E05E741eDaBd5cB544AE21bf"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve StableSwap-NG Factory (Base)",
        Chain::Base,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xd2002373543Ce3527023C75e7518C274A51ce712"),
        Some(address!("0x4f37A9d177470499A2dD084621020b023fcffc1F")),
        Some(address!("0x87DD13Dd25a1DBde0E1EdcF5B8Fa6cfff7eABCaD")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve StableSwap-NG Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x5eeE3091f747E60a045a2E715a4c71e600e31F6E"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::Ng,
        "curve",
        "Curve StableSwap-NG Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x9AF14D26075f142eb3F292D5065EB3faa646167b"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TwoCrypto-NG Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x98EE851a00abeE0d95D08cF4CA2BdCE32aeaAF7F"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TwoCrypto-NG Factory (Base)",
        Chain::Base,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xc9Fe0C63Af9A39402e8a5514f9c43Af0322b665F"),
        Some(address!("0x4f37A9d177470499A2dD084621020b023fcffc1F")),
        Some(address!("0x87DD13Dd25a1DBde0E1EdcF5B8Fa6cfff7eABCaD")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TwoCrypto-NG Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x98EE851a00abeE0d95D08cF4CA2BdCE32aeaAF7F"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TwoCrypto-NG Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x98EE851a00abeE0d95D08cF4CA2BdCE32aeaAF7F"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TriCrypto-NG Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x0c0e5f2fF0ff18a3be9b835635039256dC4B4963"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TriCrypto-NG Factory (Base)",
        Chain::Base,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xA5961898870943c68037F6848d2D866Ed2016bcB"),
        Some(address!("0x4f37A9d177470499A2dD084621020b023fcffc1F")),
        Some(address!("0x87DD13Dd25a1DBde0E1EdcF5B8Fa6cfff7eABCaD")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TriCrypto-NG Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xc6C09471Ee39C7E30a067952FcC89c8922f9Ab53"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::Ng,
        "curve",
        "Curve TriCrypto-NG Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xbC0797015fcFc47d9C1856639CaE50D0e69FbEE8"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // Curve legacy v1 & Crypto v2 registries/factories (Eth, OP, Arb)
    venue(
        ProtocolId::CurveStableV1,
        ProtocolVersion::V1,
        "curve",
        "Curve v1 Main Registry (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveV1Int128,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x90E00ACe148ca3b23Ac1bC8C240C2a7Dd9c2d7f5"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableV1,
        ProtocolVersion::V1,
        "curve",
        "Curve v1 MetaPool Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveUnderlying,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xB9fC157394Af804a3578134A6585C0dc9cc990d4"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::V2,
        "curve",
        "Curve CryptoSwap v2 Registry (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveV2Uint256,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x8F942C20D02bEfc377D41445793068908E2250D0"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::V2,
        "curve",
        "Curve CryptoSwap v2 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveV2Uint256,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xF18056Bbd320E96A48e3Fbf8bC061322531aac99"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableSwapNg,
        ProtocolVersion::V2,
        "curve",
        "Curve crvUSD Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveNgReceiver,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x4F8846Ae9380B90d2E71D5e3D042dff3E7ebb40d"),
        Some(address!("0x16C6521Dff6baB339122a0FE25a9116693265353")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableV1,
        ProtocolVersion::V1,
        "curve",
        "Curve v1 Main Registry (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveV1Int128,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xC5cfaDA84E902aD92DD40194f0883ad49639b023"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableV1,
        ProtocolVersion::V1,
        "curve",
        "Curve v1 MetaPool Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveUnderlying,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x2db0E83599a91b508Ac268a6197b8B14F5e72840"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::V2,
        "curve",
        "Curve CryptoSwap Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveV2Uint256,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x7DA64233Fefb352f8F501B357c018158ED8aA455"),
        Some(address!("0x0DCDED3545D565bA3B19E683431381007245d983")),
        Some(address!("0xc65CB3156225380BEda366610BaB18D5835A1647")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableV1,
        ProtocolVersion::V1,
        "curve",
        "Curve v1 Main Registry (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveV1Int128,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x445FE580eF8d70FF569aB36e80c647af338db351"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveStableV1,
        ProtocolVersion::V1,
        "curve",
        "Curve v1 MetaPool Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveNg,
        SwapWireAbi::CurveUnderlying,
        DiscoveryAdapterKind::CurveFactory,
        address!("0xb17b674D9c5CB2e441F8e196a2f048A81355d031"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        None,
        &[],
        400,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CurveCryptoSwap,
        ProtocolVersion::V2,
        "curve",
        "Curve CryptoSwap Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveV2Uint256,
        DiscoveryAdapterKind::CurveFactory,
        address!("0x0E9fBb167DF83EdE3240D6a5fa5d40c6C6851e15"),
        Some(address!("0x2191718CD32d02B8E60BAdFFeA33E4B5DD9A0A0D")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 6. Convex Finance (Booster Eth/Arb + CrvDepositor/cvxCRV) ===
    venue(
        ProtocolId::Convex,
        ProtocolVersion::V1,
        "convex",
        "Convex Booster (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Erc4626,
        SwapWireAbi::ConvexBooster,
        DiscoveryAdapterKind::ConvexBooster,
        address!("0xF403C135812408BFbE8713b5A23a04b3D48AAE31"),
        Some(address!("0xF403C135812408BFbE8713b5A23a04b3D48AAE31")),
        Some(address!("0xF98B45FA17DE75FB1aD0e7aFD971b0ca00e379fC")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Convex,
        ProtocolVersion::V1,
        "convex",
        "Convex Booster (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::Erc4626,
        SwapWireAbi::ConvexBooster,
        DiscoveryAdapterKind::ConvexBooster,
        address!("0xF403C135812408BFbE8713b5A23a04b3D48AAE31"),
        Some(address!("0xF403C135812408BFbE8713b5A23a04b3D48AAE31")),
        Some(address!("0x13526206545e2DC7CcfBaF28dC88F440ce7AD3e0")),
        Some(address!("0xEdCCB35798fae4925718A43cc608aE136208aa8D")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Convex,
        ProtocolVersion::V1,
        "convex",
        "Convex CrvDepositor (CRV -> cvxCRV, Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Erc4626,
        SwapWireAbi::ConvexBooster,
        DiscoveryAdapterKind::ConvexCrvDepositor,
        address!("0x8014595F2AB54cD7c604B00E9fb932176fDc86Ae"),
        Some(address!("0x8014595F2AB54cD7c604B00E9fb932176fDc86Ae")),
        None,
        Some(address!("0x62B9c7356A2Dc64a1969e19C23e4f579F9810Aa7")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 7. Balancer (v2 Vault + v3 Vault across all 4 chains + Base v3 Router) ===
    venue(
        ProtocolId::BalancerV2,
        ProtocolVersion::V2,
        "balancer",
        "Balancer v2 Vault (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV2Vault,
        DiscoveryAdapterKind::BalancerV2Vault,
        BALANCER_V2_VAULT,
        Some(BALANCER_V2_VAULT),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V2,
        false,
    ),
    venue(
        ProtocolId::BalancerV2,
        ProtocolVersion::V2,
        "balancer",
        "Balancer v2 Vault (Base)",
        Chain::Base,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV2Vault,
        DiscoveryAdapterKind::BalancerV2Vault,
        BALANCER_V2_VAULT,
        Some(BALANCER_V2_VAULT),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V2,
        false,
    ),
    venue(
        ProtocolId::BalancerV2,
        ProtocolVersion::V2,
        "balancer",
        "Balancer v2 Vault (Optimism)",
        Chain::Optimism,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV2Vault,
        DiscoveryAdapterKind::BalancerV2Vault,
        BALANCER_V2_VAULT,
        Some(BALANCER_V2_VAULT),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V2,
        false,
    ),
    venue(
        ProtocolId::BalancerV2,
        ProtocolVersion::V2,
        "balancer",
        "Balancer v2 Vault (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV2Vault,
        DiscoveryAdapterKind::BalancerV2Vault,
        BALANCER_V2_VAULT,
        Some(BALANCER_V2_VAULT),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V2,
        false,
    ),
    venue(
        ProtocolId::BalancerV3,
        ProtocolVersion::V3,
        "balancer",
        "Balancer v3 Vault (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV3Router,
        DiscoveryAdapterKind::BalancerV3Vault,
        BALANCER_V3_VAULT,
        Some(address!("0xAE563E3f8219521950555F5962419C8919758Ea2")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V3,
        true,
    ),
    venue(
        ProtocolId::BalancerV3,
        ProtocolVersion::V3,
        "balancer",
        "Balancer v3 Vault (Base)",
        Chain::Base,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV3Router,
        DiscoveryAdapterKind::BalancerV3Vault,
        BALANCER_V3_VAULT,
        Some(BALANCER_V3_ROUTER_BASE),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V3,
        true,
    ),
    venue(
        ProtocolId::BalancerV3,
        ProtocolVersion::V3,
        "balancer",
        "Balancer v3 Vault (Optimism)",
        Chain::Optimism,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV3Router,
        DiscoveryAdapterKind::BalancerV3Vault,
        BALANCER_V3_VAULT,
        Some(address!("0xe2fa4e1d17725e72dcdAfe943Ecf45dF4B9E285b")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V3,
        false,
    ),
    venue(
        ProtocolId::BalancerV3,
        ProtocolVersion::V3,
        "balancer",
        "Balancer v3 Vault (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::Balancer,
        SwapWireAbi::BalancerV3Router,
        DiscoveryAdapterKind::BalancerV3Vault,
        BALANCER_V3_VAULT,
        Some(address!("0xEAedc32a51c510d35ebC11088fD5fF2b47aACF2E")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V3,
        false,
    ),
    // === 8. Gyroscope (2-CLP / 3-CLP / E-CLP on Balancer v2/v3 Vaults) ===
    venue(
        ProtocolId::Gyroscope,
        ProtocolVersion::V3,
        "gyroscope",
        "Gyroscope v3 Gyro2CLPPoolFactory (Base)",
        Chain::Base,
        PoolKindTag::GyroElliptic,
        SwapWireAbi::BalancerV3Router,
        DiscoveryAdapterKind::GyroFactory,
        address!("0x5F6848976C2914403B425F18B589A65772F082E3"),
        Some(BALANCER_V3_ROUTER_BASE),
        Some(BALANCER_V3_VAULT),
        None,
        &[],
        0,
        SINGLETON_GROUP_BALANCER_V3,
        false,
    ),
    // === 9. CoW AMM (BCoWFactory Eth / Base / Arb) ===
    venue(
        ProtocolId::CowAmm,
        ProtocolVersion::V1,
        "cow_amm",
        "CoW AMM BCoWFactory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Balancer,
        SwapWireAbi::CowAmmPool,
        DiscoveryAdapterKind::CowAmmFactory,
        address!("0xf76c421bAb7df8548604E60deCCcE50477C10462"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CowAmm,
        ProtocolVersion::V1,
        "cow_amm",
        "CoW AMM BCoWFactory (Base)",
        Chain::Base,
        PoolKindTag::Balancer,
        SwapWireAbi::CowAmmPool,
        DiscoveryAdapterKind::CowAmmFactory,
        address!("0x03362f847B4fAbC12e1Ce98b6b59F94401E4588e"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CowAmm,
        ProtocolVersion::V1,
        "cow_amm",
        "CoW AMM BCoWFactory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::Balancer,
        SwapWireAbi::CowAmmPool,
        DiscoveryAdapterKind::CowAmmFactory,
        address!("0xE0e2Ba143EE5268DA87D529949a2521115987302"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 10. SushiSwap (v2 & v3 across all 4 chains) ===
    venue(
        ProtocolId::SushiSwapV2,
        ProtocolVersion::V2,
        "sushiswap",
        "SushiSwap v2 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0xC0AEe478e3658e2610c5F7A4A2E1777cE9e4f2Ac"),
        Some(address!("0xd9e1cE17f2641f24aE83637ab66a2cca9C378B9F")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV2,
        ProtocolVersion::V2,
        "sushiswap",
        "SushiSwap v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x71524B4f93c58fcbF659783284E38825f0622859"),
        Some(address!("0x6BDED42c6DA8FBf0d2bA55B2fa120C5e0c8D7891")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV2,
        ProtocolVersion::V2,
        "sushiswap",
        "SushiSwap v2 Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0xFbc12984689e5f15626Bad03Ad60160Fe98B303C"),
        Some(address!("0x2ABf469074dc0b54d793850807E6eb5Faf2625b1")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV2,
        ProtocolVersion::V2,
        "sushiswap",
        "SushiSwap v2 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0xc35DADB65012eC5796536bD9864eD8773aBc74C4"),
        Some(address!("0x1b02dA8Cb0d097eB8D57A175b88c7D8b47997506")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV3,
        ProtocolVersion::V3,
        "sushiswap",
        "SushiSwap v3 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0xbACEB8eC6b9355Dfc0269C18bac9d6E2Bdc29C4F"),
        Some(address!("0x2E6cd2d30aa43f40aa81619ff4b6E0a41479B13F")),
        Some(address!("0x64e8802FE490fa7cc61d3463958199161Bb608A7")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV3,
        ProtocolVersion::V3,
        "sushiswap",
        "SushiSwap v3 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0xc35DADB65012eC5796536bD9864eD8773aBc74C4"),
        Some(address!("0xFB7eF66a7e61224DD6FcD0D7d9C3be5C8B049b9f")),
        Some(address!("0xb1E835Dc2785b52265711e17fCCb0fd018226a6e")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV3,
        ProtocolVersion::V3,
        "sushiswap",
        "SushiSwap v3 Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x9c6522117e2ed1fE5bdb72bb0eD5E3f2bdE7DBe0"),
        Some(address!("0x8c32Fd078B89Eccb06B40289A539D84A4aA9FDA6")),
        Some(address!("0xb1E835Dc2785b52265711e17fCCb0fd018226a6e")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SushiSwapV3,
        ProtocolVersion::V3,
        "sushiswap",
        "SushiSwap v3 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x1af415a1EbA07a4986a52B6f2e7dE7003D82231e"),
        Some(address!("0x8A21F6768C1f8075791D08546Dadf6daA0bE820c")),
        Some(address!("0x0524E833cCD057e4d7A296e3aaAb9f7675964Ce1")),
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 11. PancakeSwap (v2 & v3 across Eth, Base, Arb) ===
    venue(
        ProtocolId::PancakeSwapV2,
        ProtocolVersion::V2,
        "pancakeswap",
        "PancakeSwap v2 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x1097053Fd2ea711dad45caCcc45EfF7548fCB362"),
        Some(address!("0xEfF92A263d31888d860bD50809A8D171709b7b1c")),
        None,
        None,
        &[],
        2_500,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapV2,
        ProtocolVersion::V2,
        "pancakeswap",
        "PancakeSwap v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E"),
        Some(address!("0x8cFe327CEc66d1C090Dd72bd0FF11d690C33a2Eb")),
        None,
        None,
        &[],
        2_500,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapV2,
        ProtocolVersion::V2,
        "pancakeswap",
        "PancakeSwap v2 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E"),
        Some(address!("0x8cFe327CEc66d1C090Dd72bd0FF11d690C33a2Eb")),
        None,
        None,
        &[],
        2_500,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapV3,
        ProtocolVersion::V3,
        "pancakeswap",
        "PancakeSwap v3 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"),
        Some(address!("0x13f4EA83D0bd40E75C8222255bc855a974568Dd4")),
        Some(address!("0xB048Bbc1Ee6b733FFfCFb9e9CeF7375518e25997")),
        None,
        PANCAKE_V3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapV3,
        ProtocolVersion::V3,
        "pancakeswap",
        "PancakeSwap v3 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"),
        Some(address!("0x678Aa4bF4E210cf2166753e054d5b7c31cc7fa86")),
        Some(address!("0xB048Bbc1Ee6b733FFfCFb9e9CeF7375518e25997")),
        None,
        PANCAKE_V3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapV3,
        ProtocolVersion::V3,
        "pancakeswap",
        "PancakeSwap v3 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"),
        Some(address!("0x32226588378236Fd0c7c4053999F88aC0e5cAc77")),
        Some(address!("0xB048Bbc1Ee6b733FFfCFb9e9CeF7375518e25997")),
        None,
        PANCAKE_V3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 12. Maverick (v1 Eth/Base + v2 Eth/Base/Arb) ===
    venue(
        ProtocolId::MaverickV1,
        ProtocolVersion::V1,
        "maverick",
        "Maverick v1 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::MaverickV2,
        DiscoveryAdapterKind::MaverickV1Factory,
        address!("0xEb6625D65a0553c9dBc64449e56abFe519bd9c9B"),
        Some(address!("0xbBF1EE38152E9D8e3470Dc47947eAa65DcA94913")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::MaverickV1,
        ProtocolVersion::V1,
        "maverick",
        "Maverick v1 Factory (Base)",
        Chain::Base,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::MaverickV2,
        DiscoveryAdapterKind::MaverickV1Factory,
        address!("0xB2855783a346735e4AAe0c1eb894DEf861Fa9b45"),
        Some(address!("0x32AED3Bce901DA12ca8489788F3A99fCe1056e14")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::MaverickV2,
        ProtocolVersion::V2,
        "maverick",
        "Maverick v2 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::MaverickV2,
        DiscoveryAdapterKind::MaverickV2Factory,
        address!("0x0A7e848Aca42d879EF06507Fca0E7b33A0a63c1e"),
        Some(address!("0x62e31802c6145A2D5E842EeD8efe01fC224422fA")),
        Some(address!("0xb40AfdB85a07f37aE217E7D6462e609900dD8D7A")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::MaverickV2,
        ProtocolVersion::V2,
        "maverick",
        "Maverick v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::MaverickV2,
        DiscoveryAdapterKind::MaverickV2Factory,
        address!("0x0A7e848Aca42d879EF06507Fca0E7b33A0a63c1e"),
        Some(address!("0x5eDEd0d7E76C563FF081Ca01D9d12D6B404Df527")),
        Some(address!("0xb40AfdB85a07f37aE217E7D6462e609900dD8D7A")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::MaverickV2,
        ProtocolVersion::V2,
        "maverick",
        "Maverick v2 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::MaverickV2,
        DiscoveryAdapterKind::MaverickV2Factory,
        address!("0x0A7e848Aca42d879EF06507Fca0E7b33A0a63c1e"),
        Some(address!("0x5c3b380e5Aeec389d1014Da3Eb372FA2C9e0fc76")),
        Some(address!("0xb40AfdB85a07f37aE217E7D6462e609900dD8D7A")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 13. Fluid DEX (Eth / Base / Arb) ===
    venue(
        ProtocolId::FluidDex,
        ProtocolVersion::V1,
        "fluid_dex",
        "Fluid DEX T1 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::FluidDex,
        DiscoveryAdapterKind::FluidDexFactory,
        address!("0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::FluidDex,
        ProtocolVersion::V1,
        "fluid_dex",
        "Fluid DEX T1 Factory (Base)",
        Chain::Base,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::FluidDex,
        DiscoveryAdapterKind::FluidDexFactory,
        address!("0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::FluidDex,
        ProtocolVersion::V1,
        "fluid_dex",
        "Fluid DEX T1 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::FluidDex,
        DiscoveryAdapterKind::FluidDexFactory,
        address!("0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 14. Trader Joe / LFJ Liquidity Book (v2.1 Eth/Arb + v2.2 Arb) ===
    venue(
        ProtocolId::TraderJoeLb,
        ProtocolVersion::V2_1,
        "trader_joe_lb",
        "LFJ Liquidity Book v2.1 Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::LiquidityBook,
        DiscoveryAdapterKind::LiquidityBookFactory,
        address!("0xDC8d77b69155c7E68A95a4fb0f06a71FF90B943a"),
        Some(address!("0x9A93a421b74F1c5755b83dD2C211614dC419C44b")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::TraderJoeLb,
        ProtocolVersion::V2_1,
        "trader_joe_lb",
        "LFJ Liquidity Book v2.1 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::LiquidityBook,
        DiscoveryAdapterKind::LiquidityBookFactory,
        address!("0x8e42f2F4101563bF679975178e880FD87d3eFd4e"),
        Some(address!("0xb4315e873dBcf96Ffd0acd8EA43f689D8c20fB30")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::TraderJoeLb,
        ProtocolVersion::V2,
        "trader_joe_lb",
        "LFJ Liquidity Book v2.0 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::LiquidityBook,
        DiscoveryAdapterKind::LiquidityBookFactory,
        address!("0x1886D09C9Ade0c5DB822D85D21678Db67B6c2982"),
        Some(address!("0x7BFd7192E76D950832c77BB412aaE841049D8D9B")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::TraderJoeLb,
        ProtocolVersion::V2_2,
        "trader_joe_lb",
        "LFJ Liquidity Book v2.2 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::LiquidityBook,
        DiscoveryAdapterKind::LiquidityBookFactory,
        address!("0xb43120c4745967fa9b93E79C149E66B0f2D6Fe0c"),
        Some(address!("0x18556DA13313f3532c54711497A8FedAC273220E")),
        Some(address!("0x9A550a522BBaDFB69019b0432800Ed17855A51C3")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 15. KyberSwap (Classic DMM Eth + Elastic Eth/OP/Arb) ===
    venue(
        ProtocolId::KyberSwapClassic,
        ProtocolVersion::Classic,
        "kyberswap",
        "KyberSwap Classic DMM Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::KyberClassicFactory,
        address!("0x833e4083B7ae46CeA85695c4f7ed25CDAd8886dE"),
        Some(address!("0x1c87257F5e8609940Bc751a07BB085Bb7f8cDBE6")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::KyberSwapClassic,
        ProtocolVersion::Classic,
        "kyberswap",
        "KyberSwap Classic Static Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::KyberClassicFactory,
        address!("0x1c758aF0688502e49140230F6b0EBd376d429be5"),
        Some(address!("0x5649B4DD00780e99Bab7Abb4A3d581Ea1aEB23D0")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::KyberSwapClassic,
        ProtocolVersion::Classic,
        "kyberswap",
        "KyberSwap Classic DMM Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::KyberClassicFactory,
        address!("0xD9bfE9979e9CA4b2fe84bA5d4Cf963bBcB376974"),
        Some(address!("0xEaE47c5D99f7B31165a7f0c5f7E0D6afA25CFd55")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::KyberSwapElastic,
        ProtocolVersion::Elastic,
        "kyberswap",
        "KyberSwap Elastic Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::KyberElasticFactory,
        address!("0xC7a590291e07B9fe9E64b86c58fD8fC764308C4A"),
        Some(address!("0xF9c2b5746c946EF883ab2660BbbB1f10A5bdeAb4")),
        None,
        None,
        KYBER_ELASTIC_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::KyberSwapElastic,
        ProtocolVersion::Elastic,
        "kyberswap",
        "KyberSwap Elastic Factory (Optimism)",
        Chain::Optimism,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::KyberElasticFactory,
        address!("0xC7a590291e07B9fe9E64b86c58fD8fC764308C4A"),
        Some(address!("0xF9c2b5746c946EF883ab2660BbbB1f10A5bdeAb4")),
        None,
        None,
        KYBER_ELASTIC_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::KyberSwapElastic,
        ProtocolVersion::Elastic,
        "kyberswap",
        "KyberSwap Elastic Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::KyberElasticFactory,
        address!("0xC7a590291e07B9fe9E64b86c58fD8fC764308C4A"),
        Some(address!("0xF9c2b5746c946EF883ab2660BbbB1f10A5bdeAb4")),
        None,
        None,
        KYBER_ELASTIC_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 16. Ambient / CrocSwap (Eth singleton) ===
    venue(
        ProtocolId::Ambient,
        ProtocolVersion::V1,
        "ambient",
        "Ambient CrocSwapDex Singleton (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV3,
        SwapWireAbi::AmbientCroc,
        DiscoveryAdapterKind::AmbientSingleton,
        address!("0xAaAaAAAaA24eEeb8d57D431224f73832bC34f688"),
        Some(address!("0xAaAaAAAaA24eEeb8d57D431224f73832bC34f688")),
        Some(address!("0xCA00926b6190c2C59336E73F02569c356d7B6b56")),
        None,
        &[],
        0,
        SINGLETON_GROUP_AMBIENT,
        false,
    ),
    // === 17. Camelot (Arbitrum: v2 + v3 Algebra) ===
    venue(
        ProtocolId::CamelotV2,
        ProtocolVersion::V2,
        "camelot",
        "Camelot v2 Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x6EcCab422D763aC031210895C81787E87B43A652"),
        Some(address!("0xc873fEcbd354f5A56E00E710B90EF4201db2448d")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CamelotV3,
        ProtocolVersion::Algebra,
        "camelot",
        "Camelot v3 Algebra Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV3,
        SwapWireAbi::AlgebraV3,
        DiscoveryAdapterKind::AlgebraFactory,
        address!("0x1a3c9B1d2F0529D97f2afC5136Cc23e58f1FD35B"),
        Some(address!("0x1F721E2E82F6676FCE4eA07A5958cF098D339e18")),
        Some(address!("0x0Fc73040b26E9bC8514fA028D998E73A254Fa76E")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 18. Ramses (Arbitrum: v1 Solidly + v2 CL + v3 CL) ===
    venue(
        ProtocolId::RamsesV1,
        ProtocolVersion::V1,
        "ramses",
        "Ramses v1 Solidly Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::AeroV2,
        SwapWireAbi::SolidlyV2,
        DiscoveryAdapterKind::SolidlyV2Factory,
        address!("0xAAA20D08e59F6561f242b08513D36266C5A29415"),
        Some(address!("0xAAA87963EFeB6f7E0a2711F397663105Acb1805e")),
        None,
        None,
        &[],
        2_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::RamsesCl,
        ProtocolVersion::V2,
        "ramses",
        "Ramses v2 CL Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0xAA2cd7477c451E703f3B9Ba5663334914763edF8"),
        Some(address!("0xAA23611badAFB62D37E7295A682D21960ac85A90")),
        None,
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::RamsesCl,
        ProtocolVersion::V3,
        "ramses",
        "Ramses v3 CL Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::AeroCl,
        SwapWireAbi::SlipstreamCl,
        DiscoveryAdapterKind::SlipstreamClFactory,
        address!("0xd0019e86edB35E1fedaaB03aED5c3c60f115d28b"),
        Some(address!("0x4730e03EB4a58A5e20244062D5f9A99bCf5770a6")),
        Some(address!("0x00d4FeA3Dd90C4480992f9c7Ea13b8a6A8F7E124")),
        None,
        &[1, 5, 10, 50, 100, 200],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 19. AlienBase (Base: v2 + v3) ===
    venue(
        ProtocolId::AlienBaseV2,
        ProtocolVersion::V2,
        "alienbase",
        "AlienBase v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x3E84D913803b02A4a7f027165E8cA42C14C0FdE7"),
        Some(address!("0x8c1A3cF8f83074169FE5D7aD50B978e1cD6b37c7")),
        None,
        None,
        &[],
        1_600,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::AlienBaseV3,
        ProtocolVersion::V3,
        "alienbase",
        "AlienBase v3 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3Router02,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x0Fd83557b2be93617c9C1C1B6fd549401C74558C"),
        Some(address!("0xB20C411FC84FBB27e78608C24d0056D974ea9411")),
        None,
        None,
        UNIV3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 20. BaseSwap (Base: v2 + v3) ===
    venue(
        ProtocolId::BaseSwapV2,
        ProtocolVersion::V2,
        "baseswap",
        "BaseSwap v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0xFDa619b6d20975be80A10332cD39b9a4b0FAa8BB"),
        Some(address!("0x327Df1E6de05895d2ab08513aaDD9313Fe505d86")),
        None,
        None,
        &[],
        2_500,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::BaseSwapV3,
        ProtocolVersion::V3,
        "baseswap",
        "BaseSwap v3 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0x38015D05f4fEC8AFe15D7cc0386a126574e8077B"),
        Some(address!("0xacB8Ac8d5597A97267e16Dae214eE3F5dBd551BB")),
        Some(address!("0x4fDBD73aD4B1DDde594BF05497C15f76308eFfb9")),
        None,
        BASESWAP_V3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 21. SwapBased (Base: v2 + v3) ===
    venue(
        ProtocolId::SwapBasedV2,
        ProtocolVersion::V2,
        "swapbased",
        "SwapBased v2 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::UniV2Factory,
        address!("0x04C9f118d21e8B767D2e50C946f0cC9F6C367300"),
        Some(address!("0xaaa3b1F1bd7BCc97fD1917c18ADE665C5D31F066")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SwapBasedV3,
        ProtocolVersion::V3,
        "swapbased",
        "SwapBased v3 Factory (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::UniV3RouterV1,
        DiscoveryAdapterKind::UniV3Factory,
        address!("0xb5620F90e803C7F957A9EF351B8DB3C746021BEa"),
        Some(address!("0x756C6BbDd915202adac7beBB1c6C89aC0886503f")),
        None,
        None,
        PANCAKE_V3_FEE_TIERS,
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 22. DODO (v2 DVM + DSP across Eth, Base, Arb) ===
    venue(
        ProtocolId::Dodo,
        ProtocolVersion::V2,
        "dodo",
        "DODO v2 DVM Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::DodoProxy,
        DiscoveryAdapterKind::DodoFactory,
        address!("0x72d220cE168C4f361dD4deE5D826a01AD8598f6C"),
        Some(address!("0xa356867fDCEa8e71AEaF87805808803806231FdC")),
        None,
        Some(address!("0xCB859eA579b28e02B87A1FDE08d087ab9dbE5149")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Dodo,
        ProtocolVersion::V2,
        "dodo",
        "DODO v2 DVM Factory (Base)",
        Chain::Base,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::DodoProxy,
        DiscoveryAdapterKind::DodoFactory,
        address!("0x0226fCE8c969604C3A0AD19c37d1FAFac73e13c2"),
        Some(address!("0x4CAD0052524648A7Fa2cfE279997b00239295F33")),
        None,
        Some(address!("0x89872650fA1A391f58B4E144222bB02e44db7e3B")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Dodo,
        ProtocolVersion::V2,
        "dodo",
        "DODO v2 DVM Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::DodoProxy,
        DiscoveryAdapterKind::DodoFactory,
        address!("0xDa4c4411c55B0785e501332354A036c04833B72b"),
        Some(address!("0x88CBf433471A0CD8240D2a12354362988b4593E5")),
        None,
        Some(address!("0xA867241cDC8d3b0C07C85cC06F25a0cD3b5474d8")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Dodo,
        ProtocolVersion::V2,
        "dodo",
        "DODO v2 DSP Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::DodoProxy,
        DiscoveryAdapterKind::DodoFactory,
        address!("0x6fdDB76c93299D985f4d3FC7ac468F9A168577A4"),
        Some(address!("0xa356867fDCEa8e71AEaF87805808803806231FdC")),
        None,
        Some(address!("0xCB859eA579b28e02B87A1FDE08d087ab9dbE5149")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Dodo,
        ProtocolVersion::V2,
        "dodo",
        "DODO v2 DSP Factory (Base)",
        Chain::Base,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::DodoProxy,
        DiscoveryAdapterKind::DodoFactory,
        address!("0x200D866Edf41070DE251Ef92715a6Ea825A5Eb80"),
        Some(address!("0x4CAD0052524648A7Fa2cfE279997b00239295F33")),
        None,
        Some(address!("0x89872650fA1A391f58B4E144222bB02e44db7e3B")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Dodo,
        ProtocolVersion::V2,
        "dodo",
        "DODO v2 DSP Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::DodoProxy,
        DiscoveryAdapterKind::DodoFactory,
        address!("0xC8fE2440744dcd733246a4dB14093664DEFD5A53"),
        Some(address!("0x88CBf433471A0CD8240D2a12354362988b4593E5")),
        None,
        Some(address!("0xA867241cDC8d3b0C07C85cC06F25a0cD3b5474d8")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 23. Fraxswap TWAMM (Eth & Arb) ===
    venue(
        ProtocolId::Fraxswap,
        ProtocolVersion::Twamm,
        "fraxswap",
        "Fraxswap v2 TWAMM Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::FraxswapFactory,
        address!("0x43eC799eAdd63848443E2347C49f5f52e8Fe0F6f"),
        Some(address!("0xC14d550632db8592D1243Edc8B95b0Ad06703867")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::Fraxswap,
        ProtocolVersion::Twamm,
        "fraxswap",
        "Fraxswap v2 TWAMM Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::UniV2,
        SwapWireAbi::UniV2,
        DiscoveryAdapterKind::FraxswapFactory,
        address!("0x8374A74A728f06bEa6B7259C68AA7BBB732bfeaD"),
        Some(address!("0xCAAaB0A72f781B92bA63Af27477aA46aB8F653E7")),
        None,
        None,
        &[],
        3_000,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 24. Bancor v3 & Carbon DeFi (Eth & Base) ===
    venue(
        ProtocolId::BancorV3,
        ProtocolVersion::V3,
        "bancor",
        "Bancor v3 BancorNetwork (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::BancorV3Network,
        address!("0xeEF417e1D5CC832e619ae18D2F140De2999dD4fB"),
        Some(address!("0xeEF417e1D5CC832e619ae18D2F140De2999dD4fB")),
        None,
        Some(address!("0x1F573D6Fb3F13d689FF844B4cE37794d79a7FF1C")),
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CarbonDefi,
        ProtocolVersion::V1,
        "bancor",
        "Carbon DeFi Controller (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::CarbonController,
        address!("0xC537e898CD774e2dCBa3B14Ea6f34C93d5eA45e1"),
        Some(address!("0xC537e898CD774e2dCBa3B14Ea6f34C93d5eA45e1")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::CarbonDefi,
        ProtocolVersion::V1,
        "bancor",
        "Carbon DeFi Controller (Base)",
        Chain::Base,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::CarbonController,
        address!("0xfbF069Dbbf453C1ab23042083CFa980B3a672BbA"),
        Some(address!("0xfbF069Dbbf453C1ab23042083CFa980B3a672BbA")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 25. WOOFi sPMM (Base, Optimism, Arbitrum) ===
    venue(
        ProtocolId::WooFi,
        ProtocolVersion::Spmm,
        "woofi",
        "WOOFi WooPPV2 sPMM (Base)",
        Chain::Base,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::WooFiRouter,
        DiscoveryAdapterKind::WooFiPool,
        WOOFI_WOO_PP_V2,
        Some(WOOFI_ROUTER_V2),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::WooFi,
        ProtocolVersion::Spmm,
        "woofi",
        "WOOFi WooPPV2 sPMM (Optimism)",
        Chain::Optimism,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::WooFiRouter,
        DiscoveryAdapterKind::WooFiPool,
        WOOFI_WOO_PP_V2,
        Some(WOOFI_ROUTER_V2),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::WooFi,
        ProtocolVersion::Spmm,
        "woofi",
        "WOOFi WooPPV2 sPMM (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::ProactivePmm,
        SwapWireAbi::WooFiRouter,
        DiscoveryAdapterKind::WooFiPool,
        WOOFI_WOO_PP_V2,
        Some(WOOFI_ROUTER_V2),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 26. Ekubo Core (Ethereum singleton Q128.128) ===
    venue(
        ProtocolId::Ekubo,
        ProtocolVersion::V1,
        "ekubo",
        "Ekubo Core Singleton (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::UniV3,
        SwapWireAbi::EkuboCore,
        DiscoveryAdapterKind::EkuboSingleton,
        address!("0xe0e0e08A6A4b9Dc7bD67BCB7aadE5cF48157d444"),
        Some(address!("0x9995855C00494d039aB6792f18e368e530DFf931")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_EKUBO,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapInfinity,
        ProtocolVersion::Infinity,
        "pancakeswap",
        "PancakeSwap Infinity CL (Base)",
        Chain::Base,
        PoolKindTag::UniV3,
        SwapWireAbi::PancakeInfinity,
        DiscoveryAdapterKind::UniV4Singleton,
        address!("0xa0FfB9c1CE1Fe56963B0321B32E7A0302114058b"),
        Some(address!("0xd9C500DfF816a1Da21A48A732d3498Bf09dc9AEB")),
        None,
        Some(address!("0x31c2F6fcFf4F8759b3Bd5Bf0e1084A055615c768")),
        &[],
        10_000,
        SINGLETON_GROUP_PANCAKE_INFINITY,
        false,
    ),
    venue(
        ProtocolId::PancakeSwapInfinity,
        ProtocolVersion::Infinity,
        "pancakeswap",
        "PancakeSwap Infinity Bin (Base)",
        Chain::Base,
        PoolKindTag::DiscreteBin,
        SwapWireAbi::PancakeInfinityBin,
        DiscoveryAdapterKind::UniV4Singleton,
        address!("0xC697d2898e0D09264376196696c51D7aBbbAA4a9"),
        Some(address!("0xd9C500DfF816a1Da21A48A732d3498Bf09dc9AEB")),
        None,
        Some(address!("0x31c2F6fcFf4F8759b3Bd5Bf0e1084A055615c768")),
        &[],
        10_000,
        SINGLETON_GROUP_PANCAKE_INFINITY,
        false,
    ),
    // === 27. SmarDex (Eth, Base, Arb) ===
    venue(
        ProtocolId::SmarDex,
        ProtocolVersion::V1,
        "smardex",
        "SmarDex Factory (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::SmarDexFactory,
        address!("0xB878DC600550367e14220d4916Ff678fB284214F"),
        Some(address!("0xC33984ABcAe20f47a754eF78f6526FeF266c0C6F")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SmarDex,
        ProtocolVersion::V1,
        "smardex",
        "SmarDex Factory (Base)",
        Chain::Base,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::SmarDexFactory,
        address!("0xdd4536dD9636564D891c919416880a3e250f975A"),
        Some(address!("0xF03D133627364E5eDDaB8134faB3A030cf7b3020")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    venue(
        ProtocolId::SmarDex,
        ProtocolVersion::V1,
        "smardex",
        "SmarDex Factory (Arbitrum)",
        Chain::ArbitrumOne,
        PoolKindTag::ShiftedCp,
        SwapWireAbi::ShiftedDirect,
        DiscoveryAdapterKind::SmarDexFactory,
        address!("0x41A00e3FbE7F479A99bA6822704d9c5dEB611F22"),
        Some(address!("0xDA3970a20cdc2B1269fc96C4E8D300E0fdDB7b3D")),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        false,
    ),
    // === 28. Pendle (v3 / v4 / v6 + RouterV4 across all 4 chains) ===
    venue(
        ProtocolId::PendleV4,
        ProtocolVersion::V3,
        "pendle",
        "Pendle MarketFactory v3 (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Pendle,
        SwapWireAbi::PendleV4,
        DiscoveryAdapterKind::PendleMarketFactory,
        address!("0x1A6fCc85557BC4fB7B534ed835a03EF056552D52"),
        Some(PENDLE_ROUTER_V4),
        Some(address!("0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::PendleV4,
        ProtocolVersion::V4,
        "pendle",
        "Pendle MarketFactory v6 (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Pendle,
        SwapWireAbi::PendleV4,
        DiscoveryAdapterKind::PendleMarketFactory,
        address!("0x6d247b1c044fA1E22e6B04fA9F71Baf99EB29A9f"),
        Some(PENDLE_ROUTER_V4),
        Some(address!("0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::PendleV4,
        ProtocolVersion::V4,
        "pendle",
        "Pendle MarketFactory v6 (Base)",
        Chain::Base,
        PoolKindTag::Pendle,
        SwapWireAbi::PendleV4,
        DiscoveryAdapterKind::PendleMarketFactory,
        address!("0x81E80A50E56d10C501fF17B5Fe2F662bd9EA4590"),
        Some(PENDLE_ROUTER_V4),
        Some(address!("0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2")),
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    // === 29. Spectra v2 + ERC-4626 / WETH9 / LSTs (Eth & Base) [Manifest-pinned] ===
    venue(
        ProtocolId::SpectraV2,
        ProtocolVersion::V2,
        "spectra_erc4626",
        "Spectra v2 Registry (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::SpectraRegistry,
        address!("0x4973b53b300d64ab72147EFF8C9d962f6b1dA02e"),
        Some(SPECTRA_ROUTER_V2),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::SpectraV2,
        ProtocolVersion::V2,
        "spectra_erc4626",
        "Spectra v2 Registry (Base)",
        Chain::Base,
        PoolKindTag::CurveCrypto,
        SwapWireAbi::CurveCryptoReceiver,
        DiscoveryAdapterKind::SpectraRegistry,
        address!("0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378"),
        Some(SPECTRA_ROUTER_V2),
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::Weth,
        ProtocolVersion::V1,
        "spectra_erc4626",
        "WETH9 Canonical Wrapper (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Erc4626,
        SwapWireAbi::Erc4626Vault,
        DiscoveryAdapterKind::Erc4626OrLst,
        address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::Weth,
        ProtocolVersion::V1,
        "spectra_erc4626",
        "WETH9 OP Stack Predeploy (Base)",
        Chain::Base,
        PoolKindTag::Erc4626,
        SwapWireAbi::Erc4626Vault,
        DiscoveryAdapterKind::Erc4626OrLst,
        address!("0x4200000000000000000000000000000000000006"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::Lido,
        ProtocolVersion::V2,
        "spectra_erc4626",
        "Lido wstETH Wrapper (Ethereum)",
        Chain::EthereumMainnet,
        PoolKindTag::Erc4626,
        SwapWireAbi::Erc4626Vault,
        DiscoveryAdapterKind::Erc4626OrLst,
        address!("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
    venue(
        ProtocolId::Lido,
        ProtocolVersion::V2,
        "spectra_erc4626",
        "Lido Bridged wstETH (Base)",
        Chain::Base,
        PoolKindTag::Erc4626,
        SwapWireAbi::Erc4626Vault,
        DiscoveryAdapterKind::Erc4626OrLst,
        address!("0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452"),
        None,
        None,
        None,
        &[],
        0,
        SINGLETON_GROUP_NONE,
        true,
    ),
];

/// Zero-allocation O(1) iterator over all verified AMM venues deployed on `chain`.
pub fn venues_for_chain(chain: Chain) -> impl Iterator<Item = &'static AmmVenueDescriptor> {
    let index = venue_index();
    let slice = index
        .for_chain(chain)
        .map_or(&[][..], |idx| idx.by_chain.slice(&index.backing));
    slice.iter().copied()
}

/// Zero-allocation lookup of the primary verified AMM venue anchored at `(chain, factory_or_vault)`.
#[must_use]
pub const fn venue_by_factory(
    chain: Chain,
    factory_or_vault: Address,
) -> Option<&'static AmmVenueDescriptor> {
    let mut slice = AMM_VENUES;
    while let Some((v, rest)) = slice.split_first() {
        if chain_eq(v.chain, chain) && addr_eq(v.factory_or_vault, factory_or_vault) {
            return Some(v);
        }
        slice = rest;
    }
    None
}

/// Zero-allocation O(1) iterator over every verified AMM venue anchored at `(chain, factory_or_vault)`.
pub fn venues_by_factory(
    chain: Chain,
    factory_or_vault: Address,
) -> impl Iterator<Item = &'static AmmVenueDescriptor> {
    venues_by_factory_indexed(chain, factory_or_vault)
        .iter()
        .copied()
}

/// Zero-allocation O(1) iterator over all verified deployments for a canonical [`ProtocolId`].
pub fn venues_for_protocol(
    protocol: ProtocolId,
) -> impl Iterator<Item = &'static AmmVenueDescriptor> {
    let index = venue_index();
    let slice = index
        .by_protocol
        .get(usize::from(protocol.as_u8()))
        .map_or(&[][..], |range| range.slice(&index.backing));
    slice.iter().copied()
}

/// Zero-allocation O(1) iterator over all verified deployments for `(protocol, chain)`.
pub fn venues_for_protocol_on_chain(
    protocol: ProtocolId,
    chain: Chain,
) -> impl Iterator<Item = &'static AmmVenueDescriptor> {
    let index = venue_index();
    let slice = index
        .for_chain(chain)
        .and_then(|idx| idx.by_protocol.get(usize::from(protocol.as_u8())))
        .map_or(&[][..], |range| range.slice(&index.backing));
    slice.iter().copied()
}

/// Zero-allocation O(1) iterator over all verified venues populating `pool_kind` on `chain`.
pub fn venues_for_pool_kind(
    chain: Chain,
    pool_kind: PoolKindTag,
) -> impl Iterator<Item = &'static AmmVenueDescriptor> {
    let index = venue_index();
    let slice = index
        .for_chain(chain)
        .and_then(|idx| idx.by_pool_kind.get(pool_kind.index()))
        .map_or(&[][..], |range| range.slice(&index.backing));
    slice.iter().copied()
}

/// Resolves the verified router address for `(chain, protocol, anchor)`, falling back to any
/// chain+protocol router entry when `anchor` is a standalone pool address.
#[must_use]
pub const fn router_for_venue(
    chain: Chain,
    protocol: ProtocolId,
    anchor: Address,
) -> Option<Address> {
    resolve_venue_router(chain, protocol, anchor)
}

/// Resolves the executable router for an exact, registered anchor and calldata ABI.
#[must_use]
pub const fn router_for_venue_wire(
    chain: Chain,
    protocol: ProtocolId,
    anchor: Address,
    wire_abi: SwapWireAbi,
) -> Option<Address> {
    let mut slice = AMM_VENUES;
    while let Some((d, rest)) = slice.split_first() {
        if venue_matches(d, chain, protocol, wire_abi)
            && addr_eq(d.factory_or_vault, anchor)
            && is_executable_descriptor(d)
            && d.router.is_some()
        {
            return d.router;
        }
        slice = rest;
    }
    None
}

const fn venue_matches(
    d: &AmmVenueDescriptor,
    chain: Chain,
    protocol: ProtocolId,
    wire_abi: SwapWireAbi,
) -> bool {
    chain_eq(d.chain, chain)
        && d.protocol_id.as_u8() == protocol.as_u8()
        && d.wire_abi.as_u8() == wire_abi.as_u8()
}

/// Returns an unambiguous, executable brand router for the supplied chain and wire ABI.
///
/// The caller must independently prove venue provenance before using this for a dynamic
/// factory. For Solidly children, verify membership in the pinned registry at the snapshot
/// block. Router addresses alone do not establish that an arbitrary pool belongs to a brand.
#[must_use]
pub const fn router_for_protocol_wire(
    chain: Chain,
    protocol: ProtocolId,
    wire_abi: SwapWireAbi,
) -> Option<Address> {
    let mut router = None;
    let mut slice = AMM_VENUES;
    while let Some((d, rest)) = slice.split_first() {
        if venue_matches(d, chain, protocol, wire_abi)
            && is_executable_descriptor(d)
            && let Some(address) = d.router
        {
            if let Some(previous) = router
                && !addr_eq(previous, address)
            {
                return None;
            }
            router = Some(address);
        }
        slice = rest;
    }
    router
}

/// Returns the trusted Solidly registry from which a caller can establish child provenance.
#[must_use]
pub const fn factory_registry_for_protocol_wire(
    chain: Chain,
    protocol: ProtocolId,
    wire_abi: SwapWireAbi,
) -> Option<Address> {
    let mut slice = AMM_VENUES;
    while let Some((d, rest)) = slice.split_first() {
        if venue_matches(d, chain, protocol, wire_abi)
            && matches!(
                d.discovery_adapter,
                DiscoveryAdapterKind::SolidlyFactoryRegistry
            )
            && is_executable_descriptor(d)
        {
            return Some(d.factory_or_vault);
        }
        slice = rest;
    }
    None
}

/// Returns whether the descriptor has an execution target with a supported wire ABI.
///
/// Direct calls use an authenticated pool discovered at the anchor. The factory itself is
/// never the direct swap target.
#[must_use]
pub const fn is_executable_descriptor(d: &AmmVenueDescriptor) -> bool {
    if addr_eq(d.factory_or_vault, Address::ZERO) {
        return false;
    }
    if let Some(router) = d.router
        && addr_eq(router, Address::ZERO)
    {
        return false;
    }
    match (d.protocol_id, d.version, d.chain, d.discovery_adapter) {
        (ProtocolId::RamsesV1, _, _, _) | (_, _, _, DiscoveryAdapterKind::CurveAddressProvider) => {
            false
        }
        (
            _,
            _,
            _,
            DiscoveryAdapterKind::CurveFactory
            | DiscoveryAdapterKind::CurveMetaRegistry
            | DiscoveryAdapterKind::FluidDexFactory
            | DiscoveryAdapterKind::CowAmmFactory
            | DiscoveryAdapterKind::Erc4626OrLst
            | DiscoveryAdapterKind::SpectraRegistry,
        ) => true,
        _ => d.router.is_some(),
    }
}

const fn resolve_venue_router(
    chain: Chain,
    protocol: ProtocolId,
    anchor: Address,
) -> Option<Address> {
    let mut fallback = None;
    let mut known_anchor = false;
    let mut slice = AMM_VENUES;
    while let Some((v, rest)) = slice.split_first() {
        if chain_eq(v.chain, chain) {
            let exact = addr_eq(v.factory_or_vault, anchor);
            known_anchor |= exact;
            if v.protocol_id.as_u8() == protocol.as_u8() && is_executable_descriptor(v) {
                if exact && v.router.is_some() {
                    return v.router;
                }
                if fallback.is_none() {
                    fallback = v.router;
                }
            }
        }
        slice = rest;
    }
    if known_anchor { None } else { fallback }
}

/// Returns the non-zero singleton flash-accounting group ID (`1..=6`) for a verified singleton
/// vault or `PoolManager` anchor on `chain`, or [`SINGLETON_GROUP_NONE`] (`0`) for standalone pools.
#[must_use]
pub const fn singleton_group_for_anchor(chain: Chain, anchor: Address) -> u16 {
    if let Some(v) = venue_by_factory(chain, anchor) {
        return v.singleton_group;
    }
    SINGLETON_GROUP_NONE
}

/// Returns the exact number of distinct [`ProtocolId`]s represented in [`AMM_VENUES`].
#[must_use]
pub const fn distinct_protocol_count() -> usize {
    let mut seen: u128 = 0;
    let mut count: usize = 0;
    let mut slice = AMM_VENUES;
    while let Some((v, rest)) = slice.split_first() {
        let shift = u32::from_be_bytes([0, 0, 0, v.protocol_id.as_u8()]);
        if let Some(bit) = 1u128.checked_shl(shift)
            && (seen & bit) == 0
        {
            seen |= bit;
            count += 1;
        }
        slice = rest;
    }
    count
}

/// Returns the exact number of distinct protocol families (the 29 verified DEX/AMM protocol groups)
/// represented in [`AMM_VENUES`].
#[must_use]
pub const fn distinct_protocol_family_count() -> usize {
    let mut count: usize = 0;
    let mut slice = AMM_VENUES;
    while let Some((v, rest)) = slice.split_first() {
        // Count the last occurrence of each `protocol_family` in `AMM_VENUES` (no indexing needed).
        let mut appears_later = false;
        let mut tail = rest;
        while let Some((u, next_tail)) = tail.split_first() {
            if str_eq(u.protocol_family, v.protocol_family) {
                appears_later = true;
                break;
            }
            tail = next_tail;
        }
        if !appears_later {
            count += 1;
        }
        slice = rest;
    }
    count
}

const CHAIN_SLOT_COUNT: usize = 4;
const POOL_KIND_SLOT_COUNT: usize = PoolKindTag::COUNT;
const PROTOCOL_SLOT_COUNT: usize = ProtocolId::COUNT;
const WIRE_ABI_SLOT_COUNT: usize = SwapWireAbi::COUNT;
const PROTOCOL_WIRE_CELL_COUNT: usize = PROTOCOL_SLOT_COUNT * WIRE_ABI_SLOT_COUNT;
const AMBIGUOUS_ADDR_CODE: u16 = u16::MAX;
const _: () = assert!(
    AMM_VENUES.len() <= 10_000,
    "AMM_VENUES exceeds dense CSR index capacity"
);

/// Half-open `[start, end)` range inside [`AmmVenueIndex::backing`].
#[derive(Clone, Copy, Debug, Default)]
struct VenueRange {
    start: u32,
    end: u32,
}

const EMPTY_RANGE: VenueRange = VenueRange { start: 0, end: 0 };

impl VenueRange {
    #[inline]
    fn start_usize(self) -> usize {
        usize::try_from(self.start).unwrap_or(usize::MAX)
    }

    #[inline]
    fn slice<'a>(
        self,
        backing: &'a [&'static AmmVenueDescriptor],
    ) -> &'a [&'static AmmVenueDescriptor] {
        let Ok(start) = usize::try_from(self.start) else {
            return &[];
        };
        let Ok(end) = usize::try_from(self.end) else {
            return &[];
        };
        backing.get(start..end).unwrap_or(&[])
    }
}

#[inline]
fn protocol_wire_cell(protocol: ProtocolId, wire_abi: SwapWireAbi) -> usize {
    usize::from(protocol.as_u8())
        .saturating_mul(WIRE_ABI_SLOT_COUNT)
        .saturating_add(usize::from(wire_abi.as_u8()))
}

#[inline]
fn resolve_addr_code(addresses: &[Address], code: u16) -> Option<Address> {
    let idx = usize::from(code).checked_sub(1)?;
    addresses.get(idx).copied()
}

fn intern_address(addresses: &mut Vec<Address>, addr: Address) -> u16 {
    if let Some(pos) = addresses.iter().position(|existing| *existing == addr) {
        return u16::try_from(pos.saturating_add(1)).unwrap_or(AMBIGUOUS_ADDR_CODE);
    }
    addresses.push(addr);
    u16::try_from(addresses.len()).unwrap_or(AMBIGUOUS_ADDR_CODE)
}

/// Maps each supported [`Chain`] variant to its fixed slot in [`AmmVenueIndex::chains`].
///
/// Exhaustive match ensures adding a new [`Chain`] fails to compile rather than panicking or
/// silently missing an entry.
#[inline]
const fn chain_slot(chain: Chain) -> usize {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

/// Fast zero-dependency multiplicative hasher for static compile-time [`AMM_VENUES`] tables.
///
/// All keys originate strictly from the compile-time entries in [`AMM_VENUES`], built once
/// into a read-only `OnceLock`, so randomized cryptographic `SipHash` protection is unnecessary.
#[derive(Default)]
struct VenueBuildHasher;

impl BuildHasher for VenueBuildHasher {
    type Hasher = VenueHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        VenueHasher {
            state: VenueHasher::K,
        }
    }
}

struct VenueHasher {
    state: u64,
}

impl VenueHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    const fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for VenueHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state ^ (self.state >> 33)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if let Ok(raw) = <[u8; 20]>::try_from(bytes) {
            let w0 = u64::from_ne_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            let w1 = u64::from_ne_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]);
            let w2 = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
            self.mix(w0);
            self.mix(w1);
            self.mix(u64::from(w2));
            return;
        }
        let (chunks, tail) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            self.mix(u64::from_ne_bytes(chunk));
        }
        if !tail.is_empty() {
            let mut padded = [0u8; 8];
            if let Some(dst) = padded.get_mut(..tail.len()) {
                dst.copy_from_slice(tail);
            }
            self.mix(u64::from_ne_bytes(padded));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(u64::try_from(i).unwrap_or(u64::MAX));
    }
}

type FastMap<K, V> = HashMap<K, V, VenueBuildHasher>;

/// Per-chain pre-indexed O(1) CSR & flat lookup tables built lazily once from [`AMM_VENUES`].
struct ChainVenueIndex {
    by_chain: VenueRange,
    by_pool_kind: [VenueRange; POOL_KIND_SLOT_COUNT],
    by_protocol: [VenueRange; PROTOCOL_SLOT_COUNT],
    by_factory: FastMap<Address, VenueRange>,
    router_by_protocol_fallback: [u16; PROTOCOL_SLOT_COUNT],
    router_by_protocol_wire: Box<[u16]>,
    factory_registries: Box<[(u8, u8, Address)]>,
}

impl Default for ChainVenueIndex {
    fn default() -> Self {
        Self {
            by_chain: VenueRange::default(),
            by_pool_kind: [VenueRange::default(); POOL_KIND_SLOT_COUNT],
            by_protocol: [VenueRange::default(); PROTOCOL_SLOT_COUNT],
            by_factory: FastMap::default(),
            router_by_protocol_fallback: [0u16; PROTOCOL_SLOT_COUNT],
            router_by_protocol_wire: Box::new([]),
            factory_registries: Box::new([]),
        }
    }
}

struct AmmVenueIndex {
    /// Single flat CSR backing slice storing all five venue orderings (`by_chain`,
    /// `by_pool_kind`, `by_protocol`, `by_protocol_on_chain`, `by_factory`) in canonical
    /// [`AMM_VENUES`] order.
    backing: Box<[&'static AmmVenueDescriptor]>,
    /// Deduplicated router address pool indexed by 1-based `u16` codes (`0` = `None`).
    addresses: Box<[Address]>,
    /// Global per-protocol ranges into [`Self::backing`].
    by_protocol: [VenueRange; PROTOCOL_SLOT_COUNT],
    /// Per-chain CSR ranges, factory map, and flat router tables.
    chains: [ChainVenueIndex; CHAIN_SLOT_COUNT],
}

fn assign_csr_ranges(counts: &[u32], ranges: &mut [VenueRange], cursor: &mut usize) {
    for (&count, range) in counts.iter().zip(ranges.iter_mut()) {
        let start = *cursor;
        let end = start.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
        *range = VenueRange {
            start: u32::try_from(start).unwrap_or(u32::MAX),
            end: u32::try_from(end).unwrap_or(u32::MAX),
        };
        *cursor = end;
    }
}

struct CsrLayout {
    total_len: usize,
    by_chain: [VenueRange; CHAIN_SLOT_COUNT],
    by_pool_kind: [[VenueRange; POOL_KIND_SLOT_COUNT]; CHAIN_SLOT_COUNT],
    by_protocol: [VenueRange; PROTOCOL_SLOT_COUNT],
    by_protocol_chain: [[VenueRange; PROTOCOL_SLOT_COUNT]; CHAIN_SLOT_COUNT],
    by_factory: [FastMap<Address, VenueRange>; CHAIN_SLOT_COUNT],
}

fn build_csr_layout() -> CsrLayout {
    let mut chain_counts = [0u32; CHAIN_SLOT_COUNT];
    let mut pool_kind_counts = [[0u32; POOL_KIND_SLOT_COUNT]; CHAIN_SLOT_COUNT];
    let mut proto_counts = [0u32; PROTOCOL_SLOT_COUNT];
    let mut proto_chain_counts = [[0u32; PROTOCOL_SLOT_COUNT]; CHAIN_SLOT_COUNT];
    let mut by_factory: [FastMap<Address, VenueRange>; CHAIN_SLOT_COUNT] =
        std::array::from_fn(|_| FastMap::with_capacity_and_hasher(48, VenueBuildHasher));

    for desc in AMM_VENUES {
        let c = chain_slot(desc.chain);
        let k = desc.pool_kind.index();
        let p = usize::from(desc.protocol_id.as_u8());
        if let Some(cnt) = chain_counts.get_mut(c) {
            *cnt = cnt.saturating_add(1);
        }
        if let Some(cnt) = pool_kind_counts.get_mut(c).and_then(|row| row.get_mut(k)) {
            *cnt = cnt.saturating_add(1);
        }
        if let Some(cnt) = proto_counts.get_mut(p) {
            *cnt = cnt.saturating_add(1);
        }
        if let Some(cnt) = proto_chain_counts.get_mut(c).and_then(|row| row.get_mut(p)) {
            *cnt = cnt.saturating_add(1);
        }
        if let Some(map) = by_factory.get_mut(c) {
            let range = map.entry(desc.factory_or_vault).or_default();
            range.end = range.end.saturating_add(1);
        }
    }

    let mut cursor = 0usize;
    let mut by_chain = [EMPTY_RANGE; CHAIN_SLOT_COUNT];
    assign_csr_ranges(&chain_counts, &mut by_chain, &mut cursor);

    let mut by_pool_kind = [[EMPTY_RANGE; POOL_KIND_SLOT_COUNT]; CHAIN_SLOT_COUNT];
    for (counts, ranges) in pool_kind_counts.iter().zip(by_pool_kind.iter_mut()) {
        assign_csr_ranges(counts, ranges, &mut cursor);
    }

    let mut by_protocol = [EMPTY_RANGE; PROTOCOL_SLOT_COUNT];
    assign_csr_ranges(&proto_counts, &mut by_protocol, &mut cursor);

    let mut by_protocol_chain = [[EMPTY_RANGE; PROTOCOL_SLOT_COUNT]; CHAIN_SLOT_COUNT];
    for (counts, ranges) in proto_chain_counts.iter().zip(by_protocol_chain.iter_mut()) {
        assign_csr_ranges(counts, ranges, &mut cursor);
    }

    // Assign in-place factory ranges: set start = end = cursor and advance cursor by count;
    // Pass 2 increments `range.end` on each scatter so final `[start, end)` is exact.
    for map in &mut by_factory {
        for range in map.values_mut() {
            let count = usize::try_from(range.end).unwrap_or(usize::MAX);
            let start_u32 = u32::try_from(cursor).unwrap_or(u32::MAX);
            range.start = start_u32;
            range.end = start_u32;
            cursor = cursor.saturating_add(count);
        }
    }

    CsrLayout {
        total_len: cursor,
        by_chain,
        by_pool_kind,
        by_protocol,
        by_protocol_chain,
        by_factory,
    }
}

fn record_executable_venue(
    desc: &AmmVenueDescriptor,
    c: usize,
    p: usize,
    addresses: &mut Vec<Address>,
    fallback_routers: &mut [[u16; PROTOCOL_SLOT_COUNT]; CHAIN_SLOT_COUNT],
    proto_wire_routers: &mut [Box<[u16]>; CHAIN_SLOT_COUNT],
    factory_registries: &mut [Vec<(u8, u8, Address)>; CHAIN_SLOT_COUNT],
) {
    let proto_u8 = desc.protocol_id.as_u8();
    let wire_u8 = desc.wire_abi.as_u8();
    if let Some(router) = desc.router {
        let code = intern_address(addresses, router);
        if let Some(slot) = fallback_routers.get_mut(c).and_then(|row| row.get_mut(p))
            && *slot == 0
        {
            *slot = code;
        }
        let cell = protocol_wire_cell(desc.protocol_id, desc.wire_abi);
        if let Some(slot) = proto_wire_routers
            .get_mut(c)
            .and_then(|table| table.get_mut(cell))
        {
            if *slot == 0 {
                *slot = code;
            } else if *slot != code {
                *slot = AMBIGUOUS_ADDR_CODE;
            }
        }
    }
    if matches!(
        desc.discovery_adapter,
        DiscoveryAdapterKind::SolidlyFactoryRegistry
    ) && let Some(regs) = factory_registries.get_mut(c)
        && !regs
            .iter()
            .any(|&(rp, rw, _)| rp == proto_u8 && rw == wire_u8)
    {
        regs.push((proto_u8, wire_u8, desc.factory_or_vault));
    }
}

#[inline]
fn write_csr_slot(
    backing: &mut [&'static AmmVenueDescriptor],
    pos: Option<&mut usize>,
    desc: &'static AmmVenueDescriptor,
) {
    if let Some(cursor) = pos {
        if let Some(slot) = backing.get_mut(*cursor) {
            *slot = desc;
        }
        *cursor = cursor.saturating_add(1);
    }
}

impl AmmVenueIndex {
    fn build() -> Self {
        let Some(placeholder) = AMM_VENUES.first() else {
            return Self {
                backing: Box::new([]),
                addresses: Box::new([]),
                by_protocol: [EMPTY_RANGE; PROTOCOL_SLOT_COUNT],
                chains: std::array::from_fn(|_| ChainVenueIndex::default()),
            };
        };

        let mut layout = build_csr_layout();
        let mut chain_w = layout.by_chain.map(VenueRange::start_usize);
        let mut pool_kind_w = layout
            .by_pool_kind
            .map(|row| row.map(VenueRange::start_usize));
        let mut proto_w = layout.by_protocol.map(VenueRange::start_usize);
        let mut proto_chain_w = layout
            .by_protocol_chain
            .map(|row| row.map(VenueRange::start_usize));

        let mut backing = vec![placeholder; layout.total_len].into_boxed_slice();
        let mut addresses: Vec<Address> = Vec::with_capacity(64);
        let mut fallback_routers = [[0u16; PROTOCOL_SLOT_COUNT]; CHAIN_SLOT_COUNT];
        let mut proto_wire_routers: [Box<[u16]>; CHAIN_SLOT_COUNT] =
            std::array::from_fn(|_| vec![0u16; PROTOCOL_WIRE_CELL_COUNT].into_boxed_slice());
        let mut factory_registries: [Vec<(u8, u8, Address)>; CHAIN_SLOT_COUNT] =
            std::array::from_fn(|_| Vec::new());

        for desc in AMM_VENUES {
            let c = chain_slot(desc.chain);
            let k = desc.pool_kind.index();
            let p = usize::from(desc.protocol_id.as_u8());

            write_csr_slot(&mut backing, chain_w.get_mut(c), desc);
            write_csr_slot(
                &mut backing,
                pool_kind_w.get_mut(c).and_then(|row| row.get_mut(k)),
                desc,
            );
            write_csr_slot(&mut backing, proto_w.get_mut(p), desc);
            write_csr_slot(
                &mut backing,
                proto_chain_w.get_mut(c).and_then(|row| row.get_mut(p)),
                desc,
            );
            if let Some(range) = layout
                .by_factory
                .get_mut(c)
                .and_then(|map| map.get_mut(&desc.factory_or_vault))
            {
                let pos = usize::try_from(range.end).unwrap_or(usize::MAX);
                if let Some(slot) = backing.get_mut(pos) {
                    *slot = desc;
                }
                range.end = range.end.saturating_add(1);
            }
            if is_executable_descriptor(desc) {
                record_executable_venue(
                    desc,
                    c,
                    p,
                    &mut addresses,
                    &mut fallback_routers,
                    &mut proto_wire_routers,
                    &mut factory_registries,
                );
            }
        }

        for table in &mut proto_wire_routers {
            for cell in table.iter_mut().filter(|c| **c == AMBIGUOUS_ADDR_CODE) {
                *cell = 0;
            }
        }

        let mut chain_it_maps = layout.by_factory.into_iter();
        let mut chain_it_pw = proto_wire_routers.into_iter();
        let mut chain_it_regs = factory_registries.into_iter();
        let chains = std::array::from_fn(|c| ChainVenueIndex {
            by_chain: layout.by_chain.get(c).copied().unwrap_or(EMPTY_RANGE),
            by_pool_kind: layout
                .by_pool_kind
                .get(c)
                .copied()
                .unwrap_or([EMPTY_RANGE; POOL_KIND_SLOT_COUNT]),
            by_protocol: layout
                .by_protocol_chain
                .get(c)
                .copied()
                .unwrap_or([EMPTY_RANGE; PROTOCOL_SLOT_COUNT]),
            by_factory: chain_it_maps.next().unwrap_or_default(),
            router_by_protocol_fallback: fallback_routers
                .get(c)
                .copied()
                .unwrap_or([0u16; PROTOCOL_SLOT_COUNT]),
            router_by_protocol_wire: chain_it_pw.next().unwrap_or_default(),
            factory_registries: chain_it_regs.next().unwrap_or_default().into_boxed_slice(),
        });

        Self {
            backing,
            addresses: addresses.into_boxed_slice(),
            by_protocol: layout.by_protocol,
            chains,
        }
    }

    #[inline]
    fn for_chain(&self, chain: Chain) -> Option<&ChainVenueIndex> {
        self.chains.get(chain_slot(chain))
    }
}

static AMM_VENUE_INDEX: OnceLock<AmmVenueIndex> = OnceLock::new();

#[inline]
fn venue_index() -> &'static AmmVenueIndex {
    AMM_VENUE_INDEX.get_or_init(AmmVenueIndex::build)
}

/// O(1) runtime-indexed counterpart to [`venue_by_factory`].
#[must_use]
pub fn venue_by_factory_indexed(
    chain: Chain,
    factory_or_vault: Address,
) -> Option<&'static AmmVenueDescriptor> {
    let index = venue_index();
    let range = *index.for_chain(chain)?.by_factory.get(&factory_or_vault)?;
    let start = usize::try_from(range.start).ok()?;
    index.backing.get(start).copied()
}

/// O(1) runtime-indexed counterpart to [`venues_by_factory`], returning every verified AMM venue
/// anchored at `(chain, factory_or_vault)` in canonical [`AMM_VENUES`] order.
#[must_use]
pub fn venues_by_factory_indexed(
    chain: Chain,
    factory_or_vault: Address,
) -> &'static [&'static AmmVenueDescriptor] {
    let index = venue_index();
    index
        .for_chain(chain)
        .and_then(|idx| idx.by_factory.get(&factory_or_vault))
        .map_or(&[], |range| range.slice(&index.backing))
}

/// O(1) runtime-indexed counterpart to [`router_for_venue`].
#[must_use]
pub fn router_for_venue_indexed(
    chain: Chain,
    protocol: ProtocolId,
    anchor: Address,
) -> Option<Address> {
    let index = venue_index();
    let idx = index.for_chain(chain)?;
    if let Some(&range) = idx.by_factory.get(&anchor) {
        for &v in range.slice(&index.backing) {
            if v.protocol_id == protocol && is_executable_descriptor(v) && v.router.is_some() {
                return v.router;
            }
        }
        return None;
    }
    let code = idx
        .router_by_protocol_fallback
        .get(usize::from(protocol.as_u8()))
        .copied()
        .unwrap_or(0);
    resolve_addr_code(&index.addresses, code)
}

/// O(1) runtime-indexed counterpart to [`router_for_venue_wire`].
#[must_use]
pub fn router_for_venue_wire_indexed(
    chain: Chain,
    protocol: ProtocolId,
    anchor: Address,
    wire_abi: SwapWireAbi,
) -> Option<Address> {
    let index = venue_index();
    let idx = index.for_chain(chain)?;
    let range = *idx.by_factory.get(&anchor)?;
    for &v in range.slice(&index.backing) {
        if v.protocol_id == protocol
            && v.wire_abi == wire_abi
            && is_executable_descriptor(v)
            && v.router.is_some()
        {
            return v.router;
        }
    }
    None
}

/// O(1) runtime-indexed counterpart to [`router_for_protocol_wire`].
#[must_use]
pub fn router_for_protocol_wire_indexed(
    chain: Chain,
    protocol: ProtocolId,
    wire_abi: SwapWireAbi,
) -> Option<Address> {
    let index = venue_index();
    let idx = index.for_chain(chain)?;
    let code = idx
        .router_by_protocol_wire
        .get(protocol_wire_cell(protocol, wire_abi))
        .copied()
        .unwrap_or(0);
    resolve_addr_code(&index.addresses, code)
}

/// O(1) runtime-indexed counterpart to [`factory_registry_for_protocol_wire`].
#[must_use]
pub fn factory_registry_for_protocol_wire_indexed(
    chain: Chain,
    protocol: ProtocolId,
    wire_abi: SwapWireAbi,
) -> Option<Address> {
    let idx = venue_index().for_chain(chain)?;
    let proto = protocol.as_u8();
    let wire = wire_abi.as_u8();
    for &(rp, rw, addr) in &idx.factory_registries {
        if rp == proto && rw == wire {
            return Some(addr);
        }
    }
    None
}

/// O(1) runtime-indexed counterpart to [`singleton_group_for_anchor`].
#[must_use]
pub fn singleton_group_for_anchor_indexed(chain: Chain, anchor: Address) -> u16 {
    venue_by_factory_indexed(chain, anchor).map_or(SINGLETON_GROUP_NONE, |v| v.singleton_group)
}

const fn chain_eq(a: Chain, b: Chain) -> bool {
    a.chain_id().0 == b.chain_id().0
}

const fn addr_eq(a: Address, b: Address) -> bool {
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
    ] = a.0.0;
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = b.0.0;
    u64::from_ne_bytes([a0, a1, a2, a3, a4, a5, a6, a7])
        == u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
        && u64::from_ne_bytes([a8, a9, a10, a11, a12, a13, a14, a15])
            == u64::from_ne_bytes([b8, b9, b10, b11, b12, b13, b14, b15])
        && u32::from_ne_bytes([a16, a17, a18, a19]) == u32::from_ne_bytes([b16, b17, b18, b19])
}

const fn str_eq(a: &str, b: &str) -> bool {
    let mut sa = a.as_bytes();
    let mut sb = b.as_bytes();
    if sa.len() != sb.len() {
        return false;
    }
    while let (Some((xa, ra)), Some((xb, rb))) = (sa.split_first(), sb.split_first()) {
        if *xa != *xb {
            return false;
        }
        sa = ra;
        sb = rb;
    }
    true
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, Bytes, U256};
    use alloy_sol_types::{SolType, SolValue, abi::TokenSeq};

    use super::*;

    #[test]
    fn at_least_twenty_four_families_have_executable_descriptors() {
        let families: std::collections::BTreeSet<_> = AMM_VENUES
            .iter()
            .filter(|d| is_executable_descriptor(d))
            .map(|d| d.protocol_family)
            .collect();
        assert!(
            families.len() >= 24,
            "only {} executable families: {families:?}",
            families.len()
        );
    }

    #[test]
    fn dynamic_solidly_router_requires_provenance_from_the_canonical_registry() {
        let chain = Chain::Base;
        let protocol = ProtocolId::AeroMetaDex;
        let wire = SwapWireAbi::AeroMetaRouter;
        assert_eq!(
            factory_registry_for_protocol_wire(chain, protocol, wire),
            Some(address!("0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"))
        );
        assert_eq!(
            router_for_protocol_wire(chain, protocol, wire),
            Some(AERO_META_ROUTER_BASE)
        );
        assert_eq!(
            router_for_venue_wire(chain, protocol, Address::repeat_byte(0x42), wire),
            None
        );
        assert_eq!(
            router_for_protocol_wire(
                chain,
                ProtocolId::AerodromeSlipstream,
                SwapWireAbi::SlipstreamCl
            ),
            None
        );
    }

    #[test]
    fn indexed_amm_venue_lookups_match_const_fn_counterparts_exhaustively() {
        let unknown_anchor = Address::repeat_byte(0x42);
        for desc in AMM_VENUES {
            let chain = desc.chain;
            let proto = desc.protocol_id;
            let anchor = desc.factory_or_vault;
            let wire = desc.wire_abi;

            let c_venue = venue_by_factory(chain, anchor);
            let i_venue = venue_by_factory_indexed(chain, anchor);
            assert_eq!(
                c_venue.map(|v| (
                    v.protocol_id,
                    v.factory_or_vault,
                    v.router,
                    v.singleton_group
                )),
                i_venue.map(|v| (
                    v.protocol_id,
                    v.factory_or_vault,
                    v.router,
                    v.singleton_group
                )),
            );
            assert_eq!(
                singleton_group_for_anchor(chain, anchor),
                singleton_group_for_anchor_indexed(chain, anchor),
            );
            assert_eq!(
                router_for_venue(chain, proto, anchor),
                router_for_venue_indexed(chain, proto, anchor),
            );
            assert_eq!(
                router_for_venue(chain, proto, unknown_anchor),
                router_for_venue_indexed(chain, proto, unknown_anchor),
            );
            assert_eq!(
                router_for_venue_wire(chain, proto, anchor, wire),
                router_for_venue_wire_indexed(chain, proto, anchor, wire),
            );
            assert_eq!(
                router_for_venue_wire(chain, proto, unknown_anchor, wire),
                router_for_venue_wire_indexed(chain, proto, unknown_anchor, wire),
            );
            assert_eq!(
                router_for_protocol_wire(chain, proto, wire),
                router_for_protocol_wire_indexed(chain, proto, wire),
            );
            assert_eq!(
                factory_registry_for_protocol_wire(chain, proto, wire),
                factory_registry_for_protocol_wire_indexed(chain, proto, wire),
            );
            let linear_all: Vec<_> = venues_by_factory(chain, anchor)
                .map(|v| (v.protocol_id, v.factory_or_vault, v.wire_abi, v.router))
                .collect();
            let indexed_all: Vec<_> = venues_by_factory_indexed(chain, anchor)
                .iter()
                .map(|v| (v.protocol_id, v.factory_or_vault, v.wire_abi, v.router))
                .collect();
            assert_eq!(linear_all, indexed_all);
        }
        // Verify cross-chain miss parity as well.
        assert_eq!(
            venue_by_factory(Chain::Optimism, unknown_anchor).is_some(),
            venue_by_factory_indexed(Chain::Optimism, unknown_anchor).is_some()
        );
        assert!(
            venues_by_factory_indexed(Chain::Optimism, unknown_anchor).is_empty(),
            "unknown anchor must resolve to an empty venue slice"
        );
    }

    #[test]
    fn venues_by_factory_indexed_matches_linear_iterator_for_all_chains_and_anchors() {
        let unknown_anchors = [
            Address::ZERO,
            Address::repeat_byte(0x42),
            Address::repeat_byte(0xee),
        ];
        let mut all_anchors: Vec<Address> = AMM_VENUES
            .iter()
            .map(|desc| desc.factory_or_vault)
            .collect();
        all_anchors.extend_from_slice(&unknown_anchors);
        all_anchors.sort();
        all_anchors.dedup();

        let mut total_matched = 0usize;
        for chain in Chain::ALL {
            for &anchor in &all_anchors {
                let expected: Vec<*const AmmVenueDescriptor> = venues_by_factory(chain, anchor)
                    .map(std::ptr::from_ref)
                    .collect();
                let actual: Vec<*const AmmVenueDescriptor> =
                    venues_by_factory_indexed(chain, anchor)
                        .iter()
                        .copied()
                        .map(std::ptr::from_ref)
                        .collect();
                assert_eq!(
                    expected, actual,
                    "venues_by_factory_indexed mismatch for chain={chain:?} anchor={anchor:#x}"
                );
                total_matched += actual.len();
            }
        }
        assert_eq!(
            total_matched,
            AMM_VENUES.len(),
            "venues_by_factory_indexed must cover every descriptor in AMM_VENUES"
        );
    }

    fn check_calldata<T: SolValue>(wire_abi: SwapWireAbi, params: &T)
    where
        for<'a> <T::SolType as SolType>::Token<'a>: TokenSeq<'a>,
    {
        let profile = gas_profile_for_wire_abi(wire_abi);
        assert_eq!(
            usize::from(profile.l1_calldata_bytes),
            4 + params.abi_encode_params().len(),
            "{wire_abi}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers every wire ABI and overloaded form"
    )]
    fn gas_profile_matches_single_hop_lowering_abi_payloads() {
        let word = U256::ZERO;
        let addr = Address::ZERO;
        let empty = Bytes::new();
        let path = vec![addr, addr];

        check_calldata(SwapWireAbi::UniV2, &(word, word, path.clone(), addr, word));
        check_calldata(
            SwapWireAbi::SolidlyV2,
            &(word, word, vec![(addr, addr, false, addr)], addr, word),
        );
        for wire in [SwapWireAbi::UniV3Router02, SwapWireAbi::AlgebraV3] {
            check_calldata(wire, &[word; 7]);
        }
        for wire in [SwapWireAbi::UniV3RouterV1, SwapWireAbi::SlipstreamCl] {
            check_calldata(wire, &[word; 8]);
        }

        let commands = Bytes::from_static(&[0]);
        let aero_action = (vec![addr], addr, (0u16, word), true, word, addr).abi_encode();
        check_calldata(
            SwapWireAbi::AeroMetaRouter,
            &(commands.clone(), vec![Bytes::from(aero_action)], word),
        );

        let settle = Bytes::from((addr, word, false).abi_encode_params());
        let take = Bytes::from((addr, addr, word).abi_encode_params());
        let v4_swap = ((addr, addr, word, word, addr), true, 0u128, 0u128, &empty).abi_encode();
        let infinity_swap = (
            (addr, addr, addr, addr, word, B256::ZERO),
            true,
            0u128,
            0u128,
            &empty,
        )
            .abi_encode();
        for (wire, swap) in [
            (SwapWireAbi::UniV4Singleton, v4_swap.as_slice()),
            (SwapWireAbi::PancakeInfinity, infinity_swap.as_slice()),
            (SwapWireAbi::PancakeInfinityBin, infinity_swap.as_slice()),
        ] {
            let params = vec![Bytes::copy_from_slice(swap), settle.clone(), take.clone()];
            let actions = Bytes::from_static(&[0, 1, 2]);
            let payload = Bytes::from((actions, params).abi_encode_params());
            check_calldata(wire, &(commands.clone(), vec![payload], word));
        }

        for wire in [
            SwapWireAbi::CurveV1Int128,
            SwapWireAbi::CurveV2Uint256,
            SwapWireAbi::CurveUnderlying,
            SwapWireAbi::FluidDex,
        ] {
            check_calldata(wire, &[word; 4]);
        }
        for wire in [
            SwapWireAbi::CurveNgReceiver,
            SwapWireAbi::CurveCryptoReceiver,
            SwapWireAbi::MaverickV2,
            SwapWireAbi::CowAmmPool,
        ] {
            check_calldata(wire, &[word; 5]);
        }

        let single_swap = (B256::ZERO, 0u16, addr, addr, word, &empty);
        let funds = (addr, false, addr, false);
        check_calldata(
            SwapWireAbi::BalancerV2Vault,
            &(single_swap, funds, word, word),
        );
        check_calldata(
            SwapWireAbi::BalancerV3Router,
            &(addr, addr, addr, word, word, word, false, &empty),
        );
        check_calldata(
            SwapWireAbi::LiquidityBook,
            &(
                word,
                word,
                (vec![word], vec![0u16], path.clone()),
                addr,
                word,
            ),
        );
        check_calldata(SwapWireAbi::AmbientCroc, &(word, vec![word; 10]));
        check_calldata(SwapWireAbi::EkuboCore, &[word; 9]);
        check_calldata(
            SwapWireAbi::DodoProxy,
            &(addr, addr, word, word, vec![addr], word, false, word),
        );
        check_calldata(SwapWireAbi::WooFiRouter, &[word; 6]);
        check_calldata(
            SwapWireAbi::ShiftedDirect,
            &(word, word, vec![addr], path.clone(), addr, word),
        );

        let empty_fills: Vec<(U256, Bytes)> = Vec::new();
        let pendle_limit = (addr, word, empty_fills.clone(), empty_fills, &empty);
        check_calldata(
            SwapWireAbi::PendleV4,
            &(addr, addr, word, word, pendle_limit),
        );
        check_calldata(SwapWireAbi::Erc4626Vault, &(word, addr, addr));
        check_calldata(SwapWireAbi::ConvexBooster, &(word, word, false));

        let exact = |wire, protocol, asset_to_share| {
            usize::from(swap_calldata_bytes(wire, protocol, asset_to_share))
        };
        assert_eq!(
            exact(SwapWireAbi::ShiftedDirect, ProtocolId::CarbonDefi, false),
            4 + (addr, addr, vec![(word, 0u128)], word, 0u128)
                .abi_encode_params()
                .len(),
        );
        assert_eq!(
            exact(SwapWireAbi::ShiftedDirect, ProtocolId::SmarDex, false),
            4 + (word, word, path, addr, word).abi_encode_params().len(),
        );
        assert_eq!(
            exact(SwapWireAbi::ShiftedDirect, ProtocolId::BancorV3, false),
            4 + (addr, addr, word, word, word, addr)
                .abi_encode_params()
                .len(),
        );
        assert_eq!(
            exact(SwapWireAbi::PendleV4, ProtocolId::PendleV4, true),
            4 + (addr, addr, word, word).abi_encode_params().len(),
        );
        assert_eq!(
            exact(SwapWireAbi::Erc4626Vault, ProtocolId::Weth, true),
            4 + (word, addr).abi_encode_params().len(),
        );
        assert_eq!(
            exact(SwapWireAbi::ConvexBooster, ProtocolId::Convex, false),
            4 + (word, word).abi_encode_params().len(),
        );
    }

    #[test]
    fn csr_indexed_iterators_match_linear_scans_exhaustively() {
        for chain in Chain::ALL {
            let expected: Vec<&AmmVenueDescriptor> =
                AMM_VENUES.iter().filter(|v| v.chain == chain).collect();
            let actual: Vec<&AmmVenueDescriptor> = venues_for_chain(chain).collect();
            assert_eq!(expected, actual, "venues_for_chain mismatch on {chain:?}");

            for kind in PoolKindTag::ALL {
                let expected: Vec<&AmmVenueDescriptor> = AMM_VENUES
                    .iter()
                    .filter(|v| v.chain == chain && v.pool_kind == kind)
                    .collect();
                let actual: Vec<&AmmVenueDescriptor> = venues_for_pool_kind(chain, kind).collect();
                assert_eq!(
                    expected, actual,
                    "venues_for_pool_kind mismatch on {chain:?}/{kind:?}"
                );
            }

            for proto in ProtocolId::ALL {
                let expected: Vec<&AmmVenueDescriptor> = AMM_VENUES
                    .iter()
                    .filter(|v| v.protocol_id == proto && v.chain == chain)
                    .collect();
                let actual: Vec<&AmmVenueDescriptor> =
                    venues_for_protocol_on_chain(proto, chain).collect();
                assert_eq!(
                    expected, actual,
                    "venues_for_protocol_on_chain mismatch on {proto:?}/{chain:?}"
                );
            }
        }

        for proto in ProtocolId::ALL {
            let expected: Vec<&AmmVenueDescriptor> = AMM_VENUES
                .iter()
                .filter(|v| v.protocol_id == proto)
                .collect();
            let actual: Vec<&AmmVenueDescriptor> = venues_for_protocol(proto).collect();
            assert_eq!(
                expected, actual,
                "venues_for_protocol mismatch on {proto:?}"
            );
        }

        let idx = venue_index();
        assert_eq!(idx.backing.len(), AMM_VENUES.len().saturating_mul(5));
        assert!(
            idx.addresses.len() < usize::from(AMBIGUOUS_ADDR_CODE).saturating_sub(1),
            "interned router address pool must never collide with AMBIGUOUS_ADDR_CODE"
        );
    }

    #[test]
    fn flat_router_and_factory_tables_match_const_scans_exhaustively() {
        let unknown_anchors = [
            Address::ZERO,
            Address::repeat_byte(0x42),
            Address::repeat_byte(0x99),
            Address::repeat_byte(0xee),
        ];
        let mut all_anchors: Vec<Address> = AMM_VENUES
            .iter()
            .map(|desc| desc.factory_or_vault)
            .collect();
        all_anchors.extend_from_slice(&unknown_anchors);
        all_anchors.sort();
        all_anchors.dedup();

        for chain in Chain::ALL {
            for proto in ProtocolId::ALL {
                for wire in SwapWireAbi::ALL {
                    assert_eq!(
                        router_for_protocol_wire(chain, proto, wire),
                        router_for_protocol_wire_indexed(chain, proto, wire),
                        "router_for_protocol_wire mismatch on {chain:?}/{proto:?}/{wire:?}"
                    );
                    assert_eq!(
                        factory_registry_for_protocol_wire(chain, proto, wire),
                        factory_registry_for_protocol_wire_indexed(chain, proto, wire),
                        "factory_registry_for_protocol_wire mismatch on {chain:?}/{proto:?}/{wire:?}"
                    );
                }
            }

            for &anchor in &all_anchors {
                let expected: Vec<&AmmVenueDescriptor> = AMM_VENUES
                    .iter()
                    .filter(|v| v.chain == chain && v.factory_or_vault == anchor)
                    .collect();
                let actual: Vec<&AmmVenueDescriptor> = venues_by_factory(chain, anchor).collect();
                assert_eq!(
                    expected, actual,
                    "venues_by_factory mismatch on {chain:?}/{anchor:#x}"
                );

                // Cross-protocol check: passing a known anchor from another protocol must never
                // falsely fall back to the queried protocol's default router.
                for proto in [
                    ProtocolId::UniswapV3,
                    ProtocolId::AerodromeSlipstream,
                    ProtocolId::AeroMetaDex,
                    ProtocolId::CurveStableSwapNg,
                    ProtocolId::BalancerV3,
                ] {
                    assert_eq!(
                        router_for_venue(chain, proto, anchor),
                        router_for_venue_indexed(chain, proto, anchor),
                        "router_for_venue cross-protocol mismatch on {chain:?}/{proto:?}/{anchor:#x}"
                    );
                }
            }
        }
    }
}
