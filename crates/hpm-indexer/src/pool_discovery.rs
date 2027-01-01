//! Full-width strictly RPC-only 29-protocol factory/registry & pair-directed pool discovery
//! (`ADR-001`, `SPEC-06 §4`).
//!
//! Composes bytecode-pinned factories from `contracts/manifest.toml` (`factories_for_chain`) with
//! the live-RPC-verified 29-protocol static catalog in [`hpm_protocols::amm_registry`] (manifest
//! entries take precedence; zero duplicates) across Ethereum Mainnet, Base, Optimism, and Arbitrum:
//! - **Mode 1 — Pair-Directed On-Demand Discovery ([`discover_pools_for_pair`]):** expands
//!   `(src, dst) + (src, hub_i) + (hub_i, dst)` across canonical chain hubs and batches
//!   deterministic view probes across all registered venues via
//!   [`ErpcClient::multicall3_pinned_concurrent`] in 1–2 passes.
//! - **Mode 2 — Full-Chain Discovery ([`discover_chain_pools`]):** dynamically enumerates
//!   `SolidlyFactoryRegistry.poolFactories()`, Curve `AddressProviderNG` + `MetaRegistry` +
//!   TwoCrypto-NG + TriCrypto-NG, Balancer V2 `PoolRegistered` + V3 `PoolInitialized` + V3
//!   ERC-4626 buffers, Convex `Booster` Curve-LP wrappers, Uniswap v4 dynamic-fee & allowlisted
//!   hook pools, plus LB/Maverick/Fluid/DODO/WooFi/Algebra/Ambient/Ekubo/SmarDex/CoW/Fraxswap/
//!   Bancor/Carbon/Kyber — paginating newest-first (tail window) when a factory exceeds cap.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_primitives::{Address, B256, Signed, U256, Uint, address, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use bytes::Bytes;
use hpm_domain::{Chain, ProtocolArchetype, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::soa::{PPM_DENOMINATOR, bps_to_ppm};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BinFlavor, CustodyKind, GyroFlavor, HookPolicy, PmmFlavor,
    PoolKindTag, PoolVenueMeta, ShiftedFlavor, SolidlyCurveKind, TokenFlags, UniV4PoolKey,
    VaultPauseState,
};
use hpm_protocols::abi::{
    erc4626 as erc4626_abi, pendle as pendle_abi, solidly_cl as solidly_cl_abi,
    solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi,
};
use hpm_protocols::amm_registry::{
    AmmVenueDescriptor, DiscoveryAdapterKind, PENDLE_ROUTER_V4, SINGLETON_GROUP_NONE,
    SLIPSTREAM_TICK_SPACINGS, UNIV3_FEE_TIERS, gas_profile_for_wire_abi, venue_by_factory_indexed,
    venues_for_chain, venues_for_pool_kind,
};
use hpm_protocols::discovery::{FactoryDescriptor, factories_for_chain};
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, LogScanRequest, MAX_MULTICALL_CONCURRENCY,
    MulticallFailurePolicy, MulticallRequest, MulticallResult, SnapshotHeader,
};
use parking_lot::Mutex;

use crate::abi_ext::singleton_ext;
use crate::abi_ext::{
    algebra_ext, balancer_ext, convex_ext, curve_crypto_ext, curve_ng_ext, discrete_bin_ext,
    erc20_ext, kyber_elastic, pmm_ext, shifted_cp_ext, slipstream_ext, solidly_v2_ext, univ2_ext,
    univ3_ext,
};
use crate::error::IndexerError;
use crate::hydration::{
    BalancerVaultBinding, DEFAULT_ACTIVE_BIN_WINDOW, DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
    HubTokenClass, PoolSeed, TokenSeed, UNIV4_DYNAMIC_FEE_FLAG,
};
use crate::store::{
    ArchivedPoolSeedPayload, IndexerStore, PersistedDiscoveredPool, PersistedDiscoveredToken,
    PersistedFactoryCreation, RouteSeedScan,
};

/// Default maximum pools enumerated per factory when not overridden by caller or CLI flags.
pub const DEFAULT_MAX_POOLS_PER_FACTORY: usize = 64;

/// Default historical block lookback window used for log-only factories when no persisted
/// watermark and no explicit `from_block` are supplied.
pub const DEFAULT_DISCOVERY_LOG_LOOKBACK_BLOCKS: u64 = 20_000;

/// Conservative fail-closed fee cap for Curve StableSwap-NG / `CryptoSwap` pools (`1% = 10_000 ppm`).
const DEFAULT_CURVE_FEE_CAP_PPM: u32 = 10_000;

/// Conservative fail-closed fee cap for Balancer / Gyro / `CoW` pools (`1% = 10_000 ppm`).
const DEFAULT_BALANCER_FEE_CAP_PPM: u32 = 10_000;

/// Conservative fail-closed fee cap for Pendle markets (`5% = 50_000 ppm`).
const DEFAULT_PENDLE_FEE_CAP_PPM: u32 = 50_000;

/// Conservative fail-closed fee cap for dynamic-fee Uniswap v4 pools (`1% = 10_000 ppm`).
const DEFAULT_UNIV4_DYNAMIC_FEE_CAP_PPM: u32 = 10_000;

/// Conservative fail-closed fee cap for `DiscreteBin` / PMM / `ShiftedCp` pools (`1% = 10_000 ppm`).
const DEFAULT_EXTENDED_AMM_FEE_CAP_PPM: u32 = 10_000;

/// Default `UniV2` pair gas overhead estimate.
const DEFAULT_UNIV2_GAS_OVERHEAD: u32 = 90_000;

/// Bounded concurrency for `ErpcClient::multicall3_pinned_concurrent` discovery batches.
const DISCOVERY_MULTICALL_CONCURRENCY: usize = 8;

/// Unified discovery venue descriptor composed from `contracts/manifest.toml` and `amm_registry`.
///
/// Manifest-pinned entries from `factories_for_chain` strictly take precedence over
/// [`hpm_protocols::amm_registry::venues_for_chain`] with zero duplicate factories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ComposedDiscoveryVenue {
    /// Canonical protocol brand identifier.
    pub protocol_id: ProtocolId,
    /// Protocol release / curve generation.
    pub version: ProtocolVersion,
    /// Deployment chain.
    pub chain: Chain,
    /// Owning `PoolKindTag` partition.
    pub pool_kind: PoolKindTag,
    /// Concrete on-chain swap wire ABI.
    pub wire_abi: SwapWireAbi,
    /// On-chain discovery adapter kind.
    pub discovery_adapter: DiscoveryAdapterKind,
    /// Primary factory, registry, vault, or singleton `PoolManager` address.
    pub factory_or_vault: Address,
    /// Verified parent factory registry for an on-chain child deployment.
    pub registry_parent: Option<Address>,
    /// Optional router entrypoint address.
    pub router: Option<Address>,
    /// Optional lens, quoter, `StateView`, or `MetaRegistry` address.
    pub lens_or_quoter: Option<Address>,
    /// Optional companion contract (e.g. Aero `DynamicSwapFeeHook`).
    pub aux_address: Option<Address>,
    /// Fee tiers (ppm) or tick spacings for pair-directed view probes.
    pub fee_tiers: &'static [u32],
    /// Default swap fee hint in ppm.
    pub default_fee_ppm: u32,
    /// Cold execution gas units per leg.
    pub base_gas_units: u32,
    /// Incremental gas units per crossed tick/bin.
    pub per_step_gas_units: u16,
    /// Non-zero singleton flash-accounting group ID (`0` = standalone).
    pub singleton_group: u16,
    /// `true` iff this entry originated from or is pinned in `contracts/manifest.toml`.
    pub manifest_pinned: bool,
}

impl ComposedDiscoveryVenue {
    /// Converts this discovery venue into its compact 32-byte [`PoolVenueMeta`] row.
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

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "internal constructor forwarding manifest_pinned metadata bit"
    )]
    const fn from_amm_descriptor(desc: &AmmVenueDescriptor, manifest_pinned: bool) -> Self {
        Self {
            protocol_id: desc.protocol_id,
            version: desc.version,
            chain: desc.chain,
            pool_kind: desc.pool_kind,
            wire_abi: desc.wire_abi,
            discovery_adapter: desc.discovery_adapter,
            factory_or_vault: desc.factory_or_vault,
            registry_parent: None,
            router: desc.router,
            lens_or_quoter: desc.lens_or_quoter,
            aux_address: desc.aux_address,
            fee_tiers: desc.fee_tiers,
            default_fee_ppm: desc.default_fee_ppm,
            base_gas_units: desc.base_gas_units,
            per_step_gas_units: desc.per_step_gas_units,
            singleton_group: desc.singleton_group,
            manifest_pinned,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "maps all 14 PoolKindTag variants from manifest FactoryDescriptor to ComposedDiscoveryVenue"
    )]
    fn from_manifest_factory(factory: &FactoryDescriptor, chain: Chain) -> Option<Self> {
        if let Some(desc) = venue_by_factory_indexed(chain, factory.address) {
            return Some(Self::from_amm_descriptor(desc, true));
        }
        let pool_kind = factory.pool_kind?;
        let (adapter, wire_abi, fee_tiers, default_fee_ppm) = match (factory.archetype, pool_kind) {
            (ProtocolArchetype::SolidlyFactoryRegistry, _) => (
                DiscoveryAdapterKind::SolidlyFactoryRegistry,
                SwapWireAbi::SolidlyV2,
                &[][..],
                0,
            ),
            (_, PoolKindTag::UniV2) => (
                DiscoveryAdapterKind::UniV2Factory,
                SwapWireAbi::UniV2,
                &[][..],
                3_000,
            ),
            (_, PoolKindTag::AeroV2) => (
                DiscoveryAdapterKind::SolidlyV2Factory,
                SwapWireAbi::SolidlyV2,
                &[][..],
                3_000,
            ),
            (_, PoolKindTag::UniV3) => (
                DiscoveryAdapterKind::UniV3Factory,
                SwapWireAbi::UniV3Router02,
                UNIV3_FEE_TIERS,
                3_000,
            ),
            (_, PoolKindTag::AeroCl) => (
                DiscoveryAdapterKind::SlipstreamClFactory,
                SwapWireAbi::SlipstreamCl,
                SLIPSTREAM_TICK_SPACINGS,
                0,
            ),
            (_, PoolKindTag::UniV4) => (
                DiscoveryAdapterKind::UniV4Singleton,
                SwapWireAbi::UniV4Singleton,
                &[][..],
                0,
            ),
            (_, PoolKindTag::CurveNg) => (
                DiscoveryAdapterKind::CurveFactory,
                SwapWireAbi::CurveNgReceiver,
                &[][..],
                400,
            ),
            (_, PoolKindTag::Balancer) => (
                DiscoveryAdapterKind::BalancerV3Vault,
                SwapWireAbi::BalancerV3Router,
                &[][..],
                1_000,
            ),
            (_, PoolKindTag::Pendle) => (
                DiscoveryAdapterKind::PendleMarketFactory,
                SwapWireAbi::PendleV4,
                &[][..],
                0,
            ),
            (_, PoolKindTag::Erc4626) => (
                DiscoveryAdapterKind::Erc4626OrLst,
                SwapWireAbi::Erc4626Vault,
                &[][..],
                0,
            ),
            (_, PoolKindTag::CurveCrypto) => (
                DiscoveryAdapterKind::CurveFactory,
                SwapWireAbi::CurveV2Uint256,
                &[][..],
                4_000,
            ),
            (_, PoolKindTag::GyroElliptic) => (
                DiscoveryAdapterKind::GyroFactory,
                SwapWireAbi::BalancerV3Router,
                &[][..],
                1_000,
            ),
            (_, PoolKindTag::DiscreteBin) => (
                DiscoveryAdapterKind::LiquidityBookFactory,
                SwapWireAbi::LiquidityBook,
                &[][..],
                2_000,
            ),
            (_, PoolKindTag::ProactivePmm) => (
                DiscoveryAdapterKind::DodoFactory,
                SwapWireAbi::DodoProxy,
                &[][..],
                1_000,
            ),
            (_, PoolKindTag::ShiftedCp) => (
                DiscoveryAdapterKind::FluidDexFactory,
                SwapWireAbi::FluidDex,
                &[][..],
                1_000,
            ),
        };
        let gas = gas_profile_for_wire_abi(wire_abi);
        Some(Self {
            protocol_id: factory.protocol,
            version: ProtocolVersion::V2,
            chain,
            pool_kind,
            wire_abi,
            discovery_adapter: adapter,
            factory_or_vault: factory.address,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers,
            default_fee_ppm,
            base_gas_units: gas.base_gas_units,
            per_step_gas_units: gas.per_step_gas_units,
            singleton_group: SINGLETON_GROUP_NONE,
            manifest_pinned: true,
        })
    }
}

pub(crate) fn discovery_meta(
    venue: &ComposedDiscoveryVenue,
    kind: PoolKindTag,
) -> Option<PoolVenueMeta> {
    if kind == venue.pool_kind {
        return Some(venue.to_pool_venue_meta());
    }
    if venue.discovery_adapter == DiscoveryAdapterKind::CurveMetaRegistry
        && kind == PoolKindTag::CurveCrypto
    {
        let mut meta = venue.to_pool_venue_meta();
        meta.protocol_id = ProtocolId::CurveCryptoSwap;
        meta.version = ProtocolVersion::V2;
        meta.wire_abi = SwapWireAbi::CurveV2Uint256;
        let gas = gas_profile_for_wire_abi(meta.wire_abi);
        meta.base_gas_units = gas.base_gas_units;
        meta.per_step_gas_units = gas.per_step_gas_units;
        return Some(meta);
    }
    None
}

/// Composes bytecode-pinned factories from `contracts/manifest.toml` (`factories_for_chain`) with
/// the live-RPC-verified 29-protocol catalog in [`hpm_protocols::amm_registry::venues_for_chain`].
///
/// Manifest-pinned entries strictly take precedence and zero duplicate `(factory_or_vault,
/// discovery_adapter)` pairs are ever emitted.
#[must_use]
pub fn composed_venues_for_chain(
    registry: &ContractRegistry,
    chain: Chain,
) -> Vec<ComposedDiscoveryVenue> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(Address, DiscoveryAdapterKind)> = BTreeSet::new();

    // 1. Manifest-pinned factories take precedence.
    for factory in factories_for_chain(registry, chain) {
        if let Some(v) = ComposedDiscoveryVenue::from_manifest_factory(&factory, chain)
            && seen.insert((v.factory_or_vault, v.discovery_adapter))
        {
            out.push(v);
        }
    }

    // 2. Append remaining live-RPC-verified 29-protocol venues from `amm_registry`.
    for desc in venues_for_chain(chain) {
        if seen.insert((desc.factory_or_vault, desc.discovery_adapter)) {
            out.push(ComposedDiscoveryVenue::from_amm_descriptor(
                desc,
                desc.manifest_pinned,
            ));
        }
    }

    for venue in &mut out {
        if venue.discovery_adapter == DiscoveryAdapterKind::AmbientSingleton
            && chain == Chain::EthereumMainnet
        {
            venue.lens_or_quoter = Some(address!("CA00926b6190c2C59336E73F02569c356d7B6b56"));
        }
    }

    out
}

/// Request parameters for Mode-1 pair-directed on-demand discovery ([`discover_pools_for_pair`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairDiscoveryRequest {
    /// Target EVM chain.
    pub chain: Chain,
    /// Source token address.
    pub src: Address,
    /// Destination token address.
    pub dst: Address,
    /// Additional intermediate hub token addresses (always merged with canonical chain hubs
    /// `WETH`, `USDC`, `USDT`, `DAI`, `wstETH`, `WBTC`/`cbBTC`).
    pub hubs: Vec<Address>,
    /// Active CLMM tick-bitmap word half-width assigned to discovered CLMM pools.
    pub clmm_tick_window_words: u16,
    /// Active discrete-bin half-width assigned to discovered `DiscreteBin` pools (`±32`).
    pub discrete_bin_window: u16,
    /// Allowlisted Uniswap v4 hook contract addresses (admitted with deterministic policy).
    pub allowlisted_v4_hooks: Vec<Address>,
}

impl PairDiscoveryRequest {
    /// Creates a pair-directed discovery request for `(src, dst)` on `chain` using canonical
    /// chain hubs and production defaults.
    #[must_use]
    pub const fn new(chain: Chain, src: Address, dst: Address) -> Self {
        Self {
            chain,
            src,
            dst,
            hubs: Vec::new(),
            clmm_tick_window_words: DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
            discrete_bin_window: DEFAULT_ACTIVE_BIN_WINDOW,
            allowlisted_v4_hooks: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenCachePolicy {
    ReuseCached,
    FullRescan,
}

/// Configuration for [`discover_chain_pools`].
#[expect(
    clippy::struct_excessive_bools,
    reason = "preserves Copy PoolDiscoveryConfig backward compatibility while toggling amm_registry & UniV4 dynamic-fee admission"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolDiscoveryConfig {
    /// Target EVM chain.
    pub chain: Chain,
    /// Optional explicit starting block for factory creation log scans (overrides persisted
    /// factory watermarks when set).
    pub from_block: Option<u64>,
    /// Maximum number of child pools enumerated per factory contract.
    pub max_pools_per_factory: usize,
    /// Active CLMM tick-bitmap word half-width assigned to all discovered `UniV3`, `AeroCl`, and
    /// `UniV4` pools (clamped to `>= 1`).
    pub clmm_tick_window_words: u16,
    /// Initial `eth_getLogs` chunk span in blocks (auto-halved on `-32005`).
    pub initial_log_chunk_size: u64,
    /// Default lookback window when no watermark and no `from_block` exist.
    pub default_log_lookback_blocks: u64,
    /// When `true`, ignores previously persisted seeds/watermarks and performs a fresh scan.
    pub full_rescan: bool,
    /// When `true`, composes [`hpm_protocols::amm_registry::venues_for_chain`] alongside
    /// manifest-pinned factories (default `true`).
    pub include_amm_registry_venues: bool,
    /// When `true`, admits Uniswap v4 dynamic-fee (`0x800000`) & deterministic hooked pools
    /// instead of dropping every non-zero hook blindly (default `true`).
    pub admit_v4_dynamic_fee_hooks: bool,
    /// Explicit hook addresses approved for deterministic execution.
    pub allowlisted_v4_hooks: &'static [Address],
}

impl PoolDiscoveryConfig {
    /// Creates a production default discovery config for `chain` using
    /// [`DEFAULT_MAX_POOLS_PER_FACTORY`] and [`DEFAULT_ACTIVE_TICK_WINDOW_WORDS`].
    #[must_use]
    pub const fn new(chain: Chain) -> Self {
        Self {
            chain,
            from_block: None,
            max_pools_per_factory: DEFAULT_MAX_POOLS_PER_FACTORY,
            clmm_tick_window_words: DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
            initial_log_chunk_size: DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
            default_log_lookback_blocks: DEFAULT_DISCOVERY_LOG_LOOKBACK_BLOCKS,
            full_rescan: false,
            include_amm_registry_venues: true,
            admit_v4_dynamic_fee_hooks: true,
            allowlisted_v4_hooks: &[],
        }
    }
}

/// Complete RPC-discovered token metadata, multi-protocol [`PoolSeed`]s, orthogonal
/// [`PoolVenueMeta`] rows, and fail-closed fee caps ready for [`crate::hydrate_pool_snapshot_with`].
#[derive(Clone, Debug)]
pub struct PoolDiscoveryReport {
    /// Target EVM chain.
    pub chain: Chain,
    /// Pinned block height up to which discovery scanned.
    pub scanned_to_block: u64,
    /// Number of verified factories/registries scanned.
    pub factories_scanned: usize,
    /// Number of factories resumed from a persisted `IndexerStore` watermark.
    pub factories_resumed: usize,
    /// Number of pool seeds loaded from persisted `IndexerStore` cache before merging new ones.
    pub cached_pools_loaded: usize,
    /// Number of newly discovered pool seeds added during this run.
    pub newly_discovered_pools: usize,
    /// Resolved ERC-20 (and native sentinel) token metadata seeds.
    pub tokens: Vec<TokenSeed>,
    /// Deduplicated multi-protocol [`PoolSeed`]s across all discovered families.
    pub pools: Vec<PoolSeed>,
    /// Deterministic per-pool fee caps (ppm) keyed by [`PoolSeed::fee_cap_address`] for
    /// [`crate::HydrationStrictness::FailClosed`].
    pub fee_caps: BTreeMap<Address, u32>,
    /// Orthogonal 29-protocol [`PoolVenueMeta`] keyed by [`PoolSeed::fee_cap_address`] for 1:1
    /// attachment onto [`hpm_pool_state::PoolSnapshot::venue_meta`].
    pub venue_meta: BTreeMap<Address, PoolVenueMeta>,
}

/// Canonical hub token metadata descriptor for chain-aware `HubTokenClass` & hazard flags.
#[derive(Clone, Copy)]
struct CanonicalHubMeta {
    address: Address,
    decimals: u8,
    flags: TokenFlags,
    price_hint_e18: u128,
}

const ONE_E18: u128 = 1_000_000_000_000_000_000;
const ETH_PRICE_HINT: u128 = 3_000 * ONE_E18;
const WSTETH_PRICE_HINT: u128 = 3_500 * ONE_E18;
const BTC_PRICE_HINT: u128 = 90_000 * ONE_E18;

pub(crate) fn is_canonical_hub_token(chain: Chain, addr: Address) -> bool {
    canonical_hubs_for_chain(chain)
        .iter()
        .any(|h| h.address == addr)
}

#[expect(
    clippy::too_many_lines,
    reason = "static canonical hub-token metadata table across Base, Ethereum Mainnet, Optimism, and Arbitrum"
)]
const fn canonical_hubs_for_chain(chain: Chain) -> &'static [CanonicalHubMeta] {
    const BASE_HUBS: &[CanonicalHubMeta] = &[
        CanonicalHubMeta {
            address: address!("4200000000000000000000000000000000000006"), // WETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"), // USDC
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("d9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA"), // USDbC
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("cbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"), // cbBTC
            decimals: 8,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: BTC_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("c1CBa3fCea344f92D9239c08C0568f6F2F0ee452"), // wstETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: WSTETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22"), // cbETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: WSTETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb"), // DAI
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ONE_E18,
        },
    ];
    const MAINNET_HUBS: &[CanonicalHubMeta] = &[
        CanonicalHubMeta {
            address: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"), // WETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"), // USDC
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("dAC17F958D2ee523a2206206994597C13D831ec7"), // USDT
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("6B175474E89094C44Da98b954EedeAC495271d0F"), // DAI
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"), // WBTC
            decimals: 8,
            flags: TokenFlags::NONE,
            price_hint_e18: BTC_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"), // wstETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: WSTETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("ae7ab96520DE3A18E5e111B5EaAb095312D7fE84"), // stETH (rebasing)
            decimals: 18,
            flags: TokenFlags::new(TokenFlags::REBASING),
            price_hint_e18: ETH_PRICE_HINT,
        },
    ];
    const OPTIMISM_HUBS: &[CanonicalHubMeta] = &[
        CanonicalHubMeta {
            address: address!("4200000000000000000000000000000000000006"), // WETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("0b2C639c533813f4Aa9D7837CAf62653d097Ff85"), // USDC
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("94b008aA00579c1307B0EF2c499aD98a8ce58e58"), // USDT
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("DA10009cBd5D07dd0CeCc66161FC93D7c9000da1"), // DAI
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("1F32b1c2345538c0c6f582fCB022739c4A194Ebb"), // wstETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: WSTETH_PRICE_HINT,
        },
    ];
    const ARBITRUM_HUBS: &[CanonicalHubMeta] = &[
        CanonicalHubMeta {
            address: address!("82aF49447D8a07e3bd95BD0d56f35241523fBab1"), // WETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: ETH_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("af88d065e77c8cC2239327C5EDb3A432268e5831"), // USDC
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("Fd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"), // USDT
            decimals: 6,
            flags: TokenFlags::new(TokenFlags::PAUSABLE),
            price_hint_e18: ONE_E18,
        },
        CanonicalHubMeta {
            address: address!("2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f"), // WBTC
            decimals: 8,
            flags: TokenFlags::NONE,
            price_hint_e18: BTC_PRICE_HINT,
        },
        CanonicalHubMeta {
            address: address!("5979D7b546E38E414F7E9822514be443A4800529"), // wstETH
            decimals: 18,
            flags: TokenFlags::NONE,
            price_hint_e18: WSTETH_PRICE_HINT,
        },
    ];
    match chain {
        Chain::Base => BASE_HUBS,
        Chain::EthereumMainnet => MAINNET_HUBS,
        Chain::Optimism => OPTIMISM_HUBS,
        Chain::ArbitrumOne => ARBITRUM_HUBS,
    }
}

/// Mode-1 Pair-Directed On-Demand Discovery across all 29 live-verified AMM venues on
/// `request.chain` (`#795 §3A`).
///
/// Expands every unordered pair of distinct nonzero addresses among `src`, `dst`, canonical
/// chain hubs and `request.hubs`, including hub-to-hub pairs. Batches deterministic view
/// probes across ALL composed venues via [`ErpcClient::multicall3_pinned_concurrent`] in 1–2
/// passes, resolving ERC-20 decimals and attaching exact 1:1 [`PoolVenueMeta`].
///
/// # Errors
///
/// Returns [`IndexerError`] on chain mismatch, RPC transport failure, or store failure.
pub async fn discover_pools_for_pair(
    client: &ErpcClient,
    header: &SnapshotHeader,
    registry: &ContractRegistry,
    store: Option<&IndexerStore>,
    request: &PairDiscoveryRequest,
) -> Result<PoolDiscoveryReport, IndexerError> {
    discover_pair(client, header, registry, store, request, None).await
}

/// Keep the first pair for each exact token set within one pinned route.
/// Default requests probe every unordered pair in that set, regardless of
/// direction. Custom hubs, windows or hook policies are outside this path.
#[doc(hidden)]
pub fn retain_distinct_route_pair_scopes(chain: Chain, pairs: &mut Vec<(Address, Address)>) {
    if pairs.len() > 1 {
        let mut seen = BTreeSet::new();
        pairs.retain(|&(src, dst)| {
            seen.insert(pair_tokens(&PairDiscoveryRequest::new(chain, src, dst)))
        });
    }
}

/// Internal bridge to the runtime's ordered, bounded poller. All requests
/// share one store and pin. No reads or RPCs run until the futures are polled.
#[doc(hidden)]
pub fn route_pair_discoveries<'a>(
    client: &'a ErpcClient,
    header: &'a SnapshotHeader,
    registry: &'a ContractRegistry,
    store: Option<&'a IndexerStore>,
    pairs: Vec<(Address, Address)>,
) -> impl Iterator<Item = impl Future<Output = Result<PoolDiscoveryReport, IndexerError>> + 'a> + 'a
{
    let scan = store.map(|_| {
        Arc::new(Mutex::new(RouteSeedScan::new(pairs.iter().map(
            |&(src, dst)| pair_tokens(&PairDiscoveryRequest::new(header.chain, src, dst)),
        ))))
    });
    pairs.into_iter().map(move |(src, dst)| {
        let scan = scan.clone();
        async move {
            let request = PairDiscoveryRequest::new(header.chain, src, dst);
            discover_pair(client, header, registry, store, &request, scan.as_deref()).await
        }
    })
}

fn pair_tokens(request: &PairDiscoveryRequest) -> BTreeSet<Address> {
    canonical_hubs_for_chain(request.chain)
        .iter()
        .map(|h| h.address)
        .chain(request.hubs.iter().copied())
        .chain([request.src, request.dst])
        .filter(|token| !token.is_zero())
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "orchestrates canonical hub-pair expansion and 2-pass concurrent Multicall3 pair-directed discovery across all 29 AMM venues"
)]
async fn discover_pair(
    client: &ErpcClient,
    header: &SnapshotHeader,
    registry: &ContractRegistry,
    store: Option<&IndexerStore>,
    request: &PairDiscoveryRequest,
    scan: Option<&Mutex<RouteSeedScan>>,
) -> Result<PoolDiscoveryReport, IndexerError> {
    enum PairProbeKind {
        SingleAddrPool {
            venue_idx: usize,
            pool_kind: PoolKindTag,
        },
        CurveMetaList {
            venue_idx: usize,
        },
        LbPairInfoList {
            venue_idx: usize,
        },
        AddrList {
            venue_idx: usize,
            shifted_flavor: Option<ShiftedFlavor>,
            pmm_flavor: Option<PmmFlavor>,
            bin_flavor: Option<BinFlavor>,
        },
        FluidTotalDexes {
            venue_idx: usize,
        },
        WooRouterPool {
            venue_idx: usize,
        },
        ConvexPoolLength {
            venue_idx: usize,
        },
        AmbientQueryPrice {
            venue_idx: usize,
            token0: Address,
            token1: Address,
        },
    }

    let chain = request.chain;
    if header.chain != chain {
        return Err(IndexerError::InvalidInput(std::borrow::Cow::Borrowed(
            "PairDiscoveryRequest chain does not match SnapshotHeader chain",
        )));
    }
    let tick_window = request.clmm_tick_window_words.max(1);
    let bin_window = request.discrete_bin_window;

    // 1. Include every unordered pair among the endpoints and routing hubs.
    let target_tokens = pair_tokens(request);
    let pair_list = unordered_token_pairs(&target_tokens);
    let scope = PairScope {
        tokens: &target_tokens,
    };

    // 2. Compose all registered 29-protocol venues (manifest-pinned entries take precedence).
    let mut venues = composed_venues_for_chain(registry, chain);
    expand_dynamic_registries(client, header, &mut venues).await?;
    if let Some(store) = store {
        record_registry_parents(store, header, &venues)?;
    }

    let curve_meta_registry = venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::CurveMetaRegistry)
        .map(|v| v.factory_or_vault);

    // 3. Pass 1: ONE batched concurrent Multicall3 probing all deterministic pair-view factories.
    let mut pass1_reqs: Vec<MulticallRequest> = Vec::new();
    let mut pass1_meta: Vec<PairProbeKind> = Vec::new();
    let mut factories_scanned: usize = 0;

    for (v_idx, venue) in venues.iter().enumerate() {
        match venue.discovery_adapter {
            DiscoveryAdapterKind::UniV2Factory
            | DiscoveryAdapterKind::FraxswapFactory
            | DiscoveryAdapterKind::SmarDexFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    pass1_reqs.push(mc_allow(
                        venue.factory_or_vault,
                        univ2_ext::getPairCall {
                            tokenA: a,
                            tokenB: b,
                        }
                        .abi_encode(),
                    ));
                    pass1_meta.push(PairProbeKind::SingleAddrPool {
                        venue_idx: v_idx,
                        pool_kind: venue.pool_kind,
                    });
                }
            }
            DiscoveryAdapterKind::SolidlyV2Factory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    for stable in [false, true] {
                        pass1_reqs.push(mc_allow(
                            venue.factory_or_vault,
                            solidly_v2_ext::getPoolCall {
                                tokenA: a,
                                tokenB: b,
                                stable,
                            }
                            .abi_encode(),
                        ));
                        pass1_meta.push(PairProbeKind::SingleAddrPool {
                            venue_idx: v_idx,
                            pool_kind: PoolKindTag::AeroV2,
                        });
                    }
                }
            }
            DiscoveryAdapterKind::UniV3Factory | DiscoveryAdapterKind::KyberElasticFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                let tiers = if venue.fee_tiers.is_empty() {
                    UNIV3_FEE_TIERS
                } else {
                    venue.fee_tiers
                };
                for &(a, b) in &pair_list {
                    for &fee in tiers {
                        if let Ok(fee_u24) = Uint::<24, 1>::try_from(fee) {
                            pass1_reqs.push(mc_allow(
                                venue.factory_or_vault,
                                univ3_ext::getPoolCall {
                                    tokenA: a,
                                    tokenB: b,
                                    fee: fee_u24,
                                }
                                .abi_encode(),
                            ));
                            pass1_meta.push(PairProbeKind::SingleAddrPool {
                                venue_idx: v_idx,
                                pool_kind: PoolKindTag::UniV3,
                            });
                        }
                    }
                }
            }
            DiscoveryAdapterKind::SlipstreamClFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                let spacings = if venue.fee_tiers.is_empty() {
                    SLIPSTREAM_TICK_SPACINGS
                } else {
                    venue.fee_tiers
                };
                for &(a, b) in &pair_list {
                    for &sp in spacings {
                        if let Ok(sp_i32) = i32::try_from(sp)
                            && let Ok(sp_i24) = Signed::<24, 1>::try_from(sp_i32)
                        {
                            pass1_reqs.push(mc_allow(
                                venue.factory_or_vault,
                                slipstream_ext::getPoolCall {
                                    tokenA: a,
                                    tokenB: b,
                                    tickSpacing: sp_i24,
                                }
                                .abi_encode(),
                            ));
                            pass1_meta.push(PairProbeKind::SingleAddrPool {
                                venue_idx: v_idx,
                                pool_kind: PoolKindTag::AeroCl,
                            });
                        }
                    }
                }
            }
            DiscoveryAdapterKind::AlgebraFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    pass1_reqs.push(mc_allow(
                        venue.factory_or_vault,
                        algebra_ext::poolByPairCall {
                            tokenA: a,
                            tokenB: b,
                        }
                        .abi_encode(),
                    ));
                    pass1_meta.push(PairProbeKind::SingleAddrPool {
                        venue_idx: v_idx,
                        pool_kind: PoolKindTag::UniV3,
                    });
                }
            }
            DiscoveryAdapterKind::CurveMetaRegistry => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    pass1_reqs.push(mc_allow(
                        venue.factory_or_vault,
                        curve_ng_ext::find_pools_for_coinsCall { _from: a, _to: b }.abi_encode(),
                    ));
                    pass1_meta.push(PairProbeKind::CurveMetaList { venue_idx: v_idx });
                }
            }
            DiscoveryAdapterKind::CurveFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(from, to) in &pair_list {
                    for index in 0..4u8 {
                        pass1_reqs.push(mc_allow(
                            venue.factory_or_vault,
                            curve_ng_ext::find_pool_for_coinsCall {
                                from,
                                to,
                                index: U256::from(index),
                            }
                            .abi_encode(),
                        ));
                        pass1_meta.push(PairProbeKind::SingleAddrPool {
                            venue_idx: v_idx,
                            pool_kind: venue.pool_kind,
                        });
                    }
                }
            }
            DiscoveryAdapterKind::LiquidityBookFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    pass1_reqs.push(mc_allow(
                        venue.factory_or_vault,
                        discrete_bin_ext::getAllLBPairsCall {
                            tokenX: a,
                            tokenY: b,
                        }
                        .abi_encode(),
                    ));
                    pass1_meta.push(PairProbeKind::LbPairInfoList { venue_idx: v_idx });
                }
            }
            DiscoveryAdapterKind::MaverickV2Factory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    pass1_reqs.push(mc_allow(
                        venue.factory_or_vault,
                        discrete_bin_ext::maverick_pair_lookup::lookupCall {
                            tokenA: a,
                            tokenB: b,
                            startIndex: U256::ZERO,
                            endIndex: U256::from(16u64),
                        }
                        .abi_encode(),
                    ));
                    pass1_meta.push(PairProbeKind::AddrList {
                        venue_idx: v_idx,
                        shifted_flavor: None,
                        pmm_flavor: None,
                        bin_flavor: Some(BinFlavor::MaverickV1V2),
                    });
                }
            }
            DiscoveryAdapterKind::DodoFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    for (base, quote) in [(a, b), (b, a)] {
                        pass1_reqs.push(mc_allow(
                            venue.factory_or_vault,
                            pmm_ext::getDODOPoolCall {
                                baseToken: base,
                                quoteToken: quote,
                            }
                            .abi_encode(),
                        ));
                        pass1_meta.push(PairProbeKind::AddrList {
                            venue_idx: v_idx,
                            shifted_flavor: None,
                            pmm_flavor: Some(PmmFlavor::Dodo),
                            bin_flavor: None,
                        });
                    }
                }
            }
            DiscoveryAdapterKind::KyberClassicFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                for &(a, b) in &pair_list {
                    pass1_reqs.push(mc_allow(
                        venue.factory_or_vault,
                        shifted_cp_ext::getPoolsCall {
                            token0: a,
                            token1: b,
                        }
                        .abi_encode(),
                    ));
                    pass1_meta.push(PairProbeKind::AddrList {
                        venue_idx: v_idx,
                        shifted_flavor: Some(ShiftedFlavor::KyberDmm),
                        pmm_flavor: None,
                        bin_flavor: None,
                    });
                }
            }
            DiscoveryAdapterKind::FluidDexFactory => {
                factories_scanned = factories_scanned.saturating_add(1);
                pass1_reqs.push(mc_allow(
                    venue.factory_or_vault,
                    shifted_cp_ext::totalDexesCall {}.abi_encode(),
                ));
                pass1_meta.push(PairProbeKind::FluidTotalDexes { venue_idx: v_idx });
            }
            DiscoveryAdapterKind::WooFiPool => {
                factories_scanned = factories_scanned.saturating_add(1);
                let router_or_pool = venue.router.unwrap_or(venue.factory_or_vault);
                pass1_reqs.push(mc_allow(
                    router_or_pool,
                    pmm_ext::wooPoolCall {}.abi_encode(),
                ));
                pass1_meta.push(PairProbeKind::WooRouterPool { venue_idx: v_idx });
            }
            DiscoveryAdapterKind::ConvexBooster => {
                factories_scanned = factories_scanned.saturating_add(1);
                pass1_reqs.push(mc_allow(
                    venue.factory_or_vault,
                    convex_ext::poolLengthCall {}.abi_encode(),
                ));
                pass1_meta.push(PairProbeKind::ConvexPoolLength { venue_idx: v_idx });
            }
            DiscoveryAdapterKind::AmbientSingleton => {
                if let Some(lens) = venue.lens_or_quoter {
                    factories_scanned = factories_scanned.saturating_add(1);
                    for &(a, b) in &pair_list {
                        pass1_reqs.push(mc_allow(
                            lens,
                            shifted_cp_ext::queryPriceCall {
                                base: a,
                                quote: b,
                                poolIdx: U256::from(420u64),
                            }
                            .abi_encode(),
                        ));
                        pass1_meta.push(PairProbeKind::AmbientQueryPrice {
                            venue_idx: v_idx,
                            token0: a,
                            token1: b,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let pass1_out = if pass1_reqs.is_empty() {
        Vec::new()
    } else {
        client
            .multicall3_pinned_concurrent(
                header,
                &pass1_reqs,
                DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
            )
            .await?
    };

    // Collect discovered candidate pool addresses grouped by kind + venue index.
    let mut univ2_hits: Vec<(usize, Address)> = Vec::new();
    let mut smardex_hits: Vec<(usize, Address)> = Vec::new();
    let mut aerov2_hits: Vec<(usize, Address)> = Vec::new();
    let mut univ3_hits: Vec<(usize, Address)> = Vec::new();
    let mut aerocl_hits: Vec<(usize, Address)> = Vec::new();
    let mut curve_hits: Vec<(usize, Address)> = Vec::new();
    let mut lb_hits: Vec<(usize, Address, u16)> = Vec::new();
    let mut maverick_hits: Vec<(usize, Address)> = Vec::new();
    let mut dodo_hits: Vec<(usize, Address)> = Vec::new();
    let mut kyber_dmm_hits: Vec<(usize, Address)> = Vec::new();
    let mut fluid_factories: Vec<(usize, usize)> = Vec::new();
    let mut woofi_pools: Vec<(usize, Address)> = Vec::new();
    let mut convex_boosters: Vec<(usize, usize)> = Vec::new();
    let mut ambient_pairs: Vec<(usize, Address, Address)> = Vec::new();

    for (meta, res) in pass1_meta.into_iter().zip(pass1_out.iter()) {
        if !res.succeeded {
            continue;
        }
        match meta {
            PairProbeKind::SingleAddrPool {
                venue_idx,
                pool_kind,
            } => {
                if let Some(addr) = decode_addr_result(Some(res))
                    && !addr.is_zero()
                {
                    match pool_kind {
                        PoolKindTag::UniV2 => univ2_hits.push((venue_idx, addr)),
                        PoolKindTag::ShiftedCp => smardex_hits.push((venue_idx, addr)),
                        PoolKindTag::AeroV2 => aerov2_hits.push((venue_idx, addr)),
                        PoolKindTag::UniV3 => univ3_hits.push((venue_idx, addr)),
                        PoolKindTag::AeroCl => aerocl_hits.push((venue_idx, addr)),
                        PoolKindTag::CurveNg | PoolKindTag::CurveCrypto => {
                            curve_hits.push((venue_idx, addr));
                        }
                        _ => {}
                    }
                }
            }
            PairProbeKind::CurveMetaList { venue_idx } => {
                if let Ok(pools) = curve_ng_ext::find_pools_for_coinsCall::abi_decode_returns(
                    res.return_data.as_ref(),
                ) {
                    for p in pools {
                        if !p.is_zero() {
                            curve_hits.push((venue_idx, p));
                        }
                    }
                }
            }
            PairProbeKind::LbPairInfoList { venue_idx } => {
                if let Ok(infos) = discrete_bin_ext::getAllLBPairsCall::abi_decode_returns(
                    res.return_data.as_ref(),
                ) {
                    for info in infos {
                        if !info.lbPair.is_zero() && !info.ignoredForRouting {
                            lb_hits.push((venue_idx, info.lbPair, info.binStep));
                        }
                    }
                }
            }
            PairProbeKind::AddrList {
                venue_idx,
                shifted_flavor,
                pmm_flavor,
                bin_flavor,
                ..
            } => {
                if let Ok(addrs) =
                    discrete_bin_ext::lookupCall::abi_decode_returns(res.return_data.as_ref())
                {
                    for p in addrs {
                        if p.is_zero() {
                            continue;
                        }
                        if bin_flavor.is_some() {
                            maverick_hits.push((venue_idx, p));
                        } else if pmm_flavor.is_some() {
                            dodo_hits.push((venue_idx, p));
                        } else if shifted_flavor.is_some() {
                            kyber_dmm_hits.push((venue_idx, p));
                        }
                    }
                }
            }
            PairProbeKind::FluidTotalDexes { venue_idx } => {
                if let Ok(total_u256) =
                    shifted_cp_ext::totalDexesCall::abi_decode_returns(res.return_data.as_ref())
                {
                    let total = usize::try_from(total_u256).unwrap_or(0);
                    if total > 0 {
                        fluid_factories.push((venue_idx, total));
                    }
                }
            }
            PairProbeKind::WooRouterPool { venue_idx } => {
                if let Some(pool) = decode_addr_result(Some(res))
                    && !pool.is_zero()
                {
                    woofi_pools.push((venue_idx, pool));
                }
            }
            PairProbeKind::ConvexPoolLength { venue_idx } => {
                if let Ok(len_u256) =
                    convex_ext::poolLengthCall::abi_decode_returns(res.return_data.as_ref())
                {
                    let len = usize::try_from(len_u256).unwrap_or(0);
                    if len > 0 {
                        convex_boosters.push((venue_idx, len));
                    }
                }
            }
            PairProbeKind::AmbientQueryPrice {
                venue_idx,
                token0,
                token1,
            } => {
                if let Ok(price) =
                    shifted_cp_ext::queryPriceCall::abi_decode_returns(res.return_data.as_ref())
                    && price > 0
                {
                    ambient_pairs.push((venue_idx, token0, token1));
                }
            }
        }
    }

    // 4. Pass 2: Probe metadata for all discovered addresses & attach exact PoolVenueMeta!
    let mut seed_records: BTreeMap<[u8; 32], (PersistedDiscoveredPool, Option<PoolVenueMeta>)> =
        BTreeMap::new();
    let mut insert_records = |recs: Vec<PersistedDiscoveredPool>,
                              venue: &ComposedDiscoveryVenue| {
        for rec in recs {
            let key = rec.seed.storage_key_hash();
            let meta = discovery_meta(venue, reconstruct_seed_ref(&rec.seed).kind_tag());
            seed_records.entry(key).or_insert((rec, meta));
        }
    };

    let mut followups = Vec::new();
    for (hits, kind) in [
        (univ2_hits, PairMetadataKind::UniV2),
        (
            smardex_hits,
            PairMetadataKind::Shifted(ShiftedFlavor::SmardexFictitious),
        ),
        (aerov2_hits, PairMetadataKind::Solidly),
        (univ3_hits, PairMetadataKind::Clmm(PoolKindTag::UniV3)),
        (aerocl_hits, PairMetadataKind::Clmm(PoolKindTag::AeroCl)),
        (curve_hits, PairMetadataKind::Curve),
        (maverick_hits, PairMetadataKind::Maverick),
        (dodo_hits, PairMetadataKind::Dodo),
        (
            kyber_dmm_hits,
            PairMetadataKind::Shifted(ShiftedFlavor::KyberDmm),
        ),
    ] {
        let mut by_venue = BTreeMap::<usize, BTreeSet<Address>>::new();
        for (venue, address) in hits {
            by_venue.entry(venue).or_default().insert(address);
        }
        followups.extend(by_venue.into_iter().map(|(venue, addresses)| {
            (
                venue,
                PairFollowup::Pools(kind, addresses.into_iter().collect()),
            )
        }));
    }
    let mut lb_by_venue = BTreeMap::<usize, BTreeMap<Address, u16>>::new();
    for (venue, address, step) in lb_hits {
        lb_by_venue.entry(venue).or_default().insert(address, step);
    }
    followups.extend(
        lb_by_venue
            .into_iter()
            .map(|(venue, pools)| (venue, PairFollowup::Lb(pools.into_iter().collect()))),
    );
    followups.extend(
        fluid_factories
            .into_iter()
            .map(|(venue, total)| (venue, PairFollowup::Fluid(total))),
    );
    followups.extend(
        convex_boosters
            .into_iter()
            .map(|(venue, total)| (venue, PairFollowup::Convex(total))),
    );
    followups.extend(
        woofi_pools
            .into_iter()
            .map(|(venue, pool)| (venue, PairFollowup::WooFi(pool))),
    );

    let followups = followups
        .into_iter()
        .filter_map(|(index, task)| venues.get(index).map(|venue| (venue, task)));
    let discovered = scan_venues(followups.map(|(venue, task)| {
        let pairs = &pair_list;
        async move {
            let factory = venue.factory_or_vault;
            let records = match task {
                PairFollowup::Pools(kind, addresses) => match kind {
                    PairMetadataKind::UniV2 => {
                        let fee = u16::try_from(venue.default_fee_ppm / 100)
                            .unwrap_or(30)
                            .max(1);
                        probe_univ2_pairs_with_fee(client, header, factory, &addresses, fee).await
                    }
                    PairMetadataKind::Shifted(flavor) => {
                        probe_shifted_cp_pools(
                            client,
                            header,
                            factory,
                            flavor,
                            venue.default_fee_ppm,
                            &addresses,
                        )
                        .await
                    }
                    PairMetadataKind::Solidly => {
                        probe_solidly_v2_pools(client, header, factory, &addresses).await
                    }
                    PairMetadataKind::Clmm(kind) => {
                        probe_clmm_pools(client, header, factory, kind, &addresses, tick_window)
                            .await
                    }
                    PairMetadataKind::Curve => {
                        probe_curve_ng_pools(client, header, factory, &addresses).await
                    }
                    PairMetadataKind::Maverick => {
                        probe_maverick_v2_pools(client, header, factory, &addresses, bin_window)
                            .await
                    }
                    PairMetadataKind::Dodo => {
                        probe_dodo_pools(client, header, factory, &addresses).await
                    }
                },
                PairFollowup::Lb(pools) => {
                    probe_lb_pairs(client, header, factory, &pools, bin_window).await
                }
                PairFollowup::Fluid(total) => {
                    probe_pair_factory_tail(total, scope, async |end, count| {
                        probe_fluid_dex_factory(client, header, factory, end, count).await
                    })
                    .await
                }
                PairFollowup::Convex(total) => {
                    probe_pair_factory_tail(total, scope, async |end, count| {
                        probe_convex_booster_pools(
                            client,
                            header,
                            factory,
                            curve_meta_registry,
                            end,
                            count,
                        )
                        .await
                    })
                    .await
                }
                PairFollowup::WooFi(pool) => probe_woofi_pairs(client, header, pool, pairs).await,
            }?;
            Ok((venue, records))
        }
    }))
    .await?;
    for (venue, records) in discovered {
        if venue.discovery_adapter == DiscoveryAdapterKind::ConvexBooster {
            for record in records {
                let factory = record.factory_address.to_address();
                let origin = if factory == venue.factory_or_vault {
                    Some(venue)
                } else {
                    venues
                        .iter()
                        .find(|candidate| candidate.factory_or_vault == factory)
                };
                if let Some(origin) = origin {
                    insert_records(vec![record], origin);
                }
            }
        } else {
            insert_records(records, venue);
        }
    }

    for (vi, t0, t1) in ambient_pairs {
        if let Some(v) = venues.get(vi)
            && let Some(query) = v.lens_or_quoter
        {
            insert_records(
                vec![ambient_record(header, v.factory_or_vault, query, t0, t1)],
                v,
            );
        }
    }

    // Discover venues whose pool keys are advertised by events instead of a pair getter.
    let event_venues = venues.iter().filter(|v| {
        matches!(
            v.discovery_adapter,
            DiscoveryAdapterKind::BalancerV2Vault
                | DiscoveryAdapterKind::BalancerV3Vault
                | DiscoveryAdapterKind::CowAmmFactory
                | DiscoveryAdapterKind::UniV4Singleton
                | DiscoveryAdapterKind::EkuboSingleton
                | DiscoveryAdapterKind::CarbonController
                | DiscoveryAdapterKind::BancorV3Network
                | DiscoveryAdapterKind::ConvexCrvDepositor
        ) || matches!(
            v.wire_abi,
            SwapWireAbi::PancakeInfinity | SwapWireAbi::PancakeInfinityBin
        )
    });
    let event_records = scan_venues(event_venues.map(|v| async move {
        let mut index_scan = FactoryIndexScan::default();
        let records = discover_from_venue(
            client,
            header,
            v,
            FactoryScanParams {
                pair_scope: Some(scope),
                chain,
                scan_from: header
                    .block_number
                    .saturating_sub(DEFAULT_DISCOVERY_LOG_LOOKBACK_BLOCKS),
                max_per_factory: DEFAULT_MAX_POOLS_PER_FACTORY,
                tick_window,
                bin_window,
                initial_log_chunk_size: 10_000,
                state_view_addr: v
                    .lens_or_quoter
                    .or_else(|| resolve_chain_univ4_state_view(registry, chain)),
                pendle_router_addr: resolve_chain_pendle_router(registry, chain)
                    .unwrap_or(PENDLE_ROUTER_V4),
                curve_meta_registry,
                has_persisted_watermark: false,
                allowlisted_v4_hooks: &request.allowlisted_v4_hooks,
            },
            &mut index_scan,
        )
        .await?;
        Ok((v, records))
    }))
    .await?;
    factories_scanned = factories_scanned.saturating_add(event_records.len());
    for (venue, records) in event_records {
        insert_records(records, venue);
    }

    // 5. Merge any cached Balancer V2/V3 / Ekubo / UniV4 hints from IndexerStore touching target tokens.
    let mut cached_pools_loaded: usize = 0;
    if let Some(st) = store {
        let matched_cached: Vec<PersistedDiscoveredPool> = st
            .load_discovered_pools_for_tokens(chain, header.block_number, &target_tokens, scan)?
            .into_iter()
            .filter(|rec| {
                cached_seed_admitted(&rec.seed, &request.allowlisted_v4_hooks)
                    && !seed_records.contains_key(&rec.seed.storage_key_hash())
            })
            .collect();
        if !matched_cached.is_empty() {
            let addresses = matched_cached
                .iter()
                .map(|rec| reconstruct_seed_ref(&rec.seed).fee_cap_address());
            let cached_metas = st.load_route_venue_meta(chain, addresses, scan)?;
            for (mut rec, cached_meta) in matched_cached.into_iter().zip(cached_metas) {
                let key = rec.seed.storage_key_hash();
                if let std::collections::btree_map::Entry::Vacant(slot) = seed_records.entry(key) {
                    ensure_clmm_tick_window(&mut rec.seed, tick_window);
                    let meta = cached_meta.or_else(|| {
                        let seed_val = reconstruct_seed_ref(&rec.seed);
                        venues_for_pool_kind(chain, seed_val.kind_tag())
                            .find(|venue| {
                                venue.factory_or_vault == rec.factory_address.to_address()
                            })
                            .map(AmmVenueDescriptor::to_pool_venue_meta)
                            .or_else(|| {
                                crate::hydration::resolve_pool_venue_meta(chain, &seed_val, None)
                            })
                    });
                    slot.insert((rec, meta));
                    cached_pools_loaded = cached_pools_loaded.saturating_add(1);
                }
            }
        }
    }

    // 6. Materialize deduplicated PoolSeeds, fee caps, PoolVenueMeta, and ERC-20 metadata.
    let mut pools: Vec<PoolSeed> = Vec::with_capacity(seed_records.len());
    let mut fee_caps: BTreeMap<Address, u32> = BTreeMap::new();
    let mut venue_meta: BTreeMap<Address, PoolVenueMeta> = BTreeMap::new();
    let mut token_addrs: BTreeSet<Address> = BTreeSet::new();
    let newly_discovered_pools = seed_records.len().saturating_sub(cached_pools_loaded);

    for (rec, meta) in seed_records.into_values() {
        let seed = rec.seed.into_seed();
        collect_seed_tokens(&seed, &mut token_addrs);
        if let Some(cap_addr) = seed.fee_cap_address() {
            let bounded_cap = rec.fee_cap_ppm.min(PPM_DENOMINATOR.saturating_sub(1));
            fee_caps
                .entry(cap_addr)
                .and_modify(|prev| {
                    if bounded_cap > *prev {
                        *prev = bounded_cap;
                    }
                })
                .or_insert(bounded_cap);
            if let Some(meta) = meta {
                venue_meta.insert(cap_addr, meta);
            }
        }
        pools.push(seed);
    }
    if !pools.is_empty() {
        token_addrs.insert(Address::ZERO);
    }

    let tokens = resolve_discovered_tokens(
        client,
        header,
        chain,
        &token_addrs,
        store,
        TokenCachePolicy::ReuseCached,
    )
    .await?;

    Ok(PoolDiscoveryReport {
        chain,
        scanned_to_block: header.block_number,
        factories_scanned,
        factories_resumed: 0,
        cached_pools_loaded,
        newly_discovered_pools,
        tokens,
        pools,
        fee_caps,
        venue_meta,
    })
}

fn unordered_token_pairs(tokens: &BTreeSet<Address>) -> Vec<(Address, Address)> {
    tokens
        .iter()
        .flat_map(|&first| {
            tokens
                .range((std::ops::Bound::Excluded(first), std::ops::Bound::Unbounded))
                .map(move |&second| (first, second))
        })
        .collect()
}

fn seed_touches_pair(payload: &ArchivedPoolSeedPayload, target_tokens: &BTreeSet<Address>) -> bool {
    let mut first_match: Option<Address> = None;
    let mut check = |addr: Address| -> bool {
        if !target_tokens.contains(&addr) {
            return false;
        }
        first_match.map_or_else(
            || {
                first_match = Some(addr);
                false
            },
            |first| first != addr,
        )
    };

    match payload {
        ArchivedPoolSeedPayload::ConvexBooster {
            lp_token,
            deposit_token,
            ..
        } => check(lp_token.to_address()) || check(deposit_token.to_address()),
        ArchivedPoolSeedPayload::WooFi {
            base,
            quote,
            second_base,
            ..
        } => {
            check(base.to_address())
                || check(quote.to_address())
                || second_base.is_some_and(|extra| check(extra.to_address()))
        }
        ArchivedPoolSeedPayload::Ambient { base, quote, .. } => {
            check(base.to_address()) || check(quote.to_address())
        }
        ArchivedPoolSeedPayload::Ekubo { token0, token1, .. }
        | ArchivedPoolSeedPayload::UniV2 { token0, token1, .. }
        | ArchivedPoolSeedPayload::AeroV2 { token0, token1, .. }
        | ArchivedPoolSeedPayload::UniV3 { token0, token1, .. }
        | ArchivedPoolSeedPayload::AeroCl { token0, token1, .. }
        | ArchivedPoolSeedPayload::DiscreteBin { token0, token1, .. }
        | ArchivedPoolSeedPayload::ProactivePmm { token0, token1, .. }
        | ArchivedPoolSeedPayload::ShiftedCp { token0, token1, .. } => {
            check(token0.to_address()) || check(token1.to_address())
        }
        ArchivedPoolSeedPayload::PancakeInfinityCl { key }
        | ArchivedPoolSeedPayload::PancakeInfinityBin { key, .. } => {
            check(key.currency0.to_address()) || check(key.currency1.to_address())
        }
        ArchivedPoolSeedPayload::UniV4 { pool_key, .. } => {
            check(pool_key.currency0.to_address()) || check(pool_key.currency1.to_address())
        }
        ArchivedPoolSeedPayload::CurveNg { coins, .. }
        | ArchivedPoolSeedPayload::CurveCrypto { coins, .. } => {
            coins.iter().any(|coin| check(coin.to_address()))
        }
        ArchivedPoolSeedPayload::Balancer { tokens, .. }
        | ArchivedPoolSeedPayload::CowBPool { tokens, .. }
        | ArchivedPoolSeedPayload::GyroElliptic { tokens, .. } => {
            tokens.iter().any(|token| check(token.to_address()))
        }
        ArchivedPoolSeedPayload::Pendle { sy, pt, .. } => {
            check(sy.to_address()) || check(pt.to_address())
        }
        ArchivedPoolSeedPayload::Erc4626 { asset, share, .. } => {
            check(asset.to_address()) || check(share.to_address())
        }
    }
}

#[derive(Clone, Copy)]
enum PairMetadataKind {
    UniV2,
    Shifted(ShiftedFlavor),
    Solidly,
    Clmm(PoolKindTag),
    Curve,
    Maverick,
    Dodo,
}

enum PairFollowup {
    Pools(PairMetadataKind, Vec<Address>),
    Lb(Vec<(Address, u16)>),
    Fluid(usize),
    Convex(usize),
    WooFi(Address),
}

async fn scan_venues<F, T>(passes: impl IntoIterator<Item = F>) -> Result<Vec<T>, IndexerError>
where
    F: Future<Output = Result<T, IndexerError>>,
{
    const CONCURRENCY: usize = 12;
    let mut passes = passes.into_iter().enumerate();
    let mut running: Vec<_> = passes
        .by_ref()
        .take(CONCURRENCY)
        .map(|(index, pass)| (index, Box::pin(pass)))
        .collect();
    let mut completed = Vec::new();
    while !running.is_empty() {
        let (position, result) = std::future::poll_fn(|cx| {
            for (position, (_, pass)) in running.iter_mut().enumerate() {
                if let std::task::Poll::Ready(result) = pass.as_mut().poll(cx) {
                    return std::task::Poll::Ready((position, result));
                }
            }
            std::task::Poll::Pending
        })
        .await;
        let (index, _) = running.swap_remove(position);
        completed.push((index, result?));
        if let Some((index, pass)) = passes.next() {
            running.push((index, Box::pin(pass)));
        }
    }
    completed.sort_unstable_by_key(|(index, _)| *index);
    Ok(completed.into_iter().map(|(_, result)| result).collect())
}

/// Discovers pools across all manifest-verified and 29-protocol `amm_registry` factories,
/// registries, singletons, vaults, and flagship pools on `config.chain` using strictly RPC-only
/// pinned reads (`ADR-001`).
///
/// When `store` is `Some`, resumes per-factory watermarks, merges previously persisted discovered
/// pool/token/venue records, and persists newly discovered seeds & updated watermarks atomically.
///
/// # Errors
///
/// Returns [`IndexerError`] on RPC failure, store persistence failure, or chain mismatch.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates 29-protocol RPC-only factory/registry enumeration, dynamic SolidlyFactoryRegistry and Curve AddressProviderNG expansion, log scanning, metadata hydration, ERC-20 resolution, and redb persistence"
)]
pub async fn discover_chain_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    registry: &ContractRegistry,
    store: Option<&IndexerStore>,
    config: &PoolDiscoveryConfig,
) -> Result<PoolDiscoveryReport, IndexerError> {
    let chain = config.chain;
    if header.chain != chain {
        return Err(IndexerError::InvalidInput(std::borrow::Cow::Borrowed(
            "PoolDiscoveryConfig chain does not match SnapshotHeader chain",
        )));
    }
    let tick_window = config.clmm_tick_window_words.max(1);
    let max_per_factory = config.max_pools_per_factory.max(1);

    let allowlisted_v4_hooks = if config.admit_v4_dynamic_fee_hooks {
        config.allowlisted_v4_hooks
    } else {
        &[]
    };

    // 1. Load previously persisted discovered pools & venue metadata (unless `full_rescan`).
    let mut seed_records: BTreeMap<[u8; 32], PersistedDiscoveredPool> = BTreeMap::new();
    let mut venue_meta: BTreeMap<Address, PoolVenueMeta> = BTreeMap::new();
    let mut cached_pools_loaded: usize = 0;
    if !config.full_rescan
        && let Some(st) = store
    {
        venue_meta = st.load_discovered_venue_meta(chain)?;
        for mut rec in st.load_discovered_pools(chain)? {
            if rec.discovered_block > header.block_number
                || !cached_seed_admitted(&rec.seed, allowlisted_v4_hooks)
            {
                continue;
            }
            ensure_clmm_tick_window(&mut rec.seed, tick_window);
            let key = rec.seed.storage_key_hash();
            seed_records.insert(key, rec);
            cached_pools_loaded = cached_pools_loaded.saturating_add(1);
        }
    }

    let state_view_addr = resolve_chain_univ4_state_view(registry, chain);
    let pendle_router_addr =
        resolve_chain_pendle_router(registry, chain).unwrap_or(PENDLE_ROUTER_V4);

    // 2. Compose manifest-pinned factories with live-RPC-verified 29-protocol `amm_registry` venues.
    let mut venues: Vec<ComposedDiscoveryVenue> = if config.include_amm_registry_venues {
        composed_venues_for_chain(registry, chain)
    } else {
        factories_for_chain(registry, chain)
            .iter()
            .filter_map(|f| ComposedDiscoveryVenue::from_manifest_factory(f, chain))
            .collect()
    };

    // Dynamically expand `SolidlyFactoryRegistry.poolFactories()` (Aerodrome/Velodrome/Aero.xyz)
    // and Curve `AddressProviderNG.get_address(id)` into the venue queue!
    expand_dynamic_registries(client, header, &mut venues).await?;
    if let Some(store) = store {
        record_registry_parents(store, header, &venues)?;
    }

    let curve_meta_registry = venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::CurveMetaRegistry)
        .map(|v| v.factory_or_vault);

    let mut newly_persisted: Vec<PersistedDiscoveredPool> = Vec::new();
    let mut watermarks_to_save = Vec::new();

    // 3. Collect active venue scan plans and coalesce creation `eth_getLogs` across factories
    //    sharing `(scan_from, topic0)` (and singleton topics sharing `scan_from`) into multi-address
    //    `LogScanRequest`s, routing returned logs strictly by `(log.address(), topic0)`!
    let (venue_plans, factories_resumed) =
        plan_active_venues(&venues, store, config, header.block_number, state_view_addr)?;
    let factories_scanned = venue_plans.len();

    // Overlap coalesced creation-log pre-scan + venue probing with manifest direct pool discovery.
    let (venue_results, manifest_seeds) = tokio::try_join!(
        async {
            let mut prefetched_by_key = prefetch_coalesced_factory_logs(
                client,
                chain,
                header.block_number,
                config.initial_log_chunk_size,
                max_per_factory,
                &venue_plans,
            )
            .await?;

            let mut passes = Vec::with_capacity(venue_plans.len());
            for plan in venue_plans {
                let venue = plan.venue;
                let topics = venue_creation_log_topics(venue, plan.effective_state_view);
                let mut venue_logs: BTreeMap<B256, Result<Vec<alloy_rpc_types_eth::Log>, ()>> =
                    BTreeMap::new();
                for &topic in topics.iter().flatten() {
                    if let Some(res) = prefetched_by_key.remove(&(venue.factory_or_vault, topic)) {
                        let _ = venue_logs.insert(topic, res);
                    }
                }
                let prefetched_opt = (!venue_logs.is_empty()).then_some(venue_logs);
                passes.push(async move {
                    let mut index_scan = FactoryIndexScan {
                        start: plan.index_start,
                        prefetched_logs: prefetched_opt,
                        ..FactoryIndexScan::default()
                    };
                    let discovered = discover_from_venue(
                        client,
                        header,
                        venue,
                        FactoryScanParams {
                            pair_scope: None,
                            chain,
                            scan_from: plan.scan_from,
                            max_per_factory,
                            tick_window,
                            bin_window: DEFAULT_ACTIVE_BIN_WINDOW,
                            initial_log_chunk_size: config.initial_log_chunk_size,
                            state_view_addr: plan.effective_state_view,
                            pendle_router_addr,
                            curve_meta_registry,
                            has_persisted_watermark: plan.persisted_wm.is_some()
                                && !config.full_rescan,
                            allowlisted_v4_hooks,
                        },
                        &mut index_scan,
                    )
                    .await?;
                    let watermark = (!index_scan.event_scan_failed)
                        .then(|| index_scan.events_through.unwrap_or(header.block_number));
                    Ok((venue, discovered, index_scan.next, watermark))
                });
            }
            scan_venues(passes).await
        },
        discover_manifest_direct_pools(
            client,
            header,
            registry,
            chain,
            tick_window,
            pendle_router_addr,
        ),
    )?;

    for (venue, discovered, index_next, watermark) in venue_results {
        for rec in discovered {
            let key = rec.seed.storage_key_hash();
            if let std::collections::btree_map::Entry::Vacant(slot) = seed_records.entry(key) {
                let seed_val = rec.seed.into_seed();
                if let Some(cap_addr) = seed_val.fee_cap_address()
                    && let Some(meta) = venues
                        .iter()
                        .filter(|v| v.factory_or_vault == rec.factory_address.to_address())
                        .find_map(|v| discovery_meta(v, seed_val.kind_tag()))
                {
                    venue_meta.insert(cap_addr, meta);
                }
                newly_persisted.push(PersistedDiscoveredPool {
                    discovered_block: rec.discovered_block,
                    factory_address: rec.factory_address,
                    fee_cap_ppm: rec.fee_cap_ppm,
                    seed: ArchivedPoolSeedPayload::from_seed(&seed_val),
                });
                slot.insert(PersistedDiscoveredPool {
                    discovered_block: rec.discovered_block,
                    factory_address: rec.factory_address,
                    fee_cap_ppm: rec.fee_cap_ppm,
                    seed: ArchivedPoolSeedPayload::from_seed(&seed_val),
                });
            }
        }
        watermarks_to_save.push((venue.factory_or_vault, watermark, index_next));
    }

    // 4. Merge manifest-verified ERC-4626 vaults and flagship sample pools on `chain`.
    for rec in manifest_seeds {
        let key = rec.seed.storage_key_hash();
        if let std::collections::btree_map::Entry::Vacant(slot) = seed_records.entry(key) {
            let seed_val = rec.seed.into_seed();
            if let Some(cap_addr) = seed_val.fee_cap_address()
                && let Some(meta) =
                    crate::hydration::resolve_pool_venue_meta(chain, &seed_val, None)
            {
                venue_meta.entry(cap_addr).or_insert(meta);
            }
            newly_persisted.push(PersistedDiscoveredPool {
                discovered_block: rec.discovered_block,
                factory_address: rec.factory_address,
                fee_cap_ppm: rec.fee_cap_ppm,
                seed: ArchivedPoolSeedPayload::from_seed(&seed_val),
            });
            slot.insert(PersistedDiscoveredPool {
                discovered_block: rec.discovered_block,
                factory_address: rec.factory_address,
                fee_cap_ppm: rec.fee_cap_ppm,
                seed: ArchivedPoolSeedPayload::from_seed(&seed_val),
            });
        }
    }

    // 5. Persist newly discovered pool seeds, venue metadata, and updated factory watermarks.
    if let Some(st) = store {
        if !newly_persisted.is_empty() {
            st.upsert_discovered_pools(chain, &newly_persisted)?;
            st.upsert_discovered_venue_meta(chain, &venue_meta)?;
        }
        let mut event_watermarks = BTreeMap::new();
        let mut cursor_batch: Vec<(Address, u64)> = Vec::new();
        for (factory, watermark, index_next) in watermarks_to_save {
            if let Some(next) = index_next {
                cursor_batch.push((factory, next));
            }
            event_watermarks
                .entry(factory)
                .and_modify(|other: &mut Option<u64>| {
                    *other = other.zip(watermark).map(|(a, b)| a.min(b));
                })
                .or_insert(watermark);
        }
        let watermark_batch: Vec<(Address, u64)> = event_watermarks
            .into_iter()
            .filter_map(|(factory, block)| block.map(|blk| (factory, blk)))
            .collect();
        st.advance_factory_watermarks_and_cursors_batch(
            chain,
            header.block_number,
            &watermark_batch,
            &cursor_batch,
        )?;
    }

    // 6. Materialize deduplicated `PoolSeed`s + per-pool fail-closed `fee_caps` + `venue_meta`.
    let mut pools: Vec<PoolSeed> = Vec::with_capacity(seed_records.len());
    let mut fee_caps: BTreeMap<Address, u32> = BTreeMap::new();
    let mut token_addrs: BTreeSet<Address> = BTreeSet::new();

    for rec in seed_records.into_values() {
        let seed = rec.seed.into_seed();
        collect_seed_tokens(&seed, &mut token_addrs);
        if let Some(cap_addr) = seed.fee_cap_address() {
            let bounded_cap = rec.fee_cap_ppm.min(PPM_DENOMINATOR.saturating_sub(1));
            fee_caps
                .entry(cap_addr)
                .and_modify(|prev| {
                    if bounded_cap > *prev {
                        *prev = bounded_cap;
                    }
                })
                .or_insert(bounded_cap);
            let provenance = venues
                .iter()
                .find(|v| {
                    v.factory_or_vault == rec.factory_address.to_address()
                        && v.pool_kind == seed.kind_tag()
                })
                .map(ComposedDiscoveryVenue::to_pool_venue_meta)
                .or_else(|| crate::hydration::resolve_pool_venue_meta(chain, &seed, None));
            if let Some(meta) = provenance {
                venue_meta.entry(cap_addr).or_insert(meta);
            }
        }
        pools.push(seed);
    }
    if !pools.is_empty() {
        // Always include the chain's native gas token (`CustodyKind::Native`) so `ConvexRouter`
        // Stage-3 discontinuous gas pricing can value execution wei even when every discovered
        // pool pairs ERC-20 tokens (for example WETH/USDC).
        token_addrs.insert(Address::ZERO);
    }

    // 7. Resolve real ERC-20 metadata (`decimals()`) via batched pinned Multicall3 + cache.
    let cache_policy = if config.full_rescan {
        TokenCachePolicy::FullRescan
    } else {
        TokenCachePolicy::ReuseCached
    };
    let tokens =
        resolve_discovered_tokens(client, header, chain, &token_addrs, store, cache_policy).await?;

    Ok(PoolDiscoveryReport {
        chain,
        scanned_to_block: header.block_number,
        factories_scanned,
        factories_resumed,
        cached_pools_loaded,
        newly_discovered_pools: newly_persisted.len(),
        tokens,
        pools,
        fee_caps,
        venue_meta,
    })
}

/// Dynamically enumerates child factories from `SolidlyFactoryRegistry.poolFactories()`
/// (Aerodrome/Velodrome/Aero.xyz) and Curve `AddressProviderNG.get_address(id)` into `venues`
/// without duplicating any existing `(factory_or_vault, discovery_adapter)` entry.
pub(crate) fn record_registry_parents(
    store: &IndexerStore,
    header: &SnapshotHeader,
    venues: &[ComposedDiscoveryVenue],
) -> Result<(), IndexerError> {
    store.record_factory_registry_parents(
        header,
        venues
            .iter()
            .filter_map(|venue| Some((venue.factory_or_vault, venue.registry_parent?))),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "batched Multicall3 dynamic expansion for SolidlyFactoryRegistry and Curve AddressProviderNG"
)]
pub(crate) async fn expand_dynamic_registries(
    client: &ErpcClient,
    header: &SnapshotHeader,
    venues: &mut Vec<ComposedDiscoveryVenue>,
) -> Result<(), IndexerError> {
    enum DynRegProbe {
        SolidlyPoolFactories { parent_idx: usize },
        CurveAddrId { parent_idx: usize, reg_id: u64 },
    }
    const CURVE_REG_IDS: [u64; 6] = [0, 3, 7, 11, 12, 13];

    let mut existing: BTreeSet<(Address, DiscoveryAdapterKind)> = venues
        .iter()
        .map(|v| (v.factory_or_vault, v.discovery_adapter))
        .collect();

    let mut reqs = Vec::new();
    let mut meta = Vec::new();
    for (idx, v) in venues.iter().enumerate() {
        match v.discovery_adapter {
            DiscoveryAdapterKind::SolidlyFactoryRegistry => {
                reqs.push(mc_allow(
                    v.factory_or_vault,
                    if v.protocol_id == ProtocolId::AeroMetaDex {
                        solidly_v2_ext::targetFactoriesCall {}.abi_encode()
                    } else {
                        solidly_v2_ext::poolFactoriesCall {}.abi_encode()
                    },
                ));
                meta.push(DynRegProbe::SolidlyPoolFactories { parent_idx: idx });
            }
            DiscoveryAdapterKind::CurveAddressProvider => {
                for reg_id in CURVE_REG_IDS {
                    reqs.push(mc_allow(
                        v.factory_or_vault,
                        curve_ng_ext::get_addressCall {
                            id: U256::from(reg_id),
                        }
                        .abi_encode(),
                    ));
                    meta.push(DynRegProbe::CurveAddrId {
                        parent_idx: idx,
                        reg_id,
                    });
                }
            }
            _ => {}
        }
    }

    if reqs.is_empty() {
        return Ok(());
    }

    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;

    let mut extra: Vec<ComposedDiscoveryVenue> = Vec::new();
    let mut unknown_children = BTreeMap::new();
    for (m, res) in meta.into_iter().zip(results.iter()) {
        if !res.succeeded {
            continue;
        }
        match m {
            DynRegProbe::SolidlyPoolFactories { parent_idx } => {
                let Some(&parent) = venues.get(parent_idx) else {
                    continue;
                };
                let Ok(child_factories) =
                    solidly_v2_ext::poolFactoriesCall::abi_decode_returns(&res.return_data)
                else {
                    continue;
                };
                for child in child_factories {
                    if child.is_zero() {
                        continue;
                    }
                    // If child is already registered under any adapter (e.g. SlipstreamClFactory
                    // or SolidlyV2Factory), skip to avoid duplicate scanning!
                    if existing.contains(&(child, DiscoveryAdapterKind::SolidlyV2Factory))
                        || existing.contains(&(child, DiscoveryAdapterKind::SlipstreamClFactory))
                    {
                        continue;
                    }
                    if let Some(known) = venue_by_factory_indexed(parent.chain, child) {
                        if existing.insert((known.factory_or_vault, known.discovery_adapter)) {
                            extra.push(ComposedDiscoveryVenue::from_amm_descriptor(
                                known,
                                known.manifest_pinned,
                            ));
                        }
                    } else {
                        unknown_children.entry(child).or_insert(parent);
                    }
                }
            }
            DynRegProbe::CurveAddrId { parent_idx, reg_id } => {
                let Some(&parent) = venues.get(parent_idx) else {
                    continue;
                };
                let Some(addr) = decode_addr_result(Some(res)) else {
                    continue;
                };
                if addr.is_zero() {
                    continue;
                }
                let (protocol_id, pool_kind, wire_abi, adapter) = match reg_id {
                    7 => (
                        ProtocolId::CurveStableSwapNg,
                        PoolKindTag::CurveNg,
                        SwapWireAbi::CurveNgReceiver,
                        DiscoveryAdapterKind::CurveMetaRegistry,
                    ),
                    11 | 13 => (
                        ProtocolId::CurveCryptoSwap,
                        PoolKindTag::CurveCrypto,
                        SwapWireAbi::CurveV2Uint256,
                        DiscoveryAdapterKind::CurveFactory,
                    ),
                    _ => (
                        ProtocolId::CurveStableSwapNg,
                        PoolKindTag::CurveNg,
                        SwapWireAbi::CurveNgReceiver,
                        DiscoveryAdapterKind::CurveFactory,
                    ),
                };
                if existing.insert((addr, adapter)) {
                    let gas = gas_profile_for_wire_abi(wire_abi);
                    extra.push(ComposedDiscoveryVenue {
                        protocol_id,
                        version: ProtocolVersion::Ng,
                        chain: parent.chain,
                        pool_kind,
                        wire_abi,
                        discovery_adapter: adapter,
                        factory_or_vault: addr,
                        registry_parent: None,
                        router: parent.router,
                        lens_or_quoter: parent.lens_or_quoter,
                        aux_address: None,
                        fee_tiers: &[],
                        default_fee_ppm: 400,
                        base_gas_units: gas.base_gas_units,
                        per_step_gas_units: gas.per_step_gas_units,
                        singleton_group: SINGLETON_GROUP_NONE,
                        manifest_pinned: false,
                    });
                }
            }
        }
    }

    let mut first_pools = Vec::new();
    for &factory in unknown_children.keys() {
        first_pools.extend([
            mc_allow(
                factory,
                solidly_v2_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
            ),
            mc_allow(
                factory,
                univ2_ext::allPairsCall { index: U256::ZERO }.abi_encode(),
            ),
        ]);
    }
    let first_pools = client
        .multicall3_pinned_concurrent(header, &first_pools, DISCOVERY_MULTICALL_CONCURRENCY)
        .await?;
    let mut child_rows = Vec::new();
    let mut class_calls = Vec::new();
    for ((factory, parent), results) in unknown_children
        .into_iter()
        .zip(first_pools.as_chunks::<2>().0.iter())
    {
        let Some(pool) = results
            .iter()
            .filter_map(|r| decode_addr_result(Some(r)))
            .find(|pool| !pool.is_zero())
        else {
            continue;
        };
        child_rows.push((factory, parent));
        class_calls.extend([
            mc_allow(pool, solidly_v2_ext::POOL_TYPECall {}.abi_encode()),
            mc_allow(pool, univ3_ext::tickSpacingCall {}.abi_encode()),
            mc_allow(pool, solidly_v2_ext::stableCall {}.abi_encode()),
        ]);
    }
    let classes = client
        .multicall3_pinned_concurrent(header, &class_calls, DISCOVERY_MULTICALL_CONCURRENCY)
        .await?;
    for ((factory, parent), calls) in child_rows
        .into_iter()
        .zip(classes.as_chunks::<3>().0.iter())
    {
        let [pool_type, spacing, stable] = calls;
        let label = pool_type
            .succeeded
            .then(|| {
                solidly_v2_ext::POOL_TYPECall::abi_decode_returns_validate(&pool_type.return_data)
                    .ok()
            })
            .flatten();
        let typed_v2 = label.is_some_and(|label| label.starts_with(b"V2_"));
        let typed_cl = label.is_some_and(|label| label.starts_with(b"CL"));
        let spacing = spacing.succeeded
            && univ3_ext::tickSpacingCall::abi_decode_returns_validate(&spacing.return_data)
                .is_ok_and(|spacing| spacing.as_i32() > 0);
        let stable = stable.succeeded
            && solidly_v2_ext::stableCall::abi_decode_returns_validate(&stable.return_data).is_ok();
        let (kind, adapter, abi, tiers) = if typed_cl || (spacing && !typed_v2) {
            (
                PoolKindTag::AeroCl,
                DiscoveryAdapterKind::SlipstreamClFactory,
                if parent.wire_abi == SwapWireAbi::AeroMetaRouter {
                    parent.wire_abi
                } else {
                    SwapWireAbi::SlipstreamCl
                },
                SLIPSTREAM_TICK_SPACINGS,
            )
        } else if typed_v2 || stable {
            (
                PoolKindTag::AeroV2,
                DiscoveryAdapterKind::SolidlyV2Factory,
                parent.wire_abi,
                &[][..],
            )
        } else {
            continue;
        };
        let gas = gas_profile_for_wire_abi(abi);
        extra.push(ComposedDiscoveryVenue {
            factory_or_vault: factory,
            registry_parent: Some(parent.factory_or_vault),
            pool_kind: kind,
            discovery_adapter: adapter,
            wire_abi: abi,
            fee_tiers: tiers,
            base_gas_units: gas.base_gas_units,
            per_step_gas_units: gas.per_step_gas_units,
            manifest_pinned: false,
            ..parent
        });
    }
    venues.extend(extra);
    Ok(())
}

struct ActiveVenuePlan<'a> {
    venue: &'a ComposedDiscoveryVenue,
    persisted_wm: Option<u64>,
    scan_from: u64,
    index_start: Option<u64>,
    effective_state_view: Option<Address>,
}

fn plan_active_venues<'a>(
    venues: &'a [ComposedDiscoveryVenue],
    store: Option<&IndexerStore>,
    config: &PoolDiscoveryConfig,
    block_number: u64,
    state_view_addr: Option<Address>,
) -> Result<(Vec<ActiveVenuePlan<'a>>, usize), IndexerError> {
    let active = venues.iter().filter(|venue| {
        !matches!(
            venue.discovery_adapter,
            DiscoveryAdapterKind::SolidlyFactoryRegistry
                | DiscoveryAdapterKind::CurveAddressProvider
                | DiscoveryAdapterKind::Erc4626OrLst
        )
    });
    let states = store
        .filter(|_| !config.full_rescan)
        .map(|store| {
            store.load_factory_resume_states(
                config.chain,
                active.clone().map(|v| v.factory_or_vault),
            )
        })
        .transpose()?
        .unwrap_or_default();

    let mut plans = Vec::with_capacity(venues.len());
    let mut resumed = 0;
    for venue in active {
        let state = states
            .get(&venue.factory_or_vault)
            .copied()
            .unwrap_or_default();
        let persisted_wm = state.watermark;
        if persisted_wm.is_some() && config.from_block.is_none() {
            resumed += 1;
        }
        let scan_from = config.from_block.unwrap_or_else(|| {
            persisted_wm.map_or_else(
                || block_number.saturating_sub(config.default_log_lookback_blocks),
                |wm| wm.saturating_add(1),
            )
        });
        // Discard a future cursor outright, even if an older one exists at this pin.
        let index_start = state
            .cursor
            .filter(|(block, _)| *block <= block_number)
            .map(|(_, next)| next);
        plans.push(ActiveVenuePlan {
            venue,
            persisted_wm,
            scan_from,
            index_start,
            effective_state_view: venue.lens_or_quoter.or(state_view_addr),
        });
    }
    Ok((plans, resumed))
}

/// Returns the creation event `topic0`(s) scanned via `eth_getLogs` for `venue` (stack-allocated,
/// zero heap allocation).
fn venue_creation_log_topics(
    venue: &ComposedDiscoveryVenue,
    state_view_addr: Option<Address>,
) -> [Option<B256>; 2] {
    match venue.wire_abi {
        SwapWireAbi::PancakeInfinity => {
            return [
                Some(singleton_ext::infinity_cl::Initialize::SIGNATURE_HASH),
                None,
            ];
        }
        SwapWireAbi::PancakeInfinityBin => {
            return [
                Some(singleton_ext::infinity_bin::Initialize::SIGNATURE_HASH),
                None,
            ];
        }
        _ => {}
    }
    match venue.pool_kind {
        PoolKindTag::UniV2 => [Some(uni_v2_abi::PairCreated::SIGNATURE_HASH), None],
        PoolKindTag::AeroV2 => [Some(solidly_v2_abi::PoolCreated::SIGNATURE_HASH), None],
        PoolKindTag::UniV3 => match venue.discovery_adapter {
            DiscoveryAdapterKind::AlgebraFactory => [Some(algebra_ext::Pool::SIGNATURE_HASH), None],
            DiscoveryAdapterKind::AmbientSingleton => [None, None],
            DiscoveryAdapterKind::EkuboSingleton => {
                [Some(singleton_ext::PoolInitialized::SIGNATURE_HASH), None]
            }
            _ => [Some(uni_v3_abi::PoolCreated::SIGNATURE_HASH), None],
        },
        PoolKindTag::AeroCl => [Some(solidly_cl_abi::PoolCreated::SIGNATURE_HASH), None],
        PoolKindTag::UniV4 if state_view_addr.is_some() => {
            [Some(uni_v4_abi::Initialize::SIGNATURE_HASH), None]
        }
        PoolKindTag::Balancer => match venue.discovery_adapter {
            DiscoveryAdapterKind::BalancerV2Vault => {
                [Some(balancer_ext::PoolRegistered::SIGNATURE_HASH), None]
            }
            DiscoveryAdapterKind::CowAmmFactory => {
                [Some(balancer_ext::LOG_NEW_POOL::SIGNATURE_HASH), None]
            }
            _ => [Some(balancer_ext::PoolInitialized::SIGNATURE_HASH), None],
        },
        PoolKindTag::GyroElliptic => [Some(balancer_ext::PoolInitialized::SIGNATURE_HASH), None],
        PoolKindTag::Pendle => [Some(pendle_abi::CreateNewMarket::SIGNATURE_HASH), None],
        PoolKindTag::ProactivePmm
            if venue.discovery_adapter == DiscoveryAdapterKind::DodoFactory =>
        {
            [
                Some(pmm_ext::NewDVM::SIGNATURE_HASH),
                Some(pmm_ext::NewDSP::SIGNATURE_HASH),
            ]
        }
        _ => [None, None],
    }
}

struct CoalescedLogGroup {
    scan_from: u64,
    addresses: Vec<Address>,
    topics: Vec<B256>,
    members: Vec<(Address, B256)>,
}

/// A full factory page includes the entire block containing the last admitted
/// event. We also need one event in a later block to reproduce the exact
/// watermark in `bound_factory_logs`, including any empty blocks in between.
fn retain_pending_factories(
    req: &mut LogScanRequest,
    members: &[(Address, B256)],
    logs: &[alloy_rpc_types_eth::Log],
    limit: usize,
) {
    let mut blocks = BTreeMap::<_, Vec<u64>>::new();
    for log in logs {
        if !log.removed
            && let Some(height) = log.block_number
            && (req.from_block..=req.to_block).contains(&height)
            && let Some(&topic) = log.topics().first()
        {
            blocks
                .entry((log.address(), topic))
                .or_default()
                .push(height);
        }
    }
    let mut pending = BTreeSet::new();
    for member in members {
        let complete = blocks.get(member).is_some_and(|heights| {
            heights.len() > limit
                && heights.iter().max().is_some_and(|last| {
                    heights.iter().filter(|height| *height < last).count() >= limit
                })
        });
        if !complete {
            pending.insert(member.0);
        }
    }
    req.addresses.retain(|address| pending.contains(address));
}

/// On long backfills, check a small prefix before requesting the full range.
/// Continue the disjoint suffix only for factories with unfinished topics.
/// Errors still use the original whole-range fallback, never a partial page.
async fn scan_creation_group(
    client: &ErpcClient,
    mut req: LogScanRequest,
    members: &[(Address, B256)],
    limit: usize,
) -> Result<Vec<alloy_rpc_types_eth::Log>, hpm_rpc::RpcError> {
    const PREFIX: u64 = 5_000;
    if req.to_block.saturating_sub(req.from_block) < 50_000 || req.initial_chunk_size > PREFIX {
        return client.get_logs_adaptive(&req).await;
    }
    let head = req.to_block;
    req.to_block = req.from_block.saturating_add(PREFIX - 1);
    let mut logs = client.get_logs_adaptive(&req).await?;
    retain_pending_factories(&mut req, members, &logs, limit);
    if !req.addresses.is_empty() {
        req.from_block = req.to_block.saturating_add(1);
        req.to_block = head;
        logs.extend(client.get_logs_adaptive(&req).await?);
    }
    Ok(logs)
}

/// Coalesces factory creation `eth_getLogs` scans across venues sharing the same `(scan_from,
/// topic0)` (and low-volume singleton topics sharing the same `scan_from`), routing returned logs
/// strictly by `(log.address(), log.topics()[0])`. If any multi-factory batch returns
/// `RpcCallFailed`, automatically falls back to individual per-factory scans so one failing
/// factory never blocks healthy siblings' watermarks.
#[expect(
    clippy::too_many_lines,
    reason = "groups factories by (scan_from, topic0), executes bounded coalesced eth_getLogs with automatic per-factory fallback, and routes logs cleanly"
)]
async fn prefetch_coalesced_factory_logs(
    client: &ErpcClient,
    chain: Chain,
    head_block: u64,
    initial_chunk_size: u64,
    limit: usize,
    plans: &[ActiveVenuePlan<'_>],
) -> Result<BTreeMap<(Address, B256), Result<Vec<alloy_rpc_types_eth::Log>, ()>>, IndexerError> {
    const MAX_FACTORIES_PER_GROUP: usize = 32;
    const MAX_TOPICS_PER_GROUP: usize = 16;
    const COALESCED_LOG_SCAN_CONCURRENCY: usize = 6;

    // 1. Deduplicate `(scan_from, topic0) -> BTreeSet<factory>`.
    let mut by_range_topic: BTreeMap<(u64, B256), BTreeSet<Address>> = BTreeMap::new();
    for plan in plans {
        if plan.scan_from > head_block {
            continue;
        }
        let topics = venue_creation_log_topics(plan.venue, plan.effective_state_view);
        for &topic in topics.iter().flatten() {
            by_range_topic
                .entry((plan.scan_from, topic))
                .or_default()
                .insert(plan.venue.factory_or_vault);
        }
    }
    if by_range_topic.is_empty() {
        return Ok(BTreeMap::new());
    }

    // 2. Pack `(factory, topic0)` entries sharing the same `scan_from` into bounded multi-address
    //    / multi-topic0 `LogScanRequest` batches (up to `MAX_FACTORIES_PER_GROUP` addresses and
    //    `MAX_TOPICS_PER_GROUP` topics per batch), routing returned logs strictly by
    //    `(log.address(), topic0)` and falling back per-factory on `RpcCallFailed`.
    let mut pairs_by_from: BTreeMap<u64, Vec<(Address, B256)>> = BTreeMap::new();
    for ((scan_from, topic), factories) in by_range_topic {
        let entry = pairs_by_from.entry(scan_from).or_default();
        for factory in factories {
            entry.push((factory, topic));
        }
    }

    let mut groups: Vec<CoalescedLogGroup> = Vec::new();
    for (scan_from, pairs) in pairs_by_from {
        let mut cur_addrs: BTreeSet<Address> = BTreeSet::new();
        let mut cur_topics: BTreeSet<B256> = BTreeSet::new();
        let mut cur_members: Vec<(Address, B256)> = Vec::new();
        for (factory, topic) in pairs {
            let would_exceed_addrs =
                !cur_addrs.contains(&factory) && cur_addrs.len() >= MAX_FACTORIES_PER_GROUP;
            let would_exceed_topics =
                !cur_topics.contains(&topic) && cur_topics.len() >= MAX_TOPICS_PER_GROUP;
            if !cur_members.is_empty() && (would_exceed_addrs || would_exceed_topics) {
                groups.push(CoalescedLogGroup {
                    scan_from,
                    addresses: cur_addrs.into_iter().collect(),
                    topics: cur_topics.into_iter().collect(),
                    members: cur_members,
                });
                cur_addrs = BTreeSet::new();
                cur_topics = BTreeSet::new();
                cur_members = Vec::new();
            }
            cur_addrs.insert(factory);
            cur_topics.insert(topic);
            cur_members.push((factory, topic));
        }
        if !cur_members.is_empty() {
            groups.push(CoalescedLogGroup {
                scan_from,
                addresses: cur_addrs.into_iter().collect(),
                topics: cur_topics.into_iter().collect(),
                members: cur_members,
            });
        }
    }

    // 3. Execute all coalesced `eth_getLogs` groups concurrently with bounded concurrency.
    let group_results = crate::discovery::run_bounded_indexed(
        COALESCED_LOG_SCAN_CONCURRENCY,
        groups.into_iter().map(|group| async move {
            let mut req = LogScanRequest::new(chain, group.scan_from, head_block);
            req.initial_chunk_size = initial_chunk_size.max(1);
            req.addresses = group.addresses;
            req.topics[0] = Some(group.topics);

            let mut routed: BTreeMap<(Address, B256), Result<Vec<alloy_rpc_types_eth::Log>, ()>> =
                BTreeMap::new();
            match scan_creation_group(client, req, &group.members, limit).await {
                Ok(logs) => {
                    for &member in &group.members {
                        let _ = routed.insert(member, Ok(Vec::new()));
                    }
                    for log in logs {
                        if log.removed {
                            continue;
                        }
                        if let Some(&topic0) = log.topics().first()
                            && let Some(Ok(bucket)) = routed.get_mut(&(log.address(), topic0))
                        {
                            bucket.push(log);
                        }
                    }
                    Ok(routed)
                }
                Err(
                    err @ (hpm_rpc::RpcError::RpcCallFailed { .. }
                    | hpm_rpc::RpcError::ChunkLimitExhausted { .. }),
                ) => {
                    if group.members.len() == 1 {
                        if matches!(err, hpm_rpc::RpcError::ChunkLimitExhausted { .. }) {
                            return Err(IndexerError::Rpc(err));
                        }
                        if let Some(&member) = group.members.first() {
                            let _ = routed.insert(member, Err(()));
                        }
                        return Ok(routed);
                    }
                    // Multi-factory fallback: scan each member individually so a single failing
                    // factory or combined multi-factory log/payload limit exhaustion never breaks
                    // or taints healthy factories that fit individually.
                    let singles = crate::discovery::run_bounded_indexed(
                        COALESCED_LOG_SCAN_CONCURRENCY,
                        group
                            .members
                            .into_iter()
                            .map(|(factory, topic)| async move {
                                match scan_factory_logs(
                                    client,
                                    chain,
                                    factory,
                                    topic,
                                    group.scan_from,
                                    head_block,
                                    initial_chunk_size,
                                )
                                .await
                                {
                                    Ok(logs) => Ok(((factory, topic), Ok(logs))),
                                    Err(IndexerError::Rpc(hpm_rpc::RpcError::RpcCallFailed {
                                        ..
                                    })) => Ok(((factory, topic), Err(()))),
                                    Err(err) => Err(err),
                                }
                            }),
                    )
                    .await?;
                    for (key, res) in singles {
                        let _ = routed.insert(key, res);
                    }
                    Ok(routed)
                }
                Err(err) => Err(IndexerError::Rpc(err)),
            }
        }),
    )
    .await?;

    let mut merged: BTreeMap<(Address, B256), Result<Vec<alloy_rpc_types_eth::Log>, ()>> =
        BTreeMap::new();
    for part in group_results {
        for (key, res) in part {
            let _ = merged.insert(key, res);
        }
    }
    Ok(merged)
}

#[derive(Default)]
struct FactoryIndexScan {
    start: Option<u64>,
    next: Option<u64>,
    events_through: Option<u64>,
    event_scan_failed: bool,
    prefetched_logs: Option<BTreeMap<B256, Result<Vec<alloy_rpc_types_eth::Log>, ()>>>,
}

#[derive(Clone, Copy)]
struct FactoryScanParams<'a> {
    pair_scope: Option<PairScope<'a>>,
    chain: Chain,
    scan_from: u64,
    max_per_factory: usize,
    tick_window: u16,
    bin_window: u16,
    initial_log_chunk_size: u64,
    state_view_addr: Option<Address>,
    pendle_router_addr: Address,
    curve_meta_registry: Option<Address>,
    has_persisted_watermark: bool,
    allowlisted_v4_hooks: &'a [Address],
}

#[derive(Clone, Copy)]
struct PairScope<'a> {
    tokens: &'a BTreeSet<Address>,
}

fn extend_pair_factory_matches(
    matched: &mut Vec<PersistedDiscoveredPool>,
    seen: &mut BTreeSet<[u8; 32]>,
    scope: PairScope<'_>,
    max: usize,
    batch: Vec<PersistedDiscoveredPool>,
) {
    let remaining = max.saturating_sub(matched.len());
    if remaining == 0 {
        return;
    }
    matched.extend(
        batch
            .into_iter()
            .filter(|record| seed_touches_pair(&record.seed, scope.tokens))
            .filter(|record| seen.insert(record.seed.storage_key_hash()))
            .take(remaining),
    );
}

async fn probe_pair_factory_tail(
    mut end: usize,
    scope: PairScope<'_>,
    probe: impl AsyncFn(usize, usize) -> Result<Vec<PersistedDiscoveredPool>, IndexerError>,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    const WAVE_CONCURRENCY: usize = 16;
    let max = DEFAULT_MAX_POOLS_PER_FACTORY;
    if end == 0 {
        return Ok(Vec::new());
    }
    let mut matched = Vec::new();
    let mut seen = BTreeSet::new();
    while end > 0 && matched.len() < max {
        if end <= max {
            let batch = probe(end, end).await?;
            extend_pair_factory_matches(&mut matched, &mut seen, scope, max, batch);
            break;
        }
        let mut wave_len = 0usize;
        let mut running = Vec::with_capacity(WAVE_CONCURRENCY);
        while end > 0 && wave_len < WAVE_CONCURRENCY {
            let count = end.min(max);
            running.push((wave_len, Box::pin(probe(end, count))));
            end -= count;
            wave_len += 1;
        }

        let mut slots: Vec<Option<Result<Vec<PersistedDiscoveredPool>, IndexerError>>> =
            (0..wave_len).map(|_| None).collect();
        let mut next_slot = 0usize;

        while !running.is_empty() {
            let (position, result) = std::future::poll_fn(|cx| {
                for (position, (_, pass)) in running.iter_mut().enumerate() {
                    if let std::task::Poll::Ready(result) = pass.as_mut().poll(cx) {
                        return std::task::Poll::Ready((position, result));
                    }
                }
                std::task::Poll::Pending
            })
            .await;
            let (slot_idx, _) = running.swap_remove(position);
            if let Some(entry) = slots.get_mut(slot_idx) {
                *entry = Some(result);
            }
            while let Some(slot) = slots.get_mut(next_slot).and_then(Option::take) {
                next_slot += 1;
                let batch = slot?;
                extend_pair_factory_matches(&mut matched, &mut seen, scope, max, batch);
                if matched.len() >= max {
                    return Ok(matched);
                }
            }
        }
    }
    Ok(matched)
}

#[cfg(test)]
mod pair_factory_tail_wave_tests {
    use std::borrow::Cow;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::Address;
    use hpm_pool_state::AddressBytes;
    use tokio::sync::{Barrier, Notify};

    use super::{
        DEFAULT_MAX_POOLS_PER_FACTORY, IndexerError, PairScope, PersistedDiscoveredPool,
        probe_pair_factory_tail, seed_touches_pair,
    };
    use crate::store::ArchivedPoolSeedPayload;

    fn test_addr(tag: u32) -> Address {
        let mut bytes = [0u8; 20];
        let tag_bytes = tag.to_be_bytes();
        bytes[16] = tag_bytes[0];
        bytes[17] = tag_bytes[1];
        bytes[18] = tag_bytes[2];
        bytes[19] = tag_bytes[3];
        Address::from(bytes)
    }

    fn make_record(pool_tag: u32, token0: Address, token1: Address) -> PersistedDiscoveredPool {
        PersistedDiscoveredPool {
            discovered_block: 1,
            factory_address: AddressBytes::from(test_addr(0xFFFF_0001)),
            fee_cap_ppm: 3_000,
            seed: ArchivedPoolSeedPayload::UniV2 {
                address: AddressBytes::from(test_addr(pool_tag)),
                token0: AddressBytes::from(token0),
                token1: AddressBytes::from(token1),
                fee_bps: 30,
                gas_overhead: 120_000,
                expected_codehash: None,
            },
        }
    }

    fn reference_sequential(
        mut end: usize,
        scope: PairScope<'_>,
        mut probe: impl FnMut(usize, usize) -> Result<Vec<PersistedDiscoveredPool>, IndexerError>,
    ) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
        let max = DEFAULT_MAX_POOLS_PER_FACTORY;
        let mut matched = Vec::new();
        let mut seen = BTreeSet::new();
        while end > 0 && matched.len() < max {
            let count = end.min(max);
            let batch = probe(end, count)?;
            matched.extend(
                batch
                    .into_iter()
                    .filter(|record| seed_touches_pair(&record.seed, scope.tokens))
                    .filter(|record| seen.insert(record.seed.storage_key_hash()))
                    .take(max - matched.len()),
            );
            end -= count;
        }
        Ok(matched)
    }

    #[test]
    fn probe_pair_factory_tail_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        let tokens = BTreeSet::from([test_addr(1), test_addr(2)]);
        let scope = PairScope { tokens: &tokens };
        let fut = probe_pair_factory_tail(256, scope, async |_end, _count| Ok(Vec::new()));
        assert_send(&fut);
    }

    #[tokio::test]
    async fn probe_pair_factory_tail_barrier_out_of_order_matches_sequential() {
        let tok_a = test_addr(10);
        let tok_b = test_addr(20);
        let tok_other = test_addr(99);
        let tokens = BTreeSet::from([tok_a, tok_b]);
        let scope = PairScope { tokens: &tokens };

        let total = 512usize; // 8 windows of 64 in one wave
        let num_windows = 8usize;
        let barrier = Arc::new(Barrier::new(num_windows));
        let done_slots = Arc::new(AtomicUsize::new(0));
        let release_order: Arc<Vec<Notify>> =
            Arc::new((0..num_windows).map(|_| Notify::new()).collect());

        let build_batch = move |end: usize, count: usize| -> Vec<PersistedDiscoveredPool> {
            let window_idx = (total - end) / 64;
            let base = u32::try_from(end).unwrap_or(0);
            let mut out = vec![
                // Non-matching pool (must be filtered)
                make_record(base.saturating_add(10_000), tok_a, tok_other),
                // Matching unique pool for this window
                make_record(base, tok_a, tok_b),
                // Shared duplicate across adjacent windows to verify `seen` dedup order
                make_record(
                    u32::try_from(window_idx / 2)
                        .unwrap_or(0)
                        .saturating_add(50_000),
                    tok_a,
                    tok_b,
                ),
            ];
            if count < 64 {
                out.push(make_record(base.saturating_add(1), tok_b, tok_a));
            }
            out
        };

        let expected = reference_sequential(total, scope, |e, c| Ok(build_batch(e, c)))
            .expect("sequential reference");

        let barrier_ref = Arc::clone(&barrier);
        let release_ref = Arc::clone(&release_order);
        let done_ref = Arc::clone(&done_slots);
        let actual = probe_pair_factory_tail(total, scope, async move |end, count| {
            let slot = (total - end) / 64;
            // Proves all 8 windows execute concurrently in the wave; sequential would deadlock.
            let _ = barrier_ref.wait().await;
            // Force strictly reverse completion order: slot 7 completes first, slot 0 last.
            if slot + 1 < num_windows
                && let Some(notify) = release_ref.get(slot)
            {
                notify.notified().await;
            }
            let batch = build_batch(end, count);
            let _ = done_ref.fetch_add(1, Ordering::SeqCst);
            if let Some(notify) = slot.checked_sub(1).and_then(|prev| release_ref.get(prev)) {
                notify.notify_one();
            }
            Ok(batch)
        })
        .await
        .expect("parallel wave probe");

        assert_eq!(done_slots.load(Ordering::SeqCst), num_windows);
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn probe_pair_factory_tail_partial_and_empty_tails() {
        let tok_a = test_addr(10);
        let tok_b = test_addr(20);
        let tokens = BTreeSet::from([tok_a, tok_b]);
        let scope = PairScope { tokens: &tokens };

        // Empty tail: 0 invocations.
        let empty_calls = Arc::new(AtomicUsize::new(0));
        let empty_calls_ref = Arc::clone(&empty_calls);
        let empty_res = probe_pair_factory_tail(0, scope, async move |_end, _count| {
            let _ = empty_calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })
        .await
        .expect("empty tail");
        assert_eq!(empty_res.len(), 0);
        assert_eq!(empty_calls.load(Ordering::SeqCst), 0);

        // Single-window fast path (`total <= 64`).
        let single_calls = Arc::new(AtomicUsize::new(0));
        let single_calls_ref = Arc::clone(&single_calls);
        let single_res = probe_pair_factory_tail(40, scope, async move |end, count| {
            assert_eq!((end, count), (40, 40));
            let _ = single_calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(vec![make_record(40, tok_a, tok_b)])
        })
        .await
        .expect("single window");
        assert_eq!(single_calls.load(Ordering::SeqCst), 1);
        assert_eq!(single_res.len(), 1);

        // Partial tail (`total = 150` -> `(150, 64)`, `(86, 64)`, `(22, 22)`).
        let seen_windows = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen_ref = Arc::clone(&seen_windows);
        let make_partial = move |end: usize, count: usize| {
            let tag = u32::try_from(end * 100 + count).unwrap_or(0);
            vec![make_record(tag, tok_a, tok_b)]
        };
        let expected =
            reference_sequential(150, scope, |e, c| Ok(make_partial(e, c))).expect("ref");
        let actual = probe_pair_factory_tail(150, scope, async move |end, count| {
            seen_ref.lock().await.push((end, count));
            Ok(make_partial(end, count))
        })
        .await
        .expect("partial tail");
        let mut recorded = seen_windows.lock().await.clone();
        recorded.sort_unstable();
        assert_eq!(recorded, vec![(22, 22), (86, 64), (150, 64)]);
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn probe_pair_factory_tail_early_fill_stops_before_second_wave() {
        let tok_a = test_addr(10);
        let tok_b = test_addr(20);
        let tokens = BTreeSet::from([tok_a, tok_b]);
        let scope = PairScope { tokens: &tokens };

        let total = 2048usize; // 2 full waves of 16 windows
        let wave2_calls = Arc::new(AtomicUsize::new(0));
        let wave2_ref = Arc::clone(&wave2_calls);

        let build_batch = move |end: usize, _count: usize| -> Vec<PersistedDiscoveredPool> {
            let slot = (total - end) / 64;
            if slot < 2 {
                let start = u32::try_from(slot * 40 + 1).unwrap_or(1);
                (0u32..40u32)
                    .map(|offset| make_record(start + offset, tok_a, tok_b))
                    .collect()
            } else {
                Vec::new()
            }
        };

        let expected = reference_sequential(total, scope, |e, c| Ok(build_batch(e, c)))
            .expect("sequential ref");
        assert_eq!(expected.len(), DEFAULT_MAX_POOLS_PER_FACTORY);

        let actual = probe_pair_factory_tail(total, scope, async move |end, count| {
            if end <= 1024 {
                let _ = wave2_ref.fetch_add(1, Ordering::SeqCst);
            }
            Ok(build_batch(end, count))
        })
        .await
        .expect("early fill");

        assert_eq!(actual, expected);
        assert_eq!(wave2_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn probe_pair_factory_tail_error_precedence_and_early_fill_suppression() {
        let tok_a = test_addr(10);
        let tok_b = test_addr(20);
        let tokens = BTreeSet::from([tok_a, tok_b]);
        let scope = PairScope { tokens: &tokens };
        let total = 512usize; // 8 windows in one wave

        // Case A: slot 5 fails BEFORE slot 2; slot 2's error MUST win (exact sequential order).
        let slot5_failed = Arc::new(Notify::new());
        let slot5_ref = Arc::clone(&slot5_failed);
        let err = probe_pair_factory_tail(total, scope, async move |end, _count| {
            let slot = (total - end) / 64;
            if slot == 5 {
                slot5_ref.notify_one();
                return Err(IndexerError::InvalidInput(Cow::Borrowed("slot-5-error")));
            }
            if slot == 2 {
                slot5_ref.notified().await;
                return Err(IndexerError::InvalidInput(Cow::Borrowed("slot-2-error")));
            }
            Ok(Vec::new())
        })
        .await
        .expect_err("must propagate earliest failing slot");
        assert!(
            err.to_string().contains("slot-2-error"),
            "expected slot-2-error precedence, got: {err}"
        );

        // Case B: slot 5 fails BEFORE slot 0 finishes, but slot 0 fills `max` -> returns Ok.
        let slot5_done = Arc::new(Notify::new());
        let slot5_done_ref = Arc::clone(&slot5_done);
        let res = probe_pair_factory_tail(total, scope, async move |end, _count| {
            let slot = (total - end) / 64;
            if slot == 5 {
                slot5_done_ref.notify_one();
                return Err(IndexerError::InvalidInput(Cow::Borrowed("late-slot-5")));
            }
            if slot == 0 {
                slot5_done_ref.notified().await;
                let max_u32 = u32::try_from(DEFAULT_MAX_POOLS_PER_FACTORY).unwrap_or(64);
                return Ok((1u32..=max_u32)
                    .map(|idx| make_record(idx, tok_a, tok_b))
                    .collect());
            }
            Ok(Vec::new())
        })
        .await
        .expect("early-fill in slot 0 must suppress later slot error");
        assert_eq!(res.len(), DEFAULT_MAX_POOLS_PER_FACTORY);
    }
}

impl FactoryIndexScan {
    fn window(&self, total: usize, limit: usize) -> std::ops::Range<usize> {
        let start = self
            .start
            .and_then(|index| usize::try_from(index).ok())
            .unwrap_or_else(|| total.saturating_sub(limit))
            .min(total);
        start..start.saturating_add(limit).min(total)
    }

    async fn logs(
        &mut self,
        client: &ErpcClient,
        header: &SnapshotHeader,
        factory: Address,
        topic: B256,
        params: FactoryScanParams<'_>,
    ) -> Result<Vec<alloy_rpc_types_eth::Log>, IndexerError> {
        let mut logs = if let Some(prefetched) = self
            .prefetched_logs
            .as_mut()
            .and_then(|map| map.remove(&topic))
        {
            if let Ok(logs) = prefetched {
                logs
            } else {
                self.event_scan_failed = true;
                return Ok(Vec::new());
            }
        } else {
            match scan_factory_logs(
                client,
                params.chain,
                factory,
                topic,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await
            {
                Ok(logs) => logs,
                Err(IndexerError::Rpc(hpm_rpc::RpcError::RpcCallFailed { .. })) => {
                    self.event_scan_failed = true;
                    return Ok(Vec::new());
                }
                Err(error) => return Err(error),
            }
        };
        if params.pair_scope.is_none() {
            let through =
                bound_factory_logs(&mut logs, params.max_per_factory, header.block_number);
            self.events_through = Some(
                self.events_through
                    .map_or(through, |seen| seen.min(through)),
            );
        }
        Ok(logs)
    }
}

fn bound_factory_logs(logs: &mut Vec<alloy_rpc_types_eth::Log>, limit: usize, head: u64) -> u64 {
    logs.retain(|log| log.block_number.is_some_and(|height| height <= head));
    logs.sort_unstable_by_key(|log| (log.block_number, log.transaction_index, log.log_index));
    let Some(block) = logs
        .get(limit.saturating_sub(1))
        .and_then(|log| log.block_number)
    else {
        return head;
    };
    let end = logs.partition_point(|log| log.block_number.is_none_or(|height| height <= block));
    let through = logs
        .get(end)
        .and_then(|log| log.block_number)
        .map_or(head, |next_block| next_block.saturating_sub(1));
    logs.truncate(end);
    through
}

impl FactoryScanParams<'_> {
    fn matches_pair(self, token0: Address, token1: Address) -> bool {
        self.pair_scope.is_none_or(|scope| {
            token0 != token1 && scope.tokens.contains(&token0) && scope.tokens.contains(&token1)
        })
    }

    fn matches_seed(self, record: &PersistedDiscoveredPool) -> bool {
        self.pair_scope
            .is_none_or(|scope| seed_touches_pair(&record.seed, scope.tokens))
    }
}

fn ambient_record(
    header: &SnapshotHeader,
    dex: Address,
    query: Address,
    base: Address,
    quote: Address,
) -> PersistedDiscoveredPool {
    PersistedDiscoveredPool {
        discovered_block: header.block_number,
        factory_address: AddressBytes::from(dex),
        fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
        seed: ArchivedPoolSeedPayload::Ambient {
            dex: AddressBytes::from(dex),
            query: AddressBytes::from(query),
            base: AddressBytes::from(base),
            quote: AddressBytes::from(quote),
            pool_idx: 420,
        },
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "selects the limits of the identified Infinity manager type"
)]
fn admit_infinity_key(
    currency0: Address,
    currency1: Address,
    hooks: Address,
    fee: u32,
    parameters: B256,
    cl: bool,
) -> bool {
    let fee_limit = if cl { PPM_DENOMINATOR } else { 100_000 };
    currency0 < currency1
        && hooks.is_zero()
        && fee < fee_limit
        && crate::hydration::singleton::infinity_tick_spacing(parameters, cl).is_some()
}

fn infinity_creation_seed(
    event: &PersistedFactoryCreation,
    venue: &ComposedDiscoveryVenue,
    bin_window: u16,
) -> Result<Option<PersistedDiscoveredPool>, IndexerError> {
    let cl = venue.wire_abi == SwapWireAbi::PancakeInfinity;
    let ([currency0, currency1], Some(hooks), Some(fee), Some(spacing), Some(id)) = (
        event.tokens.as_slice(),
        event.hooks,
        event.fee_param,
        event.tick_spacing,
        event.pool_id,
    ) else {
        return Ok(None);
    };
    let Some(spacing) = u32::try_from(spacing).ok() else {
        return Ok(None);
    };
    let params = B256::from((U256::from(spacing) << 16usize).to_be_bytes::<32>());
    if !admit_infinity_key(
        currency0.to_address(),
        currency1.to_address(),
        hooks.to_address(),
        fee,
        params,
        cl,
    ) {
        return Ok(None);
    }
    let key = hpm_pool_state::PancakeInfinityPoolKey {
        currency0: *currency0,
        currency1: *currency1,
        hooks,
        fee,
        parameters: params.into(),
        pool_manager: event.factory,
    };
    if crate::hydration::infinity_pool_key(&key)? != id.to_b256() {
        return Ok(None);
    }
    let seed = if cl {
        ArchivedPoolSeedPayload::PancakeInfinityCl { key }
    } else {
        ArchivedPoolSeedPayload::PancakeInfinityBin { key, bin_window }
    };
    Ok(Some(PersistedDiscoveredPool {
        discovered_block: event.block_number,
        factory_address: event.factory,
        fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM.max(fee.saturating_add(4_000)),
        seed,
    }))
}

async fn discover_infinity(
    client: &ErpcClient,
    header: &SnapshotHeader,
    venue: &ComposedDiscoveryVenue,
    params: FactoryScanParams<'_>,
    index_scan: &mut FactoryIndexScan,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    use singleton_ext::{infinity_bin, infinity_cl};
    let cl = venue.wire_abi == SwapWireAbi::PancakeInfinity;
    let topic = if cl {
        infinity_cl::Initialize::SIGNATURE_HASH
    } else {
        infinity_bin::Initialize::SIGNATURE_HASH
    };
    let logs = index_scan
        .logs(client, header, venue.factory_or_vault, topic, params)
        .await?;
    let mut records = Vec::new();
    for log in logs {
        let topics = log.topics().iter().copied();
        let data = &log.data().data;
        let decoded = if cl {
            infinity_cl::Initialize::decode_raw_log(topics, data)
                .ok()
                .map(|event| {
                    (
                        event.id,
                        event.currency0,
                        event.currency1,
                        event.hooks,
                        event.fee,
                        event.parameters,
                    )
                })
        } else {
            infinity_bin::Initialize::decode_raw_log(topics, data)
                .ok()
                .map(|event| {
                    (
                        event.id,
                        event.currency0,
                        event.currency1,
                        event.hooks,
                        event.fee,
                        event.parameters,
                    )
                })
        };
        let Some((id, currency0, currency1, hooks, fee, parameters)) = decoded else {
            continue;
        };
        if !params.matches_pair(currency0, currency1)
            || !admit_infinity_key(currency0, currency1, hooks, fee.to::<u32>(), parameters, cl)
        {
            continue;
        }
        let key = hpm_pool_state::PancakeInfinityPoolKey {
            currency0: AddressBytes::from(currency0),
            currency1: AddressBytes::from(currency1),
            hooks: AddressBytes::from(hooks),
            pool_manager: AddressBytes::from(venue.factory_or_vault),
            fee: fee.to::<u32>(),
            parameters: B256Bytes::from(parameters),
        };
        if crate::hydration::infinity_pool_key(&key)? != id {
            continue;
        }
        let seed = if cl {
            ArchivedPoolSeedPayload::PancakeInfinityCl { key }
        } else {
            ArchivedPoolSeedPayload::PancakeInfinityBin {
                key,
                bin_window: params.bin_window,
            }
        };
        records.push(PersistedDiscoveredPool {
            discovered_block: log.block_number.unwrap_or(header.block_number),
            factory_address: AddressBytes::from(venue.factory_or_vault),
            fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM.max(key.fee.saturating_add(4_000)),
            seed,
        });
    }
    Ok(records)
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatches Mode-2 full-chain discovery across all 14 PoolKindTag families and 29 verified protocol adapters"
)]
async fn discover_from_venue(
    client: &ErpcClient,
    header: &SnapshotHeader,
    venue: &ComposedDiscoveryVenue,
    params: FactoryScanParams<'_>,
    index_scan: &mut FactoryIndexScan,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let mut out = Vec::new();
    let factory_addr = venue.factory_or_vault;

    if matches!(
        venue.wire_abi,
        SwapWireAbi::PancakeInfinity | SwapWireAbi::PancakeInfinityBin
    ) {
        return discover_infinity(client, header, venue, params, index_scan).await;
    }

    match venue.pool_kind {
        PoolKindTag::UniV2 => {
            let mut view_scan = FactoryIndexScan {
                start: index_scan.start,
                ..FactoryIndexScan::default()
            };
            let (view_pairs, log_pairs) = tokio::try_join!(
                async {
                    if params.pair_scope.is_none() {
                        enumerate_indexed_factory(
                            client,
                            header,
                            factory_addr,
                            univ2_ext::allPairsLengthCall {}.abi_encode(),
                            |idx| {
                                univ2_ext::allPairsCall {
                                    index: U256::from(idx),
                                }
                                .abi_encode()
                            },
                            params.max_per_factory,
                            &mut view_scan,
                        )
                        .await
                    } else {
                        Ok(Vec::new())
                    }
                },
                index_scan.logs(
                    client,
                    header,
                    factory_addr,
                    uni_v2_abi::PairCreated::SIGNATURE_HASH,
                    params,
                ),
            )?;
            if view_scan.next.is_some() {
                index_scan.next = view_scan.next;
            }
            let mut addrs = BTreeSet::new();
            addrs.extend(view_pairs);
            for log in log_pairs {
                if let Ok(ev) = uni_v2_abi::PairCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pair.is_zero()
                {
                    addrs.insert(ev.pair);
                }
            }
            let pair_list: Vec<Address> = addrs.into_iter().collect();
            let fee_bps = u16::try_from(venue.default_fee_ppm / 100)
                .unwrap_or(30)
                .max(1);
            out.extend(
                probe_univ2_pairs_with_fee(client, header, factory_addr, &pair_list, fee_bps)
                    .await?,
            );
        }
        PoolKindTag::AeroV2 => {
            let mut view_scan = FactoryIndexScan {
                start: index_scan.start,
                ..FactoryIndexScan::default()
            };
            let (view_pools, logs) = tokio::try_join!(
                async {
                    if params.pair_scope.is_none() {
                        enumerate_indexed_factory(
                            client,
                            header,
                            factory_addr,
                            solidly_v2_abi::allPoolsLengthCall {}.abi_encode(),
                            |idx| {
                                solidly_v2_ext::allPoolsCall {
                                    index: U256::from(idx),
                                }
                                .abi_encode()
                            },
                            params.max_per_factory,
                            &mut view_scan,
                        )
                        .await
                    } else {
                        Ok(Vec::new())
                    }
                },
                index_scan.logs(
                    client,
                    header,
                    factory_addr,
                    solidly_v2_abi::PoolCreated::SIGNATURE_HASH,
                    params,
                ),
            )?;
            if view_scan.next.is_some() {
                index_scan.next = view_scan.next;
            }
            let mut addrs = BTreeSet::new();
            addrs.extend(view_pools);
            for log in logs {
                if let Ok(ev) = solidly_v2_abi::PoolCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    addrs.insert(ev.pool);
                }
            }
            let list: Vec<Address> = addrs.into_iter().collect();
            out.extend(probe_solidly_v2_pools(client, header, factory_addr, &list).await?);
        }
        PoolKindTag::UniV3 => match venue.discovery_adapter {
            DiscoveryAdapterKind::AlgebraFactory => {
                let (hub_pools, logs) = tokio::try_join!(
                    async {
                        if params.has_persisted_watermark {
                            return Ok::<Vec<Address>, IndexerError>(Vec::new());
                        }
                        let hubs = canonical_hubs_for_chain(params.chain);
                        let mut reqs = Vec::new();
                        for (i, a) in hubs.iter().enumerate() {
                            for b in hubs.iter().skip(i.saturating_add(1)) {
                                reqs.push(mc_allow(
                                    factory_addr,
                                    algebra_ext::poolByPairCall {
                                        tokenA: a.address,
                                        tokenB: b.address,
                                    }
                                    .abi_encode(),
                                ));
                            }
                        }
                        if reqs.is_empty() {
                            return Ok(Vec::new());
                        }
                        let outputs = client
                            .multicall3_pinned_concurrent(
                                header,
                                &reqs,
                                DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
                            )
                            .await?;
                        Ok(outputs
                            .iter()
                            .filter_map(|r| decode_addr_result(Some(r)))
                            .filter(|p| !p.is_zero())
                            .collect())
                    },
                    index_scan.logs(
                        client,
                        header,
                        factory_addr,
                        algebra_ext::Pool::SIGNATURE_HASH,
                        params,
                    ),
                )?;
                let mut addrs = BTreeSet::new();
                addrs.extend(hub_pools);
                for log in logs {
                    if let Ok(ev) = algebra_ext::Pool::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.pool.is_zero()
                    {
                        addrs.insert(ev.pool);
                    }
                }
                let list: Vec<Address> = addrs.into_iter().collect();
                out.extend(
                    probe_clmm_pools(
                        client,
                        header,
                        factory_addr,
                        PoolKindTag::UniV3,
                        &list,
                        params.tick_window,
                    )
                    .await?,
                );
            }
            DiscoveryAdapterKind::AmbientSingleton => {
                if !params.has_persisted_watermark
                    && let Some(lens) = venue.lens_or_quoter
                {
                    let hubs = canonical_hubs_for_chain(params.chain);
                    let mut reqs = Vec::new();
                    let mut pairs = Vec::new();
                    for (i, a) in hubs.iter().enumerate() {
                        for b in hubs.iter().skip(i.saturating_add(1)) {
                            let (t0, t1) = if a.address < b.address {
                                (a.address, b.address)
                            } else {
                                (b.address, a.address)
                            };
                            reqs.push(mc_allow(
                                lens,
                                shifted_cp_ext::queryPriceCall {
                                    base: t0,
                                    quote: t1,
                                    poolIdx: U256::from(420u64),
                                }
                                .abi_encode(),
                            ));
                            pairs.push((t0, t1));
                        }
                    }
                    if !reqs.is_empty() {
                        let outputs = client
                            .multicall3_pinned_concurrent(
                                header,
                                &reqs,
                                DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
                            )
                            .await?;
                        for ((t0, t1), r) in pairs.into_iter().zip(outputs.iter()) {
                            if r.succeeded
                                && shifted_cp_ext::queryPriceCall::abi_decode_returns(
                                    r.return_data.as_ref(),
                                )
                                .is_ok_and(|p| p > 0)
                            {
                                out.push(ambient_record(header, factory_addr, lens, t0, t1));
                            }
                        }
                    }
                }
            }
            DiscoveryAdapterKind::EkuboSingleton => {
                let logs = index_scan
                    .logs(
                        client,
                        header,
                        factory_addr,
                        singleton_ext::PoolInitialized::SIGNATURE_HASH,
                        params,
                    )
                    .await?;
                for log in logs {
                    if let Ok(ev) = singleton_ext::PoolInitialized::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && ev.poolKey.token0 < ev.poolKey.token1
                        && params.matches_pair(ev.poolKey.token0, ev.poolKey.token1)
                    {
                        let config = ev.poolKey.config.0;
                        let extension = Address::from_slice(&config[..20]);
                        let fee = u64::from_be_bytes([
                            config[20], config[21], config[22], config[23], config[24], config[25],
                            config[26], config[27],
                        ]);
                        let tick_spacing =
                            u32::from_be_bytes([config[28], config[29], config[30], config[31]]);
                        if ev.poolId
                            != keccak256(
                                (ev.poolKey.token0, ev.poolKey.token1, ev.poolKey.config)
                                    .abi_encode(),
                            )
                        {
                            continue;
                        }
                        out.push(PersistedDiscoveredPool {
                            discovered_block: log.block_number.unwrap_or(header.block_number),
                            factory_address: AddressBytes::from(factory_addr),
                            fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
                            seed: ArchivedPoolSeedPayload::Ekubo {
                                core: AddressBytes::from(factory_addr),
                                token0: AddressBytes::from(ev.poolKey.token0),
                                token1: AddressBytes::from(ev.poolKey.token1),
                                fee,
                                tick_spacing,
                                extension: AddressBytes::from(extension),
                            },
                        });
                    }
                }
            }
            _ => {
                let (hub_pools, logs) = tokio::try_join!(
                    async {
                        if params.has_persisted_watermark {
                            return Ok::<Vec<Address>, IndexerError>(Vec::new());
                        }
                        let tiers = if venue.fee_tiers.is_empty() {
                            UNIV3_FEE_TIERS
                        } else {
                            venue.fee_tiers
                        };
                        probe_univ3_hub_pools_with_tiers(
                            client,
                            header,
                            factory_addr,
                            params.chain,
                            tiers,
                            params.max_per_factory,
                        )
                        .await
                    },
                    index_scan.logs(
                        client,
                        header,
                        factory_addr,
                        uni_v3_abi::PoolCreated::SIGNATURE_HASH,
                        params,
                    ),
                )?;
                let mut addrs = BTreeSet::new();
                addrs.extend(hub_pools);
                for log in logs {
                    if let Ok(ev) = uni_v3_abi::PoolCreated::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.pool.is_zero()
                    {
                        addrs.insert(ev.pool);
                    }
                }
                let list: Vec<Address> = addrs.into_iter().collect();
                out.extend(
                    probe_clmm_pools(
                        client,
                        header,
                        factory_addr,
                        PoolKindTag::UniV3,
                        &list,
                        params.tick_window,
                    )
                    .await?,
                );
            }
        },
        PoolKindTag::AeroCl => {
            let mut view_scan = FactoryIndexScan {
                start: index_scan.start,
                ..FactoryIndexScan::default()
            };
            let (view_pools, logs) = tokio::try_join!(
                async {
                    if params.pair_scope.is_none() {
                        enumerate_indexed_factory(
                            client,
                            header,
                            factory_addr,
                            slipstream_ext::allPoolsLengthCall {}.abi_encode(),
                            |idx| {
                                slipstream_ext::allPoolsCall {
                                    index: U256::from(idx),
                                }
                                .abi_encode()
                            },
                            params.max_per_factory,
                            &mut view_scan,
                        )
                        .await
                    } else {
                        Ok(Vec::new())
                    }
                },
                index_scan.logs(
                    client,
                    header,
                    factory_addr,
                    solidly_cl_abi::PoolCreated::SIGNATURE_HASH,
                    params,
                ),
            )?;
            if view_scan.next.is_some() {
                index_scan.next = view_scan.next;
            }
            let mut addrs = BTreeSet::new();
            addrs.extend(view_pools);
            for log in logs {
                if let Ok(ev) = solidly_cl_abi::PoolCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    addrs.insert(ev.pool);
                }
            }
            let list: Vec<Address> = addrs.into_iter().collect();
            out.extend(
                probe_clmm_pools(
                    client,
                    header,
                    factory_addr,
                    PoolKindTag::AeroCl,
                    &list,
                    params.tick_window,
                )
                .await?,
            );
        }
        PoolKindTag::UniV4 => {
            let Some(state_view) = params.state_view_addr else {
                return Ok(out);
            };
            let logs = index_scan
                .logs(
                    client,
                    header,
                    factory_addr,
                    uni_v4_abi::Initialize::SIGNATURE_HASH,
                    params,
                )
                .await?;
            for log in logs {
                let Ok(ev) = uni_v4_abi::Initialize::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) else {
                    continue;
                };
                if !params.matches_pair(ev.currency0, ev.currency1) {
                    continue;
                }
                let fee_u32 = ev.fee.to::<u32>();
                let spacing_i32 = ev.tickSpacing.as_i32();
                if spacing_i32 <= 0 {
                    continue;
                }
                let Some((hook_policy, fee_cap_ppm)) =
                    v4_admission(ev.hooks, fee_u32, params.allowlisted_v4_hooks)
                else {
                    continue;
                };
                let pool_key = UniV4PoolKey {
                    currency0: AddressBytes::from(ev.currency0),
                    currency1: AddressBytes::from(ev.currency1),
                    fee: fee_u32,
                    tick_spacing: spacing_i32,
                    hooks: AddressBytes::from(ev.hooks),
                };
                out.push(PersistedDiscoveredPool {
                    discovered_block: log.block_number.unwrap_or(header.block_number),
                    factory_address: AddressBytes::from(factory_addr),
                    fee_cap_ppm,
                    seed: ArchivedPoolSeedPayload::UniV4 {
                        state_view: AddressBytes::from(state_view),
                        pool_manager: AddressBytes::from(factory_addr),
                        pool_key,
                        hook_policy,
                        tick_window_words: params.tick_window,
                        expected_codehash: None,
                    },
                });
            }
        }
        PoolKindTag::CurveNg => {
            let mut addrs = BTreeSet::new();
            if params.pair_scope.is_none() {
                let view_pools = enumerate_indexed_factory(
                    client,
                    header,
                    factory_addr,
                    curve_ng_ext::pool_countCall {}.abi_encode(),
                    |idx| {
                        curve_ng_ext::pool_listCall {
                            index: U256::from(idx),
                        }
                        .abi_encode()
                    },
                    params.max_per_factory,
                    index_scan,
                )
                .await?;
                addrs.extend(view_pools);
            }
            let list: Vec<Address> = addrs.into_iter().collect();
            out.extend(probe_curve_ng_pools(client, header, factory_addr, &list).await?);
        }
        PoolKindTag::CurveCrypto => {
            let mut addrs = BTreeSet::new();
            if params.pair_scope.is_none() {
                let view_pools = enumerate_indexed_factory(
                    client,
                    header,
                    factory_addr,
                    curve_ng_ext::pool_countCall {}.abi_encode(),
                    |idx| {
                        curve_ng_ext::pool_listCall {
                            index: U256::from(idx),
                        }
                        .abi_encode()
                    },
                    params.max_per_factory,
                    index_scan,
                )
                .await?;
                addrs.extend(view_pools);
            }
            let list: Vec<Address> = addrs.into_iter().collect();
            out.extend(probe_curve_crypto_pools(client, header, factory_addr, &list).await?);
        }
        PoolKindTag::Balancer => match venue.discovery_adapter {
            DiscoveryAdapterKind::BalancerV2Vault => {
                let logs = index_scan
                    .logs(
                        client,
                        header,
                        factory_addr,
                        balancer_ext::PoolRegistered::SIGNATURE_HASH,
                        params,
                    )
                    .await?;
                let mut v2_pools: Vec<(Address, B256)> = Vec::new();
                let mut seen = BTreeSet::new();
                for log in logs {
                    if let Ok(ev) = balancer_ext::PoolRegistered::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.poolAddress.is_zero()
                        && seen.insert(ev.poolAddress)
                    {
                        v2_pools.push((ev.poolAddress, ev.poolId));
                    }
                }
                if params.pair_scope.is_none() {
                    out.extend(
                        probe_balancer_v2_pools(client, header, factory_addr, &v2_pools).await?,
                    );
                } else {
                    for batch in v2_pools.chunks(params.max_per_factory) {
                        if out.len() >= params.max_per_factory {
                            break;
                        }
                        let records =
                            probe_balancer_v2_pools(client, header, factory_addr, batch).await?;
                        out.extend(
                            records
                                .into_iter()
                                .filter(|record| params.matches_seed(record))
                                .take(params.max_per_factory.saturating_sub(out.len())),
                        );
                    }
                }
            }
            DiscoveryAdapterKind::CowAmmFactory => {
                let logs = index_scan
                    .logs(
                        client,
                        header,
                        factory_addr,
                        balancer_ext::LOG_NEW_POOL::SIGNATURE_HASH,
                        params,
                    )
                    .await?;
                let mut pool_addrs = BTreeSet::new();
                for log in logs {
                    if let Ok(ev) = balancer_ext::LOG_NEW_POOL::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.pool.is_zero()
                    {
                        pool_addrs.insert(ev.pool);
                    }
                }
                let list: Vec<_> = pool_addrs.into_iter().collect();
                let mut records = probe_cow_amm_pools(client, header, factory_addr, &list).await?;
                records.retain(|record| params.matches_seed(record));
                if params.pair_scope.is_some() {
                    records.truncate(params.max_per_factory);
                }
                out.extend(records);
            }
            _ => {
                let logs = index_scan
                    .logs(
                        client,
                        header,
                        factory_addr,
                        balancer_ext::PoolInitialized::SIGNATURE_HASH,
                        params,
                    )
                    .await?;
                let mut pool_addrs = BTreeSet::new();
                for log in logs {
                    if let Ok(ev) = balancer_ext::PoolInitialized::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.pool.is_zero()
                    {
                        pool_addrs.insert(ev.pool);
                    }
                }
                let list: Vec<_> = pool_addrs.into_iter().collect();
                if params.pair_scope.is_none() {
                    let chunk_results =
                        scan_venues(list.chunks(params.max_per_factory).map(|batch| {
                            probe_balancer_v3_pools(client, header, factory_addr, batch)
                        }))
                        .await?;
                    for records in chunk_results {
                        out.extend(records);
                    }
                } else {
                    for batch in list.chunks(params.max_per_factory) {
                        if out.len() >= params.max_per_factory {
                            break;
                        }
                        let records =
                            probe_balancer_v3_pools(client, header, factory_addr, batch).await?;
                        out.extend(
                            records
                                .into_iter()
                                .filter(|record| params.matches_seed(record))
                                .take(params.max_per_factory.saturating_sub(out.len())),
                        );
                    }
                }
            }
        },
        PoolKindTag::GyroElliptic => {
            let vault = venue
                .lens_or_quoter
                .unwrap_or(hpm_protocols::amm_registry::BALANCER_V3_VAULT);
            let logs = index_scan
                .logs(
                    client,
                    header,
                    factory_addr,
                    balancer_ext::PoolInitialized::SIGNATURE_HASH,
                    params,
                )
                .await?;
            let mut pool_addrs = BTreeSet::new();
            for log in logs {
                if let Ok(ev) = balancer_ext::PoolInitialized::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    pool_addrs.insert(ev.pool);
                }
            }
            let list: Vec<_> = pool_addrs.into_iter().collect();
            out.extend(probe_gyro_v3_pools(client, header, factory_addr, vault, &list).await?);
        }
        PoolKindTag::Pendle => {
            let logs = index_scan
                .logs(
                    client,
                    header,
                    factory_addr,
                    pendle_abi::CreateNewMarket::SIGNATURE_HASH,
                    params,
                )
                .await?;
            let mut markets: Vec<(Address, i128, u64)> = Vec::new();
            let mut seen = BTreeSet::new();
            for log in logs {
                if let Ok(ev) = pendle_abi::CreateNewMarket::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.market.is_zero()
                    && seen.insert(ev.market)
                    && let Ok(anchor) = i128::try_from(ev.initialAnchor)
                {
                    markets.push((
                        ev.market,
                        anchor,
                        log.block_number.unwrap_or(header.block_number),
                    ));
                }
            }
            out.extend(
                probe_pendle_markets(
                    client,
                    header,
                    factory_addr,
                    params.pendle_router_addr,
                    &markets,
                )
                .await?,
            );
        }
        PoolKindTag::Erc4626 => {
            if venue.discovery_adapter == DiscoveryAdapterKind::ConvexCrvDepositor {
                let calls = [
                    mc_allow(factory_addr, convex_ext::crvCall {}.abi_encode()),
                    mc_allow(factory_addr, convex_ext::minterCall {}.abi_encode()),
                ];
                let results = client.multicall3_pinned(header, &calls).await?;
                if let (Some(asset), Some(share)) = (
                    decode_addr_result(results.first()),
                    decode_addr_result(results.get(1)),
                ) && !asset.is_zero()
                    && venue.aux_address == Some(share)
                    && params.matches_pair(asset, share)
                {
                    out.push(PersistedDiscoveredPool {
                        discovered_block: header.block_number,
                        factory_address: factory_addr.into(),
                        fee_cap_ppm: 3_000,
                        seed: ArchivedPoolSeedPayload::Erc4626 {
                            vault: factory_addr.into(),
                            asset: asset.into(),
                            share: share.into(),
                            entry_fee_bps: 0,
                            exit_fee_bps: 0,
                            pause_state: VaultPauseState::RedemptionsPaused,
                            expected_codehash: None,
                        },
                    });
                }
            }
            if venue.discovery_adapter == DiscoveryAdapterKind::ConvexBooster
                && params.pair_scope.is_none()
            {
                let len_res = client
                    .multicall3_pinned(
                        header,
                        &[mc_allow(
                            factory_addr,
                            convex_ext::poolLengthCall {}.abi_encode(),
                        )],
                    )
                    .await?;
                let total = len_res
                    .first()
                    .filter(|r| r.succeeded)
                    .and_then(|r| {
                        convex_ext::poolLengthCall::abi_decode_returns(&r.return_data).ok()
                    })
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                let window = index_scan.window(total, params.max_per_factory);
                if !window.is_empty() {
                    out.extend(
                        probe_convex_booster_pools(
                            client,
                            header,
                            factory_addr,
                            params.curve_meta_registry,
                            window.end,
                            window.len(),
                        )
                        .await?,
                    );
                    index_scan.next = u64::try_from(window.end).ok();
                }
            }
        }
        PoolKindTag::DiscreteBin => match venue.discovery_adapter {
            DiscoveryAdapterKind::LiquidityBookFactory => {
                if params.pair_scope.is_none() {
                    let addrs = enumerate_indexed_factory(
                        client,
                        header,
                        factory_addr,
                        discrete_bin_ext::getNumberOfLBPairsCall {}.abi_encode(),
                        |idx| {
                            discrete_bin_ext::getLBPairAtIndexCall {
                                index: U256::from(idx),
                            }
                            .abi_encode()
                        },
                        params.max_per_factory,
                        index_scan,
                    )
                    .await?;
                    let items: Vec<(Address, u16)> = addrs.into_iter().map(|a| (a, 0u16)).collect();
                    out.extend(
                        probe_lb_pairs(client, header, factory_addr, &items, params.bin_window)
                            .await?,
                    );
                }
            }
            DiscoveryAdapterKind::MaverickV2Factory if params.pair_scope.is_none() => {
                let count_res = client
                    .multicall3_pinned(
                        header,
                        &[mc_allow(
                            factory_addr,
                            discrete_bin_ext::poolCountCall {}.abi_encode(),
                        )],
                    )
                    .await?;
                let total = count_res
                    .first()
                    .filter(|r| r.succeeded)
                    .and_then(|r| {
                        discrete_bin_ext::poolCountCall::abi_decode_returns(&r.return_data).ok()
                    })
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                let window = index_scan.window(total, params.max_per_factory);
                if !window.is_empty() {
                    let lookup_res = client
                        .multicall3_pinned(
                            header,
                            &[mc_allow(
                                factory_addr,
                                discrete_bin_ext::lookupCall {
                                    startIndex: U256::from(window.start),
                                    endIndex: U256::from(window.end),
                                }
                                .abi_encode(),
                            )],
                        )
                        .await?;
                    if let Some(res) = lookup_res.first().filter(|r| r.succeeded)
                        && let Ok(pools) =
                            discrete_bin_ext::lookupCall::abi_decode_returns(&res.return_data)
                    {
                        index_scan.next = u64::try_from(window.end).ok();
                        out.extend(
                            probe_maverick_v2_pools(
                                client,
                                header,
                                factory_addr,
                                &pools,
                                params.bin_window,
                            )
                            .await?,
                        );
                    }
                }
            }
            _ => {}
        },
        PoolKindTag::ProactivePmm => match venue.discovery_adapter {
            DiscoveryAdapterKind::DodoFactory => {
                let mut dvm_scan = FactoryIndexScan::default();
                let (dvm_logs, dsp_logs) = tokio::try_join!(
                    dvm_scan.logs(
                        client,
                        header,
                        factory_addr,
                        pmm_ext::NewDVM::SIGNATURE_HASH,
                        params,
                    ),
                    index_scan.logs(
                        client,
                        header,
                        factory_addr,
                        pmm_ext::NewDSP::SIGNATURE_HASH,
                        params,
                    ),
                )?;
                if dvm_scan.event_scan_failed {
                    index_scan.event_scan_failed = true;
                }
                if let Some(through) = dvm_scan.events_through {
                    index_scan.events_through = Some(
                        index_scan
                            .events_through
                            .map_or(through, |seen| seen.min(through)),
                    );
                }
                let mut addrs = BTreeSet::new();
                for log in dvm_logs.into_iter().chain(dsp_logs) {
                    if let Ok(ev) = pmm_ext::NewDVM::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.dvm.is_zero()
                    {
                        addrs.insert(ev.dvm);
                    } else if let Ok(ev) = pmm_ext::NewDSP::decode_raw_log(
                        log.topics().iter().copied(),
                        &log.data().data,
                    ) && !ev.dsp.is_zero()
                    {
                        addrs.insert(ev.dsp);
                    }
                }
                let list: Vec<Address> = addrs.into_iter().collect();
                out.extend(probe_dodo_pools(client, header, factory_addr, &list).await?);
            }
            DiscoveryAdapterKind::WooFiPool if !params.has_persisted_watermark => {
                let hubs = canonical_hubs_for_chain(params.chain);
                let mut pairs = Vec::new();
                for (i, a) in hubs.iter().enumerate() {
                    for b in hubs.iter().skip(i.saturating_add(1)) {
                        pairs.push((a.address, b.address));
                    }
                }
                out.extend(probe_woofi_pairs(client, header, factory_addr, &pairs).await?);
            }
            _ => {}
        },
        PoolKindTag::ShiftedCp => match venue.discovery_adapter {
            DiscoveryAdapterKind::FluidDexFactory => {
                if !params.has_persisted_watermark {
                    let len_res = client
                        .multicall3_pinned(
                            header,
                            &[mc_allow(
                                factory_addr,
                                shifted_cp_ext::totalDexesCall {}.abi_encode(),
                            )],
                        )
                        .await?;
                    let total = len_res
                        .first()
                        .filter(|r| r.succeeded)
                        .and_then(|r| {
                            shifted_cp_ext::totalDexesCall::abi_decode_returns(&r.return_data).ok()
                        })
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(0);
                    if total > 0 {
                        out.extend(
                            probe_fluid_dex_factory(
                                client,
                                header,
                                factory_addr,
                                total,
                                params.max_per_factory,
                            )
                            .await?,
                        );
                    }
                }
            }
            DiscoveryAdapterKind::KyberClassicFactory => {
                if params.pair_scope.is_none() {
                    let addrs = enumerate_indexed_factory(
                        client,
                        header,
                        factory_addr,
                        solidly_v2_abi::allPoolsLengthCall {}.abi_encode(),
                        |idx| {
                            solidly_v2_ext::allPoolsCall {
                                index: U256::from(idx),
                            }
                            .abi_encode()
                        },
                        params.max_per_factory,
                        index_scan,
                    )
                    .await?;
                    out.extend(
                        probe_shifted_cp_pools(
                            client,
                            header,
                            factory_addr,
                            ShiftedFlavor::KyberDmm,
                            venue.default_fee_ppm,
                            &addrs,
                        )
                        .await?,
                    );
                }
            }
            DiscoveryAdapterKind::SmarDexFactory => {
                if params.pair_scope.is_none() {
                    let addrs = enumerate_indexed_factory(
                        client,
                        header,
                        factory_addr,
                        univ2_ext::allPairsLengthCall {}.abi_encode(),
                        |idx| {
                            univ2_ext::allPairsCall {
                                index: U256::from(idx),
                            }
                            .abi_encode()
                        },
                        params.max_per_factory,
                        index_scan,
                    )
                    .await?;
                    out.extend(
                        probe_shifted_cp_pools(
                            client,
                            header,
                            factory_addr,
                            ShiftedFlavor::SmardexFictitious,
                            venue.default_fee_ppm,
                            &addrs,
                        )
                        .await?,
                    );
                }
            }
            DiscoveryAdapterKind::BancorV3Network => {
                if !params.has_persisted_watermark {
                    let res = client
                        .multicall3_pinned(
                            header,
                            &[mc_allow(
                                factory_addr,
                                shifted_cp_ext::liquidityPoolsCall {}.abi_encode(),
                            )],
                        )
                        .await?;
                    if let Some(first) = res.first().filter(|r| r.succeeded)
                        && let Ok(pools) = shifted_cp_ext::liquidityPoolsCall::abi_decode_returns(
                            &first.return_data,
                        )
                    {
                        let bnt = venue.aux_address.unwrap_or(Address::ZERO);
                        if !bnt.is_zero() {
                            for token in pools
                                .into_iter()
                                .filter(|&token| {
                                    !token.is_zero()
                                        && token != bnt
                                        && params.matches_pair(token, bnt)
                                })
                                .take(params.max_per_factory)
                            {
                                out.push(PersistedDiscoveredPool {
                                    discovered_block: header.block_number,
                                    factory_address: AddressBytes::from(factory_addr),
                                    fee_cap_ppm: venue
                                        .default_fee_ppm
                                        .max(DEFAULT_EXTENDED_AMM_FEE_CAP_PPM),
                                    seed: ArchivedPoolSeedPayload::ShiftedCp {
                                        address: AddressBytes::from(factory_addr),
                                        token0: AddressBytes::from(token),
                                        token1: AddressBytes::from(bnt),
                                        flavor: ShiftedFlavor::BancorV3,
                                        fee_ppm_01: venue.default_fee_ppm,
                                        fee_ppm_10: venue.default_fee_ppm,
                                        expected_codehash: None,
                                    },
                                });
                            }
                        }
                    }
                }
            }
            DiscoveryAdapterKind::CarbonController if !params.has_persisted_watermark => {
                let res = client
                    .multicall3_pinned(
                        header,
                        &[mc_allow(
                            factory_addr,
                            shifted_cp_ext::pairsCall {}.abi_encode(),
                        )],
                    )
                    .await?;
                if let Some(first) = res.first().filter(|r| r.succeeded)
                    && let Ok(pairs) =
                        shifted_cp_ext::pairsCall::abi_decode_returns(&first.return_data)
                {
                    for [t0, t1] in pairs
                        .into_iter()
                        .filter(|&[t0, t1]| {
                            !t0.is_zero()
                                && !t1.is_zero()
                                && t0 != t1
                                && params.matches_pair(t0, t1)
                        })
                        .take(params.max_per_factory)
                    {
                        out.push(PersistedDiscoveredPool {
                            discovered_block: header.block_number,
                            factory_address: AddressBytes::from(factory_addr),
                            fee_cap_ppm: venue.default_fee_ppm.max(2_000),
                            seed: ArchivedPoolSeedPayload::ShiftedCp {
                                address: AddressBytes::from(factory_addr),
                                token0: AddressBytes::from(t0),
                                token1: AddressBytes::from(t1),
                                flavor: ShiftedFlavor::CarbonAsym,
                                fee_ppm_01: venue.default_fee_ppm,
                                fee_ppm_10: venue.default_fee_ppm,
                                expected_codehash: None,
                            },
                        });
                    }
                }
            }
            _ => {}
        },
    }
    Ok(out)
}

async fn probe_manifest_erc4626_vaults(
    client: &ErpcClient,
    header: &SnapshotHeader,
    vaults: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if vaults.is_empty() {
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = vaults
        .iter()
        .map(|&v| mc_allow(v, erc4626_abi::assetCall {}.abi_encode()))
        .collect();
    let results = client.multicall3_pinned(header, &reqs).await?;
    let mut out = Vec::with_capacity(vaults.len());
    for (&vault, res) in vaults.iter().zip(results.iter()) {
        if !res.succeeded {
            continue;
        }
        if let Ok(asset) = erc4626_abi::assetCall::abi_decode_returns(res.return_data.as_ref())
            && !asset.is_zero()
        {
            out.push(PersistedDiscoveredPool {
                discovered_block: header.block_number,
                factory_address: AddressBytes::from(Address::ZERO),
                fee_cap_ppm: 500,
                seed: ArchivedPoolSeedPayload::Erc4626 {
                    vault: AddressBytes::from(vault),
                    asset: AddressBytes::from(asset),
                    share: AddressBytes::from(vault),
                    entry_fee_bps: 0,
                    exit_fee_bps: 0,
                    pause_state: VaultPauseState::Active,
                    expected_codehash: None,
                },
            });
        }
    }
    Ok(out)
}

async fn discover_manifest_direct_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    registry: &ContractRegistry,
    chain: Chain,
    tick_window: u16,
    pendle_router: Address,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let target_cid = chain.chain_id();
    let mut vaults: Vec<Address> = Vec::new();
    let mut v2_addrs: Vec<Address> = Vec::new();
    let mut v3_addrs: Vec<Address> = Vec::new();
    let mut aero_cl_addrs: Vec<Address> = Vec::new();
    let mut curve_addrs: Vec<Address> = Vec::new();
    let mut pendle_mkts: Vec<(Address, i128, u64)> = Vec::new();

    for entry in registry.iter_contracts() {
        if entry.chain_id != target_cid {
            continue;
        }
        let id = entry.id.as_str();
        // Skip implementation template contracts (only index live vaults & deployed sample pools).
        if id.contains("_impl_") {
            continue;
        }
        match entry.archetype {
            ProtocolArchetype::Erc4626Vault => vaults.push(entry.address),
            ProtocolArchetype::ConstantProductAmmPool => v2_addrs.push(entry.address),
            ProtocolArchetype::ClmmV3Pool => v3_addrs.push(entry.address),
            ProtocolArchetype::ClmmSolidlyPool => aero_cl_addrs.push(entry.address),
            ProtocolArchetype::StableSwapNgPool => curve_addrs.push(entry.address),
            ProtocolArchetype::YieldTokenizationMarket => {
                pendle_mkts.push((
                    entry.address,
                    1_000_000_000_000_000_000_i128,
                    header.block_number,
                ));
            }
            _ => {}
        }
    }

    let (vault_out, v2_out, v3_out, aero_cl_out, curve_out, pendle_out) = tokio::try_join!(
        probe_manifest_erc4626_vaults(client, header, &vaults),
        probe_univ2_pairs(client, header, Address::ZERO, &v2_addrs),
        probe_clmm_pools(
            client,
            header,
            Address::ZERO,
            PoolKindTag::UniV3,
            &v3_addrs,
            tick_window,
        ),
        probe_clmm_pools(
            client,
            header,
            Address::ZERO,
            PoolKindTag::AeroCl,
            &aero_cl_addrs,
            tick_window,
        ),
        probe_curve_ng_pools(client, header, Address::ZERO, &curve_addrs),
        probe_pendle_markets(client, header, Address::ZERO, pendle_router, &pendle_mkts),
    )?;

    let total_len = vault_out
        .len()
        .saturating_add(v2_out.len())
        .saturating_add(v3_out.len())
        .saturating_add(aero_cl_out.len())
        .saturating_add(curve_out.len())
        .saturating_add(pendle_out.len());
    let mut out = Vec::with_capacity(total_len);
    out.extend(vault_out);
    out.extend(v2_out);
    out.extend(v3_out);
    out.extend(aero_cl_out);
    out.extend(curve_out);
    out.extend(pendle_out);

    Ok(out)
}

#[cfg(test)]
mod parallel_discovery_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, address, keccak256};
    use alloy_sol_types::{SolCall, SolEvent, SolValue};
    use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
    use hpm_pool_state::PoolKindTag;
    use hpm_protocols::abi::{erc4626 as erc4626_abi, uniswap_v2 as uni_v2_abi};
    use hpm_protocols::amm_registry::DiscoveryAdapterKind;
    use hpm_registry::ContractRegistry;
    use hpm_rpc::multicall::{Result3, aggregate3Call};
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{
        ComposedDiscoveryVenue, FactoryIndexScan, FactoryScanParams, PairScope,
        discover_from_venue, discover_manifest_direct_pools, probe_curve_ng_pools,
    };
    use crate::abi_ext::{balancer_ext, curve_ng_ext, pmm_ext, univ2_ext};
    use crate::store::ArchivedPoolSeedPayload;

    #[derive(Default)]
    struct ParallelMockRpc {
        calls: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
        logs: Vec<(u64, Address, Vec<B256>, Vec<u8>)>,
        fail_log_topics: BTreeSet<B256>,
        eth_call_count: AtomicUsize,
    }

    impl ParallelMockRpc {
        fn answer(&mut self, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
            self.calls.insert((target, calldata), ret);
        }

        fn push_log(&mut self, block: u64, addr: Address, topics: Vec<B256>, data: Vec<u8>) {
            self.logs.push((block, addr, topics, data));
        }

        fn handle(&self, method: &str, params: &[Value], block_hash: B256) -> Result<Value, Value> {
            match method {
                "eth_call" => {
                    self.eth_call_count.fetch_add(1, Ordering::SeqCst);
                    let input_str = params
                        .first()
                        .and_then(|v| v.get("input").or_else(|| v.get("data")))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let input: AlloyBytes = input_str.parse().unwrap_or_default();
                    let calls = aggregate3Call::abi_decode(&input).map_or_default(|c| c.calls);
                    let res: Vec<Result3> = calls
                        .into_iter()
                        .map(|c| {
                            self.calls.get(&(c.target, c.callData.to_vec())).map_or(
                                Result3 {
                                    success: false,
                                    returnData: AlloyBytes::new(),
                                },
                                |d| Result3 {
                                    success: true,
                                    returnData: AlloyBytes::from(d.clone()),
                                },
                            )
                        })
                        .collect();
                    Ok(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                        &res
                    ))))
                }
                "eth_getLogs" => {
                    let flt = params.first().cloned().unwrap_or(Value::Null);
                    let topic0: Option<B256> = flt
                        .get("topics")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok());
                    if let Some(t0) = topic0
                        && self.fail_log_topics.contains(&t0)
                    {
                        return Err(json!({ "code": -32000, "message": "upstream backend error" }));
                    }
                    let addr_filter: Option<Address> = flt
                        .get("address")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok());
                    let matched: Vec<Value> = self
                        .logs
                        .iter()
                        .enumerate()
                        .filter(|(_, (_, addr, topics, _))| {
                            addr_filter.is_none_or(|want| *addr == want)
                                && topic0.is_none_or(|want| topics.first() == Some(&want))
                        })
                        .map(|(idx, (blk, addr, topics, data))| {
                            json!({
                                "address": format!("{addr:#x}"),
                                "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                                "data": format!("{}", AlloyBytes::from(data.clone())),
                                "blockNumber": format!("{blk:#x}"),
                                "blockHash": format!("{block_hash:#x}"),
                                "transactionHash": format!("{:#x}", B256::repeat_byte(0xAA)),
                                "transactionIndex": "0x0",
                                "logIndex": format!("{idx:#x}"),
                                "removed": false
                            })
                        })
                        .collect();
                    Ok(json!(matched))
                }
                _ => Ok(Value::Null),
            }
        }
    }

    fn dispatch_jsonrpc_item(rpc: &ParallelMockRpc, item: &Value, block_hash: B256) -> Value {
        let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = item.get("method").and_then(Value::as_str).unwrap_or("");
        let params = item
            .get("params")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        match rpc.handle(method, params, block_hash) {
            Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
            Err(err) => json!({ "jsonrpc": "2.0", "id": id, "error": err }),
        }
    }

    async fn spawn_parallel_mock(
        rpc: Arc<ParallelMockRpc>,
        chain: Chain,
        block_hash: B256,
    ) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("local_addr").port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let rpc = Arc::clone(&rpc);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        if let Some(slice) = chunk.get(..n) {
                            buf.extend_from_slice(slice);
                        }
                        if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = String::from_utf8_lossy(buf.get(..hdr_end).unwrap_or(&[]));
                            let content_len = hdr
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if buf.len() >= hdr_end.saturating_add(4).saturating_add(content_len) {
                                break;
                            }
                        }
                    }
                    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        return;
                    };
                    let body = buf.get(hdr_end.saturating_add(4)..).unwrap_or(&[]);
                    let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                    let reply = req.as_array().map_or_else(
                        || dispatch_jsonrpc_item(&rpc, &req, block_hash).to_string(),
                        |batch| {
                            let items: Vec<Value> = batch
                                .iter()
                                .map(|item| dispatch_jsonrpc_item(&rpc, item, block_hash))
                                .collect();
                            json!(items).to_string()
                        },
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            chain.chain_id().0
        ))
        .expect("mock url");
        ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(chain, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::RequireErpcChainPath,
            )
            .expect("erpc config"),
        )
        .expect("erpc client")
    }

    fn test_header(chain: Chain) -> SnapshotHeader {
        SnapshotHeader {
            chain,
            block_number: 50_000,
            block_hash: keccak256(b"parallel-discovery-test-block"),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_795_000_000,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "parallel partial-failure test spans UniV2 and DodoFactory mock RPC setup"
    )]
    #[tokio::test]
    async fn parallel_view_and_log_scans_preserve_partial_failure_semantics() {
        let chain = Chain::Base;
        let header = test_header(chain);
        let tok0 = address!("00000000000000000000000000000000000000a1");
        let tok1 = address!("00000000000000000000000000000000000000a2");
        let v2_factory = address!("0000000000000000000000000000000000000f01");
        let v2_pair = address!("0000000000000000000000000000000000000e01");
        let dodo_factory = address!("0000000000000000000000000000000000000f02");
        let dodo_dsp = address!("0000000000000000000000000000000000000d02");

        let mut rpc = ParallelMockRpc::default();
        // UniV2: view succeeds while PairCreated log scan fails -> partial-failure preserved!
        rpc.fail_log_topics
            .insert(uni_v2_abi::PairCreated::SIGNATURE_HASH);
        rpc.answer(
            v2_factory,
            univ2_ext::allPairsLengthCall {}.abi_encode(),
            U256::from(1_u64).abi_encode(),
        );
        rpc.answer(
            v2_factory,
            univ2_ext::allPairsCall { index: U256::ZERO }.abi_encode(),
            v2_pair.abi_encode(),
        );
        rpc.answer(
            v2_pair,
            univ2_ext::token0Call {}.abi_encode(),
            tok0.abi_encode(),
        );
        rpc.answer(
            v2_pair,
            univ2_ext::token1Call {}.abi_encode(),
            tok1.abi_encode(),
        );

        // DodoFactory: NewDVM fails while NewDSP succeeds -> DSP discovered & event_scan_failed=true!
        rpc.fail_log_topics.insert(pmm_ext::NewDVM::SIGNATURE_HASH);
        let dsp_ev = pmm_ext::NewDSP {
            baseToken: tok0,
            quoteToken: tok1,
            creator: Address::ZERO,
            dsp: dodo_dsp,
        };
        rpc.push_log(
            header.block_number,
            dodo_factory,
            vec![pmm_ext::NewDSP::SIGNATURE_HASH],
            dsp_ev.encode_data(),
        );
        rpc.answer(
            dodo_dsp,
            pmm_ext::_BASE_TOKEN_Call {}.abi_encode(),
            tok0.abi_encode(),
        );
        rpc.answer(
            dodo_dsp,
            pmm_ext::_QUOTE_TOKEN_Call {}.abi_encode(),
            tok1.abi_encode(),
        );

        let client = spawn_parallel_mock(Arc::new(rpc), chain, header.block_hash).await;
        let params = FactoryScanParams {
            pair_scope: None,
            chain,
            scan_from: 49_900,
            max_per_factory: 8,
            tick_window: 8,
            bin_window: 16,
            initial_log_chunk_size: 1_000,
            state_view_addr: None,
            pendle_router_addr: Address::ZERO,
            curve_meta_registry: None,
            has_persisted_watermark: false,
            allowlisted_v4_hooks: &[],
        };

        let v2_venue = ComposedDiscoveryVenue {
            protocol_id: ProtocolId::UniswapV2,
            version: ProtocolVersion::V2,
            chain,
            pool_kind: PoolKindTag::UniV2,
            wire_abi: SwapWireAbi::UniV2,
            discovery_adapter: DiscoveryAdapterKind::UniV2Factory,
            factory_or_vault: v2_factory,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers: &[],
            default_fee_ppm: 3_000,
            base_gas_units: 90_000,
            per_step_gas_units: 0,
            singleton_group: 0,
            manifest_pinned: true,
        };
        let mut v2_scan = FactoryIndexScan::default();
        let v2_out = discover_from_venue(&client, &header, &v2_venue, params, &mut v2_scan)
            .await
            .expect("UniV2 partial log failure must still succeed via view enumeration");
        assert_eq!(v2_out.len(), 1, "expected 1 view-discovered UniV2 pair");
        assert_eq!(v2_scan.next, Some(1), "view cursor must advance to 1");
        assert!(
            v2_scan.event_scan_failed,
            "event_scan_failed must propagate from parallel log scan"
        );
        assert_eq!(
            v2_scan.events_through, None,
            "failed log scan must not advance events_through"
        );

        let dodo_venue = ComposedDiscoveryVenue {
            protocol_id: ProtocolId::Dodo,
            version: ProtocolVersion::V2,
            chain,
            pool_kind: PoolKindTag::ProactivePmm,
            wire_abi: SwapWireAbi::DodoProxy,
            discovery_adapter: DiscoveryAdapterKind::DodoFactory,
            factory_or_vault: dodo_factory,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers: &[],
            default_fee_ppm: 3_000,
            base_gas_units: 120_000,
            per_step_gas_units: 0,
            singleton_group: 0,
            manifest_pinned: true,
        };
        let mut dodo_scan = FactoryIndexScan::default();
        let dodo_out = discover_from_venue(&client, &header, &dodo_venue, params, &mut dodo_scan)
            .await
            .expect("Dodo partial NewDVM failure must still discover NewDSP");
        assert_eq!(dodo_out.len(), 1, "expected 1 NewDSP pool");
        assert!(
            dodo_scan.event_scan_failed,
            "Dodo NewDVM failure must set event_scan_failed"
        );
        assert_eq!(
            dodo_scan.events_through,
            Some(header.block_number),
            "healthy NewDSP scan must record events_through"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "parallel parity test exercises CurveNG, Balancer V2/V3, and 6-family manifest direct discovery"
    )]
    #[tokio::test]
    async fn parallel_curve_ng_balancer_and_manifest_direct_preserve_exact_parity() {
        let chain = Chain::Base;
        let header = test_header(chain);
        let tok0 = address!("00000000000000000000000000000000000000b1");
        let tok1 = address!("00000000000000000000000000000000000000b2");
        let tok2 = address!("00000000000000000000000000000000000000b3");

        // 1. Curve NG parallel base_pool probing ignores base_pool of invalid rows.
        let meta_ok = address!("0000000000000000000000000000000000000c01");
        let base_ok = address!("0000000000000000000000000000000000000c02");
        let broken_pool = address!("0000000000000000000000000000000000000c03");
        let orphan_base = address!("0000000000000000000000000000000000000c04");

        let mut rpc = ParallelMockRpc::default();
        for (pool, c0, c1) in [
            (meta_ok, tok0, tok1),
            (base_ok, tok1, tok2),
            (orphan_base, tok0, tok2),
        ] {
            rpc.answer(
                pool,
                curve_ng_ext::coinsCall { i: U256::ZERO }.abi_encode(),
                c0.abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::coinsCall {
                    i: U256::from(1_u64),
                }
                .abi_encode(),
                c1.abi_encode(),
            );
        }
        rpc.answer(
            meta_ok,
            curve_ng_ext::base_poolCall {}.abi_encode(),
            base_ok.abi_encode(),
        );
        rpc.answer(
            broken_pool,
            curve_ng_ext::base_poolCall {}.abi_encode(),
            orphan_base.abi_encode(),
        );

        // 2. Balancer V2 (single batch when unscoped, early exit when pair_scope is Some) & V3 chunks.
        let bal_v2 = address!("0000000000000000000000000000000000000b20");
        let bal_v3 = address!("0000000000000000000000000000000000000b30");
        for idx in 1_u8..=5 {
            let pool = Address::repeat_byte(0x40_u8.saturating_add(idx));
            let pid = B256::repeat_byte(0x40_u8.saturating_add(idx));
            rpc.push_log(
                header.block_number,
                bal_v2,
                vec![
                    balancer_ext::PoolRegistered::SIGNATURE_HASH,
                    pid,
                    B256::left_padding_from(pool.as_slice()),
                ],
                U256::ZERO.abi_encode(),
            );
            rpc.answer(
                bal_v2,
                balancer_ext::getPoolTokensCall { poolId: pid }.abi_encode(),
                balancer_ext::getPoolTokensCall::abi_encode_returns(
                    &balancer_ext::getPoolTokensReturn {
                        tokens: vec![tok0, tok1],
                        balances: vec![U256::ZERO, U256::ZERO],
                        lastChangeBlock: U256::ZERO,
                    },
                ),
            );

            let v3_pool = Address::repeat_byte(0x50_u8.saturating_add(idx));
            rpc.push_log(
                header.block_number,
                bal_v3,
                vec![
                    balancer_ext::PoolInitialized::SIGNATURE_HASH,
                    B256::left_padding_from(v3_pool.as_slice()),
                ],
                Vec::new(),
            );
            let ti = balancer_ext::TokenInfo {
                tokenType: 0,
                rateProvider: Address::ZERO,
                paysYieldFees: false,
            };
            rpc.answer(
                bal_v3,
                balancer_ext::getPoolTokenInfoCall { pool: v3_pool }.abi_encode(),
                balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                    &balancer_ext::getPoolTokenInfoReturn {
                        tokens: vec![tok0, tok1],
                        tokenInfo: vec![ti.clone(), ti],
                        balancesRaw: vec![U256::ZERO, U256::ZERO],
                        lastBalancesLiveScaled18: vec![U256::ZERO, U256::ZERO],
                    },
                ),
            );
        }

        // 3. Manifest direct ERC-4626 vault answer on Base.
        let contracts_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&contracts_dir).expect("contracts manifest");
        let first_vault = registry
            .iter_contracts()
            .find(|c| {
                c.chain_id == chain.chain_id()
                    && !c.id.as_str().contains("_impl_")
                    && c.archetype == hpm_domain::ProtocolArchetype::Erc4626Vault
            })
            .expect("base erc4626 vault")
            .address;
        rpc.answer(
            first_vault,
            erc4626_abi::assetCall {}.abi_encode(),
            tok0.abi_encode(),
        );

        let rpc = Arc::new(rpc);
        let client = spawn_parallel_mock(Arc::clone(&rpc), chain, header.block_hash).await;

        let curve_out =
            probe_curve_ng_pools(&client, &header, Address::ZERO, &[meta_ok, broken_pool])
                .await
                .expect("curve ng probe");
        let curve_addrs: Vec<Address> = curve_out
            .iter()
            .filter_map(|r| match r.seed {
                ArchivedPoolSeedPayload::CurveNg { address, .. } => Some(address.to_address()),
                _ => None,
            })
            .collect();
        assert_eq!(
            curve_addrs,
            vec![meta_ok, base_ok],
            "invalid row's base_pool must not be probed; order must stay [meta_ok, base_ok]"
        );

        // Balancer V2 unscoped: 5 pools with max_per_factory=2 -> single multicall batch (1 eth_call)!
        let v2_venue = ComposedDiscoveryVenue {
            protocol_id: ProtocolId::BalancerV2,
            version: ProtocolVersion::V2,
            chain,
            pool_kind: PoolKindTag::Balancer,
            wire_abi: SwapWireAbi::BalancerV2Vault,
            discovery_adapter: DiscoveryAdapterKind::BalancerV2Vault,
            factory_or_vault: bal_v2,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers: &[],
            default_fee_ppm: 3_000,
            base_gas_units: 120_000,
            per_step_gas_units: 0,
            singleton_group: 0,
            manifest_pinned: true,
        };
        let unscoped = FactoryScanParams {
            pair_scope: None,
            chain,
            scan_from: 49_900,
            max_per_factory: 2,
            tick_window: 8,
            bin_window: 16,
            initial_log_chunk_size: 1_000,
            state_view_addr: None,
            pendle_router_addr: Address::ZERO,
            curve_meta_registry: None,
            has_persisted_watermark: false,
            allowlisted_v4_hooks: &[],
        };
        let calls_before = rpc.eth_call_count.load(Ordering::SeqCst);
        let v2_all = discover_from_venue(
            &client,
            &header,
            &v2_venue,
            unscoped,
            &mut FactoryIndexScan::default(),
        )
        .await
        .expect("balancer v2 unscoped");
        let calls_after = rpc.eth_call_count.load(Ordering::SeqCst);
        assert_eq!(v2_all.len(), 5, "all 5 Balancer V2 pools discovered");
        assert_eq!(
            calls_after.saturating_sub(calls_before),
            1,
            "unscoped Balancer V2 must pack all 5 pools into 1 multicall batch"
        );

        // Balancer V2 pair-scoped: stops at max_per_factory = 2!
        let pair_tokens = BTreeSet::from([tok0, tok1]);
        let scoped = FactoryScanParams {
            pair_scope: Some(PairScope {
                tokens: &pair_tokens,
            }),
            ..unscoped
        };
        let v2_scoped = discover_from_venue(
            &client,
            &header,
            &v2_venue,
            scoped,
            &mut FactoryIndexScan::default(),
        )
        .await
        .expect("balancer v2 scoped");
        assert_eq!(
            v2_scoped.len(),
            2,
            "pair-scoped Balancer V2 must stop at max_per_factory=2"
        );

        // Balancer V3 unscoped concurrent chunks via scan_venues preserve deterministic order.
        let v3_venue = ComposedDiscoveryVenue {
            discovery_adapter: DiscoveryAdapterKind::BalancerV3Vault,
            factory_or_vault: bal_v3,
            ..v2_venue
        };
        let v3_all = discover_from_venue(
            &client,
            &header,
            &v3_venue,
            unscoped,
            &mut FactoryIndexScan::default(),
        )
        .await
        .expect("balancer v3 concurrent chunks");
        let v3_addrs: Vec<Address> = v3_all
            .iter()
            .filter_map(|r| match r.seed {
                ArchivedPoolSeedPayload::Balancer { address, .. } => Some(address.to_address()),
                _ => None,
            })
            .collect();
        let expected_v3: Vec<Address> = (1_u8..=5)
            .map(|i| Address::repeat_byte(0x50_u8.saturating_add(i)))
            .collect();
        assert_eq!(
            v3_addrs, expected_v3,
            "Balancer V3 concurrent scan_venues chunks must preserve sorted order"
        );

        // Manifest direct pools 6-family try_join! resolves ERC-4626 deterministically.
        let manifest_out =
            discover_manifest_direct_pools(&client, &header, &registry, chain, 8, Address::ZERO)
                .await
                .expect("manifest direct pools");
        assert!(
            manifest_out.iter().any(|r| matches!(
                r.seed,
                ArchivedPoolSeedPayload::Erc4626 { vault, .. } if vault.to_address() == first_vault
            )),
            "manifest direct parallel discovery must include answered ERC-4626 vault"
        );
    }
}

async fn enumerate_indexed_factory<F>(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    len_calldata: Vec<u8>,
    item_calldata: F,
    max_pools: usize,
    index_scan: &mut FactoryIndexScan,
) -> Result<Vec<Address>, IndexerError>
where
    F: Fn(usize) -> Vec<u8>,
{
    let len_res = client
        .multicall3_pinned(header, &[mc_allow(factory, len_calldata)])
        .await?;
    let Some(first) = len_res.first().filter(|r| r.succeeded) else {
        return Ok(Vec::new());
    };
    let Ok(total_u256) = univ2_ext::allPairsLengthCall::abi_decode_returns(&first.return_data)
    else {
        return Ok(Vec::new());
    };
    let total =
        usize::try_from(total_u256).map_err(|_| IndexerError::Overflow("factory pool count"))?;
    let start = index_scan
        .start
        .and_then(|index| usize::try_from(index).ok())
        .unwrap_or_else(|| total.saturating_sub(max_pools))
        .min(total);
    let end = start.saturating_add(max_pools).min(total);
    if start == end {
        index_scan.next = u64::try_from(start).ok();
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = (start..end)
        .map(|i| mc_allow(factory, item_calldata(i)))
        .collect();
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(results.len());
    for (index, res) in (start..end).zip(results) {
        if let Some(address) = decode_addr_result(Some(&res)) {
            index_scan.next = u64::try_from(index + 1).ok();
            if !address.is_zero() {
                out.push(address);
            }
        } else {
            index_scan.next = u64::try_from(index).ok();
            break;
        }
    }
    Ok(out)
}

async fn probe_univ3_hub_pools_with_tiers(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    chain: Chain,
    fee_tiers: &[u32],
    max_pools: usize,
) -> Result<Vec<Address>, IndexerError> {
    let hubs = canonical_hubs_for_chain(chain);
    let mut reqs = Vec::new();
    for (i, a) in hubs.iter().enumerate() {
        for b in hubs.iter().skip(i.saturating_add(1)) {
            for &fee in fee_tiers {
                if let Ok(fee_u24) = Uint::<24, 1>::try_from(fee) {
                    reqs.push(mc_allow(
                        factory,
                        univ3_ext::getPoolCall {
                            tokenA: a.address,
                            tokenB: b.address,
                            fee: fee_u24,
                        }
                        .abi_encode(),
                    ));
                }
            }
        }
    }
    if reqs.is_empty() {
        return Ok(Vec::new());
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::new();
    for res in results {
        if out.len() >= max_pools {
            break;
        }
        if !res.succeeded {
            continue;
        }
        if let Ok(pool) = univ3_ext::getPoolCall::abi_decode_returns(res.return_data.as_ref())
            && !pool.is_zero()
        {
            out.push(pool);
        }
    }
    Ok(out)
}

async fn scan_factory_logs(
    client: &ErpcClient,
    chain: Chain,
    factory: Address,
    topic0: B256,
    from_block: u64,
    to_block: u64,
    initial_chunk_size: u64,
) -> Result<Vec<alloy_rpc_types_eth::Log>, IndexerError> {
    if from_block > to_block {
        return Ok(Vec::new());
    }
    let mut req = LogScanRequest::new(chain, from_block, to_block);
    req.initial_chunk_size = initial_chunk_size.max(1);
    req.addresses = vec![factory];
    req.topics[0] = Some(vec![topic0]);
    match client.get_logs_adaptive(&req).await {
        Ok(logs) => Ok(logs.into_iter().filter(|l| !l.removed).collect()),
        Err(err) => Err(IndexerError::Rpc(err)),
    }
}

async fn probe_univ2_pairs(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pairs: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    probe_univ2_pairs_with_fee(client, header, factory, pairs, 30).await
}

async fn probe_univ2_pairs_with_fee(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pairs: &[Address],
    fee_bps: u16,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pairs.len().saturating_mul(2));
    for &p in pairs {
        reqs.push(mc_allow(p, univ2_ext::token0Call {}.abi_encode()));
        reqs.push(mc_allow(p, univ2_ext::token1Call {}.abi_encode()));
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pairs.len());
    for (idx, &pair) in pairs.iter().enumerate() {
        let base = idx.saturating_mul(2);
        let Some(t0) = decode_addr_result(results.get(base)) else {
            continue;
        };
        let Some(t1) = decode_addr_result(results.get(base.saturating_add(1))) else {
            continue;
        };
        if t0.is_zero() || t1.is_zero() || t0 == t1 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: match venue_by_factory_indexed(header.chain, factory)
                .map(|venue| venue.protocol_id)
            {
                Some(ProtocolId::CamelotV2) => 20_000,
                Some(ProtocolId::Fraxswap) => 10_000,
                _ => bps_to_ppm(fee_bps),
            },
            seed: ArchivedPoolSeedPayload::UniV2 {
                address: AddressBytes::from(pair),
                token0: AddressBytes::from(t0),
                token1: AddressBytes::from(t1),
                fee_bps,
                gas_overhead: DEFAULT_UNIV2_GAS_OVERHEAD,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

#[expect(
    clippy::too_many_lines,
    reason = "probes token0/token1/stable/POOL_TYPE and factory.getFee in two pinned Multicall3 rounds"
)]
async fn probe_solidly_v2_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(4));
    for &p in pools {
        reqs.push(mc_allow(p, univ2_ext::token0Call {}.abi_encode()));
        reqs.push(mc_allow(p, univ2_ext::token1Call {}.abi_encode()));
        reqs.push(mc_allow(p, solidly_v2_ext::stableCall {}.abi_encode()));
        reqs.push(mc_allow(p, solidly_v2_ext::POOL_TYPECall {}.abi_encode()));
    }
    let results = client.multicall3_pinned(header, &reqs).await?;

    // Resolve live onchain Solidly factory fee via `factory.getFee(pool, stable)` when available.
    let mut candidates: Vec<(Address, Address, Address, SolidlyCurveKind)> =
        Vec::with_capacity(pools.len());
    for (idx, &pool) in pools.iter().enumerate() {
        let base = idx.saturating_mul(4);
        let Some(t0) = decode_addr_result(results.get(base)) else {
            continue;
        };
        let Some(t1) = decode_addr_result(results.get(base.saturating_add(1))) else {
            continue;
        };
        if t0.is_zero() || t1.is_zero() || t0 == t1 {
            continue;
        }
        let stable_bool = results
            .get(base.saturating_add(2))
            .filter(|r| r.succeeded)
            .and_then(|r| solidly_v2_ext::stableCall::abi_decode_returns(&r.return_data).ok());
        let pool_type_kind = results
            .get(base.saturating_add(3))
            .filter(|r| r.succeeded)
            .and_then(|r| solidly_v2_ext::POOL_TYPECall::abi_decode_returns(&r.return_data).ok())
            .and_then(|w| {
                if w == B256::right_padding_from(b"V2_STABLE") {
                    Some(SolidlyCurveKind::Stable)
                } else if w == B256::right_padding_from(b"V2_VOLATILE") {
                    Some(SolidlyCurveKind::Volatile)
                } else {
                    None
                }
            });
        let Some(curve_kind) = pool_type_kind.or_else(|| {
            stable_bool.map(|s| {
                if s {
                    SolidlyCurveKind::Stable
                } else {
                    SolidlyCurveKind::Volatile
                }
            })
        }) else {
            continue;
        };
        candidates.push((pool, t0, t1, curve_kind));
    }

    let fee_results = if !factory.is_zero() && !candidates.is_empty() {
        let fee_reqs: Vec<MulticallRequest> = candidates
            .iter()
            .map(|(pool, _, _, kind)| {
                mc_allow(
                    factory,
                    solidly_v2_ext::getFeeCall {
                        pool: *pool,
                        stable: *kind == SolidlyCurveKind::Stable,
                    }
                    .abi_encode(),
                )
            })
            .collect();
        client.multicall3_pinned(header, &fee_reqs).await?
    } else {
        Vec::new()
    };

    let mut out = Vec::with_capacity(candidates.len());
    for (idx, (pool, t0, t1, curve_kind)) in candidates.into_iter().enumerate() {
        let default_fee_ppm = if curve_kind == SolidlyCurveKind::Stable {
            500
        } else {
            3_000
        };
        let fee_ppm = fee_results
            .get(idx)
            .filter(|r| r.succeeded)
            .and_then(|r| solidly_v2_ext::getFeeCall::abi_decode_returns(&r.return_data).ok())
            .and_then(|bps| u16::try_from(bps).ok())
            .map(bps_to_ppm)
            .filter(|&f| f < PPM_DENOMINATOR)
            .unwrap_or(default_fee_ppm);
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: fee_ppm.max(DEFAULT_EXTENDED_AMM_FEE_CAP_PPM),
            seed: ArchivedPoolSeedPayload::AeroV2 {
                address: AddressBytes::from(pool),
                token0: AddressBytes::from(t0),
                token1: AddressBytes::from(t1),
                curve_kind,
                fee_ppm,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

#[expect(
    clippy::too_many_lines,
    reason = "probing native CLMM metadata and forming typed discovery records share the ABI classification"
)]
async fn probe_clmm_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    kind: PoolKindTag,
    pools: &[Address],
    tick_window: u16,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let adapter =
        venue_by_factory_indexed(header.chain, factory).map(|venue| venue.discovery_adapter);
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(4));
    for &pool in pools {
        reqs.push(mc_allow(pool, univ2_ext::token0Call {}.abi_encode()));
        reqs.push(mc_allow(pool, univ2_ext::token1Call {}.abi_encode()));
        let (fee, spacing) = match adapter {
            Some(DiscoveryAdapterKind::AlgebraFactory) => (
                algebra_ext::globalStateCall {}.abi_encode(),
                univ3_ext::tickSpacingCall {}.abi_encode(),
            ),
            Some(DiscoveryAdapterKind::KyberElasticFactory) => (
                kyber_elastic::swapFeeUnitsCall {}.abi_encode(),
                kyber_elastic::tickDistanceCall {}.abi_encode(),
            ),
            _ => (
                univ3_ext::feeCall {}.abi_encode(),
                univ3_ext::tickSpacingCall {}.abi_encode(),
            ),
        };
        reqs.push(mc_allow(pool, fee));
        reqs.push(mc_allow(pool, spacing));
    }
    let results = client
        .multicall3_pinned_concurrent(header, &reqs, DISCOVERY_MULTICALL_CONCURRENCY)
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (&pool, result) in pools.iter().zip(results.as_chunks::<4>().0.iter()) {
        let [t0, t1, fee, spacing] = result;
        let (Some(t0), Some(t1)) = (decode_addr_result(Some(t0)), decode_addr_result(Some(t1)))
        else {
            continue;
        };
        if t0.is_zero() || t1.is_zero() || t0 == t1 || !fee.succeeded || !spacing.succeeded {
            continue;
        }
        let fee_ppm = match adapter {
            Some(DiscoveryAdapterKind::AlgebraFactory) => {
                crate::hydration::native::algebra_state(&fee.return_data)
                    .ok()
                    .map(|(_, _, [first, second])| first.max(second))
            }
            Some(DiscoveryAdapterKind::KyberElasticFactory) => {
                kyber_elastic::swapFeeUnitsCall::abi_decode_returns_validate(&fee.return_data)
                    .ok()
                    .and_then(|fee| fee.to::<u32>().checked_mul(10))
            }
            _ => univ3_ext::feeCall::abi_decode_returns_validate(&fee.return_data)
                .ok()
                .map(|fee| fee.to::<u32>()),
        };
        let Some(fee_ppm) = fee_ppm.filter(|&fee| fee < PPM_DENOMINATOR) else {
            continue;
        };
        let Ok(tick_spacing) =
            univ3_ext::tickSpacingCall::abi_decode_returns_validate(&spacing.return_data)
        else {
            continue;
        };
        let tick_spacing = tick_spacing.as_i32();
        if tick_spacing <= 0 {
            continue;
        }
        let seed = match kind {
            PoolKindTag::UniV3 => ArchivedPoolSeedPayload::UniV3 {
                address: AddressBytes::from(pool),
                token0: AddressBytes::from(t0),
                token1: AddressBytes::from(t1),
                fee_ppm,
                tick_spacing,
                tick_window_words: tick_window,
                expected_codehash: None,
            },
            PoolKindTag::AeroCl => ArchivedPoolSeedPayload::AeroCl {
                address: AddressBytes::from(pool),
                token0: AddressBytes::from(t0),
                token1: AddressBytes::from(t1),
                fee_ppm,
                tick_spacing,
                tick_window_words: tick_window,
                expected_codehash: None,
            },
            _ => continue,
        };
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: if matches!(adapter, Some(DiscoveryAdapterKind::AlgebraFactory))
                || kind == PoolKindTag::AeroCl
            {
                fee_ppm.max(DEFAULT_EXTENDED_AMM_FEE_CAP_PPM)
            } else {
                fee_ppm
            },
            seed,
        });
    }
    Ok(out)
}

pub(crate) fn decode_curve_coins(data: &[u8]) -> Option<Vec<AddressBytes>> {
    // Dynamic arrays have a leading offset of 32. Legacy factories and the
    // MetaRegistry return fixed arrays whose ABI stores the entries directly.
    let mut coins = if data.get(..32) == Some(&U256::from(32u8).to_be_bytes::<32>()) {
        curve_ng_ext::get_coinsCall::abi_decode_returns_validate(data).ok()?
    } else {
        if !matches!(data.len(), 64 | 96 | 128 | 256) {
            return None;
        }
        data.as_chunks::<32>()
            .0
            .iter()
            .map(|word| Address::abi_decode_validate(word).ok())
            .collect::<Option<Vec<_>>>()?
    };
    while coins.last().is_some_and(|coin| coin.is_zero()) {
        coins.pop();
    }
    if coins.len() < 2 || coins.iter().any(|coin| coin.is_zero()) {
        return None;
    }
    let unique: BTreeSet<_> = coins.iter().copied().collect();
    (unique.len() == coins.len()).then(|| coins.into_iter().map(AddressBytes::from).collect())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurveBasePoolProbe {
    Skip,
    Discover,
}

async fn probe_curve_ng_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let (mut records, bases) =
        probe_curve_pool_rows(client, header, factory, pools, CurveBasePoolProbe::Discover).await?;
    if !bases.is_empty() {
        let (base_records, _) =
            probe_curve_pool_rows(client, header, factory, &bases, CurveBasePoolProbe::Skip)
                .await?;
        records.extend(base_records);
    }
    Ok(records)
}

#[expect(
    clippy::too_many_lines,
    reason = "fuses Curve gamma, coin enumeration, and optional base_pool lookup into one Multicall3 batch"
)]
async fn probe_curve_pool_rows(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
    base_probe: CurveBasePoolProbe,
) -> Result<(Vec<PersistedDiscoveredPool>, Vec<Address>), IndexerError> {
    const MAX_DIRECT_COINS: usize = 8;
    if pools.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let discover_bases = base_probe == CurveBasePoolProbe::Discover;
    let row_width = if factory.is_zero() {
        MAX_DIRECT_COINS * 2 + 1
    } else {
        2
    };
    let width = row_width + usize::from(discover_bases);
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(width));
    for &pool in pools {
        reqs.push(mc_allow(pool, curve_crypto_ext::gammaCall {}.abi_encode()));
        if factory.is_zero() {
            for i in 0..MAX_DIRECT_COINS {
                reqs.push(mc_allow(
                    pool,
                    curve_ng_ext::coinsCall { i: U256::from(i) }.abi_encode(),
                ));
            }
            for index in 0..8_i128 {
                reqs.push(mc_allow(
                    pool,
                    crate::abi_ext::curve_legacy::coinsCall { index }.abi_encode(),
                ));
            }
        } else {
            reqs.push(mc_allow(
                factory,
                curve_ng_ext::get_coinsCall { pool }.abi_encode(),
            ));
        }
        if discover_bases {
            if factory.is_zero() {
                reqs.push(mc_allow(pool, curve_ng_ext::base_poolCall {}.abi_encode()));
            } else {
                reqs.push(mc_allow(
                    factory,
                    curve_ng_ext::get_base_poolCall { pool }.abi_encode(),
                ));
            }
        }
    }
    let results = client
        .multicall3_pinned_concurrent(header, &reqs, DISCOVERY_MULTICALL_CONCURRENCY)
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    let mut known: BTreeSet<Address> = if discover_bases {
        pools.iter().copied().collect()
    } else {
        BTreeSet::new()
    };
    let mut bases = Vec::new();
    for (&pool, batch) in pools.iter().zip(results.chunks_exact(width)) {
        let (row_reads, base_read) = if discover_bases {
            let Some((base, prefix)) = batch.split_last() else {
                continue;
            };
            (prefix, Some(base))
        } else {
            (batch, None)
        };
        let [gamma, coin_reads @ ..] = row_reads else {
            continue;
        };
        let crypto = gamma.succeeded
            && curve_crypto_ext::gammaCall::abi_decode_returns_validate(&gamma.return_data)
                .is_ok_and(|value| !value.is_zero());
        let coins = if factory.is_zero() {
            let direct = |reads: &[MulticallResult]| {
                reads
                    .iter()
                    .map_while(|r| decode_addr_result(Some(r)))
                    .take_while(|address| !address.is_zero())
                    .map(AddressBytes::from)
                    .collect::<Vec<_>>()
            };
            let unsigned = direct(coin_reads.get(..MAX_DIRECT_COINS).unwrap_or_default());
            if unsigned.len() >= 2 {
                unsigned
            } else {
                direct(coin_reads.get(MAX_DIRECT_COINS..).unwrap_or_default())
            }
        } else {
            let Some(coins) = coin_reads
                .first()
                .filter(|r| r.succeeded)
                .and_then(|r| decode_curve_coins(&r.return_data))
            else {
                continue;
            };
            coins
        };
        if coins.len() < 2 || (crypto && coins.len() > 3) {
            continue;
        }
        let address = pool.into();
        let seed = if crypto {
            ArchivedPoolSeedPayload::CurveCrypto {
                address,
                coins,
                expected_codehash: None,
            }
        } else {
            if let Some(base) = decode_addr_result(base_read)
                && !base.is_zero()
                && known.insert(base)
            {
                bases.push(base);
            }
            ArchivedPoolSeedPayload::CurveNg {
                address,
                coins,
                expected_codehash: None,
            }
        };
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: factory.into(),
            fee_cap_ppm: DEFAULT_CURVE_FEE_CAP_PPM,
            seed,
        });
    }
    Ok((out, bases))
}

async fn probe_balancer_v3_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    vault: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = pools
        .iter()
        .map(|&pool| {
            mc_allow(
                vault,
                balancer_ext::getPoolTokenInfoCall { pool }.abi_encode(),
            )
        })
        .collect();
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    let mut buffer_candidates: BTreeSet<Address> = BTreeSet::new();

    for (&pool, res) in pools.iter().zip(results.iter()) {
        if !res.succeeded {
            continue;
        }
        let Ok(info) = balancer_ext::getPoolTokenInfoCall::abi_decode_returns(&res.return_data)
        else {
            continue;
        };
        // Balancer V3 ERC-4626 buffer auto-discovery: inspect `tokenInfo[i].tokenType == 1` (WITH_RATE)
        // or `tokenType == 2` (ERC4626) to emit companion `Erc4626` buffer edges!
        for (tok, ti) in info.tokens.iter().zip(info.tokenInfo.iter()) {
            if !tok.is_zero() && ti.tokenType >= 1 {
                buffer_candidates.insert(*tok);
            }
        }
        let tokens: Vec<AddressBytes> = info
            .tokens
            .into_iter()
            .filter(|t| !t.is_zero())
            .map(AddressBytes::from)
            .collect();
        if tokens.len() < 2 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(vault),
            fee_cap_ppm: DEFAULT_BALANCER_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::Balancer {
                address: AddressBytes::from(pool),
                vault: AddressBytes::from(vault),
                v2_pool_id: None,
                tokens,
                expected_codehash: None,
            },
        });
    }

    // Probe candidate Balancer V3 ERC-4626 buffered tokens via `asset()` and emit companion edges.
    if !buffer_candidates.is_empty() {
        let buf_list: Vec<Address> = buffer_candidates.into_iter().collect();
        let asset_reqs: Vec<MulticallRequest> = buf_list
            .iter()
            .map(|&tok| mc_allow(tok, erc4626_abi::assetCall {}.abi_encode()))
            .collect();
        let asset_outputs = client
            .multicall3_pinned_concurrent(
                header,
                &asset_reqs,
                DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
            )
            .await?;
        for (&wrapped, res) in buf_list.iter().zip(asset_outputs.iter()) {
            if res.succeeded
                && let Ok(asset) = erc4626_abi::assetCall::abi_decode_returns(&res.return_data)
                && !asset.is_zero()
                && asset != wrapped
            {
                out.push(PersistedDiscoveredPool {
                    discovered_block: header.block_number,
                    factory_address: AddressBytes::from(vault),
                    fee_cap_ppm: 500,
                    seed: ArchivedPoolSeedPayload::Erc4626 {
                        vault: AddressBytes::from(wrapped),
                        asset: AddressBytes::from(asset),
                        share: AddressBytes::from(wrapped),
                        entry_fee_bps: 0,
                        exit_fee_bps: 0,
                        pause_state: VaultPauseState::Active,
                        expected_codehash: None,
                    },
                });
            }
        }
    }

    Ok(out)
}

async fn probe_balancer_v2_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    vault: Address,
    pools: &[(Address, B256)],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = pools
        .iter()
        .map(|&(_, pool_id)| {
            mc_allow(
                vault,
                balancer_ext::getPoolTokensCall { poolId: pool_id }.abi_encode(),
            )
        })
        .collect();
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (&(pool, pool_id), res) in pools.iter().zip(results.iter()) {
        if !res.succeeded {
            continue;
        }
        let Ok(pt) = balancer_ext::getPoolTokensCall::abi_decode_returns(&res.return_data) else {
            continue;
        };
        let tokens: Vec<AddressBytes> = pt
            .tokens
            .into_iter()
            .filter(|t| !t.is_zero() && *t != pool)
            .map(AddressBytes::from)
            .collect();
        if tokens.len() < 2 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(vault),
            fee_cap_ppm: DEFAULT_BALANCER_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::Balancer {
                address: AddressBytes::from(pool),
                vault: AddressBytes::from(vault),
                v2_pool_id: Some(B256Bytes::from(pool_id)),
                tokens,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_cow_amm_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = pools
        .iter()
        .flat_map(|&pool| {
            [
                mc_allow(pool, balancer_ext::isFinalizedCall {}.abi_encode()),
                mc_allow(pool, balancer_ext::getFinalTokensCall {}.abi_encode()),
            ]
        })
        .collect();
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (&pool, result) in pools.iter().zip(results.as_chunks::<2>().0.iter()) {
        let [finalized, tokens] = result;
        if !finalized.succeeded
            || balancer_ext::isFinalizedCall::abi_decode_returns_validate(&finalized.return_data)
                != Ok(true)
            || !tokens.succeeded
        {
            continue;
        }
        let Ok(toks) =
            balancer_ext::getFinalTokensCall::abi_decode_returns_validate(&tokens.return_data)
        else {
            continue;
        };
        let tokens: Vec<AddressBytes> = toks
            .into_iter()
            .filter(|t| !t.is_zero())
            .map(AddressBytes::from)
            .collect();
        if tokens.len() < 2 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_BALANCER_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::CowBPool {
                address: AddressBytes::from(pool),
                tokens,
            },
        });
    }
    Ok(out)
}

async fn probe_gyro_v3_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    vault: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(4));
    for &pool in pools {
        reqs.push(mc_allow(
            vault,
            balancer_ext::getPoolTokenInfoCall { pool }.abi_encode(),
        ));
        reqs.push(mc_allow(
            pool,
            balancer_ext::getECLPParamsCall {}.abi_encode(),
        ));
        reqs.push(mc_allow(
            pool,
            balancer_ext::getSqrtParametersCall {}.abi_encode(),
        ));
        reqs.push(mc_allow(
            pool,
            balancer_ext::getRoot3AlphaCall {}.abi_encode(),
        ));
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (idx, &pool) in pools.iter().enumerate() {
        let base = idx.saturating_mul(4);
        let Some(token_res) = results.get(base) else {
            continue;
        };
        if !token_res.succeeded {
            continue;
        }
        let Ok(info) =
            balancer_ext::getPoolTokenInfoCall::abi_decode_returns(&token_res.return_data)
        else {
            continue;
        };
        let tokens: Vec<AddressBytes> = info
            .tokens
            .into_iter()
            .filter(|t| !t.is_zero())
            .map(AddressBytes::from)
            .collect();
        if tokens.len() < 2 {
            continue;
        }
        let is_eclp = results
            .get(base.saturating_add(1))
            .is_some_and(|r| r.succeeded && !r.return_data.is_empty());
        let is_gyro2 = results
            .get(base.saturating_add(2))
            .is_some_and(|r| r.succeeded && !r.return_data.is_empty());
        let is_gyro3 = results
            .get(base.saturating_add(3))
            .is_some_and(|r| r.succeeded && !r.return_data.is_empty());
        let flavor = if is_eclp {
            GyroFlavor::GyroE
        } else if is_gyro2 {
            GyroFlavor::Gyro2
        } else if is_gyro3 {
            GyroFlavor::Gyro3
        } else {
            // Not a Gyroscope pool (e.g. a standard Balancer V3 weighted/stable pool).
            continue;
        };
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_BALANCER_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::GyroElliptic {
                address: AddressBytes::from(pool),
                vault: AddressBytes::from(vault),
                v2_pool_id: None,
                flavor,
                tokens,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_curve_crypto_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(3));
    for &pool in pools {
        for i in 0..3u64 {
            reqs.push(mc_allow(
                pool,
                curve_ng_ext::coinsCall { i: U256::from(i) }.abi_encode(),
            ));
        }
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (idx, &pool) in pools.iter().enumerate() {
        let base = idx.saturating_mul(3);
        let mut clean = Vec::with_capacity(3);
        for off in 0..3 {
            if let Some(c) = decode_addr_result(results.get(base.saturating_add(off)))
                && !c.is_zero()
            {
                clean.push(AddressBytes::from(c));
            }
        }
        if clean.len() != 2 && clean.len() != 3 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_CURVE_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::CurveCrypto {
                address: AddressBytes::from(pool),
                coins: clean,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_convex_booster_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    booster: Address,
    curve_meta_registry: Option<Address>,
    total: usize,
    max_pools: usize,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let count = total.min(max_pools);
    if count == 0 {
        return Ok(Vec::new());
    }
    let start = total.saturating_sub(count);
    let reqs: Vec<MulticallRequest> = (start..total)
        .map(|pid| {
            mc_allow(
                booster,
                convex_ext::poolInfoCall {
                    pid: U256::from(pid),
                }
                .abi_encode(),
            )
        })
        .collect();
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;

    let mut active_entries = Vec::new();
    let mut out = Vec::new();
    for (pid, res) in (start..total).zip(results) {
        if res.succeeded
            && let Ok(pid) = u32::try_from(pid)
            && let Some((lp, receipt, false)) =
                crate::hydration::decode_convex_pool_info(&res.return_data)
            && !lp.is_zero()
            && !receipt.is_zero()
        {
            active_entries.push((pid, lp, receipt));
        }
    }
    let mut curve_for_lp = BTreeMap::new();

    // Resolve underlying Curve pools from Curve LP tokens via `MetaRegistry.get_pool_from_lp_token`.
    if let Some(meta_reg) = curve_meta_registry
        && !active_entries.is_empty()
    {
        let lp_reqs: Vec<MulticallRequest> = active_entries
            .iter()
            .map(|&(_, lp, _)| {
                mc_allow(
                    meta_reg,
                    curve_ng_ext::get_pool_from_lp_tokenCall { _token: lp }.abi_encode(),
                )
            })
            .collect();
        let lp_outputs = client
            .multicall3_pinned_concurrent(
                header,
                &lp_reqs,
                DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
            )
            .await?;
        let mut underlying_curve_pools: BTreeSet<Address> = BTreeSet::new();
        for ((_, lp, _), r) in active_entries.iter().zip(&lp_outputs) {
            if let Some(cp) = decode_addr_result(Some(r))
                && !cp.is_zero()
            {
                underlying_curve_pools.insert(cp);
                curve_for_lp.insert(*lp, cp);
            }
        }
        if !underlying_curve_pools.is_empty() {
            let list: Vec<Address> = underlying_curve_pools.into_iter().collect();
            out.extend(probe_curve_ng_pools(client, header, meta_reg, &list).await?);
        }
    }

    for (pid, lp_token, deposit_token) in active_entries {
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(booster),
            fee_cap_ppm: 500,
            seed: ArchivedPoolSeedPayload::ConvexBooster {
                booster: AddressBytes::from(booster),
                pid,
                lp_token: AddressBytes::from(lp_token),
                deposit_token: AddressBytes::from(deposit_token),
                underlying_curve_pool: AddressBytes::from(
                    curve_for_lp.get(&lp_token).copied().unwrap_or_default(),
                ),
            },
        });
    }

    Ok(out)
}

async fn probe_lb_pairs(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pairs: &[(Address, u16)],
    bin_window: u16,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pairs.len().saturating_mul(3));
    for &(pair, _) in pairs {
        reqs.push(mc_allow(
            pair,
            discrete_bin_ext::getTokenXCall {}.abi_encode(),
        ));
        reqs.push(mc_allow(
            pair,
            discrete_bin_ext::getTokenYCall {}.abi_encode(),
        ));
        reqs.push(mc_allow(
            pair,
            discrete_bin_ext::getBinStepCall {}.abi_encode(),
        ));
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pairs.len());
    for (idx, &(pair, hint_step)) in pairs.iter().enumerate() {
        let base = idx.saturating_mul(3);
        let Some(tx) = decode_addr_result(results.get(base)) else {
            continue;
        };
        let Some(ty) = decode_addr_result(results.get(base.saturating_add(1))) else {
            continue;
        };
        if tx.is_zero() || ty.is_zero() || tx == ty {
            continue;
        }
        let step = results
            .get(base.saturating_add(2))
            .filter(|r| r.succeeded)
            .and_then(|r| discrete_bin_ext::getBinStepCall::abi_decode_returns(&r.return_data).ok())
            .filter(|&s| s > 0)
            .unwrap_or_else(|| hint_step.max(1));
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::DiscreteBin {
                address: AddressBytes::from(pair),
                token0: AddressBytes::from(tx),
                token1: AddressBytes::from(ty),
                flavor: BinFlavor::LiquidityBook,
                bin_step: step,
                pool_key_id: B256Bytes::default(),
                bin_window,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_maverick_v2_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
    bin_window: u16,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(3));
    for &pool in pools {
        reqs.push(mc_allow(pool, discrete_bin_ext::tokenACall {}.abi_encode()));
        reqs.push(mc_allow(pool, discrete_bin_ext::tokenBCall {}.abi_encode()));
        reqs.push(mc_allow(
            pool,
            discrete_bin_ext::tickSpacingCall {}.abi_encode(),
        ));
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (idx, &pool) in pools.iter().enumerate() {
        let base = idx.saturating_mul(3);
        let Some(ta) = decode_addr_result(results.get(base)) else {
            continue;
        };
        let Some(tb) = decode_addr_result(results.get(base.saturating_add(1))) else {
            continue;
        };
        if ta.is_zero() || tb.is_zero() || ta == tb {
            continue;
        }
        let spacing = results
            .get(base.saturating_add(2))
            .filter(|r| r.succeeded)
            .and_then(|r| {
                discrete_bin_ext::tickSpacingCall::abi_decode_returns(&r.return_data).ok()
            })
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&s| s > 0)
            .unwrap_or(10);
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::DiscreteBin {
                address: AddressBytes::from(pool),
                token0: AddressBytes::from(ta),
                token1: AddressBytes::from(tb),
                flavor: BinFlavor::MaverickV1V2,
                bin_step: spacing,
                pool_key_id: B256Bytes::default(),
                bin_window,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_dodo_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(2));
    for &pool in pools {
        reqs.push(mc_allow(pool, pmm_ext::_BASE_TOKEN_Call {}.abi_encode()));
        reqs.push(mc_allow(pool, pmm_ext::_QUOTE_TOKEN_Call {}.abi_encode()));
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    for (idx, &pool) in pools.iter().enumerate() {
        let base = idx.saturating_mul(2);
        let Some(t0) = decode_addr_result(results.get(base)) else {
            continue;
        };
        let Some(t1) = decode_addr_result(results.get(base.saturating_add(1))) else {
            continue;
        };
        if t0.is_zero() || t1.is_zero() || t0 == t1 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::ProactivePmm {
                address: AddressBytes::from(pool),
                token0: AddressBytes::from(t0),
                token1: AddressBytes::from(t1),
                flavor: PmmFlavor::Dodo,
                oracle: AddressBytes::from(Address::ZERO),
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_woofi_pairs(
    client: &ErpcClient,
    header: &SnapshotHeader,
    woo_pool: Address,
    pair_list: &[(Address, Address)],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let meta_res = client
        .multicall3_pinned(
            header,
            &[
                mc_allow(woo_pool, pmm_ext::quoteTokenCall {}.abi_encode()),
                mc_allow(woo_pool, pmm_ext::wooracleCall {}.abi_encode()),
            ],
        )
        .await?;
    let Some(quote) = decode_addr_result(meta_res.first()).filter(|a| !a.is_zero()) else {
        return Ok(Vec::new());
    };
    let oracle = decode_addr_result(meta_res.get(1)).unwrap_or(Address::ZERO);

    let bases: BTreeSet<Address> = pair_list
        .iter()
        .flat_map(|&pair| <[Address; 2]>::from(pair))
        .filter(|token| !token.is_zero() && *token != quote)
        .collect();
    if bases.is_empty() {
        return Ok(Vec::new());
    }
    let base_list: Vec<Address> = bases.into_iter().collect();
    let reqs: Vec<MulticallRequest> = base_list
        .iter()
        .map(|&base| {
            mc_allow(
                woo_pool,
                pmm_ext::tokenInfosCall { token: base }.abi_encode(),
            )
        })
        .collect();
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::new();
    let mut supported = BTreeSet::new();
    for (&base, res) in base_list.iter().zip(results.iter()) {
        if res.succeeded
            && let Ok(ti) = pmm_ext::tokenInfosCall::abi_decode_returns(&res.return_data)
            && !ti.reserve.is_zero()
        {
            supported.insert(base);
            out.push(PersistedDiscoveredPool {
                discovered_block: header.block_number,
                factory_address: AddressBytes::from(woo_pool),
                fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
                seed: ArchivedPoolSeedPayload::ProactivePmm {
                    address: AddressBytes::from(woo_pool),
                    token0: AddressBytes::from(base),
                    token1: AddressBytes::from(quote),
                    flavor: PmmFlavor::WooFiSpmm,
                    oracle: AddressBytes::from(oracle),
                    expected_codehash: None,
                },
            });
        }
    }
    for &(base, second_base) in pair_list {
        if supported.contains(&base) && supported.contains(&second_base) {
            out.push(PersistedDiscoveredPool {
                discovered_block: header.block_number,
                factory_address: AddressBytes::from(woo_pool),
                fee_cap_ppm: DEFAULT_EXTENDED_AMM_FEE_CAP_PPM,
                seed: ArchivedPoolSeedPayload::WooFi {
                    address: AddressBytes::from(woo_pool),
                    base: AddressBytes::from(base),
                    quote: AddressBytes::from(quote),
                    second_base: Some(AddressBytes::from(second_base)),
                    oracle: AddressBytes::from(oracle),
                },
            });
        }
    }
    Ok(out)
}

async fn probe_fluid_dex_factory(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    total: usize,
    max_pools: usize,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let count = total.min(max_pools);
    if count == 0 {
        return Ok(Vec::new());
    }
    // Fluid DEX indices are 1-based (`1..=total`); paginate newest-first tail window.
    let start = total.saturating_sub(count).saturating_add(1);
    let addr_reqs: Vec<MulticallRequest> = (start..=total)
        .map(|id| {
            mc_allow(
                factory,
                shifted_cp_ext::getDexAddressCall {
                    dexId: U256::from(id),
                }
                .abi_encode(),
            )
        })
        .collect();
    let addr_outputs = client
        .multicall3_pinned_concurrent(
            header,
            &addr_reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let dex_addrs: Vec<Address> = addr_outputs
        .iter()
        .filter_map(|r| decode_addr_result(Some(r)))
        .filter(|a| !a.is_zero())
        .collect();
    if dex_addrs.is_empty() {
        return Ok(Vec::new());
    }
    let resolver = crate::hydration::FLUID_DEX_RESERVES_RESOLVER;
    let meta_reqs: Vec<MulticallRequest> = dex_addrs
        .iter()
        .flat_map(|&pool| {
            [
                mc_allow(
                    resolver,
                    shifted_cp_ext::getPoolTokensCall { pool }.abi_encode(),
                ),
                mc_allow(
                    resolver,
                    shifted_cp_ext::getPoolFeeCall { pool }.abi_encode(),
                ),
            ]
        })
        .collect();
    let meta_outputs = client
        .multicall3_pinned_concurrent(
            header,
            &meta_reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::new();
    for (&dex, [tokens, fee]) in dex_addrs.iter().zip(meta_outputs.as_chunks::<2>().0) {
        if !tokens.succeeded || !fee.succeeded {
            continue;
        }
        let Ok(currencies) =
            shifted_cp_ext::getPoolTokensCall::abi_decode_returns(&tokens.return_data)
        else {
            continue;
        };
        let token0 = crate::hydration::fluid_token(currencies.token0);
        let token1 = crate::hydration::fluid_token(currencies.token1);
        if token0 == token1 {
            continue;
        }
        let Some(fee_ppm) = shifted_cp_ext::getPoolFeeCall::abi_decode_returns(&fee.return_data)
            .ok()
            .and_then(|fee| u32::try_from(fee).ok())
            .filter(|fee| *fee < PPM_DENOMINATOR)
        else {
            continue;
        };
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: fee_ppm.max(1_000),
            seed: ArchivedPoolSeedPayload::ShiftedCp {
                address: AddressBytes::from(dex),
                token0: AddressBytes::from(token0),
                token1: AddressBytes::from(token1),
                flavor: ShiftedFlavor::FluidDex,
                fee_ppm_01: fee_ppm,
                fee_ppm_10: fee_ppm,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_shifted_cp_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    flavor: ShiftedFlavor,
    default_fee_ppm: u32,
    pools: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pools.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(2));
    for &p in pools {
        reqs.push(mc_allow(p, univ2_ext::token0Call {}.abi_encode()));
        reqs.push(mc_allow(p, univ2_ext::token1Call {}.abi_encode()));
    }
    let results = client
        .multicall3_pinned_concurrent(
            header,
            &reqs,
            DISCOVERY_MULTICALL_CONCURRENCY.min(MAX_MULTICALL_CONCURRENCY),
        )
        .await?;
    let mut out = Vec::with_capacity(pools.len());
    let fee_ppm = if default_fee_ppm == 0 {
        3_000
    } else {
        default_fee_ppm
    };
    for (idx, &pool) in pools.iter().enumerate() {
        let base = idx.saturating_mul(2);
        let Some(t0) = decode_addr_result(results.get(base)) else {
            continue;
        };
        let Some(t1) = decode_addr_result(results.get(base.saturating_add(1))) else {
            continue;
        };
        if t0.is_zero() || t1.is_zero() || t0 == t1 {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: fee_ppm.max(DEFAULT_EXTENDED_AMM_FEE_CAP_PPM),
            seed: ArchivedPoolSeedPayload::ShiftedCp {
                address: AddressBytes::from(pool),
                token0: AddressBytes::from(t0),
                token1: AddressBytes::from(t1),
                flavor,
                fee_ppm_01: fee_ppm,
                fee_ppm_10: fee_ppm,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

async fn probe_pendle_markets(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    router: Address,
    markets: &[(Address, i128, u64)],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if markets.is_empty() {
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = markets
        .iter()
        .map(|(mkt, _, _)| mc_allow(*mkt, pendle_abi::readTokensCall {}.abi_encode()))
        .collect();
    let results = client.multicall3_pinned(header, &reqs).await?;
    let mut out = Vec::with_capacity(markets.len());
    for (&(market, initial_anchor, discovered_block), res) in markets.iter().zip(results.iter()) {
        if !res.succeeded {
            continue;
        }
        let Ok(toks) = pendle_abi::readTokensCall::abi_decode_returns(&res.return_data) else {
            continue;
        };
        if toks.sy.is_zero() || toks.pt.is_zero() {
            continue;
        }
        out.push(PersistedDiscoveredPool {
            discovered_block,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: DEFAULT_PENDLE_FEE_CAP_PPM,
            seed: ArchivedPoolSeedPayload::Pendle {
                market: AddressBytes::from(market),
                sy: AddressBytes::from(toks.sy),
                pt: AddressBytes::from(toks.pt),
                router: AddressBytes::from(router),
                initial_anchor,
                expected_codehash: None,
            },
        });
    }
    Ok(out)
}

pub(crate) async fn resolve_discovered_tokens(
    client: &ErpcClient,
    header: &SnapshotHeader,
    chain: Chain,
    token_addrs: &BTreeSet<Address>,
    store: Option<&IndexerStore>,
    cache_policy: TokenCachePolicy,
) -> Result<Vec<TokenSeed>, IndexerError> {
    let hubs = canonical_hubs_for_chain(chain);
    let mut cached: BTreeMap<Address, PersistedDiscoveredToken> = BTreeMap::new();
    if cache_policy == TokenCachePolicy::ReuseCached
        && let Some(st) = store
    {
        for rec in st.load_discovered_tokens_by_addresses(chain, token_addrs)? {
            cached.insert(rec.address.to_address(), rec);
        }
    }

    let mut uncached: Vec<Address> = Vec::new();
    for &addr in token_addrs {
        if addr.is_zero() || cached.contains_key(&addr) {
            continue;
        }
        uncached.push(addr);
    }

    let mut newly_resolved: Vec<PersistedDiscoveredToken> = Vec::new();
    if !uncached.is_empty() {
        let reqs: Vec<MulticallRequest> = uncached
            .iter()
            .map(|&t| mc_allow(t, erc20_ext::decimalsCall {}.abi_encode()))
            .collect();
        let results = client.multicall3_pinned(header, &reqs).await?;
        for (&addr, res) in uncached.iter().zip(results.iter()) {
            let hub = hubs.iter().find(|h| h.address == addr);
            let onchain_decimals = res
                .succeeded
                .then(|| erc20_ext::decimalsCall::abi_decode_returns(&res.return_data).ok())
                .flatten();
            // Fail closed: skip non-ERC20 addresses that neither respond to `decimals()` nor are
            // canonical verified hub tokens!
            let Some(decimals) = onchain_decimals.or_else(|| hub.map(|h| h.decimals)) else {
                continue;
            };
            let seed = TokenSeed {
                address: addr,
                decimals,
                flags: hub.map_or(TokenFlags::NONE, |h| h.flags),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: hub.map_or(0, |h| h.price_hint_e18),
                hub_class: if hub.is_some() {
                    HubTokenClass::Hub
                } else {
                    HubTokenClass::Standard
                },
            };
            let persisted = PersistedDiscoveredToken::from_token_seed(&seed, header.block_number);
            cached.insert(addr, persisted);
            newly_resolved.push(persisted);
        }
    }

    if let Some(st) = store
        && !newly_resolved.is_empty()
    {
        st.upsert_discovered_tokens(chain, &newly_resolved)?;
    }

    let mut out = Vec::with_capacity(token_addrs.len());
    for &addr in token_addrs {
        if addr.is_zero() {
            out.push(TokenSeed {
                address: Address::ZERO,
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: ETH_PRICE_HINT,
                hub_class: HubTokenClass::Hub,
            });
            continue;
        }
        if let Some(rec) = cached.get(&addr).copied() {
            out.push(rec.into_token_seed());
        }
    }
    Ok(out)
}

pub(crate) fn collect_seed_tokens(seed: &PoolSeed, out: &mut BTreeSet<Address>) {
    match seed {
        PoolSeed::ConvexBooster {
            lp_token,
            deposit_token,
            ..
        } => out.extend([*lp_token, *deposit_token]),
        PoolSeed::WooFi {
            base,
            quote,
            second_base,
            ..
        } => out.extend(
            [Some(*base), Some(*quote), *second_base]
                .into_iter()
                .flatten(),
        ),
        PoolSeed::Ambient { base, quote, .. } => out.extend([*base, *quote]),
        PoolSeed::Ekubo { token0, token1, .. } => out.extend([*token0, *token1]),
        PoolSeed::PancakeInfinityCl { key } | PoolSeed::PancakeInfinityBin { key, .. } => {
            out.extend([key.currency0.to_address(), key.currency1.to_address()]);
        }
        PoolSeed::UniV2 { token0, token1, .. }
        | PoolSeed::AeroV2 { token0, token1, .. }
        | PoolSeed::UniV3 { token0, token1, .. }
        | PoolSeed::AeroCl { token0, token1, .. }
        | PoolSeed::DiscreteBin { token0, token1, .. }
        | PoolSeed::ProactivePmm { token0, token1, .. }
        | PoolSeed::ShiftedCp { token0, token1, .. } => {
            out.insert(*token0);
            out.insert(*token1);
        }
        PoolSeed::UniV4 { pool_key, .. } => {
            out.insert(pool_key.currency0.to_address());
            out.insert(pool_key.currency1.to_address());
        }
        PoolSeed::CurveNg { coins, .. } | PoolSeed::CurveCrypto { coins, .. } => {
            out.extend(coins.iter().copied());
        }
        PoolSeed::Balancer { tokens, .. }
        | PoolSeed::CowBPool { tokens, .. }
        | PoolSeed::GyroElliptic { tokens, .. } => {
            out.extend(tokens.iter().copied());
        }
        PoolSeed::Pendle { sy, pt, .. } => {
            out.insert(*sy);
            out.insert(*pt);
        }
        PoolSeed::Erc4626 { asset, share, .. } => {
            out.insert(*asset);
            out.insert(*share);
        }
    }
}

const fn ensure_clmm_tick_window(seed: &mut ArchivedPoolSeedPayload, tick_window: u16) {
    match seed {
        ArchivedPoolSeedPayload::UniV3 {
            tick_window_words, ..
        }
        | ArchivedPoolSeedPayload::AeroCl {
            tick_window_words, ..
        }
        | ArchivedPoolSeedPayload::UniV4 {
            tick_window_words, ..
        } if *tick_window_words < tick_window => {
            *tick_window_words = tick_window;
        }
        _ => {}
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "closed 9-family borrowed PoolSeed reconstruction without cloning"
)]
pub(crate) fn reconstruct_seed_ref(payload: &ArchivedPoolSeedPayload) -> PoolSeed {
    match payload {
        ArchivedPoolSeedPayload::ConvexBooster {
            booster,
            pid,
            lp_token,
            deposit_token,
            underlying_curve_pool,
        } => PoolSeed::ConvexBooster {
            booster: booster.to_address(),
            pid: *pid,
            lp_token: lp_token.to_address(),
            deposit_token: deposit_token.to_address(),
            underlying_curve_pool: underlying_curve_pool.to_address(),
        },
        ArchivedPoolSeedPayload::WooFi {
            address,
            base,
            quote,
            second_base,
            oracle,
        } => PoolSeed::WooFi {
            address: address.to_address(),
            base: base.to_address(),
            quote: quote.to_address(),
            second_base: second_base.map(AddressBytes::to_address),
            oracle: oracle.to_address(),
        },
        ArchivedPoolSeedPayload::Ambient {
            dex,
            query,
            base,
            quote,
            pool_idx,
        } => PoolSeed::Ambient {
            dex: dex.to_address(),
            query: query.to_address(),
            base: base.to_address(),
            quote: quote.to_address(),
            pool_idx: *pool_idx,
        },
        ArchivedPoolSeedPayload::Ekubo {
            core,
            token0,
            token1,
            fee,
            tick_spacing,
            extension,
        } => PoolSeed::Ekubo {
            core: core.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            fee: *fee,
            tick_spacing: *tick_spacing,
            extension: extension.to_address(),
        },
        ArchivedPoolSeedPayload::PancakeInfinityCl { key } => {
            PoolSeed::PancakeInfinityCl { key: *key }
        }
        ArchivedPoolSeedPayload::PancakeInfinityBin { key, bin_window } => {
            PoolSeed::PancakeInfinityBin {
                key: *key,
                bin_window: *bin_window,
            }
        }
        ArchivedPoolSeedPayload::UniV2 {
            address,
            token0,
            token1,
            fee_bps,
            gas_overhead,
            expected_codehash,
        } => PoolSeed::UniV2 {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            fee_bps: *fee_bps,
            gas_overhead: *gas_overhead,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::AeroV2 {
            address,
            token0,
            token1,
            curve_kind,
            fee_ppm,
            expected_codehash,
        } => PoolSeed::AeroV2 {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            curve_kind: *curve_kind,
            fee_ppm: *fee_ppm,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::UniV3 {
            address,
            token0,
            token1,
            fee_ppm,
            tick_spacing,
            tick_window_words,
            expected_codehash,
        } => PoolSeed::UniV3 {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            fee_ppm: *fee_ppm,
            tick_spacing: *tick_spacing,
            tick_window_words: *tick_window_words,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::AeroCl {
            address,
            token0,
            token1,
            fee_ppm,
            tick_spacing,
            tick_window_words,
            expected_codehash,
        } => PoolSeed::AeroCl {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            fee_ppm: *fee_ppm,
            tick_spacing: *tick_spacing,
            tick_window_words: *tick_window_words,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::UniV4 {
            state_view,
            pool_manager,
            pool_key,
            hook_policy,
            tick_window_words,
            expected_codehash,
        } => PoolSeed::UniV4 {
            state_view: state_view.to_address(),
            pool_manager: pool_manager.to_address(),
            pool_key: *pool_key,
            hook_policy: *hook_policy,
            tick_window_words: *tick_window_words,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::CurveNg {
            address,
            coins,
            expected_codehash,
        } => PoolSeed::CurveNg {
            address: address.to_address(),
            coins: coins
                .iter()
                .copied()
                .map(AddressBytes::to_address)
                .collect(),
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::CowBPool { address, tokens } => PoolSeed::CowBPool {
            address: address.to_address(),
            tokens: tokens.iter().map(|token| token.to_address()).collect(),
        },
        ArchivedPoolSeedPayload::Balancer {
            address,
            vault,
            v2_pool_id: None,
            tokens,
            ..
        } if address == vault => PoolSeed::CowBPool {
            address: address.to_address(),
            tokens: tokens
                .iter()
                .copied()
                .map(AddressBytes::to_address)
                .collect(),
        },
        ArchivedPoolSeedPayload::Balancer {
            address,
            vault,
            v2_pool_id,
            tokens,
            expected_codehash,
        } => PoolSeed::Balancer {
            address: address.to_address(),
            vault_binding: v2_pool_id.map_or_else(
                || BalancerVaultBinding::V3 {
                    vault: vault.to_address(),
                },
                |pid| BalancerVaultBinding::V2 {
                    vault: vault.to_address(),
                    pool_id: pid.to_b256(),
                },
            ),
            tokens: tokens
                .iter()
                .copied()
                .map(AddressBytes::to_address)
                .collect(),
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::Pendle {
            market,
            sy,
            pt,
            router,
            initial_anchor,
            expected_codehash,
        } => PoolSeed::Pendle {
            market: market.to_address(),
            sy: sy.to_address(),
            pt: pt.to_address(),
            router: router.to_address(),
            initial_anchor: *initial_anchor,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::Erc4626 {
            vault,
            asset,
            share,
            entry_fee_bps,
            exit_fee_bps,
            pause_state,
            expected_codehash,
        } => PoolSeed::Erc4626 {
            vault: vault.to_address(),
            asset: asset.to_address(),
            share: share.to_address(),
            entry_fee_bps: *entry_fee_bps,
            exit_fee_bps: *exit_fee_bps,
            pause_state: *pause_state,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::CurveCrypto {
            address,
            coins,
            expected_codehash,
        } => PoolSeed::CurveCrypto {
            address: address.to_address(),
            coins: coins
                .iter()
                .copied()
                .map(AddressBytes::to_address)
                .collect(),
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::GyroElliptic {
            address,
            vault,
            v2_pool_id,
            flavor,
            tokens,
            expected_codehash,
        } => PoolSeed::GyroElliptic {
            address: address.to_address(),
            vault_binding: v2_pool_id.map_or_else(
                || BalancerVaultBinding::V3 {
                    vault: vault.to_address(),
                },
                |pid| BalancerVaultBinding::V2 {
                    vault: vault.to_address(),
                    pool_id: pid.to_b256(),
                },
            ),
            flavor: *flavor,
            tokens: tokens
                .iter()
                .copied()
                .map(AddressBytes::to_address)
                .collect(),
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::DiscreteBin {
            address,
            token0,
            token1,
            flavor,
            bin_step,
            pool_key_id,
            bin_window,
            expected_codehash,
        } => PoolSeed::DiscreteBin {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            flavor: *flavor,
            bin_step: *bin_step,
            pool_key_id: pool_key_id.to_b256(),
            bin_window: *bin_window,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::ProactivePmm {
            address,
            token0,
            token1,
            flavor,
            oracle,
            expected_codehash,
        } => PoolSeed::ProactivePmm {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            flavor: *flavor,
            oracle: oracle.to_address(),
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
        ArchivedPoolSeedPayload::ShiftedCp {
            address,
            token0,
            token1,
            flavor,
            fee_ppm_01,
            fee_ppm_10,
            expected_codehash,
        } => PoolSeed::ShiftedCp {
            address: address.to_address(),
            token0: token0.to_address(),
            token1: token1.to_address(),
            flavor: *flavor,
            fee_ppm_01: *fee_ppm_01,
            fee_ppm_10: *fee_ppm_10,
            expected_codehash: expected_codehash.map(B256Bytes::to_b256),
        },
    }
}

/// Probes live factory pool-creation events observed during incremental `DeltaSyncEngine` sync
/// into hydrated-ready [`PersistedDiscoveredPool`] seeds pinned strictly to `header.block_hash`.
///
/// Reuses the exact pinned `Multicall3` metadata probes as [`discover_chain_pools`] so newly
/// deployed pools across all factory-created families can be hydrated immediately into the active
/// `PoolSnapshot` without advancing discovery watermarks past unhydrated creations.
fn cached_seed_admitted(seed: &ArchivedPoolSeedPayload, allowlist: &[Address]) -> bool {
    match seed {
        ArchivedPoolSeedPayload::UniV4 {
            pool_key,
            hook_policy,
            ..
        } => v4_admission(pool_key.hooks.to_address(), pool_key.fee, allowlist)
            .is_some_and(|(policy, _)| policy == *hook_policy),
        ArchivedPoolSeedPayload::PancakeInfinityCl { key } => admit_infinity_key(
            key.currency0.to_address(),
            key.currency1.to_address(),
            key.hooks.to_address(),
            key.fee,
            key.parameters.to_b256(),
            true,
        ),
        ArchivedPoolSeedPayload::PancakeInfinityBin { key, .. } => admit_infinity_key(
            key.currency0.to_address(),
            key.currency1.to_address(),
            key.hooks.to_address(),
            key.fee,
            key.parameters.to_b256(),
            false,
        ),
        _ => true,
    }
}

fn v4_admission(hooks: Address, fee: u32, allowlist: &[Address]) -> Option<(HookPolicy, u32)> {
    let dynamic = fee == UNIV4_DYNAMIC_FEE_FLAG;
    if !dynamic && fee >= PPM_DENOMINATOR {
        return None;
    }
    if hooks.is_zero() {
        return (!dynamic).then_some((HookPolicy::Hookless, fee));
    }
    if !allowlist.contains(&hooks) {
        return None;
    }
    let hash = keccak256(hooks.as_slice());
    let [a, b, c, d, ..] = hash.0;
    let id = u32::from_be_bytes([a, b, c, d]);
    let cap = if dynamic {
        DEFAULT_UNIV4_DYNAMIC_FEE_CAP_PPM
    } else {
        fee
    };
    Some((HookPolicy::AllowlistedDeterministic(id), cap))
}

/// Bounded concurrency for parallel multi-family factory creation probes in
/// [`probe_factory_creations_to_seeds`]. Matches [`scan_venues`].
const FACTORY_CREATION_PROBE_CONCURRENCY: usize = 12;

enum FactoryCreationProbe {
    UniV2 {
        factory: Address,
        pairs: Vec<Address>,
        fee_bps: u16,
    },
    AeroV2 {
        factory: Address,
        pools: Vec<Address>,
    },
    UniV3 {
        factory: Address,
        pools: Vec<Address>,
    },
    AeroCl {
        factory: Address,
        pools: Vec<Address>,
    },
    CurveNg {
        factory: Address,
        events_in_block: usize,
    },
    CowAmm {
        factory: Address,
        pools: Vec<Address>,
    },
    BalancerV2 {
        vault: Address,
        pools: Vec<(Address, B256)>,
    },
    BalancerV3 {
        vault: Address,
        pools: Vec<Address>,
    },
    Pendle {
        factory: Address,
        markets: Vec<(Address, i128, u64)>,
    },
}

impl FactoryCreationProbe {
    /// Estimated serial RPC round-trip depth used to schedule critical-path probes first
    /// (Longest Processing Time First) without altering canonical output order.
    const fn estimated_rpc_rounds(&self) -> u8 {
        match self {
            Self::CurveNg { .. } => 4,
            Self::AeroV2 { .. } | Self::BalancerV3 { .. } => 2,
            Self::UniV2 { .. }
            | Self::UniV3 { .. }
            | Self::AeroCl { .. }
            | Self::CowAmm { .. }
            | Self::BalancerV2 { .. }
            | Self::Pendle { .. } => 1,
        }
    }
}

async fn execute_factory_creation_probe(
    client: &ErpcClient,
    header: &SnapshotHeader,
    pendle_router_addr: Address,
    effective_window: u16,
    probe: FactoryCreationProbe,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    match probe {
        FactoryCreationProbe::UniV2 {
            factory,
            pairs,
            fee_bps,
        } => probe_univ2_pairs_with_fee(client, header, factory, &pairs, fee_bps).await,
        FactoryCreationProbe::AeroV2 { factory, pools } => {
            probe_solidly_v2_pools(client, header, factory, &pools).await
        }
        FactoryCreationProbe::UniV3 { factory, pools } => {
            probe_clmm_pools(
                client,
                header,
                factory,
                PoolKindTag::UniV3,
                &pools,
                effective_window,
            )
            .await
        }
        FactoryCreationProbe::AeroCl { factory, pools } => {
            probe_clmm_pools(
                client,
                header,
                factory,
                PoolKindTag::AeroCl,
                &pools,
                effective_window,
            )
            .await
        }
        FactoryCreationProbe::CurveNg {
            factory,
            events_in_block,
        } => {
            // CurveNG deploy events omit the new pool address; read strictly the last
            // `events_in_block` tail entries (`pool_count - events_in_block .. pool_count`) pinned at
            // `header.block_hash` — ONLY the current block's creation slots, so an older previously-
            // unindexed pool can NEVER be counted toward this block's creation quota!
            let count_res = client
                .multicall3_pinned(
                    header,
                    &[mc_allow(
                        factory,
                        curve_ng_ext::pool_countCall {}.abi_encode(),
                    )],
                )
                .await?;
            let total = count_res
                .first()
                .filter(|r| r.succeeded)
                .and_then(|r| curve_ng_ext::pool_countCall::abi_decode_returns(&r.return_data).ok())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            if total > 0 && events_in_block > 0 {
                let start = total.saturating_sub(events_in_block);
                let reqs: Vec<MulticallRequest> = (start..total)
                    .map(|idx| {
                        mc_allow(
                            factory,
                            curve_ng_ext::pool_listCall {
                                index: U256::from(idx),
                            }
                            .abi_encode(),
                        )
                    })
                    .collect();
                let list_res = client.multicall3_pinned(header, &reqs).await?;
                let curve_pools: Vec<Address> = list_res
                    .iter()
                    .filter_map(|r| decode_addr_result(Some(r)))
                    .filter(|a| !a.is_zero())
                    .collect();
                probe_curve_ng_pools(client, header, factory, &curve_pools).await
            } else {
                Ok(Vec::new())
            }
        }
        FactoryCreationProbe::CowAmm { factory, pools } => {
            probe_cow_amm_pools(client, header, factory, &pools).await
        }
        FactoryCreationProbe::BalancerV2 { vault, pools } => {
            probe_balancer_v2_pools(client, header, vault, &pools).await
        }
        FactoryCreationProbe::BalancerV3 { vault, pools } => {
            probe_balancer_v3_pools(client, header, vault, &pools).await
        }
        FactoryCreationProbe::Pendle { factory, markets } => {
            probe_pendle_markets(client, header, factory, pendle_router_addr, &markets).await
        }
    }
}

async fn run_ordered_factory_probes<F, T>(
    concurrency: usize,
    scheduled: impl IntoIterator<Item = (usize, F)>,
) -> Result<Vec<T>, IndexerError>
where
    F: Future<Output = Result<T, IndexerError>>,
{
    let limit = concurrency.max(1);
    let mut queued = scheduled.into_iter();
    let mut running: Vec<(usize, std::pin::Pin<Box<F>>)> = queued
        .by_ref()
        .take(limit)
        .map(|(output_order, fut)| (output_order, Box::pin(fut)))
        .collect();
    let mut completed: Vec<(usize, T)> = Vec::with_capacity(running.len());

    while !running.is_empty() {
        let (position, result) = std::future::poll_fn(|cx| {
            for (position, (_, fut)) in running.iter_mut().enumerate() {
                if let std::task::Poll::Ready(result) = fut.as_mut().poll(cx) {
                    return std::task::Poll::Ready((position, result));
                }
            }
            std::task::Poll::Pending
        })
        .await;
        let (output_order, _) = running.swap_remove(position);
        completed.push((output_order, result?));
        if let Some((next_order, next_fut)) = queued.next() {
            running.push((next_order, Box::pin(next_fut)));
        }
    }

    completed.sort_unstable_by_key(|(output_order, _)| *output_order);
    Ok(completed.into_iter().map(|(_, batch)| batch).collect())
}

#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "collects typed creation logs into venue-specific pinned probes"
)]
pub(crate) async fn probe_factory_creations_to_seeds(
    client: &ErpcClient,
    header: &SnapshotHeader,
    creations: &[PersistedFactoryCreation],
    state_view_addr: Option<Address>,
    pendle_router_addr: Address,
    tick_window: u16,
    venues: &[ComposedDiscoveryVenue],
    allowlisted_v4_hooks: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let mut univ2_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut aerov2_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut univ3_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut aerocl_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut cow_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut bal_v2_by_vault: BTreeMap<Address, Vec<(Address, B256)>> = BTreeMap::new();
    let mut bal_v3_by_vault: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut pendle_by_factory: BTreeMap<Address, Vec<(Address, i128, u64)>> = BTreeMap::new();
    let mut curve_factory_event_counts: BTreeMap<Address, usize> = BTreeMap::new();
    let mut out: Vec<PersistedDiscoveredPool> = Vec::new();
    let effective_window = tick_window.max(1);

    for ev in creations {
        let factory = ev.factory.to_address();
        let pool_addr = ev.pool_address.to_address();
        if let Some(venue) = venues.iter().find(|venue| {
            venue.factory_or_vault == factory
                && matches!(
                    venue.wire_abi,
                    SwapWireAbi::PancakeInfinity | SwapWireAbi::PancakeInfinityBin
                )
        }) {
            out.extend(infinity_creation_seed(
                ev,
                venue,
                DEFAULT_ACTIVE_BIN_WINDOW,
            )?);
            continue;
        }
        match ev.pool_kind {
            PoolKindTag::UniV2 if !pool_addr.is_zero() => {
                univ2_by_factory.entry(factory).or_default().push(pool_addr);
            }
            PoolKindTag::AeroV2 if !pool_addr.is_zero() => {
                aerov2_by_factory
                    .entry(factory)
                    .or_default()
                    .push(pool_addr);
            }
            PoolKindTag::UniV3 if !pool_addr.is_zero() => {
                univ3_by_factory.entry(factory).or_default().push(pool_addr);
            }
            PoolKindTag::AeroCl if !pool_addr.is_zero() => {
                aerocl_by_factory
                    .entry(factory)
                    .or_default()
                    .push(pool_addr);
            }
            PoolKindTag::UniV4 => {
                if let (Some(sv), Some(&c0), Some(&c1), Some(fee), Some(ts), Some(hooks)) = (
                    state_view_addr,
                    ev.tokens.first(),
                    ev.tokens.get(1),
                    ev.fee_param,
                    ev.tick_spacing,
                    ev.hooks,
                ) && ts > 0
                    && let Some((hook_policy, fee_cap_ppm)) =
                        v4_admission(hooks.to_address(), fee, allowlisted_v4_hooks)
                {
                    out.push(PersistedDiscoveredPool {
                        discovered_block: header.block_number,
                        factory_address: ev.factory,
                        fee_cap_ppm,
                        seed: ArchivedPoolSeedPayload::UniV4 {
                            pool_manager: ev.factory,
                            state_view: AddressBytes::from(sv),
                            pool_key: UniV4PoolKey {
                                currency0: c0,
                                currency1: c1,
                                fee,
                                tick_spacing: ts,
                                hooks,
                            },
                            hook_policy,
                            tick_window_words: effective_window,
                            expected_codehash: None,
                        },
                    });
                }
            }
            PoolKindTag::CurveNg if !factory.is_zero() => {
                *curve_factory_event_counts.entry(factory).or_insert(0) += 1;
            }
            PoolKindTag::Balancer if !pool_addr.is_zero() => {
                if let Some(pool_id) = ev.pool_id {
                    bal_v2_by_vault
                        .entry(factory)
                        .or_default()
                        .push((pool_addr, pool_id.to_b256()));
                } else if venues.iter().any(|v| {
                    v.factory_or_vault == factory
                        && v.discovery_adapter == DiscoveryAdapterKind::CowAmmFactory
                }) {
                    cow_by_factory.entry(factory).or_default().push(pool_addr);
                } else {
                    bal_v3_by_vault.entry(factory).or_default().push(pool_addr);
                }
            }
            PoolKindTag::Pendle if !pool_addr.is_zero() && !pendle_router_addr.is_zero() => {
                pendle_by_factory.entry(factory).or_default().push((
                    pool_addr,
                    1_000_000_000_000_000_000_i128,
                    header.block_number,
                ));
            }
            _ => {}
        }
    }

    let total_probes = univ2_by_factory.len()
        + aerov2_by_factory.len()
        + univ3_by_factory.len()
        + aerocl_by_factory.len()
        + curve_factory_event_counts.len()
        + cow_by_factory.len()
        + bal_v2_by_vault.len()
        + bal_v3_by_vault.len()
        + pendle_by_factory.len();
    if total_probes == 0 {
        return Ok(out);
    }

    let mut probes: Vec<(usize, FactoryCreationProbe)> = Vec::with_capacity(total_probes);
    let mut next_order = 0usize;
    let mut push_probe = |probe: FactoryCreationProbe| {
        probes.push((next_order, probe));
        next_order = next_order.saturating_add(1);
    };

    for (factory, pairs) in univ2_by_factory {
        let fee_ppm = venues
            .iter()
            .find(|v| v.factory_or_vault == factory && v.pool_kind == PoolKindTag::UniV2)
            .map(|v| v.default_fee_ppm)
            .or_else(|| venue_by_factory_indexed(header.chain, factory).map(|v| v.default_fee_ppm))
            .unwrap_or(3_000);
        let fee_bps =
            u16::try_from(fee_ppm / 100).map_err(|_| IndexerError::Overflow("factory fee bps"))?;
        push_probe(FactoryCreationProbe::UniV2 {
            factory,
            pairs,
            fee_bps,
        });
    }
    for (factory, pools) in aerov2_by_factory {
        push_probe(FactoryCreationProbe::AeroV2 { factory, pools });
    }
    for (factory, pools) in univ3_by_factory {
        push_probe(FactoryCreationProbe::UniV3 { factory, pools });
    }
    for (factory, pools) in aerocl_by_factory {
        push_probe(FactoryCreationProbe::AeroCl { factory, pools });
    }
    for (factory, events_in_block) in curve_factory_event_counts {
        push_probe(FactoryCreationProbe::CurveNg {
            factory,
            events_in_block,
        });
    }
    for (factory, pools) in cow_by_factory {
        push_probe(FactoryCreationProbe::CowAmm { factory, pools });
    }
    for (vault, pools) in bal_v2_by_vault {
        push_probe(FactoryCreationProbe::BalancerV2 { vault, pools });
    }
    for (vault, pools) in bal_v3_by_vault {
        push_probe(FactoryCreationProbe::BalancerV3 { vault, pools });
    }
    for (factory, markets) in pendle_by_factory {
        push_probe(FactoryCreationProbe::Pendle { factory, markets });
    }

    if probes.len() == 1 {
        if let Some((_, probe)) = probes.pop() {
            out.extend(
                execute_factory_creation_probe(
                    client,
                    header,
                    pendle_router_addr,
                    effective_window,
                    probe,
                )
                .await?,
            );
        }
        return Ok(out);
    }

    // Launch deepest serial RPC chains first (CurveNG -> AeroV2/BalV3 -> 1-RTT families) so
    // bounded concurrency finishes near the single longest chain while `run_ordered_factory_probes`
    // restores the exact canonical family & BTreeMap output order before extending `out`.
    probes.sort_by_key(|(_, a)| std::cmp::Reverse(a.estimated_rpc_rounds()));

    let batches = run_ordered_factory_probes(
        FACTORY_CREATION_PROBE_CONCURRENCY,
        probes.into_iter().map(|(output_order, probe)| {
            (
                output_order,
                execute_factory_creation_probe(
                    client,
                    header,
                    pendle_router_addr,
                    effective_window,
                    probe,
                ),
            )
        }),
    )
    .await?;
    for batch in batches {
        out.extend(batch);
    }

    Ok(out)
}

pub(crate) fn resolve_chain_univ4_state_view(
    registry: &ContractRegistry,
    chain: Chain,
) -> Option<Address> {
    let cid = chain.chain_id();
    registry
        .iter_contracts()
        .find_map(|c| {
            (c.chain_id == cid
                && c.archetype == ProtocolArchetype::SingletonHookAmm
                && c.id.as_str().contains("state_view"))
            .then_some(c.address)
        })
        .or_else(|| venues_for_pool_kind(chain, PoolKindTag::UniV4).find_map(|v| v.lens_or_quoter))
}

pub(crate) fn resolve_chain_pendle_router(
    registry: &ContractRegistry,
    chain: Chain,
) -> Option<Address> {
    let cid = chain.chain_id();
    registry
        .iter_contracts()
        .find_map(|c| {
            (c.chain_id == cid
                && c.archetype == ProtocolArchetype::YieldTokenizationRouter
                && hpm_protocols::catalog::protocol_from_manifest_fields(
                    &c.protocol,
                    &c.version,
                    c.archetype,
                ) == Some(ProtocolId::PendleV4))
            .then_some(c.address)
        })
        .or(Some(PENDLE_ROUTER_V4))
}

fn mc_allow(target: Address, calldata: Vec<u8>) -> MulticallRequest {
    MulticallRequest {
        target,
        call_data: Bytes::from(calldata),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }
}

fn decode_addr_result(res: Option<&MulticallResult>) -> Option<Address> {
    res.filter(|r| r.succeeded)
        .and_then(|r| univ2_ext::token0Call::abi_decode_returns(&r.return_data).ok())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, I256, U256, address, keccak256};
    use alloy_sol_types::{SolCall, SolEvent, SolValue};
    use hpm_domain::{Chain, ProtocolArchetype};
    use hpm_pool_state::PoolKindTag;
    use hpm_protocols::abi::{
        erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi,
        solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
        uniswap_v4 as uni_v4_abi,
    };
    use hpm_registry::ContractRegistry;
    use hpm_rpc::multicall::{Result3, aggregate3Call};
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
    use parking_lot::RwLock;
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{PoolDiscoveryConfig, discover_chain_pools};
    use crate::abi_ext::{
        balancer_ext, curve_ng_ext, erc20_ext, pendle_ext, slipstream_ext, solidly_v2_ext,
        univ2_ext, univ3_ext,
    };
    use crate::hydration::{
        BytecodeCheckPolicy, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, HydrationConfig, HydrationRequest,
        HydrationStrictness, PoolSeed, TickHydrationMode, compute_univ4_pool_id,
        hydrate_pool_snapshot_with,
    };
    use crate::store::IndexerStore;

    const BASE_WETH: Address = address!("4200000000000000000000000000000000000006");
    const BASE_USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

    #[test]
    fn factory_resume_plans_match_scalar_reads_for_each_active_venue() {
        use super::{ComposedDiscoveryVenue, DiscoveryAdapterKind, plan_active_venues};

        let dir = TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;
        let zero = Address::repeat_byte(1);
        let future = Address::repeat_byte(2);
        let missing = Address::repeat_byte(3);
        store
            .advance_factory_watermarks_and_cursors_batch(
                chain,
                50_000,
                &[(zero, 0), (future, 45_000)],
                &[(zero, 0), (future, 7)],
            )
            .unwrap();
        store
            .set_factory_index_cursor(chain, future, 50_001, 8)
            .unwrap();
        store
            .set_factory_watermark(Chain::Optimism, missing, 1)
            .unwrap();

        let descriptor = super::venues_for_chain(chain).next().unwrap();
        let venue = |factory_or_vault, discovery_adapter| ComposedDiscoveryVenue {
            discovery_adapter,
            factory_or_vault,
            ..ComposedDiscoveryVenue::from_amm_descriptor(descriptor, false)
        };
        let active = [
            venue(zero, DiscoveryAdapterKind::UniV2Factory),
            venue(missing, DiscoveryAdapterKind::UniV2Factory),
            venue(future, DiscoveryAdapterKind::UniV2Factory),
            venue(zero, DiscoveryAdapterKind::UniV3Factory),
        ];
        let skipped = [
            venue(zero, DiscoveryAdapterKind::SolidlyFactoryRegistry),
            venue(zero, DiscoveryAdapterKind::CurveAddressProvider),
            venue(zero, DiscoveryAdapterKind::Erc4626OrLst),
        ];
        let venues = [skipped.as_slice(), active.as_slice()].concat();
        let mut config = PoolDiscoveryConfig::new(chain);
        config.default_log_lookback_blocks = 20_000;
        let (plans, resumed) =
            plan_active_venues(&skipped, Some(&store), &config, 50_000, None).unwrap();
        assert_eq!((plans.len(), resumed), (0, 0));
        for from_block in [None, Some(42)] {
            config.from_block = from_block;
            let (plans, resumed) =
                plan_active_venues(&venues, Some(&store), &config, 50_000, None).unwrap();
            assert_eq!(resumed, if from_block.is_some() { 0 } else { 3 });
            assert_eq!(plans.len(), active.len());
            for (plan, expected) in plans.iter().zip(active) {
                let factory = expected.factory_or_vault;
                let watermark = store.get_factory_watermark(chain, factory).unwrap();
                let cursor = store.get_factory_index_cursor(chain, factory).unwrap();
                assert_eq!(*plan.venue, expected);
                assert_eq!(plan.persisted_wm, watermark);
                assert_eq!(
                    plan.scan_from,
                    from_block.unwrap_or_else(|| watermark.map_or(30_000, |wm| wm + 1))
                );
                assert_eq!(
                    plan.index_start,
                    cursor
                        .filter(|(block, _)| *block <= 50_000)
                        .map(|(_, next)| next)
                );
            }
        }

        config.from_block = None;
        for source in [None, Some(&store)] {
            config.full_rescan = source.is_some();
            let (plans, resumed) =
                plan_active_venues(&venues, source, &config, 50_000, None).unwrap();
            assert_eq!(resumed, 0);
            assert_eq!(plans.len(), active.len());
            for plan in plans {
                assert_eq!(
                    (plan.persisted_wm, plan.index_start, plan.scan_from),
                    (None, None, 30_000)
                );
            }
        }
    }

    #[derive(Default)]
    struct MockDiscoveryRpc {
        code: BTreeMap<Address, Vec<u8>>,
        calls: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
        logs: Vec<(u64, Address, Vec<B256>, Vec<u8>)>,
    }

    impl MockDiscoveryRpc {
        fn set_code(&mut self, addr: Address) {
            self.code
                .insert(addr, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
        }

        fn answer(&mut self, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
            self.calls.insert((target, calldata), ret);
        }

        #[expect(
            clippy::too_many_lines,
            reason = "loopback JSON-RPC mock handler for discovery unit tests"
        )]
        fn respond(&self, method: &str, params: &[Value], block_hash: B256) -> Option<Value> {
            match method {
                "eth_getBlockByNumber" => {
                    let num_hex = params.first().and_then(Value::as_str).unwrap_or("0xc350");
                    Some(json!({
                        "number": num_hex,
                        "hash": format!("{block_hash:#x}"),
                        "parentHash": format!("{:#x}", B256::repeat_byte(0x09)),
                        "nonce": "0x0000000000000000",
                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "stateRoot": format!("{:#x}", B256::repeat_byte(0x22)),
                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "miner": "0x0000000000000000000000000000000000000000",
                        "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
                        "difficulty": "0x0",
                        "extraData": "0x",
                        "gasLimit": "0x1c9c380",
                        "gasUsed": "0x0",
                        "timestamp": format!("{:#x}", 1_795_000_000u64),
                        "baseFeePerGas": "0xf4240",
                        "transactions": [],
                        "uncles": []
                    }))
                }
                "eth_getCode" => {
                    let addr: Address = params.first()?.as_str()?.parse().ok()?;
                    let code = self.code.get(&addr).cloned().unwrap_or_default();
                    Some(json!(AlloyBytes::from(code)))
                }
                "eth_call" => {
                    let input: AlloyBytes = params
                        .first()?
                        .get("input")
                        .or_else(|| params.first()?.get("data"))?
                        .as_str()?
                        .parse()
                        .ok()?;
                    let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                    let res: Vec<Result3> = calls
                        .into_iter()
                        .map(|c| {
                            self.calls.get(&(c.target, c.callData.to_vec())).map_or(
                                Result3 {
                                    success: false,
                                    returnData: AlloyBytes::new(),
                                },
                                |d| Result3 {
                                    success: true,
                                    returnData: AlloyBytes::from(d.clone()),
                                },
                            )
                        })
                        .collect();
                    Some(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                        &res
                    ))))
                }
                "eth_getLogs" => {
                    let flt = params.first()?;
                    let from_b = flt
                        .get("fromBlock")
                        .and_then(Value::as_str)
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(0);
                    let to_b = flt
                        .get("toBlock")
                        .and_then(Value::as_str)
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(u64::MAX);
                    let addrs: Vec<Address> = flt
                        .get("address")
                        .and_then(Value::as_array)
                        .map_or_default(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                                .collect()
                        });
                    let topic0s: Vec<B256> = flt
                        .get("topics")
                        .and_then(Value::as_array)
                        .and_then(|t| t.first())
                        .and_then(Value::as_array)
                        .map_or_default(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                                .collect()
                        });
                    let mut matched = Vec::new();
                    for (idx, (blk, addr, topics, data)) in self.logs.iter().enumerate() {
                        if *blk < from_b || *blk > to_b {
                            continue;
                        }
                        if !addrs.is_empty() && !addrs.contains(addr) {
                            continue;
                        }
                        if !topic0s.is_empty()
                            && topics.first().is_none_or(|t0| !topic0s.contains(t0))
                        {
                            continue;
                        }
                        matched.push(json!({
                            "address": format!("{addr:#x}"),
                            "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                            "data": format!("{}", AlloyBytes::from(data.clone())),
                            "blockNumber": format!("{blk:#x}"),
                            "blockHash": format!("{block_hash:#x}"),
                            "transactionHash": format!("{:#x}", B256::repeat_byte(0xAA)),
                            "transactionIndex": "0x0",
                            "logIndex": format!("{idx:#x}"),
                            "removed": false
                        }));
                    }
                    Some(Value::Array(matched))
                }
                _ => None,
            }
        }
    }

    async fn serve_discovery_mock(rpc: Arc<RwLock<MockDiscoveryRpc>>, bh: B256) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let rpc = Arc::clone(&rpc);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let body = loop {
                        let read = stream.read(&mut buf).await.unwrap();
                        if read == 0 {
                            return;
                        }
                        req.extend_from_slice(buf.get(..read).unwrap());
                        let txt = String::from_utf8_lossy(&req).into_owned();
                        if let Some((head, body)) = txt.split_once("\r\n\r\n") {
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if body.len() >= len {
                                break body.get(..len).unwrap().to_owned();
                            }
                        }
                    };
                    let call: Value = serde_json::from_str(&body).unwrap();
                    let method = call.get("method").and_then(Value::as_str).unwrap();
                    let params = call
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                    let reply = rpc
                        .read()
                        .respond(method, &params, bh)
                        .map_or_else(
                            || json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": method } }),
                            |result| json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                        )
                        .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        ))
        .unwrap();
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        ErpcClient::new(cfg).unwrap()
    }

    #[test]
    fn metaregistry_fixed_and_factory_dynamic_coin_arrays_decode_identically() {
        let coins = [Address::repeat_byte(0x11), Address::repeat_byte(0x22)];
        let [first, second] = coins;
        let fixed = [
            first,
            second,
            Address::ZERO,
            Address::ZERO,
            Address::ZERO,
            Address::ZERO,
            Address::ZERO,
            Address::ZERO,
        ];
        let expected = Some(
            coins
                .into_iter()
                .map(hpm_pool_state::AddressBytes::from)
                .collect(),
        );
        assert_eq!(super::decode_curve_coins(&fixed.abi_encode()), expected);
        assert_eq!(
            super::decode_curve_coins(&coins.to_vec().abi_encode()),
            expected
        );
    }

    #[test]
    fn factory_backfill_requires_a_later_block_for_each_topic() {
        use alloy_rpc_types_eth::Log;
        use hpm_rpc::LogScanRequest;

        let [busy, sparse] = [Address::repeat_byte(1), Address::repeat_byte(2)];
        let [first, second] = [B256::repeat_byte(3), B256::repeat_byte(4)];
        let members = [(busy, first), (busy, second), (sparse, first)];
        let mut req = LogScanRequest::new(Chain::Base, 10, 25);
        req.addresses = vec![busy, sparse];
        let event = |address, topic, block_number| Log {
            inner: alloy_primitives::Log::new(address, vec![topic], AlloyBytes::new()).unwrap(),
            block_number: Some(block_number),
            ..Log::default()
        };
        let mut logs = vec![
            event(busy, first, 24),
            event(busy, first, 13),
            event(busy, first, 11),
            event(busy, second, 15),
            event(busy, second, 16),
            event(busy, second, 16),
            event(busy, second, 26),
            event(sparse, first, 10),
            event(sparse, first, 11),
            event(sparse, second, 12),
        ];
        let mut removed = event(busy, second, 23);
        removed.removed = true;
        logs.push(removed);

        super::retain_pending_factories(&mut req, &members, &logs, 2);
        assert_eq!(req.addresses, [busy, sparse]);
        logs.push(event(busy, second, 22));
        super::retain_pending_factories(&mut req, &members, &logs, 2);
        assert_eq!(req.addresses, [sparse]);

        let mut page: Vec<_> = logs
            .into_iter()
            .filter(|log| {
                !log.removed
                    && log.address() == busy
                    && log.topics().first() == Some(&second)
                    && log.block_number <= Some(25)
            })
            .collect();
        let mut full = page.clone();
        full.push(event(busy, second, 75));
        assert_eq!(super::bound_factory_logs(&mut page, 2, 100), 21);
        assert_eq!(super::bound_factory_logs(&mut full, 2, 100), 21);
        assert_eq!(page, full);
        assert_eq!(page.len(), 3);
    }

    #[tokio::test]
    async fn factory_backfill_skips_the_suffix_when_the_page_and_watermark_are_known() {
        use hpm_rpc::LogScanRequest;

        let mut rpc = MockDiscoveryRpc::default();
        let factory = Address::repeat_byte(9);
        let topic = uni_v2_abi::PairCreated::SIGNATURE_HASH;
        for block in [60_001, 5_000, 100, 100, 10] {
            rpc.logs.push((block, factory, vec![topic], Vec::new()));
        }
        let client = serve_discovery_mock(Arc::new(RwLock::new(rpc)), B256::repeat_byte(7)).await;
        let mut req = LogScanRequest::new(Chain::Base, 1, 90_000);
        req.initial_chunk_size = 5_000;
        req.addresses.push(factory);
        req.topics[0] = Some(vec![topic]);
        let mut logs = super::scan_creation_group(&client, req, &[(factory, topic)], 2)
            .await
            .unwrap();
        assert_eq!(logs.len(), 4);
        assert_eq!(super::bound_factory_logs(&mut logs, 2, 90_000), 4_999);
        assert_eq!(
            logs.iter()
                .filter_map(|log| log.block_number)
                .collect::<Vec<_>>(),
            [10, 100, 100]
        );
    }

    #[test]
    fn event_cursor_stops_between_complete_blocks() {
        let mut logs: Vec<_> = [12, 10, 11, 10, 14]
            .into_iter()
            .enumerate()
            .map(|(index, block)| alloy_rpc_types_eth::Log {
                block_number: Some(block),
                log_index: u64::try_from(index).ok(),
                ..alloy_rpc_types_eth::Log::default()
            })
            .collect();
        assert_eq!(super::bound_factory_logs(&mut logs, 1, 16), 10);
        assert_eq!(
            logs.iter()
                .filter_map(|log| log.block_number)
                .collect::<Vec<_>>(),
            [10, 10]
        );
    }

    #[test]
    fn cold_pair_scope_includes_the_two_distinct_hub_tokens() {
        let [src, hub_a, hub_b, dst] = [0x11, 0x22, 0x33, 0x44].map(Address::repeat_byte);
        let tokens = std::collections::BTreeSet::from([src, hub_a, hub_b, dst]);
        let pairs = super::unordered_token_pairs(&tokens);
        assert_eq!(pairs.len(), 6);
        assert!(pairs.contains(&(hub_a, hub_b)));
    }

    #[test]
    fn route_pair_scopes_keep_first_direction_and_distinct_non_hub_sets() {
        let [token_x, token_y] = [0x99, 0xaa].map(Address::repeat_byte);
        for chain in Chain::ALL {
            let [hub_a, hub_b, hub_c] = super::canonical_hubs_for_chain(chain)
                .first_chunk::<3>()
                .expect("three canonical hubs")
                .map(|hub| hub.address);
            let mut pairs = vec![
                (hub_b, token_x),
                (hub_a, hub_b),
                (token_x, hub_b),
                (token_x, token_y),
                (hub_b, hub_c),
                (token_x, hub_a),
                (hub_c, token_y),
                (Address::ZERO, token_x),
            ];
            super::retain_distinct_route_pair_scopes(chain, &mut pairs);
            assert_eq!(
                pairs,
                [
                    (hub_b, token_x),
                    (hub_a, hub_b),
                    (token_x, token_y),
                    (hub_c, token_y),
                ],
                "{chain:?}"
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end discovery fixture spanning manifest factories, ERC-20 metadata, watermarks, and FailClosed hydration"
    )]
    #[tokio::test]
    async fn factory_discovery_resolves_multi_protocol_pools_watermarks_and_hydrates_fail_closed() {
        let contracts_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&contracts_dir).unwrap();

        let v2_factory = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "uniswap_v2_factory_base")
            .unwrap()
            .address;
        let aero_v2_factory = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "aerodrome_v2_pool_factory_base")
            .unwrap()
            .address;
        let v3_factory = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "uniswap_v3_factory_base")
            .unwrap()
            .address;
        let aero_cl_factory = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "aerodrome_cl_factory_base")
            .unwrap()
            .address;
        let v4_mgr = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "uniswap_v4_pool_manager_base")
            .unwrap()
            .address;
        let v4_view = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "uniswap_v4_state_view_base")
            .unwrap()
            .address;
        let curve_factory = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "curve_stableswap_ng_factory_base")
            .unwrap()
            .address;
        let bal_vault = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "balancer_v3_vault_base")
            .unwrap()
            .address;
        let pendle_factory = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "pendle_market_factory_v6_base")
            .unwrap()
            .address;
        let pendle_router = registry
            .iter_contracts()
            .find(|c| c.id.as_str() == "pendle_router_v4_base")
            .unwrap()
            .address;
        let vault_eth = registry
            .iter_contracts()
            .find(|c| {
                c.chain_id == Chain::Base.chain_id()
                    && c.archetype == ProtocolArchetype::Erc4626Vault
                    && c.id.as_str() == "moonwell_metamorpho_eth_base"
            })
            .unwrap()
            .address;

        let p_v2 = address!("1000000000000000000000000000000000000001");
        let p_aero_v2 = address!("1000000000000000000000000000000000000002");
        let p_v3 = address!("1000000000000000000000000000000000000003");
        let p_aero_cl = address!("1000000000000000000000000000000000000004");
        let p_curve = address!("1000000000000000000000000000000000000005");
        let p_bal = address!("1000000000000000000000000000000000000006");
        let p_pendle = address!("1000000000000000000000000000000000000007");

        let bh = keccak256(b"base-discovery-block-50000");
        let base_ts = 1_795_000_000u64;
        let wad = U256::from(1_000_000_000_000_000_000u128);
        let sqrt1 = U256::from(1u128 << 96);

        let mut rpc = MockDiscoveryRpc::default();
        for addr in [
            p_v2, p_aero_v2, p_v3, p_aero_cl, v4_mgr, v4_view, p_curve, p_bal, p_pendle, vault_eth,
        ] {
            rpc.set_code(addr);
        }

        // Token decimals() answers (real onchain resolution)
        rpc.answer(
            BASE_WETH,
            erc20_ext::decimalsCall {}.abi_encode(),
            erc20_ext::decimalsCall::abi_encode_returns(&18u8),
        );
        rpc.answer(
            BASE_USDC,
            erc20_ext::decimalsCall {}.abi_encode(),
            erc20_ext::decimalsCall::abi_encode_returns(&6u8),
        );
        rpc.answer(
            vault_eth,
            erc20_ext::decimalsCall {}.abi_encode(),
            erc20_ext::decimalsCall::abi_encode_returns(&18u8),
        );

        // UniV2 factory view enumeration
        rpc.answer(
            v2_factory,
            univ2_ext::allPairsLengthCall {}.abi_encode(),
            U256::from(1u64).abi_encode(),
        );
        rpc.answer(
            v2_factory,
            univ2_ext::allPairsCall { index: U256::ZERO }.abi_encode(),
            p_v2.abi_encode(),
        );
        rpc.answer(
            p_v2,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            p_v2,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_USDC.abi_encode(),
        );
        rpc.answer(
            p_v2,
            uni_v2_abi::getReservesCall {}.abi_encode(),
            (
                U256::from(10_000_000u64),
                U256::from(10_000_000u64),
                U256::from(1u64),
            )
                .abi_encode(),
        );

        // AeroV2 factory view enumeration
        rpc.answer(
            aero_v2_factory,
            solidly_v2_abi::allPoolsLengthCall {}.abi_encode(),
            U256::from(1u64).abi_encode(),
        );
        rpc.answer(
            aero_v2_factory,
            solidly_v2_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
            p_aero_v2.abi_encode(),
        );
        rpc.answer(
            p_aero_v2,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            p_aero_v2,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_USDC.abi_encode(),
        );
        rpc.answer(
            p_aero_v2,
            solidly_v2_ext::POOL_TYPECall {}.abi_encode(),
            B256::right_padding_from(b"V2_VOLATILE").abi_encode(),
        );
        rpc.answer(
            aero_v2_factory,
            solidly_v2_ext::getFeeCall {
                pool: p_aero_v2,
                stable: false,
            }
            .abi_encode(),
            U256::from(30u64).abi_encode(),
        );
        rpc.answer(
            p_aero_v2,
            solidly_v2_abi::getReservesCall {}.abi_encode(),
            (
                U256::from(8_000_000u64),
                U256::from(8_000_000u64),
                U256::from(1u64),
            )
                .abi_encode(),
        );

        // UniV3 hub-pair getPool lookup
        rpc.answer(
            v3_factory,
            univ3_ext::getPoolCall {
                tokenA: BASE_WETH,
                tokenB: BASE_USDC,
                fee: alloy_primitives::Uint::<24, 1>::from(500u32),
            }
            .abi_encode(),
            p_v3.abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_USDC.abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::feeCall {}.abi_encode(),
            U256::from(500u32).abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::tickSpacingCall {}.abi_encode(),
            I256::try_from(10i32).unwrap().abi_encode(),
        );
        rpc.answer(
            p_v3,
            uni_v3_abi::slot0Call {}.abi_encode(),
            (
                sqrt1,
                I256::ZERO,
                U256::ZERO,
                U256::from(1u64),
                U256::from(1u64),
                U256::ZERO,
                true,
            )
                .abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::liquidityCall {}.abi_encode(),
            5_000_000u128.abi_encode(),
        );
        // Seed tickBitmap across the full ±4 active word window for UniV3, AeroCL, and UniV4!
        let window_i16 = i16::try_from(DEFAULT_ACTIVE_TICK_WINDOW_WORDS).unwrap();
        for w in -window_i16..=window_i16 {
            let v3_word = if w == 0 {
                (U256::from(1u64) << 0u32) | (U256::from(1u64) << 10u32)
            } else {
                U256::ZERO
            };
            rpc.answer(
                p_v3,
                univ3_ext::tickBitmapCall { wordPosition: w }.abi_encode(),
                v3_word.abi_encode(),
            );
            rpc.answer(
                p_aero_cl,
                univ3_ext::tickBitmapCall { wordPosition: w }.abi_encode(),
                U256::ZERO.abi_encode(),
            );
        }
        rpc.answer(
            p_v3,
            univ3_ext::ticksCall {
                tick: alloy_primitives::Signed::<24, 1>::try_from(0i32).unwrap(),
            }
            .abi_encode(),
            (
                U256::from(5_000_000u64),
                I256::try_from(5_000_000i64).unwrap(),
                U256::ZERO,
                U256::ZERO,
                I256::ZERO,
                U256::ZERO,
                U256::ZERO,
                true,
            )
                .abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::ticksCall {
                tick: alloy_primitives::Signed::<24, 1>::try_from(100i32).unwrap(),
            }
            .abi_encode(),
            (
                U256::from(5_000_000u64),
                I256::try_from(-5_000_000i64).unwrap(),
                U256::ZERO,
                U256::ZERO,
                I256::ZERO,
                U256::ZERO,
                U256::ZERO,
                true,
            )
                .abi_encode(),
        );

        // AeroCL factory view enumeration
        rpc.answer(
            aero_cl_factory,
            slipstream_ext::allPoolsLengthCall {}.abi_encode(),
            U256::from(1u64).abi_encode(),
        );
        rpc.answer(
            aero_cl_factory,
            slipstream_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
            p_aero_cl.abi_encode(),
        );
        rpc.answer(
            p_aero_cl,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            p_aero_cl,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_USDC.abi_encode(),
        );
        rpc.answer(
            p_aero_cl,
            univ3_ext::feeCall {}.abi_encode(),
            U256::from(400u32).abi_encode(),
        );
        rpc.answer(
            p_aero_cl,
            univ3_ext::tickSpacingCall {}.abi_encode(),
            I256::try_from(50i32).unwrap().abi_encode(),
        );
        rpc.answer(
            p_aero_cl,
            slipstream_ext::slot0Call {}.abi_encode(),
            (
                sqrt1,
                I256::ZERO,
                U256::ZERO,
                U256::from(1u64),
                U256::from(1u64),
                true,
            )
                .abi_encode(),
        );
        rpc.answer(
            p_aero_cl,
            univ3_ext::liquidityCall {}.abi_encode(),
            4_000_000u128.abi_encode(),
        );

        // UniV4 Initialize log
        let v4_key = hpm_pool_state::UniV4PoolKey {
            currency0: hpm_pool_state::AddressBytes::from(BASE_WETH),
            currency1: hpm_pool_state::AddressBytes::from(BASE_USDC),
            fee: 3_000,
            tick_spacing: 60,
            hooks: hpm_pool_state::AddressBytes::from(Address::ZERO),
        };
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        rpc.logs.push((
            49_500,
            v4_mgr,
            vec![
                uni_v4_abi::Initialize::SIGNATURE_HASH,
                v4_id,
                B256::left_padding_from(BASE_WETH.as_slice()),
                B256::left_padding_from(BASE_USDC.as_slice()),
            ],
            (
                U256::from(3_000u32),
                I256::try_from(60i32).unwrap(),
                Address::ZERO,
                sqrt1,
                I256::ZERO,
            )
                .abi_encode(),
        ));
        rpc.answer(
            v4_view,
            uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
            (sqrt1, I256::ZERO, U256::ZERO, U256::from(3_000u32)).abi_encode(),
        );
        rpc.answer(
            v4_view,
            uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
            3_000_000u128.abi_encode(),
        );
        for w in -window_i16..=window_i16 {
            rpc.answer(
                v4_view,
                uni_v4_abi::getTickBitmapCall {
                    poolId: v4_id,
                    tick: w,
                }
                .abi_encode(),
                U256::ZERO.abi_encode(),
            );
        }

        // CurveNG factory view enumeration
        rpc.answer(
            curve_factory,
            curve_ng_ext::pool_countCall {}.abi_encode(),
            U256::from(1u64).abi_encode(),
        );
        rpc.answer(
            curve_factory,
            curve_ng_ext::pool_listCall { index: U256::ZERO }.abi_encode(),
            p_curve.abi_encode(),
        );
        rpc.answer(
            curve_factory,
            curve_ng_ext::get_coinsCall { pool: p_curve }.abi_encode(),
            vec![BASE_WETH, BASE_USDC].abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::balancesCall {
                i: U256::from(1u64),
            }
            .abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::stored_ratesCall {}.abi_encode(),
            vec![wad, wad].abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::initial_ACall {}.abi_encode(),
            U256::from(200u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::future_ACall {}.abi_encode(),
            U256::from(200u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::initial_A_timeCall {}.abi_encode(),
            U256::from(1_700_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::future_A_timeCall {}.abi_encode(),
            U256::from(1_700_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::feeCall {}.abi_encode(),
            U256::from(4_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
            U256::from(20_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::admin_feeCall {}.abi_encode(),
            U256::from(5_000_000_000u64).abi_encode(),
        );

        // Balancer V3 PoolInitialized log
        rpc.logs.push((
            49_600,
            bal_vault,
            vec![
                balancer_ext::PoolInitialized::SIGNATURE_HASH,
                B256::left_padding_from(p_bal.as_slice()),
            ],
            Vec::new(),
        ));
        let half = U256::from(500_000_000_000_000_000u128);
        rpc.answer(
            bal_vault,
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
        rpc.answer(
            bal_vault,
            balancer_ext::getPoolTokenInfoCall { pool: p_bal }.abi_encode(),
            balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                &balancer_ext::getPoolTokenInfoReturn {
                    tokens: vec![BASE_WETH, BASE_USDC],
                    tokenInfo: vec![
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
                    ],
                    balancesRaw: vec![U256::from(2_000_000u64), U256::from(2_000_000u64)],
                    lastBalancesLiveScaled18: vec![wad, wad],
                },
            ),
        );
        rpc.answer(
            p_bal,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
            vec![half, half].abi_encode(),
        );
        rpc.answer(
            bal_vault,
            balancer_ext::getPoolTokenRatesCall { pool: p_bal }.abi_encode(),
            balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
                &balancer_ext::getPoolTokenRatesReturn {
                    decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                    tokenRates: vec![wad, wad],
                },
            ),
        );
        rpc.answer(
            bal_vault,
            balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal }.abi_encode(),
            U256::from(3_000_000_000_000_000u64).abi_encode(),
        );

        // Pendle CreateNewMarket log
        rpc.logs.push((
            49_700,
            pendle_factory,
            vec![
                pendle_abi::CreateNewMarket::SIGNATURE_HASH,
                B256::left_padding_from(p_pendle.as_slice()),
                B256::left_padding_from(BASE_USDC.as_slice()),
            ],
            (
                I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
                I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
                U256::from(1_000_000_000_000_000u64),
            )
                .abi_encode(),
        ));
        rpc.answer(
            p_pendle,
            pendle_abi::readTokensCall {}.abi_encode(),
            (BASE_WETH, BASE_USDC, BASE_USDC).abi_encode(),
        );
        rpc.answer(
            p_pendle,
            pendle_ext::readStateCall {
                router: pendle_router,
            }
            .abi_encode(),
            pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
                totalPt: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
                totalSy: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
                totalLp: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
                treasury: Address::repeat_byte(0xFE),
                scalarRoot: I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
                expiry: U256::from(base_ts + 86_400),
                lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
                reserveFeePercent: U256::from(80u64),
                lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
            }),
        );
        rpc.answer(
            BASE_WETH,
            pendle_abi::exchangeRateCall {}.abi_encode(),
            wad.abi_encode(),
        );

        let mut preview_calls = Vec::new();
        crate::hydration::native::append_vault_spread_calls(vault_eth, 18, 18, &mut preview_calls);
        for call in preview_calls {
            rpc.answer(
                vault_eth,
                call.call_data.to_vec(),
                U256::from(1_000_000u64).abi_encode(),
            );
        }

        // Manifest ERC-4626 vault (`moonwell_metamorpho_eth_base`)
        rpc.answer(
            vault_eth,
            erc4626_abi::assetCall {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            vault_eth,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            wad.abi_encode(),
        );
        rpc.answer(
            vault_eth,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            wad.abi_encode(),
        );
        rpc.answer(
            vault_eth,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            wad.abi_encode(),
        );
        rpc.answer(
            BASE_WETH,
            erc20_abi::balanceOfCall { account: vault_eth }.abi_encode(),
            wad.abi_encode(),
        );

        let client = serve_discovery_mock(Arc::new(RwLock::new(rpc)), bh).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();

        let header = SnapshotHeader {
            chain: Chain::Base,
            block_number: 50_000,
            block_hash: bh,
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x22),
            timestamp: base_ts,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let cfg = PoolDiscoveryConfig {
            from_block: Some(49_000),
            max_pools_per_factory: 8,
            ..PoolDiscoveryConfig::new(Chain::Base)
        };

        // Pass 1: Cold discovery finds all 9 families + persists watermarks & seeds
        let disc1 = discover_chain_pools(&client, &header, &registry, Some(&store), &cfg)
            .await
            .unwrap();
        assert_eq!(disc1.pools.len(), 9, "discovered pools: {:?}", disc1.pools);
        assert_eq!(disc1.newly_discovered_pools, 9);
        assert_eq!(disc1.cached_pools_loaded, 0);
        let persisted_meta = store.load_discovered_venue_meta(Chain::Base).unwrap();
        assert!(!persisted_meta.is_empty());
        // Every CLMM pool MUST have non-zero active tick window!
        for seed in &disc1.pools {
            match seed {
                PoolSeed::UniV3 {
                    tick_window_words, ..
                }
                | PoolSeed::AeroCl {
                    tick_window_words, ..
                }
                | PoolSeed::UniV4 {
                    tick_window_words, ..
                } => {
                    assert_eq!(*tick_window_words, DEFAULT_ACTIVE_TICK_WINDOW_WORDS);
                }
                _ => {}
            }
        }
        assert_eq!(
            store
                .get_factory_watermark(Chain::Base, v2_factory)
                .unwrap(),
            Some(50_000)
        );

        // Pass 2: Incremental run resumes watermarks and reloads cached seeds cleanly
        let cfg_resume = PoolDiscoveryConfig {
            max_pools_per_factory: 8,
            ..PoolDiscoveryConfig::new(Chain::Base)
        };
        let disc2 = discover_chain_pools(&client, &header, &registry, Some(&store), &cfg_resume)
            .await
            .unwrap();
        assert_eq!(disc2.cached_pools_loaded, 9);
        assert_eq!(disc2.newly_discovered_pools, 0);
        assert!(disc2.factories_resumed > 0);
        assert_eq!(disc2.pools.len(), 9);
        assert_eq!(
            store.load_discovered_venue_meta(Chain::Base).unwrap(),
            persisted_meta
        );

        // Pass 3: Hand off directly to FailClosed hydration with HydrateActiveWindow!
        let hyd_cfg = HydrationConfig {
            bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
            tick_mode: TickHydrationMode::HydrateActiveWindow,
            ..HydrationConfig::new(Chain::Base)
        };
        let req = HydrationRequest {
            config: hyd_cfg,
            strictness: HydrationStrictness::FailClosed,
            tokens: &disc1.tokens,
            pools: &disc1.pools,
            fee_caps: &disc1.fee_caps,
            registry: None,
        };
        let hyd = hydrate_pool_snapshot_with(&client, &header, &req)
            .await
            .unwrap();
        assert_eq!(
            hyd.hydrated_pools, 9,
            "all 9 discovered families must hydrate under FailClosed: {:?}",
            hyd.rejected_pools
        );
        // Verify HydrateActiveWindow populated real initialized CLMM ticks for p_v3!
        assert!(
            hyd.snapshot.uni_v3.ticks.tick_idx.contains(&0)
                && hyd.snapshot.uni_v3.ticks.tick_idx.contains(&100),
            "expected active window ticks [0, 100], got {:?}",
            hyd.snapshot.uni_v3.ticks.tick_idx
        );
        let families = [
            (PoolKindTag::UniV2, hyd.snapshot.uni_v2.pool_ids.len()),
            (PoolKindTag::AeroV2, hyd.snapshot.aero_v2.pool_ids.len()),
            (PoolKindTag::UniV3, hyd.snapshot.uni_v3.pool_ids.len()),
            (PoolKindTag::AeroCl, hyd.snapshot.aero_cl.pool_ids.len()),
            (PoolKindTag::UniV4, hyd.snapshot.uni_v4.clmm.pool_ids.len()),
            (PoolKindTag::CurveNg, hyd.snapshot.curve_ng.pool_ids.len()),
            (PoolKindTag::Balancer, hyd.snapshot.balancer.pool_ids.len()),
            (PoolKindTag::Pendle, hyd.snapshot.pendle.pool_ids.len()),
            (PoolKindTag::Erc4626, hyd.snapshot.erc4626.pool_ids.len()),
        ];
        for (tag, count) in families {
            assert_eq!(count, 1, "expected 1 hydrated pool for {tag:?}");
        }
    }

    #[tokio::test]
    async fn route_pair_discoveries_read_live_tokens_and_venues_after_seed_lookup() {
        use crate::{ArchivedPoolSeedPayload, IndexerError, PersistedDiscoveredPool};

        let chain = Chain::Base;
        let hdr = SnapshotHeader {
            chain,
            block_number: 30_000_000,
            block_hash: B256::repeat_byte(0x42),
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_750_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let registry = ContractRegistry::load_from_dir(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts"),
        )
        .unwrap();
        let store = IndexerStore::open_in_memory().unwrap();
        let [a, b, c, d] = [0xa1, 0xb2, 0xc3, 0xd4].map(Address::repeat_byte);
        let mut rpc = MockDiscoveryRpc::default();
        rpc.answer(
            a,
            erc20_ext::decimalsCall {}.abi_encode(),
            erc20_ext::decimalsCall::abi_encode_returns(&18u8),
        );
        let client = serve_discovery_mock(Arc::new(RwLock::new(rpc)), hdr.block_hash).await;
        let mut pairs = super::route_pair_discoveries(
            &client,
            &hdr,
            &registry,
            Some(&store),
            vec![(b, c), (a, b), (a, c), (c, d), (a, d)],
        );
        assert_eq!(pairs.next().unwrap().await.unwrap().cached_pools_loaded, 0);
        // A later pair must see new seeds even though the first scanned an empty table.
        let pool = PersistedDiscoveredPool {
            discovered_block: hdr.block_number,
            factory_address: Address::repeat_byte(0xf1).into(),
            fee_cap_ppm: 3000,
            seed: ArchivedPoolSeedPayload::UniV2 {
                address: Address::repeat_byte(0xe1).into(),
                token0: a.into(),
                token1: BASE_WETH.into(),
                fee_bps: 30,
                gas_overhead: 90_000,
                expected_codehash: None,
            },
        };
        store.upsert_discovered_pools(chain, &[pool]).unwrap();
        let first = pairs.next().unwrap().await.unwrap();
        assert_eq!(first.cached_pools_loaded, 1);
        let mut token = store
            .load_discovered_tokens(chain)
            .unwrap()
            .into_iter()
            .find(|t| t.address.to_address() == a)
            .unwrap();
        assert_eq!(token.decimals, 18);
        token.decimals = 6;
        store.upsert_discovered_tokens(chain, &[token]).unwrap();
        let next = pairs.next().unwrap().await.unwrap();
        assert_eq!(next.cached_pools_loaded, 1);
        assert_eq!(
            next.tokens
                .iter()
                .find(|t| t.address == a)
                .unwrap()
                .decimals,
            6
        );
        store
            .insert_raw_discovered_venue_meta_for_test(chain, d, &[1])
            .unwrap();
        assert_eq!(pairs.next().unwrap().await.unwrap().cached_pools_loaded, 0);
        assert!(
            matches!(pairs.next().unwrap().await, Err(IndexerError::Archive(_))),
            "a later hit must still validate all venue rows"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies miss-skip, hit-fail-closed, and valid cached PoolVenueMeta merge in discover_pools_for_pair"
    )]
    async fn discover_pools_for_pair_skips_venue_meta_only_when_zero_cached_pools_match() {
        use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
        use hpm_pool_state::{AddressBytes, PoolVenueMeta};

        use super::{PairDiscoveryRequest, discover_pools_for_pair};
        use crate::error::IndexerError;
        use crate::store::{ArchivedPoolSeedPayload, PersistedDiscoveredPool};

        let chain = Chain::Base;
        let bh = B256::repeat_byte(0x42);
        let hdr = SnapshotHeader {
            chain,
            block_number: 30_000_000,
            block_hash: bh,
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_750_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let contracts_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = ContractRegistry::load_from_dir(&contracts_dir).unwrap();

        let tok_a = Address::repeat_byte(0xA1);
        let tok_b = Address::repeat_byte(0xB2);
        let tok_x = Address::repeat_byte(0xC3);
        let tok_y = Address::repeat_byte(0xD4);
        let cached_pool_addr = Address::repeat_byte(0xE5);
        let unrelated_pool_addr = Address::repeat_byte(0xE6);

        let mut rpc = MockDiscoveryRpc::default();
        for tok in [tok_a, tok_b] {
            rpc.answer(
                tok,
                erc20_ext::decimalsCall {}.abi_encode(),
                erc20_ext::decimalsCall::abi_encode_returns(&18u8),
            );
        }
        let client = serve_discovery_mock(Arc::new(RwLock::new(rpc)), bh).await;
        let req = PairDiscoveryRequest::new(chain, tok_a, tok_b);

        // 1. No cached pool touches (tok_a, tok_b), so skip venue metadata entirely.
        let dir = TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let unrelated = PersistedDiscoveredPool {
            discovered_block: 29_999_900,
            factory_address: AddressBytes::from(Address::repeat_byte(0xF1)),
            fee_cap_ppm: 3_000,
            seed: ArchivedPoolSeedPayload::UniV2 {
                address: AddressBytes::from(unrelated_pool_addr),
                token0: AddressBytes::from(tok_x),
                token1: AddressBytes::from(tok_y),
                fee_bps: 30,
                gas_overhead: 90_000,
                expected_codehash: None,
            },
        };
        store.upsert_discovered_pools(chain, &[unrelated]).unwrap();
        let corrupt_meta_addr = Address::repeat_byte(0xFE);
        store
            .insert_raw_discovered_venue_meta_for_test(chain, corrupt_meta_addr, &[0xDE, 0xAD])
            .unwrap();

        let miss_report = discover_pools_for_pair(&client, &hdr, &registry, Some(&store), &req)
            .await
            .expect("0 matching cached pools must skip the venue scan");
        assert_eq!(miss_report.cached_pools_loaded, 0);
        assert!(
            !miss_report
                .pools
                .iter()
                .any(|p| p.fee_cap_address() == Some(unrelated_pool_addr))
        );

        // 2. The requested metadata is valid, but a later, unrelated row is corrupt.
        let venue = super::venues_for_pool_kind(chain, PoolKindTag::UniV2)
            .next()
            .unwrap();
        let matching_pool = |address: Address| PersistedDiscoveredPool {
            discovered_block: 29_999_950,
            factory_address: AddressBytes::from(venue.factory_or_vault),
            fee_cap_ppm: 2_500,
            seed: ArchivedPoolSeedPayload::UniV2 {
                address: AddressBytes::from(address),
                token0: AddressBytes::from(tok_a),
                token1: AddressBytes::from(tok_b),
                fee_bps: 25,
                gas_overhead: 90_000,
                expected_codehash: None,
            },
        };
        let matching = matching_pool(cached_pool_addr);
        store
            .upsert_discovered_pools(chain, std::slice::from_ref(&matching))
            .unwrap();
        let expected_meta = PoolVenueMeta {
            protocol_id: ProtocolId::SushiSwapV2,
            version: ProtocolVersion::V2,
            wire_abi: SwapWireAbi::UniV2,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xF2)),
            base_gas_units: 111_000,
            per_step_gas_units: 0,
            singleton_group: 0,
        };
        let metadata = BTreeMap::from([(cached_pool_addr, expected_meta)]);
        store
            .upsert_discovered_venue_meta(chain, &metadata)
            .unwrap();
        let hit_corrupt_err = discover_pools_for_pair(&client, &hdr, &registry, Some(&store), &req)
            .await
            .unwrap_err();
        assert!(
            matches!(hit_corrupt_err, IndexerError::Archive(_)),
            "matching cached pool must validate even later rows: {hit_corrupt_err:?}"
        );

        // 3. The cached override and a second pool's factory fallback must stay paired.
        let clean_dir = TempDir::new().unwrap();
        let clean_store = IndexerStore::open(clean_dir.path()).unwrap();
        let fallback_addr = Address::repeat_byte(0xE4);
        clean_store
            .upsert_discovered_pools(chain, &[matching, matching_pool(fallback_addr)])
            .unwrap();
        clean_store
            .upsert_discovered_venue_meta(chain, &metadata)
            .unwrap();

        let hit_report =
            discover_pools_for_pair(&client, &hdr, &registry, Some(&clean_store), &req)
                .await
                .unwrap();
        assert_eq!(hit_report.cached_pools_loaded, 2);
        assert_eq!(
            hit_report.venue_meta.get(&fallback_addr),
            Some(&venue.to_pool_venue_meta())
        );
        assert!(
            hit_report
                .pools
                .iter()
                .any(|p| p.fee_cap_address() == Some(cached_pool_addr))
        );
        assert_eq!(
            hit_report.venue_meta.get(&cached_pool_addr),
            Some(&expected_meta)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven equivalence matrix across ArchivedPoolSeedPayload families"
    )]
    fn seed_touches_pair_zero_alloc_matches_distinct_tokens_across_families() {
        use std::collections::BTreeSet;

        use hpm_pool_state::{AddressBytes, VaultPauseState};

        use super::{collect_seed_tokens, reconstruct_seed_ref, seed_touches_pair};
        use crate::store::ArchivedPoolSeedPayload;

        let a = Address::repeat_byte(0x01);
        let b = Address::repeat_byte(0x02);
        let c = Address::repeat_byte(0x03);
        let x = Address::repeat_byte(0x09);
        let targets = BTreeSet::from([a, b, c]);

        let cases = vec![
            (
                ArchivedPoolSeedPayload::UniV2 {
                    address: AddressBytes::from(Address::repeat_byte(0x10)),
                    token0: AddressBytes::from(a),
                    token1: AddressBytes::from(b),
                    fee_bps: 30,
                    gas_overhead: 90_000,
                    expected_codehash: None,
                },
                true,
            ),
            (
                ArchivedPoolSeedPayload::UniV2 {
                    address: AddressBytes::from(Address::repeat_byte(0x11)),
                    token0: AddressBytes::from(a),
                    token1: AddressBytes::from(a),
                    fee_bps: 30,
                    gas_overhead: 90_000,
                    expected_codehash: None,
                },
                false,
            ),
            (
                ArchivedPoolSeedPayload::CurveNg {
                    address: AddressBytes::from(Address::repeat_byte(0x12)),
                    coins: vec![
                        AddressBytes::from(a),
                        AddressBytes::from(x),
                        AddressBytes::from(a),
                    ],
                    expected_codehash: None,
                },
                false,
            ),
            (
                ArchivedPoolSeedPayload::Balancer {
                    address: AddressBytes::from(Address::repeat_byte(0x13)),
                    vault: AddressBytes::from(Address::repeat_byte(0x20)),
                    v2_pool_id: None,
                    tokens: vec![
                        AddressBytes::from(x),
                        AddressBytes::from(a),
                        AddressBytes::from(x),
                        AddressBytes::from(c),
                    ],
                    expected_codehash: None,
                },
                true,
            ),
            (
                ArchivedPoolSeedPayload::WooFi {
                    address: AddressBytes::from(Address::repeat_byte(0x14)),
                    base: AddressBytes::from(a),
                    quote: AddressBytes::from(x),
                    second_base: Some(AddressBytes::from(b)),
                    oracle: AddressBytes::from(Address::repeat_byte(0x21)),
                },
                true,
            ),
            (
                ArchivedPoolSeedPayload::WooFi {
                    address: AddressBytes::from(Address::repeat_byte(0x15)),
                    base: AddressBytes::from(a),
                    quote: AddressBytes::from(x),
                    second_base: None,
                    oracle: AddressBytes::from(Address::repeat_byte(0x21)),
                },
                false,
            ),
            (
                ArchivedPoolSeedPayload::Pendle {
                    market: AddressBytes::from(Address::repeat_byte(0x16)),
                    sy: AddressBytes::from(b),
                    pt: AddressBytes::from(c),
                    router: AddressBytes::from(Address::repeat_byte(0x22)),
                    initial_anchor: 1_000_000_000_000_000_000,
                    expected_codehash: None,
                },
                true,
            ),
            (
                ArchivedPoolSeedPayload::Erc4626 {
                    vault: AddressBytes::from(Address::repeat_byte(0x17)),
                    asset: AddressBytes::from(x),
                    share: AddressBytes::from(b),
                    entry_fee_bps: 0,
                    exit_fee_bps: 0,
                    pause_state: VaultPauseState::Active,
                    expected_codehash: None,
                },
                false,
            ),
        ];

        for (payload, expected) in cases {
            let observed = seed_touches_pair(&payload, &targets);
            let mut reference_tokens = BTreeSet::new();
            collect_seed_tokens(&reconstruct_seed_ref(&payload), &mut reference_tokens);
            let reference = reference_tokens.intersection(&targets).take(2).count() == 2;
            assert_eq!(observed, expected, "unexpected match for {payload:?}");
            assert_eq!(
                observed, reference,
                "zero-alloc seed_touches_pair diverged from reference for {payload:?}"
            );
        }
    }

    #[tokio::test]
    async fn run_ordered_factory_probes_bounds_concurrency_and_restores_output_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        // Deliberately submit tasks in shuffled output_order with inverted completion delays so
        // later output indices finish first while concurrency is capped strictly at 3.
        let schedule: [(usize, u64); 10] = [
            (9, 1),
            (4, 18),
            (0, 22),
            (7, 4),
            (2, 16),
            (8, 2),
            (5, 10),
            (1, 20),
            (6, 8),
            (3, 14),
        ];
        let futs = schedule.into_iter().map(|(output_order, delay_ms)| {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            (output_order, async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(output_order.saturating_mul(10))
            })
        });

        let results = super::run_ordered_factory_probes(3, futs).await.unwrap();
        assert_eq!(results, vec![0, 10, 20, 30, 40, 50, 60, 70, 80, 90]);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        let max_seen = peak.load(Ordering::SeqCst);
        assert!(
            (2..=3).contains(&max_seen),
            "expected bounded concurrency in 2..=3, saw {max_seen}"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end 9-family out-of-order jitter + partial-revert ordering parity test"
    )]
    #[tokio::test]
    async fn probe_factory_creations_parallel_preserves_canonical_order_under_jitter_and_partial_reverts()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
        use hpm_pool_state::{AddressBytes, B256Bytes};
        use hpm_protocols::amm_registry::{DiscoveryAdapterKind, PENDLE_ROUTER_V4};

        use crate::store::PersistedFactoryCreation;

        let synth_addr = |family: u8, copy: u8, role: u8| -> Address {
            Address::from([
                0x20 + family,
                copy,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                role,
            ])
        };

        let bh = B256::repeat_byte(0xCC);
        let bh_bytes = B256Bytes::from(bh);
        let header = SnapshotHeader {
            chain: Chain::Base,
            block_number: 77_000,
            block_hash: bh,
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_795_000_000,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };

        let mut rpc_calls: BTreeMap<(Address, Vec<u8>), Vec<u8>> = BTreeMap::new();
        let mut target_delays: BTreeMap<Address, u64> = BTreeMap::new();
        let mut creations: Vec<PersistedFactoryCreation> = Vec::new();
        let mut venues: Vec<super::ComposedDiscoveryVenue> = Vec::new();
        let mut expected_factories: Vec<Address> = Vec::new();
        let mut log_idx = 0u64;

        // Build 2 factories per family across all 9 families (18 > CONCURRENCY=12), inserting
        // creation logs in reversed copy order and inverted per-family latency so later families
        // finish FIRST on the wire while output must stay strictly canonical.
        for family in 1u8..=9u8 {
            for copy in [2u8, 1u8] {
                let factory = synth_addr(family, copy, 0xF0);
                let pool = synth_addr(family, copy, 0x01);
                // Invert latency: UniV2 waits longest (~20ms), Pendle finishes fastest (~2ms).
                let delay_ms =
                    u64::from(10u8.saturating_sub(family)).saturating_mul(2) + u64::from(copy);

                match family {
                    1 => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::UniV2,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (pool, univ2_ext::token0Call {}.abi_encode()),
                            univ2_ext::token0Call::abi_encode_returns(&BASE_WETH),
                        );
                        rpc_calls.insert(
                            (pool, univ2_ext::token1Call {}.abi_encode()),
                            univ2_ext::token1Call::abi_encode_returns(&BASE_USDC),
                        );
                        target_delays.insert(pool, delay_ms);
                    }
                    2 => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::AeroV2,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (pool, univ2_ext::token0Call {}.abi_encode()),
                            univ2_ext::token0Call::abi_encode_returns(&BASE_WETH),
                        );
                        rpc_calls.insert(
                            (pool, univ2_ext::token1Call {}.abi_encode()),
                            univ2_ext::token1Call::abi_encode_returns(&BASE_USDC),
                        );
                        rpc_calls.insert(
                            (pool, solidly_v2_ext::stableCall {}.abi_encode()),
                            solidly_v2_ext::stableCall::abi_encode_returns(&false),
                        );
                        rpc_calls.insert(
                            (
                                factory,
                                solidly_v2_ext::getFeeCall {
                                    pool,
                                    stable: false,
                                }
                                .abi_encode(),
                            ),
                            solidly_v2_ext::getFeeCall::abi_encode_returns(&U256::from(30u64)),
                        );
                        target_delays.insert(pool, delay_ms);
                        target_delays.insert(factory, delay_ms / 2);
                    }
                    3 => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::UniV3,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        // Deliberately omit copy == 2 responses to verify partial Multicall3
                        // individual failure leaves remaining families bit-exact.
                        if copy == 1 {
                            rpc_calls.insert(
                                (pool, univ2_ext::token0Call {}.abi_encode()),
                                univ2_ext::token0Call::abi_encode_returns(&BASE_WETH),
                            );
                            rpc_calls.insert(
                                (pool, univ2_ext::token1Call {}.abi_encode()),
                                univ2_ext::token1Call::abi_encode_returns(&BASE_USDC),
                            );
                            rpc_calls.insert(
                                (pool, univ3_ext::feeCall {}.abi_encode()),
                                univ3_ext::feeCall::abi_encode_returns(&alloy_primitives::Uint::<
                                    24,
                                    1,
                                >::from(
                                    500u32
                                )),
                            );
                            rpc_calls.insert(
                                (pool, univ3_ext::tickSpacingCall {}.abi_encode()),
                                univ3_ext::tickSpacingCall::abi_encode_returns(
                                    &alloy_primitives::Signed::<24, 1>::try_from(10i32).unwrap(),
                                ),
                            );
                        }
                        target_delays.insert(pool, delay_ms);
                    }
                    4 => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::AeroCl,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (pool, univ2_ext::token0Call {}.abi_encode()),
                            univ2_ext::token0Call::abi_encode_returns(&BASE_WETH),
                        );
                        rpc_calls.insert(
                            (pool, univ2_ext::token1Call {}.abi_encode()),
                            univ2_ext::token1Call::abi_encode_returns(&BASE_USDC),
                        );
                        rpc_calls.insert(
                            (pool, univ3_ext::feeCall {}.abi_encode()),
                            univ3_ext::feeCall::abi_encode_returns(
                                &alloy_primitives::Uint::<24, 1>::from(100u32),
                            ),
                        );
                        rpc_calls.insert(
                            (pool, univ3_ext::tickSpacingCall {}.abi_encode()),
                            univ3_ext::tickSpacingCall::abi_encode_returns(
                                &alloy_primitives::Signed::<24, 1>::try_from(1i32).unwrap(),
                            ),
                        );
                        target_delays.insert(pool, delay_ms);
                    }
                    5 => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::CurveNg,
                            pool_address: AddressBytes::from(Address::ZERO),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (factory, curve_ng_ext::pool_countCall {}.abi_encode()),
                            curve_ng_ext::pool_countCall::abi_encode_returns(&U256::from(1u64)),
                        );
                        rpc_calls.insert(
                            (
                                factory,
                                curve_ng_ext::pool_listCall {
                                    index: U256::from(0u64),
                                }
                                .abi_encode(),
                            ),
                            curve_ng_ext::pool_listCall::abi_encode_returns(&pool),
                        );
                        rpc_calls.insert(
                            (factory, curve_ng_ext::get_coinsCall { pool }.abi_encode()),
                            curve_ng_ext::get_coinsCall::abi_encode_returns(&vec![
                                BASE_WETH, BASE_USDC,
                            ]),
                        );
                        target_delays.insert(factory, 2);
                    }
                    6 => {
                        venues.push(super::ComposedDiscoveryVenue {
                            protocol_id: ProtocolId::CowAmm,
                            version: ProtocolVersion::V1,
                            chain: Chain::Base,
                            pool_kind: PoolKindTag::Balancer,
                            wire_abi: SwapWireAbi::CowAmmPool,
                            discovery_adapter: DiscoveryAdapterKind::CowAmmFactory,
                            factory_or_vault: factory,
                            registry_parent: None,
                            router: None,
                            lens_or_quoter: None,
                            aux_address: None,
                            fee_tiers: &[],
                            default_fee_ppm: 0,
                            base_gas_units: 120_000,
                            per_step_gas_units: 0,
                            singleton_group: 0,
                            manifest_pinned: false,
                        });
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::Balancer,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (pool, balancer_ext::isFinalizedCall {}.abi_encode()),
                            balancer_ext::isFinalizedCall::abi_encode_returns(&true),
                        );
                        rpc_calls.insert(
                            (pool, balancer_ext::getFinalTokensCall {}.abi_encode()),
                            balancer_ext::getFinalTokensCall::abi_encode_returns(&vec![
                                BASE_WETH, BASE_USDC,
                            ]),
                        );
                        target_delays.insert(pool, delay_ms);
                    }
                    7 => {
                        let pid = B256::repeat_byte(0x70 + copy);
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::Balancer,
                            pool_address: AddressBytes::from(pool),
                            pool_id: Some(B256Bytes::from(pid)),
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (
                                factory,
                                balancer_ext::getPoolTokensCall { poolId: pid }.abi_encode(),
                            ),
                            balancer_ext::getPoolTokensCall::abi_encode_returns(
                                &balancer_ext::getPoolTokensReturn {
                                    tokens: vec![BASE_WETH, BASE_USDC],
                                    balances: vec![U256::from(1000u64), U256::from(2000u64)],
                                    lastChangeBlock: U256::from(77_000u64),
                                },
                            ),
                        );
                        target_delays.insert(factory, delay_ms);
                    }
                    8 => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::Balancer,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (
                                factory,
                                balancer_ext::getPoolTokenInfoCall { pool }.abi_encode(),
                            ),
                            balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                                &balancer_ext::getPoolTokenInfoReturn {
                                    tokens: vec![BASE_WETH, BASE_USDC],
                                    tokenInfo: vec![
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
                                    ],
                                    balancesRaw: vec![U256::from(1000u64), U256::from(2000u64)],
                                    lastBalancesLiveScaled18: vec![
                                        U256::from(1000u64),
                                        U256::from(2000u64),
                                    ],
                                },
                            ),
                        );
                        target_delays.insert(factory, delay_ms);
                    }
                    _ => {
                        creations.push(PersistedFactoryCreation {
                            block_number: 77_000,
                            block_hash: bh_bytes,
                            log_index: log_idx,
                            factory: AddressBytes::from(factory),
                            pool_kind: PoolKindTag::Pendle,
                            pool_address: AddressBytes::from(pool),
                            pool_id: None,
                            tokens: Vec::new(),
                            fee_param: None,
                            tick_spacing: None,
                            hooks: None,
                        });
                        rpc_calls.insert(
                            (pool, pendle_abi::readTokensCall {}.abi_encode()),
                            pendle_abi::readTokensCall::abi_encode_returns(
                                &pendle_abi::readTokensReturn {
                                    sy: BASE_WETH,
                                    pt: BASE_USDC,
                                    yt: synth_addr(9, copy, 0x99),
                                },
                            ),
                        );
                        target_delays.insert(pool, delay_ms);
                    }
                }
                log_idx += 1;
            }
            // Canonical BTreeMap ascending order within each family (copy 1 before copy 2),
            // skipping UniV3 copy 2 whose Multicall3 intentionally failed.
            expected_factories.push(synth_addr(family, 1, 0xF0));
            if family != 3 {
                expected_factories.push(synth_addr(family, 2, 0xF0));
            }
        }

        let rpc_calls = Arc::new(rpc_calls);
        let target_delays = Arc::new(target_delays);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_in_flight = Arc::clone(&in_flight);
        let server_max = Arc::clone(&max_in_flight);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let rpc_calls = Arc::clone(&rpc_calls);
                let target_delays = Arc::clone(&target_delays);
                let in_flight = Arc::clone(&server_in_flight);
                let max_in_flight = Arc::clone(&server_max);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let body = loop {
                        let read = stream.read(&mut buf).await.unwrap_or(0);
                        if read == 0 {
                            return;
                        }
                        req.extend_from_slice(buf.get(..read).unwrap_or_default());
                        let txt = String::from_utf8_lossy(&req).into_owned();
                        if let Some((head, body)) = txt.split_once("\r\n\r\n") {
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if body.len() >= len {
                                break body.get(..len).unwrap_or_default().to_owned();
                            }
                        }
                    };
                    let call: Value = serde_json::from_str(&body).unwrap();
                    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                    let params = call
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let input: AlloyBytes = params
                        .first()
                        .and_then(|p| p.get("input").or_else(|| p.get("data")))
                        .and_then(Value::as_str)
                        .unwrap()
                        .parse()
                        .unwrap();
                    let calls = aggregate3Call::abi_decode(&input).unwrap().calls;
                    let delay_ms = calls
                        .first()
                        .and_then(|c| target_delays.get(&c.target).copied())
                        .unwrap_or(1);

                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_in_flight.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);

                    let res: Vec<Result3> = calls
                        .into_iter()
                        .map(|c| {
                            rpc_calls.get(&(c.target, c.callData.to_vec())).map_or_else(
                                || Result3 {
                                    success: false,
                                    returnData: AlloyBytes::new(),
                                },
                                |d| Result3 {
                                    success: true,
                                    returnData: AlloyBytes::from(d.clone()),
                                },
                            )
                        })
                        .collect();
                    let reply = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": AlloyBytes::from(aggregate3Call::abi_encode_returns(&res)),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        ))
        .unwrap();
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        let client = ErpcClient::new(cfg).unwrap();

        // Empty creations fast path.
        let empty = super::probe_factory_creations_to_seeds(
            &client,
            &header,
            &[],
            None,
            PENDLE_ROUTER_V4,
            2,
            &venues,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(empty.len(), 0);

        // Single-factory fast path.
        let single = super::probe_factory_creations_to_seeds(
            &client,
            &header,
            creations.get(..1).unwrap(),
            None,
            PENDLE_ROUTER_V4,
            2,
            &venues,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(single.len(), 1);

        // Full 18-factory 9-family parallel run under inverted out-of-order delays.
        max_in_flight.store(0, Ordering::SeqCst);
        let first_run = super::probe_factory_creations_to_seeds(
            &client,
            &header,
            &creations,
            None,
            PENDLE_ROUTER_V4,
            2,
            &venues,
            &[],
        )
        .await
        .unwrap();
        let observed_peak = max_in_flight.load(Ordering::SeqCst);
        assert!(
            observed_peak >= 2,
            "expected concurrent factory RPCs, peak in-flight was {observed_peak}"
        );
        // `probe_curve_ng_pools` overlaps `probe_curve_pool_rows` and `get_base_pool` via
        // `tokio::try_join!` (2 concurrent RPCs per active CurveNG factory), so with 2 CurveNG
        // factories inside the `FACTORY_CREATION_PROBE_CONCURRENCY` (12) worker pool, peak HTTP
        // requests stay strictly bounded by `FACTORY_CREATION_PROBE_CONCURRENCY + 2` (14 < 18).
        let max_expected_rpc_in_flight = super::FACTORY_CREATION_PROBE_CONCURRENCY + 2;
        assert!(
            observed_peak <= max_expected_rpc_in_flight,
            "exceeded bounded factory RPC concurrency ({max_expected_rpc_in_flight}): {observed_peak}"
        );

        let observed_factories: Vec<Address> = first_run
            .iter()
            .map(|rec| rec.factory_address.to_address())
            .collect();
        assert_eq!(
            observed_factories, expected_factories,
            "parallel probe diverged from canonical family + BTreeMap factory order"
        );

        // Repeat run must produce a 100% BLAKE3-identical output.
        let second_run = super::probe_factory_creations_to_seeds(
            &client,
            &header,
            &creations,
            None,
            PENDLE_ROUTER_V4,
            2,
            &venues,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(first_run, second_run);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "loopback JSON-RPC error + fee overflow test for parallel factory creation probes"
    )]
    #[tokio::test]
    async fn probe_factory_creations_propagates_hard_rpc_error_and_fee_overflow() {
        use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
        use hpm_pool_state::{AddressBytes, B256Bytes};
        use hpm_protocols::amm_registry::{DiscoveryAdapterKind, PENDLE_ROUTER_V4};

        use crate::store::PersistedFactoryCreation;

        let bh = B256::repeat_byte(0xDD);
        let header = SnapshotHeader {
            chain: Chain::Base,
            block_number: 78_000,
            block_hash: bh,
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_795_000_000,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let f_ok = Address::repeat_byte(0x31);
        let p_ok = Address::repeat_byte(0x32);
        let f_err = Address::repeat_byte(0x41);
        let p_err = Address::repeat_byte(0x42);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body = loop {
                        let read = stream.read(&mut buf).await.unwrap_or(0);
                        if read == 0 {
                            return;
                        }
                        req.extend_from_slice(buf.get(..read).unwrap_or_default());
                        let txt = String::from_utf8_lossy(&req).into_owned();
                        if let Some((head, body)) = txt.split_once("\r\n\r\n") {
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if body.len() >= len {
                                break body.get(..len).unwrap_or_default().to_owned();
                            }
                        }
                    };
                    let call: Value = serde_json::from_str(&body).unwrap();
                    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                    let params = call
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let input: AlloyBytes = params
                        .first()
                        .and_then(|p| p.get("input").or_else(|| p.get("data")))
                        .and_then(Value::as_str)
                        .unwrap()
                        .parse()
                        .unwrap();
                    let calls = aggregate3Call::abi_decode(&input).unwrap().calls;
                    let is_err_target = calls.first().is_some_and(|c| c.target == p_err);
                    let reply = if is_err_target {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "injected factory rpc failure" }
                        })
                        .to_string()
                    } else {
                        let res = vec![
                            Result3 {
                                success: true,
                                returnData: AlloyBytes::from(
                                    univ2_ext::token0Call::abi_encode_returns(&BASE_WETH),
                                ),
                            },
                            Result3 {
                                success: true,
                                returnData: AlloyBytes::from(
                                    univ2_ext::token1Call::abi_encode_returns(&BASE_USDC),
                                ),
                            },
                        ];
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": AlloyBytes::from(aggregate3Call::abi_encode_returns(&res)),
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        ))
        .unwrap();
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        let client = ErpcClient::new(cfg).unwrap();

        // 1. Overflowing default_fee_ppm must still fail closed with IndexerError::Overflow.
        let bad_venue = super::ComposedDiscoveryVenue {
            protocol_id: ProtocolId::UniswapV2,
            version: ProtocolVersion::V2,
            chain: Chain::Base,
            pool_kind: PoolKindTag::UniV2,
            wire_abi: SwapWireAbi::UniV2,
            discovery_adapter: DiscoveryAdapterKind::UniV2Factory,
            factory_or_vault: f_ok,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers: &[],
            default_fee_ppm: u32::MAX,
            base_gas_units: 90_000,
            per_step_gas_units: 0,
            singleton_group: 0,
            manifest_pinned: false,
        };
        let overflow_creations = vec![PersistedFactoryCreation {
            block_number: 78_000,
            block_hash: B256Bytes::from(bh),
            log_index: 0,
            factory: AddressBytes::from(f_ok),
            pool_kind: PoolKindTag::UniV2,
            pool_address: AddressBytes::from(p_ok),
            pool_id: None,
            tokens: Vec::new(),
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }];
        let overflow_err = super::probe_factory_creations_to_seeds(
            &client,
            &header,
            &overflow_creations,
            None,
            PENDLE_ROUTER_V4,
            2,
            &[bad_venue],
            &[],
        )
        .await
        .unwrap_err();
        assert!(
            matches!(overflow_err, crate::error::IndexerError::Overflow(_)),
            "expected Overflow error, got {overflow_err:?}"
        );

        // 2. Hard RPC error from one factory alongside a succeeding factory must propagate Err.
        let mixed_creations = vec![
            PersistedFactoryCreation {
                block_number: 78_000,
                block_hash: B256Bytes::from(bh),
                log_index: 0,
                factory: AddressBytes::from(f_ok),
                pool_kind: PoolKindTag::UniV2,
                pool_address: AddressBytes::from(p_ok),
                pool_id: None,
                tokens: Vec::new(),
                fee_param: None,
                tick_spacing: None,
                hooks: None,
            },
            PersistedFactoryCreation {
                block_number: 78_000,
                block_hash: B256Bytes::from(bh),
                log_index: 1,
                factory: AddressBytes::from(f_err),
                pool_kind: PoolKindTag::UniV3,
                pool_address: AddressBytes::from(p_err),
                pool_id: None,
                tokens: Vec::new(),
                fee_param: None,
                tick_spacing: None,
                hooks: None,
            },
        ];
        let rpc_err = super::probe_factory_creations_to_seeds(
            &client,
            &header,
            &mixed_creations,
            None,
            PENDLE_ROUTER_V4,
            2,
            &[],
            &[],
        )
        .await
        .unwrap_err();
        assert!(
            matches!(rpc_err, crate::error::IndexerError::Rpc(_)),
            "expected Rpc error propagation, got {rpc_err:?}"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "loopback JSON-RPC test validating multi-factory log coalescing and per-factory fallback isolation"
    )]
    async fn coalesced_factory_log_scan_batches_same_topic0_and_falls_back_on_error() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use super::{ActiveVenuePlan, prefetch_coalesced_factory_logs};

        let f1 = address!("000000000000000000000000000000000000F101");
        let f2 = address!("000000000000000000000000000000000000F102");
        let f_bad = address!("000000000000000000000000000000000000F103");
        let pair1 = address!("000000000000000000000000000000000000A101");
        let pair2 = address!("000000000000000000000000000000000000A102");
        let topic = uni_v2_abi::PairCreated::SIGNATURE_HASH;
        let bh = B256::repeat_byte(0x77);

        let log_calls = Arc::new(AtomicUsize::new(0));
        let reject_bad = Arc::new(AtomicBool::new(false));

        let ev1 = uni_v2_abi::PairCreated {
            token0: BASE_WETH,
            token1: BASE_USDC,
            pair: pair1,
            _3: U256::from(1u64),
        }
        .encode_log_data();
        let ev2 = uni_v2_abi::PairCreated {
            token0: BASE_WETH,
            token1: BASE_USDC,
            pair: pair2,
            _3: U256::from(2u64),
        }
        .encode_log_data();

        let seeded = Arc::new(vec![
            (50_000u64, f1, ev1.topics().to_vec(), ev1.data.to_vec()),
            (50_000u64, f2, ev2.topics().to_vec(), ev2.data.to_vec()),
        ]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log_calls_srv = Arc::clone(&log_calls);
        let reject_bad_srv = Arc::clone(&reject_bad);
        let seeded_srv = Arc::clone(&seeded);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let lc = Arc::clone(&log_calls_srv);
                let rb = Arc::clone(&reject_bad_srv);
                let logs = Arc::clone(&seeded_srv);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let body = loop {
                        let Ok(read) = stream.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        req.extend_from_slice(buf.get(..read).unwrap_or(&[]));
                        let txt = String::from_utf8_lossy(&req).into_owned();
                        if let Some((head, b)) = txt.split_once("\r\n\r\n") {
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if b.len() >= len {
                                break b.get(..len).unwrap_or("").to_owned();
                            }
                        }
                    };
                    let call: Value = serde_json::from_str(&body).unwrap();
                    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                    let params = call
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    lc.fetch_add(1, Ordering::SeqCst);
                    let flt = params.first().cloned().unwrap_or_else(|| json!({}));
                    let addrs: Vec<Address> = match flt.get("address") {
                        Some(Value::String(s)) => s.parse().ok().into_iter().collect(),
                        Some(Value::Array(arr)) => arr
                            .iter()
                            .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                            .collect(),
                        _ => Vec::new(),
                    };
                    let reply = if rb.load(Ordering::SeqCst) && addrs.contains(&f_bad) {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "factory filter rejected" }
                        })
                    } else {
                        let matched: Vec<Value> = logs
                            .iter()
                            .enumerate()
                            .filter(|(_, (_, addr, _, _))| addrs.is_empty() || addrs.contains(addr))
                            .map(|(idx, (blk, addr, topics, data))| {
                                json!({
                                    "address": format!("{addr:#x}"),
                                    "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                                    "data": format!("{}", AlloyBytes::from(data.clone())),
                                    "blockNumber": format!("{blk:#x}"),
                                    "blockHash": format!("{bh:#x}"),
                                    "transactionHash": format!("{:#x}", B256::repeat_byte(0xBB)),
                                    "transactionIndex": "0x0",
                                    "logIndex": format!("{idx:#x}"),
                                    "removed": false
                                })
                            })
                            .collect();
                        json!({ "jsonrpc": "2.0", "id": id, "result": matched })
                    }
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        ))
        .unwrap();
        let client = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(Chain::Base, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::RequireErpcChainPath,
            )
            .unwrap(),
        )
        .unwrap();

        let mk_venue = |factory: Address| super::ComposedDiscoveryVenue {
            protocol_id: hpm_domain::ProtocolId::UniswapV2,
            version: hpm_domain::ProtocolVersion::V2,
            chain: Chain::Base,
            pool_kind: PoolKindTag::UniV2,
            wire_abi: hpm_domain::SwapWireAbi::UniV2,
            discovery_adapter: hpm_protocols::amm_registry::DiscoveryAdapterKind::UniV2Factory,
            factory_or_vault: factory,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers: &[],
            default_fee_ppm: 3_000,
            base_gas_units: 90_000,
            per_step_gas_units: 0,
            singleton_group: 0,
            manifest_pinned: true,
        };
        let v1 = mk_venue(f1);
        let v2 = mk_venue(f2);
        let v_bad = mk_venue(f_bad);
        let plans = vec![
            ActiveVenuePlan {
                venue: &v1,
                persisted_wm: None,
                scan_from: 49_500,
                index_start: None,
                effective_state_view: None,
            },
            ActiveVenuePlan {
                venue: &v2,
                persisted_wm: None,
                scan_from: 49_500,
                index_start: None,
                effective_state_view: None,
            },
            ActiveVenuePlan {
                venue: &v_bad,
                persisted_wm: None,
                scan_from: 49_500,
                index_start: None,
                effective_state_view: None,
            },
        ];

        // 1. Happy path: all 3 UniV2 factories coalesce into ONE eth_getLogs request and route
        //    each log strictly back to its emitting factory!
        let routed =
            prefetch_coalesced_factory_logs(&client, Chain::Base, 50_000, 1_000, 64, &plans)
                .await
                .unwrap();
        assert_eq!(
            log_calls.load(Ordering::SeqCst),
            1,
            "3 factories sharing (scan_from, topic0) must coalesce into 1 eth_getLogs call"
        );
        assert_eq!(routed.get(&(f1, topic)).unwrap().as_ref().unwrap().len(), 1);
        assert_eq!(routed.get(&(f2, topic)).unwrap().as_ref().unwrap().len(), 1);
        assert_eq!(
            routed.get(&(f_bad, topic)).unwrap().as_ref().unwrap().len(),
            0
        );

        // 2. Partial failure path: when `f_bad` triggers `RpcCallFailed` in the coalesced request,
        //    per-factory fallback isolates `f_bad` (`Err(())`) while `f1` and `f2` still succeed!
        // Seven groups and seven members in the failing group force both six-slot
        // windows to refill. Each distinct scan start creates another group.
        let extra: Vec<_> = (1..=10)
            .map(|id| mk_venue(Address::repeat_byte(id)))
            .collect();
        let starts = std::iter::repeat_n(49_500, 4).chain(49_501..=49_506);
        let mut plans = plans;
        for (venue, scan_from) in extra.iter().zip(starts) {
            plans.push(ActiveVenuePlan {
                venue,
                persisted_wm: None,
                scan_from,
                index_start: None,
                effective_state_view: None,
            });
        }
        log_calls.store(0, Ordering::SeqCst);
        reject_bad.store(true, Ordering::SeqCst);
        let routed_fb =
            prefetch_coalesced_factory_logs(&client, Chain::Base, 50_000, 1_000, 64, &plans)
                .await
                .unwrap();
        assert_eq!(routed_fb.len(), plans.len());
        for venue in &extra {
            assert!(
                matches!(routed_fb.get(&(venue.factory_or_vault, topic)), Some(Ok(rows)) if rows.is_empty()),
                "healthy factories without events must still receive an empty result"
            );
        }
        assert_eq!(
            routed_fb.get(&(f1, topic)).unwrap().as_ref().unwrap().len(),
            1
        );
        assert_eq!(
            routed_fb.get(&(f2, topic)).unwrap().as_ref().unwrap().len(),
            1
        );
        assert!(
            routed_fb.get(&(f_bad, topic)).unwrap().is_err(),
            "failing factory must remain isolated as Err(()) without poisoning healthy siblings"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "loopback JSON-RPC regression test proving multi-factory ChunkLimitExhausted falls back to per-factory scans while single-factory exhaustion fails closed"
    )]
    async fn coalesced_factory_log_scan_falls_back_to_per_factory_on_chunk_limit_exhausted() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use super::{ActiveVenuePlan, prefetch_coalesced_factory_logs};
        use crate::IndexerError;

        let f1 = address!("000000000000000000000000000000000000F201");
        let f2 = address!("000000000000000000000000000000000000F202");
        let pair1 = address!("000000000000000000000000000000000000A201");
        let pair2 = address!("000000000000000000000000000000000000A202");
        let topic = uni_v2_abi::PairCreated::SIGNATURE_HASH;
        let bh = B256::repeat_byte(0x88);

        let multi_addr_calls = Arc::new(AtomicUsize::new(0));
        let single_addr_calls = Arc::new(AtomicUsize::new(0));
        let exhaust_f2_single = Arc::new(AtomicBool::new(false));

        let ev1 = uni_v2_abi::PairCreated {
            token0: BASE_WETH,
            token1: BASE_USDC,
            pair: pair1,
            _3: U256::from(1u64),
        }
        .encode_log_data();
        let ev2 = uni_v2_abi::PairCreated {
            token0: BASE_WETH,
            token1: BASE_USDC,
            pair: pair2,
            _3: U256::from(2u64),
        }
        .encode_log_data();

        let seeded = Arc::new(vec![
            (50_000u64, f1, ev1.topics().to_vec(), ev1.data.to_vec()),
            (50_000u64, f2, ev2.topics().to_vec(), ev2.data.to_vec()),
        ]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let multi_srv = Arc::clone(&multi_addr_calls);
        let single_srv = Arc::clone(&single_addr_calls);
        let exhaust_f2_srv = Arc::clone(&exhaust_f2_single);
        let seeded_srv = Arc::clone(&seeded);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mc = Arc::clone(&multi_srv);
                let sc = Arc::clone(&single_srv);
                let ef2 = Arc::clone(&exhaust_f2_srv);
                let logs = Arc::clone(&seeded_srv);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let body = loop {
                        let Ok(read) = stream.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        req.extend_from_slice(buf.get(..read).unwrap_or(&[]));
                        let txt = String::from_utf8_lossy(&req).into_owned();
                        if let Some((head, b)) = txt.split_once("\r\n\r\n") {
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if b.len() >= len {
                                break b.get(..len).unwrap_or("").to_owned();
                            }
                        }
                    };
                    let call: Value = serde_json::from_str(&body).unwrap();
                    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                    let params = call
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let flt = params.first().cloned().unwrap_or_else(|| json!({}));
                    let addrs: Vec<Address> = match flt.get("address") {
                        Some(Value::String(s)) => s.parse().ok().into_iter().collect(),
                        Some(Value::Array(arr)) => arr
                            .iter()
                            .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                            .collect(),
                        _ => Vec::new(),
                    };
                    let is_multi = addrs.len() > 1;
                    if is_multi {
                        mc.fetch_add(1, Ordering::SeqCst);
                    } else {
                        sc.fetch_add(1, Ordering::SeqCst);
                    }
                    let over_limit =
                        is_multi || (ef2.load(Ordering::SeqCst) && addrs.contains(&f2));
                    let reply = if over_limit {
                        // Upstream log-result limit error that forces `get_logs_adaptive` to halve
                        // down to 1 block and return `RpcError::ChunkLimitExhausted`.
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32005,
                                "message": "query returned more than 10000 results"
                            }
                        })
                    } else {
                        let matched: Vec<Value> = logs
                            .iter()
                            .enumerate()
                            .filter(|(_, (_, addr, _, _))| addrs.is_empty() || addrs.contains(addr))
                            .map(|(idx, (blk, addr, topics, data))| {
                                json!({
                                    "address": format!("{addr:#x}"),
                                    "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                                    "data": format!("{}", AlloyBytes::from(data.clone())),
                                    "blockNumber": format!("{blk:#x}"),
                                    "blockHash": format!("{bh:#x}"),
                                    "transactionHash": format!("{:#x}", B256::repeat_byte(0xCC)),
                                    "transactionIndex": "0x0",
                                    "logIndex": format!("{idx:#x}"),
                                    "removed": false
                                })
                            })
                            .collect();
                        json!({ "jsonrpc": "2.0", "id": id, "result": matched })
                    }
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::Base.chain_id().0
        ))
        .unwrap();
        let client = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(Chain::Base, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::RequireErpcChainPath,
            )
            .unwrap(),
        )
        .unwrap();

        let mk_venue = |factory: Address| super::ComposedDiscoveryVenue {
            protocol_id: hpm_domain::ProtocolId::UniswapV2,
            version: hpm_domain::ProtocolVersion::V2,
            chain: Chain::Base,
            pool_kind: PoolKindTag::UniV2,
            wire_abi: hpm_domain::SwapWireAbi::UniV2,
            discovery_adapter: hpm_protocols::amm_registry::DiscoveryAdapterKind::UniV2Factory,
            factory_or_vault: factory,
            registry_parent: None,
            router: None,
            lens_or_quoter: None,
            aux_address: None,
            fee_tiers: &[],
            default_fee_ppm: 3_000,
            base_gas_units: 90_000,
            per_step_gas_units: 0,
            singleton_group: 0,
            manifest_pinned: true,
        };
        let v1 = mk_venue(f1);
        let v2 = mk_venue(f2);
        let plans = vec![
            ActiveVenuePlan {
                venue: &v1,
                persisted_wm: None,
                scan_from: 50_000,
                index_start: None,
                effective_state_view: None,
            },
            ActiveVenuePlan {
                venue: &v2,
                persisted_wm: None,
                scan_from: 50_000,
                index_start: None,
                effective_state_view: None,
            },
        ];

        // 1. Combined 2-factory filter hits `RpcError::ChunkLimitExhausted` even for a 1-block
        //    range, while each individual factory fits under the limit: must fall back to
        //    per-factory scans and succeed with every factory's logs intact!
        let routed = prefetch_coalesced_factory_logs(&client, Chain::Base, 50_000, 1, 64, &plans)
            .await
            .expect("multi-factory ChunkLimitExhausted must fall back to per-factory scans");
        assert!(
            multi_addr_calls.load(Ordering::SeqCst) >= 1,
            "coalesced multi-factory probe must have been attempted first"
        );
        assert_eq!(
            single_addr_calls.load(Ordering::SeqCst),
            2,
            "per-factory fallback must scan both factories individually"
        );
        assert_eq!(routed.get(&(f1, topic)).unwrap().as_ref().unwrap().len(), 1);
        assert_eq!(routed.get(&(f2, topic)).unwrap().as_ref().unwrap().len(), 1);

        // 2. When a single factory itself exhausts 1-block chunk limits, both single-member and
        //    multi-member fallback paths must still fail closed with `ChunkLimitExhausted`.
        exhaust_f2_single.store(true, Ordering::SeqCst);
        let single_plan = vec![ActiveVenuePlan {
            venue: &v2,
            persisted_wm: None,
            scan_from: 50_000,
            index_start: None,
            effective_state_view: None,
        }];
        let err_single =
            prefetch_coalesced_factory_logs(&client, Chain::Base, 50_000, 1, 64, &single_plan)
                .await
                .expect_err("single-factory ChunkLimitExhausted must fail closed");
        assert!(
            matches!(
                err_single,
                IndexerError::Rpc(hpm_rpc::RpcError::ChunkLimitExhausted { .. })
            ),
            "expected ChunkLimitExhausted, got {err_single:?}"
        );
        let err_multi =
            prefetch_coalesced_factory_logs(&client, Chain::Base, 50_000, 1, 64, &plans)
                .await
                .expect_err(
                    "individual factory ChunkLimitExhausted during fallback must fail closed",
                );
        assert!(
            matches!(
                err_multi,
                IndexerError::Rpc(hpm_rpc::RpcError::ChunkLimitExhausted { .. })
            ),
            "expected ChunkLimitExhausted, got {err_multi:?}"
        );
    }
}
