//! Generalized RPC-Only Position & Pool Discovery Descriptors (`SPEC-05 §6`).
//!
//! Pure data descriptors (factory/registry contracts, event `topic0` hashes, and batched
//! `Multicall3` probe specs for balances, debts, rewards, NFTs, and vault shares across the
//! Top-50 `DeFi` catalog) — ZERO hardcoded wallet addresses (`ADR-010`), ZERO network/RPC calls!

use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, SolEvent};
use bytes::Bytes;
use hpm_domain::{Chain, ProtocolArchetype, ProtocolId, YieldComponentKind};
use hpm_pool_state::PoolKindTag;
use hpm_registry::ContractRegistry;
use serde::{Deserialize, Serialize};

use crate::abi::{
    aave_v3 as aave_v3_abi, aave_v4 as aave_v4_abi, beefy_clm as beefy_clm_abi,
    beefy_v7 as beefy_v7_abi, erc20 as erc20_abi, erc721 as erc721_abi, erc4626 as erc4626_abi,
    makina as makina_abi, makina_sm as makina_sm_abi, moonwell as moonwell_abi,
    multicall3 as mc3_abi, pendle as pendle_abi, solidly_cl as solidly_cl_abi,
    solidly_v2 as solidly_v2_abi, spectra as spectra_abi, tier2 as tier2_abi,
    uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
};
use crate::catalog::protocol_from_manifest_fields;
use crate::error::ProtocolError;

/// Indexed topic slot where an arbitrary wallet `owner` address appears in an EVM log filter.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EVM indexed-topic layout classification for eth_getLogs filters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerTopicSlot {
    /// Owner appears in `topic1`.
    Topic1,
    /// Owner appears in `topic2`.
    Topic2,
    /// Owner appears in `topic1` (outbound) OR `topic2` (inbound), e.g., ERC-20/721 `Transfer`.
    Topic1OrTopic2,
    /// Owner appears in `topic3` (e.g., Aave `Supply` / `Borrow` `onBehalfOf`).
    Topic3,
    /// Global factory / pool creation log (not filtered by owner).
    GlobalFactory,
}

/// Pure data specification for a bounded `eth_getLogs` event footprint scan (`SPEC-05 §6.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogTopicFilterSpec {
    /// Owning protocol family.
    pub protocol: ProtocolId,
    /// Canonical event name (`&'static str`, zero allocation).
    pub event_name: &'static str,
    /// Canonical 32-byte `keccak256` event `topic0` signature hash.
    pub topic0: B256,
    /// Indexed topic slot carrying the queried wallet address (or global factory event).
    pub owner_slot: OwnerTopicSlot,
}

/// Verified factory / registry deployment descriptor resolved from `contracts/manifest.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactoryDescriptor {
    /// Owning protocol family.
    pub protocol: ProtocolId,
    /// Deployment chain.
    pub chain: Chain,
    /// Manifest contract identifier (`ContractId` string shared via `Arc<str>` per `ADR-024`).
    pub manifest_contract_id: Arc<str>,
    /// Checksummed factory or registry address.
    pub address: Address,
    /// Archetype of this factory/registry contract.
    pub archetype: ProtocolArchetype,
    /// Optional creation event `topic0` emitted when child pools/markets are deployed.
    pub creation_event_topic0: Option<B256>,
    /// Optional `hpm-pool-state` `SoA` partition populated by children of this factory.
    pub pool_kind: Option<PoolKindTag>,
}

/// Closed taxonomy of batched `Multicall3` view probes (`SPEC-05 §6.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static probe taxonomy for RPC-only position and pool-state reconstruction"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// ERC-20 `balanceOf(owner)`.
    Erc20BalanceOf,
    /// ERC-721 `balanceOf(owner)` (NFT count).
    Erc721BalanceOf,
    /// CLMM NFPM `positions(tokenId)` (Uniswap v3 or Slipstream).
    ClmmPositionByTokenId,
    /// ERC-4626 `convertToAssets(shares)` / `totalAssets()` / `totalSupply()`.
    Erc4626Valuation,
    /// Beefy V7 `getPricePerFullShare()`.
    BeefyPricePerFullShare,
    /// Beefy CLM `previewWithdraw(shares)`.
    BeefyClmPreviewWithdraw,
    /// Aave v2/v3 `getUserAccountData(owner)`.
    AaveAccountData,
    /// Aave v3 `PoolDataProvider.getUserReserveData(asset, owner)`.
    AaveV3UserReserveData,
    /// Aave v4 `Spoke.getUserAccountData(owner)`.
    AaveV4SpokeAccountData,
    /// Aave v4 `Spoke.getUserPosition(reserveId, owner)`.
    AaveV4SpokePosition,
    /// Aave v4 `Spoke.getUserLastRiskPremium(owner)`.
    AaveV4RiskPremium,
    /// Moonwell `Comptroller.getAccountLiquidity(owner)`.
    MoonwellAccountLiquidity,
    /// Moonwell `MErc20Delegator.exchangeRateStored()` & `borrowBalanceStored(owner)`.
    MoonwellMTokenState,
    /// Moonwell `MultiRewardDistributor.getOutstandingRewardsForUser(owner)`.
    MoonwellRewardsOwed,
    /// Solidly Gauge `balanceOf(owner)` / `earned(owner)`.
    GaugePositionAndRewards,
    /// Pendle Market `readTokens()` / `expiry()` / `readState(router)`.
    PendleMarketSnapshot,
    /// Spectra `PrincipalToken.maturity()` / `getIBTRate()`.
    SpectraPrincipalSnapshot,
    /// Makina `Machine.lastTotalAum()` / `convertToAssets(shares)`.
    MakinaMachineSnapshot,
    /// Makina `SecurityModule.cooldownDuration()` / `convertToAssets(shares)`.
    MakinaSecurityModuleSnapshot,
    /// Uniswap v4 `StateView.getSlot0(poolId)` / `getLiquidity(poolId)`.
    UniV4PoolState,
    /// Uniswap v4 `PositionManager.getPoolAndPositionInfo(tokenId)`.
    UniV4PositionInfo,
    /// Morpho Blue `position(marketId, owner)` / `market(marketId)`.
    MorphoMarketPosition,
    /// Curve StableSwap-NG `get_virtual_price()`.
    CurveVirtualPrice,
    /// Lido `wstETH.stEthPerToken()`.
    LiquidStakingExchangeRate,
    /// Factory / registry enumeration probe (e.g. `FactoryRegistry.poolFactories()`).
    FactoryEnumeration,
}

/// Single read call inside a batched `Multicall3.aggregate3` discovery plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticallProbeCall {
    /// Target verified contract address.
    pub target: Address,
    /// Exact ABI-encoded read calldata.
    pub calldata: Bytes,
    /// Whether `Multicall3.aggregate3` should allow this probe to revert without failing the batch.
    pub allow_failure: bool,
    /// Owning protocol family.
    pub protocol: ProtocolId,
    /// Probe classification for deterministic response decoding.
    pub kind: ProbeKind,
    /// Yield/accounting attribution bucket associated with this probe.
    pub yield_tag: YieldComponentKind,
}

/// Complete generalized RPC-only discovery specification for ANY arbitrary wallet `owner` on
/// `chain` (`SPEC-05 §6` — zero hardcoded addresses, zero network I/O).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryProbeSpec {
    /// Target EVM chain.
    pub chain: Chain,
    /// Arbitrary queried wallet address (caller-supplied, never hardcoded).
    pub owner: Address,
    /// Event `topic0` filters for bounded chunked `eth_getLogs` footprint scanning.
    pub log_filters: Vec<LogTopicFilterSpec>,
    /// Verified factory / registry contracts on `chain` for child-pool/vault discovery.
    pub factories: Vec<FactoryDescriptor>,
    /// Pre-encoded batched `Multicall3.aggregate3` read probes ready for eRPC dispatch.
    pub multicall_probes: Vec<MulticallProbeCall>,
}

/// Returns the complete canonical catalog of event `topic0` log filters for arbitrary-wallet
/// position discovery and factory/pool indexing across the Top-50 protocols.
#[expect(
    clippy::too_many_lines,
    reason = "declarative static catalog of canonical EVM event topic0 filters across Top-50 protocols"
)]
#[must_use]
pub fn all_position_log_filters() -> Vec<LogTopicFilterSpec> {
    vec![
        LogTopicFilterSpec {
            protocol: ProtocolId::Weth,
            event_name: "ERC20.Transfer",
            topic0: erc20_abi::Transfer::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1OrTopic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV3,
            event_name: "ERC721.Transfer",
            topic0: erc721_abi::Transfer::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1OrTopic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::MetaMorpho,
            event_name: "ERC4626.Deposit",
            topic0: erc4626_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::MetaMorpho,
            event_name: "ERC4626.Withdraw",
            topic0: erc4626_abi::Withdraw::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic3,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyV2.PoolCreated",
            topic0: solidly_v2_abi::PoolCreated::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyV2.Sync",
            topic0: solidly_v2_abi::Sync::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyV2.Swap",
            topic0: solidly_v2_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyGauge.Deposit",
            topic0: solidly_v2_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeSlipstream,
            event_name: "Slipstream.PoolCreated",
            topic0: solidly_cl_abi::PoolCreated::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV2,
            event_name: "AaveV2.Deposit",
            topic0: aave_v3_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV3,
            event_name: "AaveV3.Supply",
            topic0: aave_v3_abi::Supply::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV3,
            event_name: "AaveV3.Borrow",
            topic0: aave_v3_abi::Borrow::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV3,
            event_name: "AaveV3.Withdraw",
            topic0: aave_v3_abi::Withdraw::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV3,
            event_name: "AaveV3.Repay",
            topic0: aave_v3_abi::Repay::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV4,
            event_name: "AaveV4.Supply",
            topic0: aave_v4_abi::Supply::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic3,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV4,
            event_name: "AaveV4.Borrow",
            topic0: aave_v4_abi::Borrow::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic3,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::MoonwellCore,
            event_name: "Moonwell.Mint",
            topic0: moonwell_abi::Mint::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::MoonwellCore,
            event_name: "Moonwell.Borrow",
            topic0: moonwell_abi::Borrow::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::BeefyClm,
            event_name: "BeefyCLM.Deposit",
            topic0: beefy_clm_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::PendleV4,
            event_name: "Pendle.CreateNewMarket",
            topic0: pendle_abi::CreateNewMarket::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::PendleV4,
            event_name: "Pendle.Swap",
            topic0: pendle_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::PendleV4,
            event_name: "Pendle.MintPyFromSy",
            topic0: pendle_abi::MintPyFromSy::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::SpectraV2,
            event_name: "Spectra.Mint",
            topic0: spectra_abi::Mint::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::Makina,
            event_name: "Makina.Deposit",
            topic0: makina_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV2,
            event_name: "UniswapV2.PairCreated",
            topic0: uni_v2_abi::PairCreated::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV2,
            event_name: "UniswapV2.Sync",
            topic0: uni_v2_abi::Sync::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV3,
            event_name: "UniswapV3.PoolCreated",
            topic0: uni_v3_abi::PoolCreated::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV3,
            event_name: "UniswapV3.Swap",
            topic0: uni_v3_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV4,
            event_name: "UniswapV4.Initialize",
            topic0: uni_v4_abi::Initialize::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV4,
            event_name: "UniswapV4.Swap",
            topic0: uni_v4_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV4,
            event_name: "UniswapV4.ModifyLiquidity",
            topic0: uni_v4_abi::ModifyLiquidity::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::CurveStableSwapNg,
            event_name: "CurveNG.PlainPoolDeployed",
            topic0: tier2_abi::PlainPoolDeployed::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::CurveStableSwapNg,
            event_name: "CurveNG.TokenExchange",
            topic0: tier2_abi::TokenExchange::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::BalancerV3,
            event_name: "BalancerV3.Swap",
            topic0: tier2_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::GlobalFactory,
        },
    ]
}

fn factory_event_and_pool_kind(
    protocol: ProtocolId,
    archetype: ProtocolArchetype,
    id_str: &str,
) -> (Option<B256>, Option<PoolKindTag>) {
    match protocol {
        ProtocolId::AeroMetaDex => match archetype {
            ProtocolArchetype::ClmmSolidly if id_str.contains("factory") => (
                Some(solidly_cl_abi::PoolCreated::SIGNATURE_HASH),
                Some(PoolKindTag::AeroCl),
            ),
            ProtocolArchetype::SolidlyAmm | ProtocolArchetype::SolidlyFactoryRegistry => (
                Some(solidly_v2_abi::PoolCreated::SIGNATURE_HASH),
                Some(PoolKindTag::AeroV2),
            ),
            // DynamicSwapFeeHook, gauge factories, etc. are returned for discovery wiring
            // without flagging them as pool-enumeration factories.
            _ => (None, None),
        },
        ProtocolId::UniswapV2
        | ProtocolId::SushiSwapV2
        | ProtocolId::PancakeSwapV2
        | ProtocolId::CamelotV2
        | ProtocolId::AlienBaseV2
        | ProtocolId::BaseSwapV2
        | ProtocolId::SwapBasedV2
        | ProtocolId::Fraxswap => (
            Some(uni_v2_abi::PairCreated::SIGNATURE_HASH),
            Some(PoolKindTag::UniV2),
        ),
        ProtocolId::AerodromeV2
        | ProtocolId::VelodromeV2
        | ProtocolId::RamsesV1
        | ProtocolId::Equalizer => (
            Some(solidly_v2_abi::PoolCreated::SIGNATURE_HASH),
            Some(PoolKindTag::AeroV2),
        ),
        ProtocolId::UniswapV3
        | ProtocolId::SushiSwapV3
        | ProtocolId::PancakeSwapV3
        | ProtocolId::KyberSwapElastic
        | ProtocolId::Ambient
        | ProtocolId::CamelotV3
        | ProtocolId::RamsesCl
        | ProtocolId::AlienBaseV3
        | ProtocolId::BaseSwapV3
        | ProtocolId::SwapBasedV3
        | ProtocolId::Ekubo => (
            Some(uni_v3_abi::PoolCreated::SIGNATURE_HASH),
            Some(PoolKindTag::UniV3),
        ),
        ProtocolId::AerodromeSlipstream | ProtocolId::VelodromeSlipstream => (
            Some(solidly_cl_abi::PoolCreated::SIGNATURE_HASH),
            Some(PoolKindTag::AeroCl),
        ),
        ProtocolId::UniswapV4 | ProtocolId::PancakeSwapInfinity => (
            Some(uni_v4_abi::Initialize::SIGNATURE_HASH),
            Some(PoolKindTag::UniV4),
        ),
        ProtocolId::CurveStableSwapNg
        | ProtocolId::CurveStableV1
        | ProtocolId::PancakeSwapStable => (
            Some(tier2_abi::PlainPoolDeployed::SIGNATURE_HASH),
            Some(PoolKindTag::CurveNg),
        ),
        ProtocolId::CurveCryptoSwap | ProtocolId::SpectraV2 => {
            (None, Some(PoolKindTag::CurveCrypto))
        }
        ProtocolId::BalancerV2 | ProtocolId::BalancerV3 | ProtocolId::CowAmm => {
            (None, Some(PoolKindTag::Balancer))
        }
        ProtocolId::Gyroscope => (None, Some(PoolKindTag::GyroElliptic)),
        ProtocolId::TraderJoeLb | ProtocolId::MaverickV1 | ProtocolId::MaverickV2 => {
            (None, Some(PoolKindTag::DiscreteBin))
        }
        ProtocolId::Dodo | ProtocolId::WooFi => (None, Some(PoolKindTag::ProactivePmm)),
        ProtocolId::FluidDex
        | ProtocolId::KyberSwapClassic
        | ProtocolId::SmarDex
        | ProtocolId::BancorV3
        | ProtocolId::CarbonDefi => (None, Some(PoolKindTag::ShiftedCp)),
        ProtocolId::PendleV4 => (
            Some(pendle_abi::CreateNewMarket::SIGNATURE_HASH),
            Some(PoolKindTag::Pendle),
        ),
        ProtocolId::Convex => (None, Some(PoolKindTag::Erc4626)),
        _ => (None, None),
    }
}

/// Extracts all verified factory & registry descriptors on `chain` directly from [`ContractRegistry`].
#[must_use]
pub fn factories_for_chain(registry: &ContractRegistry, chain: Chain) -> Vec<FactoryDescriptor> {
    let target_chain = chain.chain_id();
    let mut out = Vec::new();
    for entry in registry.iter_contracts() {
        if entry.chain_id != target_chain {
            continue;
        }
        let Some(protocol) =
            protocol_from_manifest_fields(&entry.protocol, &entry.version, entry.archetype)
        else {
            continue;
        };
        let id_str = entry.id.as_str();
        let is_factory_or_registry = id_str.contains("factory")
            || id_str.contains("registry")
            || id_str.contains("pool_manager")
            || id_str.contains("comptroller")
            || id_str.contains("dynamic_swap_fee_hook")
            || matches!(
                entry.archetype,
                ProtocolArchetype::SolidlyFactoryRegistry
                    | ProtocolArchetype::YieldTokenizationFactory
                    | ProtocolArchetype::LendingRegistry
                    | ProtocolArchetype::MakinaRegistry
                    | ProtocolArchetype::SingletonVaultAmm
            );
        if !is_factory_or_registry {
            continue;
        }

        let (creation_event_topic0, pool_kind) =
            factory_event_and_pool_kind(protocol, entry.archetype, id_str);

        out.push(FactoryDescriptor {
            protocol,
            chain,
            manifest_contract_id: Arc::from(id_str),
            address: entry.address,
            archetype: entry.archetype,
            creation_event_topic0,
            pool_kind,
        });
    }
    out
}

/// Builds a generalized RPC-only [`DiscoveryProbeSpec`] for ANY arbitrary `owner` on `chain`.
///
/// Resolves verified manifest deployments directly from `registry` (when `protocols` is empty,
/// covers all deployed protocols on `chain`).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `owner == Address::ZERO`.
pub fn build_chain_discovery_spec(
    registry: &ContractRegistry,
    chain: Chain,
    owner: Address,
    protocols: &[ProtocolId],
) -> Result<DiscoveryProbeSpec, ProtocolError> {
    if owner == Address::ZERO {
        return Err(ProtocolError::InvalidParameters(
            "discovery owner address must be non-zero",
        ));
    }

    let filter_set = |p: ProtocolId| protocols.is_empty() || protocols.contains(&p);
    let log_filters: Vec<LogTopicFilterSpec> = all_position_log_filters()
        .into_iter()
        .filter(|f| {
            filter_set(f.protocol)
                || f.event_name == "ERC20.Transfer"
                || f.event_name == "ERC721.Transfer"
        })
        .collect();
    let factories: Vec<FactoryDescriptor> = factories_for_chain(registry, chain)
        .into_iter()
        .filter(|f| filter_set(f.protocol))
        .collect();

    let mut multicall_probes = Vec::new();
    let target_chain = chain.chain_id();

    for entry in registry.iter_contracts() {
        if entry.chain_id != target_chain {
            continue;
        }
        let Some(protocol) =
            protocol_from_manifest_fields(&entry.protocol, &entry.version, entry.archetype)
        else {
            continue;
        };
        if !filter_set(protocol) {
            continue;
        }
        append_manifest_probes_for_contract(
            entry.address,
            entry.id.as_str(),
            protocol,
            entry.archetype,
            owner,
            &mut multicall_probes,
        );
    }

    Ok(DiscoveryProbeSpec {
        chain,
        owner,
        log_filters,
        factories,
        multicall_probes,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive dispatch generating Multicall3 probes across all manifest ProtocolArchetype variants"
)]
fn append_manifest_probes_for_contract(
    address: Address,
    contract_id: &str,
    protocol: ProtocolId,
    archetype: ProtocolArchetype,
    owner: Address,
    out: &mut Vec<MulticallProbeCall>,
) {
    match archetype {
        ProtocolArchetype::WrappedNative | ProtocolArchetype::LiquidStaking => {
            out.push(probe_erc20_balance(protocol, address, owner));
            if protocol == ProtocolId::Lido && contract_id == "lido_wsteth_eth" {
                out.push(MulticallProbeCall {
                    target: address,
                    calldata: Bytes::from(tier2_abi::stEthPerTokenCall {}.abi_encode()),
                    allow_failure: true,
                    protocol,
                    kind: ProbeKind::LiquidStakingExchangeRate,
                    yield_tag: YieldComponentKind::NativeYield,
                });
            }
        }
        ProtocolArchetype::Erc4626Vault => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(erc4626_abi::totalAssetsCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::Erc4626Valuation,
                yield_tag: YieldComponentKind::NativeYield,
            });
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(erc20_abi::totalSupplyCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::Erc4626Valuation,
                yield_tag: YieldComponentKind::NativeYield,
            });
        }
        ProtocolArchetype::AutoCompounderVault => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(beefy_v7_abi::getPricePerFullShareCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::BeefyPricePerFullShare,
                yield_tag: YieldComponentKind::NativeYield,
            });
        }
        ProtocolArchetype::LendingPool => {
            out.push(probe_aave_account_data(protocol, address, owner));
        }
        ProtocolArchetype::LendingSpoke => {
            out.push(probe_aave_v4_spoke_account(address, owner));
        }
        ProtocolArchetype::CompoundV2Lending => {
            out.push(probe_moonwell_account_liquidity(address, owner));
        }
        ProtocolArchetype::CompoundV2MToken => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(moonwell_abi::exchangeRateStoredCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::MoonwellMTokenState,
                yield_tag: YieldComponentKind::NativeYield,
            });
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(
                    moonwell_abi::borrowBalanceStoredCall { account: owner }.abi_encode(),
                ),
                allow_failure: true,
                protocol,
                kind: ProbeKind::MoonwellMTokenState,
                yield_tag: YieldComponentKind::BorrowInterestPaid,
            });
        }
        ProtocolArchetype::IncentiveDistributor if protocol == ProtocolId::MoonwellCore => {
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(
                    moonwell_abi::getOutstandingRewardsForUserCall { user: owner }.abi_encode(),
                ),
                allow_failure: true,
                protocol,
                kind: ProbeKind::MoonwellRewardsOwed,
                yield_tag: YieldComponentKind::IncentiveEmissions,
            });
        }
        ProtocolArchetype::Ve33Gauge => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(probe_gauge_earned(protocol, address, owner));
        }
        ProtocolArchetype::SolidlyFactoryRegistry => {
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(solidly_v2_abi::poolFactoriesCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::FactoryEnumeration,
                yield_tag: YieldComponentKind::Principal,
            });
        }
        ProtocolArchetype::ClmmV3 | ProtocolArchetype::ClmmSolidly
            if contract_id.contains("nfpm") =>
        {
            out.push(probe_erc721_balance(protocol, address, owner));
        }
        ProtocolArchetype::SingletonHookAmm if contract_id.contains("position_manager") => {
            out.push(probe_erc721_balance(protocol, address, owner));
        }
        ProtocolArchetype::YieldTokenizationMarket => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(pendle_abi::expiryCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::PendleMarketSnapshot,
                yield_tag: YieldComponentKind::NativeYield,
            });
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(pendle_abi::readTokensCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::PendleMarketSnapshot,
                yield_tag: YieldComponentKind::Principal,
            });
        }
        ProtocolArchetype::PrincipalToken if protocol == ProtocolId::SpectraV2 => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(spectra_abi::maturityCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::SpectraPrincipalSnapshot,
                yield_tag: YieldComponentKind::NativeYield,
            });
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(spectra_abi::getIBTRateCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::SpectraPrincipalSnapshot,
                yield_tag: YieldComponentKind::NativeYield,
            });
        }
        ProtocolArchetype::CowcentratedClmVault
        | ProtocolArchetype::StandardizedYield
        | ProtocolArchetype::PrincipalToken
        | ProtocolArchetype::YieldToken
        | ProtocolArchetype::SolidlyAmmPool
        | ProtocolArchetype::ConstantProductAmmPool => {
            out.push(probe_erc20_balance(protocol, address, owner));
        }
        ProtocolArchetype::StableSwapNgPool => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(tier2_abi::get_virtual_priceCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::CurveVirtualPrice,
                yield_tag: YieldComponentKind::SwapFees,
            });
        }
        ProtocolArchetype::MakinaMachineVault => {
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(makina_abi::lastTotalAumCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::MakinaMachineSnapshot,
                yield_tag: YieldComponentKind::NativeYield,
            });
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(makina_abi::shareTokenCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::MakinaMachineSnapshot,
                yield_tag: YieldComponentKind::Principal,
            });
        }
        ProtocolArchetype::MakinaSecurityModule => {
            out.push(probe_erc20_balance(protocol, address, owner));
            out.push(MulticallProbeCall {
                target: address,
                calldata: Bytes::from(makina_sm_abi::cooldownDurationCall {}.abi_encode()),
                allow_failure: true,
                protocol,
                kind: ProbeKind::MakinaSecurityModuleSnapshot,
                yield_tag: YieldComponentKind::ProtocolFeesPaid,
            });
        }
        _ => {}
    }
}

/// Builds an ERC-20 `balanceOf(owner)` probe.
#[must_use]
pub fn probe_erc20_balance(
    protocol: ProtocolId,
    token: Address,
    owner: Address,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: token,
        calldata: Bytes::from(erc20_abi::balanceOfCall { account: owner }.abi_encode()),
        allow_failure: true,
        protocol,
        kind: ProbeKind::Erc20BalanceOf,
        yield_tag: YieldComponentKind::Principal,
    }
}

/// Builds an ERC-721 `balanceOf(owner)` probe.
#[must_use]
pub fn probe_erc721_balance(
    protocol: ProtocolId,
    nfpm: Address,
    owner: Address,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: nfpm,
        calldata: Bytes::from(erc721_abi::balanceOfCall { owner }.abi_encode()),
        allow_failure: true,
        protocol,
        kind: ProbeKind::Erc721BalanceOf,
        yield_tag: YieldComponentKind::Principal,
    }
}

/// Builds a CLMM NFPM `positions(tokenId)` probe (works for Uniswap v3 & Slipstream NFPM).
#[must_use]
pub fn probe_clmm_position(
    protocol: ProtocolId,
    nfpm: Address,
    token_id: U256,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: nfpm,
        calldata: Bytes::from(uni_v3_abi::positionsCall { tokenId: token_id }.abi_encode()),
        allow_failure: true,
        protocol,
        kind: ProbeKind::ClmmPositionByTokenId,
        yield_tag: YieldComponentKind::SwapFees,
    }
}

/// Builds an Aave v2/v3 `getUserAccountData(owner)` probe.
#[must_use]
pub fn probe_aave_account_data(
    protocol: ProtocolId,
    pool: Address,
    owner: Address,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: pool,
        calldata: Bytes::from(aave_v3_abi::getUserAccountDataCall { user: owner }.abi_encode()),
        allow_failure: true,
        protocol,
        kind: ProbeKind::AaveAccountData,
        yield_tag: YieldComponentKind::NativeYield,
    }
}

/// Builds an Aave v4 `Spoke.getUserAccountData(owner)` probe.
#[must_use]
pub fn probe_aave_v4_spoke_account(spoke: Address, owner: Address) -> MulticallProbeCall {
    MulticallProbeCall {
        target: spoke,
        calldata: Bytes::from(aave_v4_abi::getUserAccountDataCall { user: owner }.abi_encode()),
        allow_failure: true,
        protocol: ProtocolId::AaveV4,
        kind: ProbeKind::AaveV4SpokeAccountData,
        yield_tag: YieldComponentKind::NativeYield,
    }
}

/// Builds a Moonwell `Comptroller.getAccountLiquidity(owner)` probe.
#[must_use]
pub fn probe_moonwell_account_liquidity(
    comptroller: Address,
    owner: Address,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: comptroller,
        calldata: Bytes::from(
            moonwell_abi::getAccountLiquidityCall { account: owner }.abi_encode(),
        ),
        allow_failure: true,
        protocol: ProtocolId::MoonwellCore,
        kind: ProbeKind::MoonwellAccountLiquidity,
        yield_tag: YieldComponentKind::NativeYield,
    }
}

/// Builds a Solidly Gauge `earned(owner)` reward probe (`YieldComponentKind::IncentiveEmissions`).
#[must_use]
pub fn probe_gauge_earned(
    protocol: ProtocolId,
    gauge: Address,
    owner: Address,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: gauge,
        calldata: Bytes::from(solidly_v2_abi::earnedCall { account: owner }.abi_encode()),
        allow_failure: true,
        protocol,
        kind: ProbeKind::GaugePositionAndRewards,
        yield_tag: YieldComponentKind::IncentiveEmissions,
    }
}

/// Builds Uniswap v4 `StateView.getSlot0(poolId)` and `getLiquidity(poolId)` probes.
#[must_use]
pub fn probe_univ4_pool_state(state_view: Address, pool_id: B256) -> [MulticallProbeCall; 2] {
    [
        MulticallProbeCall {
            target: state_view,
            calldata: Bytes::from(uni_v4_abi::getSlot0Call { poolId: pool_id }.abi_encode()),
            allow_failure: true,
            protocol: ProtocolId::UniswapV4,
            kind: ProbeKind::UniV4PoolState,
            yield_tag: YieldComponentKind::SwapFees,
        },
        MulticallProbeCall {
            target: state_view,
            calldata: Bytes::from(uni_v4_abi::getLiquidityCall { poolId: pool_id }.abi_encode()),
            allow_failure: true,
            protocol: ProtocolId::UniswapV4,
            kind: ProbeKind::UniV4PoolState,
            yield_tag: YieldComponentKind::SwapFees,
        },
    ]
}

/// Builds a Morpho Blue `position(marketId, owner)` probe.
#[must_use]
pub fn probe_morpho_position(
    morpho_blue: Address,
    market_id: B256,
    owner: Address,
) -> MulticallProbeCall {
    MulticallProbeCall {
        target: morpho_blue,
        calldata: Bytes::from(
            tier2_abi::positionCall {
                id: market_id,
                user: owner,
            }
            .abi_encode(),
        ),
        allow_failure: true,
        protocol: ProtocolId::MorphoBlue,
        kind: ProbeKind::MorphoMarketPosition,
        yield_tag: YieldComponentKind::NativeYield,
    }
}

/// Encodes a slice of [`MulticallProbeCall`]s into canonical `Multicall3.aggregate3` calldata
/// ready for a single `eth_call` at a pinned `EIP-1898` block hash.
#[must_use]
pub fn encode_multicall3_aggregate3(probes: &[MulticallProbeCall]) -> Bytes {
    let mut calls = Vec::with_capacity(probes.len());
    for probe in probes {
        calls.push(mc3_abi::Call3 {
            target: probe.target,
            allowFailure: probe.allow_failure,
            callData: alloy_primitives::Bytes::from(Bytes::clone(&probe.calldata)),
        });
    }
    Bytes::from(mc3_abi::aggregate3Call { calls }.abi_encode())
}
