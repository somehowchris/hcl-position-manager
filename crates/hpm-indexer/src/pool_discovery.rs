//! Full-width strictly RPC-only factory-driven pool discovery (`ADR-001`, `SPEC-06 §4`).
//!
//! Enumerates verified factory, registry, singleton, and vault contracts from
//! `contracts/manifest.toml` across Base, Ethereum Mainnet, Optimism, and Arbitrum via:
//! - Batched EIP-1898-pinned `Multicall3` factory view enumeration (`allPairsLength`/`allPairs`,
//!   `allPoolsLength`/`allPools`, Curve `pool_count`/`pool_list`, Uniswap v3 canonical hub-pair
//!   `getPool`, and ERC-4626 `asset()`).
//! - Adaptive bounded `eth_getLogs` scans (`PairCreated`, `PoolCreated`, `UniV4.Initialize`,
//!   `PlainPoolDeployed`, `MetaPoolDeployed`, `PoolRegistered`, `PoolInitialized`,
//!   `CreateNewMarket`) with resumable per-factory block watermarks in [`IndexerStore`].
//! - Batched pinned `Multicall3` ERC-20 `decimals()` metadata resolution and chain hub-token
//!   classification.
//! - Non-zero CLMM active tick-bitmap windows (`DEFAULT_ACTIVE_TICK_WINDOW_WORDS`) and
//!   deterministic per-pool fee caps ready for [`crate::HydrationStrictness::FailClosed`].

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256, address};
use alloy_sol_types::{SolCall, SolEvent};
use bytes::Bytes;
use hpm_domain::{Chain, ProtocolArchetype, ProtocolId};
use hpm_pool_state::soa::{PPM_DENOMINATOR, bps_to_ppm};
use hpm_pool_state::{
    AddressBytes, CustodyKind, HookPolicy, PoolKindTag, SolidlyCurveKind, TokenFlags, UniV4PoolKey,
    VaultPauseState,
};
use hpm_protocols::abi::{
    erc4626 as erc4626_abi, pendle as pendle_abi, solidly_cl as solidly_cl_abi,
    solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi,
};
use hpm_protocols::discovery::{FactoryDescriptor, factories_for_chain};
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, LogScanRequest, MulticallFailurePolicy,
    MulticallRequest, MulticallResult, SnapshotHeader,
};

use crate::abi_ext::{balancer_ext, curve_ng_ext, erc20_ext, solidly_v2_ext, univ2_ext, univ3_ext};
use crate::error::IndexerError;
use crate::hydration::{
    BalancerVaultBinding, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, HubTokenClass, PoolSeed, TokenSeed,
    UNIV4_DYNAMIC_FEE_FLAG,
};
use crate::store::{
    ArchivedPoolSeedPayload, IndexerStore, PersistedDiscoveredPool, PersistedDiscoveredToken,
    PersistedFactoryCreation,
};

/// Default maximum pools enumerated per factory when not overridden by caller or CLI flags.
pub const DEFAULT_MAX_POOLS_PER_FACTORY: usize = 64;

/// Default historical block lookback window used for log-only factories when no persisted
/// watermark and no explicit `from_block` are supplied.
pub const DEFAULT_DISCOVERY_LOG_LOOKBACK_BLOCKS: u64 = 20_000;

/// Conservative fail-closed fee cap for Curve StableSwap-NG pools (`1% = 10_000 ppm`), validated
/// strictly against exact onchain `curve_fee_to_ppm_ceil(fee, offpeg_fee_multiplier)` during
/// Pass-1 hydration.
const DEFAULT_CURVE_FEE_CAP_PPM: u32 = 10_000;

/// Conservative fail-closed fee cap for Balancer pools (`1% = 10_000 ppm`), validated strictly
/// against exact onchain `swapFeePercentage` during Pass-1 hydration.
const DEFAULT_BALANCER_FEE_CAP_PPM: u32 = 10_000;

/// Conservative fail-closed fee cap for Pendle markets (`5% = 50_000 ppm`), validated strictly
/// against exact onchain `lnFeeRateRoot` during Pass-1 hydration.
const DEFAULT_PENDLE_FEE_CAP_PPM: u32 = 50_000;

/// Default `UniV2` pair gas overhead estimate.
const DEFAULT_UNIV2_GAS_OVERHEAD: u32 = 90_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenCachePolicy {
    ReuseCached,
    FullRescan,
}

/// Configuration for [`discover_chain_pools`].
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
        }
    }
}

/// Complete RPC-discovered token metadata, multi-protocol [`PoolSeed`]s, and fail-closed fee caps
/// ready for [`crate::hydrate_pool_snapshot_with`].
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

/// Discovers pools across all manifest-verified factories, singletons, vaults, and flagship pools
/// on `config.chain` using strictly RPC-only pinned reads (`ADR-001`).
///
/// When `store` is `Some`, resumes per-factory watermarks, merges previously persisted discovered
/// pool/token records, and persists newly discovered seeds & updated watermarks atomically.
///
/// # Errors
///
/// Returns [`IndexerError`] on RPC failure, store persistence failure, or chain mismatch.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates multi-protocol RPC-only factory enumeration, log scanning, metadata hydration, ERC-20 resolution, and redb persistence"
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

    // 1. Load previously persisted discovered pools (unless `full_rescan` is requested).
    let mut seed_records: BTreeMap<[u8; 32], PersistedDiscoveredPool> = BTreeMap::new();
    let mut cached_pools_loaded: usize = 0;
    if !config.full_rescan
        && let Some(st) = store
    {
        for mut rec in st.load_discovered_pools(chain)? {
            ensure_clmm_tick_window(&mut rec.seed, tick_window);
            let key = rec.seed.storage_key_hash();
            seed_records.insert(key, rec);
            cached_pools_loaded = cached_pools_loaded.saturating_add(1);
        }
    }

    let state_view_addr = resolve_chain_univ4_state_view(registry, chain);
    let pendle_router_addr = resolve_chain_pendle_router(registry, chain).unwrap_or(Address::ZERO);

    let factories = factories_for_chain(registry, chain);
    let mut factories_scanned: usize = 0;
    let mut factories_resumed: usize = 0;
    let mut newly_persisted: Vec<PersistedDiscoveredPool> = Vec::new();
    let mut watermarks_to_save: Vec<(Address, u64)> = Vec::new();

    // 2. Enumerate verified pool factories via pinned Multicall3 views + bounded eth_getLogs.
    for factory in &factories {
        let Some(pool_kind) = factory.pool_kind else {
            continue;
        };
        if factory.archetype == ProtocolArchetype::SolidlyFactoryRegistry {
            continue;
        }
        factories_scanned = factories_scanned.saturating_add(1);

        let persisted_wm = if config.full_rescan {
            None
        } else if let Some(st) = store {
            st.get_factory_watermark(chain, factory.address)?
        } else {
            None
        };
        if persisted_wm.is_some() && config.from_block.is_none() {
            factories_resumed = factories_resumed.saturating_add(1);
        }

        let scan_from = config.from_block.unwrap_or_else(|| {
            persisted_wm.map_or_else(
                || {
                    header
                        .block_number
                        .saturating_sub(config.default_log_lookback_blocks)
                },
                |wm| wm.saturating_add(1),
            )
        });

        let discovered = discover_from_factory(
            client,
            header,
            factory,
            pool_kind,
            FactoryScanParams {
                chain,
                scan_from,
                max_per_factory,
                tick_window,
                initial_log_chunk_size: config.initial_log_chunk_size,
                state_view_addr,
                pendle_router_addr,
                has_persisted_watermark: persisted_wm.is_some() && !config.full_rescan,
            },
        )
        .await?;

        for rec in discovered {
            let key = rec.seed.storage_key_hash();
            if let std::collections::btree_map::Entry::Vacant(slot) = seed_records.entry(key) {
                newly_persisted.push(PersistedDiscoveredPool {
                    discovered_block: rec.discovered_block,
                    factory_address: rec.factory_address,
                    fee_cap_ppm: rec.fee_cap_ppm,
                    seed: ArchivedPoolSeedPayload::from_seed(&rec.seed.into_seed()),
                });
                if let Some(last) = newly_persisted.last() {
                    slot.insert(PersistedDiscoveredPool {
                        discovered_block: last.discovered_block,
                        factory_address: last.factory_address,
                        fee_cap_ppm: last.fee_cap_ppm,
                        seed: ArchivedPoolSeedPayload::from_seed(
                            &ArchivedPoolSeedPayload::from_seed(&reconstruct_seed_ref(&last.seed))
                                .into_seed(),
                        ),
                    });
                }
            }
        }
        watermarks_to_save.push((factory.address, header.block_number));
    }

    // 3. Discover manifest-verified ERC-4626 vaults and flagship sample pools on `chain`.
    let manifest_seeds = discover_manifest_direct_pools(
        client,
        header,
        registry,
        chain,
        tick_window,
        pendle_router_addr,
    )
    .await?;
    for rec in manifest_seeds {
        let key = rec.seed.storage_key_hash();
        if let std::collections::btree_map::Entry::Vacant(slot) = seed_records.entry(key) {
            let seed_val = rec.seed.into_seed();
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

    // 4. Persist newly discovered pool seeds and updated factory watermarks in `IndexerStore`.
    if let Some(st) = store {
        if !newly_persisted.is_empty() {
            st.upsert_discovered_pools(chain, &newly_persisted)?;
        }
        for (factory_addr, wm_block) in watermarks_to_save {
            st.set_factory_watermark(chain, factory_addr, wm_block)?;
        }
    }

    // 5. Materialize deduplicated `PoolSeed`s + per-pool fail-closed `fee_caps`.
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
        }
        pools.push(seed);
    }
    if !pools.is_empty() {
        // Always include the chain's native gas token (`CustodyKind::Native`) so `ConvexRouter`
        // Stage-3 discontinuous gas pricing can value execution wei even when every discovered
        // pool pairs ERC-20 tokens (for example WETH/USDC).
        token_addrs.insert(Address::ZERO);
    }

    // 6. Resolve real ERC-20 metadata (`decimals()`) via batched pinned Multicall3 + cache.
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
    })
}

#[derive(Clone, Copy)]
struct FactoryScanParams {
    chain: Chain,
    scan_from: u64,
    max_per_factory: usize,
    tick_window: u16,
    initial_log_chunk_size: u64,
    state_view_addr: Option<Address>,
    pendle_router_addr: Address,
    has_persisted_watermark: bool,
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatches factory discovery across all 8 factory-deployed PoolKindTag families"
)]
async fn discover_from_factory(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: &FactoryDescriptor,
    pool_kind: PoolKindTag,
    params: FactoryScanParams,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let mut out = Vec::new();
    match pool_kind {
        PoolKindTag::UniV2 => {
            let mut addrs = BTreeSet::new();
            if !params.has_persisted_watermark {
                let view_pairs = enumerate_indexed_factory(
                    client,
                    header,
                    factory.address,
                    univ2_ext::allPairsLengthCall {}.abi_encode(),
                    |idx| {
                        univ2_ext::allPairsCall {
                            index: U256::from(idx),
                        }
                        .abi_encode()
                    },
                    params.max_per_factory,
                )
                .await?;
                addrs.extend(view_pairs);
            }
            let log_pairs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                uni_v2_abi::PairCreated::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            for log in log_pairs {
                if addrs.len() >= params.max_per_factory {
                    break;
                }
                if let Ok(ev) = uni_v2_abi::PairCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pair.is_zero()
                {
                    addrs.insert(ev.pair);
                }
            }
            let pair_list: Vec<Address> = addrs.into_iter().take(params.max_per_factory).collect();
            out.extend(probe_univ2_pairs(client, header, factory.address, &pair_list).await?);
        }
        PoolKindTag::AeroV2 => {
            let mut addrs = BTreeSet::new();
            if !params.has_persisted_watermark {
                let view_pools = enumerate_indexed_factory(
                    client,
                    header,
                    factory.address,
                    solidly_v2_abi::allPoolsLengthCall {}.abi_encode(),
                    |idx| {
                        solidly_v2_ext::allPoolsCall {
                            index: U256::from(idx),
                        }
                        .abi_encode()
                    },
                    params.max_per_factory,
                )
                .await?;
                addrs.extend(view_pools);
            }
            let logs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                solidly_v2_abi::PoolCreated::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            for log in logs {
                if addrs.len() >= params.max_per_factory {
                    break;
                }
                if let Ok(ev) = solidly_v2_abi::PoolCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    addrs.insert(ev.pool);
                }
            }
            let list: Vec<Address> = addrs.into_iter().take(params.max_per_factory).collect();
            out.extend(probe_solidly_v2_pools(client, header, factory.address, &list).await?);
        }
        PoolKindTag::UniV3 => {
            let mut addrs = BTreeSet::new();
            if !params.has_persisted_watermark {
                let hub_pools = probe_univ3_hub_pools(
                    client,
                    header,
                    factory.address,
                    params.chain,
                    params.max_per_factory,
                )
                .await?;
                addrs.extend(hub_pools);
            }
            let logs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                uni_v3_abi::PoolCreated::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            for log in logs {
                if addrs.len() >= params.max_per_factory {
                    break;
                }
                if let Ok(ev) = uni_v3_abi::PoolCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    addrs.insert(ev.pool);
                }
            }
            let list: Vec<Address> = addrs.into_iter().take(params.max_per_factory).collect();
            out.extend(
                probe_clmm_pools(
                    client,
                    header,
                    factory.address,
                    PoolKindTag::UniV3,
                    &list,
                    params.tick_window,
                )
                .await?,
            );
        }
        PoolKindTag::AeroCl => {
            let mut addrs = BTreeSet::new();
            if !params.has_persisted_watermark {
                let view_pools = enumerate_indexed_factory(
                    client,
                    header,
                    factory.address,
                    crate::abi_ext::slipstream_ext::allPoolsLengthCall {}.abi_encode(),
                    |idx| {
                        crate::abi_ext::slipstream_ext::allPoolsCall {
                            index: U256::from(idx),
                        }
                        .abi_encode()
                    },
                    params.max_per_factory,
                )
                .await?;
                addrs.extend(view_pools);
            }
            let logs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                solidly_cl_abi::PoolCreated::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            for log in logs {
                if addrs.len() >= params.max_per_factory {
                    break;
                }
                if let Ok(ev) = solidly_cl_abi::PoolCreated::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    addrs.insert(ev.pool);
                }
            }
            let list: Vec<Address> = addrs.into_iter().take(params.max_per_factory).collect();
            out.extend(
                probe_clmm_pools(
                    client,
                    header,
                    factory.address,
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
            let logs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                uni_v4_abi::Initialize::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            for log in logs {
                if out.len() >= params.max_per_factory {
                    break;
                }
                let Ok(ev) = uni_v4_abi::Initialize::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) else {
                    continue;
                };
                // Admit strictly hookless static-fee UniV4 pools automatically under FailClosed;
                // hooked / dynamic-fee pools require explicit caller allowlisting.
                let fee_u32 = ev.fee.to::<u32>();
                let spacing_i32 = ev.tickSpacing.as_i32();
                if !ev.hooks.is_zero()
                    || (fee_u32 & UNIV4_DYNAMIC_FEE_FLAG) != 0
                    || fee_u32 >= PPM_DENOMINATOR
                    || spacing_i32 <= 0
                {
                    continue;
                }
                let pool_key = UniV4PoolKey {
                    currency0: AddressBytes::from(ev.currency0),
                    currency1: AddressBytes::from(ev.currency1),
                    fee: fee_u32,
                    tick_spacing: spacing_i32,
                    hooks: AddressBytes::from(ev.hooks),
                };
                out.push(PersistedDiscoveredPool {
                    discovered_block: log.block_number.unwrap_or(header.block_number),
                    factory_address: AddressBytes::from(factory.address),
                    fee_cap_ppm: fee_u32,
                    seed: ArchivedPoolSeedPayload::UniV4 {
                        state_view: AddressBytes::from(state_view),
                        pool_manager: AddressBytes::from(factory.address),
                        pool_key,
                        hook_policy: HookPolicy::Hookless,
                        tick_window_words: params.tick_window,
                        expected_codehash: None,
                    },
                });
            }
        }
        PoolKindTag::CurveNg => {
            let mut addrs = BTreeSet::new();
            if !params.has_persisted_watermark {
                let view_pools = enumerate_indexed_factory(
                    client,
                    header,
                    factory.address,
                    curve_ng_ext::pool_countCall {}.abi_encode(),
                    |idx| {
                        curve_ng_ext::pool_listCall {
                            index: U256::from(idx),
                        }
                        .abi_encode()
                    },
                    params.max_per_factory,
                )
                .await?;
                addrs.extend(view_pools);
            }
            let list: Vec<Address> = addrs.into_iter().take(params.max_per_factory).collect();
            out.extend(probe_curve_ng_pools(client, header, factory.address, &list).await?);
        }
        PoolKindTag::Balancer => {
            let logs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                balancer_ext::PoolInitialized::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            let mut pool_addrs = BTreeSet::new();
            for log in logs {
                if pool_addrs.len() >= params.max_per_factory {
                    break;
                }
                if let Ok(ev) = balancer_ext::PoolInitialized::decode_raw_log(
                    log.topics().iter().copied(),
                    &log.data().data,
                ) && !ev.pool.is_zero()
                {
                    pool_addrs.insert(ev.pool);
                }
            }
            let list: Vec<Address> = pool_addrs
                .into_iter()
                .take(params.max_per_factory)
                .collect();
            out.extend(probe_balancer_v3_pools(client, header, factory.address, &list).await?);
        }
        PoolKindTag::Pendle => {
            let logs = scan_factory_logs(
                client,
                params.chain,
                factory.address,
                pendle_abi::CreateNewMarket::SIGNATURE_HASH,
                params.scan_from,
                header.block_number,
                params.initial_log_chunk_size,
            )
            .await?;
            let mut markets: Vec<(Address, i128, u64)> = Vec::new();
            let mut seen = BTreeSet::new();
            for log in logs {
                if markets.len() >= params.max_per_factory {
                    break;
                }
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
                    factory.address,
                    params.pendle_router_addr,
                    &markets,
                )
                .await?,
            );
        }
        PoolKindTag::Erc4626 => {}
    }
    Ok(out)
}

#[expect(
    clippy::too_many_lines,
    reason = "probes verified manifest ERC-4626 vaults and flagship sample pools across all families"
)]
async fn discover_manifest_direct_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    registry: &ContractRegistry,
    chain: Chain,
    tick_window: u16,
    pendle_router: Address,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let target_cid = chain.chain_id();
    let mut vaults: Vec<(Address, Option<B256>)> = Vec::new();
    let mut v2_samples: Vec<(Address, Option<B256>)> = Vec::new();
    let mut v3_samples: Vec<(Address, Option<B256>)> = Vec::new();
    let mut aero_cl_samples: Vec<(Address, Option<B256>)> = Vec::new();
    let mut curve_samples: Vec<(Address, Option<B256>)> = Vec::new();
    let mut pendle_samples: Vec<(Address, Option<B256>)> = Vec::new();

    for entry in registry.iter_contracts() {
        if entry.chain_id != target_cid {
            continue;
        }
        let id = entry.id.as_str();
        // Skip implementation template contracts (only index live vaults & deployed sample pools).
        if id.contains("_impl_") {
            continue;
        }
        let codehash = (!entry.codehash.is_zero()).then_some(entry.codehash);
        match entry.archetype {
            ProtocolArchetype::Erc4626Vault => vaults.push((entry.address, codehash)),
            ProtocolArchetype::ConstantProductAmmPool => v2_samples.push((entry.address, codehash)),
            ProtocolArchetype::ClmmV3Pool => v3_samples.push((entry.address, codehash)),
            ProtocolArchetype::ClmmSolidlyPool => aero_cl_samples.push((entry.address, codehash)),
            ProtocolArchetype::StableSwapNgPool => curve_samples.push((entry.address, codehash)),
            ProtocolArchetype::YieldTokenizationMarket => {
                pendle_samples.push((entry.address, codehash));
            }
            _ => {}
        }
    }

    let mut out = Vec::new();

    // Probe ERC-4626 vaults via pinned `asset()` Multicall3
    if !vaults.is_empty() {
        let reqs: Vec<MulticallRequest> = vaults
            .iter()
            .map(|(v, _)| mc_allow(*v, erc4626_abi::assetCall {}.abi_encode()))
            .collect();
        let results = client.multicall3_pinned(header, &reqs).await?;
        for ((vault, _codehash), res) in vaults.iter().zip(results.iter()) {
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
                        vault: AddressBytes::from(*vault),
                        asset: AddressBytes::from(asset),
                        share: AddressBytes::from(*vault),
                        entry_fee_bps: 0,
                        exit_fee_bps: 0,
                        pause_state: VaultPauseState::Active,
                        expected_codehash: None,
                    },
                });
            }
        }
    }

    if !v2_samples.is_empty() {
        let addrs: Vec<Address> = v2_samples.iter().map(|(a, _)| *a).collect();
        out.extend(probe_univ2_pairs(client, header, Address::ZERO, &addrs).await?);
    }
    if !v3_samples.is_empty() {
        let addrs: Vec<Address> = v3_samples.iter().map(|(a, _)| *a).collect();
        out.extend(
            probe_clmm_pools(
                client,
                header,
                Address::ZERO,
                PoolKindTag::UniV3,
                &addrs,
                tick_window,
            )
            .await?,
        );
    }
    if !aero_cl_samples.is_empty() {
        let addrs: Vec<Address> = aero_cl_samples.iter().map(|(a, _)| *a).collect();
        out.extend(
            probe_clmm_pools(
                client,
                header,
                Address::ZERO,
                PoolKindTag::AeroCl,
                &addrs,
                tick_window,
            )
            .await?,
        );
    }
    if !curve_samples.is_empty() {
        let addrs: Vec<Address> = curve_samples.iter().map(|(a, _)| *a).collect();
        out.extend(probe_curve_ng_pools(client, header, Address::ZERO, &addrs).await?);
    }
    if !pendle_samples.is_empty() {
        let mkts: Vec<(Address, i128, u64)> = pendle_samples
            .iter()
            .map(|(a, _)| (*a, 1_000_000_000_000_000_000_i128, header.block_number))
            .collect();
        out.extend(
            probe_pendle_markets(client, header, Address::ZERO, pendle_router, &mkts).await?,
        );
    }

    Ok(out)
}

async fn enumerate_indexed_factory<F>(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    len_calldata: Vec<u8>,
    item_calldata: F,
    max_pools: usize,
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
    let total = usize::try_from(total_u256).unwrap_or(max_pools);
    let count = total.min(max_pools);
    if count == 0 {
        return Ok(Vec::new());
    }
    let reqs: Vec<MulticallRequest> = (0..count)
        .map(|i| mc_allow(factory, item_calldata(i)))
        .collect();
    let results = client.multicall3_pinned(header, &reqs).await?;
    let mut out = Vec::with_capacity(results.len());
    for res in results {
        if !res.succeeded {
            continue;
        }
        if let Ok(addr) = univ2_ext::allPairsCall::abi_decode_returns(res.return_data.as_ref())
            && !addr.is_zero()
        {
            out.push(addr);
        }
    }
    Ok(out)
}

async fn probe_univ3_hub_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    chain: Chain,
    max_pools: usize,
) -> Result<Vec<Address>, IndexerError> {
    let hubs = canonical_hubs_for_chain(chain);
    let fee_tiers: [u32; 4] = [100, 500, 3_000, 10_000];
    let mut reqs = Vec::new();
    for (i, a) in hubs.iter().enumerate() {
        for b in hubs.iter().skip(i.saturating_add(1)) {
            for fee in fee_tiers {
                if let Ok(fee_u24) = alloy_primitives::Uint::<24, 1>::try_from(fee) {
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
    let results = client.multicall3_pinned(header, &reqs).await?;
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
        Err(hpm_rpc::RpcError::RpcCallFailed { .. }) => Ok(Vec::new()),
        Err(err) => Err(IndexerError::Rpc(err)),
    }
}

async fn probe_univ2_pairs(
    client: &ErpcClient,
    header: &SnapshotHeader,
    factory: Address,
    pairs: &[Address],
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let mut reqs = Vec::with_capacity(pairs.len().saturating_mul(2));
    for &p in pairs {
        reqs.push(mc_allow(p, univ2_ext::token0Call {}.abi_encode()));
        reqs.push(mc_allow(p, univ2_ext::token1Call {}.abi_encode()));
    }
    let results = client.multicall3_pinned(header, &reqs).await?;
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
        let fee_bps: u16 = 30;
        out.push(PersistedDiscoveredPool {
            discovered_block: header.block_number,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: bps_to_ppm(fee_bps),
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
            fee_cap_ppm: fee_ppm,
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
    let mut reqs = Vec::with_capacity(pools.len().saturating_mul(4));
    for &p in pools {
        reqs.push(mc_allow(p, univ2_ext::token0Call {}.abi_encode()));
        reqs.push(mc_allow(p, univ2_ext::token1Call {}.abi_encode()));
        reqs.push(mc_allow(p, univ3_ext::feeCall {}.abi_encode()));
        reqs.push(mc_allow(p, univ3_ext::tickSpacingCall {}.abi_encode()));
    }
    let results = client.multicall3_pinned(header, &reqs).await?;
    let mut out = Vec::with_capacity(pools.len());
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
        let Some(fee_ppm) = results
            .get(base.saturating_add(2))
            .filter(|r| r.succeeded)
            .and_then(|r| univ3_ext::feeCall::abi_decode_returns_validate(&r.return_data).ok())
            .map(|f| f.to::<u32>())
            .filter(|&f| f < PPM_DENOMINATOR)
        else {
            continue;
        };
        let Some(tick_spacing) = results
            .get(base.saturating_add(3))
            .filter(|r| r.succeeded)
            .and_then(|r| {
                univ3_ext::tickSpacingCall::abi_decode_returns_validate(&r.return_data).ok()
            })
            .map(|s| s.as_i32())
            .filter(|&s| s > 0)
        else {
            continue;
        };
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
            fee_cap_ppm: fee_ppm,
            seed,
        });
    }
    Ok(out)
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
    // Probe coins via factory `get_coins(pool)` when factory is known, else probe pool `coins(0..4)` directly.
    let mut out = Vec::with_capacity(pools.len());
    if factory.is_zero() {
        const MAX_DIRECT_COINS: usize = 4;
        let mut reqs = Vec::with_capacity(pools.len().saturating_mul(MAX_DIRECT_COINS));
        for &pool in pools {
            for i in 0..MAX_DIRECT_COINS {
                reqs.push(mc_allow(
                    pool,
                    curve_ng_ext::coinsCall { i: U256::from(i) }.abi_encode(),
                ));
            }
        }
        let results = client.multicall3_pinned(header, &reqs).await?;
        for (idx, &pool) in pools.iter().enumerate() {
            let base = idx.saturating_mul(MAX_DIRECT_COINS);
            let mut clean = Vec::new();
            for offset in 0..MAX_DIRECT_COINS {
                if let Some(c) = decode_addr_result(results.get(base.saturating_add(offset)))
                    && !c.is_zero()
                {
                    clean.push(AddressBytes::from(c));
                }
            }
            if clean.len() < 2 {
                continue;
            }
            out.push(PersistedDiscoveredPool {
                discovered_block: header.block_number,
                factory_address: AddressBytes::from(factory),
                fee_cap_ppm: DEFAULT_CURVE_FEE_CAP_PPM,
                seed: ArchivedPoolSeedPayload::CurveNg {
                    address: AddressBytes::from(pool),
                    coins: clean,
                    expected_codehash: None,
                },
            });
        }
    } else {
        let reqs: Vec<MulticallRequest> = pools
            .iter()
            .map(|&pool| mc_allow(factory, curve_ng_ext::get_coinsCall { pool }.abi_encode()))
            .collect();
        let results = client.multicall3_pinned(header, &reqs).await?;
        for (&pool, res) in pools.iter().zip(results.iter()) {
            if !res.succeeded {
                continue;
            }
            let Ok(coins) = curve_ng_ext::get_coinsCall::abi_decode_returns(&res.return_data)
            else {
                continue;
            };
            let clean: Vec<AddressBytes> = coins
                .into_iter()
                .filter(|c| !c.is_zero())
                .map(AddressBytes::from)
                .collect();
            if clean.len() < 2 {
                continue;
            }
            out.push(PersistedDiscoveredPool {
                discovered_block: header.block_number,
                factory_address: AddressBytes::from(factory),
                fee_cap_ppm: DEFAULT_CURVE_FEE_CAP_PPM,
                seed: ArchivedPoolSeedPayload::CurveNg {
                    address: AddressBytes::from(pool),
                    coins: clean,
                    expected_codehash: None,
                },
            });
        }
    }
    Ok(out)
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
    let results = client.multicall3_pinned(header, &reqs).await?;
    let mut out = Vec::with_capacity(pools.len());
    for (&pool, res) in pools.iter().zip(results.iter()) {
        if !res.succeeded {
            continue;
        }
        let Ok(info) = balancer_ext::getPoolTokenInfoCall::abi_decode_returns(&res.return_data)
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
        for rec in st.load_discovered_tokens(chain)? {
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
        PoolSeed::UniV2 { token0, token1, .. }
        | PoolSeed::AeroV2 { token0, token1, .. }
        | PoolSeed::UniV3 { token0, token1, .. }
        | PoolSeed::AeroCl { token0, token1, .. } => {
            out.insert(*token0);
            out.insert(*token1);
        }
        PoolSeed::UniV4 { pool_key, .. } => {
            out.insert(pool_key.currency0.to_address());
            out.insert(pool_key.currency1.to_address());
        }
        PoolSeed::CurveNg { coins, .. } => {
            out.extend(coins.iter().copied());
        }
        PoolSeed::Balancer { tokens, .. } => {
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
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
            expected_codehash: expected_codehash.map(hpm_pool_state::B256Bytes::to_b256),
        },
    }
}

/// Probes live factory pool-creation events observed during incremental `DeltaSyncEngine` sync
/// into hydrated-ready [`PersistedDiscoveredPool`] seeds pinned strictly to `header.block_hash`.
///
/// Reuses the exact pinned `Multicall3` metadata probes as [`discover_chain_pools`] so newly
/// deployed pools across all factory-created families can be hydrated immediately into the active
/// `PoolSnapshot` without advancing discovery watermarks past unhydrated creations.
#[expect(
    clippy::too_many_lines,
    reason = "dispatches pinned Multicall3 probing across all factory-deployed PoolKindTag families"
)]
pub(crate) async fn probe_factory_creations_to_seeds(
    client: &ErpcClient,
    header: &SnapshotHeader,
    creations: &[PersistedFactoryCreation],
    state_view_addr: Option<Address>,
    pendle_router_addr: Address,
    tick_window: u16,
) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
    let mut univ2_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut aerov2_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut univ3_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut aerocl_by_factory: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut bal_v3_by_vault: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    let mut pendle_by_factory: BTreeMap<Address, Vec<(Address, i128, u64)>> = BTreeMap::new();
    let mut curve_factory_event_counts: BTreeMap<Address, usize> = BTreeMap::new();
    let mut out: Vec<PersistedDiscoveredPool> = Vec::new();
    let effective_window = tick_window.max(1);

    for ev in creations {
        let factory = ev.factory.to_address();
        let pool_addr = ev.pool_address.to_address();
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
                ) && hooks.to_address().is_zero()
                    && (fee & UNIV4_DYNAMIC_FEE_FLAG) == 0
                    && fee < PPM_DENOMINATOR
                    && ts > 0
                {
                    out.push(PersistedDiscoveredPool {
                        discovered_block: header.block_number,
                        factory_address: ev.factory,
                        fee_cap_ppm: fee,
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
                            hook_policy: HookPolicy::Hookless,
                            tick_window_words: effective_window,
                            expected_codehash: None,
                        },
                    });
                }
            }
            PoolKindTag::CurveNg if !factory.is_zero() => {
                *curve_factory_event_counts.entry(factory).or_insert(0) += 1;
            }
            PoolKindTag::Balancer if !pool_addr.is_zero() && ev.pool_id.is_none() => {
                bal_v3_by_vault.entry(factory).or_default().push(pool_addr);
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

    for (factory, pairs) in univ2_by_factory {
        out.extend(probe_univ2_pairs(client, header, factory, &pairs).await?);
    }
    for (factory, pools) in aerov2_by_factory {
        out.extend(probe_solidly_v2_pools(client, header, factory, &pools).await?);
    }
    for (factory, pools) in univ3_by_factory {
        out.extend(
            probe_clmm_pools(
                client,
                header,
                factory,
                PoolKindTag::UniV3,
                &pools,
                effective_window,
            )
            .await?,
        );
    }
    for (factory, pools) in aerocl_by_factory {
        out.extend(
            probe_clmm_pools(
                client,
                header,
                factory,
                PoolKindTag::AeroCl,
                &pools,
                effective_window,
            )
            .await?,
        );
    }
    for (factory, events_in_block) in curve_factory_event_counts {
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
            out.extend(probe_curve_ng_pools(client, header, factory, &curve_pools).await?);
        }
    }
    for (vault, pools) in bal_v3_by_vault {
        out.extend(probe_balancer_v3_pools(client, header, vault, &pools).await?);
    }
    for (factory, markets) in pendle_by_factory {
        out.extend(
            probe_pendle_markets(client, header, factory, pendle_router_addr, &markets).await?,
        );
    }

    Ok(out)
}

pub(crate) fn resolve_chain_univ4_state_view(
    registry: &ContractRegistry,
    chain: Chain,
) -> Option<Address> {
    let cid = chain.chain_id();
    registry.iter_contracts().find_map(|c| {
        (c.chain_id == cid
            && c.archetype == ProtocolArchetype::SingletonHookAmm
            && c.id.as_str().contains("state_view"))
        .then_some(c.address)
    })
}

pub(crate) fn resolve_chain_pendle_router(
    registry: &ContractRegistry,
    chain: Chain,
) -> Option<Address> {
    let cid = chain.chain_id();
    registry.iter_contracts().find_map(|c| {
        (c.chain_id == cid
            && c.archetype == ProtocolArchetype::YieldTokenizationRouter
            && hpm_protocols::catalog::protocol_from_manifest_fields(
                &c.protocol,
                &c.version,
                c.archetype,
            ) == Some(ProtocolId::PendleV4))
        .then_some(c.address)
    })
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

        fn respond(&self, method: &str, params: &[Value], block_hash: B256) -> Option<Value> {
            match method {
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
}
