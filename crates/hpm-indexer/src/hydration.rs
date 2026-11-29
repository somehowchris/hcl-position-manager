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
use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Signed, U256, Uint, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use bytes::Bytes;
use hashbrown::HashMap;
use hpm_domain::Chain;
use hpm_pool_state::{
    AddressBytes, AeroV2SoA, BalancerSoA, ClmmSoA, CurveNgSoA, CustodyKind, Erc4626EdgeSoA,
    HookPolicy, PendleLogitSoA, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, SolidlyCurveKind, TickWordCoverage,
    TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2SoA, UniV4PoolKey, UniV4SoA, VaultPauseState,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi, solidly_v2 as solidly_v2_abi,
    uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
};
use hpm_registry::{
    ContractRegistry, extract_eip7702_delegate, is_empty_or_zero_codehash,
    scan_evm_bytecode_for_selfdestruct,
};
use hpm_rpc::{ErpcClient, MulticallFailurePolicy, MulticallRequest, SnapshotHeader};

use crate::abi_ext::{
    balancer_ext, curve_ng_ext, pendle_ext, slipstream_ext, solidly_v2_ext, univ3_ext,
};
use crate::error::IndexerError;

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

/// Controls whether CLMM initialized tick pages (`tickBitmap` + `ticks` / `getTickInfo`) are
/// hydrated during live pool snapshotting.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary tick-page hydration mode avoiding bool config flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TickHydrationMode {
    /// Hydrate active tick window (`[-tick_window_words ..= +tick_window_words]`) via batched
    /// `Multicall3` probes.
    #[default]
    HydrateActiveWindow,
    /// Hydrate CLMM header state (`slot0`, `liquidity`, `fee`, `tickSpacing`) without fetching
    /// tick bitmap pages.
    HeaderOnly,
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

/// Closed seed enum enumerating all 9 `PoolKindTag` families supported by RPC-only hydration.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 9-family pool hydration seed matching hpm_pool_state::PoolKindTag 1:1"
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
    /// Curve StableSwap-NG / `CryptoSwap` multi-coin pool.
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
}

impl PoolSeed {
    /// Returns the [`PoolKindTag`] corresponding to this seed.
    #[must_use]
    pub const fn kind_tag(&self) -> PoolKindTag {
        match self {
            Self::UniV2 { .. } => PoolKindTag::UniV2,
            Self::AeroV2 { .. } => PoolKindTag::AeroV2,
            Self::UniV3 { .. } => PoolKindTag::UniV3,
            Self::AeroCl { .. } => PoolKindTag::AeroCl,
            Self::UniV4 { .. } => PoolKindTag::UniV4,
            Self::CurveNg { .. } => PoolKindTag::CurveNg,
            Self::Balancer { .. } => PoolKindTag::Balancer,
            Self::Pendle { .. } => PoolKindTag::Pendle,
            Self::Erc4626 { .. } => PoolKindTag::Erc4626,
        }
    }

    /// Returns the primary onchain contract address whose runtime bytecode is verified.
    #[must_use]
    pub const fn verification_address(&self) -> Address {
        match self {
            Self::UniV2 { address, .. }
            | Self::AeroV2 { address, .. }
            | Self::UniV3 { address, .. }
            | Self::AeroCl { address, .. }
            | Self::CurveNg { address, .. }
            | Self::Balancer { address, .. } => *address,
            Self::UniV4 { state_view, .. } => *state_view,
            Self::Pendle { market, .. } => *market,
            Self::Erc4626 { vault, .. } => *vault,
        }
    }

    /// Returns any caller-pinned runtime bytecode hash.
    #[must_use]
    pub const fn expected_codehash(&self) -> Option<B256> {
        match self {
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
            } => *expected_codehash,
        }
    }
}

/// Record explaining why a candidate [`PoolSeed`] was excluded during hydration (never silently
/// zero-filled).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedPoolRecord {
    /// Pool family tag.
    pub protocol_tag: PoolKindTag,
    /// Pool / lens contract address.
    pub address: Address,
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

/// Computes the canonical Uniswap v4 32-byte `PoolId = keccak256(abi.encode(PoolKey))`.
///
/// # Errors
///
/// Returns [`IndexerError::Overflow`] if `key.fee` exceeds `uint24` or `key.tick_spacing`
/// exceeds `int24`.
pub fn compute_univ4_pool_id(key: &UniV4PoolKey) -> Result<B256, IndexerError> {
    let fee = Uint::<24, 1>::try_from(key.fee)
        .map_err(|_| IndexerError::Overflow("UniV4 fee exceeds uint24"))?;
    let tick_spacing = Signed::<24, 1>::try_from(key.tick_spacing)
        .map_err(|_| IndexerError::Overflow("UniV4 tick_spacing exceeds int24"))?;
    let sol_key = uni_v4_abi::PoolKey {
        currency0: key.currency0.to_address(),
        currency1: key.currency1.to_address(),
        fee,
        tickSpacing: tick_spacing,
        hooks: key.hooks.to_address(),
    };
    Ok(keccak256(sol_key.abi_encode()))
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

/// Hydrates live pool state across all 9 `PoolKindTag` families at a pinned [`SnapshotHeader`].
///
/// Validates runtime bytecode against `registry` when supplied (rejecting empty, `SELFDESTRUCT`,
/// and EIP-7702 code) and returns an immutable validated `Arc<PoolSnapshot>`.
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs, transport failures, or snapshot invariant errors.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates bytecode verification, pass-1/pass-2 Multicall3 hydration, fail-closed CLMM tick eviction, and CSR/SoA snapshot assembly"
)]
pub async fn hydrate_pool_snapshot(
    client: &ErpcClient,
    header: &SnapshotHeader,
    config: &HydrationConfig,
    tokens: &[TokenSeed],
    pools: &[PoolSeed],
    registry: Option<&ContractRegistry>,
) -> Result<HydrationReport, IndexerError> {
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
    } = build_token_table(tokens)?;

    // 2. Verify live runtime bytecode for every distinct pool target address pinned at `header`.
    let mut rejected_pools = Vec::new();
    let verified_codes = verify_pool_bytecodes(
        client,
        header,
        config.bytecode_policy,
        pools,
        registry,
        &mut rejected_pools,
    )
    .await?;

    // Filter to bytecode-verified seeds with all tokens present in `token_map`.
    let mut candidate_indices = Vec::with_capacity(pools.len());
    for (idx, seed) in pools.iter().enumerate() {
        let addr = seed.verification_address();
        if !verified_codes.contains_key(&addr) {
            continue;
        }
        if !seed_tokens_present(seed, &token_map) {
            rejected_pools.push(RejectedPoolRecord {
                protocol_tag: seed.kind_tag(),
                address: addr,
                reason: Cow::Borrowed("pool references token address missing from TokenSeed table"),
            });
            continue;
        }
        candidate_indices.push(idx);
    }

    // 3. Build Pass 1 batched Multicall3 requests across all verified pools.
    let mut requests = Vec::new();
    let mut call_spans: Vec<(usize, usize, usize)> = Vec::with_capacity(candidate_indices.len());
    for &seed_idx in &candidate_indices {
        let Some(seed) = pools.get(seed_idx) else {
            continue;
        };
        let start = requests.len();
        append_pass1_calls(seed, &mut requests)?;
        let end = requests.len();
        call_spans.push((seed_idx, start, end));
    }

    let pass1_results = client.multicall3_pinned(header, &requests).await?;

    // 4. Decode Pass 1 responses into intermediate hydrated pool records.
    let mut hydrated = Vec::with_capacity(call_spans.len());
    for &(seed_idx, start, end) in &call_spans {
        let Some(seed) = pools.get(seed_idx) else {
            continue;
        };
        let Some(res_slice) = pass1_results.get(start..end) else {
            rejected_pools.push(RejectedPoolRecord {
                protocol_tag: seed.kind_tag(),
                address: seed.verification_address(),
                reason: Cow::Borrowed("Multicall3 response slice truncated"),
            });
            continue;
        };
        match decode_pass1_pool(seed, res_slice, &token_map, &token_metas) {
            Ok(record) => hydrated.push(record),
            Err(reason) => rejected_pools.push(RejectedPoolRecord {
                protocol_tag: seed.kind_tag(),
                address: seed.verification_address(),
                reason,
            }),
        }
    }

    // 5. Optional Pass 2: batched CLMM initialized tick-page hydration for UniV3 / AeroCl / UniV4.
    //    Fail closed per pool on any failed `tickBitmap` or `ticks`/`getTickInfo` read (`M11`).
    if config.tick_mode == TickHydrationMode::HydrateActiveWindow {
        let mut failed_tick_pools = hydrate_clmm_tick_pages(client, header, &mut hydrated).await?;
        if !failed_tick_pools.is_empty() {
            let mut kept = Vec::with_capacity(hydrated.len());
            for (idx, record) in hydrated.into_iter().enumerate() {
                if let Some(reason) = failed_tick_pools.remove(&idx) {
                    let (protocol_tag, address) = record.protocol_and_address();
                    rejected_pools.push(RejectedPoolRecord {
                        protocol_tag,
                        address,
                        reason,
                    });
                } else {
                    kept.push(record);
                }
            }
            hydrated = kept;
        }
    }

    // 6. Assemble CSR + all 9 SoA tables + Roaring bitmaps + validate invariants.
    let hydrated_pools = hydrated.len();
    let snapshot = assemble_pool_snapshot(
        header,
        token_metas,
        &hub_tokens,
        hydrated,
        config.min_liquid_tier_e18,
    )?;

    Ok(HydrationReport {
        snapshot: Arc::new(snapshot),
        header: *header,
        hydrated_pools,
        rejected_pools,
    })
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

async fn verify_pool_bytecodes(
    client: &ErpcClient,
    header: &SnapshotHeader,
    policy: BytecodeCheckPolicy,
    pools: &[PoolSeed],
    registry: Option<&ContractRegistry>,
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
    }

    let mut verified = HashMap::with_capacity(unique_targets.len());
    for (addr, (kind_tag, explicit_hash)) in unique_targets {
        let code = client.get_code_pinned(header, addr).await?;
        if code.is_empty() {
            rejected.push(RejectedPoolRecord {
                protocol_tag: kind_tag,
                address: addr,
                reason: Cow::Borrowed("empty runtime bytecode at pinned block"),
            });
            continue;
        }
        if extract_eip7702_delegate(&code).is_some() {
            rejected.push(RejectedPoolRecord {
                protocol_tag: kind_tag,
                address: addr,
                reason: Cow::Borrowed("E3034 unexpected EIP-7702 delegated EOA bytecode"),
            });
            continue;
        }
        if scan_evm_bytecode_for_selfdestruct(&code) {
            rejected.push(RejectedPoolRecord {
                protocol_tag: kind_tag,
                address: addr,
                reason: Cow::Borrowed("E3033 metamorphic SELFDESTRUCT opcode in bytecode"),
            });
            continue;
        }

        let observed_hash = keccak256(&code);
        let registry_hash = registry
            .and_then(|reg| reg.get_by_address(header.chain.chain_id(), addr))
            .map(|vc| vc.codehash)
            .filter(|h| !is_empty_or_zero_codehash(*h));

        let pinned_hash = match (registry_hash, explicit_hash) {
            (Some(reg_h), Some(exp_h)) if reg_h != exp_h => {
                rejected.push(RejectedPoolRecord {
                    protocol_tag: kind_tag,
                    address: addr,
                    reason: Cow::Owned(format!(
                        "contradictory expected codehash {exp_h} vs registry codehash {reg_h}"
                    )),
                });
                continue;
            }
            (Some(reg_h), _) => Some(reg_h),
            (None, Some(exp_h)) => Some(exp_h),
            (None, None) => None,
        };

        if policy == BytecodeCheckPolicy::RequireExplicitPinForAll && pinned_hash.is_none() {
            rejected.push(RejectedPoolRecord {
                protocol_tag: kind_tag,
                address: addr,
                reason: Cow::Borrowed("missing pinned codehash under RequireExplicitPinForAll"),
            });
            continue;
        }

        if let Some(expected) = pinned_hash
            && observed_hash != expected
        {
            rejected.push(RejectedPoolRecord {
                protocol_tag: kind_tag,
                address: addr,
                reason: Cow::Owned(format!(
                    "E3031 runtime bytecode hash mismatch: expected {expected}, observed {observed_hash}"
                )),
            });
            continue;
        }

        verified.insert(addr, observed_hash);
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
        PoolSeed::UniV2 { token0, token1, .. }
        | PoolSeed::AeroV2 { token0, token1, .. }
        | PoolSeed::UniV3 { token0, token1, .. }
        | PoolSeed::AeroCl { token0, token1, .. } => {
            token_map.contains_key(token0) && token_map.contains_key(token1)
        }
        PoolSeed::UniV4 { pool_key, .. } => {
            token_map.contains_key(&pool_key.currency0.to_address())
                && token_map.contains_key(&pool_key.currency1.to_address())
        }
        PoolSeed::CurveNg { coins, .. } => {
            coins.len() >= 2 && coins.iter().all(|c| token_map.contains_key(c))
        }
        PoolSeed::Balancer { tokens, .. } => {
            tokens.len() >= 2 && tokens.iter().all(|t| token_map.contains_key(t))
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

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive Pass 1 Multicall3 request builder across all 9 PoolKindTag families"
)]
fn append_pass1_calls(
    seed: &PoolSeed,
    out: &mut Vec<MulticallRequest>,
) -> Result<(), IndexerError> {
    match seed {
        PoolSeed::UniV2 { address, .. } => {
            out.push(mc_allow(
                *address,
                uni_v2_abi::getReservesCall {}.abi_encode(),
            ));
        }
        PoolSeed::AeroV2 { address, .. } => {
            out.push(mc_allow(
                *address,
                solidly_v2_abi::getReservesCall {}.abi_encode(),
            ));
            out.push(mc_allow(
                *address,
                solidly_v2_ext::stableCall {}.abi_encode(),
            ));
        }
        PoolSeed::UniV3 { address, .. } => {
            out.push(mc_allow(*address, uni_v3_abi::slot0Call {}.abi_encode()));
            out.push(mc_allow(*address, univ3_ext::liquidityCall {}.abi_encode()));
            out.push(mc_allow(*address, univ3_ext::feeCall {}.abi_encode()));
            out.push(mc_allow(
                *address,
                univ3_ext::tickSpacingCall {}.abi_encode(),
            ));
        }
        PoolSeed::AeroCl { address, .. } => {
            out.push(mc_allow(
                *address,
                slipstream_ext::slot0Call {}.abi_encode(),
            ));
            out.push(mc_allow(*address, univ3_ext::liquidityCall {}.abi_encode()));
            out.push(mc_allow(*address, univ3_ext::feeCall {}.abi_encode()));
            out.push(mc_allow(
                *address,
                univ3_ext::tickSpacingCall {}.abi_encode(),
            ));
        }
        PoolSeed::UniV4 {
            state_view,
            pool_key,
            ..
        } => {
            let pool_id = compute_univ4_pool_id(pool_key)?;
            out.push(mc_allow(
                *state_view,
                uni_v4_abi::getSlot0Call { poolId: pool_id }.abi_encode(),
            ));
            out.push(mc_allow(
                *state_view,
                uni_v4_abi::getLiquidityCall { poolId: pool_id }.abi_encode(),
            ));
        }
        PoolSeed::CurveNg { address, coins, .. } => {
            for idx in 0..coins.len() {
                out.push(mc_allow(
                    *address,
                    curve_ng_ext::balancesCall { i: U256::from(idx) }.abi_encode(),
                ));
            }
            out.push(mc_allow(
                *address,
                curve_ng_ext::stored_ratesCall {}.abi_encode(),
            ));
            out.push(mc_allow(
                *address,
                curve_ng_ext::initial_ACall {}.abi_encode(),
            ));
            out.push(mc_allow(
                *address,
                curve_ng_ext::future_ACall {}.abi_encode(),
            ));
            out.push(mc_allow(
                *address,
                curve_ng_ext::initial_A_timeCall {}.abi_encode(),
            ));
            out.push(mc_allow(
                *address,
                curve_ng_ext::future_A_timeCall {}.abi_encode(),
            ));
            out.push(mc_allow(*address, curve_ng_ext::feeCall {}.abi_encode()));
            out.push(mc_allow(
                *address,
                curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
            ));
            out.push(mc_allow(
                *address,
                curve_ng_ext::admin_feeCall {}.abi_encode(),
            ));
        }
        PoolSeed::Balancer {
            address,
            vault_binding,
            ..
        } => {
            match *vault_binding {
                BalancerVaultBinding::V2 { vault, pool_id } => {
                    out.push(mc_allow(
                        vault,
                        balancer_ext::getPoolTokensCall { poolId: pool_id }.abi_encode(),
                    ));
                    out.push(mc_allow(
                        *address,
                        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
                    ));
                    out.push(mc_allow(
                        *address,
                        balancer_ext::getScalingFactorsCall {}.abi_encode(),
                    ));
                    out.push(mc_allow(
                        *address,
                        balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
                    ));
                }
                BalancerVaultBinding::V3 { vault } => {
                    out.push(mc_allow(
                        vault,
                        balancer_ext::getPoolTokenInfoCall { pool: *address }.abi_encode(),
                    ));
                    out.push(mc_allow(
                        *address,
                        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
                    ));
                    out.push(mc_allow(
                        vault,
                        balancer_ext::getPoolTokenRatesCall { pool: *address }.abi_encode(),
                    ));
                    out.push(mc_allow(
                        vault,
                        balancer_ext::getStaticSwapFeePercentageCall { pool: *address }
                            .abi_encode(),
                    ));
                }
            }
            out.push(mc_allow(
                *address,
                balancer_ext::getAmplificationParameterCall {}.abi_encode(),
            ));
        }
        PoolSeed::Pendle {
            market, sy, router, ..
        } => {
            out.push(mc_allow(
                *market,
                pendle_ext::readStateCall { router: *router }.abi_encode(),
            ));
            out.push(mc_allow(*sy, pendle_abi::exchangeRateCall {}.abi_encode()));
        }
        PoolSeed::Erc4626 { vault, asset, .. } => {
            out.push(mc_allow(
                *vault,
                erc4626_abi::totalAssetsCall {}.abi_encode(),
            ));
            out.push(mc_allow(*vault, erc20_abi::totalSupplyCall {}.abi_encode()));
            out.push(mc_allow(
                *vault,
                erc4626_abi::maxDepositCall {
                    receiver: Address::ZERO,
                }
                .abi_encode(),
            ));
            // Measure real vault-wide redemption liquidity via underlying balance held by `vault`
            // (NEVER `maxRedeem(address(0))`, which standard ERC-4626 vaults return `0` for!).
            out.push(mc_allow(
                *asset,
                erc20_abi::balanceOfCall { account: *vault }.abi_encode(),
            ));
        }
    }
    Ok(())
}

#[derive(Debug)]
enum HydratedPoolData {
    UniV2 {
        address: Address,
        tokens: [TokenId; 2],
        reserve0: u128,
        reserve1: u128,
        fee_bps: u16,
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
        tvl_e18: u128,
    },
    Clmm {
        tag: PoolKindTag,
        address: Address,
        tokens: [TokenId; 2],
        sqrt_price_x96: U256,
        tick: i32,
        liquidity: u128,
        fee_ppm: u32,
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
        tvl_e18: u128,
    },
}

impl HydratedPoolData {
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

fn token_meta_for(metas: &[TokenMeta], id: TokenId) -> Option<&TokenMeta> {
    usize::try_from(id.0).ok().and_then(|i| metas.get(i))
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive Pass 1 Multicall3 response decoder across all 9 PoolKindTag families"
)]
fn decode_pass1_pool(
    seed: &PoolSeed,
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
) -> Result<HydratedPoolData, Cow<'static, str>> {
    match seed {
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
            let resolved_curve = match results.get(1) {
                Some(r) if r.succeeded => solidly_v2_ext::stableCall::abi_decode_returns(
                    r.return_data.as_ref(),
                )
                .map_or(*curve_kind, |is_stable| {
                    if is_stable {
                        SolidlyCurveKind::Stable
                    } else {
                        SolidlyCurveKind::Volatile
                    }
                }),
                _ => *curve_kind,
            };
            let d0 = token_meta_for(token_metas, t0).map_or(18, |m| m.decimals);
            let d1 = token_meta_for(token_metas, t1).map_or(18, |m| m.decimals);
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
                fee_ppm: *fee_ppm,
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
            let live_fee = results
                .get(2)
                .filter(|r| r.succeeded)
                .and_then(|r| univ3_ext::feeCall::abi_decode_returns(r.return_data.as_ref()).ok())
                .map_or(*fee_ppm, |f| f.to::<u32>());
            let live_ts = results
                .get(3)
                .filter(|r| r.succeeded)
                .and_then(|r| {
                    univ3_ext::tickSpacingCall::abi_decode_returns(r.return_data.as_ref()).ok()
                })
                .map_or(*tick_spacing, |ts| ts.as_i32());
            if live_ts <= 0 {
                return Err(Cow::Borrowed("UniV3 tickSpacing must be > 0"));
            }
            Ok(HydratedPoolData::Clmm {
                tag: PoolKindTag::UniV3,
                address: *address,
                tokens: [t0, t1],
                sqrt_price_x96: U256::from(s0.sqrtPriceX96),
                tick: s0.tick.as_i32(),
                liquidity: liq,
                fee_ppm: live_fee,
                tick_spacing: live_ts,
                tick_window_words: *tick_window_words,
                hydrated_word_bounds: TickWordCoverage::None,
                ticks: Vec::new(),
                tvl_e18: liq,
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
            let live_fee = results
                .get(2)
                .filter(|r| r.succeeded)
                .and_then(|r| univ3_ext::feeCall::abi_decode_returns(r.return_data.as_ref()).ok())
                .map_or(*fee_ppm, |f| f.to::<u32>());
            let live_ts = results
                .get(3)
                .filter(|r| r.succeeded)
                .and_then(|r| {
                    univ3_ext::tickSpacingCall::abi_decode_returns(r.return_data.as_ref()).ok()
                })
                .map_or(*tick_spacing, |ts| ts.as_i32());
            if live_ts <= 0 {
                return Err(Cow::Borrowed("AeroCL tickSpacing must be > 0"));
            }
            Ok(HydratedPoolData::Clmm {
                tag: PoolKindTag::AeroCl,
                address: *address,
                tokens: [t0, t1],
                sqrt_price_x96: U256::from(s0.sqrtPriceX96),
                tick: s0.tick.as_i32(),
                liquidity: liq,
                fee_ppm: live_fee,
                tick_spacing: live_ts,
                tick_window_words: *tick_window_words,
                hydrated_word_bounds: TickWordCoverage::None,
                ticks: Vec::new(),
                tvl_e18: liq,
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
            if pool_key.tick_spacing <= 0 {
                return Err(Cow::Borrowed("UniV4 tick_spacing must be > 0"));
            }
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
            let fee_ppm = s0.lpFee.to::<u32>();
            let effective_fee = if fee_ppm == 0 { pool_key.fee } else { fee_ppm };
            Ok(HydratedPoolData::UniV4 {
                state_view: *state_view,
                pool_manager: *pool_manager,
                pool_id,
                pool_key: *pool_key,
                hook_policy: *hook_policy,
                tokens: [t0, t1],
                sqrt_price_x96: U256::from(s0.sqrtPriceX96),
                tick: s0.tick.as_i32(),
                liquidity: liq,
                fee_ppm: effective_fee,
                tick_spacing: pool_key.tick_spacing,
                tick_window_words: *tick_window_words,
                hydrated_word_bounds: TickWordCoverage::None,
                ticks: Vec::new(),
                tvl_e18: liq,
            })
        }
        PoolSeed::CurveNg { address, coins, .. } => {
            decode_pass1_curve_ng(*address, coins, results, token_map, token_metas)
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
                return Err(Cow::Borrowed("Pendle reserveFeePercent exceeds 100"));
            }
            let last_ln_implied_rate = u64::try_from(st.lastLnImpliedRate)
                .map_err(|_| Cow::Borrowed("Pendle lastLnImpliedRate overflow"))?;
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
            let max_deposit = if matches!(
                pause_state,
                VaultPauseState::DepositsPaused | VaultPauseState::FullyPaused
            ) {
                U256::ZERO
            } else {
                results
                    .get(2)
                    .filter(|r| r.succeeded)
                    .and_then(|r| {
                        erc4626_abi::maxDepositCall::abi_decode_returns(r.return_data.as_ref()).ok()
                    })
                    .unwrap_or(U256::MAX)
            };
            let vault_underlying_bal = results.get(3).filter(|r| r.succeeded).and_then(|r| {
                erc20_abi::balanceOfCall::abi_decode_returns(r.return_data.as_ref()).ok()
            });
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
                tvl_e18: tvl,
            })
        }
    }
}

fn decode_pass1_curve_ng(
    address: Address,
    coins: &[Address],
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
) -> Result<HydratedPoolData, Cow<'static, str>> {
    let n = coins.len();
    let mut token_ids = Vec::with_capacity(n);
    let mut balances = Vec::with_capacity(n);
    let mut tvl: u128 = 0;

    for (idx, addr) in coins.iter().enumerate() {
        let tid = *token_map
            .get(addr)
            .ok_or(Cow::Borrowed("missing Curve coin token"))?;
        let raw_bal = require_ok_bytes(results, idx, "CurveNg.balances")?;
        let bal = curve_ng_ext::balancesCall::abi_decode_returns(raw_bal)
            .map_err(|e| Cow::Owned(format!("CurveNg.balances decode: {e}")))?;
        tvl = tvl.saturating_add(approx_token_value_e18(
            bal,
            token_meta_for(token_metas, tid),
        ));
        token_ids.push(tid);
        balances.push(bal);
    }

    let raw_rates = require_ok_bytes(results, n, "CurveNg.stored_rates")?;
    let stored_rates = curve_ng_ext::stored_ratesCall::abi_decode_returns(raw_rates)
        .map_err(|e| Cow::Owned(format!("CurveNg.stored_rates decode: {e}")))?;
    if stored_rates.len() != n {
        return Err(Cow::Borrowed("CurveNg.stored_rates length mismatch"));
    }

    let decode_u64_slot = |offset: usize, name: &'static str| -> Result<u64, Cow<'static, str>> {
        let idx = n.saturating_add(offset);
        let raw = require_ok_bytes(results, idx, name)?;
        let val = curve_ng_ext::feeCall::abi_decode_returns(raw)
            .map_err(|e| Cow::Owned(format!("{name} decode: {e}")))?;
        u64::try_from(val).map_err(|_| Cow::Owned(format!("{name} exceeds u64")))
    };

    let initial_a = decode_u64_slot(1, "CurveNg.initial_A")?;
    let future_a = decode_u64_slot(2, "CurveNg.future_A")?;
    let initial_a_time = decode_u64_slot(3, "CurveNg.initial_A_time")?;
    let future_a_time = decode_u64_slot(4, "CurveNg.future_A_time")?;
    let fee = decode_u64_slot(5, "CurveNg.fee")?;
    let offpeg_fee_multiplier = decode_u64_slot(6, "CurveNg.offpeg_fee_multiplier")?;
    let admin_fee = decode_u64_slot(7, "CurveNg.admin_fee")?;

    Ok(HydratedPoolData::CurveNg {
        address,
        tokens: token_ids,
        balances,
        stored_rates,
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
    vault_binding: BalancerVaultBinding,
    tokens: &[Address],
    token_ids: &[TokenId],
    results: &[hpm_rpc::MulticallResult],
    token_metas: &[TokenMeta],
) -> Result<(Vec<U256>, Vec<U256>, u64), Cow<'static, str>> {
    let n = tokens.len();
    let (returned_tokens, balances) = match vault_binding {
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

    // Balancer V3 MUST always decode live `VaultExtension.getPoolTokenRates` (fail closed — NEVER
    // silently substitute decimal-only scaling for a rate-bearing V3 pool!) (`R2-M5`).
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
        BalancerVaultBinding::V2 { .. } => match results.get(2) {
            Some(r) if r.succeeded => {
                let s =
                    balancer_ext::getScalingFactorsCall::abi_decode_returns(r.return_data.as_ref())
                        .map_err(|e| {
                            Cow::Owned(format!("BalancerV2.getScalingFactors decode: {e}"))
                        })?;
                if s.len() != n {
                    return Err(Cow::Borrowed("Balancer.getScalingFactors length mismatch"));
                }
                s
            }
            _ => token_ids
                .iter()
                .map(|&tid| {
                    let dec = token_meta_for(token_metas, tid).map_or(18, |m| m.decimals);
                    pow10_u256(36u8.saturating_sub(dec))
                })
                .collect(),
        },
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

fn decode_pass1_balancer(
    address: Address,
    vault_binding: BalancerVaultBinding,
    tokens: &[Address],
    results: &[hpm_rpc::MulticallResult],
    token_map: &HashMap<Address, TokenId>,
    token_metas: &[TokenMeta],
) -> Result<HydratedPoolData, Cow<'static, str>> {
    let n = tokens.len();
    let mut token_ids = Vec::with_capacity(n);
    for addr in tokens {
        let tid = *token_map
            .get(addr)
            .ok_or(Cow::Borrowed("missing Balancer token"))?;
        token_ids.push(tid);
    }

    let (balances, scaling_factors, swap_fee_wad) = decode_balancer_balances_and_scaling(
        vault_binding,
        tokens,
        &token_ids,
        results,
        token_metas,
    )?;

    let weights_wad = match results.get(1) {
        Some(r) if r.succeeded => {
            let w =
                balancer_ext::getNormalizedWeightsCall::abi_decode_returns(r.return_data.as_ref())
                    .map_err(|e| {
                        Cow::Owned(format!("Balancer.getNormalizedWeights decode: {e}"))
                    })?;
            if w.len() != n {
                return Err(Cow::Borrowed(
                    "Balancer.getNormalizedWeights length mismatch",
                ));
            }
            w
        }
        _ => {
            let n_u128 = u128::try_from(n).unwrap_or(1).max(1);
            let equal = 1_000_000_000_000_000_000u128 / n_u128;
            vec![U256::from(equal); n]
        }
    };

    let amplification = match results.get(4) {
        Some(r) if r.succeeded => {
            let amp = balancer_ext::getAmplificationParameterCall::abi_decode_returns(
                r.return_data.as_ref(),
            )
            .map_err(|e| Cow::Owned(format!("Balancer.getAmplificationParameter decode: {e}")))?;
            if amp.precision.is_zero() {
                return Err(Cow::Borrowed("Balancer amplification precision is zero"));
            }
            let normalized = amp
                .value
                .checked_div(amp.precision)
                .ok_or(Cow::Borrowed("Balancer amplification division error"))?;
            u64::try_from(normalized)
                .map_err(|_| Cow::Borrowed("Balancer amplification exceeds u64"))?
        }
        _ => 0,
    };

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
        tvl_e18: tvl,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "two-pass batched Multicall3 tickBitmap + ticks/getTickInfo hydration across UniV3, AeroCL, and UniV4 with fail-closed gap rejection"
)]
async fn hydrate_clmm_tick_pages(
    client: &ErpcClient,
    header: &SnapshotHeader,
    hydrated: &mut [HydratedPoolData],
) -> Result<BTreeMap<usize, Cow<'static, str>>, IndexerError> {
    struct BitmapCallMeta {
        hydrated_idx: usize,
        word_pos: i16,
        tick_spacing: i32,
    }
    struct TickCallMeta {
        hydrated_idx: usize,
        tick_idx: i32,
        tag: PoolKindTag,
    }

    let mut bitmap_reqs = Vec::new();
    let mut bitmap_meta = Vec::new();
    let mut expected_coverage: BTreeMap<usize, TickWordCoverage> = BTreeMap::new();

    for (idx, item) in hydrated.iter().enumerate() {
        match item {
            HydratedPoolData::Clmm {
                address,
                tick,
                tick_spacing,
                tick_window_words,
                ..
            } if *tick_window_words > 0 && *tick_spacing > 0 => {
                let center_word = tick_to_word_pos(*tick, *tick_spacing);
                let half = i32::from(*tick_window_words);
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
                    bitmap_reqs.push(mc_allow(
                        *address,
                        univ3_ext::tickBitmapCall {
                            wordPosition: word_i16,
                        }
                        .abi_encode(),
                    ));
                    bitmap_meta.push(BitmapCallMeta {
                        hydrated_idx: idx,
                        word_pos: word_i16,
                        tick_spacing: *tick_spacing,
                    });
                }
                if min_w <= max_w {
                    expected_coverage.insert(idx, TickWordCoverage::inclusive(min_w, max_w));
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
                let center_word = tick_to_word_pos(*tick, *tick_spacing);
                let half = i32::from(*tick_window_words);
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
                    bitmap_reqs.push(mc_allow(
                        *state_view,
                        uni_v4_abi::getTickBitmapCall {
                            poolId: *pool_id,
                            tick: word_i16,
                        }
                        .abi_encode(),
                    ));
                    bitmap_meta.push(BitmapCallMeta {
                        hydrated_idx: idx,
                        word_pos: word_i16,
                        tick_spacing: *tick_spacing,
                    });
                }
                if min_w <= max_w {
                    expected_coverage.insert(idx, TickWordCoverage::inclusive(min_w, max_w));
                }
            }
            _ => {}
        }
    }

    let mut failed_pools: BTreeMap<usize, Cow<'static, str>> = BTreeMap::new();
    if bitmap_reqs.is_empty() {
        return Ok(failed_pools);
    }

    let bitmap_outputs = client.multicall3_pinned(header, &bitmap_reqs).await?;
    if bitmap_outputs.len() != bitmap_meta.len() {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "Multicall3 tickBitmap response count mismatch",
        )));
    }

    let mut tick_reqs = Vec::new();
    let mut tick_meta = Vec::new();

    for (meta, res) in bitmap_meta.iter().zip(bitmap_outputs.iter()) {
        if failed_pools.contains_key(&meta.hydrated_idx) {
            continue;
        }
        if !res.succeeded {
            failed_pools.insert(
                meta.hydrated_idx,
                Cow::Borrowed("CLMM tickBitmap read failed — refusing partial tick window"),
            );
            continue;
        }
        let Ok(word_val) = univ3_ext::tickBitmapCall::abi_decode_returns(res.return_data.as_ref())
        else {
            failed_pools.insert(
                meta.hydrated_idx,
                Cow::Borrowed("CLMM tickBitmap ABI decode failed — refusing partial tick window"),
            );
            continue;
        };
        if word_val.is_zero() {
            continue;
        }
        let Some(pool) = hydrated.get(meta.hydrated_idx) else {
            continue;
        };
        for bit in 0u16..256u16 {
            if !word_val.bit(usize::from(bit)) {
                continue;
            }
            let compressed = i32::from(meta.word_pos)
                .saturating_mul(256)
                .saturating_add(i32::from(bit));
            let Some(tick_idx) = compressed.checked_mul(meta.tick_spacing) else {
                continue;
            };
            let Ok(tick_i24) = Signed::<24, 1>::try_from(tick_idx) else {
                continue;
            };
            match pool {
                HydratedPoolData::Clmm { tag, address, .. } => {
                    tick_reqs.push(mc_allow(
                        *address,
                        univ3_ext::ticksCall { tick: tick_i24 }.abi_encode(),
                    ));
                    tick_meta.push(TickCallMeta {
                        hydrated_idx: meta.hydrated_idx,
                        tick_idx,
                        tag: *tag,
                    });
                }
                HydratedPoolData::UniV4 {
                    state_view,
                    pool_id,
                    ..
                } => {
                    tick_reqs.push(mc_allow(
                        *state_view,
                        uni_v4_abi::getTickInfoCall {
                            poolId: *pool_id,
                            tick: tick_i24,
                        }
                        .abi_encode(),
                    ));
                    tick_meta.push(TickCallMeta {
                        hydrated_idx: meta.hydrated_idx,
                        tick_idx,
                        tag: PoolKindTag::UniV4,
                    });
                }
                _ => {}
            }
        }
    }

    if !tick_reqs.is_empty() {
        let tick_outputs = client.multicall3_pinned(header, &tick_reqs).await?;
        if tick_outputs.len() != tick_meta.len() {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "Multicall3 ticks response count mismatch",
            )));
        }
        for (meta, res) in tick_meta.iter().zip(tick_outputs.iter()) {
            if failed_pools.contains_key(&meta.hydrated_idx) {
                continue;
            }
            if !res.succeeded {
                failed_pools.insert(
                    meta.hydrated_idx,
                    Cow::Borrowed("CLMM tick read failed — refusing partial tick window"),
                );
                continue;
            }
            let tick_liq_opt = match meta.tag {
                PoolKindTag::UniV3 => {
                    univ3_ext::ticksCall::abi_decode_returns(res.return_data.as_ref())
                        .ok()
                        .map(|t| (t.liquidityNet, t.liquidityGross))
                }
                PoolKindTag::AeroCl => {
                    slipstream_ext::ticksCall::abi_decode_returns(res.return_data.as_ref())
                        .ok()
                        .map(|t| (t.liquidityNet, t.liquidityGross))
                        .or_else(|| {
                            univ3_ext::ticksCall::abi_decode_returns(res.return_data.as_ref())
                                .ok()
                                .map(|t| (t.liquidityNet, t.liquidityGross))
                        })
                }
                PoolKindTag::UniV4 => {
                    uni_v4_abi::getTickInfoCall::abi_decode_returns(res.return_data.as_ref())
                        .ok()
                        .map(|t| (t.liquidityNet, t.liquidityGross))
                }
                _ => None,
            };
            let Some((liq_net, liq_gross)) = tick_liq_opt else {
                failed_pools.insert(
                    meta.hydrated_idx,
                    Cow::Borrowed("CLMM tick ABI decode failed — refusing partial tick window"),
                );
                continue;
            };
            if liq_gross == 0 {
                continue;
            }
            if let Some(
                HydratedPoolData::Clmm { ticks, .. } | HydratedPoolData::UniV4 { ticks, .. },
            ) = hydrated.get_mut(meta.hydrated_idx)
            {
                ticks.push((meta.tick_idx, liq_net, liq_gross));
            }
        }
    }

    for (idx, item) in hydrated.iter_mut().enumerate() {
        if failed_pools.contains_key(&idx) {
            continue;
        }
        match item {
            HydratedPoolData::Clmm {
                hydrated_word_bounds,
                ticks,
                ..
            }
            | HydratedPoolData::UniV4 {
                hydrated_word_bounds,
                ticks,
                ..
            } => {
                if let Some(&cov) = expected_coverage.get(&idx) {
                    *hydrated_word_bounds = cov;
                }
                ticks.sort_unstable_by_key(|&(t, _, _)| t);
                ticks.dedup_by_key(|(t, _, _)| *t);
            }
            _ => {}
        }
    }

    Ok(failed_pools)
}

pub(crate) const fn tick_to_word_pos(tick: i32, tick_spacing: i32) -> i32 {
    let compressed = tick.div_euclid(tick_spacing);
    compressed >> 8
}

#[expect(
    clippy::too_many_lines,
    reason = "populates all 9 PoolKindTag SoA partitions, CSR hypergraph, and Roaring bitmaps atomically"
)]
fn assemble_pool_snapshot(
    header: &SnapshotHeader,
    token_metas: Vec<TokenMeta>,
    hub_tokens: &HashMap<TokenId, ()>,
    hydrated: Vec<HydratedPoolData>,
    min_liquid_tier_e18: u128,
) -> Result<PoolSnapshot, IndexerError> {
    let mut uni_v2 = UniV2SoA::default();
    let mut aero_v2 = AeroV2SoA::default();
    let mut uni_v3 = ClmmSoA::default();
    let mut aero_cl = ClmmSoA::default();
    let mut uni_v4 = UniV4SoA::default();
    let mut curve_ng = CurveNgSoA::default();
    let mut balancer = BalancerSoA::default();
    let mut pendle = PendleLogitSoA::default();
    let mut erc4626 = Erc4626EdgeSoA::default();

    let mut pool_token_vecs: Vec<Vec<TokenId>> = Vec::with_capacity(hydrated.len());
    let mut locators: Vec<PoolLocator> = Vec::with_capacity(hydrated.len());
    let mut liquid_pids: Vec<u32> = Vec::new();
    let mut hub_pids: Vec<u32> = Vec::new();

    for (idx, item) in hydrated.into_iter().enumerate() {
        let pid_u32 = u32::try_from(idx)
            .map_err(|_| IndexerError::Overflow("hydrated pool count exceeded u32::MAX"))?;
        let pid = PoolId(pid_u32);

        let (locator, tokens_vec, tvl_e18, is_active) = match item {
            HydratedPoolData::UniV2 {
                address,
                tokens,
                reserve0,
                reserve1,
                fee_bps,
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
                uni_v2.gas_overhead.push(gas_overhead);
                let active = reserve0 > 0 && reserve1 > 0;
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::UniV2,
                        flags,
                        row_index: row,
                    },
                    tokens.to_vec(),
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
                let active = !reserve0.is_zero() && !reserve1.is_zero();
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::AeroV2,
                        flags,
                        row_index: row,
                    },
                    tokens.to_vec(),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::Clmm {
                tag,
                address,
                tokens,
                sqrt_price_x96,
                tick,
                liquidity,
                fee_ppm,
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
                table.tick_spacing.push(tick_spacing);
                table.tick_page_range.push(range);
                table.hydrated_word_bounds.push(hydrated_word_bounds);
                let active = !sqrt_price_x96.is_zero() && liquidity > 0;
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: tag,
                        flags,
                        row_index: row,
                    },
                    tokens.to_vec(),
                    tvl_e18,
                    active,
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
                uni_v4.clmm.tick_spacing.push(tick_spacing);
                uni_v4.clmm.tick_page_range.push(range);
                uni_v4.clmm.hydrated_word_bounds.push(hydrated_word_bounds);
                let active = !sqrt_price_x96.is_zero() && liquidity > 0;
                let hook_safe = hook_policy != HookPolicy::Denied;
                let flags = build_pool_flags(active, hook_safe, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::UniV4,
                        flags,
                        row_index: row,
                    },
                    tokens.to_vec(),
                    tvl_e18,
                    active,
                )
            }
            HydratedPoolData::CurveNg {
                address,
                tokens,
                balances,
                stored_rates,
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
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::CurveNg,
                        flags,
                        row_index: row,
                    },
                    tokens,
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
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::Balancer,
                        flags,
                        row_index: row,
                    },
                    tokens,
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
                let active = total_pt > 0 && total_sy > 0 && total_lp > 0;
                let flags = build_pool_flags(active, true, false);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::Pendle,
                        flags,
                        row_index: row,
                    },
                    tokens.to_vec(),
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
                let paused = pause_state == VaultPauseState::FullyPaused;
                let active = !paused && !total_assets.is_zero() && !total_supply.is_zero();
                let flags = build_pool_flags(active, true, paused);
                (
                    PoolLocator {
                        protocol_tag: PoolKindTag::Erc4626,
                        flags,
                        row_index: row,
                    },
                    vec![asset_token, share_token],
                    tvl_e18,
                    active,
                )
            }
        };

        if is_active && tvl_e18 >= min_liquid_tier_e18 {
            liquid_pids.push(pid_u32);
        }
        if tokens_vec.iter().any(|t| hub_tokens.contains_key(t)) {
            hub_pids.push(pid_u32);
        }
        pool_token_vecs.push(tokens_vec);
        locators.push(locator);
    }

    let num_tokens = u32::try_from(token_metas.len())
        .map_err(|_| IndexerError::Overflow("token count exceeded u32::MAX"))?;
    let pool_token_slices: Vec<&[TokenId]> = pool_token_vecs.iter().map(Vec::as_slice).collect();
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
    snapshot.uni_v2 = uni_v2;
    snapshot.aero_v2 = aero_v2;
    snapshot.uni_v3 = uni_v3;
    snapshot.aero_cl = aero_cl;
    snapshot.uni_v4 = uni_v4;
    snapshot.curve_ng = curve_ng;
    snapshot.balancer = balancer;
    snapshot.pendle = pendle;
    snapshot.erc4626 = erc4626;
    snapshot.validate_invariants()?;
    Ok(snapshot)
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
