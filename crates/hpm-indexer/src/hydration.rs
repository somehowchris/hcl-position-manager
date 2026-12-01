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
use std::fmt;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, FixedBytes, Signed, U256, Uint, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use bytes::Bytes;
use hashbrown::HashMap;
use hpm_domain::{CanonicalWriter, Chain, DiagCode};
use hpm_pool_state::soa::{
    CURVE_FEE_DENOMINATOR, FeeCapViolation, FeeCaps, PPM_DENOMINATOR, WAD_FEE_DENOMINATOR,
    bps_to_ppm, curve_fee_to_ppm_ceil, wad_fee_to_ppm_ceil,
};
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
    balancer_ext, curve_ng_ext, pendle_ext, slipstream_ext, solidly_v2_ext, univ2_ext, univ3_ext,
};
use crate::error::IndexerError;

/// Uniswap v4 `PoolKey.fee` dynamic-fee flag bit (`0x800000`).
pub const UNIV4_DYNAMIC_FEE_FLAG: u32 = 0x80_0000;

/// Default half-width in `tickBitmap` words hydrated around the active tick for CLMM pools
/// (`±4` words = `2,304` tick-spacing slots around spot).
pub const DEFAULT_ACTIVE_TICK_WINDOW_WORDS: u16 = 4;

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

    /// Returns the typed [`PoolFeeCapKey`] uniquely identifying this pool across all 9 families.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Overflow`] only if a `UniV4` seed's `fee` or `tick_spacing`
    /// exceeds Solidity `uint24`/`int24` bounds.
    pub fn fee_cap_key(&self) -> Result<PoolFeeCapKey, IndexerError> {
        match self {
            Self::UniV2 { address, .. }
            | Self::AeroV2 { address, .. }
            | Self::UniV3 { address, .. }
            | Self::AeroCl { address, .. }
            | Self::CurveNg { address, .. }
            | Self::Balancer { address, .. } => Ok(PoolFeeCapKey::Contract(*address)),
            Self::UniV4 { pool_key, .. } => {
                Ok(PoolFeeCapKey::UniV4PoolId(compute_univ4_pool_id(pool_key)?))
            }
            Self::Pendle { market, .. } => Ok(PoolFeeCapKey::Contract(*market)),
            Self::Erc4626 { vault, .. } => Ok(PoolFeeCapKey::Contract(*vault)),
        }
    }

    /// Returns the [`HydrationRequest::fee_caps`] lookup address for ALL 9 `PoolKindTag` families.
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
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates bytecode verification, fee-cap admission, pass-1/pass-2 Multicall3 hydration, fail-closed CLMM tick eviction, and CSR/SoA snapshot assembly"
)]
pub async fn hydrate_pool_snapshot_with(
    client: &ErpcClient,
    header: &SnapshotHeader,
    request: &HydrationRequest<'_>,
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

    // 3. Verify live runtime bytecode for every distinct admitted pool target pinned at `header`.
    let admitted_seeds: Vec<&PoolSeed> = admitted.iter().map(|&(seed, _)| seed).collect();
    let verified_codes = verify_pool_bytecodes(
        client,
        header,
        config.bytecode_policy,
        request.strictness,
        &admitted_seeds,
        request.registry,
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
        append_pass1_calls(seed, request.strictness, &mut requests)?;
        spans.push(PassOneSpan {
            seed,
            admission,
            start,
            end: requests.len(),
        });
    }

    let pass1_results = client.multicall3_pinned(header, &requests).await?;

    // 5. Decode Pass 1 responses into intermediate hydrated pool records.
    let tables = TokenTables {
        map: &token_map,
        metas: &token_metas,
    };
    let mut hydrated = Vec::with_capacity(spans.len());
    for span in spans {
        let decoded = pass1_results
            .get(span.start..span.end)
            .ok_or(PassOneFailure::Failed(Cow::Borrowed(
                "Multicall3 response slice truncated",
            )))
            .and_then(|results| {
                decode_pass1_pool(span.seed, results, tables, span.admission, header.timestamp)
            });
        match decoded {
            Ok(record) => hydrated.push(record),
            Err(failure) => rejected_pools.push(failure.record(span.seed)),
        }
    }

    // 6. Optional Pass 2: batched CLMM initialized tick-page hydration for UniV3 / AeroCl / UniV4.
    //    Fail closed per pool on any failed `tickBitmap` or `ticks`/`getTickInfo` read (`M11`),
    //    a required read (`E6001`).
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
                        code: Some(DiagCode::E6001),
                        reason,
                    });
                } else {
                    kept.push(record);
                }
            }
            hydrated = kept;
        }
    }

    // 7. Assemble CSR + all 9 SoA tables + Roaring bitmaps + validate invariants.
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

/// A pool's slot in the pass-1 Multicall3 batch: its seed, its admission and its calls.
#[derive(Clone, Copy, Debug)]
struct PassOneSpan<'a> {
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
                PoolSeed::AeroV2 { .. }
                | PoolSeed::UniV3 { .. }
                | PoolSeed::AeroCl { .. }
                | PoolSeed::CurveNg { .. }
                | PoolSeed::Balancer { .. }
                | PoolSeed::Pendle { .. } => {}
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

#[expect(
    clippy::too_many_lines,
    reason = "verifies pinned eth_getCode, SELFDESTRUCT, EIP-7702, and registry/seed codehash parity across all primary and UniV4 auxiliary targets"
)]
async fn verify_pool_bytecodes(
    client: &ErpcClient,
    header: &SnapshotHeader,
    policy: BytecodeCheckPolicy,
    strictness: HydrationStrictness,
    pools: &[&PoolSeed],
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

    let mut verified = HashMap::with_capacity(unique_targets.len());
    for (addr, (kind_tag, explicit_hash)) in unique_targets {
        let refuse = |code: Option<DiagCode>, reason: Cow<'static, str>| RejectedPoolRecord {
            protocol_tag: kind_tag,
            address: addr,
            code,
            reason,
        };
        let code = client.get_code_pinned(header, addr).await?;
        if code.is_empty() {
            rejected.push(refuse(
                None,
                Cow::Borrowed("empty runtime bytecode at pinned block"),
            ));
            continue;
        }
        if extract_eip7702_delegate(&code).is_some() {
            rejected.push(refuse(
                Some(DiagCode::E3034),
                Cow::Borrowed("E3034 unexpected EIP-7702 delegated EOA bytecode"),
            ));
            continue;
        }
        if scan_evm_bytecode_for_selfdestruct(&code) {
            rejected.push(refuse(
                Some(DiagCode::E3033),
                Cow::Borrowed("E3033 metamorphic SELFDESTRUCT opcode in bytecode"),
            ));
            continue;
        }

        let observed_hash = keccak256(&code);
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
    strictness: HydrationStrictness,
    out: &mut Vec<MulticallRequest>,
) -> Result<(), IndexerError> {
    match seed {
        PoolSeed::UniV2 { address, .. } => {
            out.push(mc_allow(
                *address,
                uni_v2_abi::getReservesCall {}.abi_encode(),
            ));
            if strictness == HydrationStrictness::FailClosed {
                out.push(mc_allow(*address, univ2_ext::token0Call {}.abi_encode()));
                out.push(mc_allow(*address, univ2_ext::token1Call {}.abi_encode()));
            }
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
            out.push(mc_allow(
                *address,
                solidly_v2_ext::POOL_TYPECall {}.abi_encode(),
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
        fee_cap_ppm: u32,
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
            let fee_cap_ppm = admission.checked_fee_cap_ppm(live_fee)?;
            let sqrt_price_x96 = U256::from(s0.sqrtPriceX96);
            let tvl_e18 = approx_clmm_in_range_tvl_e18(
                liq,
                sqrt_price_x96,
                token_meta_for(token_metas, t0),
                token_meta_for(token_metas, t1),
            );
            Ok(HydratedPoolData::Clmm {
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
            let fee_ppm = s0.lpFee.to::<u32>();
            let is_dynamic = (pool_key.fee & UNIV4_DYNAMIC_FEE_FLAG) != 0;
            // Dynamic-fee UniV4 pools carry `0x800000` in `pool_key.fee`: ALWAYS use live
            // `s0.lpFee` (even when `0`), NEVER fall back to the `0x800000` flag bit!
            let effective_fee = if is_dynamic {
                fee_ppm
            } else if admission.strictness == HydrationStrictness::FailClosed {
                if fee_ppm != pool_key.fee {
                    return Err(PoolRejection::InvalidOnchainParameter(
                        "UniV4 static-fee slot0.lpFee disagrees with pool_key.fee",
                    )
                    .into());
                }
                fee_ppm
            } else if fee_ppm == 0 {
                pool_key.fee
            } else {
                fee_ppm
            };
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
        return Err(Cow::Borrowed("CurveNg.stored_rates length mismatch").into());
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
    results: &[hpm_rpc::MulticallResult],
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
            let s = balancer_ext::getScalingFactorsCall::abi_decode_returns(raw_sf)
                .map_err(|e| Cow::Owned(format!("BalancerV2.getScalingFactors decode: {e}")))?;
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
        decode_balancer_balances_and_scaling(vault_binding, tokens, results)?;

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
    let amplification = match results.get(4) {
        Some(r) if r.succeeded => {
            let amp = balancer_ext::getAmplificationParameterCall::abi_decode_returns(
                r.return_data.as_ref(),
            )
            .map_err(|e| Cow::Owned(format!("Balancer.getAmplificationParameter decode: {e}")))?;
            if amp.precision.is_zero() {
                return Err(Cow::Borrowed("Balancer amplification precision is zero").into());
            }
            let normalized = amp
                .value
                .checked_div(amp.precision)
                .ok_or(Cow::Borrowed("Balancer amplification division error"))?;
            let val = u64::try_from(normalized)
                .map_err(|_| Cow::Borrowed("Balancer amplification exceeds u64"))?;
            amp_ok = val > 0;
            val
        }
        _ => 0,
    };

    // Fail closed if BOTH `getNormalizedWeights` and `getAmplificationParameter` failed/zeroed:
    // never silently downgrade a StablePool (or broken pool) to an equal-weight WeightedPool!
    if !weights_ok && !amp_ok {
        return Err(Cow::Borrowed(
            "Balancer pool failed both getNormalizedWeights and getAmplificationParameter",
        )
        .into());
    }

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
                fee_cap_ppm,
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

    const T0: Address = Address::repeat_byte(0x11);
    const T1: Address = Address::repeat_byte(0x22);

    const fn policy(strictness: HydrationStrictness, fee_cap_ppm: Option<u32>) -> PoolAdmission {
        PoolAdmission {
            strictness,
            fee_cap_ppm,
        }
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
    fn decode(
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
        assert_eq!(snap.aero_cl.replay_fee_ppm(0), Some(3_000));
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
}
