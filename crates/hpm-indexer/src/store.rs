//! Durable `redb` + crash-atomic `rkyv` storage and lock-free `scc::HashMap` live snapshot
//! registry (`SPEC-06 §3.5`, `SPEC-08 §4`).
//!
//! Strictly enforces:
//! - Lock-free per-chain `Arc<PoolSnapshot>` publication via `scc::HashMap` (ZERO `dashmap`,
//!   ZERO `std::sync::Mutex`, ZERO `.await` while holding any lock/guard).
//! - Crash-atomic `rkyv` snapshot writes (`temp file + fsync + rename + parent dir fsync`) via
//!   [`PoolSnapshot::write_rkyv_file`].
//! - Persistent `redb` tables for `RedbJournal`, timestamp-to-block binary-search caching,
//!   resumable `eth_getLogs` watermarks, and historical wallet checkpoints.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256};
use hashbrown::HashMap;
use hpm_domain::Chain;
use hpm_pool_state::{
    AddressBytes, AuxDeltaPresencePolicy, B256Bytes, BlockHeaderRecord, CustodyKind,
    JournalRetention, PoolKindTag, PoolSnapshot, PoolStateError, PoolVenueMeta, RedbJournal,
    ReversibleBlockDelta, TokenFlags, U256Bytes, apply_forward_delta,
};
use hpm_rpc::SnapshotHeader;
use parking_lot::Mutex as SyncMutex;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition, TableError};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::{Align, AlignedVec};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::IndexerError;
use crate::hydration::ExtendedPoolDelta;
use crate::hydration::{BalancerVaultBinding, HubTokenClass, PoolSeed, TokenSeed};

/// `(chain_id, block_number) -> rkyv CachedHeaderRecord` for archive binary-search reuse.
const BLOCK_HEADER_CACHE_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("block_header_cache");

/// `(chain_id, target_timestamp_unix_secs) -> rkyv CachedHeaderRecord` for O(1) `ts_to_block` hits.
const TS_RESOLUTION_CACHE_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("ts_to_block");

/// `(chain_id, owner_bytes, topic_set_hash) -> last_finalized_block` for resumable `eth_getLogs`.
const LOG_WATERMARK_TABLE: TableDefinition<'static, (u64, [u8; 20], [u8; 32]), u64> =
    TableDefinition::new("log_scan_watermarks");

/// `(chain_id, owner_bytes, block_number) -> rkyv bytes` for cached historical checkpoints.
const HISTORICAL_CHECKPOINT_TABLE: TableDefinition<'static, (u64, [u8; 20], u64), &'static [u8]> =
    TableDefinition::new("historical_checkpoints");

/// `(chain_id, pool_address) -> rkyv PoolRefreshMetaRecord` (Balancer Vault bindings & Pendle
/// routers used during pinned `M10` delta refresh).
const POOL_REFRESH_META_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("pool_refresh_meta");

/// `(chain_id, factory_address) -> last_scanned_block` for resumable factory pool discovery.
const FACTORY_WATERMARK_TABLE: TableDefinition<'static, (u64, [u8; 20]), u64> =
    TableDefinition::new("factory_scan_watermarks");

/// `(chain, factory, pinned block) -> next enumeration index`.
const FACTORY_INDEX_CURSOR_TABLE: TableDefinition<'static, (u64, [u8; 20], u64), u64> =
    TableDefinition::new("factory_index_cursors");

/// `(chain, child factory, pinned block) -> verified parent registry`.
const FACTORY_REGISTRY_PARENT_TABLE: TableDefinition<'static, (u64, [u8; 20], u64), [u8; 20]> =
    TableDefinition::new("factory_registry_parents");

/// `(chain_id, seed_key_hash) -> rkyv PersistedDiscoveredPool` for durable discovered pool seeds.
const DISCOVERED_POOL_SEEDS_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("discovered_pool_seeds");

/// `(chain_id, token_address) -> rkyv PersistedDiscoveredToken` for cached RPC-resolved ERC-20
/// metadata.
const DISCOVERED_TOKENS_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("discovered_token_meta");

/// `(chain_id, block_number, log_index) -> rkyv PersistedFactoryCreation` for live factory pool
/// creations observed during incremental `DeltaSyncEngine` sync (rolled back on reorg).
const FACTORY_CREATION_EVENTS_TABLE: TableDefinition<'static, (u64, u64, u64), &'static [u8]> =
    TableDefinition::new("factory_creation_events");

/// `(chain_id, contract_address) -> rkyv PersistedCodehashRecord` for durable immutable runtime
/// bytecode & EIP-1167 clone verification caching across hydration passes.
const VERIFIED_CODEHASHES_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("verified_codehashes");

/// `(chain_id, pool_key_address) -> rkyv PoolVenueMeta` for durable 29-protocol venue metadata
/// discovered alongside pool seeds (archived using `ProtocolIdRkyv`).
const DISCOVERED_VENUE_META_NAME: &str = "discovered_venue_meta";
const DISCOVERED_VENUE_META_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new(DISCOVERED_VENUE_META_NAME);
// redb gives &[u8; N] the same encoding and ordering as [u8; N]. Borrow the key
// during scans to avoid allocating a temporary Vec for every owned array decode.
const DISCOVERED_VENUE_META_SCAN: TableDefinition<
    'static,
    (u64, &'static [u8; 20]),
    &'static [u8],
> = TableDefinition::new(DISCOVERED_VENUE_META_NAME);

/// `meta_key -> u32` schema/format version metadata for snapshot migration.
const STORE_SCHEMA_META_TABLE: TableDefinition<'static, &'static str, u32> =
    TableDefinition::new("store_schema_meta");

/// Records a chain reset before any snapshot file is unlinked.
const PENDING_CHAIN_RESET_TABLE: TableDefinition<'static, u64, u8> =
    TableDefinition::new("pending_chain_reset");

/// Schema meta key recording the persisted `PoolSnapshot::FORMAT_VERSION`.
const SCHEMA_KEY_SNAPSHOT_FORMAT_VERSION: &str = "snapshot_format_version";

/// Schema meta key recording the `history_cache.redb` table + secondary-index schema version.
const SCHEMA_KEY_META_SCHEMA_VERSION: &str = "meta_schema_version";

/// Current `history_cache.redb` schema version (v2 adds secondary timestamp & reverse-invalidation
/// B-tree index tables; legacy v1 stores lacking this marker backfill atomically once on open).
const CURRENT_META_SCHEMA_VERSION: u32 = 2;

/// First `PoolSnapshot::FORMAT_VERSION` whose `ArchivedPoolSeedPayload` layout is compatible with
/// the v5+ discovery seed schema; stores persisted with a version strictly below this purge
/// incompatible legacy discovery seeds, venue metadata, and factory watermarks without decoding.
const FIRST_V5_DISCOVERY_FORMAT_VERSION: u32 = 5;

/// Secondary B-tree index `(chain_id, timestamp, block_number) -> ()` for O(log N)
/// `cached_timestamp_bracket` lookups without scanning `block_header_cache`.
const BLOCK_HEADER_BY_TS_INDEX: TableDefinition<'static, (u64, u64, u64), ()> =
    TableDefinition::new("block_header_by_ts_idx");

/// Reverse-invalidation index `(chain_id, resolved_block_number, target_timestamp) -> ()` for
/// O(log N + K) reorg pruning of `ts_to_block`.
const TS_RESOLUTION_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, u64), ()> =
    TableDefinition::new("ts_to_block_by_block_idx");

/// Reverse-invalidation index `(chain_id, block_number, owner_bytes) -> ()` for O(log N + K)
/// reorg pruning of `historical_checkpoints`.
const HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 20]), ()> =
    TableDefinition::new("historical_checkpoints_by_block_idx");

/// Reverse-invalidation index `(chain_id, last_scanned_block, owner_bytes, topic_set_hash) -> ()`
/// for O(log N + K) reorg pruning of `log_scan_watermarks`.
const LOG_WATERMARK_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 20], [u8; 32]), ()> =
    TableDefinition::new("log_scan_watermarks_by_block_idx");

/// Reverse-invalidation index `(chain_id, last_scanned_block, factory_address) -> ()` for
/// O(log N + K) reorg rewinding of `factory_scan_watermarks`.
const FACTORY_WATERMARK_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 20]), ()> =
    TableDefinition::new("factory_scan_watermarks_by_block_idx");

/// Reverse-invalidation index `(chain_id, pinned_block, factory_address) -> ()` for O(log N + K)
/// reorg pruning of `factory_index_cursors`.
const FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 20]), ()> =
    TableDefinition::new("factory_index_cursors_by_block_idx");

/// Reverse-invalidation index `(chain_id, pinned_block, child_factory) -> ()` for O(log N + K)
/// reorg pruning of `factory_registry_parents`.
const FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 20]), ()> =
    TableDefinition::new("factory_registry_parents_by_block_idx");

/// Reverse-invalidation index `(chain_id, discovered_block, seed_key_hash) -> ()` for
/// O(log N + K) reorg pruning of `discovered_pool_seeds`.
const DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 32]), ()> =
    TableDefinition::new("discovered_pool_seeds_by_block_idx");

/// Reverse-invalidation index `(chain_id, discovered_block, token_address) -> ()` for
/// O(log N + K) reorg pruning of `discovered_token_meta`.
const DISCOVERED_TOKENS_BY_BLOCK_INDEX: TableDefinition<'static, (u64, u64, [u8; 20]), ()> =
    TableDefinition::new("discovered_token_meta_by_block_idx");

/// Durable `rkyv` cache record for a verified immutable contract's runtime bytecode hash and
/// optional EIP-1167 minimal-proxy implementation target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PersistedCodehashRecord {
    /// `keccak256(runtime_bytecode)` of the target contract.
    pub codehash: B256Bytes,
    /// Implementation contract address if `target` is an EIP-1167 minimal proxy clone.
    pub eip1167_impl: Option<AddressBytes>,
    /// Verified safety bitflags (`bit 0` = non-empty, no SELFDESTRUCT, no EIP-7702).
    pub safety_flags: u8,
}

impl PersistedCodehashRecord {
    /// Safety bit indicating bytecode passed empty, EIP-7702, and SELFDESTRUCT checks.
    pub const SAFETY_VERIFIED_CLEAN: u8 = 1 << 0;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
enum PoolRefreshMetaRecord {
    BalancerV2 { vault: [u8; 20], pool_id: [u8; 32] },
    BalancerV3 { vault: [u8; 20] },
    PendleRouter { router: [u8; 20] },
    UniV4StateView { address: [u8; 20] },
}

impl PoolRefreshMetaRecord {
    const fn into_meta(self) -> PoolRefreshMeta {
        match self {
            Self::BalancerV2 { vault, pool_id } => {
                PoolRefreshMeta::BalancerVault(BalancerVaultBinding::V2 {
                    vault: Address::new(vault),
                    pool_id: B256::new(pool_id),
                })
            }
            Self::BalancerV3 { vault } => {
                PoolRefreshMeta::BalancerVault(BalancerVaultBinding::V3 {
                    vault: Address::new(vault),
                })
            }
            Self::PendleRouter { router } => PoolRefreshMeta::PendleRouter(Address::new(router)),
            Self::UniV4StateView { address } => {
                PoolRefreshMeta::UniV4StateView(Address::new(address))
            }
        }
    }
}

/// Decoded per-pool pinned-refresh metadata cached in [`IndexerStore`] for `M10` delta sync.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolRefreshMeta {
    /// Balancer V2 or V3 Vault binding (also used by Gyroscope pools backed by a Balancer Vault).
    BalancerVault(BalancerVaultBinding),
    /// Pendle router address used for `market.readState(router)`.
    PendleRouter(Address),
    /// Uniswap v4 `StateView` lens address associated with a `PoolManager`.
    UniV4StateView(Address),
}

impl PoolRefreshMeta {
    /// Extracts the [`BalancerVaultBinding`] if this entry is a Balancer or Gyro Vault binding.
    #[must_use]
    pub const fn balancer_vault_binding(self) -> Option<BalancerVaultBinding> {
        match self {
            Self::BalancerVault(binding) => Some(binding),
            Self::PendleRouter(_) | Self::UniV4StateView(_) => None,
        }
    }

    /// Extracts the Pendle router address if this entry is a Pendle market binding.
    #[must_use]
    pub const fn pendle_router(self) -> Option<Address> {
        match self {
            Self::PendleRouter(router) => Some(router),
            Self::BalancerVault(_) | Self::UniV4StateView(_) => None,
        }
    }

    /// Extracts the Uniswap v4 `StateView` lens address if this entry is a v4 manager binding.
    #[must_use]
    pub const fn univ4_state_view(self) -> Option<Address> {
        match self {
            Self::UniV4StateView(address) => Some(address),
            Self::BalancerVault(_) | Self::PendleRouter(_) => None,
        }
    }
}

/// Durable `rkyv` record of an RPC-discovered [`PoolSeed`] across all 9 `PoolKindTag` families.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PersistedDiscoveredPool {
    /// Block height at which this pool was discovered (pruned if `>= reorg_from_block`).
    pub discovered_block: u64,
    /// Factory/registry address that emitted or enumerated this pool (`0x0` for direct manifest).
    pub factory_address: AddressBytes,
    /// Derived fail-closed fee cap in ppm (`1_000_000 = 100%`).
    pub fee_cap_ppm: u32,
    /// Archived seed parameters.
    pub seed: ArchivedPoolSeedPayload,
}

#[expect(
    clippy::exhaustive_enums,
    reason = "rkyv Archive derives mirror and resolver enums for closed 14-family PoolSeed storage"
)]
mod archived_seed_payload {
    use hpm_domain::CanonicalWriter;
    use hpm_pool_state::{
        AddressBytes, B256Bytes, BinFlavor, GyroFlavor, HookPolicy, PancakeInfinityPoolKey,
        PmmFlavor, ShiftedFlavor, SolidlyCurveKind, UniV4PoolKey, VaultPauseState,
    };
    use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

    use crate::hydration::{BalancerVaultBinding, PoolSeed};

    /// Durable `rkyv`-archived mirror of [`PoolSeed`] covering all 14 families.
    #[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
    pub enum ArchivedPoolSeedPayload {
        /// Uniswap v2 constant-product pair.
        UniV2 {
            /// Pair contract address.
            address: AddressBytes,
            /// Token 0.
            token0: AddressBytes,
            /// Token 1.
            token1: AddressBytes,
            /// Static fee in bps.
            fee_bps: u16,
            /// Gas overhead.
            gas_overhead: u32,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Aerodrome / Velodrome Solidly v2 pool.
        AeroV2 {
            /// Pool contract address.
            address: AddressBytes,
            /// Token 0.
            token0: AddressBytes,
            /// Token 1.
            token1: AddressBytes,
            /// Curve kind.
            curve_kind: SolidlyCurveKind,
            /// Fee in ppm.
            fee_ppm: u32,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Uniswap v3 pool.
        UniV3 {
            /// Pool contract address.
            address: AddressBytes,
            /// Token 0.
            token0: AddressBytes,
            /// Token 1.
            token1: AddressBytes,
            /// Fee in ppm.
            fee_ppm: u32,
            /// Tick spacing.
            tick_spacing: i32,
            /// Active tick-bitmap word half-width.
            tick_window_words: u16,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Aerodrome / Velodrome Slipstream CL pool.
        AeroCl {
            /// Pool contract address.
            address: AddressBytes,
            /// Token 0.
            token0: AddressBytes,
            /// Token 1.
            token1: AddressBytes,
            /// Fee in ppm.
            fee_ppm: u32,
            /// Tick spacing.
            tick_spacing: i32,
            /// Active tick-bitmap word half-width.
            tick_window_words: u16,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Uniswap v4 singleton pool.
        UniV4 {
            /// `StateView` contract address.
            state_view: AddressBytes,
            /// Singleton `PoolManager` address.
            pool_manager: AddressBytes,
            /// Canonical 5-field `PoolKey`.
            pool_key: UniV4PoolKey,
            /// Hook safety policy.
            hook_policy: HookPolicy,
            /// Active tick-bitmap word half-width.
            tick_window_words: u16,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Curve `StableSwap`-NG pool.
        CurveNg {
            /// Pool contract address.
            address: AddressBytes,
            /// Ordered coin addresses.
            coins: Vec<AddressBytes>,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Balancer v2 / v3 pool.
        Balancer {
            /// Pool contract address.
            address: AddressBytes,
            /// Vault address.
            vault: AddressBytes,
            /// Optional V2 `poolId` (`None` = V3).
            v2_pool_id: Option<B256Bytes>,
            /// Ordered token addresses.
            tokens: Vec<AddressBytes>,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Pendle v3/v4 market.
        Pendle {
            /// Market address.
            market: AddressBytes,
            /// SY token address.
            sy: AddressBytes,
            /// PT token address.
            pt: AddressBytes,
            /// Router address.
            router: AddressBytes,
            /// Initial anchor (`1e18`).
            initial_anchor: i128,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// ERC-4626 / LST vault edge.
        Erc4626 {
            /// Vault address.
            vault: AddressBytes,
            /// Underlying asset address.
            asset: AddressBytes,
            /// Share token address.
            share: AddressBytes,
            /// Entry fee bps.
            entry_fee_bps: u16,
            /// Exit fee bps.
            exit_fee_bps: u16,
            /// Pause state.
            pause_state: VaultPauseState,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG pool.
        CurveCrypto {
            /// Pool contract address.
            address: AddressBytes,
            /// Ordered coin addresses (`2` or `3`).
            coins: Vec<AddressBytes>,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Gyroscope 2-CLP / 3-CLP / E-CLP pool backed by Balancer v2/v3 Vault.
        GyroElliptic {
            /// Pool contract address.
            address: AddressBytes,
            /// Backing Balancer Vault address.
            vault: AddressBytes,
            /// Optional Balancer v2 `bytes32` pool ID (`None` = v3).
            v2_pool_id: Option<B256Bytes>,
            /// Gyroscope curve flavor.
            flavor: GyroFlavor,
            /// Ordered token addresses (`2` or `3`).
            tokens: Vec<AddressBytes>,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Discrete constant-sum bin AMM (Liquidity Book v2.1/v2.2, Maverick v1/v2, Infinity Bin).
        DiscreteBin {
            /// Pool contract address (or `BinPoolManager`).
            address: AddressBytes,
            /// Token 0 / X / A address.
            token0: AddressBytes,
            /// Token 1 / Y / B address.
            token1: AddressBytes,
            /// Discrete bin flavor.
            flavor: BinFlavor,
            /// Bin step in bps or tick spacing.
            bin_step: u16,
            /// Optional 32-byte pool key ID (zero for standalone pools).
            pool_key_id: B256Bytes,
            /// Half-width in bins around `active_id` hydrated in `Full` mode.
            bin_window: u16,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Proactive / oracle-guided market maker (DODO DVM/DSP, `WOOFi` sPMM).
        ProactivePmm {
            /// Pool or `WooPPV2` contract address.
            address: AddressBytes,
            /// Base token (token0).
            token0: AddressBytes,
            /// Quote token (token1).
            token1: AddressBytes,
            /// PMM flavor.
            flavor: PmmFlavor,
            /// Optional oracle contract address (`WooracleV2` for `WOOFi`, zero for DODO).
            oracle: AddressBytes,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Shifted / virtual-reserve constant product (Fluid DEX, Kyber DMM, `SmarDex`, Bancor, Carbon).
        ShiftedCp {
            /// Pool or controller contract address.
            address: AddressBytes,
            /// Token 0 address.
            token0: AddressBytes,
            /// Token 1 address.
            token1: AddressBytes,
            /// Shifted CP flavor.
            flavor: ShiftedFlavor,
            /// Directional `0 -> 1` fee hint in ppm.
            fee_ppm_01: u32,
            /// Directional `1 -> 0` fee hint in ppm.
            fee_ppm_10: u32,
            /// Optional pinned bytecode hash.
            expected_codehash: Option<B256Bytes>,
        },
        /// Convex Booster wrapper backed by a Curve LP token.
        ConvexBooster {
            /// Convex Booster contract.
            booster: AddressBytes,
            /// Booster pool ID.
            pid: u32,
            /// Underlying Curve LP token.
            lp_token: AddressBytes,
            /// Convex deposit token.
            deposit_token: AddressBytes,
            /// Verified Curve pool address, or zero if unavailable.
            underlying_curve_pool: AddressBytes,
        },
        /// `WooFi` proactive market maker with one or two base tokens.
        WooFi {
            /// `WooPPV2` pool contract.
            address: AddressBytes,
            /// First base token.
            base: AddressBytes,
            /// Quote token.
            quote: AddressBytes,
            /// Optional second base token.
            second_base: Option<AddressBytes>,
            /// `WooracleV2` contract.
            oracle: AddressBytes,
        },
        /// Ambient singleton liquidity curve.
        Ambient {
            /// `CrocSwapDex` singleton.
            dex: AddressBytes,
            /// `CrocQuery` lens for this singleton.
            query: AddressBytes,
            /// Base token.
            base: AddressBytes,
            /// Quote token.
            quote: AddressBytes,
            /// Ambient pool index.
            pool_idx: u128,
        },
        /// Ekubo singleton concentrated-liquidity pool.
        Ekubo {
            /// Ekubo Core singleton.
            core: AddressBytes,
            /// First currency.
            token0: AddressBytes,
            /// Second currency.
            token1: AddressBytes,
            /// Raw Q0.64 swap fee.
            fee: u64,
            /// Native tick spacing.
            tick_spacing: u32,
            /// Pool extension contract.
            extension: AddressBytes,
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
        /// Finalized native `CoW` `BPool`.
        CowBPool {
            /// Pool contract address.
            address: AddressBytes,
            /// Ordered final tokens.
            tokens: Vec<AddressBytes>,
        },
    }

    impl ArchivedPoolSeedPayload {
        /// Converts a [`PoolSeed`] reference into its `rkyv`-persistable payload.
        #[expect(
            clippy::too_many_lines,
            reason = "closed 9-family PoolSeed mirror conversion"
        )]
        #[must_use]
        pub fn from_seed(seed: &PoolSeed) -> Self {
            match seed {
                PoolSeed::ConvexBooster {
                    booster,
                    pid,
                    lp_token,
                    deposit_token,
                    underlying_curve_pool,
                } => Self::ConvexBooster {
                    booster: AddressBytes::from(*booster),
                    pid: *pid,
                    lp_token: AddressBytes::from(*lp_token),
                    deposit_token: AddressBytes::from(*deposit_token),
                    underlying_curve_pool: AddressBytes::from(*underlying_curve_pool),
                },
                PoolSeed::WooFi {
                    address,
                    base,
                    quote,
                    second_base,
                    oracle,
                } => Self::WooFi {
                    address: AddressBytes::from(*address),
                    base: AddressBytes::from(*base),
                    quote: AddressBytes::from(*quote),
                    second_base: second_base.map(AddressBytes::from),
                    oracle: AddressBytes::from(*oracle),
                },
                PoolSeed::Ambient {
                    dex,
                    query,
                    base,
                    quote,
                    pool_idx,
                } => Self::Ambient {
                    dex: AddressBytes::from(*dex),
                    query: AddressBytes::from(*query),
                    base: AddressBytes::from(*base),
                    quote: AddressBytes::from(*quote),
                    pool_idx: *pool_idx,
                },
                PoolSeed::Ekubo {
                    core,
                    token0,
                    token1,
                    fee,
                    tick_spacing,
                    extension,
                } => Self::Ekubo {
                    core: AddressBytes::from(*core),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    fee: *fee,
                    tick_spacing: *tick_spacing,
                    extension: AddressBytes::from(*extension),
                },
                PoolSeed::PancakeInfinityCl { key } => Self::PancakeInfinityCl { key: *key },
                PoolSeed::PancakeInfinityBin { key, bin_window } => Self::PancakeInfinityBin {
                    key: *key,
                    bin_window: *bin_window,
                },
                PoolSeed::UniV2 {
                    address,
                    token0,
                    token1,
                    fee_bps,
                    gas_overhead,
                    expected_codehash,
                } => Self::UniV2 {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    fee_bps: *fee_bps,
                    gas_overhead: *gas_overhead,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::AeroV2 {
                    address,
                    token0,
                    token1,
                    curve_kind,
                    fee_ppm,
                    expected_codehash,
                } => Self::AeroV2 {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    curve_kind: *curve_kind,
                    fee_ppm: *fee_ppm,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::UniV3 {
                    address,
                    token0,
                    token1,
                    fee_ppm,
                    tick_spacing,
                    tick_window_words,
                    expected_codehash,
                } => Self::UniV3 {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    fee_ppm: *fee_ppm,
                    tick_spacing: *tick_spacing,
                    tick_window_words: *tick_window_words,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::AeroCl {
                    address,
                    token0,
                    token1,
                    fee_ppm,
                    tick_spacing,
                    tick_window_words,
                    expected_codehash,
                } => Self::AeroCl {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    fee_ppm: *fee_ppm,
                    tick_spacing: *tick_spacing,
                    tick_window_words: *tick_window_words,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::UniV4 {
                    state_view,
                    pool_manager,
                    pool_key,
                    hook_policy,
                    tick_window_words,
                    expected_codehash,
                } => Self::UniV4 {
                    state_view: AddressBytes::from(*state_view),
                    pool_manager: AddressBytes::from(*pool_manager),
                    pool_key: *pool_key,
                    hook_policy: *hook_policy,
                    tick_window_words: *tick_window_words,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::CurveNg {
                    address,
                    coins,
                    expected_codehash,
                } => Self::CurveNg {
                    address: AddressBytes::from(*address),
                    coins: coins.iter().copied().map(AddressBytes::from).collect(),
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::CowBPool { address, tokens } => Self::CowBPool {
                    address: (*address).into(),
                    tokens: tokens.iter().copied().map(AddressBytes::from).collect(),
                },
                PoolSeed::Balancer {
                    address,
                    vault_binding,
                    tokens,
                    expected_codehash,
                } => {
                    let (vault, v2_pool_id) = match *vault_binding {
                        BalancerVaultBinding::V2 { vault, pool_id } => {
                            (AddressBytes::from(vault), Some(B256Bytes::from(pool_id)))
                        }
                        BalancerVaultBinding::V3 { vault } => (AddressBytes::from(vault), None),
                    };
                    Self::Balancer {
                        address: AddressBytes::from(*address),
                        vault,
                        v2_pool_id,
                        tokens: tokens.iter().copied().map(AddressBytes::from).collect(),
                        expected_codehash: expected_codehash.map(B256Bytes::from),
                    }
                }
                PoolSeed::Pendle {
                    market,
                    sy,
                    pt,
                    router,
                    initial_anchor,
                    expected_codehash,
                } => Self::Pendle {
                    market: AddressBytes::from(*market),
                    sy: AddressBytes::from(*sy),
                    pt: AddressBytes::from(*pt),
                    router: AddressBytes::from(*router),
                    initial_anchor: *initial_anchor,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::Erc4626 {
                    vault,
                    asset,
                    share,
                    entry_fee_bps,
                    exit_fee_bps,
                    pause_state,
                    expected_codehash,
                } => Self::Erc4626 {
                    vault: AddressBytes::from(*vault),
                    asset: AddressBytes::from(*asset),
                    share: AddressBytes::from(*share),
                    entry_fee_bps: *entry_fee_bps,
                    exit_fee_bps: *exit_fee_bps,
                    pause_state: *pause_state,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::CurveCrypto {
                    address,
                    coins,
                    expected_codehash,
                } => Self::CurveCrypto {
                    address: AddressBytes::from(*address),
                    coins: coins.iter().copied().map(AddressBytes::from).collect(),
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::GyroElliptic {
                    address,
                    vault_binding,
                    flavor,
                    tokens,
                    expected_codehash,
                } => {
                    let (vault, v2_pool_id) = match *vault_binding {
                        BalancerVaultBinding::V2 { vault, pool_id } => {
                            (AddressBytes::from(vault), Some(B256Bytes::from(pool_id)))
                        }
                        BalancerVaultBinding::V3 { vault } => (AddressBytes::from(vault), None),
                    };
                    Self::GyroElliptic {
                        address: AddressBytes::from(*address),
                        vault,
                        v2_pool_id,
                        flavor: *flavor,
                        tokens: tokens.iter().copied().map(AddressBytes::from).collect(),
                        expected_codehash: expected_codehash.map(B256Bytes::from),
                    }
                }
                PoolSeed::DiscreteBin {
                    address,
                    token0,
                    token1,
                    flavor,
                    bin_step,
                    pool_key_id,
                    bin_window,
                    expected_codehash,
                } => Self::DiscreteBin {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    flavor: *flavor,
                    bin_step: *bin_step,
                    pool_key_id: B256Bytes::from(*pool_key_id),
                    bin_window: *bin_window,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::ProactivePmm {
                    address,
                    token0,
                    token1,
                    flavor,
                    oracle,
                    expected_codehash,
                } => Self::ProactivePmm {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    flavor: *flavor,
                    oracle: AddressBytes::from(*oracle),
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
                PoolSeed::ShiftedCp {
                    address,
                    token0,
                    token1,
                    flavor,
                    fee_ppm_01,
                    fee_ppm_10,
                    expected_codehash,
                } => Self::ShiftedCp {
                    address: AddressBytes::from(*address),
                    token0: AddressBytes::from(*token0),
                    token1: AddressBytes::from(*token1),
                    flavor: *flavor,
                    fee_ppm_01: *fee_ppm_01,
                    fee_ppm_10: *fee_ppm_10,
                    expected_codehash: expected_codehash.map(B256Bytes::from),
                },
            }
        }

        /// Reconstructs a [`PoolSeed`] from this persisted payload.
        #[expect(
            clippy::too_many_lines,
            reason = "closed 9-family PoolSeed reconstruction"
        )]
        #[must_use]
        pub fn into_seed(self) -> PoolSeed {
            match self {
                Self::ConvexBooster {
                    booster,
                    pid,
                    lp_token,
                    deposit_token,
                    underlying_curve_pool,
                } => PoolSeed::ConvexBooster {
                    booster: booster.to_address(),
                    pid,
                    lp_token: lp_token.to_address(),
                    deposit_token: deposit_token.to_address(),
                    underlying_curve_pool: underlying_curve_pool.to_address(),
                },
                Self::WooFi {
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
                Self::Ambient {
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
                    pool_idx,
                },
                Self::Ekubo {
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
                    fee,
                    tick_spacing,
                    extension: extension.to_address(),
                },
                Self::PancakeInfinityCl { key } => PoolSeed::PancakeInfinityCl { key },
                Self::PancakeInfinityBin { key, bin_window } => {
                    PoolSeed::PancakeInfinityBin { key, bin_window }
                }
                Self::UniV2 {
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
                    fee_bps,
                    gas_overhead,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::AeroV2 {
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
                    curve_kind,
                    fee_ppm,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::UniV3 {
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
                    fee_ppm,
                    tick_spacing,
                    tick_window_words,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::AeroCl {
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
                    fee_ppm,
                    tick_spacing,
                    tick_window_words,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::UniV4 {
                    state_view,
                    pool_manager,
                    pool_key,
                    hook_policy,
                    tick_window_words,
                    expected_codehash,
                } => PoolSeed::UniV4 {
                    state_view: state_view.to_address(),
                    pool_manager: pool_manager.to_address(),
                    pool_key,
                    hook_policy,
                    tick_window_words,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::CurveNg {
                    address,
                    coins,
                    expected_codehash,
                } => PoolSeed::CurveNg {
                    address: address.to_address(),
                    coins: coins.into_iter().map(AddressBytes::to_address).collect(),
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::CowBPool { address, tokens } => PoolSeed::CowBPool {
                    address: address.to_address(),
                    tokens: tokens.into_iter().map(AddressBytes::to_address).collect(),
                },
                Self::Balancer {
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
                Self::Balancer {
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
                    tokens: tokens.into_iter().map(AddressBytes::to_address).collect(),
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::Pendle {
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
                    initial_anchor,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::Erc4626 {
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
                    entry_fee_bps,
                    exit_fee_bps,
                    pause_state,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::CurveCrypto {
                    address,
                    coins,
                    expected_codehash,
                } => PoolSeed::CurveCrypto {
                    address: address.to_address(),
                    coins: coins.into_iter().map(AddressBytes::to_address).collect(),
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::GyroElliptic {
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
                    flavor,
                    tokens: tokens.into_iter().map(AddressBytes::to_address).collect(),
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::DiscreteBin {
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
                    flavor,
                    bin_step,
                    pool_key_id: pool_key_id.to_b256(),
                    bin_window,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::ProactivePmm {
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
                    flavor,
                    oracle: oracle.to_address(),
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
                Self::ShiftedCp {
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
                    flavor,
                    fee_ppm_01,
                    fee_ppm_10,
                    expected_codehash: expected_codehash.map(B256Bytes::to_b256),
                },
            }
        }

        /// Computes a deterministic 32-byte primary key for this pool seed.
        #[must_use]
        #[expect(
            clippy::too_many_lines,
            reason = "explicitly encodes each persisted seed identity"
        )]
        pub fn storage_key_hash(&self) -> [u8; 32] {
            let mut w = CanonicalWriter::new("hpm.dev/v1/discovered-pool-seed");
            match self {
                Self::ConvexBooster { booster, pid, .. } => {
                    w.write_u8(14);
                    w.write_bytes(&booster.0);
                    w.write_u32(*pid);
                }
                Self::WooFi {
                    address,
                    base,
                    quote,
                    second_base,
                    ..
                } => {
                    w.write_u8(15);
                    w.write_bytes(&address.0);
                    w.write_bytes(&base.0);
                    w.write_bytes(&quote.0);
                    w.write_bytes(&second_base.unwrap_or_default().0);
                }
                Self::Ambient {
                    dex,
                    base,
                    quote,
                    pool_idx,
                    ..
                } => {
                    w.write_u8(16);
                    w.write_bytes(&dex.0);
                    w.write_bytes(&base.0);
                    w.write_bytes(&quote.0);
                    w.write_bytes(&pool_idx.to_be_bytes());
                }
                Self::Ekubo {
                    core,
                    token0,
                    token1,
                    fee,
                    tick_spacing,
                    extension,
                } => {
                    w.write_u8(17);
                    w.write_bytes(&core.0);
                    w.write_bytes(&token0.0);
                    w.write_bytes(&token1.0);
                    w.write_bytes(&fee.to_be_bytes());
                    w.write_u32(*tick_spacing);
                    w.write_bytes(&extension.0);
                }
                Self::PancakeInfinityCl { key } | Self::PancakeInfinityBin { key, .. } => {
                    w.write_u8(if matches!(self, Self::PancakeInfinityCl { .. }) {
                        18
                    } else {
                        19
                    });
                    w.write_bytes(&key.currency0.0);
                    w.write_bytes(&key.currency1.0);
                    w.write_bytes(&key.hooks.0);
                    w.write_bytes(&key.pool_manager.0);
                    w.write_u32(key.fee);
                    w.write_bytes(&key.parameters.0);
                }
                Self::UniV2 { address, .. } => {
                    w.write_u8(0);
                    w.write_bytes(&address.0);
                }
                Self::AeroV2 { address, .. } => {
                    w.write_u8(1);
                    w.write_bytes(&address.0);
                }
                Self::UniV3 { address, .. } => {
                    w.write_u8(2);
                    w.write_bytes(&address.0);
                }
                Self::AeroCl { address, .. } => {
                    w.write_u8(3);
                    w.write_bytes(&address.0);
                }
                Self::UniV4 {
                    pool_manager,
                    pool_key,
                    ..
                } => {
                    w.write_u8(4);
                    w.write_bytes(&pool_manager.0);
                    w.write_bytes(&pool_key.currency0.0);
                    w.write_bytes(&pool_key.currency1.0);
                    w.write_u32(pool_key.fee);
                    w.write_bytes(&pool_key.tick_spacing.to_le_bytes());
                    w.write_bytes(&pool_key.hooks.0);
                }
                Self::CurveNg { address, .. } => {
                    w.write_u8(5);
                    w.write_bytes(&address.0);
                }
                Self::Balancer { address, .. } | Self::CowBPool { address, .. } => {
                    w.write_u8(6);
                    w.write_bytes(&address.0);
                }
                Self::Pendle { market, .. } => {
                    w.write_u8(7);
                    w.write_bytes(&market.0);
                }
                Self::Erc4626 { vault, .. } => {
                    w.write_u8(8);
                    w.write_bytes(&vault.0);
                }
                Self::CurveCrypto { address, .. } => {
                    w.write_u8(9);
                    w.write_bytes(&address.0);
                }
                Self::GyroElliptic { address, .. } => {
                    w.write_u8(10);
                    w.write_bytes(&address.0);
                }
                Self::DiscreteBin {
                    address,
                    pool_key_id,
                    ..
                } => {
                    w.write_u8(11);
                    w.write_bytes(&address.0);
                    w.write_bytes(&pool_key_id.0);
                }
                Self::ProactivePmm {
                    address,
                    token0,
                    token1,
                    ..
                } => {
                    w.write_u8(12);
                    w.write_bytes(&address.0);
                    w.write_bytes(&token0.0);
                    w.write_bytes(&token1.0);
                }
                Self::ShiftedCp {
                    address,
                    token0,
                    token1,
                    ..
                } => {
                    w.write_u8(13);
                    w.write_bytes(&address.0);
                    w.write_bytes(&token0.0);
                    w.write_bytes(&token1.0);
                }
            }
            w.finalize().0
        }
    }
}

pub use archived_seed_payload::ArchivedPoolSeedPayload;

/// Durable `rkyv` record of RPC-resolved ERC-20 [`TokenSeed`] metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PersistedDiscoveredToken {
    /// Block height at which this token metadata was observed.
    pub discovered_block: u64,
    /// Token contract address.
    pub address: AddressBytes,
    /// ERC-20 `decimals()`.
    pub decimals: u8,
    /// Hazard flags.
    pub flags: TokenFlags,
    /// Custody classification.
    pub custody_kind: CustodyKind,
    /// Approximate `1e18`-scaled base price hint.
    pub base_price_hint_e18: u128,
    /// `0` = `Standard`, `1` = `Hub`.
    pub hub_class_tag: u8,
}

impl PersistedDiscoveredToken {
    /// Converts a [`TokenSeed`] into a persistable `rkyv` record pinned at `discovered_block`.
    #[must_use]
    pub fn from_token_seed(seed: &TokenSeed, discovered_block: u64) -> Self {
        Self {
            discovered_block,
            address: AddressBytes::from(seed.address),
            decimals: seed.decimals,
            flags: seed.flags,
            custody_kind: seed.custody_kind,
            base_price_hint_e18: seed.base_price_hint_e18,
            hub_class_tag: match seed.hub_class {
                HubTokenClass::Standard => 0,
                HubTokenClass::Hub => 1,
            },
        }
    }

    /// Reconstructs a [`TokenSeed`] from this persisted record.
    #[must_use]
    pub const fn into_token_seed(self) -> TokenSeed {
        TokenSeed {
            address: self.address.to_address(),
            decimals: self.decimals,
            flags: self.flags,
            custody_kind: self.custody_kind,
            base_price_hint_e18: self.base_price_hint_e18,
            hub_class: if self.hub_class_tag == 1 {
                HubTokenClass::Hub
            } else {
                HubTokenClass::Standard
            },
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct FactoryResumeState {
    pub(crate) watermark: Option<u64>,
    pub(crate) cursor: Option<(u64, u64)>,
}

/// Factory floors and the creations still above their own floor, from one read transaction.
#[derive(Debug, Default)]
pub(crate) struct FactoryWatermarkScan {
    pub(crate) watermarks: HashMap<Address, u64>,
    pub(crate) creations: Vec<PersistedFactoryCreation>,
    /// Preserve the unfiltered query hint. It determines whether a `UniV4` lookup checks every key.
    pub(crate) scanned_rows: usize,
}

/// Durable `rkyv` record of a factory pool-creation log observed during incremental
/// `DeltaSyncEngine` sync (automatically pruned on reorg rollback).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PersistedFactoryCreation {
    /// Canonical block height at which the factory emitted the pool-creation event.
    pub block_number: u64,
    /// Canonical block hash at which the event was observed.
    pub block_hash: B256Bytes,
    /// Log index inside the block.
    pub log_index: u64,
    /// Emitting factory / singleton contract address.
    pub factory: AddressBytes,
    /// Pool family created.
    pub pool_kind: PoolKindTag,
    /// Newly created pool / market address (or `PoolManager` for `UniV4`).
    pub pool_address: AddressBytes,
    /// Optional 32-byte pool identifier (`UniV4` `PoolId` or `Balancer V2` `poolId`).
    pub pool_id: Option<B256Bytes>,
    /// Tokens announced by the creation event (if included in log data).
    pub tokens: Vec<AddressBytes>,
    /// Optional fee parameter (ppm for V3/V4, Curve fee for `CurveNG`).
    pub fee_param: Option<u32>,
    /// Optional tick spacing (`UniV3`/`AeroCl`/`UniV4`).
    pub tick_spacing: Option<i32>,
    /// Optional hook address (`UniV4`).
    pub hooks: Option<AddressBytes>,
}

/// Reversible before/after diff for one `AeroV2SoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct AeroV2AuxDelta {
    /// Row index inside `AeroV2SoA`.
    pub row_index: u32,
    /// Pre-block reserve0.
    pub prev_reserve0: U256Bytes,
    /// Pre-block reserve1.
    pub prev_reserve1: U256Bytes,
    /// Post-block reserve0.
    pub next_reserve0: U256Bytes,
    /// Post-block reserve1.
    pub next_reserve1: U256Bytes,
}

/// Reversible before/after diff for one `Erc4626EdgeSoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct Erc4626AuxDelta {
    /// Row index inside `Erc4626EdgeSoA`.
    pub row_index: u32,
    /// Pre-block `totalAssets`.
    pub prev_total_assets: U256Bytes,
    /// Pre-block `totalSupply`.
    pub prev_total_supply: U256Bytes,
    /// Pre-block `maxDeposit`.
    pub prev_max_deposit: U256Bytes,
    /// Pre-block vault-wide `maxRedeem`.
    pub prev_max_redeem: U256Bytes,
    /// Post-block `totalAssets`.
    pub next_total_assets: U256Bytes,
    /// Post-block `totalSupply`.
    pub next_total_supply: U256Bytes,
    /// Post-block `maxDeposit`.
    pub next_max_deposit: U256Bytes,
    /// Post-block vault-wide `maxRedeem`.
    pub next_max_redeem: U256Bytes,
}

/// Reversible before/after diff for one CLMM `TickPageStore` `(pool_row, tick_idx)` entry
/// (`M11` / `R2-M4`).
///
/// Tracks BOTH `liquidity_net` and `liquidity_gross` symmetrically with zero bool fields:
/// - `prev_liquidity_gross == 0 && next_liquidity_gross > 0`: inserts tick in sorted order on
///   forward replay, removes on reverse rollback.
/// - `prev_liquidity_gross > 0 && next_liquidity_gross > 0`: updates `(net, gross)` in-place.
/// - `prev_liquidity_gross > 0 && next_liquidity_gross == 0`: removes cleared tick on forward
///   replay (eliminating ghost swap steps), re-inserts on reverse rollback!
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ClmmTickNetAuxDelta {
    /// Owning CLMM partition (`UniV3`, `AeroCl`, or `UniV4`).
    pub protocol: PoolKindTag,
    /// Owning pool row index inside `ClmmSoA`.
    pub pool_row_index: u32,
    /// Tick index (`int24`).
    pub tick_idx: i32,
    /// Pre-block `liquidity_net` (`0` when `prev_liquidity_gross == 0`).
    pub prev_liquidity_net: i128,
    /// Pre-block `liquidity_gross` (`0` iff the tick was absent before this block).
    pub prev_liquidity_gross: u128,
    /// Post-block `liquidity_net` (`0` when `next_liquidity_gross == 0`).
    pub next_liquidity_net: i128,
    /// Post-block `liquidity_gross` (`0` iff the tick was cleared and removed in this block).
    pub next_liquidity_gross: u128,
}

/// Reversible before/after diff for one `CurveNgSoA` row (`M10`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CurveNgAuxDelta {
    /// Row index inside `CurveNgSoA`.
    pub row_index: u32,
    /// Pre-block coin balances slice.
    pub prev_balances: Vec<U256Bytes>,
    /// Pre-block stored rate multipliers slice.
    pub prev_stored_rates: Vec<U256Bytes>,
    /// Pre-block `[initial_a, future_a, initial_a_time, future_a_time, fee, offpeg_fee_multiplier, admin_fee]`.
    pub prev_params: [u64; 7],
    /// Post-block coin balances slice.
    pub next_balances: Vec<U256Bytes>,
    /// Post-block stored rate multipliers slice.
    pub next_stored_rates: Vec<U256Bytes>,
    /// Post-block `[initial_a, future_a, initial_a_time, future_a_time, fee, offpeg_fee_multiplier, admin_fee]`.
    pub next_params: [u64; 7],
}

/// Reversible before/after diff for one `BalancerSoA` row (`M10`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BalancerAuxDelta {
    /// Row index inside `BalancerSoA`.
    pub row_index: u32,
    /// Pre-block token balances slice.
    pub prev_balances: Vec<U256Bytes>,
    /// Pre-block WAD scaling factors slice.
    pub prev_scaling_factors: Vec<U256Bytes>,
    /// Pre-block swap fee (`1e18` WAD).
    pub prev_swap_fee_wad: u64,
    /// Pre-block raw amplification `A`.
    pub prev_amplification: u64,
    /// Post-block token balances slice.
    pub next_balances: Vec<U256Bytes>,
    /// Post-block WAD scaling factors slice.
    pub next_scaling_factors: Vec<U256Bytes>,
    /// Post-block swap fee (`1e18` WAD).
    pub next_swap_fee_wad: u64,
    /// Post-block raw amplification `A`.
    pub next_amplification: u64,
    pub(crate) parameters: Option<BalancerAuxParameters>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub(crate) struct BalancerAuxParameters {
    pub(crate) prev_precision: Option<u64>,
    pub(crate) next_precision: Option<u64>,
    pub(crate) prev_surge: [u64; 2],
    pub(crate) next_surge: [u64; 2],
    pub(crate) prev_active: bool,
    pub(crate) next_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
struct LegacyBalancerAuxDelta {
    /// Row index inside `BalancerSoA`.
    row_index: u32,
    /// Pre-block token balances slice.
    prev_balances: Vec<U256Bytes>,
    /// Pre-block WAD scaling factors slice.
    prev_scaling_factors: Vec<U256Bytes>,
    /// Pre-block swap fee (`1e18` WAD).
    prev_swap_fee_wad: u64,
    /// Pre-block normalized amplification `A`.
    prev_amplification: u64,
    /// Post-block token balances slice.
    next_balances: Vec<U256Bytes>,
    /// Post-block WAD scaling factors slice.
    next_scaling_factors: Vec<U256Bytes>,
    /// Post-block swap fee (`1e18` WAD).
    next_swap_fee_wad: u64,
    /// Post-block normalized amplification `A`.
    next_amplification: u64,
}

/// Reversible before/after diff for one `PendleLogitSoA` row (`M10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PendleAuxDelta {
    /// Row index inside `PendleLogitSoA`.
    pub row_index: u32,
    /// Pre-block `total_pt`.
    pub prev_total_pt: i128,
    /// Pre-block `total_sy`.
    pub prev_total_sy: i128,
    /// Pre-block `total_lp`.
    pub prev_total_lp: i128,
    /// Pre-block `scalar_root`.
    pub prev_scalar_root: i128,
    /// Pre-block `expiry`.
    pub prev_expiry: u64,
    /// Pre-block `ln_fee_rate_root`.
    pub prev_ln_fee_rate_root: u64,
    /// Pre-block pinned treasury `reserve_fee_percent` (`0..=100`).
    pub prev_reserve_fee_percent: u8,
    /// Pre-block `last_ln_implied_rate`.
    pub prev_last_ln_implied_rate: u64,
    /// Pre-block `py_index_stored`.
    pub prev_py_index_stored: U256Bytes,
    /// Pre-block `py_index_last_updated`.
    pub prev_py_index_last_updated: u64,
    /// Post-block `total_pt`.
    pub next_total_pt: i128,
    /// Post-block `total_sy`.
    pub next_total_sy: i128,
    /// Post-block `total_lp`.
    pub next_total_lp: i128,
    /// Post-block `scalar_root`.
    pub next_scalar_root: i128,
    /// Post-block `expiry`.
    pub next_expiry: u64,
    /// Post-block `ln_fee_rate_root`.
    pub next_ln_fee_rate_root: u64,
    /// Post-block pinned treasury `reserve_fee_percent` (`0..=100`).
    pub next_reserve_fee_percent: u8,
    /// Post-block `last_ln_implied_rate`.
    pub next_last_ln_implied_rate: u64,
    /// Post-block `py_index_stored`.
    pub next_py_index_stored: U256Bytes,
    /// Post-block `py_index_last_updated`.
    pub next_py_index_last_updated: u64,
}

/// Complete before/after `rkyv`-encoded [`PoolSnapshot`] committed ONLY on blocks where
/// incremental factory-creation hydration structurally adds newly deployed pool(s) into the
/// active snapshot.
///
/// Stored inside `AUX_DELTAS_TABLE` in the exact same `RedbJournal` ACID write transaction as the
/// block header so forward crash-recovery replay and multi-block L1/L2 reorg rollback remain
/// bit-for-bit exact across interleaved pool creations and swaps.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct StructuralSnapshotSwap {
    /// Exact `rkyv` bytes of the pre-block `PoolSnapshot` (restored on reorg rollback).
    pub pre_block_snapshot_rkyv: Vec<u8>,
    /// Exact `rkyv` bytes of the post-block `PoolSnapshot` including newly hydrated pool(s)
    /// (replayed on forward crash recovery).
    pub post_block_snapshot_rkyv: Vec<u8>,
}

/// Complete reversible auxiliary-pool delta for one mined block (`AeroV2`, `Erc4626`, CLMM
/// `TickPageStore` `liquidity_net`, `CurveNg`, `Balancer`, `Pendle`, and optional structural
/// pool-addition snapshot swap).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ReversibleAuxiliaryDelta {
    /// Block number.
    pub block_number: u64,
    /// Block hash.
    pub block_hash: B256Bytes,
    /// `AeroV2` reserve diffs.
    pub aero_v2_deltas: Vec<AeroV2AuxDelta>,
    /// `Erc4626` asset/supply/cap diffs.
    pub erc4626_deltas: Vec<Erc4626AuxDelta>,
    /// Hydrated CLMM tick-page `liquidity_net` & dynamic tick-insertion diffs.
    pub clmm_tick_net_deltas: Vec<ClmmTickNetAuxDelta>,
    /// `CurveNg` pinned refresh diffs.
    pub curve_ng_deltas: Vec<CurveNgAuxDelta>,
    /// `Balancer` pinned refresh diffs.
    pub balancer_deltas: Vec<BalancerAuxDelta>,
    /// `Pendle` pinned refresh diffs.
    pub pendle_deltas: Vec<PendleAuxDelta>,
    /// Pinned extended AMM row and eligibility changes.
    pub extended_pool_deltas: Vec<ExtendedPoolDelta>,
    /// Present ONLY when newly created factory pool(s) were structurally hydrated into the
    /// snapshot at this block.
    pub structural_swap: Option<StructuralSnapshotSwap>,
}

// The pre-v5 journal layout remains readable during crash recovery and reorg rollback.
const AUX_DELTA_V8_PREFIX: &[u8] = b"HPM-AUX-8\0";
/// Same layout as [`AUX_DELTA_V8_PREFIX`], for a block whose pinned state was not refreshed. Such a
/// row is only a step between two refreshed blocks: it is never the journal tip and a rollback never
/// stops at it.
const AUX_DELTA_V8_LOG_ONLY_PREFIX: &[u8] = b"HPM-AUX-8L\0";
const AUX_DELTA_V7_PREFIX: &[u8] = b"HPM-AUX-7\0";
const AUX_DELTA_V5_PREFIX: &[u8] = b"HPM-AUX-5\0";

#[derive(Archive, RkyvSerialize, RkyvDeserialize)]
struct LegacyAuxiliaryDelta {
    block_number: u64,
    block_hash: B256Bytes,
    aero_v2_deltas: Vec<AeroV2AuxDelta>,
    erc4626_deltas: Vec<Erc4626AuxDelta>,
    clmm_tick_net_deltas: Vec<ClmmTickNetAuxDelta>,
    curve_ng_deltas: Vec<CurveNgAuxDelta>,
    balancer_deltas: Vec<LegacyBalancerAuxDelta>,
    pendle_deltas: Vec<PendleAuxDelta>,
    structural_swap: Option<StructuralSnapshotSwap>,
}

impl ReversibleAuxiliaryDelta {
    /// Returns the total count of individual pool/tick updates inside this auxiliary delta.
    #[must_use]
    pub const fn total_updates(&self) -> usize {
        self.aero_v2_deltas
            .len()
            .saturating_add(self.erc4626_deltas.len())
            .saturating_add(self.clmm_tick_net_deltas.len())
            .saturating_add(self.curve_ng_deltas.len())
            .saturating_add(self.balancer_deltas.len())
            .saturating_add(self.pendle_deltas.len())
            .saturating_add(self.extended_pool_deltas.len())
    }
}

/// Compact `rkyv`-archived block header stored in `redb` caches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CachedHeaderRecord {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Parent block hash.
    pub parent_hash: B256Bytes,
    /// State root.
    pub state_root: B256Bytes,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Block EIP-1559 base fee in wei.
    pub base_fee_per_gas: u128,
}

impl CachedHeaderRecord {
    /// Converts a [`SnapshotHeader`] into a persistent [`CachedHeaderRecord`].
    #[must_use]
    pub fn from_snapshot_header(header: &SnapshotHeader) -> Self {
        Self {
            chain_id: header.chain.chain_id().0,
            block_number: header.block_number,
            block_hash: B256Bytes::from(header.block_hash),
            parent_hash: B256Bytes::from(header.parent_hash),
            state_root: B256Bytes::from(header.state_root),
            timestamp: header.timestamp,
            base_fee_per_gas: header.base_fee_per_gas,
        }
    }

    /// Converts back to a validated [`SnapshotHeader`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::PoolState`] if `chain_id` is unsupported.
    pub fn to_snapshot_header(self) -> Result<SnapshotHeader, IndexerError> {
        let chain = Chain::from_chain_id(self.chain_id).map_err(PoolStateError::from)?;
        Ok(SnapshotHeader {
            chain,
            block_number: self.block_number,
            block_hash: self.block_hash.to_b256(),
            parent_hash: self.parent_hash.to_b256(),
            state_root: self.state_root.to_b256(),
            timestamp: self.timestamp,
            base_fee_per_gas: self.base_fee_per_gas,
            excess_blob_gas: None,
            prevrandao: None,
        })
    }
}

/// Tightest cached `(lower_bound, upper_bound)` block headers bracketing a target timestamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CachedTimestampBracket {
    /// Highest cached block in `[low_block, high_block]` with `timestamp <= target_unix_secs`.
    pub lower: Option<SnapshotHeader>,
    /// Lowest cached block in `[low_block, high_block]` with `timestamp > target_unix_secs`.
    pub upper: Option<SnapshotHeader>,
}

/// Route-local index of matching redb keys. Each list follows the seed table's
/// iteration order. Never retain a payload or a row matching only the union.
pub(crate) struct RouteSeedScan {
    union: std::collections::BTreeSet<[u8; 20]>,
    keys: BTreeMap<std::collections::BTreeSet<[u8; 20]>, Vec<[u8; 32]>>,
    generation: Option<(Chain, u64, Arc<()>)>,
    venues_checked: Option<(Chain, Arc<()>, usize)>,
}

impl RouteSeedScan {
    pub(crate) fn new(scopes: impl Iterator<Item = std::collections::BTreeSet<Address>>) -> Self {
        let mut union = std::collections::BTreeSet::new();
        let mut keys = BTreeMap::new();
        for scope in scopes {
            let tokens: std::collections::BTreeSet<_> =
                scope.into_iter().map(Address::into_array).collect();
            union.extend(&tokens);
            keys.insert(tokens, Vec::new());
        }
        Self {
            union,
            keys,
            generation: None,
            venues_checked: None,
        }
    }

    fn record(
        &mut self,
        archived: &ArchivedPersistedDiscoveredPool,
        key: [u8; 32],
        remaining: &mut usize,
    ) {
        if self.keys.is_empty()
            || !IndexerStore::archived_seed_touches_pair(&archived.seed, &self.union)
        {
            return;
        }
        for (scope, keys) in &mut self.keys {
            if IndexerStore::archived_seed_touches_pair(&archived.seed, scope) {
                if *remaining == 0 {
                    // Dense true hits (e.g. shared hubs) can fan out to every pair.
                    // Disable reuse for the rest of this route, never truncate a result.
                    self.keys.clear();
                    return;
                }
                *remaining -= 1;
                keys.push(key);
            }
        }
    }
}

/// One read snapshot for the synchronous checkpoint preflight. Its headers still need live
/// canonicality checks before use.
pub(crate) struct CheckpointCacheRead {
    cid: u64,
    pub(crate) high: Option<SnapshotHeader>,
    headers: redb::ReadOnlyTable<(u64, u64), &'static [u8]>,
    resolutions: redb::ReadOnlyTable<(u64, u64), &'static [u8]>,
}

impl CheckpointCacheRead {
    fn lookup(
        table: &redb::ReadOnlyTable<(u64, u64), &'static [u8]>,
        cid: u64,
        key: u64,
        context: &str,
    ) -> Result<Option<SnapshotHeader>, IndexerError> {
        table
            .get((cid, key))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("{context}: {e}"))))?
            .map(|guard| decode_cached_header(guard.value())?.to_snapshot_header())
            .transpose()
    }

    pub(crate) fn resolution(&self, ts: u64) -> Result<Option<SnapshotHeader>, IndexerError> {
        Self::lookup(&self.resolutions, self.cid, ts, "get ts table")
    }

    pub(crate) fn header(&self, block: u64) -> Result<Option<SnapshotHeader>, IndexerError> {
        Self::lookup(&self.headers, self.cid, block, "get header cache")
    }
}

// A reset replaces the sole strong reference under this lock. Writers retain
// only a weak reference while staging, so an old checkpoint cannot become
// the new initial snapshot when the journal has been cleared.
type ChainPublishLock = Arc<SyncMutex<Arc<()>>>;

/// Durable storage & lock-free active snapshot registry backing `hpm-indexer`.
#[derive(Debug)]
pub struct IndexerStore {
    data_dir: PathBuf,
    snapshot_dir: PathBuf,
    in_memory: bool,
    journal: RedbJournal,
    meta_db: Database,
    /// All changes to `DISCOVERED_POOL_SEEDS_TABLE` must use `commit_seed_write`.
    seed_generation: SyncMutex<Arc<()>>,
    /// Every venue metadata mutation must commit via `commit_venue_write`.
    venue_generation: SyncMutex<Arc<()>>,
    active_snapshots: scc::HashMap<Chain, Arc<PoolSnapshot>>,
    chain_sync_locks: scc::HashMap<Chain, Arc<AsyncMutex<()>>>,
    chain_publish_locks: scc::HashMap<Chain, ChainPublishLock>,
    /// `(block number, block hash)` of each chain's `latest-chain-*.rkyv`, the file recovery
    /// replays the journal onto. The journal is never pruned past it. Absent while that file is
    /// unknown or being replaced; read and written under the chain's publish lock.
    durable_snapshots: scc::HashMap<Chain, (u64, B256Bytes)>,
    /// Blocks of journal each chain keeps. Absent until its reorg depth is known.
    journal_windows: scc::HashMap<Chain, u64>,
    ephemeral_write_seq: AtomicU64,
    flushed_ephemeral_seq: AtomicU64,
}

impl IndexerStore {
    /// Opens (or initializes) an [`IndexerStore`] rooted at `data_dir`.
    ///
    /// Layout created under `data_dir`:
    /// - `index.redb`: ACID `hpm_pool_state::RedbJournal` (blocks, reversible deltas, generations)
    /// - `history_cache.redb`: `ts_to_block`, archive header cache, log watermarks, checkpoints
    /// - `snapshots/`: crash-atomic `rkyv` [`PoolSnapshot`] files
    ///
    /// Automatically recovers any previously committed `JournalGeneration` snapshots into the
    /// lock-free `scc::HashMap` on startup.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on filesystem, `redb`, or snapshot validation failure.
    pub fn open(data_dir: &Path) -> Result<Self, IndexerError> {
        let store = Self::open_without_recovery(data_dir)?;
        store.recover_published_snapshots()?;
        Ok(store)
    }

    /// Opens (or initializes) an [`IndexerStore`] rooted at `data_dir` and atomically resets
    /// `chain`'s snapshot files, `RedbJournal` entries, and discovery metadata **BEFORE**
    /// `recover_published_snapshots` runs, leaving all other chains intact.
    ///
    /// Required by `hpm index --full-rehydrate` so a pre-existing `JournalIntegrity` mismatch on
    /// `chain` can NEVER block full rehydration from recovering cleanly!
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on filesystem, `redb`, or remaining-chain recovery failure.
    pub fn open_resetting_chain(data_dir: &Path, chain: Chain) -> Result<Self, IndexerError> {
        let store = Self::open_without_recovery(data_dir)?;
        store.reset_chain_state_for_rehydrate(chain)?;
        store.recover_published_snapshots()?;
        Ok(store)
    }

    /// Opens an ephemeral in-memory [`IndexerStore`] backed by
    /// [`redb::backends::InMemoryBackend`] with zero filesystem directories, zero files, and zero
    /// `fsync` syscalls.
    ///
    /// Supports all `redb` cache, watermark, discovery, and journal operations identically to an
    /// on-disk [`IndexerStore`]. Operations that publish on-disk `.rkyv` snapshot files fail
    /// closed with [`IndexerError::Store`] so an ephemeral store never touches local disk.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on in-memory `redb` initialization failure.
    pub fn open_in_memory() -> Result<Self, IndexerError> {
        let journal = RedbJournal::open_in_memory()?;
        let meta_db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!(
                    "open in-memory history_cache.redb: {e}"
                )))
            })?;
        init_and_backfill_meta_db(&meta_db)?;
        Ok(Self {
            data_dir: PathBuf::new(),
            snapshot_dir: PathBuf::new(),
            in_memory: true,
            journal,
            meta_db,
            seed_generation: SyncMutex::default(),
            venue_generation: SyncMutex::default(),
            active_snapshots: scc::HashMap::new(),
            chain_sync_locks: scc::HashMap::new(),
            chain_publish_locks: scc::HashMap::new(),
            ephemeral_write_seq: AtomicU64::new(0),
            flushed_ephemeral_seq: AtomicU64::new(0),
            durable_snapshots: scc::HashMap::new(),
            journal_windows: scc::HashMap::new(),
        })
    }

    /// Returns `true` when this store is backed purely by in-memory `redb` databases.
    #[must_use]
    pub const fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    fn open_without_recovery(data_dir: &Path) -> Result<Self, IndexerError> {
        let snapshot_dir = data_dir.join("snapshots");
        if !snapshot_dir.is_dir() {
            fs::create_dir_all(&snapshot_dir)?;
        }

        let journal = RedbJournal::open(&data_dir.join("index.redb"))?;
        let meta_db = Database::create(data_dir.join("history_cache.redb")).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open history_cache.redb: {e}")))
        })?;

        // Fast-open path: verify schema version and table presence in a single read-only
        // transaction so already-initialized DBs skip write transactions & fdatasync completely.
        // Legacy v1 DBs lacking secondary/reverse indexes backfill atomically once on first open.
        let schema_ready = {
            let read_txn = meta_db
                .begin_read()
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin schema check: {e}"))))?;
            check_meta_schema_ready(&read_txn)?
        };
        if !schema_ready {
            init_and_backfill_meta_db(&meta_db)?;
        }

        let active_snapshots = scc::HashMap::new();
        let chain_sync_locks = scc::HashMap::new();
        let chain_publish_locks = scc::HashMap::new();
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            snapshot_dir,
            in_memory: false,
            journal,
            meta_db,
            seed_generation: SyncMutex::default(),
            venue_generation: SyncMutex::default(),
            active_snapshots,
            chain_sync_locks,
            chain_publish_locks,
            ephemeral_write_seq: AtomicU64::new(0),
            flushed_ephemeral_seq: AtomicU64::new(0),
            durable_snapshots: scc::HashMap::new(),
            journal_windows: scc::HashMap::new(),
        })
    }

    fn begin_ephemeral_meta_write(
        &self,
        ctx: &str,
    ) -> Result<redb::WriteTransaction, IndexerError> {
        let mut write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("{ctx}: {e}"))))?;
        write_txn
            .set_durability(Durability::None)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("{ctx} durability: {e}"))))?;
        Ok(write_txn)
    }

    fn commit_ephemeral_meta_write(
        &self,
        write_txn: redb::WriteTransaction,
        ctx: &str,
    ) -> Result<(), IndexerError> {
        // Increment while holding redb's exclusive write transaction lock so any concurrent
        // `flush_history_cache` observes this ephemeral commit's sequence number before committing.
        self.ephemeral_write_seq.fetch_add(1, Ordering::AcqRel);
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("{ctx}: {e}"))))?;
        Ok(())
    }

    // Invalidate even on a failed commit. Readers that overlap the commit
    // simply take an independent redb snapshot without reusing or saving keys.
    fn commit_seed_write(
        &self,
        txn: redb::WriteTransaction,
        ctx: &str,
    ) -> Result<(), IndexerError> {
        let mut generation = self.seed_generation.lock();
        *generation = Arc::new(());
        // Compound resets and purges clear seeds and venue metadata together.
        self.commit_venue_write(txn, ctx)
    }

    fn commit_venue_write(
        &self,
        txn: redb::WriteTransaction,
        ctx: &str,
    ) -> Result<(), IndexerError> {
        let mut generation = self.venue_generation.lock();
        *generation = Arc::new(());
        self.commit_durable_meta_write(txn, ctx)
    }

    fn commit_durable_meta_write(
        &self,
        mut write_txn: redb::WriteTransaction,
        ctx: &str,
    ) -> Result<(), IndexerError> {
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("{ctx} durability: {e}"))))?;
        let covered_seq = self.ephemeral_write_seq.load(Ordering::Acquire);
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("{ctx}: {e}"))))?;
        self.flushed_ephemeral_seq
            .fetch_max(covered_seq, Ordering::Release);
        Ok(())
    }

    /// Durably flushes any buffered non-durable ephemeral history cache writes
    /// (`block_header_cache`, `ts_to_block`, `historical_checkpoints`) in `history_cache.redb`
    /// with a single [`redb::Durability::Immediate`] commit.
    ///
    /// Returns immediately without starting a write transaction if no ephemeral writes are
    /// pending. Note that dropping [`IndexerStore`] cleanly also promotes pending non-durable
    /// commits automatically via `redb`, and every canonical metadata write (`invalidate`,
    /// watermarks, discovered pools/tokens) already commits with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` commit failure.
    pub fn flush_history_cache(&self) -> Result<(), IndexerError> {
        if self.ephemeral_write_seq.load(Ordering::Acquire)
            <= self.flushed_ephemeral_seq.load(Ordering::Acquire)
        {
            return Ok(());
        }
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin history cache flush: {e}")))
        })?;
        self.commit_durable_meta_write(write_txn, "commit history cache flush")
    }

    /// Lets appends to `chain` prune its journal down to what reorg searches `max_reorg_depth`
    /// blocks deep need. Until this is called for a chain, all its rows are kept. The window never
    /// narrows, so engines with different depths can share one store.
    ///
    /// Rows deleted under a narrower window do not come back: a reorg past them fails closed with
    /// [`IndexerError::DeepReorgBeyondJournal`].
    pub fn retain_journal_for_reorg_depth(&self, chain: Chain, max_reorg_depth: u64) {
        let window = JournalRetention::window_for_reorg_depth(max_reorg_depth);
        let _ = self
            .journal_windows
            .entry_sync(chain)
            .and_modify(|kept| *kept = window.max(*kept))
            .or_insert(window);
    }

    /// Journal rows `chain` may drop on the next append, or `None` (keep all) while its reorg
    /// depth or its on-disk snapshot is unknown.
    ///
    /// The caller holds the chain's publish lock until that append commits: otherwise a snapshot
    /// could be published at a row the append is about to delete.
    fn journal_retention(&self, chain: Chain) -> Option<JournalRetention> {
        let window = self.journal_windows.read_sync(&chain, |_, kept| *kept)?;
        self.durable_snapshots
            .read_sync(&chain, |_, &(block, hash)| {
                JournalRetention::new(window, block, hash)
            })
    }

    fn record_durable_snapshot(&self, chain: Chain, snapshot: &PoolSnapshot) {
        let header = &snapshot.header;
        let _ = self
            .durable_snapshots
            .upsert_sync(chain, (header.block_number, header.block_hash));
    }

    fn check_snapshot_pin(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<(), IndexerError> {
        let header = &snapshot.header;
        let journaled = match self.journal.block_header(chain, header.block_number)? {
            Some(row) => row.block_hash == header.block_hash,
            None => self.journal.oldest_block_number(chain)?.is_none(),
        };
        if !journaled {
            return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                format!(
                    "snapshot ({}, {}) is not in the journal of {chain}",
                    header.block_number, header.block_hash
                ),
            )));
        }
        Ok(())
    }

    /// Replaces `latest-chain-*.rkyv`, the snapshot recovery starts from. The caller holds the
    /// chain's publish lock. The caller owns the stage outside the lock so a
    /// failed publication can unlink the private archive after releasing it.
    ///
    /// A snapshot outside a nonempty journal is refused: recovery could not replay onto it.
    fn replace_snapshot_files(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
        versioned_path: &Path,
        latest_path: &Path,
        staged: &mut StagedSnapshot,
    ) -> Result<(), IndexerError> {
        if staged.generation.upgrade().is_none() {
            return Err(IndexerError::Store(Cow::Borrowed(
                "chain reset while staging a snapshot",
            )));
        }
        // A rollback or pruning may have invalidated the pin while the file was written.
        self.check_snapshot_pin(chain, snapshot)?;
        // If replacing fails, either file may be the one on disk: prune nothing until a later
        // replacement succeeds.
        let _ = self.durable_snapshots.remove_sync(&chain);
        staged.publish(versioned_path, latest_path, snapshot)?;
        self.record_durable_snapshot(chain, snapshot);
        Ok(())
    }

    /// Lock order: `chain_sync_lock`, then this, then the journal's `redb` write transaction.
    fn chain_publish_lock(&self, chain: Chain) -> ChainPublishLock {
        if let Some(lock) = self
            .chain_publish_locks
            .read_sync(&chain, |_, v| Arc::clone(v))
        {
            return lock;
        }
        let created = Arc::new(SyncMutex::new(Arc::new(())));
        match self
            .chain_publish_locks
            .insert_sync(chain, Arc::clone(&created))
        {
            Ok(()) => created,
            Err(_) => self
                .chain_publish_locks
                .read_sync(&chain, |_, v| Arc::clone(v))
                .unwrap_or(created),
        }
    }

    /// Returns the per-chain async synchronization lock serializing delta sync, journal
    /// reconciliation, reorg rollbacks, and snapshot commits (`R2-M3`).
    #[must_use]
    pub fn chain_sync_lock(&self, chain: Chain) -> Arc<AsyncMutex<()>> {
        if let Some(lock) = self
            .chain_sync_locks
            .read_sync(&chain, |_, v| Arc::clone(v))
        {
            return lock;
        }
        let created = Arc::new(AsyncMutex::new(()));
        match self
            .chain_sync_locks
            .insert_sync(chain, Arc::clone(&created))
        {
            Ok(()) => created,
            Err(_) => self
                .chain_sync_locks
                .read_sync(&chain, |_, v| Arc::clone(v))
                .unwrap_or(created),
        }
    }

    /// Root data directory containing `index.redb`, `history_cache.redb`, and `snapshots/`.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Directory containing crash-atomically published `.rkyv` [`PoolSnapshot`] files.
    #[must_use]
    pub fn snapshot_dir(&self) -> &Path {
        &self.snapshot_dir
    }

    /// Borrows the underlying ACID [`RedbJournal`].
    #[must_use]
    pub const fn journal(&self) -> &RedbJournal {
        &self.journal
    }

    /// Returns the currently active immutable `Arc<PoolSnapshot>` for `chain` without locking
    /// across async boundaries.
    #[must_use]
    pub fn active_snapshot(&self, chain: Chain) -> Option<Arc<PoolSnapshot>> {
        self.active_snapshots
            .read_sync(&chain, |_, v| Arc::clone(v))
    }

    /// Checks for the exact, already validated snapshot under the publication lock.
    /// A writer can replace it during the header RPC, even at the same block hash.
    pub(crate) fn is_still_active(&self, chain: Chain, snapshot: &Arc<PoolSnapshot>) -> bool {
        let publish_lock = self.chain_publish_lock(chain);
        let _publish_guard = publish_lock.lock();
        self.active_snapshots
            .read_sync(&chain, |_, active| Arc::ptr_eq(active, snapshot))
            .unwrap_or(false)
    }

    /// Publishes an in-memory `Arc<PoolSnapshot>` into the lock-free `scc::HashMap` without
    /// writing a new disk file (used after `RedbJournal::rollback_snapshot_to_block` has already
    /// durably persisted the rolled-back generation file).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::PoolState`] if `snapshot` violates any routing invariant.
    pub fn set_active_snapshot_in_memory(
        &self,
        chain: Chain,
        snapshot: PoolSnapshot,
    ) -> Result<Arc<PoolSnapshot>, IndexerError> {
        snapshot.validate_invariants()?;
        let arc = Arc::new(snapshot);
        let publish_lock = self.chain_publish_lock(chain);
        let previous = {
            let _publish_guard = publish_lock.lock();
            self.active_snapshots.upsert_sync(chain, Arc::clone(&arc))
        };
        // The last reader may be the store itself. Free the old pool arrays after unlocking.
        drop(previous);
        Ok(arc)
    }

    pub(crate) fn latest_snapshot_path(&self, chain: Chain) -> PathBuf {
        let cid = chain.chain_id().0;
        self.snapshot_dir.join(format!("latest-chain-{cid}.rkyv"))
    }

    pub(crate) fn write_snapshot_files(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<PathBuf, IndexerError> {
        let (versioned_path, latest_path, mut staged) =
            self.prepare_snapshot_write(chain, snapshot)?;
        let publish_lock = self.chain_publish_lock(chain);
        let _publish_guard = publish_lock.lock();
        self.replace_snapshot_files(chain, snapshot, &versioned_path, &latest_path, &mut staged)?;
        self.prune_unpinned_versioned_snapshots(
            chain,
            &versioned_path,
            DEFAULT_RETAINED_SNAPSHOT_GENERATIONS,
        );
        Ok(versioned_path)
    }

    fn prune_unpinned_versioned_snapshots(
        &self,
        chain: Chain,
        newly_written_path: &Path,
        max_unpinned: usize,
    ) {
        let cid = chain.chain_id().0;
        let prefix = format!("chain-{cid}-block-");
        let mut pinned_names: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        if let Some(name) = newly_written_path.file_name().and_then(|n| n.to_str()) {
            pinned_names.insert(name.to_owned());
        }
        if let Ok(Some(generation)) = self.journal.current_generation(chain)
            && !generation.snapshot_file.is_empty()
        {
            pinned_names.insert(generation.snapshot_file);
        }
        if let Some(active) = self.active_snapshot(chain) {
            let hash_hex = format!("{:x}", active.header.block_hash.to_b256());
            let hash_prefix = hash_hex.get(..16).unwrap_or(hash_hex.as_str());
            pinned_names.insert(format!(
                "chain-{cid}-block-{}-{hash_prefix}.rkyv",
                active.header.block_number
            ));
        }

        let Ok(entries) = fs::read_dir(&self.snapshot_dir) else {
            return;
        };
        let mut candidates: Vec<(u64, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !name_str.starts_with(&prefix)
                || !Path::new(name_str)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rkyv"))
            {
                continue;
            }
            if pinned_names.contains(name_str) {
                continue;
            }
            let rest = name_str.strip_prefix(&prefix).unwrap_or_default();
            let block_num = rest
                .split('-')
                .next()
                .and_then(|digits| digits.parse::<u64>().ok())
                .unwrap_or(0);
            candidates.push((block_num, name_str.to_owned(), entry.path()));
        }

        if candidates.len() <= max_unpinned {
            return;
        }
        candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, _, path) in candidates.into_iter().skip(max_unpinned) {
            let _ = remove_file_if_exists(&path);
        }
    }

    fn prepare_snapshot_write(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<(PathBuf, PathBuf, StagedSnapshot), IndexerError> {
        if self.in_memory {
            return Err(IndexerError::Store(Cow::Borrowed(
                "cannot publish on-disk snapshot files from an in-memory IndexerStore",
            )));
        }
        snapshot.validate_invariants()?;
        let cid = chain.chain_id().0;
        if snapshot.header.chain_id != cid {
            return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                "snapshot chain_id {} != target chain {chain} ({cid})",
                snapshot.header.chain_id
            ))));
        }

        let hash_hex = format!("{:x}", snapshot.header.block_hash.to_b256());
        let hash_prefix = hash_hex.get(..16).unwrap_or(hash_hex.as_str());
        let file_name = format!(
            "chain-{cid}-block-{}-{hash_prefix}.rkyv",
            snapshot.header.block_number
        );
        let versioned_path = self.snapshot_dir.join(&file_name);
        let latest_path = self.snapshot_dir.join(format!("latest-chain-{cid}.rkyv"));
        // Reject known noncanonical snapshots before writing a private file.
        let generation = {
            let lock = self.chain_publish_lock(chain);
            let guard = lock.lock();
            self.check_snapshot_pin(chain, snapshot)?;
            Arc::downgrade(&guard)
        };
        let (staged, file) = StagedSnapshot::create(&versioned_path, &latest_path, generation)?;
        StagedSnapshot::write_and_sync(file, snapshot)?;
        Ok((versioned_path, latest_path, staged))
    }

    /// Crash-safely resets ALL persisted snapshot files, discovery seeds/watermarks, factory
    /// creation records, refresh metadata, history caches, in-memory active snapshot, and
    /// `RedbJournal` state for `chain` prior to a full rehydration or deep-reorg rebuild,
    /// leaving all other chains untouched.
    ///
    /// The reset marker is committed before deleting snapshot files. The store then clears the
    /// per-chain metadata and journal in their respective transactions and clears the marker.
    /// An interrupted reset is completed on the next [`Self::open`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on `redb` or filesystem removal failure.
    #[expect(
        clippy::too_many_lines,
        reason = "executes ordered crash-safe marker commit, locked snapshot unlink, meta table purge, and journal reset"
    )]
    pub fn reset_chain_state_for_rehydrate(&self, chain: Chain) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;

        // Keep publication excluded until the journal and reset marker have
        // both been cleared. Invalidate files already staged outside the lock.
        let publish_lock = self.chain_publish_lock(chain);
        let mut generation = publish_lock.lock();
        self.set_pending_chain_reset(chain, true)?;
        *generation = Arc::new(());

        let current_gen_file = self
            .journal
            .current_generation(chain)
            .ok()
            .flatten()
            .map(|generation| self.snapshot_dir.join(generation.snapshot_file));

        // 1. Evict the active in-memory snapshot and unlink ALL on-disk `.rkyv` snapshot files
        //    for `chain` FIRST (`latest-chain-{cid}.rkyv`, any committed generation snapshot file,
        //    and versioned `chain-{cid}-block-*.rkyv` files) so a crash mid-reset can NEVER
        //    reactivate an old snapshot via `no_journal_fallback`!
        {
            let _ = self.durable_snapshots.remove_sync(&chain);
            let _ = self.active_snapshots.remove_sync(&chain);
            if !self.in_memory {
                let latest_path = self.snapshot_dir.join(format!("latest-chain-{cid}.rkyv"));
                remove_file_if_exists(&latest_path)?;
                if let Some(gen_path) = current_gen_file {
                    remove_file_if_exists(&gen_path)?;
                }
                let versioned_prefix = format!("chain-{cid}-block-");
                if self.snapshot_dir.is_dir() {
                    for entry in fs::read_dir(&self.snapshot_dir)? {
                        let entry = entry?;
                        let file_name = entry.file_name();
                        if let Some(name) = file_name.to_str()
                            && name.starts_with(&versioned_prefix)
                            && Path::new(name)
                                .extension()
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("rkyv"))
                        {
                            remove_file_if_exists(&entry.path())?;
                        }
                    }
                }
                // Durably persist all directory-entry unlinks on disk before clearing
                // `history_cache.redb` or `index.redb`, so sudden power loss can NEVER resurrect
                // an unlinked `.rkyv` snapshot.
                sync_directory(&self.snapshot_dir)?;
            }
        }

        // 2. Clear all per-chain discovery/cache/metadata tables and secondary indexes in
        //    `meta_db` in ONE ACID write transaction SECOND (before clearing `RedbJournal`).
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin chain reset txn: {e}"))))?;
        {
            clear_meta_range_table(
                &write_txn,
                BLOCK_HEADER_CACHE_TABLE,
                (cid, 0u64)..=(cid, u64::MAX),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                BLOCK_HEADER_BY_TS_INDEX,
                (cid, 0u64, 0u64)..=(cid, u64::MAX, u64::MAX),
            )?;
            clear_meta_range_table(
                &write_txn,
                TS_RESOLUTION_CACHE_TABLE,
                (cid, 0u64)..=(cid, u64::MAX),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                TS_RESOLUTION_BY_BLOCK_INDEX,
                (cid, 0u64, 0u64)..=(cid, u64::MAX, u64::MAX),
            )?;
            clear_meta_range_u64_table(
                &write_txn,
                LOG_WATERMARK_TABLE,
                (cid, [0u8; 20], [0u8; 32])..=(cid, [0xFFu8; 20], [0xFFu8; 32]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                LOG_WATERMARK_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20], [0u8; 32])..=(cid, u64::MAX, [0xFFu8; 20], [0xFFu8; 32]),
            )?;
            clear_meta_range_table(
                &write_txn,
                HISTORICAL_CHECKPOINT_TABLE,
                (cid, [0u8; 20], 0u64)..=(cid, [0xFFu8; 20], u64::MAX),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                POOL_REFRESH_META_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_factory_registry_parents(&write_txn, cid)?;
            clear_meta_range_unit_table(
                &write_txn,
                FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_u64_table(
                &write_txn,
                FACTORY_INDEX_CURSOR_TABLE,
                (cid, [0; 20], 0)..=(cid, [0xff; 20], u64::MAX),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_u64_table(
                &write_txn,
                FACTORY_WATERMARK_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                FACTORY_WATERMARK_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                DISCOVERED_POOL_SEEDS_TABLE,
                (cid, [0u8; 32])..=(cid, [0xFFu8; 32]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 32])..=(cid, u64::MAX, [0xFFu8; 32]),
            )?;
            clear_meta_range_table(
                &write_txn,
                DISCOVERED_TOKENS_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                DISCOVERED_TOKENS_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                FACTORY_CREATION_EVENTS_TABLE,
                (cid, 0u64, 0u64)..=(cid, u64::MAX, u64::MAX),
            )?;
            clear_meta_range_table(
                &write_txn,
                VERIFIED_CODEHASHES_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                DISCOVERED_VENUE_META_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
        }
        self.commit_seed_write(write_txn, "commit chain reset txn")?;

        // 3. Clear `RedbJournal` (`blocks`, `block_deltas`, `aux_deltas`, `ts_to_block`,
        //    `generations`) for `chain` in ONE ACID write transaction LAST.
        self.journal.reset_chain(chain)?;

        self.set_pending_chain_reset(chain, false)?;
        Ok(())
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "commits or clears the on-disk reset marker"
    )]
    fn set_pending_chain_reset(&self, chain: Chain, pending: bool) -> Result<(), IndexerError> {
        let write = self.meta_db.begin_write().map_err(factory_cursor_error)?;
        {
            let mut table = write
                .open_table(PENDING_CHAIN_RESET_TABLE)
                .map_err(factory_cursor_error)?;
            let chain_id = chain.chain_id().0;
            if pending {
                table.insert(chain_id, 1).map_err(factory_cursor_error)?;
            } else {
                table.remove(chain_id).map_err(factory_cursor_error)?;
            }
        }
        self.commit_durable_meta_write(write, "commit pending chain reset")
    }

    fn purge_orphaned_discovery_metadata(&self, chain: Chain) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin orphan discovery purge txn: {e}")))
        })?;
        {
            clear_meta_range_table(
                &write_txn,
                POOL_REFRESH_META_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_factory_registry_parents(&write_txn, cid)?;
            clear_meta_range_unit_table(
                &write_txn,
                FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_u64_table(
                &write_txn,
                FACTORY_INDEX_CURSOR_TABLE,
                (cid, [0; 20], 0)..=(cid, [0xff; 20], u64::MAX),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_u64_table(
                &write_txn,
                FACTORY_WATERMARK_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                FACTORY_WATERMARK_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                DISCOVERED_POOL_SEEDS_TABLE,
                (cid, [0u8; 32])..=(cid, [0xFFu8; 32]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 32])..=(cid, u64::MAX, [0xFFu8; 32]),
            )?;
            clear_meta_range_table(
                &write_txn,
                DISCOVERED_TOKENS_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_meta_range_unit_table(
                &write_txn,
                DISCOVERED_TOKENS_BY_BLOCK_INDEX,
                (cid, 0u64, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                FACTORY_CREATION_EVENTS_TABLE,
                (cid, 0u64, 0u64)..=(cid, u64::MAX, u64::MAX),
            )?;
            clear_meta_range_table(
                &write_txn,
                VERIFIED_CODEHASHES_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
            clear_meta_range_table(
                &write_txn,
                DISCOVERED_VENUE_META_TABLE,
                (cid, [0u8; 20])..=(cid, [0xFFu8; 20]),
            )?;
        }
        self.commit_seed_write(write_txn, "commit orphan discovery purge txn")?;
        Ok(())
    }

    /// Validates `snapshot`, writes it crash-atomically to disk (`temp file + fsync + rename +
    /// parent dir fsync`) as both a content-labeled `.rkyv` snapshot and `latest-chain-<id>.rkyv`,
    /// and publishes `Arc<PoolSnapshot>` into the lock-free `scc::HashMap`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on invariant validation, `rkyv` encoding, or disk write failure.
    pub fn publish_snapshot(
        &self,
        chain: Chain,
        snapshot: PoolSnapshot,
    ) -> Result<(Arc<PoolSnapshot>, PathBuf), IndexerError> {
        let (versioned_path, latest_path, mut staged) =
            self.prepare_snapshot_write(chain, &snapshot)?;
        let arc = Arc::new(snapshot);
        // Serialize same-chain snapshot file swaps together with `active_snapshots` publication so
        // two concurrent writers (including writers targeting the same `(chain, block_hash)`) can
        // never diverge between in-memory `active_snapshot(chain)` and on-disk `latest-chain-*`.
        let publish_lock = self.chain_publish_lock(chain);
        let previous = {
            let _publish_guard = publish_lock.lock();
            self.replace_snapshot_files(chain, &arc, &versioned_path, &latest_path, &mut staged)?;
            self.active_snapshots.upsert_sync(chain, Arc::clone(&arc))
        };
        // The last reader may be the store itself. Free the old pool arrays after unlocking.
        drop(previous);
        Ok((arc, versioned_path))
    }

    /// Loads and validates a [`PoolSnapshot`] directly from an `.rkyv` file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::PoolState`] on I/O, alignment, or invariant validation failure.
    pub fn load_snapshot_file(path: &Path) -> Result<PoolSnapshot, IndexerError> {
        let aligned = PoolSnapshot::read_aligned_file(path)?;
        Ok(PoolSnapshot::from_rkyv_bytes(aligned.as_slice())?)
    }

    /// Persists a fetched archive [`SnapshotHeader`] into the strictly ephemeral RPC-reconstructible
    /// `block_header_cache` (and its timestamp secondary index) using [`redb::Durability::None`].
    ///
    /// Does **not** write to `ts_to_block`: timestamp upper-bound entries are recorded strictly
    /// by [`Self::cache_ts_resolution`] after `block + 1` is proven to exceed the target timestamp.
    /// Call [`Self::flush_history_cache`] to explicitly force durability before process exit (clean
    /// drop of [`IndexerStore`] also flushes pending ephemeral commits automatically).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn cache_block_header(&self, header: &SnapshotHeader) -> Result<(), IndexerError> {
        self.cache_block_headers_batch(std::slice::from_ref(header))
    }

    /// Persists a batch of fetched archive [`SnapshotHeader`]s into `block_header_cache` and
    /// updates the `(chain_id, timestamp, block_number)` secondary index inside a single
    /// [`redb::Durability::None`] write transaction, reusing a single `rkyv` encoding buffer.
    ///
    /// Strictly cache-only buffering: `block_header_cache` is RPC-reconstructible ephemeral data
    /// (canonical journal, watermarks, and reset markers always commit separately with
    /// [`redb::Durability::Immediate`]). Call [`Self::flush_history_cache`] or
    /// [`Self::commit_history_cache_batch`] to promote buffered ephemeral commits durably.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn cache_block_headers_batch(
        &self,
        headers: &[SnapshotHeader],
    ) -> Result<(), IndexerError> {
        if headers.is_empty() {
            return Ok(());
        }
        let mut scratch: AlignedVec = AlignedVec::with_capacity(256);
        let write_txn = self.begin_ephemeral_meta_write("begin header write")?;
        {
            let mut blk_table = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header cache: {e}"))))?;
            let mut ts_idx = write_txn
                .open_table(BLOCK_HEADER_BY_TS_INDEX)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header ts idx: {e}"))))?;
            for header in headers {
                let cid = header.chain.chain_id().0;
                scratch.clear();
                let record = CachedHeaderRecord::from_snapshot_header(header);
                scratch = rkyv::api::high::to_bytes_in::<_, RkyvError>(&record, scratch).map_err(
                    |e| IndexerError::Archive(Cow::Owned(format!("encode header cache: {e}"))),
                )?;
                upsert_cached_block_header_encoded(
                    &mut blk_table,
                    &mut ts_idx,
                    cid,
                    header.block_number,
                    header.timestamp,
                    scratch.as_slice(),
                )?;
            }
        }
        self.commit_ephemeral_meta_write(write_txn, "commit header write")
    }

    /// Read the high header first, then reuse both tables for all targets and their successors.
    pub(crate) fn checkpoint_cache_read(
        &self,
        chain: Chain,
        high_block: u64,
    ) -> Result<CheckpointCacheRead, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin header read: {e}"))))?;
        let headers = read_txn
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header cache: {e}"))))?;
        let high = CheckpointCacheRead::lookup(&headers, cid, high_block, "get header cache")?;
        let resolutions = read_txn
            .open_table(TS_RESOLUTION_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open ts table: {e}"))))?;
        Ok(CheckpointCacheRead {
            cid,
            high,
            headers,
            resolutions,
        })
    }

    /// Check for any persisted anchor, even when its timestamp is stale after a reorg.
    pub(crate) fn has_cached_header_in_range(
        &self,
        chain: Chain,
        low: u64,
        high: u64,
    ) -> Result<bool, IndexerError> {
        let cid = chain.chain_id().0;
        let read = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin header read: {e}"))))?;
        let table = read
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header cache: {e}"))))?;
        let mut range = table
            .range((cid, low)..=(cid, high))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range header cache: {e}"))))?;
        range
            .next()
            .transpose()
            .map(|entry| entry.is_some())
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter header cache: {e}"))))
    }

    /// Looks up a cached archive [`SnapshotHeader`] by exact `(chain, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_cached_block_header(
        &self,
        chain: Chain,
        block_number: u64,
    ) -> Result<Option<SnapshotHeader>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin header read: {e}"))))?;
        let table = read_txn
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header cache: {e}"))))?;
        let Some(guard) = table
            .get((cid, block_number))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get header cache: {e}"))))?
        else {
            return Ok(None);
        };
        Ok(Some(
            decode_cached_header(guard.value())?.to_snapshot_header()?,
        ))
    }

    /// Persists a resolved `(chain, target_unix_secs) -> SnapshotHeader` mapping in the strictly
    /// ephemeral RPC-reconstructible `ts_to_block` cache (plus its reverse-invalidation index and
    /// `block_header_cache` + timestamp index) using [`redb::Durability::None`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on write failure.
    pub fn cache_ts_resolution(
        &self,
        chain: Chain,
        target_unix_secs: u64,
        header: &SnapshotHeader,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let record = CachedHeaderRecord::from_snapshot_header(header);
        let encoded = rkyv::to_bytes::<RkyvError>(&record)
            .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode ts resolution: {e}"))))?;

        let write_txn = self.begin_ephemeral_meta_write("begin ts write")?;
        {
            let mut ts_table = write_txn
                .open_table(TS_RESOLUTION_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open ts table: {e}"))))?;
            let mut ts_rev_idx = write_txn
                .open_table(TS_RESOLUTION_BY_BLOCK_INDEX)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open ts rev idx: {e}"))))?;
            if let Some(prev) = ts_table
                .insert((cid, target_unix_secs), encoded.as_slice())
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert ts table: {e}"))))?
            {
                let prev_rec = decode_cached_header(prev.value())?;
                if prev_rec.block_number != header.block_number {
                    let _ = ts_rev_idx
                        .remove((cid, prev_rec.block_number, target_unix_secs))
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("remove old ts rev idx: {e}")))
                        })?;
                }
            }
            let _ = ts_rev_idx
                .insert((cid, header.block_number, target_unix_secs), ())
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert ts rev idx: {e}"))))?;

            let mut blk_table = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open blk table: {e}"))))?;
            let mut blk_ts_idx = write_txn
                .open_table(BLOCK_HEADER_BY_TS_INDEX)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open blk ts idx: {e}"))))?;
            upsert_cached_block_header_encoded(
                &mut blk_table,
                &mut blk_ts_idx,
                cid,
                header.block_number,
                header.timestamp,
                encoded.as_slice(),
            )?;
        }
        self.commit_ephemeral_meta_write(write_txn, "commit ts write")
    }

    /// Looks up a previously resolved timestamp entry in `ts_to_block`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_cached_ts_resolution(
        &self,
        chain: Chain,
        target_unix_secs: u64,
    ) -> Result<Option<SnapshotHeader>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin ts read: {e}"))))?;
        let table = read_txn
            .open_table(TS_RESOLUTION_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open ts table: {e}"))))?;
        let Some(guard) = table
            .get((cid, target_unix_secs))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get ts table: {e}"))))?
        else {
            return Ok(None);
        };
        Ok(Some(
            decode_cached_header(guard.value())?.to_snapshot_header()?,
        ))
    }

    /// Seeks cached block headers in `[low_block, high_block]` via the `(chain_id, timestamp,
    /// block_number)` secondary B-tree index in `O(log N)` to return the tightest cached
    /// `(lower, upper)` bracket around `target_unix_secs`, allowing monotonic binary search to
    /// skip already-known ranges or prove exact adjacency with zero RPC calls.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn cached_timestamp_bracket(
        &self,
        chain: Chain,
        target_unix_secs: u64,
        low_block: u64,
        high_block: u64,
    ) -> Result<CachedTimestampBracket, IndexerError> {
        if low_block > high_block {
            return Ok(CachedTimestampBracket::default());
        }
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin bracket read: {e}"))))?;
        let blk_table = read_txn
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open blk table: {e}"))))?;
        let ts_idx = read_txn
            .open_table(BLOCK_HEADER_BY_TS_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open blk ts idx: {e}"))))?;

        // 1. O(log N) seek for highest cached block with `timestamp <= target_unix_secs`.
        let lower_cand = ts_idx
            .range((cid, 0u64, 0u64)..=(cid, target_unix_secs, u64::MAX))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range blk ts idx lower: {e}"))))?
            .next_back()
            .transpose()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter blk ts idx lower: {e}"))))?
            .map(|(k, _)| k.value().2);

        // 2. O(log N) seek for lowest cached block with `timestamp > target_unix_secs`.
        let upper_cand = match target_unix_secs.checked_add(1) {
            Some(min_upper_ts) => ts_idx
                .range((cid, min_upper_ts, 0u64)..=(cid, u64::MAX, u64::MAX))
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range blk ts idx upper: {e}")))
                })?
                .next()
                .transpose()
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter blk ts idx upper: {e}")))
                })?
                .map(|(k, _)| k.value().2),
            None => None,
        };

        resolve_bracket_from_candidates(
            &blk_table,
            cid,
            target_unix_secs,
            low_block,
            high_block,
            lower_cand,
            upper_cand,
        )
    }

    /// Reads the last finalized log-scan block watermark for `(chain, owner, topic_set_hash)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` read failure.
    pub fn get_log_watermark(
        &self,
        chain: Chain,
        owner: Address,
        topic_set_hash: B256,
    ) -> Result<Option<u64>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin watermark read: {e}"))))?;
        let table = read_txn
            .open_table(LOG_WATERMARK_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open watermark table: {e}"))))?;
        let val = table
            .get((cid, owner.into_array(), topic_set_hash.0))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get watermark: {e}"))))?
            .map(|g| g.value());
        Ok(val)
    }

    /// Updates the log-scan watermark for `(chain, owner, topic_set_hash)` monotonically with
    /// [`redb::Durability::Immediate`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn set_log_watermark(
        &self,
        chain: Chain,
        owner: Address,
        topic_set_hash: B256,
        last_scanned_block: u64,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let owner_bytes = owner.into_array();
        let topic_bytes = topic_set_hash.0;
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin watermark write: {e}"))))?;
        {
            let mut table = write_txn.open_table(LOG_WATERMARK_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open watermark table: {e}")))
            })?;
            let mut rev_idx = write_txn
                .open_table(LOG_WATERMARK_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open watermark rev idx: {e}")))
                })?;
            if let Some(prev) = table
                .insert((cid, owner_bytes, topic_bytes), last_scanned_block)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert watermark: {e}"))))?
            {
                let prev_blk = prev.value();
                if prev_blk != last_scanned_block {
                    let _ = rev_idx
                        .remove((cid, prev_blk, owner_bytes, topic_bytes))
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "remove old watermark rev idx: {e}"
                            )))
                        })?;
                }
            }
            let _ = rev_idx
                .insert((cid, last_scanned_block, owner_bytes, topic_bytes), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("insert watermark rev idx: {e}")))
                })?;
        }
        self.commit_durable_meta_write(write_txn, "commit watermark write")
    }

    /// Stores raw serialized bytes for a strictly ephemeral RPC-reconstructible historical
    /// checkpoint at `(chain, owner, block_number)` using [`redb::Durability::None`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn put_raw_historical_checkpoint(
        &self,
        chain: Chain,
        owner: Address,
        block_number: u64,
        encoded: &[u8],
    ) -> Result<(), IndexerError> {
        self.put_raw_historical_checkpoints_batch(chain, &[(owner, block_number, encoded)])
    }

    /// Stores a batch of strictly ephemeral RPC-reconstructible historical checkpoints
    /// `(owner, block_number, encoded_bytes)` for `chain` in a single [`redb::Durability::None`]
    /// write transaction, maintaining the reverse-invalidation index atomically.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn put_raw_historical_checkpoints_batch(
        &self,
        chain: Chain,
        entries: &[(Address, u64, &[u8])],
    ) -> Result<(), IndexerError> {
        if entries.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self.begin_ephemeral_meta_write("begin checkpoint write")?;
        {
            let mut table = write_txn
                .open_table(HISTORICAL_CHECKPOINT_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open checkpoint table: {e}")))
                })?;
            let mut rev_idx = write_txn
                .open_table(HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open checkpoint rev idx: {e}")))
                })?;
            for &(owner, block_number, encoded) in entries {
                let owner_bytes = owner.into_array();
                let _ = table
                    .insert((cid, owner_bytes, block_number), encoded)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert checkpoint: {e}")))
                    })?;
                let _ = rev_idx
                    .insert((cid, block_number, owner_bytes), ())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert checkpoint rev idx: {e}")))
                    })?;
            }
        }
        self.commit_ephemeral_meta_write(write_txn, "commit checkpoint write")
    }

    /// Persists a batch of resolved `(target_unix_secs, SnapshotHeader)` mappings into
    /// `ts_to_block`, `block_header_cache`, and their secondary/reverse indexes inside a **single**
    /// ACID `redb` write transaction ([`redb::Durability::Immediate`]).
    ///
    /// Semantically equivalent to calling [`Self::cache_ts_resolution`] for each entry in order,
    /// while committing durably once and promoting any prior buffered ephemeral cache writes.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn cache_ts_resolutions_batch(
        &self,
        chain: Chain,
        entries: &[(u64, SnapshotHeader)],
    ) -> Result<(), IndexerError> {
        if entries.is_empty() {
            return Ok(());
        }
        let empty_cp: &[(u64, &[u8])] = &[];
        self.commit_history_cache_batch(chain, Address::ZERO, &[], entries, empty_cp)
    }

    /// Atomically persists block headers, timestamp resolutions, historical checkpoints, and all
    /// secondary/reverse invalidation indexes (`BLOCK_HEADER_BY_TS_INDEX`,
    /// `TS_RESOLUTION_BY_BLOCK_INDEX`, `HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX`) inside **ONE** ACID
    /// `redb` write transaction ([`redb::Durability::Immediate`]).
    ///
    /// **Crash-safe cache-only buffering semantics:**
    /// - Operates strictly on RPC-reconstructible ephemeral history cache tables
    ///   (`block_header_cache`, `ts_to_block`, `historical_checkpoints`) — NEVER on canonical
    ///   `RedbJournal`, log watermarks, or pending chain reset markers.
    /// - Callers buffer fetched headers, proven timestamp resolutions, and checkpoints in memory
    ///   and invoke this method ONLY after the live `R2-M6` canonicality barrier succeeds.
    /// - Commits via `Self::commit_durable_meta_write` (`Durability::Immediate`), guaranteeing
    ///   all-or-nothing rollback on abort/crash, zero orphaned secondary-index entries, and
    ///   promoting any earlier [`redb::Durability::None`] ephemeral cache writes in the same sync.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on serialization or commit
    /// failure.
    #[expect(
        clippy::too_many_lines,
        reason = "updates all 3 history cache tables and their 3 secondary/reverse indexes inside one ACID write transaction with a shared rkyv buffer"
    )]
    pub fn commit_history_cache_batch<B: AsRef<[u8]>>(
        &self,
        chain: Chain,
        owner: Address,
        headers: &[SnapshotHeader],
        ts_resolutions: &[(u64, SnapshotHeader)],
        checkpoints: &[(u64, B)],
    ) -> Result<(), IndexerError> {
        if headers.is_empty() && ts_resolutions.is_empty() && checkpoints.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let owner_bytes = owner.into_array();
        let mut scratch: AlignedVec = AlignedVec::with_capacity(256);

        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin history cache batch write: {e}")))
        })?;
        {
            if !headers.is_empty() || !ts_resolutions.is_empty() {
                let mut blk_table =
                    write_txn
                        .open_table(BLOCK_HEADER_CACHE_TABLE)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("open header cache: {e}")))
                        })?;
                let mut blk_ts_idx =
                    write_txn
                        .open_table(BLOCK_HEADER_BY_TS_INDEX)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("open header ts idx: {e}")))
                        })?;
                for header in headers {
                    let hdr_cid = header.chain.chain_id().0;
                    scratch.clear();
                    let record = CachedHeaderRecord::from_snapshot_header(header);
                    scratch = rkyv::api::high::to_bytes_in::<_, RkyvError>(&record, scratch)
                        .map_err(|e| {
                            IndexerError::Archive(Cow::Owned(format!("encode header cache: {e}")))
                        })?;
                    upsert_cached_block_header_encoded(
                        &mut blk_table,
                        &mut blk_ts_idx,
                        hdr_cid,
                        header.block_number,
                        header.timestamp,
                        scratch.as_slice(),
                    )?;
                }
                if !ts_resolutions.is_empty() {
                    let mut ts_table =
                        write_txn
                            .open_table(TS_RESOLUTION_CACHE_TABLE)
                            .map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!("open ts table: {e}")))
                            })?;
                    let mut ts_rev_idx = write_txn
                        .open_table(TS_RESOLUTION_BY_BLOCK_INDEX)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("open ts rev idx: {e}")))
                        })?;
                    for (target_unix_secs, header) in ts_resolutions {
                        scratch.clear();
                        let record = CachedHeaderRecord::from_snapshot_header(header);
                        scratch = rkyv::api::high::to_bytes_in::<_, RkyvError>(&record, scratch)
                            .map_err(|e| {
                                IndexerError::Archive(Cow::Owned(format!(
                                    "encode ts resolution: {e}"
                                )))
                            })?;
                        if let Some(prev) = ts_table
                            .insert((cid, *target_unix_secs), scratch.as_slice())
                            .map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!("insert ts table: {e}")))
                            })?
                        {
                            let prev_rec = decode_cached_header(prev.value())?;
                            if prev_rec.block_number != header.block_number {
                                let _ = ts_rev_idx
                                    .remove((cid, prev_rec.block_number, *target_unix_secs))
                                    .map_err(|e| {
                                        IndexerError::Store(Cow::Owned(format!(
                                            "remove old ts rev idx: {e}"
                                        )))
                                    })?;
                            }
                        }
                        let _ = ts_rev_idx
                            .insert((cid, header.block_number, *target_unix_secs), ())
                            .map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!("insert ts rev idx: {e}")))
                            })?;
                        upsert_cached_block_header_encoded(
                            &mut blk_table,
                            &mut blk_ts_idx,
                            cid,
                            header.block_number,
                            header.timestamp,
                            scratch.as_slice(),
                        )?;
                    }
                }
            }

            if !checkpoints.is_empty() {
                let mut cp_table =
                    write_txn
                        .open_table(HISTORICAL_CHECKPOINT_TABLE)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("open checkpoint table: {e}")))
                        })?;
                let mut cp_rev_idx = write_txn
                    .open_table(HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("open checkpoint rev idx: {e}")))
                    })?;
                for (block_number, encoded) in checkpoints {
                    let _ = cp_table
                        .insert((cid, owner_bytes, *block_number), encoded.as_ref())
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("insert checkpoint: {e}")))
                        })?;
                    let _ = cp_rev_idx
                        .insert((cid, *block_number, owner_bytes), ())
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "insert checkpoint rev idx: {e}"
                            )))
                        })?;
                }
            }
        }
        self.commit_durable_meta_write(write_txn, "commit history cache batch write")
    }

    /// Reads raw serialized bytes for a cached historical checkpoint at `(chain, owner, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` read failure.
    pub fn get_raw_historical_checkpoint(
        &self,
        chain: Chain,
        owner: Address,
        block_number: u64,
    ) -> Result<Option<Vec<u8>>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin checkpoint read: {e}"))))?;
        let table = read_txn
            .open_table(HISTORICAL_CHECKPOINT_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open checkpoint table: {e}"))))?;
        let found = table
            .get((cid, owner.into_array(), block_number))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get checkpoint: {e}"))))?
            .map(|g| g.value().to_vec());
        Ok(found)
    }

    /// Atomically persists `(BlockHeaderRecord, ReversibleBlockDelta, ReversibleAuxiliaryDelta)`
    /// inside **ONE** `RedbJournal` ACID write transaction (`R2-M3`), eliminating any crash or
    /// concurrency window between primary and auxiliary rollback data.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on header/aux block mismatch, parent-hash continuity failure,
    /// `rkyv` serialization failure, or `redb` commit failure.
    pub fn append_block_delta_atomic(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
        aux: &ReversibleAuxiliaryDelta,
    ) -> Result<(), IndexerError> {
        if aux.block_number != header.block_number || aux.block_hash != header.block_hash {
            return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                format!(
                    "auxiliary delta ({}, {}) disagrees with header ({}, {})",
                    aux.block_number, aux.block_hash, header.block_number, header.block_hash
                ),
            )));
        }
        let encoded_aux = rkyv::to_bytes::<RkyvError>(aux)
            .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode aux delta: {e}"))))?;
        let mut record = Vec::with_capacity(AUX_DELTA_V8_PREFIX.len() + encoded_aux.len());
        record.extend_from_slice(AUX_DELTA_V8_PREFIX);
        record.extend_from_slice(encoded_aux.as_slice());
        let publish_lock = self.chain_publish_lock(chain);
        let _publish_guard = publish_lock.lock();
        self.journal.append_block_delta_with_aux_retaining(
            chain,
            header,
            delta,
            &record,
            self.journal_retention(chain).as_ref(),
        )?;
        Ok(())
    }

    /// Atomically appends a contiguous batch of `(header, delta, aux)` entries inside a single
    /// durable `RedbJournal` write transaction with zero `ReversibleBlockDelta` clones.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on header/aux mismatch, `rkyv` serialization failure, or
    /// journal continuity/commit failure.
    pub fn append_block_deltas_batch_atomic(
        &self,
        chain: Chain,
        entries: &[(
            BlockHeaderRecord,
            ReversibleBlockDelta,
            ReversibleAuxiliaryDelta,
        )],
    ) -> Result<(), IndexerError> {
        self.append_block_deltas(chain, entries, 0)
    }

    /// Atomically appends one window of blocks of which only the last was refreshed at its own pin.
    /// All earlier rows are marked log-only, so the journal tip is refreshed by construction.
    pub(crate) fn append_published_window_atomic(
        &self,
        chain: Chain,
        entries: &[(
            BlockHeaderRecord,
            ReversibleBlockDelta,
            ReversibleAuxiliaryDelta,
        )],
    ) -> Result<(), IndexerError> {
        self.append_block_deltas(chain, entries, entries.len().saturating_sub(1))
    }

    /// Whether `block_number` was journaled without refreshing its pinned pool state.
    pub(crate) fn is_log_only_block(
        &self,
        chain: Chain,
        block_number: u64,
    ) -> Result<bool, IndexerError> {
        Ok(self.journal.aux_delta_starts_with_any(
            chain,
            block_number,
            &[AUX_DELTA_V8_LOG_ONLY_PREFIX],
        )?)
    }

    fn append_block_deltas(
        &self,
        chain: Chain,
        entries: &[(
            BlockHeaderRecord,
            ReversibleBlockDelta,
            ReversibleAuxiliaryDelta,
        )],
        log_only: usize,
    ) -> Result<(), IndexerError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut encoded_auxs = Vec::with_capacity(entries.len());
        for (position, (header, _, aux)) in entries.iter().enumerate() {
            if aux.block_number != header.block_number || aux.block_hash != header.block_hash {
                return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                    format!(
                        "auxiliary delta ({}, {}) disagrees with header ({}, {})",
                        aux.block_number, aux.block_hash, header.block_number, header.block_hash
                    ),
                )));
            }
            let encoded_aux = rkyv::to_bytes::<RkyvError>(aux)
                .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode aux delta: {e}"))))?;
            let prefix = if position < log_only {
                AUX_DELTA_V8_LOG_ONLY_PREFIX
            } else {
                AUX_DELTA_V8_PREFIX
            };
            let mut record = Vec::with_capacity(prefix.len() + encoded_aux.len());
            record.extend_from_slice(prefix);
            record.extend_from_slice(encoded_aux.as_slice());
            encoded_auxs.push(record);
        }
        let mut batch = Vec::with_capacity(entries.len());
        for ((header, delta, _), record) in entries.iter().zip(encoded_auxs.iter()) {
            batch.push((*header, delta, record.as_slice()));
        }
        let publish_lock = self.chain_publish_lock(chain);
        let _publish_guard = publish_lock.lock();
        self.journal.append_block_deltas_batch_with_aux_retaining(
            chain,
            &batch,
            self.journal_retention(chain).as_ref(),
        )?;
        Ok(())
    }

    /// Commits both factory watermark advances and cached block headers in a single durable
    /// `meta_db` write transaction, amortizing per-block `fdatasync` overhead across sync windows
    /// while maintaining `FACTORY_WATERMARK_BY_BLOCK_INDEX` and `BLOCK_HEADER_BY_TS_INDEX`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on `rkyv` serialization or `redb` commit failure.
    pub fn commit_sync_meta_batch(
        &self,
        chain: Chain,
        watermark_updates: &[(Address, u64)],
        headers: &[SnapshotHeader],
    ) -> Result<(), IndexerError> {
        if watermark_updates.is_empty() && headers.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let mut encoded_headers = Vec::with_capacity(headers.len());
        for header in headers {
            let record = CachedHeaderRecord::from_snapshot_header(header);
            let encoded = rkyv::to_bytes::<RkyvError>(&record).map_err(|e| {
                IndexerError::Archive(Cow::Owned(format!("encode header cache: {e}")))
            })?;
            encoded_headers.push((header.block_number, header.timestamp, encoded));
        }
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin sync meta batch write: {e}")))
        })?;
        {
            if !watermark_updates.is_empty() {
                let mut table = write_txn.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open factory watermark table: {e}")))
                })?;
                let mut rev_idx = write_txn
                    .open_table(FACTORY_WATERMARK_BY_BLOCK_INDEX)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "open factory watermark rev idx: {e}"
                        )))
                    })?;
                for &(factory_address, last_scanned_block) in watermark_updates {
                    let addr_bytes = factory_address.into_array();
                    if let Some(prev) = table
                        .insert((cid, addr_bytes), last_scanned_block)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "insert factory watermark: {e}"
                            )))
                        })?
                    {
                        let prev_blk = prev.value();
                        if prev_blk != last_scanned_block {
                            let _ = rev_idx.remove((cid, prev_blk, addr_bytes)).map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!(
                                    "remove old factory watermark rev idx: {e}"
                                )))
                            })?;
                        }
                    }
                    let _ = rev_idx
                        .insert((cid, last_scanned_block, addr_bytes), ())
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "insert factory watermark rev idx: {e}"
                            )))
                        })?;
                }
            }
            if !encoded_headers.is_empty() {
                let mut blk_table =
                    write_txn
                        .open_table(BLOCK_HEADER_CACHE_TABLE)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("open header cache: {e}")))
                        })?;
                let mut ts_idx = write_txn
                    .open_table(BLOCK_HEADER_BY_TS_INDEX)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("open header ts idx: {e}")))
                    })?;
                for (block_number, timestamp, encoded) in &encoded_headers {
                    upsert_cached_block_header_encoded(
                        &mut blk_table,
                        &mut ts_idx,
                        cid,
                        *block_number,
                        *timestamp,
                        encoded.as_slice(),
                    )?;
                }
            }
        }
        self.commit_durable_meta_write(write_txn, "commit sync meta batch")
    }

    /// Decodes a raw `rkyv`-archived [`ReversibleAuxiliaryDelta`] payload from `RedbJournal`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Archive`] if `raw` is corrupted.
    pub fn decode_auxiliary_delta_bytes(
        raw: &[u8],
    ) -> Result<ReversibleAuxiliaryDelta, IndexerError> {
        decode_aux_delta(raw)
    }

    /// Loads all atomically committed reversible auxiliary-pool deltas strictly above
    /// `common_ancestor_block` in reverse block order (highest block first), failing closed if ANY
    /// journaled block is missing its atomic auxiliary row (`R2-M3`).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on missing ancestor, hash-chain failure, missing auxiliary row, or
    /// decode failure.
    pub fn plan_auxiliary_rollback(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
    ) -> Result<Vec<ReversibleAuxiliaryDelta>, IndexerError> {
        let planned = self.journal.plan_rollback_to_block_with_aux(
            chain,
            common_ancestor_block,
            expected_ancestor_hash,
            AuxDeltaPresencePolicy::RequirePresent,
        )?;
        let mut out = Vec::with_capacity(planned.len());
        for item in planned {
            let raw = item.aux_bytes.ok_or_else(|| {
                IndexerError::PoolState(PoolStateError::JournalIntegrity(format!(
                    "missing atomic auxiliary delta row for block {}",
                    item.delta.block_number
                )))
            })?;
            let aux = decode_aux_delta(&raw)?;
            if aux.block_number != item.delta.block_number
                || aux.block_hash != item.delta.block_hash
            {
                return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                    format!(
                        "auxiliary delta header mismatch at block {}",
                        item.delta.block_number
                    ),
                )));
            }
            out.push(aux);
        }
        Ok(out)
    }

    /// Persists Balancer Vault bindings (`V2` / `V3`) and Pendle router addresses extracted from
    /// [`PoolSeed`]s so subsequent `DeltaSyncEngine` pinned refreshes (`M10`) can re-query live
    /// balances and market state without extra discovery calls.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on write failure.
    pub fn register_refresh_metadata_from_seeds(
        &self,
        chain: Chain,
        seeds: &[PoolSeed],
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let records = refresh_meta_records(seeds);
        if records.is_empty() {
            return Ok(());
        }

        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin refresh meta write: {e}")))
        })?;
        {
            let mut table = write_txn.open_table(POOL_REFRESH_META_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open refresh meta table: {e}")))
            })?;
            for (addr_bytes, rec) in records {
                let encoded = rkyv::to_bytes::<RkyvError>(&rec).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode refresh meta: {e}")))
                })?;
                table
                    .insert((cid, addr_bytes), encoded.as_slice())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert refresh meta: {e}")))
                    })?;
            }
        }
        self.commit_durable_meta_write(write_txn, "commit refresh meta write")
    }

    /// Loads all persisted [`PoolRefreshMeta`] entries for `chain` in a single `redb` read
    /// transaction.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn load_all_refresh_meta(
        &self,
        chain: Chain,
    ) -> Result<HashMap<Address, PoolRefreshMeta>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin refresh meta read: {e}")))
        })?;
        let table = read_txn.open_table(POOL_REFRESH_META_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open refresh meta table: {e}")))
        })?;
        let mut out = HashMap::new();
        let mut aligned = AlignedVec::<16>::new();
        for entry in table
            .range((cid, [0u8; 20])..=(cid, [0xFFu8; 20]))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range refresh meta: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter refresh meta: {e}"))))?;
            let addr = Address::new(k.value().1);
            aligned.clear();
            aligned.extend_from_slice(v.value());
            let record = rkyv::from_bytes::<PoolRefreshMetaRecord, RkyvError>(aligned.as_slice())
                .map_err(|e| {
                IndexerError::Archive(Cow::Owned(format!("decode refresh meta: {e}")))
            })?;
            out.insert(addr, record.into_meta());
        }
        Ok(out)
    }

    /// Looks up a previously registered [`BalancerVaultBinding`] for `(chain, pool_address)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_balancer_vault_binding(
        &self,
        chain: Chain,
        pool_address: Address,
    ) -> Result<Option<BalancerVaultBinding>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin refresh meta read: {e}")))
        })?;
        let table = read_txn.open_table(POOL_REFRESH_META_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open refresh meta table: {e}")))
        })?;
        let Some(guard) = table
            .get((cid, pool_address.into_array()))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get refresh meta: {e}"))))?
        else {
            return Ok(None);
        };
        Ok(decode_refresh_meta(guard.value())?
            .into_meta()
            .balancer_vault_binding())
    }

    /// Looks up a previously registered Pendle router address for `(chain, market_address)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_pendle_router(
        &self,
        chain: Chain,
        market_address: Address,
    ) -> Result<Option<Address>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin pendle meta read: {e}"))))?;
        let table = read_txn
            .open_table(POOL_REFRESH_META_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open pendle meta table: {e}"))))?;
        let Some(guard) = table
            .get((cid, market_address.into_array()))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get pendle meta: {e}"))))?
        else {
            return Ok(None);
        };
        Ok(decode_refresh_meta(guard.value())?
            .into_meta()
            .pendle_router())
    }

    /// Returns the verified registry parent most recently observed for a child factory.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata database cannot read the parent.
    pub fn get_factory_registry_parent(
        &self,
        chain: Chain,
        factory: Address,
    ) -> Result<Option<Address>, IndexerError> {
        self.get_factory_registry_parent_at(chain, factory, u64::MAX)
    }

    /// Returns the latest parent observation no later than the pinned snapshot height.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata database cannot read the parent.
    pub fn get_factory_registry_parent_at(
        &self,
        chain: Chain,
        factory: Address,
        block_number: u64,
    ) -> Result<Option<Address>, IndexerError> {
        let read = self.meta_db.begin_read().map_err(factory_cursor_error)?;
        let table = read
            .open_table(FACTORY_REGISTRY_PARENT_TABLE)
            .map_err(factory_cursor_error)?;
        let prefix = (chain.chain_id().0, factory.into_array());
        table
            .range((prefix.0, prefix.1, 0)..=(prefix.0, prefix.1, block_number))
            .map_err(factory_cursor_error)?
            .next_back()
            .transpose()
            .map_err(factory_cursor_error)
            .map(|result| result.map(|(_, parent)| Address::new(parent.value())))
    }

    pub(crate) fn record_factory_registry_parents(
        &self,
        header: &SnapshotHeader,
        pairs: impl IntoIterator<Item = (Address, Address)>,
    ) -> Result<(), IndexerError> {
        let mut pairs = pairs.into_iter().peekable();
        if pairs.peek().is_none() {
            return Ok(());
        }
        let write = self.meta_db.begin_write().map_err(factory_cursor_error)?;
        {
            let mut table = write
                .open_table(FACTORY_REGISTRY_PARENT_TABLE)
                .map_err(factory_cursor_error)?;
            let mut rev_idx = write
                .open_table(FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)
                .map_err(factory_cursor_error)?;
            for (child, parent) in pairs {
                let child_bytes = child.into_array();
                let prefix = (header.chain.chain_id().0, child_bytes);
                let key = (prefix.0, prefix.1, header.block_number);
                let latest = table
                    .range((prefix.0, prefix.1, 0)..=key)
                    .map_err(factory_cursor_error)?
                    .next_back()
                    .transpose()
                    .map_err(factory_cursor_error)?
                    .map(|(_, existing)| existing.value());
                let parent = parent.into_array();
                if latest != Some(parent) {
                    let _ = table.insert(key, parent).map_err(factory_cursor_error)?;
                    let _ = rev_idx
                        .insert((prefix.0, header.block_number, child_bytes), ())
                        .map_err(factory_cursor_error)?;
                }
            }
        }
        self.commit_durable_meta_write(write, "commit factory registry parents")
    }

    /// Reads `(pinned block, next enumeration index)` for a factory.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata database cannot read the cursor.
    pub fn get_factory_index_cursor(
        &self,
        chain: Chain,
        factory: Address,
    ) -> Result<Option<(u64, u64)>, IndexerError> {
        let read = self.meta_db.begin_read().map_err(factory_cursor_error)?;
        let table = read
            .open_table(FACTORY_INDEX_CURSOR_TABLE)
            .map_err(factory_cursor_error)?;
        read_factory_index_cursor(&table, (chain.chain_id().0, factory.into_array()))
    }

    #[cfg(test)]
    pub(crate) fn set_factory_index_cursor(
        &self,
        chain: Chain,
        factory: Address,
        block: u64,
        next_index: u64,
    ) -> Result<(), IndexerError> {
        self.advance_factory_watermarks_and_cursors_batch(
            chain,
            block,
            &[],
            &[(factory, next_index)],
        )
    }

    /// Reads the last scanned block watermark for `(chain, factory_address)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` read failure.
    pub fn get_factory_watermark(
        &self,
        chain: Chain,
        factory_address: Address,
    ) -> Result<Option<u64>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory watermark read: {e}")))
        })?;
        let table = read_txn.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open factory watermark table: {e}")))
        })?;
        read_factory_watermark(&table, (cid, factory_address.into_array()))
    }

    /// Reads both resume markers from one snapshot, shared by all adapters at a factory.
    pub(crate) fn load_factory_resume_states(
        &self,
        chain: Chain,
        factories: impl Iterator<Item = Address>,
    ) -> Result<HashMap<Address, FactoryResumeState>, IndexerError> {
        let mut factories = factories.peekable();
        if factories.peek().is_none() {
            return Ok(HashMap::new());
        }
        let read = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory resume read: {e}")))
        })?;
        let watermarks = read.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open factory watermark table: {e}")))
        })?;
        let cursors = read
            .open_table(FACTORY_INDEX_CURSOR_TABLE)
            .map_err(factory_cursor_error)?;
        let mut states = HashMap::new();
        for factory in factories {
            if let hashbrown::hash_map::Entry::Vacant(entry) = states.entry(factory) {
                let key = (chain.chain_id().0, factory.into_array());
                entry.insert(FactoryResumeState {
                    watermark: read_factory_watermark(&watermarks, key)?,
                    cursor: read_factory_index_cursor(&cursors, key)?,
                });
            }
        }
        Ok(states)
    }

    /// Persists the last scanned block watermark for `(chain, factory_address)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn set_factory_watermark(
        &self,
        chain: Chain,
        factory_address: Address,
        last_scanned_block: u64,
    ) -> Result<(), IndexerError> {
        self.advance_factory_watermarks_batch(chain, &[(factory_address, last_scanned_block)])
    }

    /// Persists a batch of `(factory_address, last_scanned_block)` watermark updates for `chain`
    /// inside a single atomic [`redb::Durability::Immediate`] write transaction.
    ///
    /// Alias for [`Self::advance_factory_watermarks_batch`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn set_factory_watermarks_batch(
        &self,
        chain: Chain,
        updates: &[(Address, u64)],
    ) -> Result<(), IndexerError> {
        self.advance_factory_watermarks_batch(chain, updates)
    }

    /// Persists a batch of `(factory_address, last_scanned_block)` watermark updates for `chain`
    /// inside a single atomic [`redb::Durability::Immediate`] write transaction.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn advance_factory_watermarks_batch(
        &self,
        chain: Chain,
        updates: &[(Address, u64)],
    ) -> Result<(), IndexerError> {
        self.advance_factory_watermarks_and_cursors_batch(chain, 0, updates, &[])
    }

    /// Atomically persists batched factory scan watermarks AND pinned factory enumeration index
    /// cursors in ONE [`redb::Durability::Immediate`] write transaction (eliminating per-factory
    /// fsync amplification during pool discovery).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub(crate) fn advance_factory_watermarks_and_cursors_batch(
        &self,
        chain: Chain,
        cursor_block: u64,
        watermarks: &[(Address, u64)],
        cursors: &[(Address, u64)],
    ) -> Result<(), IndexerError> {
        if watermarks.is_empty() && cursors.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory watermark write: {e}")))
        })?;
        {
            if !watermarks.is_empty() {
                let mut table = write_txn.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open factory watermark table: {e}")))
                })?;
                let mut rev_idx = write_txn
                    .open_table(FACTORY_WATERMARK_BY_BLOCK_INDEX)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "open factory watermark rev idx: {e}"
                        )))
                    })?;
                for &(factory_address, last_scanned_block) in watermarks {
                    let addr_bytes = factory_address.into_array();
                    if let Some(prev) = table
                        .insert((cid, addr_bytes), last_scanned_block)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "insert factory watermark: {e}"
                            )))
                        })?
                    {
                        let prev_blk = prev.value();
                        if prev_blk != last_scanned_block {
                            let _ = rev_idx.remove((cid, prev_blk, addr_bytes)).map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!(
                                    "remove old factory watermark rev idx: {e}"
                                )))
                            })?;
                        }
                    }
                    let _ = rev_idx
                        .insert((cid, last_scanned_block, addr_bytes), ())
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "insert factory watermark rev idx: {e}"
                            )))
                        })?;
                }
            }

            if !cursors.is_empty() {
                let mut cursor_table = write_txn
                    .open_table(FACTORY_INDEX_CURSOR_TABLE)
                    .map_err(factory_cursor_error)?;
                let mut cursor_rev_idx = write_txn
                    .open_table(FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)
                    .map_err(factory_cursor_error)?;
                for &(factory, next_index) in cursors {
                    let addr_bytes = factory.into_array();
                    let key = (cid, addr_bytes, cursor_block);
                    let latest = cursor_table
                        .range((cid, addr_bytes, 0)..=key)
                        .map_err(factory_cursor_error)?
                        .next_back()
                        .transpose()
                        .map_err(factory_cursor_error)?
                        .map(|(_, value)| value.value());
                    if latest.is_none_or(|index| next_index > index) {
                        let _ = cursor_table
                            .insert(key, next_index)
                            .map_err(factory_cursor_error)?;
                        let _ = cursor_rev_idx
                            .insert((cid, cursor_block, addr_bytes), ())
                            .map_err(factory_cursor_error)?;
                    }
                }
            }
        }
        self.commit_durable_meta_write(write_txn, "commit factory watermark")
    }

    /// Upserts a batch of RPC-discovered pool seed records for `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn upsert_discovered_pools(
        &self,
        chain: Chain,
        records: &[PersistedDiscoveredPool],
    ) -> Result<(), IndexerError> {
        if records.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin discovered pools write: {e}")))
        })?;
        {
            let mut table = write_txn
                .open_table(DISCOVERED_POOL_SEEDS_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open discovered pools table: {e}")))
                })?;
            let mut rev_idx = write_txn
                .open_table(DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open discovered pools rev idx: {e}")))
                })?;
            let mut scratch = AlignedVec::<16>::new();
            for rec in records {
                let key = rec.seed.storage_key_hash();
                let encoded = rkyv::to_bytes::<RkyvError>(rec).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode discovered pool: {e}")))
                })?;
                if let Some(prev) = table.insert((cid, key), encoded.as_slice()).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("insert discovered pool: {e}")))
                })? {
                    let prev_rec = decode_discovered_pool_with_buf(prev.value(), &mut scratch)?;
                    if prev_rec.discovered_block != rec.discovered_block {
                        let _ = rev_idx
                            .remove((cid, prev_rec.discovered_block, key))
                            .map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!(
                                    "remove old discovered pool rev idx: {e}"
                                )))
                            })?;
                    }
                }
                let _ = rev_idx
                    .insert((cid, rec.discovered_block, key), ())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "insert discovered pool rev idx: {e}"
                        )))
                    })?;
            }
        }
        self.commit_seed_write(write_txn, "commit discovered pools")
    }

    /// Loads all persisted discovered pool seed records for `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn load_discovered_pools(
        &self,
        chain: Chain,
    ) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin discovered pools read: {e}")))
        })?;
        let table = read_txn
            .open_table(DISCOVERED_POOL_SEEDS_TABLE)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open discovered pools table: {e}")))
            })?;
        let mut out = Vec::new();
        let mut scratch = AlignedVec::<16>::new();
        for entry in table
            .range((cid, [0u8; 32])..=(cid, [0xFFu8; 32]))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range discovered pools: {e}"))))?
        {
            let (_, v) = entry.map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("iter discovered pools: {e}")))
            })?;
            out.push(decode_discovered_pool_with_buf(v.value(), &mut scratch)?);
        }
        Ok(out)
    }

    /// Upserts a batch of RPC-resolved ERC-20 token metadata records for `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn upsert_discovered_tokens(
        &self,
        chain: Chain,
        records: &[PersistedDiscoveredToken],
    ) -> Result<(), IndexerError> {
        if records.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin discovered tokens write: {e}")))
        })?;
        {
            let mut table = write_txn.open_table(DISCOVERED_TOKENS_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open discovered tokens table: {e}")))
            })?;
            let mut rev_idx = write_txn
                .open_table(DISCOVERED_TOKENS_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open discovered tokens rev idx: {e}")))
                })?;
            let mut scratch = AlignedVec::<16>::new();
            for rec in records {
                let encoded = rkyv::to_bytes::<RkyvError>(rec).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode discovered token: {e}")))
                })?;
                if let Some(prev) = table
                    .insert((cid, rec.address.0), encoded.as_slice())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert discovered token: {e}")))
                    })?
                {
                    let prev_rec = decode_discovered_token_with_buf(prev.value(), &mut scratch)?;
                    if prev_rec.discovered_block != rec.discovered_block {
                        let _ = rev_idx
                            .remove((cid, prev_rec.discovered_block, rec.address.0))
                            .map_err(|e| {
                                IndexerError::Store(Cow::Owned(format!(
                                    "remove old discovered token rev idx: {e}"
                                )))
                            })?;
                    }
                }
                let _ = rev_idx
                    .insert((cid, rec.discovered_block, rec.address.0), ())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "insert discovered token rev idx: {e}"
                        )))
                    })?;
            }
        }
        self.commit_durable_meta_write(write_txn, "commit discovered tokens")
    }

    /// Loads all persisted discovered token metadata records for `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn load_discovered_tokens(
        &self,
        chain: Chain,
    ) -> Result<Vec<PersistedDiscoveredToken>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin discovered tokens read: {e}")))
        })?;
        let table = read_txn.open_table(DISCOVERED_TOKENS_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open discovered tokens table: {e}")))
        })?;
        let mut out = Vec::new();
        let mut scratch = AlignedVec::<16>::new();
        for entry in table
            .range((cid, [0u8; 20])..=(cid, [0xFFu8; 20]))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range discovered tokens: {e}"))))?
        {
            let (_, v) = entry.map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("iter discovered tokens: {e}")))
            })?;
            out.push(decode_discovered_token_with_buf(v.value(), &mut scratch)?);
        }
        Ok(out)
    }

    /// Loads persisted discovered token metadata records for a specific set of `addresses` on
    /// `chain` via direct point lookups instead of scanning the entire chain token table.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub(crate) fn load_discovered_tokens_by_addresses(
        &self,
        chain: Chain,
        addresses: &std::collections::BTreeSet<Address>,
    ) -> Result<Vec<PersistedDiscoveredToken>, IndexerError> {
        if addresses.is_empty() {
            return Ok(Vec::new());
        }
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin discovered tokens read: {e}")))
        })?;
        let table = read_txn.open_table(DISCOVERED_TOKENS_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open discovered tokens table: {e}")))
        })?;
        let mut out = Vec::with_capacity(addresses.len());
        let mut aligned = AlignedVec::<16>::new();
        for &addr in addresses {
            let Some(guard) = table.get((cid, addr.into_array())).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("get discovered token: {e}")))
            })?
            else {
                continue;
            };
            aligned.clear();
            aligned.extend_from_slice(guard.value());
            let rec = rkyv::from_bytes::<PersistedDiscoveredToken, RkyvError>(aligned.as_slice())
                .map_err(|e| {
                IndexerError::Archive(Cow::Owned(format!("decode discovered token: {e}")))
            })?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Zero-copy check whether an archived [`ArchivedPoolSeedPayload`] references at least two
    /// distinct token addresses present in `target_tokens`.
    fn archived_seed_touches_pair(
        payload: &archived_seed_payload::ArchivedArchivedPoolSeedPayload,
        target_tokens: &std::collections::BTreeSet<[u8; 20]>,
    ) -> bool {
        use archived_seed_payload::ArchivedArchivedPoolSeedPayload as ArchivedSeed;

        let mut first_match: Option<[u8; 20]> = None;
        let mut check = |raw: [u8; 20]| -> bool {
            if !target_tokens.contains(&raw) {
                return false;
            }
            first_match.map_or_else(
                || {
                    first_match = Some(raw);
                    false
                },
                |first| first != raw,
            )
        };

        match payload {
            ArchivedSeed::ConvexBooster {
                lp_token,
                deposit_token,
                ..
            } => check(lp_token.0) || check(deposit_token.0),
            ArchivedSeed::WooFi {
                base,
                quote,
                second_base,
                ..
            } => {
                check(base.0)
                    || check(quote.0)
                    || second_base.as_ref().is_some_and(|extra| check(extra.0))
            }
            ArchivedSeed::Ambient { base, quote, .. } => check(base.0) || check(quote.0),
            ArchivedSeed::Ekubo { token0, token1, .. }
            | ArchivedSeed::UniV2 { token0, token1, .. }
            | ArchivedSeed::AeroV2 { token0, token1, .. }
            | ArchivedSeed::UniV3 { token0, token1, .. }
            | ArchivedSeed::AeroCl { token0, token1, .. }
            | ArchivedSeed::DiscreteBin { token0, token1, .. }
            | ArchivedSeed::ProactivePmm { token0, token1, .. }
            | ArchivedSeed::ShiftedCp { token0, token1, .. } => check(token0.0) || check(token1.0),
            ArchivedSeed::PancakeInfinityCl { key }
            | ArchivedSeed::PancakeInfinityBin { key, .. } => {
                check(key.currency0.0) || check(key.currency1.0)
            }
            ArchivedSeed::UniV4 { pool_key, .. } => {
                check(pool_key.currency0.0) || check(pool_key.currency1.0)
            }
            ArchivedSeed::CurveNg { coins, .. } | ArchivedSeed::CurveCrypto { coins, .. } => {
                coins.iter().any(|coin| check(coin.0))
            }
            ArchivedSeed::Balancer { tokens, .. }
            | ArchivedSeed::CowBPool { tokens, .. }
            | ArchivedSeed::GyroElliptic { tokens, .. } => {
                tokens.iter().any(|token| check(token.0))
            }
            ArchivedSeed::Pendle { sy, pt, .. } => check(sy.0) || check(pt.0),
            ArchivedSeed::Erc4626 { asset, share, .. } => check(asset.0) || check(share.0),
        }
    }

    /// Loads persisted discovered pool seeds for `chain` discovered at or before `max_block`
    /// whose tokens touch at least two distinct entries in `target_tokens`, filtering in-place
    /// on validated zero-copy `rkyv` archives before deserializing matches.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/validation/decode
    /// failure.
    pub(crate) fn load_discovered_pools_for_tokens(
        &self,
        chain: Chain,
        max_block: u64,
        target_tokens: &std::collections::BTreeSet<Address>,
        scan: Option<&SyncMutex<RouteSeedScan>>,
    ) -> Result<Vec<PersistedDiscoveredPool>, IndexerError> {
        if target_tokens.len() < 2 {
            return Ok(Vec::new());
        }
        let target_bytes: std::collections::BTreeSet<[u8; 20]> =
            target_tokens.iter().map(|addr| addr.into_array()).collect();
        let cid = chain.chain_id().0;
        // Couple the generation to this exact read transaction. Release the
        // guard before opening tables, scanning, or polling another future.
        let generation = scan.and_then(|_| self.seed_generation.try_lock());
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin discovered pools read: {e}")))
        })?;
        let generation = generation.map(|guard| Arc::clone(&guard));
        let table = read_txn
            .open_table(DISCOVERED_POOL_SEEDS_TABLE)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open discovered pools table: {e}")))
            })?;
        let mut out = Vec::new();
        let mut aligned = AlignedVec::<16>::new();
        let mut shared = scan.zip(generation).and_then(|(cache, current)| {
            let scan = cache.try_lock()?;
            scan.keys
                .contains_key(&target_bytes)
                .then_some((scan, current))
        });
        if let Some((scan, current)) = &mut shared {
            if scan
                .generation
                .as_ref()
                .is_some_and(|(chain_id, block, previous)| {
                    *chain_id == chain && *block == max_block && Arc::ptr_eq(previous, current)
                })
                && let Some(keys) = scan.keys.get(&target_bytes)
            {
                for &key in keys {
                    let value = table
                        .get((cid, key))
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("get discovered pool: {e}")))
                        })?
                        .ok_or(IndexerError::Store(Cow::Borrowed(
                            "missing discovered pool in current generation",
                        )))?;
                    out.push(decode_discovered_pool_with_buf(
                        value.value(),
                        &mut aligned,
                    )?);
                }
                return Ok(out);
            }
            scan.generation = None;
            for keys in scan.keys.values_mut() {
                *keys = Vec::new();
            }
        }

        // At most 512 KiB of key data (excluding spare capacity) across all scopes.
        let mut remaining = 16_384;
        for entry in table
            .range((cid, [0u8; 32])..=(cid, [0xFFu8; 32]))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range discovered pools: {e}"))))?
        {
            let (k, v) = entry.map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("iter discovered pools: {e}")))
            })?;
            aligned.clear();
            aligned.extend_from_slice(v.value());
            let archived =
                rkyv::access::<ArchivedPersistedDiscoveredPool, RkyvError>(aligned.as_slice())
                    .map_err(|e| {
                        IndexerError::Archive(Cow::Owned(format!("decode discovered pool: {e}")))
                    })?;
            if archived.discovered_block.to_native() > max_block {
                continue;
            }
            if let Some((scan, _)) = &mut shared {
                scan.record(archived, k.value().1, &mut remaining);
            }
            if Self::archived_seed_touches_pair(&archived.seed, &target_bytes) {
                let rec = rkyv::deserialize::<PersistedDiscoveredPool, RkyvError>(archived)
                    .map_err(|e| {
                        IndexerError::Archive(Cow::Owned(format!("decode discovered pool: {e}")))
                    })?;
                out.push(rec);
            }
        }
        // Publish only after validating the whole chain, including future rows.
        if let Some((mut scan, current)) = shared {
            scan.generation = Some((chain, max_block, current));
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_discovered_token_for_test(
        &self,
        chain: Chain,
        address: Address,
        raw: &[u8],
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin raw token test write: {e}")))
        })?;
        {
            let mut table = write_txn.open_table(DISCOVERED_TOKENS_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open raw token test table: {e}")))
            })?;
            table
                .insert((cid, address.into_array()), raw)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert raw token: {e}"))))?;
        }
        write_txn.commit().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("commit raw token test write: {e}")))
        })?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_discovered_pool_for_test(
        &self,
        chain: Chain,
        key: [u8; 32],
        raw: &[u8],
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin raw pool test write: {e}")))
        })?;
        {
            let mut table = write_txn
                .open_table(DISCOVERED_POOL_SEEDS_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open raw pool test table: {e}")))
                })?;
            table
                .insert((cid, key), raw)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert raw pool: {e}"))))?;
        }
        self.commit_seed_write(write_txn, "commit raw pool test write")
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_discovered_venue_meta_for_test(
        &self,
        chain: Chain,
        address: Address,
        raw: &[u8],
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin raw venue meta test write: {e}")))
        })?;
        {
            let mut table = write_txn
                .open_table(DISCOVERED_VENUE_META_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open raw venue meta test table: {e}")))
                })?;
            table
                .insert((cid, address.into_array()), raw)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("insert raw venue meta: {e}")))
                })?;
        }
        self.commit_venue_write(write_txn, "commit raw venue meta test write")
    }

    /// Persists factory pool-creation events observed during incremental delta sync.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on write failure.
    pub fn record_factory_creations(
        &self,
        chain: Chain,
        events: &[PersistedFactoryCreation],
    ) -> Result<(), IndexerError> {
        if events.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory creations write: {e}")))
        })?;
        {
            let mut table = write_txn
                .open_table(FACTORY_CREATION_EVENTS_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open factory creations table: {e}")))
                })?;
            for ev in events {
                let encoded = rkyv::to_bytes::<RkyvError>(ev).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode factory creation: {e}")))
                })?;
                table
                    .insert((cid, ev.block_number, ev.log_index), encoded.as_slice())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert factory creation: {e}")))
                    })?;
            }
        }
        self.commit_durable_meta_write(write_txn, "commit factory creations")
    }

    /// Reads the persisted `PoolSnapshot::FORMAT_VERSION` recorded in `store_schema_meta`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` read failure.
    pub fn persisted_snapshot_format_version(&self) -> Result<Option<u32>, IndexerError> {
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin schema meta read: {e}"))))?;
        let table = read_txn
            .open_table(STORE_SCHEMA_META_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open schema meta table: {e}"))))?;
        let val = table
            .get(SCHEMA_KEY_SNAPSHOT_FORMAT_VERSION)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get schema meta: {e}"))))?
            .map(|g| g.value());
        Ok(val)
    }

    fn record_snapshot_format_version(&self, version: u32) -> Result<(), IndexerError> {
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin schema meta write: {e}")))
        })?;
        {
            let mut table = write_txn.open_table(STORE_SCHEMA_META_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open schema meta table: {e}")))
            })?;
            let _ = table
                .insert(SCHEMA_KEY_SNAPSHOT_FORMAT_VERSION, version)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert schema meta: {e}"))))?;
        }
        self.commit_durable_meta_write(write_txn, "commit schema meta write")
    }

    /// Looks up a batch of previously verified immutable contract codehashes on `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_verified_codehashes_batch(
        &self,
        chain: Chain,
        addresses: &[Address],
    ) -> Result<BTreeMap<Address, PersistedCodehashRecord>, IndexerError> {
        let mut out = BTreeMap::new();
        if addresses.is_empty() {
            return Ok(out);
        }
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin verified codehash read: {e}")))
        })?;
        let table = read_txn
            .open_table(VERIFIED_CODEHASHES_TABLE)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open verified codehash table: {e}")))
            })?;
        for &addr in addresses {
            if let Some(guard) = table.get((cid, addr.into_array())).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("get verified codehash: {e}")))
            })? {
                out.insert(addr, decode_codehash_record(guard.value())?);
            }
        }
        Ok(out)
    }

    /// Persists a batch of verified immutable contract codehashes & EIP-1167 implementation links.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn upsert_verified_codehashes(
        &self,
        chain: Chain,
        records: &[(Address, PersistedCodehashRecord)],
    ) -> Result<(), IndexerError> {
        if records.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin verified codehash write: {e}")))
        })?;
        {
            let mut table = write_txn
                .open_table(VERIFIED_CODEHASHES_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open verified codehash table: {e}")))
                })?;
            for &(addr, record) in records {
                let encoded = rkyv::to_bytes::<RkyvError>(&record).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode codehash record: {e}")))
                })?;
                table
                    .insert((cid, addr.into_array()), encoded.as_slice())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert verified codehash: {e}")))
                    })?;
            }
        }
        self.commit_durable_meta_write(write_txn, "commit verified codehash write")
    }

    /// Persists orthogonal 29-protocol [`PoolVenueMeta`] rows keyed by pool fee-cap address.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn upsert_discovered_venue_meta(
        &self,
        chain: Chain,
        entries: &BTreeMap<Address, PoolVenueMeta>,
    ) -> Result<(), IndexerError> {
        if entries.is_empty() {
            return Ok(());
        }
        let cid = chain.chain_id().0;
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin venue meta write: {e}"))))?;
        {
            let mut table = write_txn
                .open_table(DISCOVERED_VENUE_META_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open venue meta table: {e}")))
                })?;
            for (&addr, meta) in entries {
                let encoded = rkyv::to_bytes::<RkyvError>(meta).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode venue meta: {e}")))
                })?;
                table
                    .insert((cid, addr.into_array()), encoded.as_slice())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert venue meta: {e}")))
                    })?;
            }
        }
        self.commit_venue_write(write_txn, "commit venue meta write")
    }

    /// Loads all persisted [`PoolVenueMeta`] entries for `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn load_discovered_venue_meta(
        &self,
        chain: Chain,
    ) -> Result<BTreeMap<Address, PoolVenueMeta>, IndexerError> {
        let mut out = BTreeMap::new();
        self.scan_discovered_venue_meta(chain, |addr, meta| {
            out.insert(addr, meta);
        })?;
        Ok(out)
    }

    #[cfg(test)]
    /// Returns one metadata slot per cached seed, preserving misses and duplicate addresses.
    /// Even if no seed has a fee-cap address, a cache hit must validate the entire chain.
    pub(crate) fn load_pair_venue_meta(
        &self,
        chain: Chain,
        addresses: impl ExactSizeIterator<Item = Option<Address>>,
    ) -> Result<Vec<Option<PoolVenueMeta>>, IndexerError> {
        self.load_route_venue_meta(chain, addresses, None)
    }

    /// Validate the entire chain once per route and venue generation. A later
    /// sparse request can then use point reads from a fresh redb snapshot.
    pub(crate) fn load_route_venue_meta(
        &self,
        chain: Chain,
        addresses: impl ExactSizeIterator<Item = Option<Address>>,
        scan: Option<&SyncMutex<RouteSeedScan>>,
    ) -> Result<Vec<Option<PoolVenueMeta>>, IndexerError> {
        let mut out = vec![None; addresses.len()];
        let checked = scan.and_then(|cache| {
            let cache = cache.try_lock()?;
            let (seen_chain, generation, n) = cache.venues_checked.as_ref()?;
            Some((*seen_chain, Arc::clone(generation), *n))
        });
        let guard = scan.and_then(|_| self.venue_generation.try_lock());
        if let Some((seen_chain, seen_generation, rows)) = checked
            && seen_chain == chain
            && guard
                .as_ref()
                .is_some_and(|g| Arc::ptr_eq(g, &seen_generation))
            && addresses.len().saturating_mul(16) < rows
        {
            // Pin the read transaction before dropping the generation lock.
            let txn = self.meta_db.begin_read().map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("begin venue meta read: {e}")))
            })?;
            drop(guard);
            let table = txn.open_table(DISCOVERED_VENUE_META_SCAN).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open venue meta table: {e}")))
            })?;
            let mut aligned = AlignedVec::<16>::new();
            for (address, slot) in addresses.zip(&mut out) {
                if let Some(addr) = address
                    && let Some(row) = table
                        .get((chain.chain_id().0, &addr.into_array()))
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!("get venue meta: {e}")))
                        })?
                {
                    *slot = Some(decode_venue_meta(row.value(), &mut aligned)?);
                }
            }
            return Ok(out);
        }
        // Any intervening commit changes the generation. A stale token can
        // never authorize a later point read even if this scan races a writer.
        let generation = guard.map(|g| Arc::clone(&g));
        let mut requested = Vec::with_capacity(addresses.len());
        for (address, slot) in addresses.zip(&mut out) {
            if let Some(addr) = address {
                requested.push((addr, slot));
            }
        }
        // Merge the sorted requests with redb's (chain, address) range in a single pass.
        requested.sort_unstable_by_key(|&(addr, _)| addr);
        let mut pending = requested.into_iter().peekable();
        let mut rows = 0usize;
        self.scan_discovered_venue_meta(chain, |addr, meta| {
            rows = rows.saturating_add(1);
            while let Some((wanted, slot)) = pending.next_if(|&(wanted, _)| wanted <= addr) {
                if wanted == addr {
                    *slot = Some(meta);
                }
            }
        })?;
        if let Some((cache, token)) = scan.zip(generation)
            && let Some(mut state) = cache.try_lock()
        {
            state.venues_checked = Some((chain, token, rows));
        }
        Ok(out)
    }

    fn scan_discovered_venue_meta(
        &self,
        chain: Chain,
        mut visit: impl FnMut(Address, PoolVenueMeta),
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin venue meta read: {e}"))))?;
        let table = read_txn
            .open_table(DISCOVERED_VENUE_META_SCAN)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open venue meta table: {e}"))))?;
        let mut aligned = AlignedVec::<16>::new();
        for entry in table
            .range((cid, &[0u8; 20])..=(cid, &[0xFFu8; 20]))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range venue meta: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter venue meta: {e}"))))?;
            let addr = Address::new(*k.value().1);
            visit(addr, decode_venue_meta(v.value(), &mut aligned)?);
        }
        Ok(())
    }

    /// Loads all persisted factory pool-creation events for `chain` in canonical block/log order.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn load_factory_creations(
        &self,
        chain: Chain,
    ) -> Result<Vec<PersistedFactoryCreation>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory creations read: {e}")))
        })?;
        read_factory_creations_from_block(&read_txn, cid, 0, |_| true)
    }

    /// Loads persisted factory pool-creation events for `chain` strictly after `after_block`
    /// (`block_number > after_block`) via B-tree range scan in canonical block/log order.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn load_factory_creations_after_block(
        &self,
        chain: Chain,
        after_block: u64,
    ) -> Result<Vec<PersistedFactoryCreation>, IndexerError> {
        let Some(start_block) = after_block.checked_add(1) else {
            return Ok(Vec::new());
        };
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory creations read: {e}")))
        })?;
        read_factory_creations_from_block(&read_txn, cid, start_block, |_| true)
    }

    /// Validates the entire range above the minimum watermark, retaining only creations
    /// for requested factories above their respective watermarks.
    pub(crate) fn load_factory_watermark_scan(
        &self,
        chain: Chain,
        factories: &[Address],
    ) -> Result<FactoryWatermarkScan, IndexerError> {
        if factories.is_empty() {
            return Ok(FactoryWatermarkScan::default());
        }
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin factory watermark read: {e}")))
        })?;
        let wm_table = read_txn.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open factory watermark table: {e}")))
        })?;
        let mut watermarks = HashMap::with_capacity(factories.len());
        let mut min_watermark = u64::MAX;
        for &factory in factories {
            let wm = wm_table
                .get((cid, factory.into_array()))
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("get factory watermark: {e}")))
                })?
                .map_or(0, |g| g.value());
            min_watermark = min_watermark.min(wm);
            watermarks.insert(factory, wm);
        }
        let mut scanned_rows = 0_usize;
        let creations = match min_watermark.checked_add(1) {
            Some(start_block) => {
                read_factory_creations_from_block(&read_txn, cid, start_block, |row| {
                    scanned_rows = scanned_rows.saturating_add(1);
                    watermarks
                        .get(&Address::new(row.factory.0))
                        .is_some_and(|&floor| row.block_number.to_native() > floor)
                })?
            }
            None => Vec::new(),
        };
        Ok(FactoryWatermarkScan {
            watermarks,
            creations,
            scanned_rows,
        })
    }

    /// Purges cached block headers, `ts_to_block` entries, historical wallet checkpoints, factory
    /// watermarks, discovered pool/token seeds, and factory creation events at or above
    /// `from_block` on `chain` after detecting an L1/L2 chain reorg (`M12`).
    ///
    /// Executes ALL invalidations inside **ONE** atomic [`redb::Durability::Immediate`] `meta_db`
    /// write transaction using `O(log N + K)` reverse-invalidation B-tree index range seeks
    /// (zero full-chain table scans).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on `redb` update failure.
    #[expect(
        clippy::too_many_lines,
        reason = "purges all 10 reorg-affected history & discovery tables and reverse indexes in one atomic write transaction"
    )]
    pub fn invalidate_history_caches_from_block(
        &self,
        chain: Chain,
        from_block: u64,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin history invalidation: {e}")))
        })?;
        {
            // 1. Purge block_header_cache rows >= from_block AND their timestamp index entries.
            let mut blk_table = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open blk cache invalidate: {e}")))
                })?;
            let mut blk_ts_idx = write_txn
                .open_table(BLOCK_HEADER_BY_TS_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open blk ts idx invalidate: {e}")))
                })?;
            let mut header_buf = AlignedVec::<16>::new();
            for entry in blk_table
                .extract_if((cid, from_block)..=(cid, u64::MAX), |_, _| true)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range blk cache invalidate: {e}")))
                })?
            {
                let (k, v) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter blk cache invalidate: {e}")))
                })?;
                let (_, blk_num) = k.value();
                let hdr = decode_cached_header_with_buf(v.value(), &mut header_buf)?;
                let _ = blk_ts_idx
                    .remove((cid, hdr.timestamp, blk_num))
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "remove blk ts idx invalidate: {e}"
                        )))
                    })?;
            }

            // 2. Purge ts_to_block rows resolving to any block >= from_block - 1!
            //    A cached `ts_to_block(T) == from_block - 1` depended on `block[from_block].ts > T`,
            //    so if `from_block` reorged and its timestamp dropped, `from_block - 1` is stale!
            let ts_cutoff = from_block.saturating_sub(1);
            let mut ts_table = write_txn
                .open_table(TS_RESOLUTION_CACHE_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open ts cache invalidate: {e}")))
                })?;
            let mut ts_rev_idx =
                write_txn
                    .open_table(TS_RESOLUTION_BY_BLOCK_INDEX)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("open ts rev idx invalidate: {e}")))
                    })?;
            for entry in ts_rev_idx
                .extract_if(
                    (cid, ts_cutoff, 0u64)..=(cid, u64::MAX, u64::MAX),
                    |_, ()| true,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range ts rev idx invalidate: {e}")))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter ts rev idx invalidate: {e}")))
                })?;
                let (_, _, target_ts) = k.value();
                let _ = ts_table.remove((cid, target_ts)).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove ts cache invalidate: {e}")))
                })?;
            }

            // 3. Purge historical checkpoints >= from_block across all wallets on `chain`.
            let mut cp_table = write_txn
                .open_table(HISTORICAL_CHECKPOINT_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open cp cache invalidate: {e}")))
                })?;
            let mut cp_rev_idx = write_txn
                .open_table(HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open cp rev idx invalidate: {e}")))
                })?;
            for entry in cp_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
                    |_, ()| true,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range cp rev idx invalidate: {e}")))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter cp rev idx invalidate: {e}")))
                })?;
                let (_, blk_num, owner_bytes) = k.value();
                let _ = cp_table.remove((cid, owner_bytes, blk_num)).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove cp cache invalidate: {e}")))
                })?;
            }

            // 4. Purge log watermarks >= from_block so reorged blocks are re-scanned.
            let mut wm_table = write_txn.open_table(LOG_WATERMARK_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open watermark invalidate: {e}")))
            })?;
            let mut wm_rev_idx =
                write_txn
                    .open_table(LOG_WATERMARK_BY_BLOCK_INDEX)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "open watermark rev idx invalidate: {e}"
                        )))
                    })?;
            for entry in wm_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 20], [0u8; 32])
                        ..=(cid, u64::MAX, [0xFFu8; 20], [0xFFu8; 32]),
                    |_, ()| true,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "range watermark rev idx invalidate: {e}"
                    )))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "iter watermark rev idx invalidate: {e}"
                    )))
                })?;
                let (_, _, owner_bytes, topic_bytes) = k.value();
                let _ = wm_table
                    .remove((cid, owner_bytes, topic_bytes))
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("remove watermark invalidate: {e}")))
                    })?;
            }

            // 5. Rewind factory scan watermarks >= from_block back to `from_block - 1` (or remove
            //    if `from_block == 0`) so reorged factory creations are re-scanned cleanly.
            let mut fwm_table = write_txn.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open factory wm invalidate: {e}")))
            })?;
            let mut fwm_rev_idx = write_txn
                .open_table(FACTORY_WATERMARK_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "open factory wm rev idx invalidate: {e}"
                    )))
                })?;
            let mut rewound_factories: Vec<[u8; 20]> = Vec::new();
            for entry in fwm_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
                    |_, ()| true,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "range factory wm rev idx invalidate: {e}"
                    )))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "iter factory wm rev idx invalidate: {e}"
                    )))
                })?;
                let (_, _, factory_bytes) = k.value();
                if let Some(rewound) = from_block.checked_sub(1) {
                    let _ = fwm_table
                        .insert((cid, factory_bytes), rewound)
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "rewind factory wm invalidate: {e}"
                            )))
                        })?;
                    rewound_factories.push(factory_bytes);
                } else {
                    let _ = fwm_table.remove((cid, factory_bytes)).map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "remove factory wm invalidate: {e}"
                        )))
                    })?;
                }
            }
            if let Some(rewound) = from_block.checked_sub(1) {
                for factory_bytes in rewound_factories {
                    let _ = fwm_rev_idx
                        .insert((cid, rewound, factory_bytes), ())
                        .map_err(|e| {
                            IndexerError::Store(Cow::Owned(format!(
                                "reinsert rewound factory wm rev idx: {e}"
                            )))
                        })?;
                }
            }

            // 6. Purge factory index cursors >= from_block.
            let mut cursors = write_txn
                .open_table(FACTORY_INDEX_CURSOR_TABLE)
                .map_err(factory_cursor_error)?;
            let mut cursor_rev_idx = write_txn
                .open_table(FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)
                .map_err(factory_cursor_error)?;
            for entry in cursor_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
                    |_, ()| true,
                )
                .map_err(factory_cursor_error)?
            {
                let (k, _) = entry.map_err(factory_cursor_error)?;
                let (_, blk_num, factory_bytes) = k.value();
                let _ = cursors
                    .remove((cid, factory_bytes, blk_num))
                    .map_err(factory_cursor_error)?;
            }

            // 7. Purge factory registry parent observations >= from_block.
            let mut parents = write_txn
                .open_table(FACTORY_REGISTRY_PARENT_TABLE)
                .map_err(factory_cursor_error)?;
            let mut parent_rev_idx = write_txn
                .open_table(FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)
                .map_err(factory_cursor_error)?;
            for entry in parent_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
                    |_, ()| true,
                )
                .map_err(factory_cursor_error)?
            {
                let (k, _) = entry.map_err(factory_cursor_error)?;
                let (_, blk_num, child_bytes) = k.value();
                let _ = parents
                    .remove((cid, child_bytes, blk_num))
                    .map_err(factory_cursor_error)?;
            }

            // 8. Purge discovered pool seeds observed at block >= from_block.
            let mut pool_table =
                write_txn
                    .open_table(DISCOVERED_POOL_SEEDS_TABLE)
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!(
                            "open discovered pool invalidate: {e}"
                        )))
                    })?;
            let mut pool_rev_idx = write_txn
                .open_table(DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "open discovered pool rev idx invalidate: {e}"
                    )))
                })?;
            for entry in pool_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 32])..=(cid, u64::MAX, [0xFFu8; 32]),
                    |_, ()| true,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "range discovered pool rev idx invalidate: {e}"
                    )))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "iter discovered pool rev idx invalidate: {e}"
                    )))
                })?;
                let (_, _, seed_key_hash) = k.value();
                let _ = pool_table.remove((cid, seed_key_hash)).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "remove discovered pool invalidate: {e}"
                    )))
                })?;
            }

            // 9. Purge discovered token metadata observed at block >= from_block.
            let mut tok_table = write_txn.open_table(DISCOVERED_TOKENS_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open discovered tok invalidate: {e}")))
            })?;
            let mut tok_rev_idx = write_txn
                .open_table(DISCOVERED_TOKENS_BY_BLOCK_INDEX)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "open discovered tok rev idx invalidate: {e}"
                    )))
                })?;
            for entry in tok_rev_idx
                .extract_if(
                    (cid, from_block, [0u8; 20])..=(cid, u64::MAX, [0xFFu8; 20]),
                    |_, ()| true,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "range discovered tok rev idx invalidate: {e}"
                    )))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "iter discovered tok rev idx invalidate: {e}"
                    )))
                })?;
                let (_, _, token_bytes) = k.value();
                let _ = tok_table.remove((cid, token_bytes)).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "remove discovered tok invalidate: {e}"
                    )))
                })?;
            }

            // 10. Purge live delta-synced factory pool creation events >= from_block.
            let mut fc_table = write_txn
                .open_table(FACTORY_CREATION_EVENTS_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "open factory creation invalidate: {e}"
                    )))
                })?;
            fc_table
                .retain_in(
                    (cid, from_block, 0u64)..=(cid, u64::MAX, u64::MAX),
                    |_, _| false,
                )
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!(
                        "retain factory creation invalidate: {e}"
                    )))
                })?;
        }
        self.commit_seed_write(write_txn, "commit history invalidation")
    }

    /// Reconciles the active snapshot for `chain` with committed `RedbJournal` + atomic auxiliary
    /// deltas (`M8` / `R2-M3`):
    /// - If `journal_tip.block_number > active.header.block_number`, replays the validated
    ///   contiguous `(ReversibleBlockDelta, ReversibleAuxiliaryDelta)` pairs forward onto the
    ///   snapshot, requiring an atomic auxiliary row for EVERY replayed block (failing closed if
    ///   missing!), validates invariants, and durably publishes the caught-up snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on journal continuity, missing auxiliary row, hash mismatch, or
    /// disk publication failure.
    pub fn reconcile_snapshot_with_journal(
        &self,
        chain: Chain,
    ) -> Result<Option<Arc<PoolSnapshot>>, IndexerError> {
        let Some(tip) = self.journal.latest_block(chain)? else {
            return Ok(self.active_snapshot(chain));
        };
        let Some(active) = self.active_snapshot(chain) else {
            return Ok(None);
        };
        if tip.block_number == active.header.block_number
            && tip.block_hash == active.header.block_hash
        {
            return Ok(Some(active));
        }
        if tip.block_number <= active.header.block_number {
            // Active snapshot is either ahead of a rolled-back journal tip OR on an orphaned fork
            // hash at the same height! Try recovering from the committed generation snapshot first;
            // otherwise fail closed (NEVER serve an orphaned fork snapshot!).
            if let Some(generation) = self.journal.current_generation(chain)? {
                let gen_path = self.snapshot_dir.join(&generation.snapshot_file);
                if gen_path.is_file() {
                    let recovered = Self::load_snapshot_file(&gen_path)?;
                    if recovered.header.block_number == tip.block_number
                        && recovered.header.block_hash == tip.block_hash
                    {
                        let (arc, _) = self.publish_snapshot(chain, recovered)?;
                        return Ok(Some(arc));
                    }
                }
            }
            return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                format!(
                    "active snapshot ({}, {}) disagrees with committed journal tip ({}, {})",
                    active.header.block_number,
                    active.header.block_hash,
                    tip.block_number,
                    tip.block_hash
                ),
            )));
        }

        let pruned_past = self
            .journal
            .oldest_block_number(chain)?
            .is_some_and(|oldest| active.header.block_number < oldest);
        let working = if pruned_past {
            // A sync that failed after more than a journal window of blocks left this snapshot
            // behind the pruned rows. Its newest checkpoint on disk is never behind them.
            let checkpoint = Self::load_snapshot_file(&self.latest_snapshot_path(chain))?;
            let journaled = self
                .journal
                .block_header(chain, checkpoint.header.block_number)?
                .is_some_and(|row| row.block_hash == checkpoint.header.block_hash);
            if !journaled {
                return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                    format!(
                        "neither the active snapshot (block {}) nor the one on disk (block {}) is in the journal of {chain}",
                        active.header.block_number, checkpoint.header.block_number
                    ),
                )));
            }
            checkpoint
        } else {
            PoolSnapshot::clone(active.as_ref())
        };
        let caught_up = self.replay_ahead_of_snapshot_journal(chain, working, tip.block_number)?;
        let (arc, _) = self.publish_snapshot(chain, caught_up)?;
        Ok(Some(arc))
    }

    fn apply_forward_delta_in_place(
        snapshot: &mut PoolSnapshot,
        delta: &ReversibleBlockDelta,
        touched: &mut Vec<hpm_pool_state::PoolId>,
    ) -> Result<(), PoolStateError> {
        for d in &delta.uni_v2_deltas {
            let row = usize::try_from(d.row_index)
                .map_err(|_| PoolStateError::InvalidReference(String::from("uni_v2 row_index")))?;
            let r0 = snapshot
                .uni_v2
                .reserve0
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
            let r1 = snapshot
                .uni_v2
                .reserve1
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
            if *r0 != d.prev_reserve0 || *r1 != d.prev_reserve1 {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "uni_v2 row {row} pre-value mismatch before forward block {}: expected ({}, {}), found ({}, {})",
                    delta.block_number, d.prev_reserve0, d.prev_reserve1, *r0, *r1
                )));
            }
            *r0 = d.next_reserve0;
            *r1 = d.next_reserve1;
            if let Some(&pid) = snapshot.uni_v2.pool_ids.get(row) {
                touched.push(pid);
            }
        }

        for d in &delta.clmm_deltas {
            let row = usize::try_from(d.row_index)
                .map_err(|_| PoolStateError::InvalidReference(String::from("clmm row_index")))?;
            let clmm = match d.protocol {
                PoolKindTag::UniV3 => &mut snapshot.uni_v3,
                PoolKindTag::AeroCl => &mut snapshot.aero_cl,
                PoolKindTag::UniV4 => &mut snapshot.uni_v4.clmm,
                other => {
                    return Err(PoolStateError::InvalidReference(format!(
                        "non-CLMM protocol {other:?} in ClmmDelta"
                    )));
                }
            };
            let sp = clmm
                .sqrt_price_x96
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
            let tick = clmm
                .tick
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
            let liq = clmm
                .liquidity
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
            if *sp != d.prev_sqrt_price_x96 || *tick != d.prev_tick || *liq != d.prev_liquidity {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "clmm {:?} row {row} pre-value mismatch before forward block {}",
                    d.protocol, delta.block_number
                )));
            }
            *sp = d.next_sqrt_price_x96;
            *tick = d.next_tick;
            *liq = d.next_liquidity;
            if let Some(&pid) = clmm.pool_ids.get(row) {
                touched.push(pid);
            }
        }
        Ok(())
    }

    fn collect_aux_reserve_touched_pool_ids(
        snapshot: &PoolSnapshot,
        aux: &ReversibleAuxiliaryDelta,
        touched: &mut Vec<hpm_pool_state::PoolId>,
    ) {
        for d in &aux.aero_v2_deltas {
            if let Ok(row) = usize::try_from(d.row_index)
                && let Some(&pid) = snapshot.aero_v2.pool_ids.get(row)
            {
                touched.push(pid);
            }
        }
        // A mint outside the active range can change ticks without a primary CLMM delta.
        for d in &aux.clmm_tick_net_deltas {
            let ids = match d.protocol {
                PoolKindTag::UniV3 => &snapshot.uni_v3.pool_ids,
                PoolKindTag::AeroCl => &snapshot.aero_cl.pool_ids,
                PoolKindTag::UniV4 => &snapshot.uni_v4.clmm.pool_ids,
                _ => continue, // Already rejected by the atomic tick writer.
            };
            if let Ok(row) = usize::try_from(d.pool_row_index)
                && let Some(&pid) = ids.get(row)
                && touched.last() != Some(&pid)
            {
                touched.push(pid);
            }
        }
        for d in &aux.erc4626_deltas {
            if let Ok(row) = usize::try_from(d.row_index)
                && let Some(&pid) = snapshot.erc4626.pool_ids.get(row)
            {
                touched.push(pid);
            }
        }
        for d in &aux.curve_ng_deltas {
            if let Ok(row) = usize::try_from(d.row_index)
                && let Some(&pid) = snapshot.curve_ng.pool_ids.get(row)
            {
                touched.push(pid);
            }
        }
        for d in &aux.balancer_deltas {
            if let Ok(row) = usize::try_from(d.row_index)
                && let Some(&pid) = snapshot.balancer.pool_ids.get(row)
            {
                touched.push(pid);
            }
        }
        for d in &aux.pendle_deltas {
            if let Ok(row) = usize::try_from(d.row_index)
                && let Some(&pid) = snapshot.pendle.pool_ids.get(row)
            {
                touched.push(pid);
            }
        }
    }

    // Starting from a validated snapshot, the atomic tick writer checks the old
    // values. Positive gross amounts on both sides preserve tick order, page
    // lengths and the nonzero-gross invariant. Keep full checks for structural,
    // mixed and large tick batches and always validate the completed replay.
    fn can_replay_incrementally(aux: &ReversibleAuxiliaryDelta, final_block: u64) -> bool {
        if aux.structural_swap.is_some() || !aux.extended_pool_deltas.is_empty() {
            return false;
        }
        let ticks = &aux.clmm_tick_net_deltas;
        if ticks.is_empty() {
            return !aux.balancer_deltas.iter().any(|d| d.parameters.is_some());
        }
        // The last block always gets a full check, even for a single tick update.
        aux.block_number != final_block
            && ticks.len() <= 32
            && aux.total_updates() == ticks.len()
            && ticks
                .iter()
                .all(|d| d.prev_liquidity_gross > 0 && d.next_liquidity_gross > 0)
    }

    fn replay_ahead_of_snapshot_journal(
        &self,
        chain: Chain,
        mut working: PoolSnapshot,
        journal_tip_block: u64,
    ) -> Result<PoolSnapshot, IndexerError> {
        if journal_tip_block <= working.header.block_number {
            return Ok(working);
        }
        // `plan_rollback_to_block_with_aux` validates ancestor hash, contiguous parent hashes,
        // every journal header/delta tuple in one MVCC read txn, AND fails closed if ANY replayed
        // block is missing its atomic `AUX_DELTAS_TABLE` row!
        let mut forward_items = self.journal.plan_rollback_to_block_with_aux(
            chain,
            working.header.block_number,
            working.header.block_hash,
            AuxDeltaPresencePolicy::RequirePresent,
        )?;
        forward_items.reverse();

        let Some(final_block) = forward_items.last().map(|item| item.delta.block_number) else {
            return Ok(working);
        };
        let final_hdr = self
            .journal
            .block_header(chain, final_block)?
            .ok_or_else(|| {
                IndexerError::PoolState(PoolStateError::JournalIntegrity(format!(
                    "missing journal header for block {final_block} during snapshot reconciliation"
                )))
            })?;

        let mut touched: Vec<hpm_pool_state::PoolId> = Vec::new();
        let mut last_block_fully_validated = false;
        for item in forward_items {
            let delta = item.delta;
            let raw_aux = item.aux_bytes.ok_or_else(|| {
                IndexerError::PoolState(PoolStateError::JournalIntegrity(format!(
                    "missing atomic auxiliary delta row for block {} during snapshot reconciliation",
                    delta.block_number
                )))
            })?;
            let aux = decode_aux_delta(&raw_aux)?;
            if aux.block_number != delta.block_number || aux.block_hash != delta.block_hash {
                return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                    format!(
                        "auxiliary delta block_hash mismatch at block {} during reconciliation",
                        delta.block_number
                    ),
                )));
            }

            if Self::can_replay_incrementally(&aux, final_block) {
                touched.clear();
                Self::apply_forward_delta_in_place(&mut working, &delta, &mut touched)?;
                crate::delta_sync::apply_forward_auxiliary_delta(&mut working, &aux)?;
                Self::collect_aux_reserve_touched_pool_ids(&working, &aux, &mut touched);
                working.header.block_number = delta.block_number;
                working.header.block_hash = delta.block_hash;
                working.header.parent_hash = delta.parent_hash;
                working.validate_incremental_reserve_mutation(&touched)?;
                last_block_fully_validated = false;
            } else {
                apply_forward_delta(&mut working, &delta)?;
                crate::delta_sync::apply_forward_auxiliary_delta(&mut working, &aux)?;
                working.header.block_number = delta.block_number;
                working.header.block_hash = delta.block_hash;
                working.header.parent_hash = delta.parent_hash;
                working.validate_invariants()?;
                last_block_fully_validated = true;
            }
        }

        working.header.block_number = final_hdr.block_number;
        working.header.block_hash = final_hdr.block_hash;
        working.header.parent_hash = final_hdr.parent_hash;
        working.header.state_root = final_hdr.state_root;
        working.header.timestamp = final_hdr.timestamp;
        if !last_block_fully_validated {
            working.validate_invariants()?;
        }
        Ok(working)
    }

    fn purge_v4_discovery_seeds(&self, chain: Chain) -> Result<(), IndexerError> {
        // The seed enum grew and v4 discovery included fabricated singleton seeds and venues.
        let cid = chain.chain_id().0;
        let write = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin v5 discovery migration: {e}")))
        })?;
        clear_meta_range_table(
            &write,
            DISCOVERED_POOL_SEEDS_TABLE,
            (cid, [0; 32])..=(cid, [0xff; 32]),
        )?;
        clear_meta_range_unit_table(
            &write,
            DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX,
            (cid, 0u64, [0; 32])..=(cid, u64::MAX, [0xff; 32]),
        )?;
        clear_meta_range_table(
            &write,
            DISCOVERED_VENUE_META_TABLE,
            (cid, [0; 20])..=(cid, [0xff; 20]),
        )?;
        clear_meta_range_u64_table(
            &write,
            FACTORY_WATERMARK_TABLE,
            (cid, [0; 20])..=(cid, [0xff; 20]),
        )?;
        clear_meta_range_unit_table(
            &write,
            FACTORY_WATERMARK_BY_BLOCK_INDEX,
            (cid, 0u64, [0; 20])..=(cid, u64::MAX, [0xff; 20]),
        )?;
        self.commit_seed_write(write, "commit v5 discovery migration")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "recovers committed per-chain snapshots crash-atomically and migrates legacy archives"
    )]
    fn recover_published_snapshots(&self) -> Result<(), IndexerError> {
        const CHAINS: [Chain; 4] = [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::Optimism,
            Chain::ArbitrumOne,
        ];
        if self.in_memory {
            return Ok(());
        }
        let (persisted_format_version, pending_resets) = {
            let read_txn = self.meta_db.begin_read().map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("begin recovery meta read: {e}")))
            })?;
            let schema_table = read_txn.open_table(STORE_SCHEMA_META_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open schema meta table: {e}")))
            })?;
            let fmt_ver = schema_table
                .get(SCHEMA_KEY_SNAPSHOT_FORMAT_VERSION)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("get schema meta: {e}"))))?
                .map(|g| g.value());
            let reset_table = read_txn
                .open_table(PENDING_CHAIN_RESET_TABLE)
                .map_err(factory_cursor_error)?;
            let mut resets = [false; 4];
            for (slot, chain) in resets.iter_mut().zip(CHAINS) {
                *slot = reset_table
                    .get(chain.chain_id().0)
                    .map_err(factory_cursor_error)?
                    .is_some();
            }
            (fmt_ver, resets)
        };
        let legacy_store_schema =
            persisted_format_version.is_none_or(|v| v < PoolSnapshot::FORMAT_VERSION);

        for (chain, has_pending_reset) in CHAINS.into_iter().zip(pending_resets) {
            if has_pending_reset {
                self.reset_chain_state_for_rehydrate(chain)?;
                continue;
            }
            if persisted_format_version.is_some_and(|v| v < FIRST_V5_DISCOVERY_FORMAT_VERSION) {
                self.purge_v4_discovery_seeds(chain)?;
            }
            let journal_tip = self.journal.latest_block(chain)?;
            let old_auxiliary_layout = if let Some(tip) = journal_tip {
                self.journal.aux_delta_starts_with_any(
                    chain,
                    tip.block_number,
                    &[AUX_DELTA_V5_PREFIX, AUX_DELTA_V7_PREFIX],
                )?
            } else {
                false
            };
            let latest_path = self
                .snapshot_dir
                .join(format!("latest-chain-{}.rkyv", chain.chain_id().0));
            let gen_path = self
                .journal
                .current_generation(chain)?
                .map(|g| self.snapshot_dir.join(&g.snapshot_file));

            // Prefer whichever durable snapshot matches the committed RedbJournal tip
            // (handling both post-rollback and post-reorg-resync restarts crash-atomically).
            let mut candidates: [Option<&Path>; 2] = [None, None];
            if latest_path.is_file() {
                candidates[0] = Some(latest_path.as_path());
            }
            if let Some(ref gp) = gen_path
                && gp.is_file()
            {
                candidates[1] = Some(gp.as_path());
            }

            let mut best_canonical_ancestor: Option<PoolSnapshot> = None;
            let mut no_journal_fallback: Option<PoolSnapshot> = None;
            let mut saw_any_candidate = false;
            let mut matched_tip = false;
            let mut migrated_legacy = false;

            for cand in candidates.into_iter().flatten() {
                saw_any_candidate = true;
                let snap = match Self::load_snapshot_file(cand) {
                    Ok(s) => s,
                    Err(IndexerError::PoolState(PoolStateError::Archive(ref msg)))
                        if msg.contains("unsupported snapshot format_version")
                            || legacy_store_schema =>
                    {
                        tracing::warn!(
                            chain = %chain,
                            path = %cand.display(),
                            target_format_version = PoolSnapshot::FORMAT_VERSION,
                            reason = %msg,
                            "resetting an unsupported PoolSnapshot archive for a re-index in the current format"
                        );
                        self.reset_chain_state_for_rehydrate(chain)?;
                        migrated_legacy = true;
                        break;
                    }
                    Err(err) => return Err(err),
                };
                if let Some(tip) = journal_tip {
                    if snap.header.block_number == tip.block_number
                        && snap.header.block_hash == tip.block_hash
                    {
                        // If the matching snapshot came from `gen_path` (e.g. crash right after
                        // rollback committed `gen-N.rkyv` before updating `latest-chain-N.rkyv`),
                        // atomically repair `latest-chain-{cid}.rkyv` so the orphaned file cannot
                        // linger on disk!
                        if old_auxiliary_layout {
                            self.checkpoint_current_journal(chain, snap)?;
                        } else {
                            if cand == latest_path.as_path() {
                                // The process that renamed it may have died before syncing.
                                sync_directory(&self.snapshot_dir)?;
                            } else {
                                snap.write_rkyv_file(&latest_path)?;
                            }
                            self.record_durable_snapshot(chain, &snap);
                            let _ = self.active_snapshots.upsert_sync(chain, Arc::new(snap));
                        }
                        matched_tip = true;
                        break;
                    }
                    // Only consider a candidate as a replay base if its `(block_number, block_hash)`
                    // actually matches a surviving canonical block in `RedbJournal` (NEVER pick an
                    // orphaned fork snapshot from stale `latest-chain-{cid}.rkyv`!).
                    if snap.header.block_number < tip.block_number
                        && self
                            .journal
                            .block_header(chain, snap.header.block_number)?
                            .is_some_and(|hdr| hdr.block_hash == snap.header.block_hash)
                        && best_canonical_ancestor
                            .as_ref()
                            .is_none_or(|prev| snap.header.block_number > prev.header.block_number)
                    {
                        best_canonical_ancestor = Some(snap);
                    }
                } else if no_journal_fallback.is_none() {
                    no_journal_fallback = Some(snap);
                }
            }

            if migrated_legacy {
                continue;
            }

            if !matched_tip {
                if !saw_any_candidate {
                    // Wave-7c crash-safe orphan purge: when a chain has NO snapshot file on disk
                    // (e.g. crash right after snapshot unlink during `reset_chain_state_for_rehydrate`),
                    // purge any orphaned residual `RedbJournal` entries and pool-discovery
                    // seeds/watermarks/tokens/creations for `chain` so the next ordinary `hpm index`
                    // starts completely clean (while keeping historical archive caches intact!).
                    if journal_tip.is_some() {
                        self.purge_orphaned_discovery_metadata(chain)?;
                        self.journal.reset_chain(chain)?;
                    }
                } else if let Some(tip) = journal_tip {
                    if let Some(snap) = best_canonical_ancestor {
                        if old_auxiliary_layout {
                            self.invalidate_history_caches_from_block(
                                chain,
                                snap.header.block_number.saturating_add(1),
                            )?;
                            self.checkpoint_current_journal(chain, snap)?;
                        } else {
                            let caught_up = self.replay_ahead_of_snapshot_journal(
                                chain,
                                snap,
                                tip.block_number,
                            )?;
                            let _ = self.publish_snapshot(chain, caught_up)?;
                        }
                    } else {
                        return Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(
                            format!(
                                "no on-disk snapshot for {chain} matches committed journal tip ({}, {}) or any surviving ancestor",
                                tip.block_number, tip.block_hash
                            ),
                        )));
                    }
                } else if let Some(snap) = no_journal_fallback {
                    // Read from `latest-chain-*.rkyv`: a generation file needs a journal.
                    sync_directory(&self.snapshot_dir)?;
                    self.record_durable_snapshot(chain, &snap);
                    let _ = self.active_snapshots.upsert_sync(chain, Arc::new(snap));
                }
            }
        }
        if persisted_format_version != Some(PoolSnapshot::FORMAT_VERSION) {
            self.record_snapshot_format_version(PoolSnapshot::FORMAT_VERSION)?;
        }
        Ok(())
    }
    fn checkpoint_current_journal(
        &self,
        chain: Chain,
        snapshot: PoolSnapshot,
    ) -> Result<(), IndexerError> {
        // The old journal uses a different auxiliary row layout. Save the
        // compatible snapshot before retiring that journal so the next sync can seed a baseline.
        tracing::info!(%chain, block = snapshot.header.block_number, "checkpointing legacy auxiliary journal");
        let _ = self.publish_snapshot(chain, snapshot)?;
        self.journal.reset_chain(chain)?;
        Ok(())
    }
}

fn open_optional_read_table<K, V>(
    read_txn: &redb::ReadTransaction,
    def: TableDefinition<'_, K, V>,
) -> Result<Option<redb::ReadOnlyTable<K, V>>, IndexerError>
where
    K: redb::Key + 'static,
    V: redb::Value + 'static,
{
    match read_txn.open_table(def) {
        Ok(table) => Ok(Some(table)),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(IndexerError::Store(Cow::Owned(format!(
            "open table schema check: {e}"
        )))),
    }
}

fn check_meta_schema_ready(read_txn: &redb::ReadTransaction) -> Result<bool, IndexerError> {
    let Some(meta_table) = open_optional_read_table(read_txn, STORE_SCHEMA_META_TABLE)? else {
        return Ok(false);
    };
    let version_ok = meta_table
        .get(SCHEMA_KEY_META_SCHEMA_VERSION)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("read meta schema version: {e}"))))?
        .is_some_and(|v| v.value() == CURRENT_META_SCHEMA_VERSION);
    if !version_ok {
        return Ok(false);
    }

    Ok(
        open_optional_read_table(read_txn, BLOCK_HEADER_CACHE_TABLE)?.is_some()
            && open_optional_read_table(read_txn, BLOCK_HEADER_BY_TS_INDEX)?.is_some()
            && open_optional_read_table(read_txn, TS_RESOLUTION_CACHE_TABLE)?.is_some()
            && open_optional_read_table(read_txn, TS_RESOLUTION_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, LOG_WATERMARK_TABLE)?.is_some()
            && open_optional_read_table(read_txn, LOG_WATERMARK_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, HISTORICAL_CHECKPOINT_TABLE)?.is_some()
            && open_optional_read_table(read_txn, HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, POOL_REFRESH_META_TABLE)?.is_some()
            && open_optional_read_table(read_txn, PENDING_CHAIN_RESET_TABLE)?.is_some()
            && open_optional_read_table(read_txn, FACTORY_REGISTRY_PARENT_TABLE)?.is_some()
            && open_optional_read_table(read_txn, FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)?
                .is_some()
            && open_optional_read_table(read_txn, FACTORY_INDEX_CURSOR_TABLE)?.is_some()
            && open_optional_read_table(read_txn, FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, FACTORY_WATERMARK_TABLE)?.is_some()
            && open_optional_read_table(read_txn, FACTORY_WATERMARK_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, DISCOVERED_POOL_SEEDS_TABLE)?.is_some()
            && open_optional_read_table(read_txn, DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, DISCOVERED_TOKENS_TABLE)?.is_some()
            && open_optional_read_table(read_txn, DISCOVERED_TOKENS_BY_BLOCK_INDEX)?.is_some()
            && open_optional_read_table(read_txn, FACTORY_CREATION_EVENTS_TABLE)?.is_some()
            && open_optional_read_table(read_txn, VERIFIED_CODEHASHES_TABLE)?.is_some()
            && open_optional_read_table(read_txn, DISCOVERED_VENUE_META_TABLE)?.is_some(),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "initializes all 15 primary + 9 secondary/reverse index tables and backfills legacy v1 stores atomically"
)]
fn init_and_backfill_meta_db(meta_db: &Database) -> Result<(), IndexerError> {
    let mut write_txn = meta_db
        .begin_write()
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin init txn: {e}"))))?;
    write_txn
        .set_durability(Durability::Immediate)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("set init durability: {e}"))))?;
    {
        // Delete & recreate every secondary/reverse index table so legacy/partial DBs backfill
        // cleanly with zero stale index rows.
        let _ = write_txn
            .delete_table(BLOCK_HEADER_BY_TS_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset blk ts idx: {e}"))))?;
        let _ = write_txn
            .delete_table(TS_RESOLUTION_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset ts rev idx: {e}"))))?;
        let _ = write_txn
            .delete_table(HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset cp rev idx: {e}"))))?;
        let _ = write_txn
            .delete_table(LOG_WATERMARK_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset wm rev idx: {e}"))))?;
        let _ = write_txn
            .delete_table(FACTORY_WATERMARK_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset fwm rev idx: {e}"))))?;
        let _ = write_txn
            .delete_table(FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)
            .map_err(factory_cursor_error)?;
        let _ = write_txn
            .delete_table(FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)
            .map_err(factory_cursor_error)?;
        let _ = write_txn
            .delete_table(DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset pool rev idx: {e}"))))?;
        let _ = write_txn
            .delete_table(DISCOVERED_TOKENS_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("reset tok rev idx: {e}"))))?;

        let blk_table = write_txn
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init block cache: {e}"))))?;
        let mut blk_ts_idx = write_txn
            .open_table(BLOCK_HEADER_BY_TS_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init block ts idx: {e}"))))?;

        let ts_table = write_txn
            .open_table(TS_RESOLUTION_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init ts_to_block: {e}"))))?;
        let mut ts_rev_idx = write_txn
            .open_table(TS_RESOLUTION_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init ts rev idx: {e}"))))?;

        let wm_table = write_txn
            .open_table(LOG_WATERMARK_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init watermarks: {e}"))))?;
        let mut wm_rev_idx = write_txn
            .open_table(LOG_WATERMARK_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init wm rev idx: {e}"))))?;

        let cp_table = write_txn
            .open_table(HISTORICAL_CHECKPOINT_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init checkpoints: {e}"))))?;
        let mut cp_rev_idx = write_txn
            .open_table(HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init cp rev idx: {e}"))))?;

        let _ = write_txn
            .open_table(POOL_REFRESH_META_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init pool refresh meta: {e}"))))?;
        let _ = write_txn
            .open_table(PENDING_CHAIN_RESET_TABLE)
            .map_err(factory_cursor_error)?;

        let parent_table = write_txn
            .open_table(FACTORY_REGISTRY_PARENT_TABLE)
            .map_err(factory_cursor_error)?;
        let mut parent_rev_idx = write_txn
            .open_table(FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)
            .map_err(factory_cursor_error)?;

        let cursor_table = write_txn
            .open_table(FACTORY_INDEX_CURSOR_TABLE)
            .map_err(factory_cursor_error)?;
        let mut cursor_rev_idx = write_txn
            .open_table(FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)
            .map_err(factory_cursor_error)?;

        let mut fwm_table = write_txn.open_table(FACTORY_WATERMARK_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("init factory watermarks: {e}")))
        })?;
        let mut fwm_rev_idx = write_txn
            .open_table(FACTORY_WATERMARK_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init fwm rev idx: {e}"))))?;

        let mut pool_table = write_txn
            .open_table(DISCOVERED_POOL_SEEDS_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init discovered pools: {e}"))))?;
        let mut pool_rev_idx = write_txn
            .open_table(DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init pool rev idx: {e}"))))?;

        let tok_table = write_txn
            .open_table(DISCOVERED_TOKENS_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init discovered tokens: {e}"))))?;
        let mut tok_rev_idx = write_txn
            .open_table(DISCOVERED_TOKENS_BY_BLOCK_INDEX)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init tok rev idx: {e}"))))?;

        let _ = write_txn
            .open_table(FACTORY_CREATION_EVENTS_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init factory creations: {e}"))))?;
        let _ = write_txn
            .open_table(VERIFIED_CODEHASHES_TABLE)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("init verified codehashes: {e}")))
            })?;
        let mut venue_table = write_txn
            .open_table(DISCOVERED_VENUE_META_TABLE)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("init discovered venue meta: {e}")))
            })?;
        let mut schema_table = write_txn
            .open_table(STORE_SCHEMA_META_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("init store schema meta: {e}"))))?;

        // Check persisted snapshot format version BEFORE decoding `discovered_pool_seeds`: pre-v5
        // stores (including v4) may contain incompatible `ArchivedPoolSeedPayload` enum layouts
        // and fabricated singleton venues that `purge_v4_discovery_seeds()` deletes without
        // decoding. Purging them here first avoids an archive decode error during index backfill.
        let persisted_format_version = schema_table
            .get(SCHEMA_KEY_SNAPSHOT_FORMAT_VERSION)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("read snapshot format version: {e}")))
            })?
            .map(|g| g.value());
        if persisted_format_version.is_some_and(|v| v < FIRST_V5_DISCOVERY_FORMAT_VERSION) {
            pool_table.retain(|_, _| false).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("purge pre-v5 discovered pools: {e}")))
            })?;
            venue_table.retain(|_, _| false).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("purge pre-v5 venue meta: {e}")))
            })?;
            fwm_table.retain(|_, _| false).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("purge pre-v5 factory watermarks: {e}")))
            })?;
        }

        let mut scratch = AlignedVec::<16>::new();

        for entry in blk_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill blk iter: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill blk row: {e}"))))?;
            let (cid, blk_num) = k.value();
            let hdr = decode_cached_header_with_buf(v.value(), &mut scratch)?;
            let _ = blk_ts_idx
                .insert((cid, hdr.timestamp, blk_num), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill blk ts idx: {e}")))
                })?;
        }

        for entry in ts_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill ts iter: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill ts row: {e}"))))?;
            let (cid, target_ts) = k.value();
            let hdr = decode_cached_header_with_buf(v.value(), &mut scratch)?;
            let _ = ts_rev_idx
                .insert((cid, hdr.block_number, target_ts), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill ts rev idx: {e}")))
                })?;
        }

        for entry in cp_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill cp iter: {e}"))))?
        {
            let (k, _) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill cp row: {e}"))))?;
            let (cid, owner_bytes, blk_num) = k.value();
            let _ = cp_rev_idx
                .insert((cid, blk_num, owner_bytes), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill cp rev idx: {e}")))
                })?;
        }

        for entry in wm_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill wm iter: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill wm row: {e}"))))?;
            let (cid, owner_bytes, topic_bytes) = k.value();
            let _ = wm_rev_idx
                .insert((cid, v.value(), owner_bytes, topic_bytes), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill wm rev idx: {e}")))
                })?;
        }

        for entry in fwm_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill fwm iter: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill fwm row: {e}"))))?;
            let (cid, factory_bytes) = k.value();
            let _ = fwm_rev_idx
                .insert((cid, v.value(), factory_bytes), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill fwm rev idx: {e}")))
                })?;
        }

        for entry in cursor_table.iter().map_err(factory_cursor_error)? {
            let (k, _) = entry.map_err(factory_cursor_error)?;
            let (cid, factory_bytes, blk_num) = k.value();
            let _ = cursor_rev_idx
                .insert((cid, blk_num, factory_bytes), ())
                .map_err(factory_cursor_error)?;
        }

        for entry in parent_table.iter().map_err(factory_cursor_error)? {
            let (k, _) = entry.map_err(factory_cursor_error)?;
            let (cid, child_bytes, blk_num) = k.value();
            let _ = parent_rev_idx
                .insert((cid, blk_num, child_bytes), ())
                .map_err(factory_cursor_error)?;
        }

        for entry in pool_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill pool iter: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill pool row: {e}"))))?;
            let (cid, seed_hash) = k.value();
            let rec = decode_discovered_pool_with_buf(v.value(), &mut scratch)?;
            let _ = pool_rev_idx
                .insert((cid, rec.discovered_block, seed_hash), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill pool rev idx: {e}")))
                })?;
        }

        for entry in tok_table
            .iter()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill tok iter: {e}"))))?
        {
            let (k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("backfill tok row: {e}"))))?;
            let (cid, token_bytes) = k.value();
            let rec = decode_discovered_token_with_buf(v.value(), &mut scratch)?;
            let _ = tok_rev_idx
                .insert((cid, rec.discovered_block, token_bytes), ())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("backfill tok rev idx: {e}")))
                })?;
        }

        // Preserve any pre-existing `snapshot_format_version` so legacy snapshot migrations still
        // run identically inside `recover_published_snapshots`.
        let _ = schema_table
            .insert(SCHEMA_KEY_META_SCHEMA_VERSION, CURRENT_META_SCHEMA_VERSION)
            .map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("write meta schema version: {e}")))
            })?;
    }
    write_txn
        .commit()
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit init txn: {e}"))))?;
    Ok(())
}

fn upsert_cached_block_header_encoded(
    blk_table: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_idx: &mut redb::Table<'_, (u64, u64, u64), ()>,
    cid: u64,
    block_number: u64,
    timestamp: u64,
    encoded: &[u8],
) -> Result<(), IndexerError> {
    if let Some(prev) = blk_table
        .insert((cid, block_number), encoded)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert header cache: {e}"))))?
    {
        let prev_rec = decode_cached_header(prev.value())?;
        if prev_rec.timestamp != timestamp {
            let _ = ts_idx
                .remove((cid, prev_rec.timestamp, block_number))
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove old header ts idx: {e}")))
                })?;
        }
    }
    let _ = ts_idx
        .insert((cid, timestamp, block_number), ())
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert header ts idx: {e}"))))?;
    Ok(())
}

fn resolve_bracket_from_candidates(
    blk_table: &redb::ReadOnlyTable<(u64, u64), &'static [u8]>,
    cid: u64,
    target_unix_secs: u64,
    low_block: u64,
    high_block: u64,
    lower_cand: Option<u64>,
    upper_cand: Option<u64>,
) -> Result<CachedTimestampBracket, IndexerError> {
    if let (Some(l_blk), Some(u_blk)) = (lower_cand, upper_cand)
        && l_blk > u_blk
    {
        return scan_timestamp_bracket_fallback(
            blk_table,
            cid,
            target_unix_secs,
            low_block,
            high_block,
        );
    }

    let mut bracket = CachedTimestampBracket::default();
    if let Some(cand_blk) = lower_cand {
        if cand_blk >= low_block && cand_blk <= high_block {
            bracket.lower = load_cached_header_at(blk_table, cid, cand_blk)?;
        } else if cand_blk > high_block {
            let last_in_range = blk_table
                .range((cid, low_block)..=(cid, high_block))
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("range blk table hi: {e}"))))?
                .next_back()
                .transpose()
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter blk table hi: {e}"))))?;
            let Some((_, v)) = last_in_range else {
                return Ok(CachedTimestampBracket::default());
            };
            let hdr = decode_cached_header(v.value())?.to_snapshot_header()?;
            if hdr.timestamp <= target_unix_secs {
                bracket.lower = Some(hdr);
            } else {
                return scan_timestamp_bracket_fallback(
                    blk_table,
                    cid,
                    target_unix_secs,
                    low_block,
                    high_block,
                );
            }
        }
    }

    if let Some(cand_blk) = upper_cand {
        if cand_blk >= low_block && cand_blk <= high_block {
            bracket.upper = load_cached_header_at(blk_table, cid, cand_blk)?;
        } else if cand_blk < low_block {
            let first_in_range = blk_table
                .range((cid, low_block)..=(cid, high_block))
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("range blk table lo: {e}"))))?
                .next()
                .transpose()
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter blk table lo: {e}"))))?;
            let Some((_, v)) = first_in_range else {
                return Ok(CachedTimestampBracket::default());
            };
            let hdr = decode_cached_header(v.value())?.to_snapshot_header()?;
            if hdr.timestamp > target_unix_secs {
                bracket.lower = None;
                bracket.upper = Some(hdr);
            } else {
                return scan_timestamp_bracket_fallback(
                    blk_table,
                    cid,
                    target_unix_secs,
                    low_block,
                    high_block,
                );
            }
        }
    }

    Ok(bracket)
}

fn load_cached_header_at(
    blk_table: &redb::ReadOnlyTable<(u64, u64), &'static [u8]>,
    cid: u64,
    block_number: u64,
) -> Result<Option<SnapshotHeader>, IndexerError> {
    let Some(guard) = blk_table
        .get((cid, block_number))
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("get blk table: {e}"))))?
    else {
        return Ok(None);
    };
    Ok(Some(
        decode_cached_header(guard.value())?.to_snapshot_header()?,
    ))
}

fn scan_timestamp_bracket_fallback(
    blk_table: &redb::ReadOnlyTable<(u64, u64), &'static [u8]>,
    cid: u64,
    target_unix_secs: u64,
    low_block: u64,
    high_block: u64,
) -> Result<CachedTimestampBracket, IndexerError> {
    let mut bracket = CachedTimestampBracket::default();
    for entry in blk_table
        .range((cid, low_block)..=(cid, high_block))
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("range blk table: {e}"))))?
    {
        let (_k, v) =
            entry.map_err(|e| IndexerError::Store(Cow::Owned(format!("iter blk table: {e}"))))?;
        let hdr = decode_cached_header(v.value())?.to_snapshot_header()?;
        if hdr.timestamp <= target_unix_secs {
            bracket.lower = Some(hdr);
        } else {
            bracket.upper = Some(hdr);
            break;
        }
    }
    Ok(bracket)
}

fn clear_factory_registry_parents(
    write: &redb::WriteTransaction,
    chain_id: u64,
) -> Result<(), IndexerError> {
    let mut table = write
        .open_table(FACTORY_REGISTRY_PARENT_TABLE)
        .map_err(factory_cursor_error)?;
    table
        .retain_in(
            (chain_id, [0; 20], 0)..=(chain_id, [0xff; 20], u64::MAX),
            |_, _| false,
        )
        .map_err(factory_cursor_error)?;
    Ok(())
}

fn read_factory_watermark(
    table: &redb::ReadOnlyTable<(u64, [u8; 20]), u64>,
    key: (u64, [u8; 20]),
) -> Result<Option<u64>, IndexerError> {
    table
        .get(key)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("get factory watermark: {e}"))))
        .map(|value| value.map(|g| g.value()))
}

fn read_factory_index_cursor(
    table: &redb::ReadOnlyTable<(u64, [u8; 20], u64), u64>,
    (cid, factory): (u64, [u8; 20]),
) -> Result<Option<(u64, u64)>, IndexerError> {
    table
        .range((cid, factory, 0)..=(cid, factory, u64::MAX))
        .map_err(factory_cursor_error)?
        .next_back()
        .transpose()
        .map_err(factory_cursor_error)
        .map(|result| result.map(|(key, value)| (key.value().2, value.value())))
}

fn factory_cursor_error(error: impl std::fmt::Display) -> IndexerError {
    IndexerError::Store(Cow::Owned(format!("factory index cursor: {error}")))
}

fn read_factory_creations_from_block(
    read_txn: &redb::ReadTransaction,
    cid: u64,
    start_block: u64,
    mut keep: impl FnMut(&ArchivedPersistedFactoryCreation) -> bool,
) -> Result<Vec<PersistedFactoryCreation>, IndexerError> {
    let table = read_txn
        .open_table(FACTORY_CREATION_EVENTS_TABLE)
        .map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open factory creations table: {e}")))
        })?;
    let mut out = Vec::new();
    let mut aligned = AlignedVec::<16>::new();
    for entry in table
        .range((cid, start_block, 0u64)..=(cid, u64::MAX, u64::MAX))
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("range factory creations: {e}"))))?
    {
        let (_, v) = entry
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter factory creations: {e}"))))?;
        aligned.clear();
        aligned.extend_from_slice(v.value());
        let decode_error =
            |e| IndexerError::Archive(Cow::Owned(format!("decode factory creation: {e}")));
        let archived =
            rkyv::access::<ArchivedPersistedFactoryCreation, RkyvError>(aligned.as_slice())
                .map_err(decode_error)?;
        if keep(archived) {
            out.push(
                rkyv::deserialize::<PersistedFactoryCreation, RkyvError>(archived)
                    .map_err(decode_error)?,
            );
        }
    }
    Ok(out)
}

// Preserve the original I/O error even in release builds, where rkyv's
// general-purpose error discards its source.
struct SnapshotOutput<W: Write> {
    writer: std::io::BufWriter<W>,
    position: usize,
    failure: Option<std::io::Error>,
}

impl<W: Write> rkyv::ser::Positional for SnapshotOutput<W> {
    fn pos(&self) -> usize {
        self.position
    }
}

impl<W: Write> rkyv::ser::Writer<RkyvError> for SnapshotOutput<W> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), RkyvError> {
        if let Err(error) = self.writer.write_all(bytes) {
            let kind = error.kind();
            self.failure = Some(error);
            return Err(rkyv::rancor::Source::new(std::io::Error::from(kind)));
        }
        self.position += bytes.len();
        Ok(())
    }
}

fn write_snapshot_archive(snapshot: &PoolSnapshot, writer: impl Write) -> Result<(), IndexerError> {
    let archive = snapshot.to_archive_ref()?;
    // Buffer many small archived rows together without growing with the full file.
    let capacity = snapshot
        .csr
        .pool_locator
        .len()
        .saturating_mul(64)
        .clamp(8192, 128 * 1024);
    let mut out = SnapshotOutput {
        writer: std::io::BufWriter::with_capacity(capacity, writer),
        position: 0,
        failure: None,
    };
    let result = match rkyv::api::high::to_bytes_in::<_, RkyvError>(&archive, &mut out) {
        Ok(_) => out.writer.flush().map_err(IndexerError::Io),
        Err(err) => Err(out.failure.map_or_else(
            || PoolStateError::Archive(err.to_string()).into(),
            IndexerError::Io,
        )),
    };
    // A failed stage is discarded. Don't let BufWriter retry pending bytes
    // on drop after either serialization or the explicit flush failed.
    drop(out.writer.into_parts());
    result
}

// Stage only a private inode before taking the publication lock. Its owner
// removes it if encoding fails or if journal validation later refuses the pin.
struct StagedSnapshot {
    generation: std::sync::Weak<()>,
    tmp_versioned: PathBuf,
    tmp_latest: PathBuf,
    owns_link: bool,
    renamed: bool,
}

impl Drop for StagedSnapshot {
    fn drop(&mut self) {
        if self.owns_link {
            let _ = fs::remove_file(&self.tmp_latest);
        }
        if !self.renamed {
            let _ = fs::remove_file(&self.tmp_versioned);
        }
    }
}

impl StagedSnapshot {
    // Repeated crashes with the same PID can occupy a whole run of low
    // sequence numbers. Scatter retries across restarts while keeping the
    // same private filename format. Exclusive creation still decides ownership.
    fn retry_mask() -> u64 {
        use std::hash::{BuildHasher, RandomState};
        use std::sync::LazyLock;

        static MASK: LazyLock<u64> = LazyLock::new(|| RandomState::new().hash_one(()) | (1 << 63));
        *MASK
    }

    fn retry_sequence(seq: u64) -> u64 {
        seq ^ Self::retry_mask()
    }

    // A crash can leave a private name occupied when a restarted writer
    // reuses the same PID. Never truncate or unlink another writer's file.
    fn create_private_file(
        parent: &Path,
        name: &str,
        pid: u32,
        sequence: &AtomicU64,
    ) -> std::io::Result<(fs::File, PathBuf, u64)> {
        let mut collisions = 0;
        loop {
            let mut seq = sequence.fetch_add(1, Ordering::Relaxed);
            // A single leftover needs only the next ordinary sequence.
            if collisions >= 2 {
                seq = Self::retry_sequence(seq);
            }
            let path = parent.join(format!(".{name}.tmp.{pid}.{seq}"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((file, path, seq)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && collisions < 15 => {
                    collisions += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn create(
        versioned_path: &Path,
        latest_path: &Path,
        generation: std::sync::Weak<()>,
    ) -> std::io::Result<(Self, fs::File)> {
        static PUBLISH_SEQ: AtomicU64 = AtomicU64::new(0);
        let parent = versioned_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let versioned_name = versioned_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot.rkyv");
        let latest_name = latest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("latest.rkyv");
        let pid = std::process::id();
        let (file, tmp_versioned, seq) =
            Self::create_private_file(parent, versioned_name, pid, &PUBLISH_SEQ)?;
        let tmp_latest = parent.join(format!(".{latest_name}.link.{pid}.{seq}"));
        let staged = Self {
            generation,
            tmp_versioned,
            tmp_latest,
            owns_link: false,
            renamed: false,
        };
        Ok((staged, file))
    }

    fn write_and_sync(file: fs::File, snapshot: &PoolSnapshot) -> Result<(), IndexerError> {
        let result = write_snapshot_archive(snapshot, &file)
            .and_then(|()| file.sync_all().map_err(IndexerError::Io));
        drop(file);
        result
    }

    // Retry an occupied or interrupted link once before streaming a second
    // archive under the lock. Never assume an interrupted call owns its name.
    fn retry_latest_link(&mut self, kind: std::io::ErrorKind) -> bool {
        use std::io::ErrorKind;

        if !matches!(kind, ErrorKind::AlreadyExists | ErrorKind::Interrupted) {
            return false;
        }
        // A second crash can strand the retry too. Vary its suffix across restarts.
        self.tmp_latest
            .add_extension(Self::retry_mask().to_string());
        fs::hard_link(&self.tmp_versioned, &self.tmp_latest).is_ok()
    }

    // Only the shared names change under the publish lock, after checking
    // the pin against the journal at publication time.
    fn publish(
        &mut self,
        versioned_path: &Path,
        latest_path: &Path,
        snapshot: &PoolSnapshot,
    ) -> Result<(), IndexerError> {
        let parent = versioned_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        // Hard-link `tmp_latest` directly from the writer's unique `tmp_versioned` inode before
        //    renaming both into place so both paths publish the exact same writer-owned inode.
        let link = fs::hard_link(&self.tmp_versioned, &self.tmp_latest);
        let linked = link.is_ok();
        let retried = link.is_err_and(|err| self.retry_latest_link(err.kind()));
        // Only a successful hard link gives us a second private name to clean up.
        // On either rename failure the caller drops the stage after unlocking.
        self.owns_link = linked || retried;
        fs::rename(&self.tmp_versioned, versioned_path).map_err(IndexerError::Io)?;
        self.renamed = true;
        if self.owns_link {
            // Preserve the fallback's sync order and I/O errors after a retry.
            let result = if retried {
                sync_directory(parent).and_then(|()| {
                    fs::rename(&self.tmp_latest, latest_path)
                        .map_err(|err| IndexerError::PoolState(PoolStateError::Io(err)))
                })
            } else {
                fs::rename(&self.tmp_latest, latest_path).map_err(IndexerError::Io)
            };
            result?;
            self.owns_link = false;
            // Also clean up if both names referenced one inode and rename was a no-op.
            let _ = fs::remove_file(&self.tmp_latest);
            if linked {
                return sync_directory(parent);
            }
        } else {
            sync_directory(parent)?;
            // Hard links are unavailable or both temporary link names are taken.
            let (latest, file) = Self::create(
                versioned_path,
                latest_path,
                std::sync::Weak::clone(&self.generation),
            )
            .map_err(PoolStateError::Io)?;
            // The versioned archive is already published and we own no link.
            // Let the caller clean up a failed fallback copy after unlocking.
            *self = latest;
            Self::write_and_sync(file, snapshot).map_err(|error| match error {
                IndexerError::Io(io) => IndexerError::PoolState(PoolStateError::Io(io)),
                other => other,
            })?;
            fs::rename(&self.tmp_versioned, latest_path).map_err(PoolStateError::Io)?;
            self.renamed = true;
        }
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(PoolStateError::Io)?;
        Ok(())
    }
}

/// Default number of unpinned historical versioned `.rkyv` snapshots retained on disk per chain
/// in addition to actively pinned (`latest`, journal generation, replay base) snapshots.
pub const DEFAULT_RETAINED_SNAPSHOT_GENERATIONS: usize = 4;

fn remove_file_if_exists(path: &Path) -> Result<(), IndexerError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(IndexerError::Io(err)),
    }
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> Result<(), IndexerError> {
    if dir.is_dir() {
        let handle = fs::File::open(dir)?;
        handle.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_dir: &Path) -> Result<(), IndexerError> {
    Ok(())
}

fn clear_meta_range_table<K>(
    write_txn: &redb::WriteTransaction,
    table_def: TableDefinition<'static, K, &'static [u8]>,
    range: std::ops::RangeInclusive<K>,
) -> Result<(), IndexerError>
where
    for<'a> K: redb::Key + 'static + std::borrow::Borrow<K::SelfType<'a>>,
{
    let mut table = write_txn
        .open_table(table_def)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("open reset table: {e}"))))?;
    table
        .retain_in(range, |_, _| false)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("retain reset table: {e}"))))?;
    Ok(())
}

fn clear_meta_range_u64_table<K>(
    write_txn: &redb::WriteTransaction,
    table_def: TableDefinition<'static, K, u64>,
    range: std::ops::RangeInclusive<K>,
) -> Result<(), IndexerError>
where
    for<'a> K: redb::Key + 'static + std::borrow::Borrow<K::SelfType<'a>>,
{
    let mut table = write_txn
        .open_table(table_def)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("open reset u64 table: {e}"))))?;
    table
        .retain_in(range, |_, _| false)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("retain reset u64 table: {e}"))))?;
    Ok(())
}

fn clear_meta_range_unit_table<K>(
    write_txn: &redb::WriteTransaction,
    table_def: TableDefinition<'static, K, ()>,
    range: std::ops::RangeInclusive<K>,
) -> Result<(), IndexerError>
where
    for<'a> K: redb::Key + 'static + std::borrow::Borrow<K::SelfType<'a>>,
{
    let mut table = write_txn
        .open_table(table_def)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("open reset idx table: {e}"))))?;
    table
        .retain_in(range, |_, ()| false)
        .map_err(|e| IndexerError::Store(Cow::Owned(format!("retain reset idx table: {e}"))))?;
    Ok(())
}

fn decode_cached_header(raw: &[u8]) -> Result<CachedHeaderRecord, IndexerError> {
    const STACK_ALIGNED_CAPACITY: usize = 256;
    if raw.len() <= STACK_ALIGNED_CAPACITY {
        let mut aligned = Align([0u8; STACK_ALIGNED_CAPACITY]);
        if let Some(dst) = aligned.0.get_mut(..raw.len()) {
            dst.copy_from_slice(raw);
            return rkyv::from_bytes::<CachedHeaderRecord, RkyvError>(dst).map_err(|e| {
                IndexerError::Archive(Cow::Owned(format!("decode cached header: {e}")))
            });
        }
    }
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<CachedHeaderRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode cached header: {e}"))))
}

fn decode_cached_header_with_buf(
    raw: &[u8],
    aligned: &mut AlignedVec<16>,
) -> Result<CachedHeaderRecord, IndexerError> {
    aligned.clear();
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<CachedHeaderRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode cached header: {e}"))))
}

fn decode_aux_delta(raw: &[u8]) -> Result<ReversibleAuxiliaryDelta, IndexerError> {
    let v8 = raw
        .strip_prefix(AUX_DELTA_V8_PREFIX)
        .or_else(|| raw.strip_prefix(AUX_DELTA_V8_LOG_ONLY_PREFIX));
    if raw.starts_with(AUX_DELTA_V5_PREFIX) || raw.starts_with(AUX_DELTA_V7_PREFIX) {
        return Err(IndexerError::Archive(Cow::Borrowed(
            "pre-v8 auxiliary journal requires a fresh hydration checkpoint",
        )));
    }
    let raw = v8.unwrap_or(raw);
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    let decode_error = |e| IndexerError::Archive(Cow::Owned(format!("decode aux delta: {e}")));
    if v8.is_some() {
        return rkyv::from_bytes::<ReversibleAuxiliaryDelta, RkyvError>(aligned.as_slice())
            .map_err(decode_error);
    }
    let old = rkyv::from_bytes::<LegacyAuxiliaryDelta, RkyvError>(aligned.as_slice())
        .map_err(decode_error)?;
    Ok(ReversibleAuxiliaryDelta {
        block_number: old.block_number,
        block_hash: old.block_hash,
        aero_v2_deltas: old.aero_v2_deltas,
        erc4626_deltas: old.erc4626_deltas,
        clmm_tick_net_deltas: old.clmm_tick_net_deltas,
        curve_ng_deltas: old.curve_ng_deltas,
        balancer_deltas: old
            .balancer_deltas
            .into_iter()
            .map(|d| BalancerAuxDelta {
                row_index: d.row_index,
                prev_balances: d.prev_balances,
                prev_scaling_factors: d.prev_scaling_factors,
                prev_swap_fee_wad: d.prev_swap_fee_wad,
                prev_amplification: d.prev_amplification,
                next_balances: d.next_balances,
                next_scaling_factors: d.next_scaling_factors,
                next_swap_fee_wad: d.next_swap_fee_wad,
                next_amplification: d.next_amplification,
                parameters: None,
            })
            .collect(),
        pendle_deltas: old.pendle_deltas,
        extended_pool_deltas: Vec::new(),
        structural_swap: old.structural_swap,
    })
}

fn refresh_meta_records(seeds: &[PoolSeed]) -> Vec<([u8; 20], PoolRefreshMetaRecord)> {
    let mut records: Vec<([u8; 20], PoolRefreshMetaRecord)> = Vec::new();
    for seed in seeds {
        let record = match seed {
            PoolSeed::Balancer {
                address,
                vault_binding,
                ..
            }
            | PoolSeed::GyroElliptic {
                address,
                vault_binding,
                ..
            } => {
                let rec = match *vault_binding {
                    BalancerVaultBinding::V2 { vault, pool_id } => {
                        PoolRefreshMetaRecord::BalancerV2 {
                            vault: vault.into_array(),
                            pool_id: pool_id.0,
                        }
                    }
                    BalancerVaultBinding::V3 { vault } => PoolRefreshMetaRecord::BalancerV3 {
                        vault: vault.into_array(),
                    },
                };
                (address.into_array(), rec)
            }
            PoolSeed::UniV4 {
                pool_manager,
                state_view,
                ..
            } => (
                pool_manager.into_array(),
                PoolRefreshMetaRecord::UniV4StateView {
                    address: state_view.into_array(),
                },
            ),
            PoolSeed::Pendle { market, router, .. } => (
                market.into_array(),
                PoolRefreshMetaRecord::PendleRouter {
                    router: router.into_array(),
                },
            ),
            _ => continue,
        };
        // Many UniV4 pools share one manager and StateView. Collapse adjacent identical
        // writes before growing the buffer, keeping every change in seed order.
        if records.last() != Some(&record) {
            records.push(record);
        }
    }
    records
}

/// Refresh metadata of `seeds` as [`IndexerStore::load_all_refresh_meta`] would return it after
/// [`IndexerStore::register_refresh_metadata_from_seeds`], without writing anything.
pub(crate) fn refresh_meta_from_seeds(
    seeds: &[PoolSeed],
) -> impl Iterator<Item = (Address, PoolRefreshMeta)> {
    refresh_meta_records(seeds)
        .into_iter()
        .map(|(address, record)| (Address::new(address), record.into_meta()))
}

fn decode_refresh_meta(raw: &[u8]) -> Result<PoolRefreshMetaRecord, IndexerError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<PoolRefreshMetaRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode refresh meta: {e}"))))
}

fn decode_discovered_pool_with_buf(
    raw: &[u8],
    aligned: &mut AlignedVec<16>,
) -> Result<PersistedDiscoveredPool, IndexerError> {
    aligned.clear();
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<PersistedDiscoveredPool, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode discovered pool: {e}"))))
}

fn decode_discovered_token_with_buf(
    raw: &[u8],
    aligned: &mut AlignedVec<16>,
) -> Result<PersistedDiscoveredToken, IndexerError> {
    aligned.clear();
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<PersistedDiscoveredToken, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode discovered token: {e}"))))
}

fn decode_codehash_record(raw: &[u8]) -> Result<PersistedCodehashRecord, IndexerError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<PersistedCodehashRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode codehash record: {e}"))))
}

fn decode_venue_meta(
    raw: &[u8],
    aligned: &mut AlignedVec<16>,
) -> Result<PoolVenueMeta, IndexerError> {
    aligned.clear();
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<PoolVenueMeta, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode venue meta: {e}"))))
}

#[cfg(test)]
mod cursor_tests {
    use super::{Address, B256, Chain, IndexerStore, SnapshotHeader};

    // Empty, truncated, and long enough for either record but with invalid enum tags.
    const INVALID_DISCOVERY_ROWS: [&[u8]; 3] = [&[], &[0xDE, 0xAD, 0xBE], &[0xFF; 1024]];

    #[test]
    fn discovery_cursors_survive_reopen_and_rewind_to_canonical_state() {
        let dir = tempfile::TempDir::new().unwrap();
        let chain = Chain::Base;
        let factory = Address::repeat_byte(0x11);
        let first = Address::repeat_byte(0x22);
        let second = Address::repeat_byte(0x33);
        let header = |block_number| SnapshotHeader {
            chain,
            block_number,
            block_hash: B256::ZERO,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: block_number,
            base_fee_per_gas: 0,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let store = IndexerStore::open(dir.path()).unwrap();
        store
            .set_factory_index_cursor(chain, factory, 10, 5)
            .unwrap();
        store
            .set_factory_index_cursor(chain, factory, 11, 8)
            .unwrap();
        store.set_factory_watermark(chain, factory, 11).unwrap();
        store
            .record_factory_registry_parents(&header(10), [(factory, first)])
            .unwrap();
        store
            .record_factory_registry_parents(&header(11), [(factory, second)])
            .unwrap();
        drop(store);
        let store = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            store.get_factory_index_cursor(chain, factory).unwrap(),
            Some((11, 8))
        );
        assert_eq!(
            store.get_factory_registry_parent(chain, factory).unwrap(),
            Some(second)
        );
        store
            .invalidate_history_caches_from_block(chain, 11)
            .unwrap();
        assert_eq!(
            store.get_factory_index_cursor(chain, factory).unwrap(),
            Some((10, 5))
        );
        assert_eq!(
            store.get_factory_registry_parent(chain, factory).unwrap(),
            Some(first)
        );
        assert_eq!(
            store.get_factory_watermark(chain, factory).unwrap(),
            Some(10)
        );
    }

    #[test]
    fn load_discovered_tokens_by_addresses_matches_full_scan_and_isolates_chains() {
        use std::collections::BTreeSet;

        use super::{
            AddressBytes, CustodyKind, IndexerError, PersistedDiscoveredToken, TokenFlags,
        };

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            store.load_discovered_tokens(Chain::Base).unwrap(),
            Vec::<PersistedDiscoveredToken>::new()
        );

        let make_token = |byte: u8, block: u64, decimals: u8| PersistedDiscoveredToken {
            discovered_block: block,
            address: AddressBytes::from(Address::repeat_byte(byte)),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000u128,
            hub_class_tag: u8::from(byte < 4),
        };

        let base_records: Vec<PersistedDiscoveredToken> = (1u8..=12u8)
            .map(|b| {
                make_token(
                    b,
                    1_000u64.saturating_add(u64::from(b)),
                    6u8.saturating_add(b % 13),
                )
            })
            .collect();
        let eth_records = vec![make_token(2, 9_999, 18), make_token(99, 9_999, 8)];
        store
            .upsert_discovered_tokens(Chain::Base, &base_records)
            .unwrap();
        store
            .upsert_discovered_tokens(Chain::EthereumMainnet, &eth_records)
            .unwrap();

        // Empty query returns empty without reading.
        let empty = BTreeSet::new();
        assert_eq!(
            store
                .load_discovered_tokens_by_addresses(Chain::Base, &empty)
                .unwrap(),
            Vec::<PersistedDiscoveredToken>::new()
        );

        // Mixed hits, misses, Address::ZERO, and cross-chain-only address.
        let query: BTreeSet<Address> = [
            Address::ZERO,
            Address::repeat_byte(2),
            Address::repeat_byte(7),
            Address::repeat_byte(12),
            Address::repeat_byte(44), // absent everywhere
            Address::repeat_byte(99), // present on EthereumMainnet only
        ]
        .into_iter()
        .collect();

        let full = store.load_discovered_tokens(Chain::Base).unwrap();
        assert_eq!(full, base_records);
        let expected: Vec<PersistedDiscoveredToken> = full
            .into_iter()
            .filter(|rec| query.contains(&rec.address.to_address()))
            .collect();
        let observed = store
            .load_discovered_tokens_by_addresses(Chain::Base, &query)
            .unwrap();
        assert_eq!(observed, expected);
        assert_eq!(observed.len(), 3);

        // Multi-chain isolation: EthereumMainnet sees its own distinct record for 0x02 and 0x63.
        let eth_expected: Vec<PersistedDiscoveredToken> = store
            .load_discovered_tokens(Chain::EthereumMainnet)
            .unwrap()
            .into_iter()
            .filter(|rec| query.contains(&rec.address.to_address()))
            .collect();
        let eth_observed = store
            .load_discovered_tokens_by_addresses(Chain::EthereumMainnet, &query)
            .unwrap();
        assert_eq!(eth_observed, eth_expected);
        assert_eq!(eth_observed.len(), 2);

        // Corrupt bytes for a queried address fail closed with Archive error, while querying
        // only healthy addresses still succeeds.
        let corrupt_addr = Address::repeat_byte(0xFE);
        for raw in INVALID_DISCOVERY_ROWS {
            store
                .insert_raw_discovered_token_for_test(Chain::Base, corrupt_addr, raw)
                .unwrap();
            assert!(matches!(
                store.load_discovered_tokens(Chain::Base),
                Err(IndexerError::Archive(_))
            ));
        }
        assert_eq!(
            store
                .load_discovered_tokens_by_addresses(Chain::Base, &query)
                .unwrap(),
            expected
        );
        let mut corrupt_query = query;
        corrupt_query.insert(corrupt_addr);
        let err = store
            .load_discovered_tokens_by_addresses(Chain::Base, &corrupt_query)
            .unwrap_err();
        assert!(matches!(err, IndexerError::Archive(_)));
    }

    #[test]
    fn route_seed_keys_follow_writes_rewinds_and_failed_scans() {
        use super::{
            ArchivedPoolSeedPayload, IndexerError, PersistedDiscoveredPool, RouteSeedScan,
            SyncMutex,
        };
        use std::collections::BTreeSet;

        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let [a, b, c, d] = [1, 2, 3, 4].map(Address::repeat_byte);
        let left = BTreeSet::from([a, b]);
        let right = BTreeSet::from([c, d]);
        let scan = SyncMutex::new(RouteSeedScan::new(
            [left.clone(), right.clone()].into_iter(),
        ));
        let read =
            |targets| store.load_discovered_pools_for_tokens(chain, 100, targets, Some(&scan));
        let pool = |i, t0: Address, t1: Address, block| PersistedDiscoveredPool {
            discovered_block: block,
            factory_address: Address::repeat_byte(99).into(),
            fee_cap_ppm: 3_000,
            seed: ArchivedPoolSeedPayload::UniV2 {
                address: Address::repeat_byte(i).into(),
                token0: t0.into(),
                token1: t1.into(),
                fee_bps: 30,
                gas_overhead: 90_000,
                expected_codehash: None,
            },
        };
        store
            .upsert_discovered_pools(
                chain,
                &[pool(1, a, b, 99), pool(2, a, d, 99), pool(3, c, d, 101)],
            )
            .unwrap();
        {
            let _committing = store.seed_generation.lock();
            assert_eq!(read(&left).unwrap(), [pool(1, a, b, 99)]);
            assert!(
                scan.lock().generation.is_none(),
                "a racing read must bypass reuse"
            );
        }
        assert_eq!(read(&left).unwrap(), [pool(1, a, b, 99)]);
        assert_eq!(
            scan.lock().keys.values().map(Vec::len).sum::<usize>(),
            1,
            "cross-pair and future rows must not be retained"
        );
        assert_eq!(read(&right).unwrap(), Vec::<PersistedDiscoveredPool>::new());
        // Replace under an existing key, add a new key, and move a future row inside the pin.
        store
            .upsert_discovered_pools(
                chain,
                &[pool(1, c, d, 99), pool(4, c, d, 100), pool(3, c, d, 100)],
            )
            .unwrap();
        assert_eq!(read(&left).unwrap(), Vec::<PersistedDiscoveredPool>::new());
        let rows = read(&right).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows,
            store
                .load_discovered_pools_for_tokens(chain, 100, &right, None)
                .unwrap()
        );
        store
            .invalidate_history_caches_from_block(chain, 100)
            .unwrap();
        assert_eq!(read(&right).unwrap(), [pool(1, c, d, 99)]);
        store.reset_chain_state_for_rehydrate(chain).unwrap();
        assert_eq!(read(&right).unwrap(), Vec::<PersistedDiscoveredPool>::new());
        store
            .upsert_discovered_pools(chain, &[pool(1, a, b, 99)])
            .unwrap();
        assert_eq!(read(&left).unwrap().len(), 1);
        // 129 shared pools times 128 scopes exceeds the route key budget.
        let shared: Vec<_> = (1..=129).map(|i| pool(i, a, b, 99)).collect();
        store.upsert_discovered_pools(chain, &shared).unwrap();
        let dense = SyncMutex::new(RouteSeedScan::new(
            (3..=130).map(|i| BTreeSet::from([a, b, Address::repeat_byte(i)])),
        ));
        for third in [c, d] {
            let targets = BTreeSet::from([a, b, third]);
            assert_eq!(
                store
                    .load_discovered_pools_for_tokens(chain, 100, &targets, Some(&dense))
                    .unwrap()
                    .len(),
                shared.len()
            );
            assert_eq!(dense.lock().keys.len(), 0, "abandon reuse on overflow");
        }
        assert_eq!(read(&left).unwrap().len(), shared.len());
        store
            .insert_raw_discovered_pool_for_test(chain, [0xff; 32], &[1])
            .unwrap();
        for scope in [&right, &left] {
            assert!(
                matches!(read(scope), Err(IndexerError::Archive(_))),
                "never use partial matches from a corrupt scan"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive parity test covering all 21 ArchivedPoolSeedPayload variants, block cutoffs, chain isolation, and corrupt-byte fail-closed handling"
    )]
    fn load_discovered_pools_for_tokens_exhaustive_parity_across_all_variants_and_cutoffs() {
        use std::collections::BTreeSet;

        use hpm_pool_state::{
            BinFlavor, GyroFlavor, HookPolicy, PancakeInfinityPoolKey, PmmFlavor, ShiftedFlavor,
            SolidlyCurveKind, UniV4PoolKey, VaultPauseState,
        };

        use super::{
            AddressBytes, ArchivedPoolSeedPayload, B256Bytes, IndexerError, PersistedDiscoveredPool,
        };

        let tok_a = Address::repeat_byte(0x01);
        let tok_b = Address::repeat_byte(0x02);
        let tok_c = Address::repeat_byte(0x03);
        let tok_x = Address::repeat_byte(0xA0);
        let tok_y = Address::repeat_byte(0xA1);
        let factory = Address::repeat_byte(0xF0);
        let targets: BTreeSet<Address> = [tok_a, tok_b, tok_c].into_iter().collect();

        let make_rec = |block: u64, seed: ArchivedPoolSeedPayload| PersistedDiscoveredPool {
            discovered_block: block,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: 3_000,
            seed,
        };
        let addr_n = |n: u8| AddressBytes::from(Address::repeat_byte(n));

        let make_all_variants =
            |t0: Address, t1: Address, base_tag: u8, block: u64| -> Vec<PersistedDiscoveredPool> {
                let k0 = AddressBytes::from(t0);
                let k1 = AddressBytes::from(t1);
                let v4_key = UniV4PoolKey {
                    currency0: k0,
                    currency1: k1,
                    fee: 3_000,
                    tick_spacing: 60,
                    hooks: AddressBytes::from(Address::ZERO),
                };
                let pcs_key = PancakeInfinityPoolKey {
                    currency0: k0,
                    currency1: k1,
                    hooks: AddressBytes::from(Address::ZERO),
                    pool_manager: addr_n(base_tag.wrapping_add(1)),
                    fee: 2_500,
                    parameters: B256Bytes::from(B256::repeat_byte(base_tag)),
                };
                vec![
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::UniV2 {
                            address: addr_n(base_tag.wrapping_add(1)),
                            token0: k0,
                            token1: k1,
                            fee_bps: 30,
                            gas_overhead: 90_000,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::AeroV2 {
                            address: addr_n(base_tag.wrapping_add(2)),
                            token0: k0,
                            token1: k1,
                            curve_kind: SolidlyCurveKind::Volatile,
                            fee_ppm: 3_000,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::UniV3 {
                            address: addr_n(base_tag.wrapping_add(3)),
                            token0: k0,
                            token1: k1,
                            fee_ppm: 500,
                            tick_spacing: 10,
                            tick_window_words: 4,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::AeroCl {
                            address: addr_n(base_tag.wrapping_add(4)),
                            token0: k0,
                            token1: k1,
                            fee_ppm: 500,
                            tick_spacing: 10,
                            tick_window_words: 4,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::UniV4 {
                            state_view: addr_n(base_tag.wrapping_add(5)),
                            pool_manager: addr_n(base_tag.wrapping_add(6)),
                            pool_key: v4_key,
                            hook_policy: HookPolicy::Hookless,
                            tick_window_words: 4,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::CurveNg {
                            address: addr_n(base_tag.wrapping_add(7)),
                            coins: vec![AddressBytes::from(tok_x), k0, k1],
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::Balancer {
                            address: addr_n(base_tag.wrapping_add(8)),
                            vault: addr_n(base_tag.wrapping_add(9)),
                            v2_pool_id: None,
                            tokens: vec![k0, AddressBytes::from(tok_y), k1],
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::Pendle {
                            market: addr_n(base_tag.wrapping_add(10)),
                            sy: k0,
                            pt: k1,
                            router: addr_n(base_tag.wrapping_add(11)),
                            initial_anchor: 1_000_000_000_000_000_000,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::Erc4626 {
                            vault: addr_n(base_tag.wrapping_add(12)),
                            asset: k0,
                            share: k1,
                            entry_fee_bps: 0,
                            exit_fee_bps: 0,
                            pause_state: VaultPauseState::Active,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::CurveCrypto {
                            address: addr_n(base_tag.wrapping_add(13)),
                            coins: vec![k0, k1],
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::GyroElliptic {
                            address: addr_n(base_tag.wrapping_add(14)),
                            vault: addr_n(base_tag.wrapping_add(15)),
                            v2_pool_id: None,
                            flavor: GyroFlavor::GyroE,
                            tokens: vec![k0, k1],
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::DiscreteBin {
                            address: addr_n(base_tag.wrapping_add(16)),
                            token0: k0,
                            token1: k1,
                            flavor: BinFlavor::LiquidityBook,
                            bin_step: 10,
                            pool_key_id: B256Bytes::from(B256::repeat_byte(base_tag)),
                            bin_window: 16,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::ProactivePmm {
                            address: addr_n(base_tag.wrapping_add(17)),
                            token0: k0,
                            token1: k1,
                            flavor: PmmFlavor::Dodo,
                            oracle: addr_n(base_tag.wrapping_add(18)),
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::ShiftedCp {
                            address: addr_n(base_tag.wrapping_add(19)),
                            token0: k0,
                            token1: k1,
                            flavor: ShiftedFlavor::FluidDex,
                            fee_ppm_01: 300,
                            fee_ppm_10: 300,
                            expected_codehash: None,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::ConvexBooster {
                            booster: addr_n(base_tag.wrapping_add(20)),
                            pid: u32::from(base_tag),
                            lp_token: k0,
                            deposit_token: k1,
                            underlying_curve_pool: addr_n(base_tag.wrapping_add(21)),
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::WooFi {
                            address: addr_n(base_tag.wrapping_add(22)),
                            base: k0,
                            quote: AddressBytes::from(tok_x),
                            second_base: Some(k1),
                            oracle: addr_n(base_tag.wrapping_add(23)),
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::Ambient {
                            dex: addr_n(base_tag.wrapping_add(24)),
                            query: addr_n(base_tag.wrapping_add(25)),
                            base: k0,
                            quote: k1,
                            pool_idx: u128::from(base_tag),
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::Ekubo {
                            core: addr_n(base_tag.wrapping_add(26)),
                            token0: k0,
                            token1: k1,
                            fee: 100,
                            tick_spacing: 10,
                            extension: AddressBytes::from(Address::ZERO),
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::PancakeInfinityCl { key: pcs_key },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::PancakeInfinityBin {
                            key: pcs_key,
                            bin_window: 16,
                        },
                    ),
                    make_rec(
                        block,
                        ArchivedPoolSeedPayload::CowBPool {
                            address: addr_n(base_tag.wrapping_add(27)),
                            tokens: vec![k0, AddressBytes::from(tok_x), k1],
                        },
                    ),
                ]
            };

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            store.load_discovered_pools(Chain::Base).unwrap(),
            Vec::<PersistedDiscoveredPool>::new()
        );

        // 1. All 21 variants touching (tok_a, tok_b) at block 100 -> MUST match at max_block >= 100.
        let matching_100 = make_all_variants(tok_a, tok_b, 0x10, 100);
        assert_eq!(matching_100.len(), 21);
        // 2. All 21 variants touching (tok_a, tok_c) at block 101 -> MUST be excluded at max_block == 100, included at 101.
        let future_101 = make_all_variants(tok_a, tok_c, 0x40, 101);
        // 3. All 21 variants touching only ONE target token (tok_a, tok_x) -> MUST never match.
        let single_hit = make_all_variants(tok_a, tok_x, 0x70, 90);
        // 4. Duplicate-token edge cases (same target token repeated twice, WooFi second_base = None) -> MUST never match.
        let edge_negatives = vec![
            make_rec(
                95,
                ArchivedPoolSeedPayload::UniV2 {
                    address: addr_n(0xC1),
                    token0: AddressBytes::from(tok_a),
                    token1: AddressBytes::from(tok_a),
                    fee_bps: 30,
                    gas_overhead: 90_000,
                    expected_codehash: None,
                },
            ),
            make_rec(
                95,
                ArchivedPoolSeedPayload::CurveNg {
                    address: addr_n(0xC2),
                    coins: vec![
                        AddressBytes::from(tok_a),
                        AddressBytes::from(tok_x),
                        AddressBytes::from(tok_a),
                    ],
                    expected_codehash: None,
                },
            ),
            make_rec(
                95,
                ArchivedPoolSeedPayload::WooFi {
                    address: addr_n(0xC3),
                    base: AddressBytes::from(tok_a),
                    quote: AddressBytes::from(tok_x),
                    second_base: None,
                    oracle: addr_n(0xC4),
                },
            ),
        ];

        let mut all_base = Vec::new();
        all_base.extend(matching_100);
        all_base.extend(future_101);
        all_base.extend(single_hit);
        all_base.extend(edge_negatives);
        store
            .upsert_discovered_pools(Chain::Base, &all_base)
            .unwrap();

        // Separate chain records must stay isolated.
        let eth_pools = make_all_variants(tok_a, tok_b, 0xD0, 50);
        store
            .upsert_discovered_pools(Chain::EthereumMainnet, &eth_pools)
            .unwrap();

        // The full scan must preserve every field and key order across variable-length archives.
        all_base.sort_by_cached_key(|rec| rec.seed.storage_key_hash());
        assert_eq!(store.load_discovered_pools(Chain::Base).unwrap(), all_base);

        // Empty and 1-token sets always return empty.
        assert_eq!(
            store
                .load_discovered_pools_for_tokens(Chain::Base, u64::MAX, &BTreeSet::new(), None)
                .unwrap(),
            Vec::<PersistedDiscoveredPool>::new()
        );
        let one_tok: BTreeSet<Address> = std::iter::once(tok_a).collect();
        assert_eq!(
            store
                .load_discovered_pools_for_tokens(Chain::Base, u64::MAX, &one_tok, None)
                .unwrap(),
            Vec::<PersistedDiscoveredPool>::new()
        );

        // Reference filter helper using full load_discovered_pools + PoolSeed tokens.
        let reference_filter = |chain: Chain, max_block: u64| -> Vec<PersistedDiscoveredPool> {
            store
                .load_discovered_pools(chain)
                .unwrap()
                .into_iter()
                .filter(|rec| {
                    if rec.discovered_block > max_block {
                        return false;
                    }
                    let mut seed_tokens = BTreeSet::new();
                    crate::pool_discovery::collect_seed_tokens(
                        &rec.seed.clone().into_seed(),
                        &mut seed_tokens,
                    );
                    seed_tokens.intersection(&targets).take(2).count() == 2
                })
                .collect()
        };

        // Populate with the other scope first, then reuse the same scan at different
        // cutoffs and chains. Every result must stay in the original redb order.
        let other = BTreeSet::from([tok_a, tok_x, tok_y]);
        let scan = super::SyncMutex::new(super::RouteSeedScan::new(
            [other.clone(), targets.clone()].into_iter(),
        ));
        for (chain, block) in [
            (Chain::Base, 99),
            (Chain::Base, 100),
            (Chain::Base, 101),
            (Chain::EthereumMainnet, 101),
        ] {
            let first = store
                .load_discovered_pools_for_tokens(chain, block, &other, Some(&scan))
                .unwrap();
            assert_eq!(
                first,
                store
                    .load_discovered_pools_for_tokens(chain, block, &other, None)
                    .unwrap()
            );
            let second = store
                .load_discovered_pools_for_tokens(chain, block, &targets, Some(&scan))
                .unwrap();
            assert_eq!(second, reference_filter(chain, block));
        }

        // Block cutoff 99 -> 0 matches.
        assert_eq!(
            store
                .load_discovered_pools_for_tokens(Chain::Base, 99, &targets, None)
                .unwrap(),
            Vec::<PersistedDiscoveredPool>::new()
        );
        assert_eq!(reference_filter(Chain::Base, 99).len(), 0);

        // Block cutoff 100 -> exact 21 matches across all 21 variants.
        let at_100 = store
            .load_discovered_pools_for_tokens(Chain::Base, 100, &targets, None)
            .unwrap();
        assert_eq!(at_100.len(), 21);
        assert_eq!(at_100, reference_filter(Chain::Base, 100));

        // Block cutoff 101 -> exact 42 matches across all 21 variants x 2 blocks.
        let at_101 = store
            .load_discovered_pools_for_tokens(Chain::Base, 101, &targets, None)
            .unwrap();
        assert_eq!(at_101.len(), 42);
        assert_eq!(at_101, reference_filter(Chain::Base, 101));

        // Multi-chain isolation check on EthereumMainnet.
        let eth_at_50 = store
            .load_discovered_pools_for_tokens(Chain::EthereumMainnet, 50, &targets, None)
            .unwrap();
        assert_eq!(eth_at_50.len(), 21);
        assert_eq!(eth_at_50, reference_filter(Chain::EthereumMainnet, 50));

        // Corrupt bytes in DISCOVERED_POOL_SEEDS_TABLE MUST fail closed with Archive error.
        for raw in INVALID_DISCOVERY_ROWS {
            store
                .insert_raw_discovered_pool_for_test(Chain::Base, [0xFF; 32], raw)
                .unwrap();
            assert!(matches!(
                store.load_discovered_pools(Chain::Base),
                Err(IndexerError::Archive(_))
            ));
        }
        let err = store
            .load_discovered_pools_for_tokens(Chain::Base, 101, &targets, None)
            .unwrap_err();
        assert!(matches!(err, IndexerError::Archive(_)));
    }

    #[test]
    fn checkpoint_stream_matches_memory_archive_and_preserves_write_errors() {
        use hpm_pool_state::{
            PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader, TokenMeta,
        };
        use std::io::{self, Write};

        struct FailAt {
            remaining: usize,
            failed_writes: usize,
        }
        impl Write for FailAt {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.remaining == 0 {
                    self.failed_writes += 1;
                    return Err(io::ErrorKind::StorageFull.into());
                }
                let written = self.remaining.min(buf.len());
                self.remaining -= written;
                Ok(written)
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }

        let tokens: Vec<_> = (0..1024u32)
            .map(|id| {
                let mut addr = [0; 20];
                addr[..4].copy_from_slice(&id.to_le_bytes());
                TokenMeta {
                    address: super::AddressBytes(addr),
                    decimals: 18,
                    flags: super::TokenFlags::NONE,
                    custody_kind: super::CustodyKind::FungibleErc20,
                    base_price_hint_e18: u128::from(id) + 1,
                }
            })
            .collect();
        let csr = PoolGraphCsr::build(1024, &[], Vec::new()).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let snapshot = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: Chain::Base.chain_id().0,
                block_number: 700,
                block_hash: B256::repeat_byte(7).into(),
                parent_hash: B256::repeat_byte(6).into(),
                state_root: B256::repeat_byte(8).into(),
                timestamp: 1000,
            },
            tokens,
            csr,
            bitmaps,
        );
        let expected = snapshot.to_rkyv_bytes().unwrap();
        let mut actual = Vec::new();
        super::write_snapshot_archive(&snapshot, &mut actual).unwrap();
        assert_eq!(actual, expected.as_slice());
        for (remaining, kind) in [
            (1, io::ErrorKind::StorageFull),
            (actual.len() - 1, io::ErrorKind::StorageFull),
            (actual.len(), io::ErrorKind::PermissionDenied),
        ] {
            let mut writer = FailAt {
                remaining,
                failed_writes: 0,
            };
            let err = super::write_snapshot_archive(&snapshot, &mut writer).unwrap_err();
            assert!(matches!(err, super::IndexerError::Io(e) if e.kind() == kind));
            assert_eq!(
                writer.failed_writes,
                usize::from(kind == io::ErrorKind::StorageFull)
            );
        }

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let (active, path) = store.publish_snapshot(Chain::Base, snapshot).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), expected.as_slice());

        check_occupied_links(&store, &active, expected.as_slice());
        check_failed_fallback_cleanup(&store, &active, expected.as_slice());
        drop(store);
        let store = IndexerStore::open(dir.path()).unwrap();
        let reopened = store.active_snapshot(Chain::Base).unwrap();
        assert_eq!(
            reopened.to_rkyv_bytes().unwrap().as_slice(),
            expected.as_slice()
        );
    }

    fn check_failed_fallback_cleanup(
        store: &IndexerStore,
        active: &hpm_pool_state::PoolSnapshot,
        expected: &[u8],
    ) {
        let chain = Chain::Base;
        let (versioned, latest, mut staged) = store.prepare_snapshot_write(chain, active).unwrap();
        let first = staged.tmp_latest.clone();
        let retry = first.with_added_extension(super::StagedSnapshot::retry_mask().to_string());
        std::fs::write(&first, b"first").unwrap();
        std::fs::write(&retry, b"second").unwrap();

        // Both link names are occupied. A directory blocks the fallback rename.
        let lock = store.chain_publish_lock(chain);
        let guard = lock.lock();
        let result = store.replace_snapshot_files(
            chain,
            active,
            &versioned,
            store.snapshot_dir(),
            &mut staged,
        );
        assert!(matches!(
            result,
            Err(super::IndexerError::PoolState(super::PoolStateError::Io(_)))
        ));
        drop(guard);
        let private = staged.tmp_versioned.clone();
        assert_eq!(std::fs::read(&private).unwrap(), expected);
        drop(staged);
        assert!(!private.exists());
        assert_eq!(std::fs::read(first).unwrap(), b"first");
        assert_eq!(std::fs::read(retry).unwrap(), b"second");
        assert_eq!(std::fs::read(versioned).unwrap(), expected);
        assert_eq!(std::fs::read(latest).unwrap(), expected);
    }

    fn check_occupied_links(
        store: &IndexerStore,
        active: &hpm_pool_state::PoolSnapshot,
        expected: &[u8],
    ) {
        // A single occupied link still permits sharing the staged inode.
        // Blocking the retry as well must exercise the streamed fallback.
        let chain = Chain::Base;
        for block_retry in [false, true] {
            let (versioned, latest, mut staged) =
                store.prepare_snapshot_write(chain, active).unwrap();
            let foreign = staged.tmp_latest.clone();
            let prior_retry = foreign.with_added_extension("retry");
            let retry =
                foreign.with_added_extension(super::StagedSnapshot::retry_mask().to_string());
            std::fs::write(&foreign, b"unrelated").unwrap();
            std::fs::write(&prior_retry, b"earlier retry").unwrap();
            if block_retry {
                std::fs::write(&retry, b"also unrelated").unwrap();
            }
            let lock = store.chain_publish_lock(chain);
            let guard = lock.lock();
            store
                .replace_snapshot_files(chain, active, &versioned, &latest, &mut staged)
                .unwrap();
            drop(guard);
            assert_eq!(std::fs::read(&foreign).unwrap(), b"unrelated");
            assert_eq!(std::fs::read(&prior_retry).unwrap(), b"earlier retry");
            if block_retry {
                assert_eq!(std::fs::read(&retry).unwrap(), b"also unrelated");
            } else {
                assert!(!retry.exists());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let versioned_inode = versioned.metadata().unwrap().ino();
                assert_eq!(
                    versioned_inode == latest.metadata().unwrap().ino(),
                    !block_retry
                );
            }
            assert_eq!(std::fs::read(versioned).unwrap(), expected);
            assert_eq!(std::fs::read(latest).unwrap(), expected);
        }

        // Fail each rename with a directory as the destination. The first
        // writer owns the ordinary link, the second only the retry link.
        #[cfg(unix)]
        for fail_latest in [false, true] {
            let (versioned, latest, mut staged) =
                store.prepare_snapshot_write(chain, active).unwrap();
            let first = staged.tmp_latest.clone();
            if fail_latest {
                std::fs::write(&first, b"unrelated").unwrap();
            }
            let blocked = store.snapshot_dir();
            let lock = store.chain_publish_lock(chain);
            let guard = lock.lock();
            let result = store.replace_snapshot_files(
                chain,
                active,
                if fail_latest { &versioned } else { blocked },
                if fail_latest { blocked } else { &latest },
                &mut staged,
            );
            if fail_latest {
                assert!(matches!(
                    result,
                    Err(super::IndexerError::PoolState(super::PoolStateError::Io(_)))
                ));
            } else {
                assert!(matches!(result, Err(super::IndexerError::Io(_))));
            }
            drop(guard);
            let link = staged.tmp_latest.clone();
            let archive = staged.tmp_versioned.clone();
            assert_eq!(std::fs::read(&link).unwrap(), expected);
            assert_eq!(archive.exists(), !fail_latest);
            drop(staged);
            assert!(!link.exists());
            assert!(!archive.exists());
            if fail_latest {
                assert_eq!(std::fs::read(first).unwrap(), b"unrelated");
            }
            assert_eq!(std::fs::read(versioned).unwrap(), expected);
            assert_eq!(std::fs::read(latest).unwrap(), expected);
        }
    }

    #[test]
    fn staged_snapshot_refuses_a_moved_journal_and_keeps_retention_on_failure() {
        use hpm_pool_state::{
            BlockHeaderRecord, PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader,
            ReversibleBlockDelta,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;
        store.retain_journal_for_reorg_depth(chain, 128);
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: chain.chain_id().0,
            block_number: 700,
            block_hash: B256::repeat_byte(7).into(),
            parent_hash: B256::repeat_byte(6).into(),
            state_root: B256::repeat_byte(8).into(),
            timestamp: 1000,
        };
        let snapshot = PoolSnapshot::new(header, Vec::new(), csr, bitmaps);
        let (active, _) = store.publish_snapshot(chain, snapshot).unwrap();
        let retention = store.journal_retention(chain).unwrap();
        let bytes = active.to_rkyv_bytes().unwrap();

        // Failure to prepare a private file cannot make the durable snapshot unknown.
        let hidden = dir.path().join("hidden");
        std::fs::rename(store.snapshot_dir(), &hidden).unwrap();
        let error = store.write_snapshot_files(chain, &active).unwrap_err();
        assert!(matches!(error, super::IndexerError::Io(_)));
        std::fs::rename(&hidden, store.snapshot_dir()).unwrap();
        assert_eq!(store.journal_retention(chain), Some(retention));

        // A competing header arrives after encoding and before the publication lock.
        let mut stale = active.as_ref().clone();
        // The filename uses only the first eight hash bytes. Both writers
        // target the very same path, although the journal pins differ.
        let mut hash = [7; 32];
        hash[31] = 9;
        stale.header.block_hash = B256::from(hash).into();
        let (versioned, latest, mut staged) = store.prepare_snapshot_write(chain, &stale).unwrap();
        let tmp = staged.tmp_versioned.clone();
        assert!(tmp.is_file());
        let row = BlockHeaderRecord {
            block_number: header.block_number,
            block_hash: header.block_hash,
            parent_hash: header.parent_hash,
            state_root: header.state_root,
            timestamp: header.timestamp,
            base_fee_per_gas: 0,
        };
        let delta = ReversibleBlockDelta {
            block_number: row.block_number,
            block_hash: row.block_hash,
            parent_hash: row.parent_hash,
            uni_v2_deltas: Vec::new(),
            clmm_deltas: Vec::new(),
        };
        // Keep the first private inode live through a second writer's
        // append, publication and cleanup. Joining fixes the order without sleeps.
        let published = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    store
                        .journal()
                        .append_block_delta(chain, row, &delta)
                        .unwrap();
                    store.write_snapshot_files(chain, &active).unwrap()
                })
                .join()
                .unwrap()
        });
        assert_eq!(published, versioned);
        assert_eq!(
            std::fs::read(&tmp).unwrap(),
            stale.to_rkyv_bytes().unwrap().as_slice()
        );
        {
            let lock = store.chain_publish_lock(chain);
            let _guard = lock.lock();
            let result =
                store.replace_snapshot_files(chain, &stale, &versioned, &latest, &mut staged);
            assert!(matches!(
                result,
                Err(super::IndexerError::PoolState(
                    super::PoolStateError::JournalIntegrity(_)
                ))
            ));
            assert_eq!(store.journal_retention(chain), Some(retention));
            assert!(tmp.exists(), "a rejected private archive outlives the lock");
        }
        drop(staged);
        assert!(!tmp.exists());
        assert_eq!(std::fs::read(&versioned).unwrap(), bytes.as_slice());
        assert_eq!(std::fs::read(&latest).unwrap(), bytes.as_slice());
        drop(store);
        let reopened = IndexerStore::open(dir.path()).unwrap();
        let recovered = reopened.active_snapshot(chain).unwrap();
        assert_eq!(
            recovered.to_rkyv_bytes().unwrap().as_slice(),
            bytes.as_slice()
        );
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_checkpoint_link_retries_only_at_a_fresh_name() {
        use std::io::ErrorKind;
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let versioned = dir.path().join("versioned.rkyv");
        let latest = dir.path().join("latest.rkyv");
        let (mut stage, file) =
            super::StagedSnapshot::create(&versioned, &latest, std::sync::Weak::new()).unwrap();
        let inode = file.metadata().unwrap().ino();
        drop(file);
        let first = stage.tmp_latest.clone();
        std::fs::write(&first, b"unrelated").unwrap();
        assert!(!stage.retry_latest_link(ErrorKind::Unsupported));
        assert_eq!(stage.tmp_latest, first);
        stage.owns_link = stage.retry_latest_link(ErrorKind::Interrupted);
        assert!(stage.owns_link);
        let retry = stage.tmp_latest.clone();
        assert_ne!(retry, first);
        assert_eq!(retry.metadata().unwrap().ino(), inode);
        drop(stage);
        assert!(!retry.exists());
        assert_eq!(std::fs::read(first).unwrap(), b"unrelated");
    }

    #[cfg(unix)]
    #[test]
    fn republishing_with_a_stale_checkpoint_link_leaves_only_one_old_inode() {
        use super::StagedSnapshot;
        use hpm_pool_state::{PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader};
        use std::fs;
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let versioned = dir.path().join("versioned.rkyv");
        let latest = dir.path().join("latest.rkyv");
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: Chain::Base.chain_id().0,
            block_number: 700,
            block_hash: B256::repeat_byte(7).into(),
            parent_hash: B256::repeat_byte(6).into(),
            state_root: B256::repeat_byte(8).into(),
            timestamp: 1000,
        };
        let snapshot = PoolSnapshot::new(header, Vec::new(), csr, bitmaps);
        let bytes = snapshot.to_rkyv_bytes().unwrap();

        // A crash between the renames leaves a private link to the versioned
        // inode. Matching bytes and inode do not give the next writer ownership.
        fs::write(&versioned, bytes.as_slice()).unwrap();
        let old_inode = versioned.metadata().unwrap().ino();
        let mut leftover = dir.path().join("leftover");
        fs::hard_link(&versioned, &leftover).unwrap();

        for _ in 0..3 {
            let (mut stage, file) =
                StagedSnapshot::create(&versioned, &latest, std::sync::Weak::new()).unwrap();
            let fresh_inode = file.metadata().unwrap().ino();
            StagedSnapshot::write_and_sync(file, &snapshot).unwrap();
            // Model PID reuse without resetting the process-wide sequence.
            fs::rename(&leftover, &stage.tmp_latest).unwrap();
            leftover.clone_from(&stage.tmp_latest);
            stage.publish(&versioned, &latest, &snapshot).unwrap();
            drop(stage);

            let old = leftover.metadata().unwrap();
            assert_eq!(old.ino(), old_inode);
            assert_eq!(old.nlink(), 1);
            assert_eq!(fs::read(&leftover).unwrap(), bytes.as_slice());
            assert_eq!(versioned.metadata().unwrap().ino(), fresh_inode);
            let current = latest.metadata().unwrap();
            assert_eq!(current.ino(), fresh_inode);
            assert_eq!(current.nlink(), 2);
            assert_eq!(fs::read(&latest).unwrap(), bytes.as_slice());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
        }
    }

    #[test]
    fn staged_checkpoint_skips_leftover_files_after_pid_reuse() {
        use super::{AtomicU64, Ordering, StagedSnapshot};

        let dir = tempfile::TempDir::new().unwrap();
        let occupied = |seq| dir.path().join(format!(".snapshot.rkyv.tmp.1.{seq}"));
        let sequence = AtomicU64::new(0);
        let create =
            || StagedSnapshot::create_private_file(dir.path(), "snapshot.rkyv", 1, &sequence);
        for seq in 0..32 {
            std::fs::write(occupied(seq), b"foreign").unwrap();
        }
        let (file, path, seq) = create().unwrap();
        assert_eq!(seq, StagedSnapshot::retry_sequence(2));
        assert_eq!(path, occupied(seq));
        drop(file);
        std::fs::remove_file(path).unwrap();

        // Bound attempts even if every candidate is occupied.
        sequence.store(0, Ordering::Relaxed);
        for seq in (2..16).map(StagedSnapshot::retry_sequence) {
            std::fs::write(occupied(seq), b"foreign").unwrap();
        }
        assert_eq!(
            create().unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(sequence.load(Ordering::Relaxed), 16);
        for seq in (0..32).chain((2..16).map(StagedSnapshot::retry_sequence)) {
            assert_eq!(std::fs::read(occupied(seq)).unwrap(), b"foreign");
        }
    }

    #[test]
    fn snapshot_replacement_preserves_readers_and_releases_the_previous_value() {
        use hpm_pool_state::{PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader};
        use std::sync::Arc;

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: chain.chain_id().0,
            block_number: 700,
            block_hash: B256::repeat_byte(7).into(),
            parent_hash: B256::repeat_byte(6).into(),
            state_root: B256::repeat_byte(8).into(),
            timestamp: 1000,
        };
        let snapshot = PoolSnapshot::new(header, Vec::new(), csr, bitmaps);
        let (reader, _) = store.publish_snapshot(chain, snapshot).unwrap();
        let first = Arc::downgrade(&reader);
        let mut updated = reader.as_ref().clone();
        updated.header.timestamp = 1001;
        let current = store.set_active_snapshot_in_memory(chain, updated).unwrap();
        assert!(Arc::ptr_eq(
            &current,
            &store.active_snapshot(chain).unwrap()
        ));
        assert_eq!(reader.header.timestamp, 1000);
        drop(reader);
        assert!(first.upgrade().is_none());

        let second = Arc::downgrade(&current);
        let mut next = current.as_ref().clone();
        next.header.timestamp = 1002;
        drop(current);
        let (published, _) = store.publish_snapshot(chain, next).unwrap();
        assert!(second.upgrade().is_none());
        assert!(Arc::ptr_eq(
            &published,
            &store.active_snapshot(chain).unwrap()
        ));
        drop(store);
        let reopened = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened.active_snapshot(chain).unwrap().header.timestamp,
            1002
        );
    }

    #[test]
    fn staged_checkpoint_cannot_reactivate_a_reset_chain() {
        use hpm_pool_state::{PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader};

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: chain.chain_id().0,
            block_number: 700,
            block_hash: B256::repeat_byte(7).into(),
            parent_hash: B256::repeat_byte(6).into(),
            state_root: B256::repeat_byte(8).into(),
            timestamp: 1000,
        };
        let snapshot = PoolSnapshot::new(header, Vec::new(), csr, bitmaps);
        let (active, _) = store.publish_snapshot(chain, snapshot).unwrap();
        let (versioned, latest, mut staged) = store.prepare_snapshot_write(chain, &active).unwrap();
        let tmp = staged.tmp_versioned.clone();
        store.reset_chain_state_for_rehydrate(chain).unwrap();
        assert!(store.active_snapshot(chain).is_none());
        assert!(!latest.exists());
        let result = {
            let lock = store.chain_publish_lock(chain);
            let _guard = lock.lock();
            store.replace_snapshot_files(chain, &active, &versioned, &latest, &mut staged)
        };
        assert!(
            tmp.exists(),
            "the stage still owns its private archive after reset"
        );
        drop(staged);
        drop(store);
        let reopened = IndexerStore::open(dir.path()).unwrap();
        assert!(reopened.active_snapshot(chain).is_none());
        assert!(result.is_err());
        assert!(!tmp.exists());
        assert!(!versioned.exists());
        assert!(!latest.exists());
    }

    #[test]
    fn write_snapshot_files_shares_inode_via_hard_link_and_survives_unlink() {
        use hpm_pool_state::{
            PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader, TokenMeta,
        };

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;

        let make_snap = |block_number: u64, hash_byte: u8| {
            let csr = PoolGraphCsr::build(1, &[], Vec::new()).unwrap();
            let bitmaps = PoolBitmaps::from_csr(&csr);
            let tokens = vec![TokenMeta {
                address: super::AddressBytes::from(Address::repeat_byte(0x01)),
                decimals: 18,
                flags: super::TokenFlags::NONE,
                custody_kind: super::CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            }];
            PoolSnapshot::new(
                PoolSnapshotHeader {
                    chain_id: chain.chain_id().0,
                    block_number,
                    block_hash: super::B256Bytes::from(B256::repeat_byte(hash_byte)),
                    parent_hash: super::B256Bytes::from(B256::repeat_byte(
                        hash_byte.saturating_sub(1),
                    )),
                    state_root: super::B256Bytes::from(B256::repeat_byte(0xAA)),
                    timestamp: 1_780_000_000u64.saturating_add(block_number),
                },
                tokens,
                csr,
                bitmaps,
            )
        };

        let snap100 = make_snap(100, 0x10);
        let versioned100 = store.write_snapshot_files(chain, &snap100).unwrap();
        let latest_path = store
            .snapshot_dir()
            .join(format!("latest-chain-{}.rkyv", chain.chain_id().0));

        assert!(versioned100.is_file());
        assert!(latest_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let v_meta = std::fs::metadata(&versioned100).unwrap();
            let l_meta = std::fs::metadata(&latest_path).unwrap();
            assert_eq!(v_meta.dev(), l_meta.dev());
            assert_eq!(v_meta.ino(), l_meta.ino());
            assert_eq!(v_meta.nlink(), 2);
        }

        // Ensure zero lingering `.link.` temp files exist in `snapshot_dir`.
        for entry in std::fs::read_dir(store.snapshot_dir()).unwrap() {
            let name = entry.unwrap().file_name();
            let name_str = name.to_string_lossy();
            assert!(
                !name_str.contains(".link."),
                "leftover temp hard-link file: {name_str}"
            );
        }

        // Unlinking the versioned file must leave `latest` completely readable.
        std::fs::remove_file(&versioned100).unwrap();
        let loaded = IndexerStore::load_snapshot_file(&latest_path).unwrap();
        assert_eq!(loaded.header.block_number, 100);
        assert_eq!(loaded.header.block_hash.to_b256(), B256::repeat_byte(0x10));

        // Publishing block 101 atomically updates `latest` to block 101's fresh inode.
        let snap101 = make_snap(101, 0x11);
        let versioned101 = store.write_snapshot_files(chain, &snap101).unwrap();
        let loaded101 = IndexerStore::load_snapshot_file(&latest_path).unwrap();
        assert_eq!(loaded101.header.block_number, 101);
        assert_eq!(
            loaded101.header.block_hash.to_b256(),
            B256::repeat_byte(0x11)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let v_meta = std::fs::metadata(&versioned101).unwrap();
            let l_meta = std::fs::metadata(&latest_path).unwrap();
            assert_eq!(v_meta.ino(), l_meta.ino());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "multi-round concurrent same-block stress test verifying memory, latest, versioned, and inode parity"
    )]
    fn concurrent_same_chain_same_block_publish_keeps_memory_and_disk_identical() {
        use hpm_pool_state::{
            PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader, TokenMeta,
        };
        use std::sync::{Arc, Barrier};

        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(IndexerStore::open(dir.path()).unwrap());
        let chain = Chain::Base;
        let block_number = 555u64;
        let shared_hash = B256::repeat_byte(0x77);
        let latest_path = store
            .snapshot_dir()
            .join(format!("latest-chain-{}.rkyv", chain.chain_id().0));

        let make_variant = |variant_tag: u64| {
            let csr = PoolGraphCsr::build(1, &[], Vec::new()).unwrap();
            let bitmaps = PoolBitmaps::from_csr(&csr);
            let tokens = vec![TokenMeta {
                address: super::AddressBytes::from(Address::repeat_byte(0x01)),
                decimals: 18,
                flags: super::TokenFlags::NONE,
                custody_kind: super::CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000u128
                    .saturating_add(u128::from(variant_tag)),
            }];
            PoolSnapshot::new(
                PoolSnapshotHeader {
                    chain_id: chain.chain_id().0,
                    block_number,
                    block_hash: super::B256Bytes::from(shared_hash),
                    parent_hash: super::B256Bytes::from(B256::repeat_byte(0x76)),
                    state_root: super::B256Bytes::from(B256::repeat_byte(0xAA)),
                    timestamp: 1_780_000_000u64.saturating_add(variant_tag),
                },
                tokens,
                csr,
                bitmaps,
            )
        };

        // Run repeated concurrent publication rounds targeting the EXACT same `(chain, block_hash)`
        // with distinct snapshot payloads so any inode race or lockless ordering mismatch between
        // `versioned_path`, `latest_path`, and `active_snapshots` is caught deterministically.
        for round in 0u64..16u64 {
            let threads = 4usize;
            let barrier = Arc::new(Barrier::new(threads));
            let mut handles = Vec::with_capacity(threads);
            let mut versioned_path_opt = None;
            for tid in 0..threads {
                let store_c = Arc::clone(&store);
                let barrier_c = Arc::clone(&barrier);
                let variant = round
                    .saturating_mul(100)
                    .saturating_add(u64::try_from(tid).unwrap_or(0))
                    .saturating_add(1);
                let snap = make_variant(variant);
                handles.push(std::thread::spawn(move || {
                    let _ = barrier_c.wait();
                    store_c.publish_snapshot(chain, snap).unwrap().1
                }));
            }
            for h in handles {
                versioned_path_opt = Some(h.join().unwrap());
            }
            let versioned_path = versioned_path_opt.unwrap();

            let in_mem = store
                .active_snapshot(chain)
                .expect("active snapshot published");
            let on_disk_latest = IndexerStore::load_snapshot_file(&latest_path).unwrap();
            let on_disk_versioned = IndexerStore::load_snapshot_file(&versioned_path).unwrap();

            assert_eq!(
                in_mem.header.timestamp, on_disk_latest.header.timestamp,
                "round {round}: in-memory active_snapshot must match on-disk latest"
            );
            assert_eq!(
                in_mem.tokens.first().map(|t| t.base_price_hint_e18),
                on_disk_latest.tokens.first().map(|t| t.base_price_hint_e18),
                "round {round}: in-memory token payload must match on-disk latest"
            );
            assert_eq!(
                on_disk_versioned.header.timestamp, on_disk_latest.header.timestamp,
                "round {round}: versioned file and latest file must match"
            );
            assert_eq!(
                on_disk_versioned
                    .tokens
                    .first()
                    .map(|t| t.base_price_hint_e18),
                on_disk_latest.tokens.first().map(|t| t.base_price_hint_e18),
                "round {round}: versioned file and latest file payload must match"
            );

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let v_meta = std::fs::metadata(&versioned_path).unwrap();
                let l_meta = std::fs::metadata(&latest_path).unwrap();
                assert_eq!(
                    v_meta.ino(),
                    l_meta.ino(),
                    "round {round}: versioned and latest must publish the exact same writer inode"
                );
            }

            // Verify no leftover `.tmp.` or `.link.` temp files remain.
            for entry in std::fs::read_dir(store.snapshot_dir()).unwrap() {
                let name = entry.unwrap().file_name();
                let name_str = name.to_string_lossy();
                assert!(
                    !name_str.contains(".tmp.") && !name_str.contains(".link."),
                    "round {round}: leftover temp file: {name_str}"
                );
            }
        }
    }

    fn make_creation(
        block_number: u64,
        log_index: u64,
        factory: Address,
    ) -> super::PersistedFactoryCreation {
        super::PersistedFactoryCreation {
            block_number,
            log_index,
            block_hash: super::B256Bytes::from(B256::repeat_byte(0x55)),
            factory: super::AddressBytes::from(factory),
            pool_kind: super::PoolKindTag::UniV2,
            pool_address: super::AddressBytes::from(Address::repeat_byte(0xCC)),
            pool_id: None,
            tokens: vec![
                super::AddressBytes::from(Address::repeat_byte(0x01)),
                super::AddressBytes::from(Address::repeat_byte(0x02)),
            ],
            fee_param: Some(3_000),
            tick_spacing: None,
            hooks: None,
        }
    }

    #[test]
    fn advance_factory_watermarks_batch_and_range_creations_after_block() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;
        let f1 = Address::repeat_byte(0xA1);
        let f2 = Address::repeat_byte(0xA2);
        let f3 = Address::repeat_byte(0xA3);

        // Empty batch is a clean no-op.
        store.advance_factory_watermarks_batch(chain, &[]).unwrap();
        assert_eq!(store.get_factory_watermark(chain, f1).unwrap(), None);

        store
            .advance_factory_watermarks_batch(chain, &[(f1, 100), (f2, 105), (f3, 110)])
            .unwrap();
        assert_eq!(store.get_factory_watermark(chain, f1).unwrap(), Some(100));
        assert_eq!(store.get_factory_watermark(chain, f2).unwrap(), Some(105));
        assert_eq!(store.get_factory_watermark(chain, f3).unwrap(), Some(110));

        store
            .record_factory_creations(
                chain,
                &[
                    make_creation(99, 0, f1),
                    make_creation(100, 1, f1),
                    make_creation(101, 2, f2),
                    make_creation(110, 3, f3),
                ],
            )
            .unwrap();

        let after_100 = store
            .load_factory_creations_after_block(chain, 100)
            .unwrap();
        let blocks: Vec<u64> = after_100.iter().map(|c| c.block_number).collect();
        assert_eq!(blocks, vec![101, 110]);

        let after_max = store
            .load_factory_creations_after_block(chain, u64::MAX)
            .unwrap();
        assert_eq!(after_max.len(), 0);

        let scan = store.load_factory_watermark_scan(chain, &[f2, f3]).unwrap();
        assert_eq!(scan.watermarks.get(&f2), Some(&105));
        assert_eq!(scan.watermarks.get(&f3), Some(&110));
        assert_eq!(scan.scanned_rows, 1);
        assert!(
            scan.creations.is_empty(),
            "the event at f3's floor is covered"
        );

        // Duplicate watches, a missing floor, and an unwatched factory in the scanned range.
        let missing = Address::repeat_byte(0xA4);
        let watches = [f1, f2, missing, f1];
        let newer = [make_creation(110, 4, f2), make_creation(110, 5, missing)];
        store.record_factory_creations(chain, &newer).unwrap();
        let scan = store.load_factory_watermark_scan(chain, &watches).unwrap();
        assert_eq!(scan.watermarks.get(&missing), Some(&0));
        assert_eq!(scan.scanned_rows, 6);
        assert_eq!(scan.creations, newer);

        store
            .invalidate_history_caches_from_block(chain, 110)
            .unwrap();
        let rewound = store.load_factory_watermark_scan(chain, &watches).unwrap();
        assert_eq!(rewound.scanned_rows, 3);
        assert!(rewound.creations.is_empty(), "reorg removed both new logs");
        assert_eq!(scan.creations, newer, "prior batches own their events");
    }

    #[test]
    fn watermark_scan_uses_archived_heights_and_validates_filtered_rows_in_order() {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let ahead = Address::repeat_byte(1);
        let behind = Address::repeat_byte(2);
        store.set_factory_watermark(chain, ahead, 10).unwrap();
        let insert = |height, bytes: &[u8]| {
            let tx = store.meta_db.begin_write().unwrap();
            tx.open_table(super::FACTORY_CREATION_EVENTS_TABLE)
                .unwrap()
                .insert((chain.chain_id().0, height, 0), bytes)
                .unwrap();
            tx.commit().unwrap();
        };
        let pending = make_creation(11, 0, ahead);
        let covered = make_creation(10, 0, ahead);
        let encoded = rkyv::to_bytes::<super::RkyvError>(&covered).unwrap();
        // The range uses the key, but the original pending check used the decoded value.
        insert(9, &rkyv::to_bytes::<super::RkyvError>(&pending).unwrap());
        insert(12, &encoded);
        let scan = store
            .load_factory_watermark_scan(chain, &[ahead, behind])
            .unwrap();
        assert_eq!(scan.scanned_rows, 2);
        assert_eq!(scan.creations, [pending]);
        assert_eq!(
            store.load_factory_creations_after_block(chain, 10).unwrap(),
            [covered]
        );

        // Truncate the token array of the covered row, leaving its archived root in place.
        insert(12, encoded.get(16..).unwrap());
        let first_error = store.load_factory_creations(chain).unwrap_err();
        assert!(matches!(first_error, super::IndexerError::Archive(_)));
        insert(13, &[]);
        for factories in [&[ahead, behind][..], &[behind][..]] {
            let error = store
                .load_factory_watermark_scan(chain, factories)
                .unwrap_err();
            assert_eq!(error.to_string(), first_error.to_string());
        }
        store.set_factory_watermark(chain, ahead, u64::MAX).unwrap();
        for factories in [&[ahead][..], &[]] {
            let empty = store.load_factory_watermark_scan(chain, factories).unwrap();
            assert_eq!(empty.scanned_rows, 0);
        }
    }

    #[test]
    fn refresh_meta_preserves_last_view_for_shared_univ4_managers() {
        use super::{PoolRefreshMeta, PoolSeed};
        use hpm_pool_state::{HookPolicy, UniV4PoolKey};

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let manager = Address::repeat_byte(0x41);
        let same_view_manager = Address::repeat_byte(0x42);
        let updated_manager = Address::repeat_byte(0x43);
        let view_a = Address::repeat_byte(0x51);
        let view_b = Address::repeat_byte(0x52);
        let pool = |token, pool_manager, state_view| PoolSeed::UniV4 {
            pool_manager,
            state_view,
            pool_key: UniV4PoolKey {
                currency0: Address::repeat_byte(1).into(),
                currency1: Address::repeat_byte(token).into(),
                fee: 500,
                tick_spacing: 10,
                hooks: Address::ZERO.into(),
            },
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 1,
            expected_codehash: None,
        };
        let seeds = [
            pool(2, manager, view_a),
            pool(3, manager, view_a),
            pool(4, manager, view_b),
            pool(5, manager, view_a),
            pool(6, same_view_manager, view_a),
            pool(7, updated_manager, view_a),
            pool(8, updated_manager, view_b),
            pool(9, manager, view_a),
        ];
        let view = PoolRefreshMeta::UniV4StateView;
        assert_eq!(
            super::refresh_meta_from_seeds(&seeds).collect::<Vec<_>>(),
            [
                (manager, view(view_a)),
                (manager, view(view_b)),
                (manager, view(view_a)),
                (same_view_manager, view(view_a)),
                (updated_manager, view(view_a)),
                (updated_manager, view(view_b)),
                (manager, view(view_a)),
            ]
        );
        store
            .register_refresh_metadata_from_seeds(Chain::Base, &seeds)
            .unwrap();

        let meta = store.load_all_refresh_meta(Chain::Base).unwrap();
        let expected: super::HashMap<_, _> = super::refresh_meta_from_seeds(&seeds).collect();
        assert_eq!(meta, expected);
        assert_eq!(
            meta.get(&manager),
            Some(&PoolRefreshMeta::UniV4StateView(view_a))
        );
        assert_eq!(
            meta.get(&updated_manager),
            Some(&PoolRefreshMeta::UniV4StateView(view_b))
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies all 4 PoolRefreshMeta variants and chain isolation in one fixture"
    )]
    fn load_all_refresh_meta_returns_all_bindings_in_one_read() {
        use crate::hydration::{BalancerVaultBinding, PoolSeed};
        use hpm_pool_state::{HookPolicy, UniV4PoolKey};

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();

        let bal_v2_pool = Address::repeat_byte(0x11);
        let bal_v2_vault = Address::repeat_byte(0x12);
        let bal_v2_pid = B256::repeat_byte(0x13);
        let bal_v3_pool = Address::repeat_byte(0x21);
        let bal_v3_vault = Address::repeat_byte(0x22);
        let pendle_mkt = Address::repeat_byte(0x31);
        let pendle_rtr = Address::repeat_byte(0x32);
        let v4_mgr = Address::repeat_byte(0x41);
        let v4_view = Address::repeat_byte(0x42);
        let other_chain_pool = Address::repeat_byte(0x99);

        let seeds = vec![
            PoolSeed::Balancer {
                address: bal_v2_pool,
                vault_binding: BalancerVaultBinding::V2 {
                    vault: bal_v2_vault,
                    pool_id: bal_v2_pid,
                },
                tokens: vec![Address::repeat_byte(0x01), Address::repeat_byte(0x02)],
                expected_codehash: None,
            },
            PoolSeed::Balancer {
                address: bal_v3_pool,
                vault_binding: BalancerVaultBinding::V3 {
                    vault: bal_v3_vault,
                },
                tokens: vec![Address::repeat_byte(0x01), Address::repeat_byte(0x02)],
                expected_codehash: None,
            },
            PoolSeed::Pendle {
                market: pendle_mkt,
                sy: Address::repeat_byte(0x03),
                pt: Address::repeat_byte(0x04),
                router: pendle_rtr,
                initial_anchor: 1_000_000_000_000_000_000,
                expected_codehash: None,
            },
            PoolSeed::UniV4 {
                state_view: v4_view,
                pool_manager: v4_mgr,
                pool_key: UniV4PoolKey {
                    currency0: super::AddressBytes::from(Address::repeat_byte(0x01)),
                    currency1: super::AddressBytes::from(Address::repeat_byte(0x02)),
                    fee: 500,
                    tick_spacing: 10,
                    hooks: super::AddressBytes::from(Address::ZERO),
                },
                hook_policy: HookPolicy::Hookless,
                tick_window_words: 1,
                expected_codehash: None,
            },
        ];
        store
            .register_refresh_metadata_from_seeds(Chain::Base, &seeds)
            .unwrap();
        store
            .register_refresh_metadata_from_seeds(
                Chain::ArbitrumOne,
                &[PoolSeed::Balancer {
                    address: other_chain_pool,
                    vault_binding: BalancerVaultBinding::V3 {
                        vault: bal_v3_vault,
                    },
                    tokens: vec![Address::repeat_byte(0x01), Address::repeat_byte(0x02)],
                    expected_codehash: None,
                }],
            )
            .unwrap();

        let meta = store.load_all_refresh_meta(Chain::Base).unwrap();
        assert_eq!(meta.len(), 4);
        assert_eq!(
            meta.get(&bal_v2_pool)
                .copied()
                .and_then(super::PoolRefreshMeta::balancer_vault_binding),
            Some(BalancerVaultBinding::V2 {
                vault: bal_v2_vault,
                pool_id: bal_v2_pid,
            })
        );
        assert_eq!(
            meta.get(&bal_v3_pool)
                .copied()
                .and_then(super::PoolRefreshMeta::balancer_vault_binding),
            Some(BalancerVaultBinding::V3 {
                vault: bal_v3_vault,
            })
        );
        assert_eq!(
            meta.get(&pendle_mkt)
                .copied()
                .and_then(super::PoolRefreshMeta::pendle_router),
            Some(pendle_rtr)
        );
        assert_eq!(
            meta.get(&v4_mgr)
                .copied()
                .and_then(super::PoolRefreshMeta::univ4_state_view),
            Some(v4_view)
        );
        assert!(!meta.contains_key(&other_chain_pool));
    }

    fn sample_venue_meta(i: u8) -> super::PoolVenueMeta {
        use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
        use hpm_pool_state::{AddressBytes, PoolVenueMeta};

        PoolVenueMeta {
            protocol_id: ProtocolId::UniswapV2,
            version: ProtocolVersion::V2,
            wire_abi: SwapWireAbi::UniV2,
            venue_anchor: AddressBytes::from(Address::repeat_byte(i)),
            base_gas_units: 95_000 + u32::from(i),
            per_step_gas_units: 0,
            singleton_group: 0,
        }
    }

    #[test]
    fn route_venue_meta_pins_one_snapshot_and_revalidates_after_writes() {
        use super::{RouteSeedScan, SyncMutex};
        use std::collections::BTreeMap;

        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let addr = Address::repeat_byte;
        let meta = sample_venue_meta;
        let rows = (0..128).map(|i| (addr(i), meta(i))).collect();
        store.upsert_discovered_venue_meta(chain, &rows).unwrap();

        let scan = SyncMutex::new(RouteSeedScan::new(std::iter::empty()));
        let checked_rows = || scan.lock().venues_checked.as_ref().map(|entry| entry.2);
        let requests = [Some(addr(1)), None, Some(addr(128)), Some(addr(1))];
        let read = || store.load_route_venue_meta(chain, requests.into_iter(), Some(&scan));
        let expected = [Some(meta(1)), None, None, Some(meta(1))];
        assert_eq!(read().unwrap(), expected);
        assert_eq!(checked_rows(), Some(rows.len()));
        assert_eq!(read().unwrap(), expected);

        // Commit between two point reads of the same address. The lookup must
        // finish on the old snapshot, and the next lookup must validate the new one.
        let updates = BTreeMap::from([(addr(1), meta(2)), (addr(128), meta(3))]);
        let overlapping = requests.into_iter().enumerate().map(|(i, address)| {
            if i == 1 {
                assert!(
                    store.venue_generation.try_lock().is_some(),
                    "the writer must be able to commit while a point read is in progress"
                );
                std::thread::scope(|scope| {
                    scope.spawn(|| store.upsert_discovered_venue_meta(chain, &updates).unwrap());
                });
            }
            address
        });
        assert_eq!(
            store
                .load_route_venue_meta(chain, overlapping, Some(&scan))
                .unwrap(),
            expected
        );
        assert_eq!(
            read().unwrap(),
            [Some(meta(2)), None, Some(meta(3)), Some(meta(2))]
        );
        assert_eq!(checked_rows(), Some(rows.len() + 1));

        for clear in [
            IndexerStore::reset_chain_state_for_rehydrate,
            IndexerStore::purge_orphaned_discovery_metadata,
            IndexerStore::purge_v4_discovery_seeds,
        ] {
            clear(&store, chain).unwrap();
            assert_eq!(read().unwrap(), [None; 4]);
            assert_eq!(checked_rows(), Some(0));
            store.upsert_discovered_venue_meta(chain, &rows).unwrap();
            assert_eq!(read().unwrap(), expected);
        }
    }

    #[test]
    fn route_venue_meta_rejects_unrequested_corruption_across_chains_and_writes() {
        use super::{IndexerError, RouteSeedScan, SyncMutex};

        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let other = Chain::EthereumMainnet;
        let addr = Address::repeat_byte;
        let rows = (0..64).map(|i| (addr(i), sample_venue_meta(i))).collect();
        store.upsert_discovered_venue_meta(chain, &rows).unwrap();
        store
            .insert_raw_discovered_venue_meta_for_test(other, addr(63), &[1])
            .unwrap();

        let scan = SyncMutex::new(RouteSeedScan::new(std::iter::empty()));
        let read = |chain, request| {
            store.load_route_venue_meta(chain, std::iter::once(request), Some(&scan))
        };
        let request = Some(addr(0));
        assert_eq!(read(chain, request).unwrap(), [Some(sample_venue_meta(0))]);
        assert!(matches!(
            read(other, request),
            Err(IndexerError::Archive(_))
        ));
        assert_eq!(read(chain, request).unwrap(), [Some(sample_venue_meta(0))]);

        // Corrupt the last row after validation. A failed scan must never authorize a retry.
        store
            .insert_raw_discovered_venue_meta_for_test(chain, addr(63), &[1])
            .unwrap();
        for target in [request, None, request] {
            assert!(matches!(read(chain, target), Err(IndexerError::Archive(_))));
        }
        store.upsert_discovered_venue_meta(chain, &rows).unwrap();
        assert_eq!(read(chain, request).unwrap(), [Some(sample_venue_meta(0))]);
    }

    #[test]
    fn pair_venue_meta_preserves_seed_order_duplicates_misses_and_chain_bounds() {
        use std::collections::BTreeMap;

        let dir = tempfile::TempDir::new().unwrap();
        let chain = Chain::Base;
        let other = Chain::EthereumMainnet;
        let addr = Address::repeat_byte;
        let meta = sample_venue_meta;
        let rows = (0..=u8::MAX)
            .filter(|&i| i != 17)
            .map(|i| (addr(i), meta(i)))
            .collect::<BTreeMap<_, _>>();
        let store = IndexerStore::open(dir.path()).unwrap();
        store.upsert_discovered_venue_meta(chain, &rows).unwrap();
        store
            .upsert_discovered_venue_meta(other, &BTreeMap::from([(addr(0), meta(1))]))
            .unwrap();
        drop(store);

        let store = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(store.load_discovered_venue_meta(chain).unwrap(), rows);
        let requests = [
            Some(addr(255)),
            None,
            Some(addr(17)),
            Some(addr(0)),
            Some(addr(255)),
        ];
        assert_eq!(
            store
                .load_pair_venue_meta(chain, requests.into_iter())
                .unwrap(),
            [Some(meta(255)), None, None, Some(meta(0)), Some(meta(255))]
        );
        assert_eq!(
            store
                .load_pair_venue_meta(other, requests.into_iter())
                .unwrap(),
            [None, None, None, Some(meta(1)), None]
        );
        let dense = rows.keys().rev().copied().map(Some);
        assert_eq!(
            store.load_pair_venue_meta(chain, dense).unwrap(),
            rows.values().rev().copied().map(Some).collect::<Vec<_>>()
        );
    }

    #[test]
    fn pair_venue_meta_reports_the_first_bad_archive_even_outside_the_request() {
        use super::IndexerError;

        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let first = Address::repeat_byte(1);
        let second = Address::repeat_byte(2);
        // An invalid protocol discriminant precedes a truncated requested row.
        store
            .insert_raw_discovered_venue_meta_for_test(chain, first, &[0xFF; 32])
            .unwrap();
        let expected = store.load_discovered_venue_meta(chain).unwrap_err();
        assert!(matches!(expected, IndexerError::Archive(_)));
        store
            .insert_raw_discovered_venue_meta_for_test(chain, second, &[0xDE, 0xAD])
            .unwrap();
        for request in [Some(Address::ZERO), Some(first), Some(second), None] {
            let error = store
                .load_pair_venue_meta(chain, std::iter::once(request))
                .unwrap_err();
            assert_eq!(error.to_string(), expected.to_string());
        }
        assert_eq!(
            store
                .load_pair_venue_meta(Chain::EthereumMainnet, std::iter::once(Some(first)))
                .unwrap(),
            [None]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies empty no-op, linkage failure atomicity, valid 3-block batch, and reopen persistence"
    )]
    fn batch_journal_and_sync_meta_commit_atomicity_and_linkage_rejection() {
        use super::{B256Bytes, IndexerError, ReversibleAuxiliaryDelta};
        use hpm_pool_state::{BlockHeaderRecord, PoolStateError, ReversibleBlockDelta};

        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let chain = Chain::Base;

        // Empty batch calls are clean no-ops.
        store.append_block_deltas_batch_atomic(chain, &[]).unwrap();
        store.commit_sync_meta_batch(chain, &[], &[]).unwrap();
        assert!(store.journal().latest_block(chain).unwrap().is_none());

        let make_entry = |num: u64, parent: B256| {
            let hash = B256::with_last_byte(u8::try_from(num % 250).unwrap_or(1));
            let hdr = BlockHeaderRecord {
                block_number: num,
                block_hash: B256Bytes::from(hash),
                parent_hash: B256Bytes::from(parent),
                state_root: B256Bytes::from(B256::repeat_byte(0x22)),
                timestamp: 1_750_000_000 + num * 2,
                base_fee_per_gas: 1_000_000_000,
            };
            let delta = ReversibleBlockDelta {
                block_number: num,
                block_hash: hdr.block_hash,
                parent_hash: hdr.parent_hash,
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            let aux = ReversibleAuxiliaryDelta {
                block_number: num,
                block_hash: hdr.block_hash,
                aero_v2_deltas: Vec::new(),
                erc4626_deltas: Vec::new(),
                clmm_tick_net_deltas: Vec::new(),
                curve_ng_deltas: Vec::new(),
                balancer_deltas: Vec::new(),
                pendle_deltas: Vec::new(),
                extended_pool_deltas: Vec::new(),
                structural_swap: None,
            };
            (hdr, delta, aux, hash)
        };

        let p0 = B256::repeat_byte(0xAA);
        let (h1, d1, a1, hash1) = make_entry(101, p0);
        let (h2, d2, a2, hash2) = make_entry(102, hash1);
        let (h3_bad, d3_bad, a3_bad, _) = make_entry(103, B256::repeat_byte(0xFF));

        // Broken inter-batch parent linkage fails closed atomically with ZERO rows written.
        let err = store
            .append_block_deltas_batch_atomic(
                chain,
                &[
                    (h1, d1.clone(), a1.clone()),
                    (h2, d2.clone(), a2.clone()),
                    (h3_bad, d3_bad, a3_bad),
                ],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            IndexerError::PoolState(PoolStateError::ParentHashMismatch {
                block_number: 103,
                ..
            })
        ));
        assert!(store.journal().latest_block(chain).unwrap().is_none());

        // Valid contiguous 3-block batch commits atomically in one transaction.
        let (h3, d3, a3, hash3) = make_entry(103, hash2);
        store
            .append_block_deltas_batch_atomic(chain, &[(h1, d1, a1), (h2, d2, a2), (h3, d3, a3)])
            .unwrap();
        assert_eq!(
            store
                .journal()
                .latest_block(chain)
                .unwrap()
                .unwrap()
                .block_number,
            103
        );
        for bn in 101..=103 {
            let raw = store.journal().aux_delta_bytes(chain, bn).unwrap().unwrap();
            let decoded = IndexerStore::decode_auxiliary_delta_bytes(&raw).unwrap();
            assert_eq!(decoded.block_number, bn);
        }

        // Single-transaction meta batch persists both watermarks and block headers across reopen.
        let factory = Address::repeat_byte(0xF1);
        let snap_hdrs = vec![
            SnapshotHeader {
                chain,
                block_number: 102,
                block_hash: hash2,
                parent_hash: hash1,
                state_root: B256::repeat_byte(0x22),
                timestamp: 1_750_000_204,
                base_fee_per_gas: 1_000_000_000,
                excess_blob_gas: None,
                prevrandao: None,
            },
            SnapshotHeader {
                chain,
                block_number: 103,
                block_hash: hash3,
                parent_hash: hash2,
                state_root: B256::repeat_byte(0x22),
                timestamp: 1_750_000_206,
                base_fee_per_gas: 1_000_000_000,
                excess_blob_gas: None,
                prevrandao: None,
            },
        ];
        store
            .commit_sync_meta_batch(chain, &[(factory, 103)], &snap_hdrs)
            .unwrap();
        assert_eq!(
            store.get_factory_watermark(chain, factory).unwrap(),
            Some(103)
        );
        assert_eq!(
            store
                .get_cached_block_header(chain, 102)
                .unwrap()
                .unwrap()
                .block_hash,
            hash2
        );
        assert_eq!(
            store
                .get_cached_block_header(chain, 103)
                .unwrap()
                .unwrap()
                .block_hash,
            hash3
        );
        // Write a fresh store without orphan journal blocks to verify reopen persistence of
        // `commit_sync_meta_batch` across database reopen.
        let dir2 = tempfile::TempDir::new().unwrap();
        {
            let s2 = IndexerStore::open(dir2.path()).unwrap();
            s2.commit_sync_meta_batch(chain, &[(factory, 103)], &snap_hdrs)
                .unwrap();
        }
        let reopened = IndexerStore::open(dir2.path()).unwrap();
        assert_eq!(
            reopened.get_factory_watermark(chain, factory).unwrap(),
            Some(103)
        );
        assert_eq!(
            reopened
                .get_cached_block_header(chain, 102)
                .unwrap()
                .unwrap()
                .block_hash,
            hash2
        );
        assert_eq!(
            reopened
                .get_cached_block_header(chain, 103)
                .unwrap()
                .unwrap()
                .block_hash,
            hash3
        );
        // Verify secondary timestamp index & reverse factory watermark index stay in sync.
        let bracket = reopened
            .cached_timestamp_bracket(chain, 1_750_000_205, 100, 110)
            .unwrap();
        assert_eq!(bracket.lower.unwrap().block_number, 102);
        assert_eq!(bracket.upper.unwrap().block_number, 103);
        reopened
            .invalidate_history_caches_from_block(chain, 103)
            .unwrap();
        assert_eq!(
            reopened.get_factory_watermark(chain, factory).unwrap(),
            Some(102)
        );
        assert!(
            reopened
                .get_cached_block_header(chain, 103)
                .unwrap()
                .is_none()
        );
        assert!(
            reopened
                .get_cached_block_header(chain, 102)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn secondary_ts_index_brackets_subranges_duplicates_overwrites_and_fallback() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let hdr = |chain: Chain, block_number: u64, timestamp: u64| SnapshotHeader {
            chain,
            block_number,
            block_hash: B256::repeat_byte(u8::try_from(block_number % 250).unwrap_or(1)),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp,
            base_fee_per_gas: 1_000,
            excess_blob_gas: None,
            prevrandao: None,
        };

        // Monotonic with consecutive duplicate L2-style timestamps on Base + separate chain noise.
        store
            .cache_block_headers_batch(&[
                hdr(Chain::Base, 10, 100),
                hdr(Chain::Base, 11, 100),
                hdr(Chain::Base, 12, 100),
                hdr(Chain::Base, 13, 200),
                hdr(Chain::Base, 14, 200),
                hdr(Chain::Base, 15, 300),
                hdr(Chain::ArbitrumOne, 10, 150),
                hdr(Chain::ArbitrumOne, 11, 250),
            ])
            .unwrap();

        // Empty inverted range
        let empty = store
            .cached_timestamp_bracket(Chain::Base, 150, 20, 10)
            .unwrap();
        assert!(empty.lower.is_none() && empty.upper.is_none());

        // Exact duplicate timestamp hit returns highest matching block as lower, next higher ts as upper.
        let b1 = store
            .cached_timestamp_bracket(Chain::Base, 100, 10, 15)
            .unwrap();
        assert_eq!(b1.lower.unwrap().block_number, 12);
        assert_eq!(b1.upper.unwrap().block_number, 13);

        // Subrange clamping when global lower (12) > high_block (11).
        let b2 = store
            .cached_timestamp_bracket(Chain::Base, 100, 10, 11)
            .unwrap();
        assert_eq!(b2.lower.unwrap().block_number, 11);
        assert!(b2.upper.is_none());

        // Subrange clamping when global upper (13) < low_block (14).
        let b3 = store
            .cached_timestamp_bracket(Chain::Base, 150, 14, 15)
            .unwrap();
        assert!(b3.lower.is_none());
        assert_eq!(b3.upper.unwrap().block_number, 14);

        // Target at u64::MAX must never overflow.
        let b_max = store
            .cached_timestamp_bracket(Chain::Base, u64::MAX, 10, 15)
            .unwrap();
        assert_eq!(b_max.lower.unwrap().block_number, 15);
        assert!(b_max.upper.is_none());

        // Multi-chain isolation.
        let b_arb = store
            .cached_timestamp_bracket(Chain::ArbitrumOne, 180, 1, 100)
            .unwrap();
        assert_eq!(b_arb.lower.unwrap().block_number, 10);
        assert_eq!(b_arb.upper.unwrap().block_number, 11);

        // Overwrite block 12's timestamp from 100 -> 150; old (Base, 100, 12) index entry must vanish.
        store
            .cache_block_header(&hdr(Chain::Base, 12, 150))
            .unwrap();
        let b_over = store
            .cached_timestamp_bracket(Chain::Base, 120, 10, 15)
            .unwrap();
        assert_eq!(b_over.lower.unwrap().block_number, 11);
        assert_eq!(b_over.upper.unwrap().block_number, 12);

        // Synthetic non-monotonic timestamp on Optimism falls back cleanly to exact linear scan.
        store
            .cache_block_headers_batch(&[
                hdr(Chain::Optimism, 1, 100),
                hdr(Chain::Optimism, 2, 300),
                hdr(Chain::Optimism, 3, 200),
            ])
            .unwrap();
        let b_nonmono = store
            .cached_timestamp_bracket(Chain::Optimism, 250, 1, 3)
            .unwrap();
        assert_eq!(b_nonmono.lower.unwrap().block_number, 1);
        assert_eq!(b_nonmono.upper.unwrap().block_number, 2);
    }

    #[test]
    fn ephemeral_batch_writes_flush_and_reopen_persist_cleanly() {
        let dir = tempfile::TempDir::new().unwrap();
        let chain = Chain::Base;
        let owner = Address::repeat_byte(0x44);
        let f1 = Address::repeat_byte(0x55);
        let f2 = Address::repeat_byte(0x66);

        let headers: Vec<SnapshotHeader> = (1u64..=20)
            .map(|b| SnapshotHeader {
                chain,
                block_number: b,
                block_hash: B256::repeat_byte(u8::try_from(b).unwrap_or(1)),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_700_000_000 + b * 12,
                base_fee_per_gas: 100,
                excess_blob_gas: None,
                prevrandao: None,
            })
            .collect();

        {
            let store = IndexerStore::open(dir.path()).unwrap();
            store.cache_block_headers_batch(&headers).unwrap();
            let payload = [0xEEu8; 32];
            let cps: Vec<(Address, u64, &[u8])> = (1u64..=10)
                .map(|b| (owner, b, payload.as_slice()))
                .collect();
            store
                .put_raw_historical_checkpoints_batch(chain, &cps)
                .unwrap();

            // Immediate read-your-own-writes visibility before explicit flush.
            assert_eq!(
                store
                    .get_cached_block_header(chain, 10)
                    .unwrap()
                    .unwrap()
                    .block_number,
                10
            );
            assert_eq!(
                store
                    .get_raw_historical_checkpoint(chain, owner, 5)
                    .unwrap()
                    .as_deref(),
                Some(payload.as_slice())
            );

            // Explicit flush + redundant no-op flush.
            store.flush_history_cache().unwrap();
            store.flush_history_cache().unwrap();

            // Additional non-durable write promoted automatically on clean Drop.
            let extra = SnapshotHeader {
                chain,
                block_number: 21,
                block_hash: B256::repeat_byte(21),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_700_000_000 + 21 * 12,
                base_fee_per_gas: 100,
                excess_blob_gas: None,
                prevrandao: None,
            };
            store.cache_block_header(&extra).unwrap();

            // Canonical batched factory watermarks + index cursors in one atomic Immediate txn.
            store
                .advance_factory_watermarks_and_cursors_batch(
                    chain,
                    21,
                    &[(f1, 20), (f2, 21)],
                    &[(f1, 100), (f2, 200)],
                )
                .unwrap();
        }

        let reopened = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened
                .get_cached_block_header(chain, 21)
                .unwrap()
                .unwrap()
                .block_number,
            21
        );
        assert_eq!(
            reopened
                .cached_timestamp_bracket(chain, 1_700_000_000 + 15 * 12 + 3, 1, 21)
                .unwrap()
                .lower
                .unwrap()
                .block_number,
            15
        );
        assert_eq!(reopened.get_factory_watermark(chain, f1).unwrap(), Some(20));
        assert_eq!(reopened.get_factory_watermark(chain, f2).unwrap(), Some(21));
        assert_eq!(
            reopened.get_factory_index_cursor(chain, f1).unwrap(),
            Some((21, 100))
        );
        assert_eq!(
            reopened.get_factory_index_cursor(chain, f2).unwrap(),
            Some((21, 200))
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies legacy v1 DB migration/backfill across all 9 index tables and full reorg invalidation"
    )]
    fn legacy_v1_db_without_secondary_indexes_backfills_and_invalidates_cleanly() {
        use redb::{ReadableDatabase as _, ReadableTableMetadata as _};

        let dir = tempfile::TempDir::new().unwrap();
        let chain = Chain::Base;
        let owner = Address::repeat_byte(0x71);
        let f1 = Address::repeat_byte(0x72);
        let f2 = Address::repeat_byte(0x73);
        let parent = Address::repeat_byte(0x74);
        let topic = B256::repeat_byte(0x75);

        let mk_hdr = |b: u64| SnapshotHeader {
            chain,
            block_number: b,
            block_hash: B256::repeat_byte(u8::try_from(b % 250).unwrap_or(1)),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_700_000_000 + b * 12,
            base_fee_per_gas: 100,
            excess_blob_gas: None,
            prevrandao: None,
        };

        // 1. Seed a populated store across all 10 tables.
        {
            let store = IndexerStore::open(dir.path()).unwrap();
            for b in 1u64..=30 {
                let h = mk_hdr(b);
                store.cache_block_header(&h).unwrap();
                store
                    .cache_ts_resolution(chain, h.timestamp + 5, &h)
                    .unwrap();
                store
                    .put_raw_historical_checkpoint(chain, owner, b, &[u8::try_from(b).unwrap_or(0)])
                    .unwrap();
            }
            store.set_log_watermark(chain, owner, topic, 30).unwrap();
            store
                .set_factory_watermarks_batch(chain, &[(f1, 20), (f2, 30)])
                .unwrap();
            store.set_factory_index_cursor(chain, f1, 20, 5).unwrap();
            store.set_factory_index_cursor(chain, f2, 30, 9).unwrap();
            store
                .record_factory_registry_parents(&mk_hdr(20), [(f1, parent)])
                .unwrap();
            store
                .record_factory_registry_parents(&mk_hdr(30), [(f2, parent)])
                .unwrap();

            let pools: Vec<super::PersistedDiscoveredPool> = [15u64, 25, 30]
                .into_iter()
                .map(|b| super::PersistedDiscoveredPool {
                    discovered_block: b,
                    factory_address: super::AddressBytes::from(f1),
                    fee_cap_ppm: 3_000,
                    seed: super::ArchivedPoolSeedPayload::UniV2 {
                        address: super::AddressBytes::from(Address::repeat_byte(
                            u8::try_from(b).unwrap_or(1),
                        )),
                        token0: super::AddressBytes::from(Address::repeat_byte(0x01)),
                        token1: super::AddressBytes::from(Address::repeat_byte(0x02)),
                        fee_bps: 30,
                        gas_overhead: 90_000,
                        expected_codehash: None,
                    },
                })
                .collect();
            store.upsert_discovered_pools(chain, &pools).unwrap();

            let toks: Vec<super::PersistedDiscoveredToken> = [15u64, 25, 30]
                .into_iter()
                .map(|b| super::PersistedDiscoveredToken {
                    discovered_block: b,
                    address: super::AddressBytes::from(Address::repeat_byte(
                        u8::try_from(100 + b).unwrap_or(1),
                    )),
                    decimals: 18,
                    flags: super::TokenFlags::NONE,
                    custody_kind: super::CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                    hub_class_tag: 0,
                })
                .collect();
            store.upsert_discovered_tokens(chain, &toks).unwrap();
        }

        // 2. Strip all 9 v2 index tables AND `meta_schema_version` to simulate a genuine legacy v1 DB.
        {
            let db = redb::Database::open(dir.path().join("history_cache.redb")).unwrap();
            let wtxn = db.begin_write().unwrap();
            let _ = wtxn.delete_table(super::BLOCK_HEADER_BY_TS_INDEX).unwrap();
            let _ = wtxn
                .delete_table(super::TS_RESOLUTION_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::LOG_WATERMARK_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::FACTORY_WATERMARK_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::DISCOVERED_TOKENS_BY_BLOCK_INDEX)
                .unwrap();
            {
                let mut schema = wtxn.open_table(super::STORE_SCHEMA_META_TABLE).unwrap();
                let _ = schema
                    .remove(super::SCHEMA_KEY_META_SCHEMA_VERSION)
                    .unwrap();
            }
            wtxn.commit().unwrap();
        }

        // 3. Open with current IndexerStore -> triggers one-time atomic backfill of all 9 indexes.
        let store = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            store.persisted_snapshot_format_version().unwrap(),
            Some(hpm_pool_state::PoolSnapshot::FORMAT_VERSION)
        );
        let bracket = store
            .cached_timestamp_bracket(chain, 1_700_000_000 + 20 * 12 + 4, 1, 30)
            .unwrap();
        assert_eq!(bracket.lower.unwrap().block_number, 20);
        assert_eq!(bracket.upper.unwrap().block_number, 21);

        // 4. Reorg at block 25: verify zero stale rows remain across ALL 10 tables.
        store
            .invalidate_history_caches_from_block(chain, 25)
            .unwrap();
        assert!(store.get_cached_block_header(chain, 25).unwrap().is_none());
        assert!(store.get_cached_block_header(chain, 24).unwrap().is_some());
        // ts_to_block cutoff is from_block - 1 = 24!
        assert!(
            store
                .get_cached_ts_resolution(chain, 1_700_000_000 + 24 * 12 + 5)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_cached_ts_resolution(chain, 1_700_000_000 + 23 * 12 + 5)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_raw_historical_checkpoint(chain, owner, 25)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_raw_historical_checkpoint(chain, owner, 24)
                .unwrap()
                .is_some()
        );
        assert_eq!(store.get_log_watermark(chain, owner, topic).unwrap(), None);
        assert_eq!(store.get_factory_watermark(chain, f1).unwrap(), Some(20));
        assert_eq!(store.get_factory_watermark(chain, f2).unwrap(), Some(24));
        assert_eq!(
            store.get_factory_index_cursor(chain, f1).unwrap(),
            Some((20, 5))
        );
        assert_eq!(store.get_factory_index_cursor(chain, f2).unwrap(), None);
        assert_eq!(
            store.get_factory_registry_parent(chain, f1).unwrap(),
            Some(parent)
        );
        assert_eq!(store.get_factory_registry_parent(chain, f2).unwrap(), None);
        assert_eq!(store.load_discovered_pools(chain).unwrap().len(), 1);
        assert_eq!(store.load_discovered_tokens(chain).unwrap().len(), 1);

        // 5. Reorg from block 0 removes remaining factory watermarks cleanly (checked_sub(1) == None).
        store
            .invalidate_history_caches_from_block(chain, 0)
            .unwrap();
        assert_eq!(store.get_factory_watermark(chain, f1).unwrap(), None);
        assert_eq!(store.get_factory_watermark(chain, f2).unwrap(), None);
        assert_eq!(store.load_discovered_pools(chain).unwrap().len(), 0);
        assert_eq!(store.load_discovered_tokens(chain).unwrap().len(), 0);

        // Verify all 9 secondary/reverse index tables are completely empty after full wipe.
        let rtxn = store.meta_db.begin_read().unwrap();
        assert_eq!(
            rtxn.open_table(super::BLOCK_HEADER_BY_TS_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::TS_RESOLUTION_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::FACTORY_WATERMARK_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::DISCOVERED_TOKENS_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifying pre-v5 incompatible v4 seed bytes purge cleanly before index backfill"
    )]
    fn legacy_v4_store_with_incompatible_seed_bytes_purges_before_index_backfill() {
        use redb::{ReadableDatabase as _, ReadableTableMetadata as _};

        let dir = tempfile::TempDir::new().unwrap();
        let chain = Chain::Base;
        let cid = chain.chain_id().0;
        let owner = Address::repeat_byte(0x81);
        let factory = Address::repeat_byte(0x82);
        let venue_pool = Address::repeat_byte(0x83);

        let mk_hdr = |b: u64| SnapshotHeader {
            chain,
            block_number: b,
            block_hash: B256::repeat_byte(u8::try_from(b % 250).unwrap_or(1)),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_700_000_000 + b * 12,
            base_fee_per_gas: 100,
            excess_blob_gas: None,
            prevrandao: None,
        };

        // 1. Initialize store and populate non-seed history data alongside discovery tables.
        {
            let store = IndexerStore::open(dir.path()).unwrap();
            for b in 1u64..=10 {
                let h = mk_hdr(b);
                store.cache_block_header(&h).unwrap();
                store
                    .cache_ts_resolution(chain, h.timestamp + 3, &h)
                    .unwrap();
                store
                    .put_raw_historical_checkpoint(chain, owner, b, &[u8::try_from(b).unwrap_or(0)])
                    .unwrap();
            }
            store.set_factory_watermark(chain, factory, 10).unwrap();
        }

        // 2. Rewrite `history_cache.redb` to look like a legacy v4 store (pre-v5
        //    `snapshot_format_version = 4`, no `meta_schema_version`, no v2 index tables)
        //    containing raw incompatible/corrupt v4-format seed & venue bytes that MUST NOT be
        //    decoded during index backfill.
        {
            let db = redb::Database::open(dir.path().join("history_cache.redb")).unwrap();
            let wtxn = db.begin_write().unwrap();
            let _ = wtxn.delete_table(super::BLOCK_HEADER_BY_TS_INDEX).unwrap();
            let _ = wtxn
                .delete_table(super::TS_RESOLUTION_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::LOG_WATERMARK_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::FACTORY_WATERMARK_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::FACTORY_INDEX_CURSOR_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::FACTORY_REGISTRY_PARENT_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
                .unwrap();
            let _ = wtxn
                .delete_table(super::DISCOVERED_TOKENS_BY_BLOCK_INDEX)
                .unwrap();
            {
                let mut pools = wtxn.open_table(super::DISCOVERED_POOL_SEEDS_TABLE).unwrap();
                let _ = pools
                    .insert(
                        (cid, [0x44u8; 32]),
                        b"legacy-v4-incompatible-seed-bytes".as_slice(),
                    )
                    .unwrap();
                let mut venues = wtxn.open_table(super::DISCOVERED_VENUE_META_TABLE).unwrap();
                let _ = venues
                    .insert(
                        (cid, venue_pool.into_array()),
                        b"legacy-v4-fabricated-venue-bytes".as_slice(),
                    )
                    .unwrap();
                let mut schema = wtxn.open_table(super::STORE_SCHEMA_META_TABLE).unwrap();
                let _ = schema
                    .remove(super::SCHEMA_KEY_META_SCHEMA_VERSION)
                    .unwrap();
                let _ = schema
                    .insert(super::SCHEMA_KEY_SNAPSHOT_FORMAT_VERSION, 4u32)
                    .unwrap();
            }
            wtxn.commit().unwrap();
        }

        // 3. Opening must succeed cleanly without an archive decode error, purge the v4
        //    discovery seeds/venues/watermarks, upgrade format version, and backfill all other
        //    secondary & reverse indexes properly.
        let store = IndexerStore::open(dir.path()).unwrap();
        assert_eq!(
            store.persisted_snapshot_format_version().unwrap(),
            Some(hpm_pool_state::PoolSnapshot::FORMAT_VERSION)
        );
        assert_eq!(store.load_discovered_pools(chain).unwrap().len(), 0);
        assert_eq!(store.load_discovered_venue_meta(chain).unwrap().len(), 0);
        assert_eq!(store.get_factory_watermark(chain, factory).unwrap(), None);

        // Surviving header/timestamp/checkpoint tables must be properly indexed.
        let bracket = store
            .cached_timestamp_bracket(chain, 1_700_000_000 + 5 * 12 + 4, 1, 10)
            .unwrap();
        assert_eq!(bracket.lower.unwrap().block_number, 5);
        assert_eq!(bracket.upper.unwrap().block_number, 6);

        // Reorg invalidation must use the backfilled reverse indexes cleanly.
        store
            .invalidate_history_caches_from_block(chain, 8)
            .unwrap();
        assert!(store.get_cached_block_header(chain, 8).unwrap().is_none());
        assert!(store.get_cached_block_header(chain, 7).unwrap().is_some());
        assert!(
            store
                .get_cached_ts_resolution(chain, 1_700_000_000 + 7 * 12 + 3)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_raw_historical_checkpoint(chain, owner, 8)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_raw_historical_checkpoint(chain, owner, 7)
                .unwrap()
                .is_some()
        );

        let rtxn = store.meta_db.begin_read().unwrap();
        assert_eq!(
            rtxn.open_table(super::DISCOVERED_POOL_SEEDS_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::FACTORY_WATERMARK_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            0
        );
        assert_eq!(
            rtxn.open_table(super::BLOCK_HEADER_BY_TS_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            7
        );
        assert_eq!(
            rtxn.open_table(super::HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX)
                .unwrap()
                .len()
                .unwrap(),
            7
        );
    }

    fn test_snapshot_header(
        chain: Chain,
        block_number: u64,
        hash_byte: u8,
        ts: u64,
    ) -> SnapshotHeader {
        SnapshotHeader {
            chain,
            block_number,
            block_hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::repeat_byte(hash_byte.wrapping_sub(1)),
            state_root: B256::repeat_byte(0xAA),
            timestamp: ts,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    #[test]
    fn checkpoint_preflight_uses_one_snapshot_across_invalidation() {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let target = test_snapshot_header(chain, 100, 0x10, 1_000);
        let successor = test_snapshot_header(chain, 101, 0x11, 1_002);
        let high = test_snapshot_header(chain, 105, 0x15, 1_010);
        store.cache_ts_resolution(chain, 1_001, &target).unwrap();
        store.cache_block_headers_batch(&[successor, high]).unwrap();

        let preflight = store.checkpoint_cache_read(chain, 105).unwrap();
        store
            .invalidate_history_caches_from_block(chain, 100)
            .unwrap();
        assert_eq!(preflight.high, Some(high));
        assert_eq!(preflight.resolution(1_001).unwrap(), Some(target));
        assert_eq!(preflight.header(101).unwrap(), Some(successor));
        drop(preflight);

        assert_eq!(store.get_cached_ts_resolution(chain, 1_001).unwrap(), None);
        assert_eq!(store.get_cached_block_header(chain, 101).unwrap(), None);
        assert_eq!(store.checkpoint_cache_read(chain, 105).unwrap().high, None);
    }

    fn digest_history_tables(
        store: &IndexerStore,
        chain: Chain,
        owner: Address,
        blocks: &[u64],
        timestamps: &[u64],
    ) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        for &blk in blocks {
            if let Some(h) = store.get_cached_block_header(chain, blk).unwrap() {
                hasher.update(b"hdr");
                hasher.update(&h.block_number.to_be_bytes());
                hasher.update(h.block_hash.as_slice());
                hasher.update(&h.timestamp.to_be_bytes());
            }
            if let Some(cp) = store
                .get_raw_historical_checkpoint(chain, owner, blk)
                .unwrap()
            {
                hasher.update(b"cp");
                hasher.update(&blk.to_be_bytes());
                hasher.update(&cp);
            }
        }
        for &ts in timestamps {
            if let Some(h) = store.get_cached_ts_resolution(chain, ts).unwrap() {
                hasher.update(b"ts");
                hasher.update(&ts.to_be_bytes());
                hasher.update(&h.block_number.to_be_bytes());
                hasher.update(h.block_hash.as_slice());
            }
        }
        hasher.finalize()
    }

    #[test]
    fn in_memory_store_matches_on_disk_store_bit_for_bit_and_rejects_disk_snapshot_publish() {
        use hpm_pool_state::{
            PoolBitmaps, PoolGraphCsr, PoolSnapshot, PoolSnapshotHeader, TokenMeta,
        };

        let dir = tempfile::TempDir::new().unwrap();
        let disk = IndexerStore::open(dir.path()).unwrap();
        let mem = IndexerStore::open_in_memory().unwrap();
        assert!(!disk.is_in_memory());
        assert!(mem.is_in_memory());

        let chain = Chain::Base;
        let owner = Address::repeat_byte(0x42);
        let h100 = test_snapshot_header(chain, 100, 0x10, 1_700_000_100);
        let h101 = test_snapshot_header(chain, 101, 0x11, 1_700_000_102);
        let h105 = test_snapshot_header(chain, 105, 0x15, 1_700_000_110);
        let headers = vec![h100, h101, h105];
        let ts_res = vec![(1_700_000_101, h100), (1_700_000_110, h105)];
        let checkpoints: Vec<(u64, Vec<u8>)> = vec![(100, vec![1, 2, 3, 4]), (105, vec![9, 8, 7])];

        disk.commit_history_cache_batch(chain, owner, &headers, &ts_res, &checkpoints)
            .unwrap();
        mem.commit_history_cache_batch(chain, owner, &headers, &ts_res, &checkpoints)
            .unwrap();

        let disk_digest = digest_history_tables(
            &disk,
            chain,
            owner,
            &[100, 101, 105],
            &[1_700_000_101, 1_700_000_110],
        );
        let mem_digest = digest_history_tables(
            &mem,
            chain,
            owner,
            &[100, 101, 105],
            &[1_700_000_101, 1_700_000_110],
        );
        assert_eq!(
            disk_digest, mem_digest,
            "in-memory store must match on-disk store bit-for-bit"
        );
        assert_eq!(
            disk.cached_timestamp_bracket(chain, 1_700_000_105, 100, 105)
                .unwrap(),
            mem.cached_timestamp_bracket(chain, 1_700_000_105, 100, 105)
                .unwrap()
        );

        // Disk snapshot publication MUST fail closed on an in-memory store.
        let csr = PoolGraphCsr::build(1, &[], Vec::new()).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: chain.chain_id().0,
                block_number: 105,
                block_hash: super::B256Bytes::from(B256::repeat_byte(0x15)),
                parent_hash: super::B256Bytes::from(B256::repeat_byte(0x14)),
                state_root: super::B256Bytes::from(B256::repeat_byte(0xAA)),
                timestamp: 1_700_000_110,
            },
            vec![TokenMeta {
                address: super::AddressBytes::from(Address::repeat_byte(0x01)),
                decimals: 18,
                flags: super::TokenFlags::NONE,
                custody_kind: super::CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            }],
            csr,
            bitmaps,
        );
        let pub_err = mem.publish_snapshot(chain, snap);
        assert!(
            matches!(pub_err, Err(super::IndexerError::Store(_))),
            "in-memory store must fail closed on disk publish_snapshot"
        );

        // Resetting chain state on an in-memory store clears caches without touching disk.
        mem.reset_chain_state_for_rehydrate(chain).unwrap();
        assert!(mem.get_cached_block_header(chain, 100).unwrap().is_none());
        assert!(
            mem.get_cached_ts_resolution(chain, 1_700_000_101)
                .unwrap()
                .is_none()
        );
        assert!(
            mem.get_raw_historical_checkpoint(chain, owner, 100)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies per-entry vs batched parity across headers, ts_to_block, checkpoints, duplicates, overwrites, and timestamp bracket"
    )]
    fn history_cache_batch_writes_match_per_entry_writes_with_duplicates_overwrites_and_empty() {
        let dir_a = tempfile::TempDir::new().unwrap();
        let dir_b = tempfile::TempDir::new().unwrap();
        let per_entry = IndexerStore::open(dir_a.path()).unwrap();
        let batched = IndexerStore::open(dir_b.path()).unwrap();

        let chain = Chain::Base;
        let owner = Address::repeat_byte(0x55);

        // Include duplicate keys with updated payloads to verify last-write-wins equivalence.
        let headers = vec![
            test_snapshot_header(chain, 200, 0x01, 1_700_001_000),
            test_snapshot_header(chain, 201, 0x02, 1_700_001_002),
            test_snapshot_header(chain, 200, 0x99, 1_700_001_000), // overwrite block 200
            test_snapshot_header(Chain::EthereumMainnet, 50, 0x77, 1_700_000_500),
        ];
        let ts_entries = vec![
            (
                1_700_001_001,
                test_snapshot_header(chain, 200, 0x01, 1_700_001_000),
            ),
            (
                1_700_001_001,
                test_snapshot_header(chain, 200, 0x99, 1_700_001_000),
            ), // overwrite ts
            (
                1_700_001_003,
                test_snapshot_header(chain, 201, 0x02, 1_700_001_002),
            ),
        ];
        let checkpoints: Vec<(u64, Vec<u8>)> = vec![
            (200, vec![0xAA, 0xBB]),
            (201, vec![0xCC]),
            (200, vec![0xDD, 0xEE, 0xFF]), // overwrite checkpoint 200
        ];

        for h in &headers {
            per_entry.cache_block_header(h).unwrap();
        }
        for (ts, h) in &ts_entries {
            per_entry.cache_ts_resolution(chain, *ts, h).unwrap();
        }
        for (blk, raw) in &checkpoints {
            per_entry
                .put_raw_historical_checkpoint(chain, owner, *blk, raw)
                .unwrap();
        }

        // Empty batch helpers must be clean no-ops.
        batched.cache_block_headers_batch(&[]).unwrap();
        batched.cache_ts_resolutions_batch(chain, &[]).unwrap();
        let empty_cp_entries: &[(Address, u64, &[u8])] = &[];
        batched
            .put_raw_historical_checkpoints_batch(chain, empty_cp_entries)
            .unwrap();
        let empty_cp: &[(u64, &[u8])] = &[];
        batched
            .commit_history_cache_batch(chain, owner, &[], &[], empty_cp)
            .unwrap();

        // Populate batched store via single-transaction helpers.
        batched.cache_block_headers_batch(&headers).unwrap();
        batched
            .cache_ts_resolutions_batch(chain, &ts_entries)
            .unwrap();
        let cp_entries: Vec<(Address, u64, &[u8])> = checkpoints
            .iter()
            .map(|(blk, raw)| (owner, *blk, raw.as_slice()))
            .collect();
        batched
            .put_raw_historical_checkpoints_batch(chain, &cp_entries)
            .unwrap();
        batched.flush_history_cache().unwrap();

        assert_eq!(
            digest_history_tables(
                &per_entry,
                chain,
                owner,
                &[200, 201],
                &[1_700_001_001, 1_700_001_003]
            ),
            digest_history_tables(
                &batched,
                chain,
                owner,
                &[200, 201],
                &[1_700_001_001, 1_700_001_003]
            )
        );
        assert_eq!(
            per_entry
                .cached_timestamp_bracket(chain, 1_700_001_001, 200, 201)
                .unwrap(),
            batched
                .cached_timestamp_bracket(chain, 1_700_001_001, 200, 201)
                .unwrap()
        );
        assert_eq!(
            per_entry
                .get_cached_block_header(Chain::EthereumMainnet, 50)
                .unwrap(),
            batched
                .get_cached_block_header(Chain::EthereumMainnet, 50)
                .unwrap()
        );
        assert_eq!(
            batched
                .get_cached_block_header(chain, 200)
                .unwrap()
                .unwrap()
                .block_hash,
            B256::repeat_byte(0x99)
        );
        assert_eq!(
            batched
                .get_raw_historical_checkpoint(chain, owner, 200)
                .unwrap(),
            Some(vec![0xDD, 0xEE, 0xFF])
        );
    }

    #[test]
    fn commit_history_cache_batch_is_durable_and_maintains_secondary_invalidation_indexes() {
        let chain = Chain::Base;
        let owner = Address::repeat_byte(0x55);
        let h200 = test_snapshot_header(chain, 200, 0x99, 1_700_001_000);
        let h201 = test_snapshot_header(chain, 201, 0x02, 1_700_001_002);
        let headers = vec![h200, h201];
        let ts_entries = vec![(1_700_001_001, h200), (1_700_001_003, h201)];
        let checkpoints: Vec<(u64, Vec<u8>)> =
            vec![(200, vec![0xDD, 0xEE, 0xFF]), (201, vec![0xCC])];

        // Verify `commit_history_cache_batch` commits durably with zero pending ephemeral debt,
        // survives close + reopen, and maintains all secondary/reverse indexes so
        // `invalidate_history_caches_from_block` purges every affected row cleanly.
        let dir_c = tempfile::TempDir::new().unwrap();
        let expected_digest = {
            let durable = IndexerStore::open(dir_c.path()).unwrap();
            // Mix an earlier ephemeral write before committing the durable batch to verify
            // `commit_durable_meta_write` promotes `flushed_ephemeral_seq` cleanly.
            durable.cache_block_header(&h200).unwrap();
            durable
                .commit_history_cache_batch(chain, owner, &headers, &ts_entries, &checkpoints)
                .unwrap();
            assert_eq!(
                durable
                    .ephemeral_write_seq
                    .load(std::sync::atomic::Ordering::Acquire),
                durable
                    .flushed_ephemeral_seq
                    .load(std::sync::atomic::Ordering::Acquire),
                "durable batch commit must not leave unflushed ephemeral cache debt"
            );
            digest_history_tables(
                &durable,
                chain,
                owner,
                &[200, 201],
                &[1_700_001_001, 1_700_001_003],
            )
        };
        let reopened = IndexerStore::open(dir_c.path()).unwrap();
        assert_eq!(
            digest_history_tables(
                &reopened,
                chain,
                owner,
                &[200, 201],
                &[1_700_001_001, 1_700_001_003]
            ),
            expected_digest
        );
        let bracket = reopened
            .cached_timestamp_bracket(chain, 1_700_001_001, 200, 201)
            .unwrap();
        assert_eq!(bracket.lower, Some(h200));
        assert_eq!(bracket.upper, Some(h201));

        reopened
            .invalidate_history_caches_from_block(chain, 201)
            .unwrap();
        assert!(
            reopened
                .get_cached_block_header(chain, 201)
                .unwrap()
                .is_none(),
            "header >= 201 must be purged via secondary index"
        );
        assert!(
            reopened
                .get_cached_ts_resolution(chain, 1_700_001_001)
                .unwrap()
                .is_none(),
            "ts_to_block pointing to 200 (from_block - 1) must be purged via TS_RESOLUTION_BY_BLOCK_INDEX"
        );
        assert!(
            reopened
                .get_raw_historical_checkpoint(chain, owner, 201)
                .unwrap()
                .is_none(),
            "checkpoint >= 201 must be purged via HISTORICAL_CHECKPOINT_BY_BLOCK_INDEX"
        );
        assert!(
            reopened
                .get_raw_historical_checkpoint(chain, owner, 200)
                .unwrap()
                .is_some(),
            "checkpoint strictly below 201 must remain intact"
        );
    }

    #[test]
    fn history_cache_uncommitted_write_txn_rolls_back_atomically() {
        let store = IndexerStore::open_in_memory().unwrap();
        let chain = Chain::Base;
        let owner = Address::repeat_byte(0x33);
        let committed_hdr = test_snapshot_header(chain, 300, 0x11, 1_700_002_000);
        store
            .commit_history_cache_batch(
                chain,
                owner,
                &[committed_hdr],
                &[(1_700_002_000, committed_hdr)],
                &[(300, b"committed".as_slice())],
            )
            .unwrap();

        // Start a write transaction, mutate tables, then drop without commit -> full ACID rollback.
        {
            let write_txn = store.meta_db.begin_write().unwrap();
            {
                let mut cp_table = write_txn
                    .open_table(super::HISTORICAL_CHECKPOINT_TABLE)
                    .unwrap();
                cp_table
                    .insert(
                        (chain.chain_id().0, owner.into_array(), 300),
                        b"rolled-back".as_slice(),
                    )
                    .unwrap();
                cp_table
                    .insert(
                        (chain.chain_id().0, owner.into_array(), 301),
                        b"uncommitted".as_slice(),
                    )
                    .unwrap();
            }
            drop(write_txn);
        }

        assert_eq!(
            store
                .get_raw_historical_checkpoint(chain, owner, 300)
                .unwrap(),
            Some(b"committed".to_vec())
        );
        assert_eq!(
            store
                .get_raw_historical_checkpoint(chain, owner, 301)
                .unwrap(),
            None
        );
    }
}
