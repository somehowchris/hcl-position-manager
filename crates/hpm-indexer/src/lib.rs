#![doc = include_str!("../README.md")]

//! Strictly RPC-only EVM Pool Indexer & Generalized Historical Reconstruction Engine
//! (`SPEC-06 §4`, `SPEC-08 §3–§4`).
//!
//! Strictly enforces:
//! - **100% RPC-ONLY via [`hpm_rpc::ErpcClient`] (`ADR-001`)**: zero third-party indexer HTTP APIs,
//!   every live and archive read pinned to EIP-1898 `block_hash` (`requireCanonical: true`).
//! - **100% General Arbitrary-Wallet Discovery & Historical Analytics (`ADR-010`)**: zero
//!   hardcoded or special-cased benchmark addresses anywhere in the crate.
//! - **Rust Engineering Constitution**: zero `dyn`, zero `Box` in hot paths, zero `unsafe`, zero
//!   `f32`/`f64`, zero non-test `unwrap`/`expect`/`panic!`/`as`-casts, lock-free `scc::HashMap`
//!   publication (zero `dashmap`, zero `.await` holding locks).

pub mod abi_ext;
pub mod delta_sync;
pub mod discovery;
pub mod error;
pub mod history;
pub mod hydration;
pub mod merkl;
pub mod pool_discovery;
pub mod store;

pub use delta_sync::hydrate_discovered_route_pools;
pub use delta_sync::{
    DEFAULT_MAX_REORG_DEPTH, DeltaSyncConfig, DeltaSyncEngine, DeltaSyncReport, NonLogRefreshMode,
    ReorgRecoveryReport, WatchedFactory, delta_sync_topic0s, factory_creation_topic0s,
};
pub use discovery::{
    ClmmPositionObservation, DiscoveredInteraction, DiscoveredPosition, DiscoveredPositionKind,
    InteractionDirection, LendingAccountObservation, PositionActivityStatus, UnansweredBalances,
    WalletDiscoveryReport, WalletDiscoveryRequest, discover_wallet_positions,
};
pub use error::IndexerError;
pub use history::{
    AssetBasePrice, CacheOrigin, CashflowDirection, CheckpointCacheMode, CheckpointCadence,
    ExternalCashflowRecord, HistoricalBalanceEntry, HistoricalPricingTable,
    TimestampBlockResolution, WalletHistoryCheckpoint, WalletHistoryReport, WalletHistoryRequest,
    reconstruct_wallet_history, resolve_block_by_timestamp_cached, resolve_checkpoint_schedule,
};
pub use hydration::{
    BalancerVaultBinding, BytecodeCheckPolicy, CanonicalPoolCacheKey, DEFAULT_ACTIVE_BIN_WINDOW,
    DEFAULT_ACTIVE_TICK_WINDOW_WORDS, ExtendedPoolDelta, HubTokenClass, HydrationConfig,
    HydrationReport, HydrationRequest, HydrationStrictness, LazyPageCache, LazyPageHydrationReport,
    PageCoverageKey, PoolFeeCapKey, PoolSeed, RejectedPoolRecord, TickHydrationMode, TokenSeed,
    UNIV4_DYNAMIC_FEE_FLAG, compute_univ4_pool_id, extract_eip1167_implementation,
    fee_caps_from_keys, hydrate_candidate_pages, hydrate_candidate_pages_for_snapshot,
    hydrate_latest_pool_snapshot, hydrate_pool_snapshot, hydrate_pool_snapshot_with,
    hydrate_pool_snapshot_with_fee_cap_keys, hydrate_pool_snapshot_with_store,
    univ4_fee_cap_address, univ4_pool_id_fee_cap_address,
};
pub use pool_discovery::{
    ComposedDiscoveryVenue, DEFAULT_DISCOVERY_LOG_LOOKBACK_BLOCKS, DEFAULT_MAX_POOLS_PER_FACTORY,
    PairDiscoveryRequest, PoolDiscoveryConfig, PoolDiscoveryReport, composed_venues_for_chain,
    discover_chain_pools, discover_pools_for_pair,
};
pub use store::{
    AeroV2AuxDelta, ArchivedPoolSeedPayload, BalancerAuxDelta, CachedHeaderRecord,
    CachedTimestampBracket, ClmmTickNetAuxDelta, CurveNgAuxDelta, Erc4626AuxDelta, IndexerStore,
    PendleAuxDelta, PersistedCodehashRecord, PersistedDiscoveredPool, PersistedDiscoveredToken,
    PersistedFactoryCreation, PoolRefreshMeta, ReversibleAuxiliaryDelta, StructuralSnapshotSwap,
};

/// Canonical schema version for indexer checkpoints and snapshots.
pub const INDEXER_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
